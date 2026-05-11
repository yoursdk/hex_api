defmodule HexApi.Client do
  @moduledoc false
  # Internal Req wrapper for the JSON API. Public functions live on
  # the per-resource modules (HexApi.Package, HexApi.Release, etc.).

  alias HexApi.{Config, Error}

  @protected_req_opts ~w(
    auth
    base_url
    body
    form
    form_multipart
    headers
    json
    location_trusted
    method
    params
    path
    redirect_trusted
    url
  )a

  @doc """
  Keys that callers MUST NOT override via `config.req_options` or
  per-call `:req_options`. Includes anything that could redirect the
  request, replace the body, or strip auth headers.
  """
  @spec protected_req_opts() :: [atom()]
  def protected_req_opts, do: @protected_req_opts

  @doc """
  Drop the protected keys from a caller-supplied keyword list of Req
  options. Returns a list safe to merge into a Req request.
  """
  @spec safe_req_options(keyword() | any()) :: keyword()
  def safe_req_options(opts) when is_list(opts), do: Keyword.drop(opts, @protected_req_opts)
  def safe_req_options(_), do: []

  # Per-call opts to the public escape hatches (HexApi.request/4 and
  # HexApi.repository_request/4) may flow from untrusted input, so
  # this is an **allowlist** — only request-composition keys pass
  # through. Anything outside this list is silently dropped.
  #
  # Why allowlist instead of blocklist: Req has ~10 keys that can
  # intercept the request, redirect transport, or weaken security
  # (`:url`, `:base_url`, `:method`, `:auth`, `:plug`, `:adapter`,
  # `:finch`, `:finch_request`, `:redirect_trusted`,
  # `:location_trusted`, `:connect_options`, `:unix_socket`, ...).
  # Maintaining a blocklist meant chasing each new release of Req
  # for new entries to deny. An allowlist makes additions opt-in:
  # safe by default.
  #
  # For Req opts that don't appear in this allowlist, configure them
  # at the trusted boundary via `Config.req_options` instead. Notable
  # exclusions:
  #
  #   * `:receive_timeout` — was allowlisted briefly; removed because
  #     untrusted callers could set `:infinity` or astronomically
  #     large values to tie up the SDK process. Configure at the
  #     `Config.req_options` boundary if you need a non-default
  #     timeout.
  #
  #   * `:form_multipart` — not exposed because multipart values
  #     accept `%File.Stream{}` and arbitrary Enumerables, which
  #     would let untrusted callers read files from the SDK's
  #     filesystem or hang the process via `Stream.cycle/1`.
  #     hex.pm itself doesn't use multipart (releases upload as
  #     `:body` with `application/octet-stream`). Set via
  #     `Config.req_options` if you genuinely need it.
  #     (`:multipart` was listed here previously but Req has no
  #     such option — `:form_multipart` is the actual key — so the
  #     entry was a no-op.)
  @escape_hatch_allowlist ~w(
    body
    decode_body
    form
    headers
    json
    params
  )a

  # Request headers that callers must NOT supply via the per-call
  # `:headers` opt. Three semantic groups, all stripped together:
  #
  #   1. SDK-set credentials — replacing these overrides the SDK's
  #      auth/TFA token with caller-supplied values.
  #
  #        * authorization
  #        * x-hex-otp, x_hex_otp (both dash and underscore forms)
  #
  #   2. Routing/framing — these affect URL routing, request framing
  #      (request-smuggling vectors via Content-Length/Transfer-
  #      Encoding mismatch), and hop-by-hop semantics. They must be
  #      computed by Req from the actual request, not provided by
  #      the caller.
  #
  #        * host                  — virtual-host routing
  #        * content-length        — framing (Req computes from body)
  #        * transfer-encoding     — framing (smuggling)
  #        * connection            — hop-by-hop
  #        * keep-alive            — hop-by-hop
  #        * te                    — hop-by-hop
  #        * trailer               — hop-by-hop
  #        * upgrade               — hop-by-hop / protocol switch
  #
  #   3. Proxy/state — caller-controlled proxy auth could exfiltrate
  #      to an attacker proxy; cookies aren't part of hex.pm's auth
  #      model and could be used for tracking or unexpected behavior.
  #
  #        * proxy-authorization
  #        * cookie
  #
  # Names are compared in canonical form: lowercase, underscores
  # replaced with dashes. This matches how Req normalizes atom header
  # keys (`Atom.to_string |> String.replace("_", "-")`), so atom
  # forms like `:content_length` and `:transfer_encoding` are caught
  # by their dash-canonical name. Literal underscored strings
  # (`"content_length"`) are also normalized for defense in depth.
  @reserved_request_headers ~w(
    authorization
    connection
    content-length
    cookie
    host
    keep-alive
    proxy-authorization
    proxy-connection
    te
    trailer
    transfer-encoding
    upgrade
    x-hex-otp
  )

  @doc """
  Sanitize caller-supplied per-call opts for the escape hatches.

  Allowlist-based: only keeps keys explicitly permitted for
  caller-composed requests. Currently:

    * `:params` — query string params, with shape validation
      (see below)
    * `:json` — JSON-encodable body. Pre-validated **structurally**:
      only plain JSON shapes are accepted (`nil`, booleans, atoms,
      binaries, integers, floats, lists, and non-struct maps with
      safe keys). Every struct is rejected — including
      `%Jason.Fragment{}`, which would otherwise invoke a
      caller-supplied function during encoding (raise/hang vector)
      — along with functions, refs, pids, ports, tuples, and
      non-byte-aligned bitstrings. Callers needing Date/DateTime
      values should pre-convert to ISO-8601 binaries.
    * `:body` — raw request body. Accepts only `nil`, `binary`,
      or a valid `iolist`. Other shapes — including
      `%File.Stream{}` (file exfiltration), `Stream.cycle/1`
      (infinite stream), and arbitrary structs / maps — are
      dropped. Without this check, Req's Finch step would wrap
      any Enumerable as a streaming body.
    * `:form` — URL-encoded form body. Same shape validation as
      `:params` (both flow through `URI.encode_query/1`).
    * `:headers` — custom request headers, with reserved-name entries
      stripped (see below)
    * `:decode_body` — control Req's body decoding

  `:params` and `:form` accept only **list** or **map** shapes with
  2-tuple entries `{key, value}` where the key is a binary or atom
  and the value is a scalar (`binary`, `integer`, `float`, `atom`,
  or `nil`). Anything else is dropped because Req would either hang
  (lazy Enumerables like `Stream.cycle/1`) or raise a
  `Protocol.UndefinedError` (non-stringable values like tuples or
  refs) inside `URI.encode_query/1`. Like `:headers`, lazy/callback
  Enumerable shapes (`Stream`, `MapSet`, `Range`, structs) cause
  the entire value to be dropped.

  Custom headers in `:headers` may not include any of these reserved
  names (compared case-insensitively); such entries are silently
  dropped:

    * SDK-set credentials: `authorization`, `x-hex-otp`, `x_hex_otp`
    * Routing/authority: `host`
    * Framing (request-smuggling defense): `content-length`,
      `transfer-encoding`
    * Hop-by-hop: `connection`, `keep-alive`, `te`, `trailer`,
      `upgrade`, `proxy-connection`
    * Proxy/state: `proxy-authorization`, `cookie`

  Names are matched case-insensitively after underscore-to-dash
  normalization, so atom keys like `:content_length` and
  `:transfer_encoding` are caught (Req normalizes atoms the same way
  internally).

  Header entries that aren't `{key, value}` 2-tuples are dropped.
  Each surviving entry is then validated against RFC 7230:

    * **Names** must be valid HTTP tokens (alphanumerics plus
      `!#$%&'*+-.^_\`|~`). Names with `:`, spaces, CR, LF, or other
      separators are dropped — those would enable header injection
      or be rejected by Mint anyway.

    * **Values** must consist only of VCHAR (0x21-0x7E), SP (0x20),
      HTAB (0x09), or obs-text (0x80-0xFF). CR (0x0D), LF (0x0A),
      NUL, and other controls are rejected — these are the classic
      response-splitting vector (a value like `"ok\\r\\nAuthorization:
      evil"` would append an extra header line to the request).

    * **List values** are validated element-by-element (Req treats
      list values as repeated headers, not a single iolist).
      Nested lists, tuples, and other complex shapes in elements
      are rejected.

  The `:headers` opt accepts only **list** or **map** shapes. Other
  Enumerables (`Stream`, `MapSet`, `Range`, structs) are dropped
  entirely — accepting arbitrary lazy/callback Enumerables under
  the untrusted-opts contract would let a caller pass
  `Stream.cycle/1` or `Stream.repeatedly/1` and hang the SDK.

  Everything else is silently dropped. This intentionally rejects
  every Req option that can:

    * replace the URL or method (`:url`, `:base_url`, `:method`)
    * override SDK-set credentials (`:auth`)
    * install a request interceptor (`:plug`, `:adapter`, `:finch`,
      `:finch_request`) that would observe credentialed requests
    * change transport security (`:connect_options` includes
      `:transport_opts` which can disable TLS verification, plus
      `:proxy`; `:unix_socket` bypasses TLS entirely)
    * change redirect-credential policy (`:redirect_trusted`,
      `:location_trusted`)
    * weaken the SDK's I/O timeouts (`:receive_timeout` —
      `:infinity` or huge values could tie up the process)

  For any of those, set them via `Config.req_options` (the trusted
  transport channel, configured once at SDK setup).
  """
  @spec sanitize_escape_hatch_opts(keyword() | any()) :: keyword()
  def sanitize_escape_hatch_opts(opts) when is_list(opts) do
    # Two-layer defense against improper lists (`[a | b]` where
    # `b` isn't `nil` or a list):
    #
    #   1. Top-level `proper_list?/1` short-circuits before
    #      `Keyword.take/2` — that BIF raises `FunctionClauseError`
    #      when it hits the improper tail.
    #   2. `try`/`rescue`/`catch` wraps the whole pipeline as
    #      last-resort defense in case a future path or an
    #      improper list buried deep in a value escapes the
    #      per-path guards (`filter_query_pairs/1`,
    #      `json_safe_term?/1`, `strip_sensitive_headers/1`,
    #      `safe_header_value?/1`).
    #
    # In either case the sanitizer returns `[]` so the request
    # proceeds with no caller-supplied opts rather than raising
    # out of `HexApi.request/4`.
    if proper_list?(opts) do
      opts
      |> Keyword.take(@escape_hatch_allowlist)
      |> sanitize_headers()
      |> sanitize_query_pairs(:params)
      |> sanitize_query_pairs(:form)
      |> sanitize_body()
      |> sanitize_json()
    else
      []
    end
  rescue
    _ -> []
  catch
    _, _ -> []
  end

  def sanitize_escape_hatch_opts(_), do: []

  defp proper_list?([]), do: true
  defp proper_list?([_ | rest]), do: proper_list?(rest)
  defp proper_list?(_), do: false

  defp sanitize_headers(opts) do
    case Keyword.get(opts, :headers) do
      nil -> opts
      headers -> Keyword.put(opts, :headers, strip_sensitive_headers(headers))
    end
  end

  # Validate `:params` / `:form` the same way as headers: drop lazy
  # Enumerables (Stream.cycle/1 hangs URI.encode_query/1), reject
  # malformed entries, and require scalar stringable values
  # (URI.encode_query/1 calls to_string/1 on each value).
  defp sanitize_query_pairs(opts, key) do
    case Keyword.fetch(opts, key) do
      {:ok, value} -> Keyword.put(opts, key, filter_query_pairs(value))
      :error -> opts
    end
  end

  defp filter_query_pairs(pairs) when is_list(pairs) do
    if proper_list?(pairs) do
      Enum.filter(pairs, fn
        {k, v} -> safe_query_key?(k) and safe_query_value?(v)
        _ -> false
      end)
    else
      []
    end
  end

  defp filter_query_pairs(pairs) when is_map(pairs) and not is_struct(pairs) do
    :maps.filter(
      fn k, v -> safe_query_key?(k) and safe_query_value?(v) end,
      pairs
    )
  end

  # Lazy / non-bounded shapes (Stream, MapSet, Range, structs,
  # non-Enumerable values, ...) get dropped entirely — same contract
  # as `:headers`.
  defp filter_query_pairs(_), do: []

  defp safe_query_key?(k) when is_binary(k), do: true
  defp safe_query_key?(k) when is_atom(k) and not is_nil(k), do: true
  defp safe_query_key?(_), do: false

  # `URI.encode_query/1` runs values through `to_string/1`. Scalars
  # (binary, integer, float, atom incl. `nil`) all have safe
  # `String.Chars` impls; anything else raises or hangs.
  defp safe_query_value?(nil), do: true
  defp safe_query_value?(v) when is_binary(v), do: true
  defp safe_query_value?(v) when is_integer(v), do: true
  defp safe_query_value?(v) when is_float(v), do: true
  defp safe_query_value?(v) when is_atom(v), do: true
  defp safe_query_value?(_), do: false

  # `:body` accepts only `nil`, `binary`, or a valid `iolist`.
  # Req's Finch step (req/finch.ex:32-42) falls back to wrapping
  # anything that isn't `is_binary` / `is_list` as
  # `{:stream, enumerable}` and hands it to Finch as a streaming
  # request body. That contract is unsafe for untrusted opts:
  #
  #   * `body: File.stream!(path)` — reads and exfiltrates any
  #     file the SDK process can open. Same risk as the
  #     `%File.Stream{}` value shapes we already refuse to expose
  #     for `:form_multipart`.
  #
  #   * `body: Stream.cycle(["x"])` — infinite stream; the request
  #     never finishes.
  #
  # Invalid iolists (containing tuples, atoms, out-of-range
  # integers) would raise deep inside Finch; pre-validate via
  # `IO.iodata_length/1` so we drop them at the sanitizer instead.
  defp sanitize_body(opts) do
    case Keyword.fetch(opts, :body) do
      {:ok, body} ->
        if safe_body?(body), do: opts, else: Keyword.delete(opts, :body)

      :error ->
        opts
    end
  end

  defp safe_body?(nil), do: true
  defp safe_body?(body) when is_binary(body), do: true

  defp safe_body?(body) when is_list(body) do
    _ = IO.iodata_length(body)
    true
  rescue
    _ -> false
  end

  defp safe_body?(_), do: false

  # `:json` is encoded by Req via `Jason.encode_to_iodata!/1`
  # (req/steps.ex:489-491). We can't validate by simply running
  # Jason — Jason's encoder invokes user-supplied callbacks for
  # `%Jason.Fragment{}` values (deps/jason/lib/fragment.ex +
  # encoder.ex:235), and its outer try/catch only swallows
  # `EncodeError` and `Jason.Encoder` Protocol.UndefinedError
  # (deps/jason/lib/encode.ex:36-43). A caller-supplied function
  # like `Jason.Fragment.new(fn _ -> raise "boom" end)` would
  # raise out of the sanitizer; one like
  # `Jason.Fragment.new(fn _ -> Process.sleep(:infinity) end)`
  # would hang it.
  #
  # So validation is a **structural** check first: only plain
  # JSON shapes (`atom`, `binary`, `integer`, `float`, `list`,
  # non-struct `map` with safe keys), explicitly rejecting every
  # struct (Fragment, Date, custom Encoder impls) and every term
  # that could embed a callback (function, ref, pid, port, tuple,
  # bitstring). After that we run `Jason.encode/1` inside a full
  # try/rescue/catch as belt-and-suspenders, so even an
  # unexpected throw/exit degrades into a drop.
  defp sanitize_json(opts) do
    case Keyword.fetch(opts, :json) do
      {:ok, value} ->
        if safe_json?(value), do: opts, else: Keyword.delete(opts, :json)

      :error ->
        opts
    end
  end

  defp safe_json?(value) do
    json_safe_term?(value) and safe_to_encode?(value)
  end

  defp json_safe_term?(v) when is_atom(v), do: true
  defp json_safe_term?(v) when is_binary(v), do: true
  defp json_safe_term?(v) when is_integer(v), do: true
  defp json_safe_term?(v) when is_float(v), do: true

  defp json_safe_term?(list) when is_list(list) do
    proper_list?(list) and Enum.all?(list, &json_safe_term?/1)
  end

  # `not is_struct(map)` is the critical filter — it rejects
  # `%Jason.Fragment{}` (which would invoke a caller-supplied
  # function inside Jason) along with every other struct.
  # Callers needing Date/DateTime values should convert to
  # ISO-8601 binaries themselves before passing through the
  # escape hatch.
  defp json_safe_term?(map) when is_map(map) and not is_struct(map) do
    Enum.all?(map, fn {k, v} -> json_safe_key?(k) and json_safe_term?(v) end)
  end

  defp json_safe_term?(_), do: false

  defp json_safe_key?(k) when is_binary(k), do: true
  defp json_safe_key?(k) when is_atom(k), do: true
  defp json_safe_key?(k) when is_integer(k), do: true
  defp json_safe_key?(_), do: false

  # Defense in depth: run Jason once after the structural check
  # passes, to catch encoder-level rejections we don't model
  # (NaN / Infinity floats, non-byte-aligned bitstrings, ...).
  # The blanket try/rescue/catch ensures we never let Jason
  # propagate an exception out of the sanitizer.
  defp safe_to_encode?(value) do
    match?({:ok, _}, Jason.encode(value))
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp strip_sensitive_headers(headers) when is_list(headers) do
    if proper_list?(headers), do: filter_safe_headers(headers), else: []
  end

  # `is_struct(headers)` excluded — structs (Stream, MapSet, Range,
  # ...) are all `is_map/1` true but represent Enumerable shapes,
  # not header maps. The fall-through below drops them.
  defp strip_sensitive_headers(headers) when is_map(headers) and not is_struct(headers) do
    :maps.filter(
      fn k, v -> safe_header_key?(k) and safe_header_value?(v) end,
      headers
    )
  end

  # Anything other than a list or non-struct map (Stream, MapSet,
  # Range, structs, non-Enumerable values, ...) is dropped entirely.
  #
  # Why not coerce via `Enum.to_list/1`: per-call opts can come from
  # untrusted input under the escape-hatch contract. Eager
  # enumeration of `Stream.cycle/1` or `Stream.repeatedly/1` hangs
  # the SDK process, and a callback-driven Stream with slow per-
  # element work is a DoS vector. Restricting to materialized list
  # and map shapes is the only safe contract.
  #
  # Callers using `MapSet` etc. should convert before passing in:
  # `MapSet.to_list(set)`.
  defp strip_sensitive_headers(_other), do: []

  # Keep only well-formed entries:
  #   * 2-tuple shape {k, v}
  #   * key is binary or atom AND its wire form is a valid
  #     RFC 7230 token (no `:`, ` `, CR/LF, etc.)
  #   * key is not on the reserved-headers list
  #   * value is a safe header-value shape (see safe_header_value?/1)
  defp filter_safe_headers(headers) do
    Enum.filter(headers, fn
      {k, v} -> safe_header_key?(k) and safe_header_value?(v)
      _ -> false
    end)
  end

  defp safe_header_key?(k) do
    case header_key_to_wire(k) do
      nil ->
        false

      "" ->
        false

      wire ->
        valid_header_token?(wire) and not reserved_header_name?(k)
    end
  end

  defp header_key_to_wire(k) when is_binary(k), do: k

  defp header_key_to_wire(k) when is_atom(k),
    do: k |> Atom.to_string() |> String.replace("_", "-")

  defp header_key_to_wire(_), do: nil

  # RFC 7230 §3.2.6 token = 1*tchar.
  # tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "."
  #       / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
  defp valid_header_token?(name) when is_binary(name) do
    name
    |> :binary.bin_to_list()
    |> Enum.all?(&token_char?/1)
  end

  @token_specials [?!, ?#, ?$, ?%, ?&, ?', ?*, ?+, ?-, ?., ?^, ?_, ?`, ?|, ?~]

  defp token_char?(b) do
    (b >= ?a and b <= ?z) or
      (b >= ?A and b <= ?Z) or
      (b >= ?0 and b <= ?9) or
      b in @token_specials
  end

  # A header value is "safe" if it can reach Req without raising and
  # without enabling header injection (CR/LF in values would let a
  # caller append additional headers — a classic response-splitting
  # vector). We validate per RFC 7230 field-value grammar:
  #
  #   * VCHAR (0x21-0x7E) — visible ASCII
  #   * SP (0x20), HTAB (0x09)
  #   * obs-text (0x80-0xFF)
  #
  # Explicitly rejected: CR (0x0D), LF (0x0A), NUL (0x00), and all
  # other controls. Different value types follow different paths:
  #
  #   * binary — byte-level RFC validation
  #   * integer — always safe (decimal digits + optional minus)
  #   * atom — convert to string, byte-validate
  #   * list — Req treats each element as a SEPARATE header value
  #     (multi-value headers), so we validate each element
  #     independently rather than treating the list as an iolist
  #   * other — try `to_string/1`, byte-validate the result; catches
  #     Date/DateTime/URI etc. and rejects un-stringable terms
  defp safe_header_value?(value) when is_binary(value) do
    valid_header_value_bytes?(value)
  end

  defp safe_header_value?(value) when is_integer(value), do: true

  defp safe_header_value?(value) when is_atom(value) do
    value |> Atom.to_string() |> valid_header_value_bytes?()
  end

  defp safe_header_value?(values) when is_list(values) do
    proper_list?(values) and Enum.all?(values, &safe_header_list_element?/1)
  end

  defp safe_header_value?(value) do
    case stringify(value) do
      {:ok, str} -> valid_header_value_bytes?(str)
      :error -> false
    end
  end

  defp safe_header_list_element?(elem) when is_binary(elem),
    do: valid_header_value_bytes?(elem)

  defp safe_header_list_element?(elem) when is_integer(elem), do: true

  defp safe_header_list_element?(elem) when is_atom(elem),
    do: elem |> Atom.to_string() |> valid_header_value_bytes?()

  # Nested lists, tuples, maps, refs, ... — all rejected. Anything
  # other than scalar binary/integer/atom in a multi-value list is
  # almost certainly a programmer mistake.
  defp safe_header_list_element?(_), do: false

  defp stringify(value) do
    {:ok, to_string(value)}
  rescue
    _ -> :error
  end

  defp valid_header_value_bytes?(<<>>), do: true

  defp valid_header_value_bytes?(<<b, rest::binary>>) do
    if value_byte?(b), do: valid_header_value_bytes?(rest), else: false
  end

  # HTAB (0x09) OR VCHAR + SP (0x20-0x7E) OR obs-text (0x80-0xFF).
  # Critically excludes CR (0x0D) and LF (0x0A) — those are the
  # header-injection vector.
  defp value_byte?(b) do
    b == 0x09 or (b >= 0x20 and b <= 0x7E) or (b >= 0x80 and b <= 0xFF)
  end

  defp reserved_header_name?(key) do
    normalize_header_key(key) in @reserved_request_headers
  end

  defp normalize_header_key(key) when is_atom(key) do
    key |> Atom.to_string() |> normalize_header_key()
  end

  defp normalize_header_key(key) when is_binary(key) do
    key |> String.downcase() |> String.replace("_", "-")
  end

  @doc "Build a Req struct preconfigured for the JSON API."
  @spec build(Config.t()) :: Req.Request.t()
  def build(%Config{} = config) do
    base_opts = [
      base_url: config.api_url,
      headers: headers(config, :api),
      receive_timeout: 30_000,
      retry: false
    ]

    Req.new(Keyword.merge(base_opts, safe_req_options(config.req_options)))
  end

  @doc """
  Build a Req struct preconfigured for the Repository API.

  Differs from `build/1`: `:base_url` is `config.repo_url`, headers
  use repo-scoped auth, response bodies are NOT decoded
  (`decode_body: false`), and the timeout is longer (60s) since
  repository payloads can be larger.
  """
  @spec build_repository(Config.t()) :: Req.Request.t()
  def build_repository(%Config{} = config) do
    base_opts = [
      base_url: config.repo_url,
      headers: headers(config, :repository),
      receive_timeout: 60_000,
      decode_body: false,
      retry: false
    ]

    Req.new(Keyword.merge(base_opts, safe_req_options(config.req_options)))
  end

  @doc """
  Build a path from URL segments.

  Each segment is URL-encoded using `URI.char_unreserved?/1` (RFC 3986
  strict path-segment encoding). `nil` segments are dropped; nested
  lists are flattened.

      iex> HexApi.Client.path(["packages", "jason"])
      "/packages/jason"

      iex> HexApi.Client.path(["packages", "user@example.com"])
      "/packages/user%40example.com"
  """
  @spec path([term()]) :: String.t()
  def path(segments) when is_list(segments) do
    encoded =
      segments
      |> List.flatten()
      |> Enum.reject(&is_nil/1)
      |> Enum.map_join("/", &encode_segment/1)

    "/" <> encoded
  end

  defp encode_segment(seg), do: seg |> to_string() |> URI.encode(&URI.char_unreserved?/1)

  @doc """
  Issue a request and normalize the response into
  `{:ok, body, response} | {:error, %Error{}}`.

  `body` is whatever Req decoded (a map for JSON responses).
  `response` is the full `Req.Response` for callers that need
  headers / status / etc.
  """
  @spec request(Req.Request.t(), atom(), String.t(), keyword()) ::
          {:ok, term() | :not_modified, Req.Response.t()} | {:error, Error.t()}
  def request(req, method, path, opts \\ []) do
    full_opts = Keyword.merge([method: method, url: path], opts)

    case Req.request(req, full_opts) do
      {:ok, %Req.Response{status: 304} = resp} ->
        {:ok, :not_modified, resp}

      {:ok, %Req.Response{status: status} = resp} when status in 200..299 ->
        {:ok, resp.body, resp}

      {:ok, %Req.Response{} = resp} ->
        {:error, error_from_response(resp, full_opts)}

      {:error, exception} ->
        {:error,
         Error.new(:network_error, Exception.message(exception), %{
           exception: exception,
           url: opts[:url] || path
         })}
    end
  end

  @doc "Convenience wrappers."
  def get(req, path, opts \\ []), do: request(req, :get, path, opts)
  def post(req, path, opts \\ []), do: request(req, :post, path, opts)
  def put(req, path, opts \\ []), do: request(req, :put, path, opts)
  def patch(req, path, opts \\ []), do: request(req, :patch, path, opts)
  def delete(req, path, opts \\ []), do: request(req, :delete, path, opts)

  @doc false
  @spec headers(Config.t(), :api | :repository) :: [{String.t(), String.t()}]
  def headers(%Config{} = config, scope) do
    [
      {"accept", "application/json"},
      {"user-agent", config.user_agent}
    ]
    |> add_auth(config, scope)
    |> add_otp(config)
  end

  defp add_auth(headers, %Config{access_token: t}, :api) when is_binary(t) and t != "" do
    [{"authorization", "Bearer " <> t} | headers]
  end

  defp add_auth(headers, %Config{api_key: k}, :api) when is_binary(k) and k != "" do
    [{"authorization", k} | headers]
  end

  defp add_auth(headers, %Config{basic_auth: {u, p}}, :api)
       when is_binary(u) and is_binary(p) do
    [{"authorization", "Basic " <> Base.encode64("#{u}:#{p}")} | headers]
  end

  defp add_auth(headers, %Config{repo_key: k}, :repository) when is_binary(k) and k != "" do
    [{"authorization", k} | headers]
  end

  # No api_key fallback for the Repository API: requests to repo.hex.pm
  # (or whatever `:repo_url` points at) are anonymous unless the caller
  # explicitly sets `:repo_key`. This is defense in depth — if the
  # caller's `:repo_url` is wrong or attacker-controlled, the JSON API
  # token does NOT leak to that host.
  defp add_auth(headers, _, _), do: headers

  defp add_otp(headers, %Config{otp: code}) when is_binary(code) and code != "" do
    [{"x-hex-otp", code} | headers]
  end

  defp add_otp(headers, _), do: headers

  defp error_from_response(%Req.Response{} = resp, req_opts) do
    type = error_type(resp)
    url = build_url(req_opts)

    Error.new(type, message_from(resp.body, resp.status), %{
      status: resp.status,
      url: url,
      body: resp.body,
      headers: resp.headers
    })
  end

  defp error_type(%Req.Response{status: 401, headers: headers}) do
    case otp_state(headers) do
      :totp_required -> :otp_required
      :invalid_totp -> :invalid_totp
      :none -> :unauthorized
    end
  end

  defp error_type(%Req.Response{status: 404}), do: :not_found
  defp error_type(%Req.Response{status: 403}), do: :forbidden
  defp error_type(%Req.Response{status: 422}), do: :validation_error
  defp error_type(%Req.Response{status: 429}), do: :rate_limited
  defp error_type(%Req.Response{status: s}) when s >= 500, do: :server_error
  defp error_type(%Req.Response{}), do: :unknown_error

  defp otp_state(headers) do
    challenges = www_authenticate(headers)

    cond do
      Enum.any?(challenges, &String.contains?(&1, "totp_required")) -> :totp_required
      Enum.any?(challenges, &String.contains?(&1, "invalid_totp")) -> :invalid_totp
      Enum.any?(challenges, &String.contains?(&1, "Hex-OTP")) -> :totp_required
      true -> :none
    end
  end

  defp www_authenticate(headers) when is_map(headers) do
    case Map.get(headers, "www-authenticate") do
      nil -> []
      values when is_list(values) -> Enum.map(values, &to_string/1)
      v when is_binary(v) -> [v]
    end
  end

  defp www_authenticate(headers) when is_list(headers) do
    headers
    |> Enum.filter(fn {k, _v} -> String.downcase(to_string(k)) == "www-authenticate" end)
    |> Enum.map(fn {_k, v} -> to_string(v) end)
  end

  defp www_authenticate(_), do: []

  defp build_url(req_opts) do
    case req_opts[:url] do
      url when is_binary(url) -> url
      _ -> nil
    end
  end

  defp message_from(%{"message" => m}, _status) when is_binary(m), do: m

  defp message_from(%{"errors" => errors}, status) when is_map(errors) do
    flat =
      errors
      |> Enum.map(fn {k, v} -> "#{k}: #{format_error_value(v)}" end)
      |> Enum.join("; ")

    if flat == "", do: "HTTP #{status}", else: flat
  end

  defp message_from(%{"error" => e}, _status) when is_binary(e), do: e

  defp message_from(%{"error_description" => d}, _status) when is_binary(d), do: d

  defp message_from(_, status), do: "HTTP #{status}"

  # Recursively format error-body values so a 422 response like
  # `%{"errors" => %{"field" => [%{"code" => "bad"}]}}` formats
  # cleanly instead of raising `Protocol.UndefinedError` when
  # `Enum.join/2` calls `to_string/1` on the inner map.
  defp format_error_value(v) when is_binary(v), do: v
  defp format_error_value(v) when is_atom(v), do: Atom.to_string(v)
  defp format_error_value(v) when is_integer(v) or is_float(v), do: to_string(v)

  defp format_error_value(v) when is_list(v) do
    v |> Enum.map(&format_error_value/1) |> Enum.join(", ")
  rescue
    _ -> inspect(v)
  end

  defp format_error_value(v) when is_map(v) and not is_struct(v) do
    v
    |> Enum.map(fn {k, val} -> "#{format_error_value(k)}: #{format_error_value(val)}" end)
    |> Enum.join(", ")
  rescue
    _ -> inspect(v)
  end

  defp format_error_value(v), do: inspect(v)
end
