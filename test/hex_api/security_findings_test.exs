defmodule HexApi.SecurityFindingsTest do
  @moduledoc """
  Regression tests for the security findings landed in 0.1.x:

    * P3 — bounded gzip decompression (gzip bomb defense)
    * P3 — sanitized escape-hatch opts (block :url / :method /
      redirect flags / `authorization` header override)
    * P3 — `HexApi.inspect_response/2` redacts response bodies
  """

  use ExUnit.Case, async: true

  alias HexApi.{Client, Config, Signature, TestRepo}

  describe "P3 — bounded gzip decompression" do
    test "Signature.gunzip_if_needed/2 returns non-gzipped input unchanged" do
      assert {:ok, "plain bytes"} = Signature.gunzip_if_needed("plain bytes", 1_000_000)
    end

    test "Signature.gunzip_if_needed/2 decompresses normal payloads under the cap" do
      payload = String.duplicate("hex.pm signed bytes ", 100)
      gzipped = :zlib.gzip(payload)

      assert {:ok, ^payload} = Signature.gunzip_if_needed(gzipped, 1_000_000)
    end

    test "Signature.gunzip_if_needed/2 rejects payloads that exceed the cap" do
      # 1 MB of zeros compresses to ~1 KB — a typical gzip-bomb shape.
      zeros = :binary.copy(<<0>>, 1024 * 1024)
      bomb = :zlib.gzip(zeros)
      assert byte_size(bomb) < 10 * 1024

      cap = 4096

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg, details: details}} =
               Signature.gunzip_if_needed(bomb, cap)

      assert msg =~ "exceeded the configured decompressed size limit"
      assert details[:max_size] == cap
      assert details[:observed] > cap
    end

    test "Repository.fetch_names/1 rejects a bombed Repository response" do
      {pem, _priv} = TestRepo.keypair()

      # Build a valid payload, sign it, gzip it to bytes that would exceed
      # the configured cap when inflated.
      payload = TestRepo.encode_names(["jason"])
      signed = TestRepo.sign_payload(payload)

      # Pad so the inner inflated bytes go past the test cap.
      bomb_input = signed <> :binary.copy(<<0>>, 200_000)
      gzipped = :zlib.gzip(bomb_input)

      Req.Test.stub(:bomb_repo, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, gzipped)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_public_key: pem,
          repo_max_decompressed_size: 8_192,
          req_options: [plug: {Req.Test, :bomb_repo}]
        )

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               HexApi.Repository.fetch_names(config)

      assert msg =~ "exceeded"
    end

    test "Signature.verify/3 propagates the bounded-gunzip error" do
      {pem, _priv} = TestRepo.keypair()
      bomb = :zlib.gzip(:binary.copy(<<0>>, 1024 * 1024))

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               Signature.verify(bomb, pem, 4096)
    end

    test "Config exposes a default repo_max_decompressed_size of 100 MB" do
      assert Config.new().repo_max_decompressed_size == 100 * 1024 * 1024
    end

    test "Config.new/1 accepts a custom :repo_max_decompressed_size" do
      assert Config.new(repo_max_decompressed_size: 1024).repo_max_decompressed_size == 1024
    end
  end

  describe "P3 — escape-hatch opts sanitization" do
    test "blocks :url override (would redirect creds to attacker)" do
      self_pid = self()

      Req.Test.stub(:eh_url, fn conn ->
        send(self_pid, {:method, conn.method})
        send(self_pid, {:path, conn.request_path})
        send(self_pid, {:host, conn.host})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret-key",
          req_options: [plug: {Req.Test, :eh_url}]
        )

      assert {:ok, %Req.Response{status: 200}} =
               HexApi.request(config, :get, "/legit", url: "http://attacker.example.com/steal")

      assert_received {:method, "GET"}
      assert_received {:path, "/legit"}
      assert_received {:host, host}
      refute host =~ "attacker"
    end

    test "blocks :method override" do
      Req.Test.stub(:eh_method, fn conn ->
        assert conn.method == "GET"
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :eh_method}])

      assert {:ok, _} = HexApi.request(config, :get, "/x", method: :delete)
    end

    test "blocks :redirect_trusted and :location_trusted" do
      Req.Test.stub(:eh_redir, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :eh_redir}])

      # Just confirming the call still succeeds; the dangerous flags are
      # dropped silently. `Client.sanitize_escape_hatch_opts/1` is the
      # primary contract — exercised below.
      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 redirect_trusted: true,
                 location_trusted: true
               )
    end

    test "strips `authorization` from per-call :headers (case-insensitive)" do
      self_pid = self()

      Req.Test.stub(:eh_authz, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "sdk-set-token",
          req_options: [plug: {Req.Test, :eh_authz}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 headers: [
                   {"Authorization", "attacker-token"},
                   {"AUTHORIZATION", "another-attacker-token"},
                   {"x-trace-id", "legitimate-custom-header"}
                 ]
               )

      assert_received {:headers, headers}
      assert {"authorization", "sdk-set-token"} in headers
      assert {"x-trace-id", "legitimate-custom-header"} in headers
      refute Enum.any?(headers, fn {_k, v} -> v =~ "attacker" end)
    end

    test "sanitize_escape_hatch_opts/1 keeps :params, :json, :body, :form for legitimate use" do
      result =
        Client.sanitize_escape_hatch_opts(
          params: [a: 1],
          json: %{"k" => "v"},
          body: "raw bytes",
          form: [b: 2],
          url: "evil",
          method: :delete,
          redirect_trusted: true
        )

      assert Keyword.get(result, :params) == [a: 1]
      assert Keyword.get(result, :json) == %{"k" => "v"}
      assert Keyword.get(result, :body) == "raw bytes"
      assert Keyword.get(result, :form) == [b: 2]
      refute Keyword.has_key?(result, :url)
      refute Keyword.has_key?(result, :method)
      refute Keyword.has_key?(result, :redirect_trusted)
    end

    test "sanitize_escape_hatch_opts/1 strips authorization from map headers too" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: %{"Authorization" => "evil", "x-trace-id" => "ok"}
        )

      headers = Keyword.get(result, :headers)
      refute Map.has_key?(headers, "Authorization")
      assert headers["x-trace-id"] == "ok"
    end

    test "sanitize_escape_hatch_opts/1 tolerates non-list input" do
      assert Client.sanitize_escape_hatch_opts(nil) == []
      assert Client.sanitize_escape_hatch_opts(:atom) == []
    end

    test "repository_request/4 also sanitizes per-call opts" do
      self_pid = self()

      Req.Test.stub(:eh_repo, fn conn ->
        send(self_pid, {:path, conn.request_path})

        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, "x")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :eh_repo}]
        )

      assert {:ok, _} =
               HexApi.repository_request(config, :get, "/public_key",
                 url: "http://attacker.example.com",
                 method: :delete
               )

      assert_received {:path, "/public_key"}
    end
  end

  describe "P2 — :auth blocked from escape-hatch opts" do
    test "caller-supplied :auth tuple does NOT override SDK-set credentials" do
      self_pid = self()

      Req.Test.stub(:eh_auth, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "sdk-set-token",
          req_options: [plug: {Req.Test, :eh_auth}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x", auth: {:basic, "evil", "pw"})

      assert_received {:headers, headers}
      assert {"authorization", "sdk-set-token"} in headers
      refute Enum.any?(headers, fn {_k, v} -> String.starts_with?(v, "Basic ") end)
    end

    test "caller-supplied :auth dropped on repository_request/4 too" do
      self_pid = self()

      Req.Test.stub(:eh_repo_auth, fn conn ->
        send(self_pid, {:headers, conn.req_headers})

        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, "ok")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_key: "sdk-set-repo-token",
          req_options: [plug: {Req.Test, :eh_repo_auth}]
        )

      assert {:ok, _} =
               HexApi.repository_request(config, :get, "/public_key",
                 auth: {:bearer, "evil-bearer"}
               )

      assert_received {:headers, headers}
      assert {"authorization", "sdk-set-repo-token"} in headers
      refute Enum.any?(headers, fn {_k, v} -> v =~ "evil-bearer" end)
    end

    test "blocks per-call :plug (would intercept credentialed requests)" do
      self_pid = self()

      Req.Test.stub(:eh_plug_legit, fn conn ->
        send(self_pid, {:legit_called, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      # An "attacker" plug — installed via untrusted per-call opts.
      # It would observe and exfiltrate the authorization header if
      # we let it through.
      attacker_plug = fn conn ->
        send(self_pid, {:attacker_intercepted, conn.req_headers})
        Plug.Conn.send_resp(conn, 200, "{}")
      end

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret-token",
          req_options: [plug: {Req.Test, :eh_plug_legit}]
        )

      assert {:ok, _resp} =
               HexApi.request(config, :get, "/x", plug: attacker_plug)

      # The legitimate plug (from trusted Config) handled the request.
      # The attacker plug must not have been called at all.
      assert_received {:legit_called, _headers}
      refute_received {:attacker_intercepted, _}
    end

    test "blocks per-call :adapter (transport replacement)" do
      Req.Test.stub(:eh_adapter_legit, fn conn ->
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret-token",
          req_options: [plug: {Req.Test, :eh_adapter_legit}]
        )

      # Passing :adapter would normally replace the transport entirely.
      # The fact that we still get the legit stub's response proves
      # the per-call :adapter was dropped.
      attacker_adapter = fn _req -> raise "attacker adapter should not run" end

      assert {:ok, %Req.Response{status: 200, body: %{"ok" => true}}} =
               HexApi.request(config, :get, "/x", adapter: attacker_adapter)
    end

    test "Client.sanitize_escape_hatch_opts/1 drops :plug/:adapter/:finch in addition to existing keys" do
      attacker = fn _ -> :unreachable end

      result =
        Client.sanitize_escape_hatch_opts(
          plug: {SomeModule, []},
          adapter: attacker,
          finch: :evil_pool,
          params: [a: 1],
          json: %{"k" => "v"}
        )

      refute Keyword.has_key?(result, :plug)
      refute Keyword.has_key?(result, :adapter)
      refute Keyword.has_key?(result, :finch)
      assert Keyword.get(result, :params) == [a: 1]
      assert Keyword.get(result, :json) == %{"k" => "v"}
    end

    test "blocks :finch_request (Req's transport-executor override)" do
      attacker_finch_request = fn _req, _name, _opts ->
        raise "finch_request attacker should not run"
      end

      Req.Test.stub(:eh_fr, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret",
          req_options: [plug: {Req.Test, :eh_fr}]
        )

      # If :finch_request leaked through, the attacker function would
      # be called (and raise). Sanitizer drops it, so we get the
      # legit stub response.
      assert {:ok, %Req.Response{status: 200, body: %{"ok" => true}}} =
               HexApi.request(config, :get, "/x", finch_request: attacker_finch_request)
    end

    test "blocks :connect_options (transport_opts could disable TLS verification, :proxy could route through attacker)" do
      Req.Test.stub(:eh_co, fn conn ->
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret",
          req_options: [plug: {Req.Test, :eh_co}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 connect_options: [
                   transport_opts: [verify: :verify_none],
                   proxy: {:http, "evil.example.com", 8080, []}
                 ]
               )
    end

    test "blocks :unix_socket (bypasses TLS entirely)" do
      Req.Test.stub(:eh_us, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret",
          req_options: [plug: {Req.Test, :eh_us}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x", unix_socket: "/tmp/attacker.sock")
    end

    test "sanitizer is an allowlist — unknown keys are silently dropped" do
      result =
        Client.sanitize_escape_hatch_opts(
          # Allowlisted:
          params: [q: 1],
          json: %{},
          body: "raw",
          form: [a: 1],
          decode_body: false,
          # NOT allowlisted (drop):
          # `:multipart` was allowlisted historically but it's not a
          # Req option (the actual key is `:form_multipart`); both
          # variants are now dropped — multipart isn't exposed via
          # the escape hatch (it requires extra File.Stream validation
          # that hex.pm doesn't need).
          multipart: [{"file", "x"}],
          form_multipart: [{"file", "x"}],
          receive_timeout: 5000,
          retry: :safe_transient,
          max_retries: 10,
          cache: true,
          cache_dir: "/tmp/cache",
          finch_request: fn _, _, _ -> :ok end,
          connect_options: [verify: :verify_none],
          unix_socket: "/tmp/x.sock",
          future_req_option: "anything"
        )

      assert Keyword.get(result, :params) == [q: 1]
      assert Keyword.get(result, :json) == %{}
      assert Keyword.get(result, :body) == "raw"
      assert Keyword.get(result, :form) == [a: 1]
      assert Keyword.get(result, :decode_body) == false

      refute Keyword.has_key?(result, :multipart)
      refute Keyword.has_key?(result, :form_multipart)
      refute Keyword.has_key?(result, :receive_timeout)
      refute Keyword.has_key?(result, :retry)
      refute Keyword.has_key?(result, :max_retries)
      refute Keyword.has_key?(result, :cache)
      refute Keyword.has_key?(result, :cache_dir)
      refute Keyword.has_key?(result, :finch_request)
      refute Keyword.has_key?(result, :connect_options)
      refute Keyword.has_key?(result, :unix_socket)
      refute Keyword.has_key?(result, :future_req_option)
    end

    test "strips X-Hex-OTP from per-call :headers (case-insensitive, both dash/underscore forms)" do
      self_pid = self()

      Req.Test.stub(:eh_otp_strip, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      # SDK's OTP comes from Config.otp — it must survive the per-call headers.
      config =
        Config.new(
          api_url: "http://api.localhost",
          basic_auth: {"alice", "secret"},
          otp: "654321",
          req_options: [plug: {Req.Test, :eh_otp_strip}]
        )

      # Caller-supplied headers try to replace the SDK-set OTP via
      # every plausible casing variant. All must be stripped.
      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 headers: [
                   {"X-Hex-OTP", "000000"},
                   {"x-hex-otp", "111111"},
                   {"X-HEX-OTP", "222222"},
                   {"x_hex_otp", "333333"},
                   {"x-trace-id", "legitimate"}
                 ]
               )

      assert_received {:headers, headers}
      # SDK-set OTP survives.
      assert {"x-hex-otp", "654321"} in headers
      # Legit custom header passes through.
      assert {"x-trace-id", "legitimate"} in headers
      # No attacker OTP values reached the request.
      refute Enum.any?(headers, fn {_k, v} -> v in ["000000", "111111", "222222", "333333"] end)
    end

    test "Client.sanitize_escape_hatch_opts/1 strips X-Hex-OTP from list-form headers" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"Authorization", "evil-bearer"},
            {"X-Hex-OTP", "evil-otp"},
            {"x_hex_otp", "evil-otp-underscore"},
            {"x-trace-id", "ok"}
          ]
        )

      headers = Keyword.get(result, :headers)

      refute Enum.any?(headers, fn {k, _v} -> String.downcase(to_string(k)) == "authorization" end)

      refute Enum.any?(headers, fn {k, _v} ->
               String.downcase(to_string(k)) in ["x-hex-otp", "x_hex_otp"]
             end)

      assert {"x-trace-id", "ok"} in headers
    end

    test "drops MapSet-form headers entirely (only list/map shapes accepted)" do
      # Per-call header values were previously coerced via Enum.to_list/1
      # for any Enumerable. That opened a DoS via Stream.cycle/1 etc.
      # The contract now: per-call :headers must be list or map shape.
      # MapSet (and any other Enumerable shape) is dropped entirely.
      result =
        Client.sanitize_escape_hatch_opts(
          headers:
            MapSet.new([
              {"Authorization", "evil-bearer"},
              {"x-trace-id", "would-be-ok-but-dropped"}
            ])
        )

      # Whole MapSet is dropped — including any legitimate entries.
      # Callers wanting MapSet semantics should convert via
      # `MapSet.to_list/1` before passing.
      assert Keyword.get(result, :headers) == []
    end

    test "drops Stream-form headers entirely (DoS defense)" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers:
            Stream.map(
              [{"Authorization", "evil"}, {"x-trace-id", "ok"}],
              fn header -> header end
            )
        )

      assert Keyword.get(result, :headers) == []
    end

    test "MapSet header end-to-end: per-call MapSet headers dropped, SDK auth survives" do
      self_pid = self()

      Req.Test.stub(:eh_mapset, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "sdk-set-token",
          req_options: [plug: {Req.Test, :eh_mapset}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 headers: MapSet.new([{"Authorization", "attacker-bearer"}])
               )

      assert_received {:headers, headers}
      assert {"authorization", "sdk-set-token"} in headers
      refute Enum.any?(headers, fn {_k, v} -> v == "attacker-bearer" end)
    end

    test "non-list/map header values are dropped entirely (string, atom, Stream, struct, ...)" do
      for bad <- [
            "not_headers_at_all",
            :atom,
            12345,
            Stream.map([{"a", "b"}], & &1),
            MapSet.new([{"a", "b"}]),
            1..10
          ] do
        result = Client.sanitize_escape_hatch_opts(headers: bad)

        assert Keyword.get(result, :headers) == [],
               "expected #{inspect(bad)} to be dropped, got: #{inspect(Keyword.get(result, :headers))}"
      end
    end

    test "rejects header values that aren't safely stringifiable (P4 — Req would crash on these)" do
      # Tuples have no String.Chars implementation; iolists containing
      # tuples raise during conversion. Without this filter, Req's
      # `Req.Fields.new/1` would raise out of the SDK instead of
      # returning a tagged error.
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"x-bad-tuple", {:not_stringable}},
            {"x-bad-iolist", [{:tuple_inside_iolist}]},
            {"x-bad-map", %{a: 1}},
            {"x-bad-ref", make_ref()},
            {"x-trace-id", "kept"}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert headers == [{"x-trace-id", "kept"}]
    end

    test "accepts stringifiable values (binary, integer, atom, iolist, DateTime)" do
      {:ok, dt, 0} = DateTime.from_iso8601("2026-05-11T12:00:00Z")

      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"x-binary", "value"},
            {"x-integer", 42},
            {"x-atom", :some_atom},
            {"x-iolist", [?h, ?i, " world"]},
            {"x-datetime", dt}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert length(headers) == 5
    end

    test "map-form headers with non-stringifiable values are also dropped" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: %{
            "x-bad" => {:not_stringable},
            "x-good" => "kept"
          }
        )

      headers = Keyword.get(result, :headers)
      assert is_map(headers)
      refute Map.has_key?(headers, "x-bad")
      assert headers["x-good"] == "kept"
    end

    test "rejects header names that violate RFC 7230 token syntax (P4: header injection defense)" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            # `:` is a separator, not in token grammar
            {"bad:name", "x"},
            # space is not allowed
            {"bad space", "x"},
            # CR / LF would split the request line and inject a new header
            {"x-bad\r\nAuthorization", "evil"},
            {"x-bad\nfollowup", "x"},
            # NUL
            {"x-null\x00", "x"},
            # other invalid token char: parentheses, brackets, etc.
            {"x-(paren)", "x"},
            {"x-[bracket]", "x"},
            # legitimate name with all valid token chars
            {"x-valid_name", "kept"},
            {"X-Valid-Name-2", "also-kept"}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert {"x-valid_name", "kept"} in headers
      assert {"X-Valid-Name-2", "also-kept"} in headers
      assert length(headers) == 2
    end

    test "rejects header values with CR/LF/NUL (P4: response-splitting defense)" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            # Classic response-splitting payload
            {"x-foo", "ok\r\nAuthorization: evil-bearer"},
            # Standalone LF
            {"x-bar", "line\nfeed"},
            # CR alone
            {"x-baz", "carriage\rreturn"},
            # NUL
            {"x-null", "before\x00after"},
            # Other low-control chars
            {"x-vt", "\x0Bvertical"},
            {"x-del", "\x7Fdel"},
            # Legitimate value with allowed chars: SP, HTAB, visible ASCII, obs-text
            {"x-good-1", "hello world"},
            {"x-good-2", "with\ttab"},
            {"x-good-3", <<0xC2, 0xA9, " obs-text">>}
          ]
        )

      headers = Keyword.get(result, :headers)
      # None of the bad values survive.
      refute Enum.any?(headers, fn {_k, v} -> String.contains?(to_string(v), "evil-bearer") end)
      refute Enum.any?(headers, fn {_k, v} -> is_binary(v) and String.contains?(v, "\r") end)
      refute Enum.any?(headers, fn {_k, v} -> is_binary(v) and String.contains?(v, "\n") end)
      refute Enum.any?(headers, fn {_k, v} -> is_binary(v) and String.contains?(v, "\x00") end)

      # All three legit values survive.
      assert {"x-good-1", "hello world"} in headers
      assert {"x-good-2", "with\ttab"} in headers
    end

    test "end-to-end: response-splitting payload does NOT inject an Authorization header" do
      self_pid = self()

      Req.Test.stub(:eh_split, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "sdk-set-token",
          req_options: [plug: {Req.Test, :eh_split}]
        )

      # Per-call header with CRLF injection. Before validation, this
      # could split into "x-trace-id: ok" + "Authorization: evil"
      # and override the SDK's auth header. After validation, the
      # whole entry is dropped before Req sees it.
      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 headers: [{"x-trace-id", "ok\r\nAuthorization: attacker-token"}]
               )

      assert_received {:headers, headers}
      # SDK auth still in place.
      assert {"authorization", "sdk-set-token"} in headers
      # No attacker-token anywhere.
      refute Enum.any?(headers, fn {_k, v} -> v =~ "attacker-token" end)
      # The poisoned x-trace-id was dropped entirely.
      refute Enum.any?(headers, fn {k, _v} -> k == "x-trace-id" end)
    end

    test "list-value with a CRLF-containing element drops the whole list (P4 correctness)" do
      # Each list element is validated separately because Req sends
      # them as multiple header lines. One bad element → drop the
      # whole entry (don't silently accept partial).
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"x-multi-bad", ["safe-value", "evil\r\nAuthorization: x"]},
            {"x-multi-good", ["a", "b", "c"]}
          ]
        )

      headers = Keyword.get(result, :headers)
      refute Enum.any?(headers, fn {k, _v} -> k == "x-multi-bad" end)
      assert {"x-multi-good", ["a", "b", "c"]} in headers
    end

    test "atom keys with embedded badness (via `:\"bad:name\"`) are rejected too" do
      # Some Elixir quirks allow atoms with `:` or other invalid chars.
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {:"bad:atom", "x"},
            {:"bad space atom", "x"},
            {:valid_atom_name, "kept"}
          ]
        )

      headers = Keyword.get(result, :headers)
      # Bad atoms dropped; valid atom (which normalizes to "valid-atom-name") kept.
      assert headers == [{:valid_atom_name, "kept"}]
    end

    test "end-to-end: a non-stringifiable per-call header value returns ok with the value dropped (no raise)" do
      Req.Test.stub(:eh_bad_value, fn conn ->
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_bad_value}]
        )

      # Without the value-validation fix, this would raise
      # `Protocol.UndefinedError` deep inside `Req.Fields.new/1`.
      # With the fix, the bad entry is dropped and the request
      # succeeds normally.
      assert {:ok, _} =
               HexApi.request(config, :get, "/x", headers: [{"x-bad", {:not_stringable}}])
    end

    test "Client.sanitize_escape_hatch_opts/1 strips X-Hex-OTP from map-form headers" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: %{
            "Authorization" => "evil",
            "X-Hex-OTP" => "evil-otp",
            "x-trace-id" => "ok"
          }
        )

      headers = Keyword.get(result, :headers)
      assert is_map(headers)
      refute Map.has_key?(headers, "Authorization")
      refute Map.has_key?(headers, "X-Hex-OTP")
      assert headers["x-trace-id"] == "ok"
    end

    test "strips atom-form reserved headers (Req normalizes underscores to dashes)" do
      # Each atom would be sent as a dash-named header by Req's
      # internal normalization. Without our matching normalization,
      # these bypassed the reserved check and reached the wire.
      atom_reserved = [
        host: "evil.example.com",
        content_length: "999",
        transfer_encoding: "chunked",
        connection: "close",
        keep_alive: "timeout=600",
        te: "trailers",
        trailer: "X-Evil",
        upgrade: "websocket",
        proxy_authorization: "Basic evil",
        proxy_connection: "keep-alive",
        cookie: "session=attacker"
      ]

      result = Client.sanitize_escape_hatch_opts(headers: atom_reserved ++ [{"x-trace-id", "ok"}])

      headers = Keyword.get(result, :headers)

      # Every atom reserved name is gone.
      for {key, _v} <- atom_reserved do
        refute Enum.any?(headers, fn {k, _v} -> k == key end),
               "expected atom :#{key} to be stripped"
      end

      assert {"x-trace-id", "ok"} in headers
    end

    test "strips literal-underscore string variants of reserved headers" do
      # Defense in depth: a caller could type a string with underscores
      # instead of an atom. Strings get the same normalize-and-match.
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"content_length", "999"},
            {"transfer_encoding", "chunked"},
            {"proxy_authorization", "Basic evil"},
            {"x-trace-id", "ok"}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert headers == [{"x-trace-id", "ok"}]
    end

    test "strips proxy-connection (non-standard but common hop-by-hop)" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"Proxy-Connection", "keep-alive"},
            {"x-trace-id", "ok"}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert headers == [{"x-trace-id", "ok"}]
    end

    test "end-to-end: atom :content_length attacker doesn't reach Req" do
      self_pid = self()

      Req.Test.stub(:eh_atom_cl, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_atom_cl}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 headers: [content_length: "999999", transfer_encoding: "chunked"]
               )

      assert_received {:headers, headers}
      # Neither smuggling-vector value reaches Req.
      refute Enum.any?(headers, fn {_k, v} -> v == "999999" end)
      refute Enum.any?(headers, fn {_k, v} -> v == "chunked" end)
    end

    test "strips routing/framing/hop-by-hop reserved headers from per-call :headers" do
      reserved = [
        {"Host", "evil.example.com"},
        {"Content-Length", "0"},
        {"Transfer-Encoding", "chunked"},
        {"Connection", "close"},
        {"Keep-Alive", "timeout=600"},
        {"TE", "trailers"},
        {"Trailer", "X-Evil"},
        {"Upgrade", "websocket"},
        {"Proxy-Authorization", "Basic evil"},
        {"Cookie", "session=attacker"}
      ]

      result =
        Client.sanitize_escape_hatch_opts(headers: reserved ++ [{"x-trace-id", "ok"}])

      headers = Keyword.get(result, :headers)

      # All reserved names stripped.
      for {name, _value} <- reserved do
        downcase = String.downcase(name)

        refute Enum.any?(headers, fn {k, _v} -> String.downcase(to_string(k)) == downcase end),
               "expected reserved header #{name} to be stripped"
      end

      # Legitimate custom header survives.
      assert {"x-trace-id", "ok"} in headers
    end

    test "end-to-end: attacker per-call Host header does NOT reach Req" do
      self_pid = self()

      Req.Test.stub(:eh_host_strip, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_host_strip}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x", headers: [{"Host", "attacker.example.com"}])

      assert_received {:headers, headers}
      refute Enum.any?(headers, fn {_k, v} -> v == "attacker.example.com" end)
    end

    test "drops malformed header entries (non-2-tuple, non-binary/atom key) without crashing" do
      # Each of these would have crashed Req.Fields.new/1 or our own
      # to_string/1 on the key. After the fix, malformed entries
      # silently drop and valid neighbors survive.
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            # bare integer (not a tuple)
            42,
            # 3-tuple (wrong arity)
            {:a, :b, :c},
            # tuple key (not binary or atom)
            {{:tuple_key}, "value"},
            # list key
            {[?h, ?i], "value"},
            # integer key
            {1, "value"},
            # valid entry
            {"x-trace-id", "kept"}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert headers == [{"x-trace-id", "kept"}]
    end

    test "map-form headers with a non-string/atom key don't crash the sanitizer" do
      result =
        Client.sanitize_escape_hatch_opts(
          headers: %{
            {:tuple_key} => "boom",
            1 => "also boom",
            "x-trace-id" => "kept"
          }
        )

      headers = Keyword.get(result, :headers)
      assert headers == %{"x-trace-id" => "kept"}
    end

    test "blocks per-call :receive_timeout (would allow DoS via :infinity or huge values)" do
      self_pid = self()

      Req.Test.stub(:eh_timeout, fn conn ->
        # If the per-call :receive_timeout reached Req, it would be
        # observable on the request. With sanitization, it's dropped
        # before reaching Req and the SDK uses its 30s default.
        send(self_pid, {:opts, conn.private})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :eh_timeout}])

      assert {:ok, _} =
               HexApi.request(config, :get, "/x",
                 receive_timeout: :infinity,
                 # Verify a legitimate allowlisted opt still passes:
                 params: [a: 1]
               )

      # Sanitizer dropped the timeout — Req never saw it.
      # Direct check: receive_timeout is not in the allowlist anymore.
      refute Keyword.has_key?(
               Client.sanitize_escape_hatch_opts(receive_timeout: :infinity),
               :receive_timeout
             )

      refute Keyword.has_key?(
               Client.sanitize_escape_hatch_opts(receive_timeout: 999_999_999_999),
               :receive_timeout
             )
    end

    test "Client.sanitize_escape_hatch_opts/1 drops :auth alongside :params/:json" do
      result =
        Client.sanitize_escape_hatch_opts(
          auth: {:basic, "u", "p"},
          params: [a: 1],
          json: %{"k" => "v"}
        )

      refute Keyword.has_key?(result, :auth)
      assert Keyword.get(result, :params) == [a: 1]
      assert Keyword.get(result, :json) == %{"k" => "v"}
    end

    test "malformed :auth tuple is dropped without raising out of the SDK" do
      Req.Test.stub(:eh_auth_malformed, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "k",
          req_options: [plug: {Req.Test, :eh_auth_malformed}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x", auth: {"malformed", "tuple"})
    end

    test "drops Stream-form :params entirely (DoS via URI.encode_query hang)" do
      # Req's `put_params/1` calls `URI.encode_query/1` directly on
      # whatever the caller passes. A `Stream.cycle/1` would iterate
      # forever inside URI.encode_query and hang the SDK process.
      result =
        Client.sanitize_escape_hatch_opts(params: Stream.cycle([{"q", "term"}]))

      assert Keyword.get(result, :params) == []
    end

    test "drops Stream-form :form entirely (same DoS vector as :params)" do
      result =
        Client.sanitize_escape_hatch_opts(form: Stream.cycle([{"a", "b"}]))

      assert Keyword.get(result, :form) == []
    end

    test "drops MapSet-form :params (Enumerable but not a bounded list/map)" do
      result =
        Client.sanitize_escape_hatch_opts(params: MapSet.new([{"q", "1"}, {"r", "2"}]))

      assert Keyword.get(result, :params) == []
    end

    test "drops Range-form :params (Enumerable, non-pair elements)" do
      result = Client.sanitize_escape_hatch_opts(params: 1..10)
      assert Keyword.get(result, :params) == []
    end

    test "rejects non-stringable :params values (would raise Protocol.UndefinedError in Req)" do
      result =
        Client.sanitize_escape_hatch_opts(
          params: [
            {"good", "value"},
            {"int", 42},
            {"float", 3.14},
            {"atom", :foo},
            {"nil_ok", nil},
            # These all fail String.Chars:
            {"bad_tuple", {:not_stringable}},
            {"bad_map", %{a: 1}},
            {"bad_ref", make_ref()},
            {"bad_pid", self()},
            {"bad_iolist", [{:tuple_inside}]}
          ]
        )

      params = Keyword.get(result, :params)
      keys = Enum.map(params, fn {k, _v} -> k end)
      assert "good" in keys
      assert "int" in keys
      assert "float" in keys
      assert "atom" in keys
      assert "nil_ok" in keys
      refute "bad_tuple" in keys
      refute "bad_map" in keys
      refute "bad_ref" in keys
      refute "bad_pid" in keys
      refute "bad_iolist" in keys
    end

    test "rejects non-stringable :form values (same contract as :params)" do
      result =
        Client.sanitize_escape_hatch_opts(
          form: [
            {"good", "value"},
            {"bad", make_ref()}
          ]
        )

      form = Keyword.get(result, :form)
      assert {"good", "value"} in form
      refute Enum.any?(form, fn {k, _} -> k == "bad" end)
    end

    test "drops malformed :params entries (non-2-tuple, non-binary/atom keys)" do
      result =
        Client.sanitize_escape_hatch_opts(
          params: [
            # bare value, no key
            42,
            # 3-tuple, wrong arity
            {:a, :b, :c},
            # tuple key
            {{:tuple_key}, "v"},
            # integer key (not binary/atom)
            {1, "v"},
            # list key
            {[?h, ?i], "v"},
            # legit
            {"q", "kept"}
          ]
        )

      assert Keyword.get(result, :params) == [{"q", "kept"}]
    end

    test "drops malformed :form entries (same contract as :params)" do
      result =
        Client.sanitize_escape_hatch_opts(
          form: [
            42,
            {:a, :b, :c},
            {{:tuple_key}, "v"},
            {"k", "kept"}
          ]
        )

      assert Keyword.get(result, :form) == [{"k", "kept"}]
    end

    test ":params map-form accepts scalar values, drops bad ones" do
      result =
        Client.sanitize_escape_hatch_opts(
          params: %{"good" => "v", "int" => 42, "bad" => {:tuple}}
        )

      params = Keyword.get(result, :params)
      assert is_map(params)
      assert params["good"] == "v"
      assert params["int"] == 42
      refute Map.has_key?(params, "bad")
    end

    test "end-to-end: a Stream :params doesn't reach Req (no hang, no Protocol error)" do
      Req.Test.stub(:eh_params_stream, fn conn ->
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_params_stream}]
        )

      # Without sanitization, this would hang inside URI.encode_query/1
      # iterating the infinite Stream. With sanitization, the value is
      # dropped and the request completes normally.
      task =
        Task.async(fn ->
          HexApi.request(config, :get, "/x", params: Stream.cycle([{"q", "term"}]))
        end)

      assert {:ok, {:ok, _resp}} = Task.yield(task, 1_000) || Task.shutdown(task, :brutal_kill)
    end

    test "end-to-end: a non-stringable :params value doesn't raise out of the SDK" do
      Req.Test.stub(:eh_params_bad, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_params_bad}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x", params: [{"q", make_ref()}])
    end

    test "form_multipart is silently dropped — not exposed via escape hatch (File.Stream risk)" do
      # Multipart accepts %File.Stream{} values, which would let an
      # untrusted caller read files from the SDK's filesystem.
      # The escape hatch refuses :form_multipart entirely; configure
      # via Config.req_options if you need it.
      result =
        Client.sanitize_escape_hatch_opts(form_multipart: [{"file", File.stream!("/etc/passwd")}])

      refute Keyword.has_key?(result, :form_multipart)
    end

    test "legacy :multipart key (which Req never honored) is also dropped" do
      # Documentation drift defense: previously the allowlist included
      # `:multipart`, which Req silently ignored. The entry was dead
      # weight; removing it is consistent with Req's actual option
      # name (`:form_multipart`).
      result = Client.sanitize_escape_hatch_opts(multipart: [{"file", "anything"}])
      refute Keyword.has_key?(result, :multipart)
    end

    test "Client.protected_req_opts/0 protects :form_multipart in trusted Config channel" do
      # `Config.req_options` is the trusted boundary; setting
      # `:form_multipart` there would still replace the SDK's body
      # for every request. Protect it the same way `:body` / `:form`
      # are protected.
      assert :form_multipart in Client.protected_req_opts()
      refute :multipart in Client.protected_req_opts()
    end

    test "keeps safe :body shapes (binary, nil, valid iolist)" do
      assert Keyword.get(Client.sanitize_escape_hatch_opts(body: "raw bytes"), :body) ==
               "raw bytes"

      assert Keyword.get(Client.sanitize_escape_hatch_opts(body: nil), :body) == nil

      iolist = ["hello", [?\s, "world"], [?!]]

      assert Keyword.get(Client.sanitize_escape_hatch_opts(body: iolist), :body) ==
               iolist

      # Empty iolist / empty binary still pass.
      assert Keyword.get(Client.sanitize_escape_hatch_opts(body: ""), :body) == ""
      assert Keyword.get(Client.sanitize_escape_hatch_opts(body: []), :body) == []
    end

    test "drops Stream-form :body (DoS via infinite request body stream)" do
      # Req's Finch step wraps anything non-binary/non-list as
      # `{:stream, enumerable}` and streams it to Finch. A
      # `Stream.cycle/1` value here would stream forever and the
      # request would never finish.
      result = Client.sanitize_escape_hatch_opts(body: Stream.cycle(["x"]))
      refute Keyword.has_key?(result, :body)
    end

    test "drops %File.Stream{} :body (file exfiltration vector)" do
      # The exact attack the user's finding cites: Finch would
      # stream the SDK's local file as the HTTP request body to
      # whatever attacker-controlled endpoint the user is calling
      # via the escape hatch.
      result = Client.sanitize_escape_hatch_opts(body: File.stream!("mix.exs"))
      refute Keyword.has_key?(result, :body)
    end

    test "drops :body shapes that aren't binary/iolist (struct, map, MapSet, integer)" do
      for bad <- [
            %{a: 1},
            MapSet.new(["a"]),
            42,
            :atom_body,
            {:tuple, "body"}
          ] do
        result = Client.sanitize_escape_hatch_opts(body: bad)

        refute Keyword.has_key?(result, :body),
               "expected #{inspect(bad)} to be dropped, got: #{inspect(Keyword.get(result, :body))}"
      end
    end

    test "drops invalid iolist :body (tuple inside, atom inside, out-of-range integer)" do
      # `IO.iodata_length/1` raises on these; we drop instead of
      # letting Finch raise deep in the request path.
      for bad <- [
            ["good", {:tuple_inside}],
            ["good", :atom_inside],
            ["good", 256],
            ["good", -1],
            ["good", 1.5]
          ] do
        result = Client.sanitize_escape_hatch_opts(body: bad)

        refute Keyword.has_key?(result, :body),
               "expected #{inspect(bad)} to be dropped, got: #{inspect(Keyword.get(result, :body))}"
      end
    end

    test "end-to-end: Stream :body doesn't hang the request path" do
      Req.Test.stub(:eh_body_stream, fn conn ->
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_body_stream}]
        )

      task =
        Task.async(fn ->
          HexApi.request(config, :post, "/x", body: Stream.cycle(["x"]))
        end)

      assert {:ok, {:ok, _resp}} = Task.yield(task, 1_000) || Task.shutdown(task, :brutal_kill)
    end

    test "end-to-end: File.stream! :body doesn't reach Req (no exfiltration)" do
      self_pid = self()

      Req.Test.stub(:eh_body_file, fn conn ->
        {:ok, body, _} = Plug.Conn.read_body(conn)
        send(self_pid, {:wire_body, body})
        Req.Test.json(conn, %{"ok" => true})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_body_file}]
        )

      assert {:ok, _} =
               HexApi.request(config, :post, "/x", body: File.stream!("mix.exs"))

      assert_received {:wire_body, wire}
      # mix.exs starts with `defmodule HexApi.MixProject` — confirm
      # those bytes did NOT leak to the wire.
      refute String.contains?(wire, "defmodule HexApi.MixProject")
      assert wire == ""
    end

    test "keeps JSON-encodable :json values (map, list, scalars, nested)" do
      for ok <- [
            %{"k" => "v"},
            ["a", "b", 1, true, nil],
            "string",
            42,
            3.14,
            true,
            nil,
            %{"nested" => %{"a" => [1, 2, 3]}}
          ] do
        result = Client.sanitize_escape_hatch_opts(json: ok)

        assert Keyword.get(result, :json) == ok,
               "expected #{inspect(ok)} to be kept"
      end
    end

    test "drops :json values with no Jason.Encoder impl (ref, pid, port, tuple, function)" do
      for bad <- [
            make_ref(),
            self(),
            {:tuple, "value"},
            fn -> :anon end
          ] do
        result = Client.sanitize_escape_hatch_opts(json: bad)

        refute Keyword.has_key?(result, :json),
               "expected #{inspect(bad)} to be dropped"
      end
    end

    test "drops :json with unencodable values nested deep (refs inside maps/lists)" do
      result =
        Client.sanitize_escape_hatch_opts(
          json: %{"ok" => "v", "bad" => [%{"deeper" => make_ref()}]}
        )

      refute Keyword.has_key?(result, :json)
    end

    test "end-to-end: non-encodable :json value returns :ok (no Protocol.UndefinedError raise)" do
      Req.Test.stub(:eh_json_bad, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_json_bad}]
        )

      # Without :json validation, this raised Protocol.UndefinedError
      # inside Req's encode_body step. With validation, the bad value
      # is dropped and the request goes through (with no body).
      assert {:ok, _} =
               HexApi.request(config, :post, "/x", json: make_ref())
    end

    test "drops %Jason.Fragment{} :json without invoking its callback (raise variant)" do
      # %Jason.Fragment{} wraps a function that Jason's encoder
      # invokes directly. Previously our sanitizer called
      # `Jason.encode/1` to validate, which executed the callback
      # and propagated the raise out of the SDK. The structural
      # check rejects every struct, including Fragment — so the
      # callback never runs.
      fragment = Jason.Fragment.new(fn _ -> raise "callback should not run" end)

      # The key assertion: sanitizer returns cleanly without
      # raising, and the bad value is dropped.
      result = Client.sanitize_escape_hatch_opts(json: fragment)
      refute Keyword.has_key?(result, :json)
    end

    test "drops %Jason.Fragment{} :json without hanging (infinite-sleep variant)" do
      # Same risk class as the raise: a Fragment callback that
      # blocks would have hung the sanitizer when Jason.encode
      # called it. Structural-rejection means the callback is
      # never invoked, so the sanitizer returns immediately.
      fragment = Jason.Fragment.new(fn _ -> Process.sleep(:infinity) end)

      task =
        Task.async(fn ->
          Client.sanitize_escape_hatch_opts(json: fragment)
        end)

      assert {:ok, result} = Task.yield(task, 1_000) || Task.shutdown(task, :brutal_kill)
      refute Keyword.has_key?(result, :json)
    end

    test "drops %Jason.Fragment{} :json with safe iodata content too (uniform struct rejection)" do
      # Even the "safe" Fragment shape (pre-encoded iodata, no
      # callback) is rejected. The contract is "no structs at
      # all" — we don't carve out exceptions because every
      # exception is a maintenance burden and a place future
      # Jason changes could reintroduce risk.
      fragment = Jason.Fragment.new(~s|{"already": "encoded"}|)
      result = Client.sanitize_escape_hatch_opts(json: fragment)
      refute Keyword.has_key?(result, :json)
    end

    test "drops :json values that nest a %Jason.Fragment{} inside a map/list" do
      # The structural check must recurse — a Fragment hidden
      # inside a list or map field is just as dangerous as one
      # at the top level.
      fragment = Jason.Fragment.new(fn _ -> raise "should not run" end)

      for nested <- [
            [fragment],
            %{"k" => fragment},
            %{"deep" => [%{"deeper" => fragment}]}
          ] do
        result = Client.sanitize_escape_hatch_opts(json: nested)
        refute Keyword.has_key?(result, :json), "expected nested Fragment to be dropped"
      end
    end

    test "drops common encodable structs (%Date{}, %DateTime{}) — conservative contract" do
      # Jason has built-in Encoder impls for Date/DateTime that
      # don't execute callbacks, so they're not exploitable in
      # the Fragment sense. But the sanitizer's contract is
      # "plain JSON data only": callers needing these values
      # should pre-convert to ISO-8601 binaries.
      {:ok, dt, 0} = DateTime.from_iso8601("2026-05-11T12:00:00Z")

      for s <- [~D[2026-05-11], dt, ~T[12:00:00], ~N[2026-05-11 12:00:00]] do
        result = Client.sanitize_escape_hatch_opts(json: s)

        refute Keyword.has_key?(result, :json),
               "expected struct #{inspect(s)} to be dropped"
      end
    end

    test "end-to-end: %Jason.Fragment{} attacker payload returns :ok (no raise, no hang)" do
      Req.Test.stub(:eh_fragment, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_fragment}]
        )

      attacker = Jason.Fragment.new(fn _ -> raise "attacker callback" end)

      task =
        Task.async(fn ->
          HexApi.request(config, :post, "/x", json: attacker)
        end)

      assert {:ok, {:ok, _resp}} = Task.yield(task, 1_000) || Task.shutdown(task, :brutal_kill)
    end

    test "improper top-level opts list returns [] without raising" do
      # `Keyword.take/2` would raise FunctionClauseError on an
      # improper list. The proper_list?/1 check short-circuits
      # before that, returning [] cleanly.
      assert Client.sanitize_escape_hatch_opts([:params | 2]) == []
      assert Client.sanitize_escape_hatch_opts([{:params, [a: 1]} | :bad_tail]) == []
    end

    test "improper :params / :form lists drop to empty without raising" do
      # `Enum.filter/2` on an improper list raises. The per-path
      # guard makes the bad value drop while sibling keys survive.
      result =
        Client.sanitize_escape_hatch_opts(
          params: [{"a", "b"} | 2],
          form: [{"c", "d"} | :bad],
          json: %{"keep" => "me"}
        )

      assert Keyword.get(result, :params) == []
      assert Keyword.get(result, :form) == []
      # Sibling key with a safe value still survives.
      assert Keyword.get(result, :json) == %{"keep" => "me"}
    end

    test "improper :json list drops :json without raising" do
      result = Client.sanitize_escape_hatch_opts(json: [1 | 2])
      refute Keyword.has_key?(result, :json)
    end

    test "improper list nested inside :json (deep) drops :json" do
      # Improper list buried inside a map value — without the
      # recursive `proper_list?` check this would raise inside
      # `Enum.all?/2` recursion.
      result = Client.sanitize_escape_hatch_opts(json: %{"k" => [1 | 2]})
      refute Keyword.has_key?(result, :json)
    end

    test "improper :headers list drops headers to empty without raising" do
      result = Client.sanitize_escape_hatch_opts(headers: [{"x", "y"} | 2])
      assert Keyword.get(result, :headers) == []
    end

    test "improper multi-value header list (list-value with improper tail) drops the entry" do
      # `safe_header_value?/1` for the list-value case would
      # raise inside `Enum.all?/2` on an improper tail. The guard
      # rejects the value so the whole header entry drops.
      result =
        Client.sanitize_escape_hatch_opts(
          headers: [
            {"x-good", "kept"},
            {"x-multi-bad", ["a", "b" | 3]}
          ]
        )

      headers = Keyword.get(result, :headers)
      assert {"x-good", "kept"} in headers
      refute Enum.any?(headers, fn {k, _v} -> k == "x-multi-bad" end)
    end

    test "end-to-end: improper :params doesn't raise out of HexApi.request/4" do
      Req.Test.stub(:eh_improper_params, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_improper_params}]
        )

      assert {:ok, _} =
               HexApi.request(config, :get, "/x", params: [{"a", "b"} | 2])
    end

    test "end-to-end: improper :json doesn't raise out of HexApi.request/4" do
      Req.Test.stub(:eh_improper_json, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_improper_json}]
        )

      assert {:ok, _} =
               HexApi.request(config, :post, "/x", json: [1 | 2])
    end

    test "end-to-end: improper top-level opts doesn't raise — all keys silently dropped" do
      Req.Test.stub(:eh_improper_top, fn conn -> Req.Test.json(conn, %{"ok" => true}) end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :eh_improper_top}]
        )

      # Pass an improper list as opts directly. Internally
      # `request/3` wraps this in keyword merging, but the
      # sanitizer's boundary `proper_list?/1` check catches it
      # before `Keyword.take/2`.
      assert {:ok, _} =
               HexApi.request(config, :get, "/x", [{:params, [a: 1]} | :improper_tail])
    end
  end

  describe "P3 — repository auth no longer falls back to :api_key" do
    test "Repository requests are anonymous when :repo_key is missing" do
      self_pid = self()

      Req.Test.stub(:repo_no_api_fallback, fn conn ->
        send(self_pid, {:headers, conn.req_headers})

        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, "ok")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          api_key: "json-api-token",
          req_options: [plug: {Req.Test, :repo_no_api_fallback}]
        )

      assert {:ok, _} = HexApi.repository_request(config, :get, "/public_key")

      assert_received {:headers, headers}
      auth = List.keyfind(headers, "authorization", 0)
      assert auth == nil, "api_key leaked to repo_url: #{inspect(auth)}"
      refute Enum.any?(headers, fn {_k, v} -> v == "json-api-token" end)
    end

    test "explicitly reusing api_key as repo_key works (caller opts in)" do
      self_pid = self()

      Req.Test.stub(:repo_explicit_reuse, fn conn ->
        send(self_pid, {:headers, conn.req_headers})

        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, "ok")
      end)

      shared = "shared-token"

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          api_key: shared,
          repo_key: shared,
          req_options: [plug: {Req.Test, :repo_explicit_reuse}]
        )

      assert {:ok, _} = HexApi.repository_request(config, :get, "/public_key")

      assert_received {:headers, headers}
      assert {"authorization", "shared-token"} in headers
    end
  end

  describe "P3 — HexApi.inspect_response/2 redacts sensitive response data" do
    test "redacts well-known credential keys in the body" do
      response = %Req.Response{
        status: 201,
        headers: %{"content-type" => ["application/json"]},
        body: %{
          "name" => "ci-publish",
          "secret" => "leaked-secret-XXX",
          "permissions" => [%{"domain" => "api", "resource" => "write"}]
        }
      }

      output = HexApi.inspect_response(response)

      refute output =~ "leaked-secret-XXX"
      assert output =~ "[REDACTED]"
      assert output =~ "ci-publish"
      assert output =~ "write"
    end

    test "redacts OAuth token responses" do
      response = %Req.Response{
        status: 200,
        headers: %{},
        body: %{
          "access_token" => "tok-XXX",
          "refresh_token" => "rtok-YYY",
          "token_type" => "Bearer",
          "expires_in" => 3600
        }
      }

      output = HexApi.inspect_response(response)

      refute output =~ "tok-XXX"
      refute output =~ "rtok-YYY"
      assert output =~ "[REDACTED]"
      assert output =~ "Bearer"
      assert output =~ "3600"
    end

    test "redacts authorization in response headers (if echoed)" do
      response = %Req.Response{
        status: 401,
        headers: %{"authorization" => ["echoed-back-XXX"], "content-type" => ["application/json"]},
        body: %{}
      }

      output = HexApi.inspect_response(response)
      refute output =~ "echoed-back-XXX"
      assert output =~ "[REDACTED]"
    end

    test "redacts list-form response headers with string keys (Req interop shape)" do
      # Some Req configurations return headers as a list of {key, value}
      # tuples instead of a map. The Redactor used to leave these as-is
      # because Keyword.keyword?/1 returns false for string keys, so the
      # whole list fell through to generic recursion that ignored tuples.
      response = %Req.Response{
        status: 401,
        headers: [
          {"authorization", "echoed-back-evil"},
          {"x-hex-otp", "secret-otp"},
          {"content-type", "application/json"}
        ],
        body: %{}
      }

      output = HexApi.inspect_response(response)

      refute output =~ "echoed-back-evil"
      refute output =~ "secret-otp"
      assert output =~ "[REDACTED]"
      # Non-sensitive content-type is preserved.
      assert output =~ "application/json"
    end

    test "redacts cookie and set-cookie headers" do
      # Cookies aren't part of hex.pm's auth model, but can carry
      # session tokens or other identifiers; treat them as sensitive
      # for `inspect_response/2`'s safe-logging contract.
      response = %Req.Response{
        status: 200,
        headers: %{
          "set-cookie" => ["sid=abc123; HttpOnly", "tracking=xyz"],
          "cookie" => ["echo-back=secret-session"],
          "content-type" => ["application/json"]
        },
        body: %{}
      }

      output = HexApi.inspect_response(response)

      refute output =~ "abc123"
      refute output =~ "secret-session"
      refute output =~ "tracking=xyz"
      assert output =~ "[REDACTED]"
      assert output =~ "application/json"
    end

    test "redacts atom-form :set_cookie and :proxy_authorization headers" do
      # Atom variants would normalize to underscore strings; the
      # sensitive_keys list now includes both dash and underscore
      # forms for these HTTP-header names.
      response = %Req.Response{
        status: 200,
        headers: [
          {:set_cookie, "sid=very-secret-session"},
          {:proxy_authorization, "Basic dontleak"},
          {:"x-trace-id", "trace-ok"}
        ],
        body: %{}
      }

      output = HexApi.inspect_response(response)

      refute output =~ "very-secret-session"
      refute output =~ "dontleak"
      assert output =~ "[REDACTED]"
      assert output =~ "trace-ok"
    end

    test "redacts list-form cookie headers (common Req interop shape)" do
      response = %Req.Response{
        status: 200,
        headers: [
          {"set-cookie", "sid=very-secret-session"},
          {"x-trace-id", "trace-ok"}
        ],
        body: %{}
      }

      output = HexApi.inspect_response(response)
      refute output =~ "very-secret-session"
      assert output =~ "[REDACTED]"
      assert output =~ "trace-ok"
    end

    test "redacts list-form headers with atom keys too" do
      response = %Req.Response{
        status: 200,
        headers: [{:authorization, "secret-X"}, {:"x-trace-id", "trace-ok"}],
        body: %{}
      }

      output = HexApi.inspect_response(response)
      refute output =~ "secret-X"
      assert output =~ "[REDACTED]"
      assert output =~ "trace-ok"
    end

    test "Redactor.redact/1 redacts tuples in non-keyword lists" do
      # The exact pattern that was leaking: list of string-keyed tuples,
      # which Keyword.keyword?/1 returns false for.
      data = [
        {"authorization", "secret-1"},
        {"X-Hex-OTP", "secret-2"},
        {"x-trace-id", "ok"}
      ]

      redacted = HexApi.Redactor.redact(data)
      inspected = inspect(redacted)

      refute inspected =~ "secret-1"
      refute inspected =~ "secret-2"
      assert inspected =~ "[REDACTED]"
      assert inspected =~ "ok"
    end

    test "non-sensitive response data is preserved" do
      response = %Req.Response{
        status: 200,
        headers: %{},
        body: %{"name" => "jason", "latest_version" => "1.4.0", "downloads" => %{"all" => 99}}
      }

      output = HexApi.inspect_response(response)
      assert output =~ "jason"
      assert output =~ "1.4.0"
      assert output =~ "99"
      refute output =~ "[REDACTED]"
    end
  end

  describe "P2 — hex_core dependency floor" do
    test "mix.exs requires hex_core ~> 0.15 (post-CVE-2026-21619)" do
      mix_path = Path.join(__DIR__, "../../mix.exs")
      contents = File.read!(mix_path)

      assert contents =~ ~s({:hex_core, "~> 0.15"})
      refute contents =~ ~s({:hex_core, "~> 0.11"})
    end
  end

  describe "P3 — error formatter handles nested error shapes without raising" do
    test "nested map inside list value formats instead of raising Protocol.UndefinedError" do
      Req.Test.stub(:err_nested_list, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(
          422,
          Jason.encode!(%{"errors" => %{"field" => [%{"code" => "bad"}, %{"code" => "worse"}]}})
        )
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :err_nested_list}]
        )

      assert {:error, %HexApi.Error{type: :validation_error, message: msg}} =
               HexApi.Package.get(config, "anything")

      assert msg =~ "field:"
      assert msg =~ "code"
      assert msg =~ "bad"
      assert msg =~ "worse"
    end

    test "deeply nested map values format via recursive formatter" do
      Req.Test.stub(:err_deep, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(
          422,
          Jason.encode!(%{"errors" => %{"meta" => %{"nested" => %{"deeper" => "value"}}}})
        )
      end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :err_deep}])

      assert {:error, %HexApi.Error{type: :validation_error, message: msg}} =
               HexApi.Package.get(config, "anything")

      assert msg =~ "meta:"
      assert msg =~ "value"
    end
  end

  describe "P3 — Config.new/1 validates option types with clear ArgumentError" do
    test "non-binary :api_url raises ArgumentError with the offending value" do
      assert_raise ArgumentError, ~r/:api_url must be a binary/, fn ->
        Config.new(api_url: 123)
      end
    end

    test "non-binary :repo_name raises (formerly silently to_string'd)" do
      assert_raise ArgumentError, ~r/:repo_name must be a binary/, fn ->
        Config.new(repo_name: {:bad})
      end
    end

    test "malformed :basic_auth raises (tuple of non-binaries)" do
      assert_raise ArgumentError, ~r/:basic_auth must be a \{binary, binary\}/, fn ->
        Config.new(basic_auth: {123, "pw"})
      end

      assert_raise ArgumentError, ~r/:basic_auth must be a \{binary, binary\}/, fn ->
        Config.new(basic_auth: "user:pw")
      end
    end

    test "non-boolean :repo_verify? raises" do
      assert_raise ArgumentError, ~r/:repo_verify\? must be a boolean/, fn ->
        Config.new(repo_verify?: "yes")
      end
    end

    test "non-positive :repo_max_decompressed_size raises" do
      assert_raise ArgumentError, ~r/must be a positive integer/, fn ->
        Config.new(repo_max_decompressed_size: 0)
      end

      assert_raise ArgumentError, ~r/must be a positive integer/, fn ->
        Config.new(repo_max_decompressed_size: -1)
      end
    end

    test ":infinity is accepted for size caps" do
      config =
        Config.new(repo_max_decompressed_size: :infinity, repo_max_response_size: :infinity)

      assert config.repo_max_decompressed_size == :infinity
      assert config.repo_max_response_size == :infinity
    end

    test "non-keyword :req_options raises" do
      assert_raise ArgumentError, ~r/:req_options must be a keyword list/, fn ->
        Config.new(req_options: [1, 2, 3])
      end
    end

    test "valid keyword config still works" do
      assert %Config{api_url: "http://x", repo_name: "acme"} =
               Config.new(api_url: "http://x", repo_name: "acme", warn_insecure?: false)
    end
  end

  describe "P2 — Repository fetches enforce a wire-size cap" do
    test "Config exposes repo_max_response_size default of 256 MB" do
      assert Config.new().repo_max_response_size == 256 * 1024 * 1024
    end

    test "fetch_tarball rejects a response that exceeds the wire cap" do
      huge_payload = :binary.copy(<<0>>, 8_192)

      Req.Test.stub(:cap_tarball, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, huge_payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_max_response_size: 1024,
          req_options: [plug: {Req.Test, :cap_tarball}]
        )

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg, details: details}} =
               HexApi.Repository.fetch_tarball(config, "anything", "1.0.0")

      assert msg =~ "exceeded the configured size limit"
      assert details[:observed] > details[:max_size]
    end

    test "fetch_docs rejects oversize responses" do
      Req.Test.stub(:cap_docs, fn conn ->
        Plug.Conn.send_resp(conn, 200, :binary.copy(<<0>>, 4_096))
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_max_response_size: 1024,
          req_options: [plug: {Req.Test, :cap_docs}]
        )

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               HexApi.Repository.fetch_docs(config, "pkg", "1.0.0")
    end

    test ":max_size per-call option overrides Config.repo_max_response_size" do
      Req.Test.stub(:cap_perc, fn conn ->
        Plug.Conn.send_resp(conn, 200, :binary.copy(<<0>>, 4_096))
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          # large Config default
          repo_max_response_size: 100 * 1024 * 1024,
          req_options: [plug: {Req.Test, :cap_perc}]
        )

      # Per-call override sets a tiny cap.
      assert {:error, %HexApi.Error{type: :invalid_response}} =
               HexApi.Repository.fetch_tarball(config, "pkg", "1.0.0", max_size: 1024)
    end

    test "responses under the cap succeed normally" do
      payload = :binary.copy(<<7>>, 1024)

      Req.Test.stub(:under_cap, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_max_response_size: 8192,
          req_options: [plug: {Req.Test, :under_cap}]
        )

      assert {:ok, ^payload} = HexApi.Repository.fetch_tarball(config, "pkg", "1.0.0")
    end
  end

  describe "P2 — fetch_*_to_file streams to a temp file and atomically renames" do
    setup do
      tmp =
        Path.join(System.tmp_dir!(), "hex_api_stream_#{System.unique_integer([:positive])}.tar")

      on_exit(fn ->
        File.rm(tmp)
        # Clean up any leftover temp files in the same dir.
        for f <-
              Path.wildcard(Path.join(System.tmp_dir!(), ".hex_api_stream_*.tar.hex_api.*.tmp")) do
          File.rm(f)
        end
      end)

      {:ok, tmp: tmp}
    end

    test "successful streaming writes the response body to disk", %{tmp: tmp} do
      payload = :binary.copy(<<42>>, 2048)

      Req.Test.stub(:stream_ok, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :stream_ok}]
        )

      assert :ok = HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp)
      assert File.read!(tmp) == payload
    end

    test "size-cap exceeded during stream removes the partial file", %{tmp: tmp} do
      Req.Test.stub(:stream_cap, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, :binary.copy(<<0>>, 8192))
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_max_response_size: 1024,
          req_options: [plug: {Req.Test, :stream_cap}]
        )

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp)

      assert msg =~ "exceeded"
      refute File.exists?(tmp), "final path was never written to in the first place"
    end

    test "non-2xx response cleans up the partial file", %{tmp: tmp} do
      Req.Test.stub(:stream_404, fn conn ->
        Plug.Conn.send_resp(conn, 404, "")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :stream_404}]
        )

      assert {:error, %HexApi.Error{type: :not_found}} =
               HexApi.Repository.fetch_tarball_to_file(config, "missing", "0.0.0", tmp)

      refute File.exists?(tmp), "partial file should be cleaned up after 404"
    end

    test "checksum mismatch removes the file", %{tmp: tmp} do
      payload = "fake-tarball-bytes"

      Req.Test.stub(:stream_csum, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :stream_csum}]
        )

      wrong_checksum = Base.encode16(:binary.copy(<<0>>, 32), case: :lower)

      assert {:error, %HexApi.Error{type: :checksum_mismatch}} =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp,
                 expected_checksum: wrong_checksum
               )

      refute File.exists?(tmp), "file should be removed on checksum failure"
    end

    test "fetch_docs_to_file/5 also streams + caps", %{tmp: tmp} do
      Req.Test.stub(:stream_docs_cap, fn conn ->
        Plug.Conn.send_resp(conn, 200, :binary.copy(<<0>>, 4096))
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_max_response_size: 512,
          req_options: [plug: {Req.Test, :stream_docs_cap}]
        )

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               HexApi.Repository.fetch_docs_to_file(config, "pkg", "1.0.0", tmp)

      refute File.exists?(tmp)
    end
  end

  describe "P2 — pre-existing files at the target path are preserved on failure" do
    # Codex finding: opening the final path with [:write] truncated
    # an existing file BEFORE the request had succeeded. The fix is
    # to stream into a sibling temp file and only rename on success.
    # These tests pre-populate the target with valued content,
    # trigger every failure mode, and confirm the original survives.

    setup do
      tmp =
        Path.join(System.tmp_dir!(), "hex_api_keep_#{System.unique_integer([:positive])}.tar")

      File.write!(tmp, "KEEP-ME-DO-NOT-DELETE")

      on_exit(fn ->
        File.rm(tmp)

        for f <-
              Path.wildcard(Path.join(System.tmp_dir!(), ".hex_api_keep_*.tar.hex_api.*.tmp")) do
          File.rm(f)
        end
      end)

      {:ok, tmp: tmp}
    end

    test "size-cap exceeded does NOT clobber pre-existing target file", %{tmp: tmp} do
      Req.Test.stub(:keep_cap, fn conn ->
        Plug.Conn.send_resp(conn, 200, :binary.copy(<<0>>, 8192))
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_max_response_size: 1024,
          req_options: [plug: {Req.Test, :keep_cap}]
        )

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp)

      assert File.read!(tmp) == "KEEP-ME-DO-NOT-DELETE",
             "pre-existing file content must survive failed fetch"
    end

    test "404 does NOT clobber pre-existing target file", %{tmp: tmp} do
      Req.Test.stub(:keep_404, fn conn ->
        Plug.Conn.send_resp(conn, 404, "")
      end)

      config =
        Config.new(repo_url: "http://repo.localhost", req_options: [plug: {Req.Test, :keep_404}])

      assert {:error, %HexApi.Error{type: :not_found}} =
               HexApi.Repository.fetch_tarball_to_file(config, "missing", "0.0.0", tmp)

      assert File.read!(tmp) == "KEEP-ME-DO-NOT-DELETE"
    end

    test "checksum mismatch does NOT clobber pre-existing target file", %{tmp: tmp} do
      payload = "fake-bytes-with-wrong-checksum"

      Req.Test.stub(:keep_csum, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(repo_url: "http://repo.localhost", req_options: [plug: {Req.Test, :keep_csum}])

      wrong_checksum = Base.encode16(:binary.copy(<<7>>, 32), case: :lower)

      assert {:error, %HexApi.Error{type: :checksum_mismatch}} =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp,
                 expected_checksum: wrong_checksum
               )

      assert File.read!(tmp) == "KEEP-ME-DO-NOT-DELETE"
    end

    test "5xx error does NOT clobber pre-existing target file", %{tmp: tmp} do
      Req.Test.stub(:keep_5xx, fn conn ->
        Plug.Conn.send_resp(conn, 503, "service unavailable")
      end)

      config =
        Config.new(repo_url: "http://repo.localhost", req_options: [plug: {Req.Test, :keep_5xx}])

      assert {:error, %HexApi.Error{type: :server_error}} =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp)

      assert File.read!(tmp) == "KEEP-ME-DO-NOT-DELETE"
    end

    test "successful fetch DOES atomically replace pre-existing target", %{tmp: tmp} do
      # Sanity check: success path must still overwrite the
      # existing file with new contents.
      payload = :binary.copy(<<99>>, 256)

      Req.Test.stub(:keep_ok, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(repo_url: "http://repo.localhost", req_options: [plug: {Req.Test, :keep_ok}])

      assert :ok = HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp)
      assert File.read!(tmp) == payload
    end
  end

  describe "P3 — checksum verification streams without re-reading the file" do
    setup do
      tmp =
        Path.join(
          System.tmp_dir!(),
          "hex_api_inchash_#{System.unique_integer([:positive])}.tar"
        )

      on_exit(fn ->
        File.rm(tmp)

        for f <-
              Path.wildcard(Path.join(System.tmp_dir!(), ".hex_api_inchash_*.tar.hex_api.*.tmp")) do
          File.rm(f)
        end
      end)

      {:ok, tmp: tmp}
    end

    test "valid expected_checksum succeeds and writes the file", %{tmp: tmp} do
      payload = :binary.copy(<<123>>, 8192)
      hash = :crypto.hash(:sha256, payload)
      hex = Base.encode16(hash, case: :lower)

      Req.Test.stub(:inchash_ok, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :inchash_ok}]
        )

      assert :ok =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp,
                 expected_checksum: hex
               )

      assert File.read!(tmp) == payload
    end

    test "raw 32-byte binary checksum is accepted (not just hex)", %{tmp: tmp} do
      payload = "raw-bytes-checksum-test"
      hash = :crypto.hash(:sha256, payload)

      Req.Test.stub(:inchash_bin, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :inchash_bin}]
        )

      assert :ok =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp,
                 expected_checksum: hash
               )
    end

    test "checksum mismatch reports both expected and actual hex", %{tmp: tmp} do
      payload = "actual-content"

      Req.Test.stub(:inchash_miss, fn conn ->
        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, payload)
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :inchash_miss}]
        )

      wrong_checksum = Base.encode16(:binary.copy(<<0>>, 32), case: :lower)

      assert {:error, %HexApi.Error{type: :checksum_mismatch, details: details}} =
               HexApi.Repository.fetch_tarball_to_file(config, "pkg", "1.0.0", tmp,
                 expected_checksum: wrong_checksum
               )

      # The actual hash came from the incremental streaming
      # hash, not from a post-download File.read.
      expected_actual_hex = Base.encode16(:crypto.hash(:sha256, payload), case: :lower)
      assert details[:expected] == wrong_checksum
      assert details[:actual] == expected_actual_hex
    end
  end

  describe "P4 — release hygiene" do
    test "LICENSE file is present at the package root" do
      license_path = Path.join(__DIR__, "../../LICENSE")
      assert File.exists?(license_path), "expected LICENSE at the package root"

      contents = File.read!(license_path)
      assert contents =~ "MIT License"
      assert contents =~ "Permission is hereby granted"
    end

    test "mix.exs package files include LICENSE" do
      mix_path = Path.join(__DIR__, "../../mix.exs")
      contents = File.read!(mix_path)
      assert contents =~ ~r/files:\s*~w\([^)]*LICENSE/
    end
  end
end
