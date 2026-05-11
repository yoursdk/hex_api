defmodule HexApi.Config do
  @moduledoc """
  Configuration for `HexApi` clients.

  A `Config` is an immutable struct passed as the first argument to
  every `HexApi.*` function. Build one with `new/1`.

  ## Authentication

  `HexApi` supports four credential modes:

    * **OAuth access token** (`:access_token`) — sent as
      `Authorization: Bearer <t>`. Mint with `HexApi.OAuth`.
    * **API key** (`:api_key`) — classic Hex token, sent as the raw
      `authorization` header. Used by `mix hex.user key generate`.
    * **HTTP Basic** (`:basic_auth: {user, pass}`) — for minting an
      API key or OAuth token. Combine with `:otp` (TFA code) when the
      account has 2FA enabled.
    * **Anonymous** — leave all blank. Most read endpoints are public.

  Precedence on the JSON API: `:access_token` > `:api_key` > `:basic_auth`.

  ## Repository auth

  Repository API requests (`repo.hex.pm`) are authenticated with
  `:repo_key` only. If `:repo_key` is unset, repository requests are
  anonymous — the JSON API `:api_key` is **never** sent to
  `:repo_url`, even if both are configured.

  This is defense-in-depth: a wrong or attacker-controlled
  `:repo_url` cannot exfiltrate the JSON API token. If you want to
  reuse one credential for both surfaces (matching the `mix hex`
  CLI behavior), set it explicitly on both fields:

      Config.new(api_key: key, repo_key: key)
      # or
      config |> Map.put(:repo_key, config.api_key)

  ## Environment fallback

  Pass `from_env: true` to opt into reading credentials from the
  environment when the explicit option is not set:

      Config.new(from_env: true)
      #=> reads HEX_API_KEY, HEX_ACCESS_TOKEN, HEX_API_OTP, HEX_REPO_KEY

  Explicit options always take precedence over the environment.

  ## Repository signatures

  Repository API responses (`/names`, `/versions`, `/packages/<n>`) are
  signed protobuf payloads. By default `HexApi` verifies these against
  hex.pm's bundled public key (sourced from `:hex_core`'s default
  config). Override `:repo_public_key` to verify against a self-hosted
  hexpm clone, or set `:repo_verify?: false` to skip verification (not
  recommended for production).

  ## Examples

      # Public reads only
      iex> _config = HexApi.Config.new()

      # Authenticated client for publishing
      iex> _config = HexApi.Config.new(api_key: System.get_env("HEX_API_KEY"))

      # OAuth flow result
      iex> _config = HexApi.Config.new(access_token: "...")

      # Generating a new key with username/password and 2FA
      iex> _config = HexApi.Config.new(basic_auth: {"alice", "hunter2"}, otp: "123456")

      # Self-hosted hexpm clone
      iex> _config =
      ...>   HexApi.Config.new(
      ...>     api_url: "https://hex.example.com/api",
      ...>     repo_url: "https://repo.hex.example.com",
      ...>     repo_public_key: File.read!("priv/example_repo.pub")
      ...>   )

      # Scope to a private organization repo
      iex> _config =
      ...>   HexApi.Config.new(repo_key: System.get_env("ACME_REPO_KEY"))
      ...>   |> HexApi.Config.for_organization("acme")
  """

  @type basic_auth :: {String.t(), String.t()}

  @type t :: %__MODULE__{
          api_url: String.t(),
          repo_url: String.t(),
          api_key: String.t() | nil,
          access_token: String.t() | nil,
          basic_auth: basic_auth() | nil,
          otp: String.t() | nil,
          repo_key: String.t() | nil,
          repo_name: String.t(),
          repo_public_key: binary() | nil,
          repo_verify?: boolean(),
          repo_verify_origin?: boolean(),
          repo_max_decompressed_size: pos_integer(),
          repo_max_response_size: pos_integer(),
          user_agent: String.t(),
          req_options: keyword()
        }

  @enforce_keys [
    :api_url,
    :repo_url,
    :user_agent,
    :repo_verify?,
    :repo_verify_origin?,
    :repo_name,
    :repo_max_decompressed_size,
    :repo_max_response_size
  ]
  defstruct [
    :api_url,
    :repo_url,
    :api_key,
    :access_token,
    :basic_auth,
    :otp,
    :repo_key,
    :repo_public_key,
    :user_agent,
    repo_name: "hexpm",
    repo_verify?: true,
    repo_verify_origin?: true,
    repo_max_decompressed_size: 100 * 1024 * 1024,
    repo_max_response_size: 256 * 1024 * 1024,
    req_options: []
  ]

  @default_api_url "https://hex.pm/api"
  @default_repo_url "https://repo.hex.pm"
  @default_user_agent "hex_api Elixir SDK (https://hex.pm)"
  @default_max_decompressed_size 100 * 1024 * 1024
  @default_max_response_size 256 * 1024 * 1024

  @doc """
  Build a config.

  ## Options

    * `:api_url` — JSON API base URL. Default `"https://hex.pm/api"`.
    * `:repo_url` — Repository API base URL. Default
      `"https://repo.hex.pm"`.
    * `:api_key` — classic Hex API token.
    * `:access_token` — OAuth bearer token (takes precedence over
      `:api_key`).
    * `:basic_auth` — `{username, password}` for HTTP Basic.
    * `:otp` — one-time TFA code, sent as `x-hex-otp`.
    * `:repo_key` — auth token for `repo.hex.pm` (org-scoped read key).
      The **only** credential used for Repository API requests; the
      JSON API `:api_key` is never sent to `:repo_url`. Pass the same
      value for both fields if you want to reuse one credential.
    * `:repo_public_key` — PEM-encoded RSA public key used to verify
      signed Repository payloads. Defaults to hex.pm's bundled key.
    * `:repo_verify?` — whether to verify Repository signatures.
      Default `true`.
    * `:repo_name` — expected repository name in the signed protobuf's
      `repository` field. Defaults to `"hexpm"`. `for_organization/2`
      sets this automatically for org-scoped configs.
    * `:repo_verify_origin?` — whether to verify the signed payload's
      `repository` field (and `name` for `/packages/<name>`) matches
      the expected origin. Default `true`. Defends against
      confused-deputy attacks (a public-registry payload, validly
      signed by hex.pm, served back from a private repo URL).
    * `:repo_max_decompressed_size` — maximum decompressed size (in
      bytes) for application-layer gzipped Repository responses.
      Defaults to 100 MB. A signed-payload response that decompresses
      to more than this is rejected with `:invalid_response`, before
      signature verification. Defends against gzip bombs from a
      compromised CDN edge or self-hosted mirror.
    * `:repo_max_response_size` — maximum response body size (in
      bytes) for any Repository fetch, enforced **on the wire** as
      bytes arrive (not after the full response buffers in memory).
      Defaults to 256 MB. Applies to tarballs, docs, signed payloads,
      and `/public_key`. The `fetch_*_to_file` helpers stream
      directly to disk under this cap and clean up partial files if
      it's exceeded. Set per-call via the `:max_size` option on
      `fetch_tarball/4`, `fetch_docs/3`, etc.
    * `:user_agent` — `User-Agent` header. Default identifies this SDK.
    * `:req_options` — keyword list passed to `Req.new/1`. Use this to
      plug in `Req.Test`, configure retry/timeout, attach adapters, etc.
    * `:from_env` — when `true`, fall back to `HEX_API_KEY`,
      `HEX_ACCESS_TOKEN`, `HEX_API_OTP`, `HEX_REPO_KEY` for any of the
      above that weren't passed explicitly. Default `false`.
    * `:warn_insecure?` — emit a `Logger.warning` when `:api_url` or
      `:repo_url` use plain HTTP (against a non-localhost host).
      Default `true`. Set `false` to silence (e.g. for tests against
      an internal mirror that intentionally serves over HTTP).
  """
  @spec new(keyword()) :: t()
  def new(opts \\ []) when is_list(opts) do
    validate_opts!(opts)

    from_env? = Keyword.get(opts, :from_env, false)
    warn? = Keyword.get(opts, :warn_insecure?, true)

    api_url = trim_trailing_slash(opts[:api_url] || @default_api_url)
    repo_url = trim_trailing_slash(opts[:repo_url] || @default_repo_url)

    if warn? do
      warn_if_insecure(api_url, :api_url)
      warn_if_insecure(repo_url, :repo_url)
    end

    %__MODULE__{
      api_url: api_url,
      repo_url: repo_url,
      api_key: option_or_env(opts, :api_key, "HEX_API_KEY", from_env?),
      access_token: option_or_env(opts, :access_token, "HEX_ACCESS_TOKEN", from_env?),
      basic_auth: opts[:basic_auth],
      otp: option_or_env(opts, :otp, "HEX_API_OTP", from_env?),
      repo_key: option_or_env(opts, :repo_key, "HEX_REPO_KEY", from_env?),
      repo_name: Keyword.get(opts, :repo_name, "hexpm"),
      repo_public_key: opts[:repo_public_key] || hex_pm_public_key(),
      repo_verify?: Keyword.get(opts, :repo_verify?, true),
      repo_verify_origin?: Keyword.get(opts, :repo_verify_origin?, true),
      repo_max_decompressed_size:
        Keyword.get(opts, :repo_max_decompressed_size, @default_max_decompressed_size),
      repo_max_response_size:
        Keyword.get(opts, :repo_max_response_size, @default_max_response_size),
      user_agent: opts[:user_agent] || @default_user_agent,
      req_options: opts[:req_options] || []
    }
  end

  # Validate every option's type up front so we fail with a clear
  # `ArgumentError` from `new/1` instead of crashing later inside
  # `trim_trailing_slash/1`, `to_string/1`, or — worse — inside Req
  # at request time. `Config.new/1` is a programmer-supplied entry
  # point: invalid types are programmer errors, surfaced loudly.
  defp validate_opts!(opts) do
    unless Keyword.keyword?(opts) do
      raise ArgumentError,
            "HexApi.Config.new/1 expects a keyword list, got: #{inspect(opts)}"
    end

    Enum.each(opts, &validate_opt!/1)
  end

  defp validate_opt!({key, value})
       when key in [:api_url, :repo_url, :user_agent, :repo_name] do
    unless is_binary(value) do
      raise ArgumentError,
            "HexApi.Config.new/1: #{inspect(key)} must be a binary, got: #{inspect(value)}"
    end
  end

  defp validate_opt!({key, value})
       when key in [:api_key, :access_token, :otp, :repo_key, :repo_public_key] do
    unless is_nil(value) or is_binary(value) do
      raise ArgumentError,
            "HexApi.Config.new/1: #{inspect(key)} must be a binary or nil, got: #{inspect(value)}"
    end
  end

  defp validate_opt!({:basic_auth, nil}), do: :ok

  defp validate_opt!({:basic_auth, {u, p}}) when is_binary(u) and is_binary(p), do: :ok

  defp validate_opt!({:basic_auth, value}) do
    raise ArgumentError,
          "HexApi.Config.new/1: :basic_auth must be a {binary, binary} tuple or nil, " <>
            "got: #{inspect(value)}"
  end

  defp validate_opt!({key, value})
       when key in [:repo_verify?, :repo_verify_origin?, :from_env, :warn_insecure?] do
    unless is_boolean(value) do
      raise ArgumentError,
            "HexApi.Config.new/1: #{inspect(key)} must be a boolean, got: #{inspect(value)}"
    end
  end

  defp validate_opt!({key, value})
       when key in [:repo_max_decompressed_size, :repo_max_response_size] do
    unless (is_integer(value) and value > 0) or value == :infinity do
      raise ArgumentError,
            "HexApi.Config.new/1: #{inspect(key)} must be a positive integer " <>
              "(or :infinity), got: #{inspect(value)}"
    end
  end

  defp validate_opt!({:req_options, value}) do
    unless is_list(value) and Keyword.keyword?(value) do
      raise ArgumentError,
            "HexApi.Config.new/1: :req_options must be a keyword list, got: #{inspect(value)}"
    end
  end

  # Unknown / future option — accept silently for forward-compat.
  defp validate_opt!(_), do: :ok

  @doc """
  Return the config as-is, or build one from a keyword list.

  Every public `HexApi.*` function accepts either `%Config{}` or a
  keyword list of `new/1` options as its first argument. This helper
  is the seam: `Config.ensure(config_or_opts)` always yields a `%Config{}`.

      HexApi.Package.get([api_key: "k"], "req")
      # is equivalent to
      config = HexApi.Config.new(api_key: "k")
      HexApi.Package.get(config, "req")
  """
  @spec ensure(t() | keyword()) :: t()
  def ensure(%__MODULE__{} = config), do: config

  def ensure(opts) when is_list(opts) do
    if Keyword.keyword?(opts) do
      new(opts)
    else
      raise ArgumentError,
            "HexApi.Config.ensure/1 expects a %HexApi.Config{} or keyword list, " <>
              "got a non-keyword list: #{inspect(opts)}"
    end
  end

  def ensure(other) do
    raise ArgumentError,
          "HexApi.Config.ensure/1 expects a %HexApi.Config{} or keyword list, " <>
            "got: #{inspect(other)}"
  end

  @doc """
  Scope this config to an organization's private repo.

  Rewrites `:repo_url` from `https://repo.hex.pm` to
  `https://repo.hex.pm/repos/<org>`. The org name is URL-encoded with
  strict RFC 3986 path-segment encoding, so values containing reserved
  characters or accidental path components (`"foo/.."`) are kept inside
  the single segment.

  Also sets `:repo_name` to the org name so that signed payloads
  fetched from this repo are origin-verified to claim the same name in
  their protobuf `repository` field. Without this, a hex.pm-signed
  public-registry payload could be served back from a private repo URL
  and would still pass the bare signature check.

  The `:api_key`/`:repo_key` and other fields are left unchanged.
  """
  @spec for_organization(t() | keyword(), String.t()) :: t()
  def for_organization(config_or_opts, org) when is_binary(org) and org != "" do
    config = ensure(config_or_opts)
    encoded = URI.encode(org, &URI.char_unreserved?/1)
    %{config | repo_url: config.repo_url <> "/repos/" <> encoded, repo_name: org}
  end

  @doc """
  hex.pm's bundled repository public key (PEM).

  Sourced from `:hex_core.default_config/0` so it stays current with
  hex.pm's signing key. Returned as a PEM-encoded binary.
  """
  @spec hex_pm_public_key() :: binary() | nil
  def hex_pm_public_key do
    case :hex_core.default_config() do
      %{repo_public_key: key} when is_binary(key) -> key
      _ -> nil
    end
  end

  @doc false
  @spec require_credentials(t(), atom()) :: :ok | {:error, HexApi.Error.t()}
  def require_credentials(%__MODULE__{access_token: t}, _action) when is_binary(t) and t != "",
    do: :ok

  def require_credentials(%__MODULE__{api_key: k}, _action) when is_binary(k) and k != "",
    do: :ok

  def require_credentials(%__MODULE__{basic_auth: {u, _}}, _action)
      when is_binary(u) and u != "",
      do: :ok

  def require_credentials(%__MODULE__{}, action) do
    {:error,
     HexApi.Error.new(
       :config_invalid,
       "#{action} requires credentials on the Config " <>
         "(:access_token, :api_key, or :basic_auth)",
       %{action: action}
     )}
  end

  defp option_or_env(opts, key, env, true), do: Keyword.get(opts, key) || System.get_env(env)
  defp option_or_env(opts, key, _env, false), do: Keyword.get(opts, key)

  defp trim_trailing_slash(url) when is_binary(url), do: String.trim_trailing(url, "/")

  defp warn_if_insecure(url, field) do
    uri = URI.parse(url)

    cond do
      uri.scheme in [nil, "https"] ->
        :ok

      uri.scheme == "http" and loopback_host?(uri.host) ->
        :ok

      true ->
        require Logger

        Logger.warning(
          "hex_api: #{field} is configured with an insecure URL (#{url}); credentials and tokens will be sent in plaintext. Pass `warn_insecure?: false` to silence."
        )
    end
  end

  defp loopback_host?(host) when is_binary(host) do
    host in ["localhost", "127.0.0.1", "::1", "[::1]"] or
      String.ends_with?(host, ".localhost")
  end

  defp loopback_host?(_), do: false
end
