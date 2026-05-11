defmodule HexApi do
  @moduledoc """
  An Elixir SDK for [hex.pm](https://hex.pm).

  Two API surfaces are covered:

    * The **JSON API** at `https://hex.pm/api` — packages, releases,
      owners, keys, users, organizations, OAuth, audit logs, docs.
    * The signed **Repository API** at `https://repo.hex.pm` — the
      registry that `mix deps.get` resolves against. Responses are
      protobuf-encoded and signed; this SDK verifies signatures by
      default against hex.pm's bundled public key.

  Built on [Req](https://hex.pm/packages/req). Pure-Elixir, no
  `:httpc`, no global state.

  ## Quick start

      config = HexApi.Config.new()

      {:ok, package}  = HexApi.Package.get(config, "jason")
      {:ok, results}  = HexApi.Package.search(config, "phoenix")
      {:ok, releases} = HexApi.Repository.fetch_package(config, "jason")

  Every public function accepts either a `%HexApi.Config{}` or a
  keyword list of `HexApi.Config.new/1` options as its first argument, so
  one-shot calls don't need a separate config:

      {:ok, package} = HexApi.Package.get([api_key: "k"], "jason")

      [release | _] = releases
      {:ok, _bytes} =
        HexApi.Repository.fetch_tarball(config, "jason", release.version,
          expected_checksum: release.outer_checksum
        )

  ## Result contract

  Every public function returns one of:

    * `{:ok, value}` or `:ok` — success.
    * `{:error, %HexApi.Error{}}` — failure (network, HTTP error,
      missing credentials, signature/checksum mismatch, etc.).

  Nothing in this SDK raises on operational failures, including
  missing credentials. See `HexApi.Error` for the canonical error
  types.

  ## Authenticating

  Four credential modes, evaluated in this order on the JSON API:
  `:access_token` (OAuth bearer) > `:api_key` > `:basic_auth` >
  anonymous.

      authed = HexApi.Config.new(api_key: System.fetch_env!("HEX_API_KEY"))

      {:ok, _release} =
        HexApi.Release.publish(authed, File.read!("my_pkg-1.0.0.tar"))

  Environment fallback is opt-in:

      HexApi.Config.new(from_env: true)
      # reads HEX_API_KEY, HEX_ACCESS_TOKEN, HEX_API_OTP, HEX_REPO_KEY

  ## Typed structs vs. raw access

  Resource functions (`HexApi.Package.get/3`, `HexApi.Release.get/4`,
  etc.) return typed structs that surface a curated set of fields.
  This trades forward-compatibility for ergonomic pattern matching:
  fields hex.pm adds in the future will not appear on the struct
  until the SDK is updated.

  For unmodeled fields, use the raw escape hatches:

      {:ok, resp} = HexApi.request(config, :get, ["packages", "jason"])
      resp.body["security_advisories"]   # not on %HexApi.Package{}

      {:ok, resp} =
        HexApi.repository_request(config, :get, "/installs/some-future.csv")

      resp.body  # raw bytes / map

  ## Module map

  | Module | What it covers |
  |---|---|
  | `HexApi.Config` | Build configs (auth, URLs, signature settings) |
  | `HexApi.Error` | Canonical error struct |
  | `HexApi.Package` | List/search/get packages + audit logs |
  | `HexApi.Release` | Get/publish (incl. named)/retire/delete releases |
  | `HexApi.Owner` | List/add/remove package owners |
  | `HexApi.Key` | Create/list/revoke API + organization keys |
  | `HexApi.User` | Get/register/audit users, password reset |
  | `HexApi.Organization` | List/get/update_seats orgs + audit logs |
  | `HexApi.OrganizationMember` | List/add/update/remove members |
  | `HexApi.Repo` | List/get hex.pm repositories |
  | `HexApi.Doc` | Publish/get/delete docs tarballs |
  | `HexApi.Auth` | Permission probe (`GET /api/auth`) |
  | `HexApi.OAuth` | Authorization code + PKCE / device / client_credentials / refresh / revoke |
  | `HexApi.ShortUrl` | Create short hex.pm URLs |
  | `HexApi.Repository` | Signed Repository API + tarballs + docs + public key + installs |

  ## Testing

  Pass a `Req.Test` plug through `:req_options`:

      Req.Test.stub(MyStub, fn conn ->
        Req.Test.json(conn, %{"name" => "jason"})
      end)

      config =
        HexApi.Config.new(req_options: [plug: {Req.Test, MyStub}])

      {:ok, %HexApi.Package{name: "jason"}} = HexApi.Package.get(config, "jason")
  """

  alias HexApi.{Client, Config, Error, Redactor}

  @version Mix.Project.config()[:version]

  @typedoc """
  Standard result tuple shape used by every resource module.

  Either a successful `{:ok, value}` (or `:ok` when there's nothing to
  return) or a tagged `{:error, %HexApi.Error{}}`.
  """
  @type result(value) :: {:ok, value} | {:error, Error.t()}

  @doc """
  Return this SDK's version as a string.

  Captured at compile time from `mix.exs`.

      iex> HexApi.version() |> String.match?(~r/^\\d+\\.\\d+\\.\\d+/)
      true
  """
  @spec version() :: String.t()
  def version, do: @version

  @doc """
  Issue a raw request against the JSON API.

  Returns the full `Req.Response` so callers can read fields not yet
  modeled by the typed resource modules (or access response metadata
  like ETags, custom headers, etc.).

  `path` can be a string (`"/packages/jason"`) or a list of segments
  that get strict RFC 3986 path-segment encoding applied
  (`["packages", "user@example.com"]`).

  All credentials, base URL, and `req_options` come from `config`.
  Per-call `opts` are merged into the Req request (so you can pass
  `:params`, `:json`, `:headers`, `:body`, etc.).

  ## Examples

      {:ok, resp} = HexApi.request(config, :get, ["packages", "jason"])
      resp.body["latest_version"]

      {:ok, resp} =
        HexApi.request(config, :post, ["short_url"], json: %{"url" => "..."})
  """
  @spec request(Config.t() | keyword(), atom(), String.t() | [term()], keyword()) ::
          {:ok, Req.Response.t()} | {:error, Error.t()}
  def request(config_or_opts, method, path, opts \\ []) do
    config = Config.ensure(config_or_opts)
    safe_opts = Client.sanitize_escape_hatch_opts(opts)

    case config |> Client.build() |> Client.request(method, normalize_path(path), safe_opts) do
      {:ok, _body, resp} -> {:ok, resp}
      {:error, _} = err -> err
    end
  end

  @doc """
  Issue a raw request against the Repository API (`repo.hex.pm`).

  Like `request/4` but targets `config.repo_url` and uses `:repo_key`
  for auth (anonymous when `:repo_key` is unset — the JSON API
  `:api_key` is never sent here). The response body is **not**
  decoded — you get raw bytes. Signed payloads are **not** verified;
  if you need signature verification on a custom path, pass the bytes
  to `HexApi.Signature.verify/2` yourself.

  ## Examples

      {:ok, resp} = HexApi.repository_request(config, :get, "/public_key")
      resp.body  # PEM-encoded RSA public key
  """
  @spec repository_request(Config.t() | keyword(), atom(), String.t() | [term()], keyword()) ::
          {:ok, Req.Response.t()} | {:error, Error.t()}
  def repository_request(config_or_opts, method, path, opts \\ []) do
    config = Config.ensure(config_or_opts)
    safe_opts = Client.sanitize_escape_hatch_opts(opts)
    req = Client.build_repository(config)

    case Client.request(req, method, normalize_path(path), safe_opts) do
      {:ok, _body, resp} -> {:ok, resp}
      {:error, _} = err -> err
    end
  end

  @doc """
  Return a redacted string representation of a `Req.Response`.

  `request/4` and `repository_request/4` are intentional escape
  hatches and return raw `Req.Response` structs whose bodies and
  headers are NOT auto-redacted. This matters because some endpoints
  echo credentials back in the response body (`POST /api/keys`
  returns the new key's `secret`; `POST /api/oauth/token` returns
  `access_token`/`refresh_token`). If you log the raw response, you
  leak.

  Use this helper to get a safe printable form:

      {:ok, response} = HexApi.request(config, :post, ["keys"], json: ...)
      Logger.info("hex.pm: " <> HexApi.inspect_response(response))

  Sensitive keys (`access_token`, `refresh_token`, `api_key`,
  `secret`, `password`, `authorization`, ...) are replaced with
  `"[REDACTED]"`. The redactor walks nested maps, lists, and headers.
  """
  @spec inspect_response(Req.Response.t(), keyword()) :: String.t()
  def inspect_response(%Req.Response{} = response, opts \\ []) do
    response
    |> Map.from_struct()
    |> Redactor.redact()
    |> inspect(opts)
  end

  defp normalize_path(path) when is_binary(path), do: path
  defp normalize_path(path) when is_list(path), do: Client.path(path)
end
