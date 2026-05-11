# HexApi

An Elixir SDK for [hex.pm](https://hex.pm), built on [Req](https://hex.pm/packages/req).

Covers both:

- The **JSON API** at `https://hex.pm/api` — packages, releases, owners, keys, users, organizations, OAuth, audit logs, docs.
- The signed **Repository API** at `https://repo.hex.pm` — the registry that `mix deps.get` resolves against. Signed protobuf responses; this SDK verifies signatures by default against hex.pm's bundled public key.

No `:httpc`, no global state.

## Installation

```elixir
def deps do
  [
    {:hex_api, "~> 0.1.0"}
  ]
end
```

## Quick start

```elixir
config = HexApi.Config.new()

{:ok, package}  = HexApi.Package.get(config, "jason")
{:ok, results}  = HexApi.Package.search(config, "phoenix")
{:ok, releases} = HexApi.Repository.fetch_package(config, "jason")

# Verified tarball download
[release | _] = releases

{:ok, bytes} =
  HexApi.Repository.fetch_tarball(config, "jason", release.version,
    expected_checksum: release.outer_checksum
  )
```

## Authentication

Four credential modes, evaluated in order: `:access_token` → `:api_key` → `:basic_auth` → anonymous.

```elixir
# OAuth bearer (recommended for short-lived)
authed = HexApi.Config.new(access_token: token)

# Classic Hex API key
authed = HexApi.Config.new(api_key: System.fetch_env!("HEX_API_KEY"))

# Basic auth + 2FA (for minting keys/tokens)
auth = HexApi.Config.new(basic_auth: {"alice", "hunter2"}, otp: "123456")

# Environment fallback (HEX_API_KEY, HEX_ACCESS_TOKEN, HEX_API_OTP, HEX_REPO_KEY)
HexApi.Config.new(from_env: true)
```

## OAuth

```elixir
config = HexApi.Config.new()

# Device flow (CLIs, headless)
{:ok, da} = HexApi.OAuth.device_authorization(config, ["api", "repository"])
IO.puts("Visit #{da.verification_uri_complete}")

{:ok, token} = HexApi.OAuth.poll_token(config, da.device_code)

# Client credentials (API key -> short-lived token)
{:ok, token} = HexApi.OAuth.client_credentials_token(config, api_key, "api")

# Refresh
{:ok, token} = HexApi.OAuth.refresh_token(config, token.refresh_token)

# Authorization code + PKCE (web apps)
url = HexApi.OAuth.authorize_url(config, redirect_uri, scopes, code_challenge, state: nonce)
# ... user comes back with ?code=... ...
{:ok, token} = HexApi.OAuth.exchange_code(config, code, redirect_uri, code_verifier)

# Revoke
:ok = HexApi.OAuth.revoke_token(config, token.access_token)
```

## Publishing

```elixir
authed = HexApi.Config.new(api_key: key)

{:ok, _release} = HexApi.Release.publish(authed, File.read!("pkg-1.0.0.tar"))

# Or the named-package endpoint
{:ok, _release} = HexApi.Release.create(authed, "pkg", File.read!("pkg-1.0.0.tar"))

# Lifecycle
:ok = HexApi.Release.retire(authed, "pkg", "1.0.0", :security, "CVE-XXXX")
:ok = HexApi.Release.unretire(authed, "pkg", "1.0.0")
:ok = HexApi.Release.delete(authed, "pkg", "1.0.0")

# Docs
:ok = HexApi.Doc.publish(authed, "pkg", "1.0.0", File.read!("docs.tar.gz"))
```

## Private organization repos

```elixir
config =
  HexApi.Config.new(repo_key: System.get_env("ACME_REPO_KEY"))
  |> HexApi.Config.for_organization("acme")

{:ok, releases} = HexApi.Repository.fetch_package(config, "internal_lib")
```

## Permission probes

```elixir
case HexApi.Auth.test(config, "api", "write") do
  :ok -> "we can publish"
  {:error, %HexApi.Error{type: :forbidden}} -> "we cannot"
end
```

## Audit logs

```elixir
{:ok, entries} = HexApi.Package.audit_logs(authed, "my_pkg")
{:ok, entries} = HexApi.User.audit_logs(authed)
{:ok, entries} = HexApi.Organization.audit_logs(authed, "acme", page: 2)
```

## Organization management

```elixir
{:ok, members} = HexApi.OrganizationMember.list(authed, "acme")
:ok            = HexApi.OrganizationMember.add(authed, "acme", "bob", :write)
:ok            = HexApi.OrganizationMember.update(authed, "acme", "bob", :admin)
:ok            = HexApi.OrganizationMember.remove(authed, "acme", "bob")
{:ok, org}     = HexApi.Organization.update_seats(authed, "acme", 10)
```

## File streaming

`fetch_tarball_to_file/5` and `fetch_docs_to_file/5` stream the response straight to disk — bytes never accumulate in memory.

```elixir
:ok = HexApi.Repository.fetch_tarball_to_file(config, "jason", "1.4.0", "/tmp/jason.tar")
:ok = HexApi.Repository.fetch_docs_to_file(config, "jason", "1.4.0", "/tmp/jason-docs.tar.gz")
```

Every Repository fetch is bounded by `Config.repo_max_response_size` (default 256 MB). If a response exceeds the cap, the download halts and the partial file is removed. Override per call with `:max_size`:

```elixir
:ok =
  HexApi.Repository.fetch_tarball_to_file(config, "big_pkg", "1.0.0", "/tmp/big.tar",
    max_size: 512 * 1024 * 1024
  )
```

`fetch_tarball_to_file/5` also accepts `:expected_checksum` and removes the file on mismatch.

## Repository signature verification

The Repository API (`/names`, `/versions`, `/packages/<name>`) returns signed protobuf payloads. By default, `HexApi` verifies the signature against hex.pm's bundled public key (sourced from `:hex_core.default_config/0`) before parsing the payload.

For self-hosted hexpm clones:

```elixir
config =
  HexApi.Config.new(
    repo_url: "https://repo.hex.example.com",
    repo_public_key: File.read!("priv/example_repo.pub")
  )

# Or bootstrap trust from the server itself (pin the value out of band)
{:ok, pem} = HexApi.Repository.fetch_public_key(config)
```

To disable verification entirely (not recommended):

```elixir
config = HexApi.Config.new(repo_verify?: false)
```

## Errors

All public functions return `{:ok, _} | :ok` on success and `{:error, %HexApi.Error{}}` on failure. Error types:

```
:not_found  :unauthorized  :otp_required  :invalid_totp
:forbidden  :validation_error  :rate_limited  :server_error
:network_error  :invalid_response  :signature_invalid
:checksum_mismatch  :config_invalid  :unknown_error
```

```elixir
case HexApi.Release.publish(config, tarball) do
  {:ok, release} -> release
  {:error, %HexApi.Error{type: :otp_required}} -> prompt_for_otp_and_retry()
  {:error, %HexApi.Error{type: :invalid_totp}} -> tell_user_to_try_again()
  {:error, %HexApi.Error{type: type, message: msg, status: status, url: url}} ->
    log_failure(type, msg, status, url)
end
```

## Testing

Pass a `Req.Test` plug through `:req_options`:

```elixir
Req.Test.stub(MyStub, fn conn ->
  Req.Test.json(conn, %{"name" => "jason", "downloads" => %{"all" => 1_000_000}})
end)

config = HexApi.Config.new(req_options: [plug: {Req.Test, MyStub}])

{:ok, %HexApi.Package{name: "jason"}} = HexApi.Package.get(config, "jason")
```

Live integration tests are tagged `:live` and excluded by default. Run them with:

```sh
HEX_API_LIVE=1 mix test --include live
```

## Why not `:hex_core` directly?

`:hex_core` is the canonical Erlang library for hex.pm and is excellent. Two reasons this SDK exists:

1. **HTTP layer** — `:hex_core` is wired to `:httpc` (or a callback-shaped adapter). This SDK uses Req out of the box, with retries, telemetry, and `Req.Test` stubbing all available.
2. **Idiomatic Elixir** — typed structs (`%HexApi.Package{}`, `%HexApi.Release{}`, `%HexApi.Error{}`), tagged tuples, real `@spec`s, default-on signature verification.

`:hex_core` is still a runtime dependency: this SDK uses its protobuf decoders for the Repository API. The HTTP layer is wholly Req.
