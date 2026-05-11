defmodule HexApi.OAuth do
  @moduledoc """
  OAuth flows for hex.pm.

  Supports four grant types:

    * **Authorization code** + PKCE — interactive browser-based sign-in.
      See `authorize_url/4` and `exchange_code/5`.
    * **Device code** — for CLIs without a browser. See
      `device_authorization/3` and `poll_token/3`.
    * **Client credentials** — exchange a long-lived API key for a
      short-lived access token. See `client_credentials_token/4`.
    * **Refresh token** — extend an access token's lifetime. See
      `refresh_token/3`.

  Also covers `revoke_token/3` and `revoke_by_hash/3`.

  The Hex CLI's public OAuth client_id is the default for every flow.
  Pass `:client_id` (and optionally `:client_secret`) to use a custom
  app.
  """

  alias HexApi.{Client, Config, Error}
  alias HexApi.OAuth.{DeviceAuthorization, Token}

  @default_client_id "78ea6566-89fd-481e-a1d6-7d9d78eacca8"
  @authorize_endpoint "/oauth/authorize"
  @token_endpoint ["oauth", "token"]
  @device_endpoint ["oauth", "device_authorization"]
  @revoke_endpoint ["oauth", "revoke"]
  @revoke_by_hash_endpoint ["oauth", "revoke_by_hash"]
  @device_code_grant "urn:ietf:params:oauth:grant-type:device_code"

  @doc "Hex's public CLI OAuth client_id."
  @spec default_client_id() :: String.t()
  def default_client_id, do: @default_client_id

  @doc """
  Generate a cryptographically secure PKCE `{verifier, challenge}` pair.

  The `verifier` is 32 bytes from `:crypto.strong_rand_bytes/1` encoded
  as base64url-without-padding (43 chars, within RFC 7636's 43-128 range).
  The `challenge` is `BASE64URL(SHA256(verifier))` — the S256 method
  required by `authorize_url/5`.

  Pass `challenge` to `authorize_url/5` and keep `verifier` to send back
  to `exchange_code/5`.

      iex> {verifier, challenge} = HexApi.OAuth.generate_pkce()
      iex> byte_size(verifier)
      43
      iex> byte_size(challenge)
      43
  """
  @spec generate_pkce() :: {String.t(), String.t()}
  def generate_pkce do
    verifier = 32 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    challenge = :crypto.hash(:sha256, verifier) |> Base.url_encode64(padding: false)
    {verifier, challenge}
  end

  @doc """
  Generate a cryptographically secure random `state` nonce for CSRF
  protection in the authorization code flow.

  Returns a base64url-encoded string of the given byte length (default
  16, i.e. 128 bits of entropy → 22 chars).

  Persist the value alongside the user's session (e.g. in a signed
  cookie) and constant-time-compare it against the `state` query
  parameter on callback before calling `exchange_code/5`.

      iex> HexApi.OAuth.generate_state() |> byte_size()
      22
  """
  @spec generate_state(pos_integer()) :: String.t()
  def generate_state(bytes \\ 16) when is_integer(bytes) and bytes > 0 do
    bytes |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
  end

  @doc """
  Build the authorize URL for the browser redirect step of the
  authorization code flow.

  ## Params

    * `redirect_uri` — your registered redirect URI.
    * `scopes` — list of scope strings or `String.t()`.
    * `code_challenge` — PKCE S256 code_challenge. Use
      `generate_pkce/0` to mint a `{verifier, challenge}` pair; store
      the verifier in the session and pass it back to
      `exchange_code/5` after the redirect.

  ## Options

    * `:client_id` — defaults to `default_client_id/0`.
    * `:state` — opaque CSRF nonce. **Strongly recommended.** Use
      `generate_state/1` to mint, persist alongside the user's
      session, and constant-time-compare against the callback's
      `state` query param before exchanging the code.
    * `:api_url` — override authorize host (defaults to `config.api_url`).
  """
  @spec authorize_url(
          Config.t() | keyword(),
          String.t(),
          String.t() | [String.t()],
          String.t(),
          keyword()
        ) :: String.t()
  def authorize_url(config_or_opts, redirect_uri, scopes, code_challenge, opts \\ []) do
    config = Config.ensure(config_or_opts)
    base = Keyword.get(opts, :api_url, config.api_url)
    client_id = Keyword.get(opts, :client_id, @default_client_id)

    params =
      [
        {"response_type", "code"},
        {"client_id", client_id},
        {"redirect_uri", redirect_uri},
        {"scope", scope_string(scopes)},
        {"code_challenge", code_challenge},
        {"code_challenge_method", "S256"}
      ]
      |> maybe_append("state", opts[:state])

    base <> @authorize_endpoint <> "?" <> URI.encode_query(params)
  end

  @doc """
  Exchange an authorization code for an access token (authorization
  code grant + PKCE).
  """
  @spec exchange_code(
          Config.t() | keyword(),
          String.t(),
          String.t(),
          String.t(),
          keyword()
        ) :: {:ok, Token.t()} | {:error, Error.t()}
  def exchange_code(config_or_opts, code, redirect_uri, code_verifier, opts \\ [])
      when is_binary(code) and is_binary(redirect_uri) and is_binary(code_verifier) do
    config = Config.ensure(config_or_opts)

    params =
      %{
        "grant_type" => "authorization_code",
        "client_id" => Keyword.get(opts, :client_id, @default_client_id),
        "code" => code,
        "redirect_uri" => redirect_uri,
        "code_verifier" => code_verifier
      }
      |> maybe_put("client_secret", opts[:client_secret])
      |> maybe_put("name", opts[:name])

    token_request(config, params)
  end

  @doc """
  Start the OAuth 2.0 device authorization flow.

  Returns a `DeviceAuthorization` with a `user_code` to show the user
  and a `device_code` to poll with.
  """
  @spec device_authorization(Config.t() | keyword(), String.t() | [String.t()], keyword()) ::
          {:ok, DeviceAuthorization.t()} | {:error, Error.t()}
  def device_authorization(config_or_opts, scopes, opts \\ []) do
    config = Config.ensure(config_or_opts)

    body =
      %{
        "client_id" => Keyword.get(opts, :client_id, @default_client_id),
        "scope" => scope_string(scopes)
      }
      |> maybe_put("name", opts[:name])

    config
    |> Client.build()
    |> Client.post(Client.path(@device_endpoint), json: body)
    |> case do
      {:ok, body, _resp} when is_map(body) -> build_device_authorization(body)
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  # RFC 8628 §3.2 marks device_code, user_code, verification_uri, and
  # expires_in as REQUIRED. We enforce this at the lowest level so that
  # any caller — direct `device_authorization/3` users, internal
  # `authorize_device/3`, or anyone composing their own loop — gets a
  # tagged `:invalid_response` for a non-conformant server response
  # instead of a struct with nil fields that crashes downstream.
  defp build_device_authorization(body) do
    da = DeviceAuthorization.from_map(body)

    case validate_device_authorization(da) do
      :ok -> {:ok, da}
      {:error, _} = err -> err
    end
  end

  @doc """
  Poll the token endpoint for a device code grant.

  The server returns `400 authorization_pending` until the user
  approves. The OAuth `error` body bubbles up as the `:message` on a
  `:validation_error` until then.
  """
  @spec poll_token(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, Token.t()} | {:error, Error.t()}
  def poll_token(config_or_opts, device_code, opts \\ []) when is_binary(device_code) do
    config = Config.ensure(config_or_opts)

    params = %{
      "grant_type" => @device_code_grant,
      "device_code" => device_code,
      "client_id" => Keyword.get(opts, :client_id, @default_client_id)
    }

    token_request(config, params)
  end

  @doc """
  Exchange a Hex API key for a short-lived OAuth access token using
  the client_credentials grant.
  """
  @spec client_credentials_token(
          Config.t() | keyword(),
          String.t(),
          String.t() | [String.t()],
          keyword()
        ) :: {:ok, Token.t()} | {:error, Error.t()}
  def client_credentials_token(config_or_opts, api_key, scopes, opts \\ [])
      when is_binary(api_key) do
    config = Config.ensure(config_or_opts)

    params =
      %{
        "grant_type" => "client_credentials",
        "client_id" => Keyword.get(opts, :client_id, @default_client_id),
        "client_secret" => api_key,
        "scope" => scope_string(scopes)
      }
      |> maybe_put("name", opts[:name])

    token_request(config, params)
  end

  @doc """
  Refresh an access token using a refresh token.
  """
  @spec refresh_token(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, Token.t()} | {:error, Error.t()}
  def refresh_token(config_or_opts, refresh_token, opts \\ [])
      when is_binary(refresh_token) do
    config = Config.ensure(config_or_opts)

    params =
      %{
        "grant_type" => "refresh_token",
        "client_id" => Keyword.get(opts, :client_id, @default_client_id),
        "refresh_token" => refresh_token
      }
      |> maybe_put("client_secret", opts[:client_secret])

    token_request(config, params)
  end

  @doc """
  Revoke an access or refresh token.
  """
  @spec revoke_token(Config.t() | keyword(), String.t(), keyword()) ::
          :ok | {:error, Error.t()}
  def revoke_token(config_or_opts, token, opts \\ []) when is_binary(token) do
    config = Config.ensure(config_or_opts)

    body = %{
      "token" => token,
      "client_id" => Keyword.get(opts, :client_id, @default_client_id)
    }

    config
    |> Client.build()
    |> Client.post(Client.path(@revoke_endpoint), json: body)
    |> case do
      {:ok, _, _} -> :ok
      {:error, _} = err -> err
    end
  end

  @doc """
  Revoke a refresh token by its stored hash. Used by hex.pm admin
  flows; rarely needed by end users.
  """
  @spec revoke_by_hash(Config.t() | keyword(), String.t()) :: :ok | {:error, Error.t()}
  def revoke_by_hash(config_or_opts, token_hash) when is_binary(token_hash) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.post(Client.path(@revoke_by_hash_endpoint), json: %{"token_hash" => token_hash})
    |> case do
      {:ok, _, _} -> :ok
      {:error, _} = err -> err
    end
  end

  defp token_request(%Config{} = config, params) do
    config
    |> Client.build()
    |> Client.post(Client.path(@token_endpoint), json: params)
    |> case do
      {:ok, body, resp} -> build_token(body, resp)
      {:error, _} = err -> err
    end
  end

  # A 2xx body without a non-empty string `access_token` is a
  # protocol violation: RFC 6749 mandates 4xx for errors, but a buggy
  # server sometimes returns 200 with `{"error": "..."}` instead.
  # Treating those as success would produce a `%Token{access_token: nil}`
  # that the caller might then plant into a `Config` as the bearer
  # token. Reject before constructing the struct.
  defp build_token(%{"access_token" => at} = body, _resp)
       when is_binary(at) and at != "" do
    {:ok, Token.from_map(body)}
  end

  defp build_token(body, resp) when is_map(body) do
    {:error,
     Error.new(
       :invalid_response,
       "token endpoint returned 2xx without a valid `access_token`",
       %{body: body, status: resp.status}
     )}
  end

  defp build_token(_body, resp) do
    {:error,
     Error.new(:invalid_response, "expected a JSON object from token endpoint", %{
       status: resp.status,
       body: resp.body
     })}
  end

  @doc """
  Run the OAuth 2.0 device authorization flow to completion.

  Convenience wrapper around `device_authorization/3` and
  `poll_token/3`:

    1. Calls `device_authorization/3` to obtain device + user codes.
    2. Invokes the optional `:on_user_code` callback with the
       `%DeviceAuthorization{}` so you can display the verification
       URL/code to the user.
    3. Polls `poll_token/3` at the server-recommended interval,
       honoring RFC 8628 polling semantics:
        * `authorization_pending` — keeps polling at the current interval.
        * `slow_down` — bumps the interval by +5s.
        * `access_denied` — returns `{:error, %Error{type: :access_denied}}`.
        * `expired_token` — returns `{:error, %Error{type: :expired_token}}`.
        * Other OAuth errors — returned as `{:error, %Error{}}`.
    4. Stops polling after `da.expires_in` seconds even if the server
       hasn't yet returned `expired_token`.

  Blocks the calling process. For non-blocking use, run inside a
  `Task`.

  ## Options

    * `:on_user_code` — `(DeviceAuthorization.t() -> any())` callback
      called once after `device_authorization/3` succeeds. Typical use:

          fn da ->
            IO.puts("Visit \#{da.verification_uri_complete}")
            IO.puts("Code: \#{da.user_code}")
          end

    * `:client_id` — passed to `device_authorization/3` and `poll_token/3`.
    * `:name` — passed to `device_authorization/3`.
    * `:min_polling_interval_ms` — hard floor (in ms) for the sleep
      between polls. Defaults to `1000`. Defends against a server
      (or a test stub) that says `interval: 0`, which would otherwise
      let the loop hammer the token endpoint as a tight loop
      (verified: ~21k polls/sec without the floor).

      **TRUSTED INPUT ONLY.** A value of `0` disables the floor
      entirely; lower values weaken it. Only pass values your own
      code statically chose (e.g., `0` from a test setup). Never
      pipe this value from user input, environment variables, or
      external configuration — an attacker who controls it can
      provoke unbounded polling against the OAuth server.

      RFC 8628 SHOULD increase polling to 5s against real servers;
      production code should not lower the default.

  ## Example

      {:ok, token} =
        HexApi.OAuth.authorize_device(HexApi.Config.new(), ["api", "repository"],
          on_user_code: &IO.puts("Visit " <> &1.verification_uri_complete)
        )

      authed = HexApi.Config.new(access_token: token.access_token)
  """
  @default_min_polling_interval_ms 1000

  @spec authorize_device(Config.t() | keyword(), String.t() | [String.t()], keyword()) ::
          {:ok, Token.t()} | {:error, Error.t()}
  def authorize_device(config_or_opts, scopes, opts \\ []) do
    config = Config.ensure(config_or_opts)

    min_interval_ms =
      Keyword.get(opts, :min_polling_interval_ms, @default_min_polling_interval_ms)

    with :ok <- validate_min_polling_interval_ms(min_interval_ms),
         {:ok, da} <- device_authorization(config, scopes, opts) do
      # `device_authorization/3` has already validated all RFC 8628
      # required fields, so `da.expires_in` is guaranteed to be a
      # non-negative integer here and `da.device_code/user_code/
      # verification_uri` are non-empty binaries. `interval` is the
      # only RFC-optional field; normalize/default it.
      notify_user_code(opts, da)
      interval = nonneg_int(da.interval, 5)
      deadline = System.monotonic_time(:millisecond) + da.expires_in * 1000
      poll_device_flow(config, da, interval, deadline, min_interval_ms, opts)
    end
  end

  # `:min_polling_interval_ms` is documented as the floor in ms between
  # token polls. Reject anything that isn't a non-negative integer
  # before we use it in `max/2` (where a string or atom would silently
  # short-circuit and disable the floor).
  defp validate_min_polling_interval_ms(n) when is_integer(n) and n >= 0, do: :ok

  defp validate_min_polling_interval_ms(other) do
    {:error,
     Error.new(
       :config_invalid,
       "`min_polling_interval_ms` must be a non-negative integer",
       %{value: other}
     )}
  end

  # RFC 8628 §3.2 marks device_code, user_code, verification_uri, and
  # expires_in as REQUIRED. A server omitting any of them produces a
  # response the SDK cannot safely operate on:
  #   * missing user_code/verification_uri → on_user_code callback
  #     fires with nil values, breaking any UI that displays them
  #   * missing expires_in → silently defaults to 1800s, hiding the
  #     server bug from the caller
  # Reject these as :invalid_response rather than papering over them.
  defp validate_device_authorization(%DeviceAuthorization{} = da) do
    cond do
      not present_string?(da.device_code) ->
        invalid_da_field(:device_code, da.device_code)

      not present_string?(da.user_code) ->
        invalid_da_field(:user_code, da.user_code)

      not present_string?(da.verification_uri) ->
        invalid_da_field(:verification_uri, da.verification_uri)

      not (is_integer(da.expires_in) and da.expires_in >= 0) ->
        invalid_da_field(:expires_in, da.expires_in)

      true ->
        :ok
    end
  end

  defp present_string?(s), do: is_binary(s) and s != ""

  defp invalid_da_field(field, value) do
    {:error,
     Error.new(
       :invalid_response,
       "device authorization response is missing or has an invalid `#{field}`",
       %{field: field, value: value}
     )}
  end

  defp nonneg_int(n, _default) when is_integer(n) and n >= 0, do: n
  defp nonneg_int(_other, default), do: default

  defp notify_user_code(opts, da) do
    case opts[:on_user_code] do
      f when is_function(f, 1) -> f.(da)
      _ -> :ok
    end
  end

  defp poll_device_flow(config, da, interval, deadline, min_interval_ms, opts) do
    if past_deadline?(deadline) do
      expired_token_error()
    else
      # Two clamps:
      #   1. `max(..., min_interval_ms)` enforces the polling-rate
      #      floor so a server (or test stub) saying `interval: 0`
      #      cannot turn the loop into a tight spin (would hammer
      #      the token endpoint thousands of times per second).
      #   2. `min(..., remaining_ms)` ensures we don't oversleep
      #      past the wall-clock deadline.
      sleep_until_next_poll(interval, deadline, min_interval_ms)

      # Re-check after sleeping: scheduler jitter or a sleep clamped
      # to the exact remaining time can put us at or past the local
      # deadline. Polling now would accept a token issued AFTER our
      # promised expiry; the SDK's contract is to give up at the
      # deadline.
      if past_deadline?(deadline) do
        expired_token_error()
      else
        case poll_token(config, da.device_code, opts) do
          {:ok, %Token{} = token} ->
            {:ok, token}

          {:error, %Error{} = err} ->
            handle_device_poll_error(config, da, interval, deadline, min_interval_ms, opts, err)
        end
      end
    end
  end

  defp past_deadline?(deadline), do: System.monotonic_time(:millisecond) >= deadline

  defp sleep_until_next_poll(interval, deadline, min_interval_ms) do
    remaining_ms = deadline - System.monotonic_time(:millisecond)
    desired_ms = max(interval * 1000, min_interval_ms)
    sleep_ms = max(min(desired_ms, remaining_ms), 0)
    Process.sleep(sleep_ms)
  end

  defp expired_token_error,
    do: {:error, Error.new(:expired_token, "device authorization expired before user approved")}

  defp handle_device_poll_error(config, da, interval, deadline, min_interval_ms, opts, err) do
    case oauth_error_code(err) do
      "authorization_pending" ->
        poll_device_flow(config, da, interval, deadline, min_interval_ms, opts)

      "slow_down" ->
        poll_device_flow(config, da, interval + 5, deadline, min_interval_ms, opts)

      "access_denied" ->
        {:error, Error.new(:access_denied, "user denied the authorization request")}

      "expired_token" ->
        {:error, Error.new(:expired_token, "device code expired")}

      _ ->
        {:error, err}
    end
  end

  defp oauth_error_code(%Error{details: %{body: %{"error" => code}}}) when is_binary(code),
    do: code

  defp oauth_error_code(_), do: nil

  defp scope_string(scopes) when is_list(scopes), do: Enum.join(scopes, " ")
  defp scope_string(scope) when is_binary(scope), do: scope
  defp scope_string(scope), do: to_string(scope)

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, _key, ""), do: map
  defp maybe_put(map, key, value), do: Map.put(map, key, value)

  defp maybe_append(params, _key, nil), do: params
  defp maybe_append(params, _key, ""), do: params
  defp maybe_append(params, key, value), do: params ++ [{key, value}]

  defp invalid_response(resp) do
    Error.new(:invalid_response, "expected a JSON object", %{
      status: resp.status,
      body: resp.body
    })
  end
end
