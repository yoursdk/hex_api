defmodule HexApi.Error do
  @moduledoc """
  Canonical errors returned by `HexApi`.

  All public functions return `{:error, %HexApi.Error{}}` on failure.

  ## Error types

    * `:not_found` — 404 from the JSON API.
    * `:unauthorized` — 401 with no recognized challenge (bad or
      missing credential).
    * `:otp_required` — 401 with `WWW-Authenticate: ... totp_required`.
      Retry with `:otp` set on the config.
    * `:invalid_totp` — 401 with `WWW-Authenticate: ... invalid_totp`.
      The OTP was sent but rejected.
    * `:forbidden` — 403 (the credentials are valid but lack the
      required permission for the resource).
    * `:validation_error` — 422 (the server rejected the request body).
    * `:rate_limited` — 429.
    * `:server_error` — any 5xx.
    * `:network_error` — the request never reached the server (DNS,
      connect, timeout).
    * `:invalid_response` — the response was 2xx but could not be parsed
      (malformed JSON, missing required fields).
    * `:signature_invalid` — a Repository API payload's signature did not
      verify against the configured public key.
    * `:checksum_mismatch` — a downloaded tarball's checksum did not match
      the registry-published checksum.
    * `:config_invalid` — the `Config` is missing something required for
      the call (e.g. publishing without an API key).
    * `:access_denied` — the OAuth device flow user denied the
      authorization request (RFC 8628 `access_denied`).
    * `:expired_token` — the OAuth device code expired before the user
      approved (RFC 8628 `expired_token`).
    * `:unknown_error` — fallback for unexpected status codes.
  """

  @type type ::
          :not_found
          | :unauthorized
          | :otp_required
          | :invalid_totp
          | :forbidden
          | :validation_error
          | :rate_limited
          | :server_error
          | :network_error
          | :invalid_response
          | :signature_invalid
          | :checksum_mismatch
          | :config_invalid
          | :access_denied
          | :expired_token
          | :unknown_error

  @type t :: %__MODULE__{
          type: type(),
          message: String.t(),
          status: pos_integer() | nil,
          url: String.t() | nil,
          details: map()
        }

  defexception [:type, :message, :status, :url, details: %{}]

  @doc """
  Build an error.

  `details` is a free-form map; keys vary by error type. When details
  carry `:status` or `:url`, they are also surfaced as the top-level
  fields for convenience.
  """
  @spec new(type(), String.t(), map()) :: t()
  def new(type, message, details \\ %{}) when is_atom(type) and is_binary(message) do
    %__MODULE__{
      type: type,
      message: message,
      status: Map.get(details, :status),
      url: Map.get(details, :url),
      details: details
    }
  end

  @impl true
  def message(%__MODULE__{message: msg}), do: msg

  @max_truncate 512

  @doc """
  Truncate an exception message (or any binary) to a bounded byte
  length, appending `"..."` when cut.

  Used inside `details: %{exception: ...}` to keep error structs small
  when the underlying library (e.g. `:gpb` protobuf decoder) embeds
  the full offending input in its error message.

      iex> HexApi.Error.truncate_exception("short")
      "short"

      iex> long = String.duplicate("x", 1000)
      iex> truncated = HexApi.Error.truncate_exception(long)
      iex> byte_size(truncated) <= 600 and String.ends_with?(truncated, "...")
      true
  """
  @spec truncate_exception(Exception.t() | String.t(), pos_integer()) :: String.t()
  def truncate_exception(thing, max \\ @max_truncate)

  def truncate_exception(msg, max) when is_binary(msg), do: do_truncate(msg, max)

  def truncate_exception(other, max), do: other |> Exception.message() |> do_truncate(max)

  defp do_truncate(msg, max) when byte_size(msg) <= max, do: msg
  defp do_truncate(msg, max), do: binary_part(msg, 0, max) <> "..."
end
