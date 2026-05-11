defmodule HexApi.OAuth.DeviceAuthorization do
  @moduledoc """
  The response from `HexApi.OAuth.device_authorization/3`.

  Display the `:user_code` and `:verification_uri` (or the combined
  `:verification_uri_complete`) to the user, then poll the token
  endpoint with `HexApi.OAuth.poll_token/3` every `:interval`
  seconds (default 5) until the user approves or the
  device code expires (`:expires_in` seconds).
  """

  @type t :: %__MODULE__{
          device_code: String.t() | nil,
          user_code: String.t() | nil,
          verification_uri: String.t() | nil,
          verification_uri_complete: String.t() | nil,
          expires_in: pos_integer() | nil,
          interval: pos_integer() | nil
        }

  defstruct [
    :device_code,
    :user_code,
    :verification_uri,
    :verification_uri_complete,
    :expires_in,
    :interval
  ]

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      device_code: m["device_code"],
      user_code: m["user_code"],
      verification_uri: m["verification_uri"],
      verification_uri_complete: m["verification_uri_complete"],
      expires_in: m["expires_in"],
      interval: m["interval"]
    }
  end
end
