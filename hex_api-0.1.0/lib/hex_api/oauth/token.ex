defmodule HexApi.OAuth.Token do
  @moduledoc """
  An OAuth token response from hex.pm.

  Returned by `HexApi.OAuth.exchange_code/5`,
  `HexApi.OAuth.poll_token/3`, `HexApi.OAuth.refresh_token/3`, and
  `HexApi.OAuth.client_credentials_token/4`.

  Store the `:access_token` and pass it back via
  `HexApi.Config.new(access_token: token.access_token)`.
  """

  @type t :: %__MODULE__{
          access_token: String.t() | nil,
          token_type: String.t() | nil,
          expires_in: pos_integer() | nil,
          refresh_token: String.t() | nil,
          scope: String.t() | nil
        }

  defstruct [:access_token, :token_type, :expires_in, :refresh_token, :scope]

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      access_token: m["access_token"],
      token_type: m["token_type"],
      expires_in: m["expires_in"],
      refresh_token: m["refresh_token"],
      scope: m["scope"]
    }
  end
end
