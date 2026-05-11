defmodule HexApi.AuditEntry do
  @moduledoc """
  A single entry from a hex.pm audit log.

  Returned by:

    * `HexApi.Package.audit_logs/3`
    * `HexApi.User.audit_logs/2`
    * `HexApi.Organization.audit_logs/3`
  """

  @type t :: %__MODULE__{
          action: String.t() | nil,
          user_agent: String.t() | nil,
          params: map() | nil,
          inserted_at: String.t() | nil,
          raw: map()
        }

  defstruct [:action, :user_agent, :params, :inserted_at, raw: %{}]

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      action: m["action"],
      user_agent: m["user_agent"],
      params: m["params"],
      inserted_at: m["inserted_at"],
      raw: m
    }
  end
end
