defmodule HexApi.Repository.Dependency do
  @moduledoc """
  A dependency declared by a release in the `/packages/<name>` payload.
  """

  @type t :: %__MODULE__{
          package: String.t(),
          requirement: String.t(),
          optional: boolean(),
          app: String.t() | nil,
          repository: String.t() | nil,
          raw: map()
        }

  defstruct [:package, :requirement, :app, :repository, optional: false, raw: %{}]

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      package: Map.get(m, :package) |> to_str(),
      requirement: Map.get(m, :requirement) |> to_str(),
      optional: Map.get(m, :optional, false) || false,
      app: Map.get(m, :app) |> to_str(),
      repository: Map.get(m, :repository) |> to_str(),
      raw: m
    }
  end

  defp to_str(s) when is_binary(s), do: s
  defp to_str(nil), do: nil
  defp to_str(other), do: to_string(other)
end
