defmodule HexApi.Repository.PackageRef do
  @moduledoc """
  An entry in the `/names` registry payload.
  """

  @type t :: %__MODULE__{
          name: String.t(),
          updated_at: %{seconds: integer(), nanos: integer()} | nil,
          updated_at_unix: integer() | nil,
          raw: map()
        }

  defstruct [:name, :updated_at, :updated_at_unix, raw: %{}]

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      name: Map.get(m, :name) |> to_str(),
      updated_at: Map.get(m, :updated_at),
      updated_at_unix: Map.get(m, :updated_at_unix),
      raw: m
    }
  end

  defp to_str(s) when is_binary(s), do: s
  defp to_str(nil), do: nil
  defp to_str(other), do: to_string(other)
end
