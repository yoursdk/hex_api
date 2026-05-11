defmodule HexApi.Repository.VersionList do
  @moduledoc """
  An entry in the `/versions` registry payload.

  `versions` and `retired` are parallel lists: `Enum.at(retired, i)`
  is the index back into `versions` of a retired version. `retired/1`
  returns just the retired version strings for convenience.
  """

  @type t :: %__MODULE__{
          name: String.t(),
          versions: [String.t()],
          retired: [non_neg_integer()],
          raw: map()
        }

  defstruct name: nil, versions: [], retired: [], raw: %{}

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      name: Map.get(m, :name) |> to_str(),
      versions: Map.get(m, :versions, []) |> Enum.map(&to_str/1),
      retired: Map.get(m, :retired, []),
      raw: m
    }
  end

  @doc """
  Return just the retired version strings.
  """
  @spec retired_versions(t()) :: [String.t()]
  def retired_versions(%__MODULE__{versions: versions, retired: indices}) do
    indices
    |> Enum.map(&Enum.at(versions, &1))
    |> Enum.reject(&is_nil/1)
  end

  defp to_str(s) when is_binary(s), do: s
  defp to_str(nil), do: nil
  defp to_str(other), do: to_string(other)
end
