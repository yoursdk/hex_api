defmodule HexApi.Repository.Release do
  @moduledoc """
  A single release entry in the `/packages/<name>` registry payload.

  ## Checksums

  Both checksums are SHA-256, returned as raw 32-byte binaries:

    * `outer_checksum` — hash of the `.tar` bytes downloaded from
      `/tarballs/<n>-<v>.tar`. Use this with
      `HexApi.Repository.fetch_tarball/4` `:expected_checksum`.
    * `inner_checksum` — hash of the `contents.tar.gz` inside the
      tarball. Verifies the unpacked content rather than the archive
      framing.

  Use `outer_checksum_hex/1` and `inner_checksum_hex/1` for hex-encoded
  string forms.
  """

  alias HexApi.Repository.Dependency

  @type retirement :: %{
          required(:reason) => atom(),
          optional(:message) => String.t()
        }

  @type t :: %__MODULE__{
          version: String.t(),
          inner_checksum: binary(),
          outer_checksum: binary(),
          dependencies: [Dependency.t()],
          retired: retirement() | nil,
          raw: map()
        }

  defstruct [:version, :inner_checksum, :outer_checksum, :retired, dependencies: [], raw: %{}]

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      version: Map.get(m, :version) |> to_str(),
      inner_checksum: Map.get(m, :inner_checksum),
      outer_checksum: Map.get(m, :outer_checksum),
      dependencies: m |> Map.get(:dependencies, []) |> Enum.map(&Dependency.from_map/1),
      retired: parse_retired(Map.get(m, :retired)),
      raw: m
    }
  end

  @doc "Hex-encoded form of `outer_checksum`."
  @spec outer_checksum_hex(t()) :: String.t()
  def outer_checksum_hex(%__MODULE__{outer_checksum: bin}) when is_binary(bin),
    do: Base.encode16(bin, case: :lower)

  @doc "Hex-encoded form of `inner_checksum`."
  @spec inner_checksum_hex(t()) :: String.t()
  def inner_checksum_hex(%__MODULE__{inner_checksum: bin}) when is_binary(bin),
    do: Base.encode16(bin, case: :lower)

  defp parse_retired(nil), do: nil
  defp parse_retired(:undefined), do: nil

  defp parse_retired(%{} = m) do
    Map.take(m, [:reason, :message])
  end

  defp parse_retired(_), do: nil

  defp to_str(s) when is_binary(s), do: s
  defp to_str(nil), do: nil
  defp to_str(other), do: to_string(other)
end
