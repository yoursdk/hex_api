defmodule HexApi.Repo do
  @moduledoc """
  hex.pm repositories.

  A repository corresponds to a namespace on `repo.hex.pm`:

    * `hexpm` — the public hex.pm repository.
    * `<org>` — a private organization repository at
      `repo.hex.pm/repos/<org>`.

  Listing repositories requires auth — only the public `hexpm` repo and
  the orgs the caller belongs to are returned.

  > Distinct from Elixir's `Ecto.Repo`. This module wraps hex.pm's
  > `/api/repos` endpoints and is unrelated to database repos.
  """

  alias HexApi.{Client, Config, Error}

  @type t :: %__MODULE__{
          name: String.t() | nil,
          public: boolean() | nil,
          active: boolean() | nil,
          billing_active: boolean() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [:name, :public, :active, :billing_active, :inserted_at, :updated_at, raw: %{}]

  @doc "List repositories visible to the caller."
  @spec list(Config.t() | keyword()) :: {:ok, [t()]} | {:error, Error.t()}
  def list(config_or_opts) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["repos"]))
    |> case do
      {:ok, body, _resp} when is_list(body) -> {:ok, Enum.map(body, &from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc "Fetch a single repository by name."
  @spec get(Config.t() | keyword(), String.t()) :: {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, name) when is_binary(name) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["repos", name]))
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      name: m["name"],
      public: m["public"],
      active: m["active"],
      billing_active: m["billing_active"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
  end

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array of repositories", %{
      status: resp.status,
      body: resp.body
    })
  end

  defp invalid_response(resp) do
    Error.new(:invalid_response, "expected a JSON object", %{
      status: resp.status,
      body: resp.body
    })
  end
end
