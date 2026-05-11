defmodule HexApi.Organization do
  @moduledoc """
  hex.pm organizations.

  Organizations own private repositories. Listing/getting orgs requires
  authentication (the caller must be a member).
  """

  alias HexApi.{AuditEntry, Client, Config, Error}

  @type t :: %__MODULE__{
          name: String.t() | nil,
          billing_active: boolean() | nil,
          seats: integer() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [:name, :billing_active, :seats, :inserted_at, :updated_at, raw: %{}]

  @doc "List organizations the authenticated user belongs to."
  @spec list(Config.t() | keyword()) :: {:ok, [t()]} | {:error, Error.t()}
  def list(config_or_opts) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["orgs"]))
    |> case do
      {:ok, body, _resp} when is_list(body) -> {:ok, Enum.map(body, &from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc "Fetch a single organization by name."
  @spec get(Config.t() | keyword(), String.t()) :: {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, name) when is_binary(name) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["orgs", name]))
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Update the billing seat count for an organization.
  """
  @spec update_seats(Config.t() | keyword(), String.t(), pos_integer()) ::
          {:ok, t()} | {:error, Error.t()}
  def update_seats(config_or_opts, name, seats)
      when is_binary(name) and is_integer(seats) and seats > 0 do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :update_seats) do
      config
      |> Client.build()
      |> Client.post(Client.path(["orgs", name]), json: %{"seats" => seats})
      |> case do
        {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
        {:ok, _, resp} -> {:error, invalid_response(resp)}
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Audit log entries for an organization.

  ## Options
    * `:page` — 1-based page number.
  """
  @spec audit_logs(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, [AuditEntry.t()]} | {:error, Error.t()}
  def audit_logs(config_or_opts, name, opts \\ []) when is_binary(name) do
    config = Config.ensure(config_or_opts)
    params = Keyword.take(opts, [:page])

    config
    |> Client.build()
    |> Client.get(Client.path(["orgs", name, "audit-logs"]), params: params)
    |> case do
      {:ok, body, _} when is_list(body) -> {:ok, Enum.map(body, &AuditEntry.from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      name: m["name"],
      billing_active: m["billing_active"],
      seats: m["seats"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
  end

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array", %{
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
