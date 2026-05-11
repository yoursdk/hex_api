defmodule HexApi.OrganizationMember do
  @moduledoc """
  Organization member management.

  Roles:

    * `:admin` — full control of the organization (members, billing, keys).
    * `:write` — publish to and read from the organization's repo.
    * `:read` — read-only access to the organization's repo.
  """

  alias HexApi.{Client, Config, Error}

  @type role :: :admin | :write | :read

  @type t :: %__MODULE__{
          username: String.t() | nil,
          email: String.t() | nil,
          role: String.t() | nil,
          url: String.t() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [:username, :email, :role, :url, :inserted_at, :updated_at, raw: %{}]

  @valid_roles ~w(admin write read)

  @doc "List members of an organization."
  @spec list(Config.t() | keyword(), String.t()) :: {:ok, [t()]} | {:error, Error.t()}
  def list(config_or_opts, org) when is_binary(org) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["orgs", org, "members"]))
    |> case do
      {:ok, body, _} when is_list(body) -> {:ok, Enum.map(body, &from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc "Get one organization member by username or email."
  @spec get(Config.t() | keyword(), String.t(), String.t()) ::
          {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, org, username_or_email)
      when is_binary(org) and is_binary(username_or_email) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["orgs", org, "members", username_or_email]))
    |> case do
      {:ok, body, _} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Add a member to an organization.

  `role` is one of `:admin`, `:write`, `:read`.
  """
  @spec add(Config.t() | keyword(), String.t(), String.t(), role()) ::
          :ok | {:error, Error.t()}
  def add(config_or_opts, org, username_or_email, role)
      when is_binary(org) and is_binary(username_or_email) and is_atom(role) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :add_member),
         :ok <- validate_role(role) do
      body = %{"name" => username_or_email, "role" => to_string(role)}

      config
      |> Client.build()
      |> Client.post(Client.path(["orgs", org, "members"]), json: body)
      |> case do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Update a member's role.
  """
  @spec update(Config.t() | keyword(), String.t(), String.t(), role()) ::
          :ok | {:error, Error.t()}
  def update(config_or_opts, org, username_or_email, role)
      when is_binary(org) and is_binary(username_or_email) and is_atom(role) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :update_member),
         :ok <- validate_role(role) do
      config
      |> Client.build()
      |> Client.post(Client.path(["orgs", org, "members", username_or_email]),
        json: %{"role" => to_string(role)}
      )
      |> case do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  defp validate_role(role) do
    if to_string(role) in @valid_roles do
      :ok
    else
      {:error,
       Error.new(:config_invalid, "invalid role: #{inspect(role)}", %{allowed: @valid_roles})}
    end
  end

  @doc "Remove a member from an organization."
  @spec remove(Config.t() | keyword(), String.t(), String.t()) ::
          :ok | {:error, Error.t()}
  def remove(config_or_opts, org, username_or_email)
      when is_binary(org) and is_binary(username_or_email) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :remove_member) do
      config
      |> Client.build()
      |> Client.delete(Client.path(["orgs", org, "members", username_or_email]))
      |> case do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      username: m["username"],
      email: m["email"],
      role: m["role"],
      url: m["url"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
  end

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array of members", %{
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
