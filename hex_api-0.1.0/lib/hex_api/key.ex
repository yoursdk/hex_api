defmodule HexApi.Key do
  @moduledoc """
  API keys.

  hex.pm has two key surfaces:

    * **User keys** — `/api/keys`. Created with HTTP Basic auth (user's
      hex.pm username/password) plus an optional TFA `:otp` code. The
      `:secret` is returned only once on creation.
    * **Organization keys** — `/api/orgs/<org>/keys`. Used to read
      private organization packages from the Repository API. Pass
      `:organization` in opts to target these.

  ## Permissions

  When creating a key, pass `permissions` as a list of maps:

      [%{"domain" => "api", "resource" => "read"}]

  Common shapes:

    * `%{"domain" => "api", "resource" => "read"}`
    * `%{"domain" => "api", "resource" => "write"}`
    * `%{"domain" => "package", "resource" => "<name>"}`
    * `%{"domain" => "repository", "resource" => "<repo>"}`
  """

  alias HexApi.{Client, Config, Error}

  @type t :: %__MODULE__{
          name: String.t() | nil,
          secret: String.t() | nil,
          authing_key: boolean() | nil,
          permissions: [map()] | nil,
          revoked_at: String.t() | nil,
          last_use: map() | nil,
          url: String.t() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [
    :name,
    :secret,
    :authing_key,
    :permissions,
    :revoked_at,
    :last_use,
    :url,
    :inserted_at,
    :updated_at,
    raw: %{}
  ]

  @doc """
  List keys.

  ## Options
    * `:organization` — list org-scoped keys for the given organization.
  """
  @spec list(Config.t() | keyword(), keyword()) :: {:ok, [t()]} | {:error, Error.t()}
  def list(config_or_opts, opts \\ []) do
    config = Config.ensure(config_or_opts)
    list_path(config, Client.path(org_prefix(opts) ++ ["keys"]))
  end

  @doc "Fetch a single key by name."
  @spec get(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, name, opts \\ []) when is_binary(name) do
    config = Config.ensure(config_or_opts)
    get_path(config, Client.path(org_prefix(opts) ++ ["keys", name]))
  end

  @doc """
  Create a key.

  Typically called with `Config` carrying `:basic_auth` and an `:otp`
  if the account has 2FA enabled.

  ## Options
    * `:organization` — create an org-scoped key.
  """
  @spec create(Config.t() | keyword(), String.t(), [map()], keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def create(config_or_opts, name, permissions, opts \\ [])
      when is_binary(name) and is_list(permissions) do
    config = Config.ensure(config_or_opts)

    body = %{
      "name" => name,
      "permissions" => stringify_permissions(permissions)
    }

    path = Client.path(org_prefix(opts) ++ ["keys"])

    config
    |> Client.build()
    |> Client.post(path, json: body)
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Revoke a key by name.
  """
  @spec delete(Config.t() | keyword(), String.t(), keyword()) :: :ok | {:error, Error.t()}
  def delete(config_or_opts, name, opts \\ []) when is_binary(name) do
    config = Config.ensure(config_or_opts)
    delete_path(config, Client.path(org_prefix(opts) ++ ["keys", name]))
  end

  @doc """
  Revoke all keys visible to the authenticated account.
  """
  @spec delete_all(Config.t() | keyword(), keyword()) :: :ok | {:error, Error.t()}
  def delete_all(config_or_opts, opts \\ []) do
    config = Config.ensure(config_or_opts)
    delete_path(config, Client.path(org_prefix(opts) ++ ["keys"]))
  end

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      name: m["name"],
      secret: m["secret"],
      authing_key: m["authing_key"],
      permissions: m["permissions"],
      revoked_at: m["revoked_at"],
      last_use: m["last_use"],
      url: m["url"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
  end

  defp list_path(config, path) do
    config
    |> Client.build()
    |> Client.get(path)
    |> case do
      {:ok, body, _resp} when is_list(body) -> {:ok, Enum.map(body, &from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  defp get_path(config, path) do
    config
    |> Client.build()
    |> Client.get(path)
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  defp delete_path(config, path) do
    config
    |> Client.build()
    |> Client.delete(path)
    |> case do
      {:ok, _body, _resp} -> :ok
      {:error, _} = err -> err
    end
  end

  defp org_prefix(opts) do
    case Keyword.get(opts, :organization) do
      nil -> []
      "" -> []
      org -> ["orgs", org]
    end
  end

  defp stringify_permissions(permissions) do
    Enum.map(permissions, fn permission ->
      Map.new(permission, fn {k, v} -> {to_string(k), to_string(v)} end)
    end)
  end

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array of keys", %{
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
