defmodule HexApi.User do
  @moduledoc """
  hex.pm user accounts.
  """

  alias HexApi.{AuditEntry, Client, Config, Error}

  @type t :: %__MODULE__{
          username: String.t() | nil,
          email: String.t() | nil,
          full_name: String.t() | nil,
          handles: map() | nil,
          packages: [map()] | nil,
          url: String.t() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [
    :username,
    :email,
    :full_name,
    :handles,
    :packages,
    :url,
    :inserted_at,
    :updated_at,
    raw: %{}
  ]

  @doc """
  Fetch the currently authenticated user.
  """
  @spec me(Config.t() | keyword()) :: {:ok, t()} | {:error, Error.t()}
  def me(config_or_opts) do
    config = Config.ensure(config_or_opts)
    get_path(config, Client.path(["users", "me"]))
  end

  @doc """
  Fetch a user by username or email.
  """
  @spec get(Config.t() | keyword(), String.t()) :: {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, username_or_email) when is_binary(username_or_email) do
    config = Config.ensure(config_or_opts)
    get_path(config, Client.path(["users", username_or_email]))
  end

  @doc """
  Register a new user.

  ## Params (keyword or map)

    * `:username` — desired username.
    * `:password` — initial password.
    * `:email` — primary email address.
    * `:full_name` — optional display name.
  """
  @spec create(Config.t() | keyword(), keyword() | map()) ::
          {:ok, t()} | {:error, Error.t()}
  def create(config_or_opts, params) do
    config = Config.ensure(config_or_opts)
    body = params |> Enum.into(%{}) |> Map.new(fn {k, v} -> {to_string(k), v} end)

    config
    |> Client.build()
    |> Client.post(Client.path(["users"]), json: body)
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Trigger a password reset email for a user.
  """
  @spec reset_password(Config.t() | keyword(), String.t()) :: :ok | {:error, Error.t()}
  def reset_password(config_or_opts, username_or_email)
      when is_binary(username_or_email) do
    config = Config.ensure(config_or_opts)

    case config
         |> Client.build()
         |> Client.post(Client.path(["users", username_or_email, "reset"]), json: %{}) do
      {:ok, _, _} -> :ok
      {:error, _} = err -> err
    end
  end

  @doc """
  Audit log entries for the authenticated user.

  ## Options

    * `:page` — 1-based page number.
  """
  @spec audit_logs(Config.t() | keyword(), keyword()) ::
          {:ok, [AuditEntry.t()]} | {:error, Error.t()}
  def audit_logs(config_or_opts, opts \\ []) do
    config = Config.ensure(config_or_opts)
    params = Keyword.take(opts, [:page])

    config
    |> Client.build()
    |> Client.get(Client.path(["users", "me", "audit-logs"]), params: params)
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
      username: m["username"],
      email: m["email"],
      full_name: m["full_name"],
      handles: m["handles"],
      packages: m["packages"],
      url: m["url"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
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

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array of audit entries", %{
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
