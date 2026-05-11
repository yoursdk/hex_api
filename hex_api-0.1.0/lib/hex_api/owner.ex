defmodule HexApi.Owner do
  @moduledoc """
  Package owners.

  An owner is a hex.pm user with a permission level on a package:

    * `"maintainer"` — can publish, retire, and delete releases.
    * `"full"` — `maintainer` plus owner-management (add/remove other
      owners, transfer the package).

  Owner-management calls require credentials from a `"full"`-level
  owner.
  """

  alias HexApi.{Client, Config, Error}

  @type t :: %__MODULE__{
          email: String.t() | nil,
          username: String.t() | nil,
          url: String.t() | nil,
          level: String.t() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [:email, :username, :url, :level, :inserted_at, :updated_at, raw: %{}]

  @valid_levels ~w(full maintainer)

  @doc """
  List the owners of a package.
  """
  @spec list(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, [t()]} | {:error, Error.t()}
  def list(config_or_opts, name, opts \\ []) when is_binary(name) do
    config = Config.ensure(config_or_opts)
    path = Client.path(repo_prefix(opts) ++ ["packages", name, "owners"])

    config
    |> Client.build()
    |> Client.get(path)
    |> case do
      {:ok, body, _resp} when is_list(body) -> {:ok, Enum.map(body, &from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Fetch a single owner by email or username.
  """
  @spec get(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, name, email_or_username, opts \\ [])
      when is_binary(name) and is_binary(email_or_username) do
    config = Config.ensure(config_or_opts)
    path = Client.path(repo_prefix(opts) ++ ["packages", name, "owners", email_or_username])

    config
    |> Client.build()
    |> Client.get(path)
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Add an owner to a package.

  ## Options

    * `:level` — `:full` (default) or `:maintainer`.
    * `:transfer?` — when `true` and `level` is `:full`, transfers
      ownership. Default `false`.
    * `:repository` — operate on a package in a private organization repo.
  """
  @spec add(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          :ok | {:error, Error.t()}
  def add(config_or_opts, name, email_or_username, opts \\ [])
      when is_binary(name) and is_binary(email_or_username) do
    config = Config.ensure(config_or_opts)
    level = Keyword.get(opts, :level, :full)
    transfer? = Keyword.get(opts, :transfer?, false)

    with :ok <- Config.require_credentials(config, :add_owner),
         :ok <- validate_level(level) do
      path = Client.path(repo_prefix(opts) ++ ["packages", name, "owners", email_or_username])
      body = %{"level" => to_string(level), "transfer" => transfer?}

      case config |> Client.build() |> Client.put(path, json: body) do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  defp validate_level(level) do
    if to_string(level) in @valid_levels do
      :ok
    else
      {:error,
       Error.new(:config_invalid, "invalid owner level: #{inspect(level)}", %{
         allowed: @valid_levels
       })}
    end
  end

  @doc """
  Remove an owner from a package.
  """
  @spec remove(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          :ok | {:error, Error.t()}
  def remove(config_or_opts, name, email_or_username, opts \\ [])
      when is_binary(name) and is_binary(email_or_username) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :remove_owner) do
      path = Client.path(repo_prefix(opts) ++ ["packages", name, "owners", email_or_username])

      case config |> Client.build() |> Client.delete(path) do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  @doc false
  @spec from_map(map()) :: t()
  def from_map(%{} = m) do
    %__MODULE__{
      email: m["email"],
      username: m["username"],
      url: m["url"],
      level: m["level"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
  end

  defp repo_prefix(opts) do
    case Keyword.get(opts, :repository) do
      nil -> []
      "" -> []
      repo -> ["repos", repo]
    end
  end

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array of owners", %{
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
