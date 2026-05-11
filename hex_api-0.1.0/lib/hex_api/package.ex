defmodule HexApi.Package do
  @moduledoc """
  Packages on hex.pm.

  Wraps the JSON API endpoints under `/api/packages` (and the
  `/api/repos/<org>/packages` variants for private packages).

  The struct mirrors hex.pm's response shape with snake_case atom keys.
  Fields that may be absent or null are typed as `nil`-able.

  > #### Curated view {: .info}
  >
  > The struct surfaces a snapshot of hex.pm's response shape. Fields
  > hex.pm adds in the future are not on the struct until this SDK is
  > updated. For unmodeled fields, use `HexApi.request/4`:
  >
  >     {:ok, resp} = HexApi.request(config, :get, ["packages", "jason"])
  >     resp.body["security_advisories"]
  """

  alias HexApi.{AuditEntry, Client, Config, Error}

  @type t :: %__MODULE__{
          name: String.t(),
          repository: String.t() | nil,
          private: boolean() | nil,
          html_url: String.t() | nil,
          docs_html_url: String.t() | nil,
          url: String.t() | nil,
          meta: map() | nil,
          downloads: map() | nil,
          latest_version: String.t() | nil,
          latest_stable_version: String.t() | nil,
          releases: list(map()) | nil,
          retirements: map() | nil,
          configs: map() | nil,
          owners: list(map()) | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [
    :name,
    :repository,
    :private,
    :html_url,
    :docs_html_url,
    :url,
    :meta,
    :downloads,
    :latest_version,
    :latest_stable_version,
    :releases,
    :retirements,
    :configs,
    :owners,
    :inserted_at,
    :updated_at,
    raw: %{}
  ]

  @list_params [:search, :sort, :page, :per_page]

  @doc """
  List or search packages.

  Returns one page of results.

  ## Options

    * `:search` — search query (e.g. `"phoenix"`).
    * `:sort` — `"name"` | `"inserted_at"` | `"updated_at"` |
      `"total_downloads"` | `"recent_downloads"`.
    * `:page` — 1-based page number.
    * `:per_page` — items per page (server may cap).
    * `:repository` — list packages in a private organization repo.
    * `:etag` — conditional-GET via `If-None-Match`. When the server
      responds 304 Not Modified, this function returns
      `{:ok, :not_modified}` (instead of `{:ok, [%Package{}, ...]}`)
      to signal that the cached value is still current.
  """
  @spec list(Config.t() | keyword(), keyword()) ::
          {:ok, [t()]} | {:ok, :not_modified} | {:error, Error.t()}
  def list(config_or_opts, opts \\ []) do
    config = Config.ensure(config_or_opts)
    path = Client.path(repo_prefix(opts) ++ ["packages"])
    params = Keyword.take(opts, @list_params)
    req_opts = [params: params] |> with_etag(opts)

    config
    |> Client.build()
    |> Client.get(path, req_opts)
    |> case do
      {:ok, :not_modified, _resp} -> {:ok, :not_modified}
      {:ok, body, _} when is_list(body) -> {:ok, Enum.map(body, &from_map/1)}
      {:ok, _, resp} -> {:error, invalid_list_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Convenience wrapper for `list/2` with `:search` set.
  """
  @spec search(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, [t()]} | {:ok, :not_modified} | {:error, Error.t()}
  def search(config_or_opts, query, opts \\ []) when is_binary(query) do
    list(config_or_opts, Keyword.put(opts, :search, query))
  end

  @doc """
  Fetch a single package by name.

  ## Options

    * `:repository` — fetch from a private organization repo.
    * `:etag` — conditional-GET via `If-None-Match`. When the server
      responds 304 Not Modified, this function returns
      `{:ok, :not_modified}` (instead of `{:ok, %Package{}}`).
  """
  @spec get(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, t()} | {:ok, :not_modified} | {:error, Error.t()}
  def get(config_or_opts, name, opts \\ []) when is_binary(name) do
    config = Config.ensure(config_or_opts)
    path = Client.path(repo_prefix(opts) ++ ["packages", name])
    req_opts = with_etag([], opts)

    config
    |> Client.build()
    |> Client.get(path, req_opts)
    |> case do
      {:ok, :not_modified, _resp} -> {:ok, :not_modified}
      {:ok, body, _} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Audit log entries for a package.

  ## Options

    * `:page` — 1-based page number.
    * `:repository` — fetch from a private organization repo.
  """
  @spec audit_logs(Config.t() | keyword(), String.t(), keyword()) ::
          {:ok, [AuditEntry.t()]} | {:error, Error.t()}
  def audit_logs(config_or_opts, name, opts \\ []) when is_binary(name) do
    config = Config.ensure(config_or_opts)
    path = Client.path(repo_prefix(opts) ++ ["packages", name, "audit-logs"])
    params = Keyword.take(opts, [:page])

    config
    |> Client.build()
    |> Client.get(path, params: params)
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
      repository: m["repository"],
      private: m["private"],
      html_url: m["html_url"],
      docs_html_url: m["docs_html_url"],
      url: m["url"],
      meta: m["meta"],
      downloads: m["downloads"],
      latest_version: m["latest_version"],
      latest_stable_version: m["latest_stable_version"],
      releases: m["releases"],
      retirements: m["retirements"],
      configs: m["configs"],
      owners: m["owners"],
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

  defp with_etag(req_opts, opts) do
    case Keyword.get(opts, :etag) do
      nil -> req_opts
      tag -> Keyword.put(req_opts, :headers, [{"if-none-match", tag}])
    end
  end

  defp invalid_list_response(resp) do
    Error.new(:invalid_response, "expected a JSON array of packages", %{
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
