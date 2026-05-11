defmodule HexApi.Release do
  @moduledoc """
  Package releases on hex.pm.

  Covers both reading release metadata and the write side: publishing,
  deleting, and retiring releases.

  Publishing requires credentials (`:access_token`, `:api_key`, or
  `:basic_auth`) on the `Config`. The tarball passed to `publish/3` or
  `create/4` is a raw `.tar` package archive (the format produced by
  `mix hex.build`), not a gzip.

  > #### Curated view {: .info}
  >
  > The struct surfaces a snapshot of hex.pm's response shape. Use
  > `HexApi.request/4` for fields not yet modeled here.
  """

  alias HexApi.{Client, Config, Error}

  @type t :: %__MODULE__{
          version: String.t(),
          has_docs: boolean() | nil,
          docs_html_url: String.t() | nil,
          html_url: String.t() | nil,
          url: String.t() | nil,
          package_url: String.t() | nil,
          requirements: map() | nil,
          retirement: map() | nil,
          meta: map() | nil,
          checksum: String.t() | nil,
          downloads: integer() | nil,
          publisher: map() | nil,
          inserted_at: String.t() | nil,
          updated_at: String.t() | nil,
          raw: map()
        }

  defstruct [
    :version,
    :has_docs,
    :docs_html_url,
    :html_url,
    :url,
    :package_url,
    :requirements,
    :retirement,
    :meta,
    :checksum,
    :downloads,
    :publisher,
    :inserted_at,
    :updated_at,
    raw: %{}
  ]

  @retirement_reasons ~w(other invalid security deprecated renamed)
  @release_query_params [:downloads, :downloads_after, :downloads_before]

  @doc """
  Fetch a single release by package name and version.

  ## Options

    * `:downloads`, `:downloads_after`, `:downloads_before` — include
      downloads breakdowns.
    * `:repository` — fetch from a private organization repo.
  """
  @spec get(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def get(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)
    path = Client.path(repo_prefix(opts) ++ ["packages", name, "releases", version])
    params = Keyword.take(opts, @release_query_params)

    config
    |> Client.build()
    |> Client.get(path, params: params)
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Publish a release via `/api/publish`.

  hex.pm reads the package name and version from the tarball.

  ## Options

    * `:replace` — replace an existing release with the same version
      (within the 1-hour grace window). Default `false`.
    * `:repository` — publish into a private organization repo.
  """
  @spec publish(Config.t() | keyword(), binary(), keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def publish(config_or_opts, tarball, opts \\ []) when is_binary(tarball) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :publish) do
      path = Client.path(repo_prefix(opts) ++ ["publish"])
      upload(config, path, tarball, opts)
    end
  end

  @doc """
  Publish a release at the named-package endpoint
  `/api/packages/:name/releases`.

  Functionally equivalent to `publish/3` but the name is in the URL
  rather than read from the tarball.
  """
  @spec create(Config.t() | keyword(), String.t(), binary(), keyword()) ::
          {:ok, t()} | {:error, Error.t()}
  def create(config_or_opts, name, tarball, opts \\ [])
      when is_binary(name) and is_binary(tarball) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :create_release) do
      path = Client.path(repo_prefix(opts) ++ ["packages", name, "releases"])
      upload(config, path, tarball, opts)
    end
  end

  @doc """
  Delete a release.

  Only allowed within hex.pm's grace window (1 hour after publish).
  """
  @spec delete(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          :ok | {:error, Error.t()}
  def delete(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :delete_release) do
      path = Client.path(repo_prefix(opts) ++ ["packages", name, "releases", version])

      case config |> Client.build() |> Client.delete(path) do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Retire a release.

  ## Params

    * `reason` — one of `:other`, `:invalid`, `:security`,
      `:deprecated`, `:renamed`.
    * `message` — short human-readable explanation (optional).

  ## Options

    * `:repository` — retire a release in a private organization repo.
  """
  @spec retire(
          Config.t() | keyword(),
          String.t(),
          String.t(),
          atom(),
          String.t() | nil,
          keyword()
        ) :: :ok | {:error, Error.t()}
  def retire(config_or_opts, name, version, reason, message \\ nil, opts \\ [])
      when is_binary(name) and is_binary(version) and is_atom(reason) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :retire),
         :ok <- validate_retirement_reason(reason) do
      path =
        Client.path(repo_prefix(opts) ++ ["packages", name, "releases", version, "retire"])

      body = %{"reason" => to_string(reason)} |> maybe_put("message", message)

      case config |> Client.build() |> Client.post(path, json: body) do
        {:ok, _, _} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  defp validate_retirement_reason(reason) do
    if to_string(reason) in @retirement_reasons do
      :ok
    else
      {:error,
       Error.new(:config_invalid, "invalid retirement reason: #{inspect(reason)}", %{
         allowed: @retirement_reasons
       })}
    end
  end

  @doc """
  Un-retire a release.
  """
  @spec unretire(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          :ok | {:error, Error.t()}
  def unretire(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :unretire) do
      path = Client.path(repo_prefix(opts) ++ ["packages", name, "releases", version, "retire"])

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
      version: m["version"],
      has_docs: m["has_docs"],
      docs_html_url: m["docs_html_url"],
      html_url: m["html_url"],
      url: m["url"],
      package_url: m["package_url"],
      requirements: m["requirements"],
      retirement: m["retirement"],
      meta: m["meta"],
      checksum: m["checksum"],
      downloads: m["downloads"],
      publisher: m["publisher"],
      inserted_at: m["inserted_at"],
      updated_at: m["updated_at"],
      raw: m
    }
  end

  defp upload(%Config{} = config, path, tarball, opts) do
    replace? = Keyword.get(opts, :replace, false)
    params = [replace: replace?]

    headers = [
      {"content-type", "application/octet-stream"},
      {"content-length", Integer.to_string(byte_size(tarball))}
    ]

    config
    |> Client.build()
    |> Client.post(path, headers: headers, body: tarball, params: params)
    |> case do
      {:ok, body, _resp} when is_map(body) -> {:ok, from_map(body)}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  defp repo_prefix(opts) do
    case Keyword.get(opts, :repository) do
      nil -> []
      "" -> []
      repo -> ["repos", repo]
    end
  end

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, value), do: Map.put(map, key, value)

  defp invalid_response(resp) do
    Error.new(:invalid_response, "expected a JSON object", %{
      status: resp.status,
      body: resp.body
    })
  end
end
