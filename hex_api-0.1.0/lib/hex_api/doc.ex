defmodule HexApi.Doc do
  @moduledoc """
  Documentation tarball publishing and retrieval.

  hex.pm hosts package docs at `https://hexdocs.pm/<package>/<version>`.
  Docs are uploaded as a gzipped tar of the rendered HTML site (the
  output of `mix docs`).

  For downloading docs from `repo.hex.pm`, see
  `HexApi.Repository.fetch_docs/3`.
  """

  alias HexApi.{Client, Config, Error}

  @doc """
  Publish docs for a release.

  `tarball` is the bytes of a `.tar.gz` containing the rendered docs.

  ## Options
    * `:repository` — publish docs in a private organization repo.
  """
  @spec publish(Config.t() | keyword(), String.t(), String.t(), binary(), keyword()) ::
          :ok | {:error, Error.t()}
  def publish(config_or_opts, name, version, tarball, opts \\ [])
      when is_binary(name) and is_binary(version) and is_binary(tarball) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :publish_docs) do
      path = docs_path(name, version, opts)

      headers = [
        {"content-type", "application/octet-stream"},
        {"content-length", Integer.to_string(byte_size(tarball))}
      ]

      config
      |> Client.build()
      |> Client.post(path, headers: headers, body: tarball)
      |> case do
        {:ok, _body, _resp} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Fetch docs metadata / tarball from the JSON API.

  hex.pm typically responds with a 302 to the rendered docs tarball;
  Req follows redirects by default, so the response body is the
  tarball bytes.
  """
  @spec get(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          {:ok, binary()} | {:error, Error.t()}
  def get(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)
    path = docs_path(name, version, opts)

    config
    |> Client.build()
    |> Client.get(path, decode_body: false)
    |> case do
      {:ok, body, _resp} when is_binary(body) -> {:ok, body}
      {:ok, _, resp} -> {:error, invalid_response(resp)}
      {:error, _} = err -> err
    end
  end

  @doc """
  Remove docs for a release.
  """
  @spec delete(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          :ok | {:error, Error.t()}
  def delete(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)

    with :ok <- Config.require_credentials(config, :delete_docs) do
      path = docs_path(name, version, opts)

      case config |> Client.build() |> Client.delete(path) do
        {:ok, _body, _resp} -> :ok
        {:error, _} = err -> err
      end
    end
  end

  defp docs_path(name, version, opts) do
    case Keyword.get(opts, :repository) do
      nil -> Client.path(["packages", name, "releases", version, "docs"])
      "" -> Client.path(["packages", name, "releases", version, "docs"])
      repo -> Client.path(["repos", repo, "packages", name, "releases", version, "docs"])
    end
  end

  defp invalid_response(resp) do
    Error.new(:invalid_response, "expected binary response body", %{
      status: resp.status,
      body: resp.body
    })
  end
end
