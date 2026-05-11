defmodule HexApi.ShortUrl do
  @moduledoc """
  Create short hex.pm URLs.

  hex.pm's short-URL service returns a single `url` field containing
  the shortened URL (`https://hex.pm/l/<code>`). This module returns
  that string directly — there's no second field to model.
  """

  alias HexApi.{Client, Config, Error}

  @doc """
  Create a short URL for an existing hex.pm URL.

  Returns the shortened URL as a string.

  ## Examples

      iex> # HexApi.ShortUrl.create(config, "https://hex.pm/packages/jason/1.4.0")
      iex> # {:ok, "https://hex.pm/l/abcde"}
  """
  @spec create(Config.t() | keyword(), String.t()) :: {:ok, String.t()} | {:error, Error.t()}
  def create(config_or_opts, url) when is_binary(url) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.post(Client.path(["short_url"]), json: %{"url" => url})
    |> case do
      {:ok, %{"url" => short}, _resp} when is_binary(short) ->
        {:ok, short}

      {:ok, _other, resp} ->
        {:error,
         Error.new(:invalid_response, "expected a JSON object with a `url` field", %{
           status: resp.status,
           body: resp.body
         })}

      {:error, _} = err ->
        err
    end
  end
end
