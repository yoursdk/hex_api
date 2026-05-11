defmodule HexApi.Auth do
  @moduledoc """
  Permission probe.

  Tests whether the authenticated credential on a `Config` can access
  a `(domain, resource)` pair. Useful before attempting a write to
  avoid spending a 422/403 round trip.
  """

  alias HexApi.{Client, Config, Error}

  @doc """
  Test a permission.

  Returns `:ok` when the server responds 204 (allowed), or
  `{:error, %HexApi.Error{type: :forbidden}}` when not. Non-auth
  failures (network, 5xx, ...) are surfaced unchanged.

  ## Examples

      HexApi.Auth.test(config, "api", "read")
      HexApi.Auth.test(config, "repository", "acme")
      HexApi.Auth.test(config, "package", "my_pkg")
  """
  @spec test(Config.t() | keyword(), String.t(), String.t()) :: :ok | {:error, Error.t()}
  def test(config_or_opts, domain, resource)
      when is_binary(domain) and is_binary(resource) do
    config = Config.ensure(config_or_opts)

    config
    |> Client.build()
    |> Client.get(Client.path(["auth"]), params: [domain: domain, resource: resource])
    |> case do
      {:ok, _body, _resp} -> :ok
      {:error, _} = err -> err
    end
  end
end
