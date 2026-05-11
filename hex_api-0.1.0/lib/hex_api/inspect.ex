defimpl Inspect, for: HexApi.Config do
  import Inspect.Algebra

  def inspect(config, opts) do
    concat(["#HexApi.Config<", to_doc(redacted_map(config), opts), ">"])
  end

  defp redacted_map(config) do
    config
    |> Map.from_struct()
    |> HexApi.Redactor.redact()
  end
end

defimpl Inspect, for: HexApi.Key do
  import Inspect.Algebra

  def inspect(key, opts) do
    concat(["#HexApi.Key<", to_doc(redacted_map(key), opts), ">"])
  end

  defp redacted_map(key) do
    key
    |> Map.from_struct()
    |> HexApi.Redactor.redact()
  end
end

defimpl Inspect, for: HexApi.OAuth.Token do
  import Inspect.Algebra

  def inspect(token, opts) do
    concat(["#HexApi.OAuth.Token<", to_doc(redacted_map(token), opts), ">"])
  end

  defp redacted_map(token) do
    token
    |> Map.from_struct()
    |> HexApi.Redactor.redact()
  end
end

defimpl Inspect, for: HexApi.OAuth.DeviceAuthorization do
  import Inspect.Algebra

  def inspect(device_auth, opts) do
    concat([
      "#HexApi.OAuth.DeviceAuthorization<",
      to_doc(redacted_map(device_auth), opts),
      ">"
    ])
  end

  defp redacted_map(device_auth) do
    device_auth
    |> Map.from_struct()
    |> HexApi.Redactor.redact()
  end
end

defimpl Inspect, for: HexApi.Error do
  import Inspect.Algebra

  def inspect(error, opts) do
    concat(["#HexApi.Error<", to_doc(redacted_map(error), opts), ">"])
  end

  defp redacted_map(error) do
    error
    |> Map.from_struct()
    |> HexApi.Redactor.redact()
  end
end
