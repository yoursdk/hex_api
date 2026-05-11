defmodule HexApi.Redactor do
  @moduledoc false
  # Walks maps, keyword lists, and lists, replacing the values of
  # credential-bearing keys with the literal binary "[REDACTED]".
  #
  # Used by the `Inspect` implementations on credential-holding
  # structs (`Config`, `Key`, `OAuth.Token`, ...) so that accidentally
  # logging or inspecting a struct in production cannot leak secrets.

  @redacted "[REDACTED]"
  # Note: HTTP header names that use dashes are also listed in their
  # underscore form so that atom keys like `:set_cookie` and
  # `:proxy_authorization` (which `to_string` to underscores, not
  # dashes) get matched. We can't apply underscore→dash normalization
  # here the way `HexApi.Client.reserved_header_name?/1` does, because
  # business-key entries (`api_key`, `access_token`, …) use the
  # underscore form by convention and would break under that
  # transform. Listing both forms is the simplest contract that
  # respects both conventions.
  @sensitive_keys MapSet.new([
                    "access_token",
                    "api_key",
                    "authorization",
                    "basic_auth",
                    "client_secret",
                    "code_verifier",
                    "cookie",
                    "device_code",
                    "otp",
                    "password",
                    "proxy-authorization",
                    "proxy_authorization",
                    "refresh_token",
                    "repo_key",
                    "secret",
                    "set-cookie",
                    "set_cookie",
                    "token",
                    "x-hex-otp",
                    "x_hex_otp"
                  ])

  @spec redact(term()) :: term()
  def redact(term), do: redact(term, nil)

  defp redact(%_{} = struct, parent_key) do
    # Preserve struct shape: redact the underlying map, then merge back.
    Map.merge(struct, redact(Map.from_struct(struct), parent_key))
  end

  defp redact(map, _parent_key) when is_map(map) do
    Map.new(map, fn {key, value} ->
      normalized = normalize_key(key)

      if sensitive?(normalized) do
        {key, redact_value(value)}
      else
        {key, redact(value, normalized)}
      end
    end)
  end

  defp redact(list, parent_key) when is_list(list) do
    if Keyword.keyword?(list) do
      Enum.map(list, fn {key, value} ->
        normalized = normalize_key(key)

        if sensitive?(normalized) do
          {key, redact_value(value)}
        else
          {key, redact(value, normalized || parent_key)}
        end
      end)
    else
      Enum.map(list, &redact(&1, parent_key))
    end
  end

  # Handle {key, value} tuples directly so list-form data structures
  # like `[{"authorization", "secret"}]` (common Req-response header
  # shape) get redacted. Without this clause the generic list
  # recursion below sees each element as an opaque value and leaves
  # the sensitive value visible.
  defp redact({key, value}, _parent_key) when is_binary(key) or is_atom(key) do
    normalized = normalize_key(key)

    if sensitive?(normalized) do
      {key, redact_value(value)}
    else
      {key, redact(value, normalized)}
    end
  end

  defp redact(value, "authorization"), do: redact_value(value)
  defp redact(value, _parent_key), do: value

  defp sensitive?(key), do: MapSet.member?(@sensitive_keys, key)

  defp redact_value(nil), do: nil
  defp redact_value(""), do: ""
  defp redact_value(_value), do: @redacted

  defp normalize_key(key) when is_atom(key), do: key |> Atom.to_string() |> String.downcase()
  defp normalize_key(key) when is_binary(key), do: String.downcase(key)
  defp normalize_key(key), do: key |> to_string() |> String.downcase()
end
