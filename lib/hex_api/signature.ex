defmodule HexApi.Signature do
  @moduledoc """
  Verify signed Repository API payloads.

  Repository responses are wrapped in a Signed protobuf envelope:

      message Signed {
        required bytes payload = 1;
        required bytes signature = 2;
      }

  The inner `payload` is itself a protobuf (Names / Versions / Package)
  signed with the repo's RSA private key using SHA-512. Some responses
  are also gzipped at the application layer (without
  `Content-Encoding: gzip`); `verify/3` transparently gunzips before
  decoding, with a bounded decompressed size to defend against
  gzip bombs.

  Most callers don't need to touch this module — `HexApi.Repository`
  verifies signatures automatically. Use `verify/3` directly only when
  you've fetched a signed payload by some other means (e.g. via
  `HexApi.repository_request/4`) and need to verify it yourself.
  """

  alias HexApi.Error

  @default_max_decompressed_size 100 * 1024 * 1024

  @doc """
  Verify a signed Repository payload.

  Accepts either a raw or gzipped Signed envelope. Returns
  `{:ok, payload_bytes}` if the signature is valid against the given
  PEM-encoded public key, otherwise `{:error, %Error{}}`.

  The returned `payload_bytes` is the inner (still-protobuf-encoded)
  payload, ready to be passed to `:hex_registry.decode_names/2` etc.

  `max_decompressed_size` caps the decompressed size of gzipped
  payloads. Defaults to 100 MB. Set to `:infinity` to disable (not
  recommended).
  """
  @spec verify(binary(), binary() | nil, pos_integer() | :infinity) ::
          {:ok, binary()} | {:error, Error.t()}
  def verify(bytes, public_key_pem, max_decompressed_size \\ @default_max_decompressed_size)

  def verify(_bytes, nil, _max) do
    {:error,
     Error.new(:config_invalid, "no `:repo_public_key` set; cannot verify Repository signature")}
  end

  def verify(bytes, public_key_pem, max_size)
      when is_binary(bytes) and is_binary(public_key_pem) do
    with {:ok, signed} <- gunzip_if_needed(bytes, max_size),
         {:ok, key} <- decode_pem(public_key_pem) do
      try do
        case :hex_registry.decode_and_verify_signed(signed, key) do
          {:ok, payload} ->
            {:ok, payload}

          {:error, :bad_signature} ->
            {:error, Error.new(:signature_invalid, "Repository payload signature did not verify")}

          {:error, reason} ->
            {:error,
             Error.new(:signature_invalid, "Repository payload signature did not verify", %{
               reason: reason
             })}
        end
      rescue
        e ->
          {:error,
           Error.new(:invalid_response, "could not decode signed Repository payload", %{
             exception: Error.truncate_exception(e)
           })}
      end
    end
  end

  @doc """
  Unwrap a Signed envelope without verifying.

  Use this only when `:repo_verify?` is `false` on the config.
  """
  @spec unwrap(binary(), pos_integer() | :infinity) :: {:ok, binary()} | {:error, Error.t()}
  def unwrap(bytes, max_decompressed_size \\ @default_max_decompressed_size)

  def unwrap(bytes, max_size) when is_binary(bytes) do
    with {:ok, signed} <- gunzip_if_needed(bytes, max_size) do
      try do
        %{payload: payload} = :hex_registry.decode_signed(signed)
        {:ok, payload}
      rescue
        e ->
          {:error,
           Error.new(:invalid_response, "could not decode Signed envelope", %{
             exception: Error.truncate_exception(e)
           })}
      end
    end
  end

  @doc """
  Gunzip the body if it starts with the gzip magic bytes, bounded
  to `max_decompressed_size`. Otherwise return as-is.

  Uses `:zlib.safeInflate/2` to inflate incrementally and bail out
  as soon as the output exceeds the cap, so a gzip bomb cannot force
  us to allocate gigabytes before rejection.
  """
  @spec gunzip_if_needed(binary(), pos_integer() | :infinity) ::
          {:ok, binary()} | {:error, Error.t()}
  def gunzip_if_needed(bytes, max_size \\ @default_max_decompressed_size)

  def gunzip_if_needed(<<0x1F, 0x8B, _::binary>> = body, max_size),
    do: safe_gunzip(body, max_size)

  def gunzip_if_needed(body, _max_size) when is_binary(body), do: {:ok, body}

  defp safe_gunzip(body, max_size) do
    z = :zlib.open()

    try do
      :zlib.inflateInit(z, 31)

      case safe_inflate(z, body, [], 0, max_size) do
        {:ok, iodata} -> {:ok, IO.iodata_to_binary(iodata)}
        {:error, _} = err -> err
      end
    rescue
      e ->
        {:error,
         Error.new(:invalid_response, "could not decompress Repository payload", %{
           exception: Error.truncate_exception(e)
         })}
    catch
      kind, reason ->
        {:error,
         Error.new(:invalid_response, "could not decompress Repository payload", %{
           kind: kind,
           reason: inspect(reason)
         })}
    after
      try do
        :zlib.close(z)
      catch
        _, _ -> :ok
      end
    end
  end

  defp safe_inflate(z, input, acc, size, max_size) do
    case :zlib.safeInflate(z, input) do
      {:continue, output} ->
        check_and_continue(z, output, acc, size, max_size)

      {:finished, output} ->
        check_and_finish(output, acc, size, max_size)
    end
  end

  defp check_and_continue(z, output, acc, size, max_size) do
    new_size = size + IO.iodata_length(output)

    if exceeds?(new_size, max_size) do
      bomb_error(new_size, max_size)
    else
      safe_inflate(z, [], [output | acc], new_size, max_size)
    end
  end

  defp check_and_finish(output, acc, size, max_size) do
    new_size = size + IO.iodata_length(output)

    if exceeds?(new_size, max_size) do
      bomb_error(new_size, max_size)
    else
      {:ok, Enum.reverse([output | acc])}
    end
  end

  defp exceeds?(_size, :infinity), do: false
  defp exceeds?(size, max) when is_integer(max), do: size > max

  defp bomb_error(size, max) do
    {:error,
     Error.new(
       :invalid_response,
       "Repository payload exceeded the configured decompressed size limit (#{max} bytes)",
       %{max_size: max, observed: size}
     )}
  end

  defp decode_pem(pem) do
    try do
      case :public_key.pem_decode(pem) do
        [entry | _] ->
          {:ok, :public_key.pem_entry_decode(entry)}

        [] ->
          {:error, Error.new(:config_invalid, "no PEM entries in `:repo_public_key`")}
      end
    rescue
      e ->
        {:error,
         Error.new(:config_invalid, "invalid PEM in `:repo_public_key`", %{
           exception: Error.truncate_exception(e)
         })}
    end
  end
end
