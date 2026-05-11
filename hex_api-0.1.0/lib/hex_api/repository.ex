defmodule HexApi.Repository do
  @moduledoc """
  The signed Repository API at `repo.hex.pm`.

  This is what `mix deps.get` talks to — the registry that resolves
  package names to versions to tarballs. Three endpoints return signed
  protobuf payloads:

    * `/names` — every package name in the registry.
    * `/versions` — every version of every package.
    * `/packages/<name>` — release metadata + checksums + dependencies
      for a single package.

  And the remaining endpoints return raw bytes:

    * `/tarballs/<name>-<version>.tar` — a publishable package tarball.
    * `/docs/<name>-<version>.tar.gz` — a rendered docs tarball.
    * `/public_key` — the repository's signing public key.
    * `/installs/hex-1.x.csv` — the Hex installer version manifest.

  ## Signature verification

  Signed responses are RSA-SHA512-signed protobuf payloads, optionally
  gzipped at the application layer. By default `HexApi`:

    1. Gunzips if the body starts with the gzip magic bytes.
    2. Verifies the signature against `Config.repo_public_key`
       (bundled hex.pm key by default).
    3. **Origin-verifies** the inner payload's `repository` field
       against `Config.repo_name` (`"hexpm"` by default, or the org
       name when scoped via `HexApi.Config.for_organization/2`).
       For `/packages/<name>`, the inner `name` field is also
       verified against the requested name.

  Origin verification defends against confused-deputy attacks: even
  if an attacker obtained a valid hex.pm signature for a `"hexpm"`
  payload and served it from a private repo URL, the origin mismatch
  rejects it.

  Override `:repo_public_key` on `Config` for self-hosted hexpm
  clones. Set `:repo_verify?: false` to skip signature verification
  (not recommended). Set `:repo_verify_origin?: false` to skip the
  origin/name check (still verifying the signature).

  ## Authentication

  Private repository requests use `Config.repo_key` only — the JSON
  API `:api_key` is **never** sent to `repo.hex.pm` (or whatever
  `:repo_url` points at). Set `:repo_key` explicitly when calling
  org-scoped endpoints. Scope to an organization with
  `HexApi.Config.for_organization/2`.

  ## Tarball checksums

  Tarballs are content-addressable: each release has an
  `outer_checksum` (SHA-256 of the `.tar` bytes) published in the
  package's release metadata. `fetch_tarball/4` accepts an
  `:expected_checksum` option to verify the download against that
  registry-published checksum.
  """

  alias HexApi.{Client, Config, Error, Signature}
  alias HexApi.Repository.{PackageRef, Release, VersionList}

  @doc """
  Fetch the list of every package on the registry.

  Returns `[%HexApi.Repository.PackageRef{}]`. Signature + origin
  verified by default.
  """
  @spec fetch_names(Config.t() | keyword()) :: {:ok, [PackageRef.t()]} | {:error, Error.t()}
  def fetch_names(config_or_opts) do
    config = Config.ensure(config_or_opts)

    with {:ok, payload} <- fetch_verified_payload(config, "/names"),
         {:ok, decoded} <- decode_names(config, payload) do
      {:ok, decoded |> Map.get(:packages, []) |> Enum.map(&PackageRef.from_map/1)}
    end
  end

  @doc """
  Fetch the list of versions for every package.

  Returns `[%HexApi.Repository.VersionList{}]`.
  """
  @spec fetch_versions(Config.t() | keyword()) :: {:ok, [VersionList.t()]} | {:error, Error.t()}
  def fetch_versions(config_or_opts) do
    config = Config.ensure(config_or_opts)

    with {:ok, payload} <- fetch_verified_payload(config, "/versions"),
         {:ok, decoded} <- decode_versions(config, payload) do
      {:ok, decoded |> Map.get(:packages, []) |> Enum.map(&VersionList.from_map/1)}
    end
  end

  @doc """
  Fetch release metadata for a single package.

  Returns `[%HexApi.Repository.Release{}]`. With
  `repo_verify_origin?: true` (the default), also verifies the
  payload's `name` field matches the requested `name`.
  """
  @spec fetch_package(Config.t() | keyword(), String.t()) ::
          {:ok, [Release.t()]} | {:error, Error.t()}
  def fetch_package(config_or_opts, name) when is_binary(name) do
    config = Config.ensure(config_or_opts)

    with {:ok, payload} <- fetch_verified_payload(config, Client.path(["packages", name])),
         {:ok, decoded} <- decode_package(config, payload, name) do
      {:ok, decoded |> Map.get(:releases, []) |> Enum.map(&Release.from_map/1)}
    end
  end

  @doc """
  Download a package tarball.

  Returns the raw `.tar` bytes (a hex package archive — not a
  `.tar.gz`).

  ## Options

    * `:expected_checksum` — verify the downloaded bytes against this
      SHA-256 (hex string OR raw 32-byte binary). Source this from
      `fetch_package/2` (the `:outer_checksum` field of the matching
      `%Release{}`).
    * `:max_size` — override the wire-size cap from
      `Config.repo_max_response_size`. Set to a larger integer for
      packages bigger than the default 256 MB, or to `:infinity` to
      disable (not recommended).
  """
  @spec fetch_tarball(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          {:ok, binary()} | {:error, Error.t()}
  def fetch_tarball(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)
    path = Client.path(["tarballs", "#{name}-#{version}.tar"])

    case fetch_raw(config, path, max_size: Keyword.get(opts, :max_size)) do
      {:ok, bytes} ->
        case Keyword.get(opts, :expected_checksum) do
          nil -> {:ok, bytes}
          expected -> verify_checksum(bytes, expected)
        end

      {:error, _} = err ->
        err
    end
  end

  @doc """
  Download a package tarball, streaming the response directly to a
  file.

  Bytes never accumulate in memory: each network chunk is written
  to disk as it arrives. If the response exceeds the size cap (see
  `Config.repo_max_response_size` / the `:max_size` option), the
  download is halted and the partial file removed.

  ## Options

    * `:expected_checksum` — verify the written file against this
      SHA-256 after the download completes. Mismatch removes the
      file and returns `:checksum_mismatch`.
    * `:max_size` — override `Config.repo_max_response_size`.
  """
  @spec fetch_tarball_to_file(
          Config.t() | keyword(),
          String.t(),
          String.t(),
          Path.t(),
          keyword()
        ) :: :ok | {:error, Error.t() | File.posix()}
  def fetch_tarball_to_file(config_or_opts, name, version, file_path, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)
    path = Client.path(["tarballs", "#{name}-#{version}.tar"])

    stream_to_file(config, path, file_path,
      max_size: Keyword.get(opts, :max_size),
      expected_checksum: Keyword.get(opts, :expected_checksum)
    )
  end

  @doc """
  Download a docs tarball.

  ## Options

    * `:max_size` — override `Config.repo_max_response_size`.
  """
  @spec fetch_docs(Config.t() | keyword(), String.t(), String.t(), keyword()) ::
          {:ok, binary()} | {:error, Error.t()}
  def fetch_docs(config_or_opts, name, version, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)
    path = Client.path(["docs", "#{name}-#{version}.tar.gz"])
    fetch_raw(config, path, max_size: Keyword.get(opts, :max_size))
  end

  @doc """
  Download a docs tarball, streaming the response directly to a file.

  Same streaming semantics as `fetch_tarball_to_file/5`: each chunk
  goes to disk as it arrives, and partial files are cleaned up if
  the size cap or another error trips.

  ## Options

    * `:max_size` — override `Config.repo_max_response_size`.
  """
  @spec fetch_docs_to_file(
          Config.t() | keyword(),
          String.t(),
          String.t(),
          Path.t(),
          keyword()
        ) :: :ok | {:error, Error.t() | File.posix()}
  def fetch_docs_to_file(config_or_opts, name, version, file_path, opts \\ [])
      when is_binary(name) and is_binary(version) do
    config = Config.ensure(config_or_opts)
    path = Client.path(["docs", "#{name}-#{version}.tar.gz"])
    stream_to_file(config, path, file_path, max_size: Keyword.get(opts, :max_size))
  end

  @doc """
  Fetch the repository's signing public key (PEM).

  Useful for bootstrapping trust against a self-hosted hexpm clone:
  pin the response value out-of-band, then pass it to
  `Config.new(repo_public_key: ...)`.
  """
  @spec fetch_public_key(Config.t() | keyword()) :: {:ok, binary()} | {:error, Error.t()}
  def fetch_public_key(config_or_opts) do
    config = Config.ensure(config_or_opts)
    fetch_raw(config, "/public_key")
  end

  @doc """
  Fetch the Hex installer version manifest (`hex-1.x.csv`).
  """
  @spec fetch_hex_installs(Config.t() | keyword()) :: {:ok, binary()} | {:error, Error.t()}
  def fetch_hex_installs(config_or_opts) do
    config = Config.ensure(config_or_opts)
    fetch_raw(config, "/installs/hex-1.x.csv")
  end

  defp fetch_verified_payload(%Config{} = config, path) do
    with {:ok, bytes} <- fetch_raw(config, path) do
      if config.repo_verify? do
        Signature.verify(bytes, config.repo_public_key, config.repo_max_decompressed_size)
      else
        Signature.unwrap(bytes, config.repo_max_decompressed_size)
      end
    end
  end

  defp decode_names(%Config{repo_verify_origin?: true, repo_name: repo}, payload) do
    payload
    |> :hex_registry.decode_names(repo)
    |> normalize_registry_result("/names", repo)
  end

  defp decode_names(%Config{repo_verify_origin?: false}, payload) do
    payload
    |> :hex_registry.decode_names(:no_verify)
    |> normalize_registry_result("/names", :no_verify)
  end

  defp decode_versions(%Config{repo_verify_origin?: true, repo_name: repo}, payload) do
    payload
    |> :hex_registry.decode_versions(repo)
    |> normalize_registry_result("/versions", repo)
  end

  defp decode_versions(%Config{repo_verify_origin?: false}, payload) do
    payload
    |> :hex_registry.decode_versions(:no_verify)
    |> normalize_registry_result("/versions", :no_verify)
  end

  defp decode_package(%Config{repo_verify_origin?: true, repo_name: repo}, payload, name) do
    payload
    |> :hex_registry.decode_package(repo, name)
    |> normalize_registry_result("/packages/#{name}", {repo, name})
  end

  defp decode_package(%Config{repo_verify_origin?: false}, payload, name) do
    payload
    |> :hex_registry.decode_package(:no_verify, :no_verify)
    |> normalize_registry_result("/packages/#{name}", :no_verify)
  end

  defp normalize_registry_result({:ok, decoded}, _path, _expected), do: {:ok, decoded}

  defp normalize_registry_result({:error, :bad_repo_name}, path, expected) do
    {:error,
     Error.new(
       :signature_invalid,
       "Repository payload origin/name did not match expected for #{path}",
       %{expected: expected, path: path}
     )}
  end

  defp normalize_registry_result({:error, reason}, path, expected) do
    {:error,
     Error.new(:invalid_response, "could not decode Repository payload for #{path}", %{
       reason: reason,
       expected: expected
     })}
  end

  defp normalize_registry_result(other, path, expected) do
    {:error,
     Error.new(:invalid_response, "unexpected Repository decoder result for #{path}", %{
       result: other,
       expected: expected
     })}
  end

  defp fetch_raw(%Config{} = config, path, opts \\ []) do
    max_size = resolve_max_size(config, opts)
    req = Client.build_repository(config)

    case Req.get(req, url: path, into: bounded_collector(max_size)) do
      {:ok, %Req.Response{} = resp} ->
        handle_raw_response(resp, path, config)

      {:error, exception} ->
        {:error,
         Error.new(:network_error, Exception.message(exception), %{
           exception: exception,
           url: config.repo_url <> path
         })}
    end
  end

  # `Req` invokes the `:into` function for every body chunk. We
  # track running byte count in `resp.private[:hexapi_size]` and
  # return `{:halt, _}` as soon as a chunk would push past the cap.
  # The halted response carries `:hexapi_size_exceeded` so the
  # caller can synthesize a tagged `:invalid_response`.
  defp bounded_collector(max_size) do
    fn {:data, chunk}, {req, resp} ->
      previous = Req.Response.get_private(resp, :hexapi_size, 0)
      total = previous + byte_size(chunk)

      cond do
        total > max_size ->
          resp =
            resp
            |> Req.Response.put_private(:hexapi_size, previous)
            |> Req.Response.put_private(:hexapi_size_exceeded, {total, max_size})

          {:halt, {req, resp}}

        true ->
          # Accumulate the body ourselves — Req's default body
          # accumulation doesn't run when `:into` is a function.
          existing = resp.body || <<>>
          existing = if is_binary(existing), do: existing, else: <<>>

          resp = %{resp | body: existing <> chunk}
          resp = Req.Response.put_private(resp, :hexapi_size, total)
          {:cont, {req, resp}}
      end
    end
  end

  defp handle_raw_response(%Req.Response{} = resp, path, %Config{} = config) do
    case Req.Response.get_private(resp, :hexapi_size_exceeded) do
      {observed, cap} ->
        {:error,
         Error.new(
           :invalid_response,
           "Repository response exceeded the configured size limit (#{observed} > #{cap} bytes)",
           %{
             observed: observed,
             max_size: cap,
             path: path,
             url: config.repo_url <> path
           }
         )}

      nil ->
        finalize_raw_response(resp, path, config)
    end
  end

  defp finalize_raw_response(%Req.Response{status: status, body: body}, _path, _config)
       when status in 200..299 do
    {:ok, body || <<>>}
  end

  defp finalize_raw_response(%Req.Response{status: 404}, path, config) do
    {:error,
     Error.new(:not_found, "Repository path not found: #{path}", %{
       path: path,
       url: config.repo_url <> path
     })}
  end

  defp finalize_raw_response(%Req.Response{status: status, body: body}, path, config) do
    type = if status >= 500, do: :server_error, else: :unknown_error

    {:error,
     Error.new(type, "Repository request failed with HTTP #{status}", %{
       status: status,
       body: body,
       path: path,
       url: config.repo_url <> path
     })}
  end

  # Streams a Repository fetch under the configured cap, writing
  # bytes to a temp file in the same directory as `final_path` and
  # atomically renaming on success. Body bytes never accumulate
  # in memory; the SHA-256 is computed incrementally during the
  # stream so checksum verification doesn't need to re-read the
  # file.
  #
  # **Crash isolation**: any failure (cap exceeded, non-2xx status,
  # network error, checksum mismatch) removes only the temp file.
  # An existing file at `final_path` is never touched until the
  # download has fully succeeded AND verified — at which point the
  # rename is one atomic POSIX call.
  defp stream_to_file(%Config{} = config, repo_path, final_path, opts) do
    max_size = resolve_max_size(config, opts)
    expected_checksum = Keyword.get(opts, :expected_checksum)

    case open_temp_file(final_path) do
      {:ok, temp_path, io} ->
        result =
          try do
            req = Client.build_repository(config)
            Req.get(req, url: repo_path, into: streaming_collector(io, max_size))
          after
            File.close(io)
          end

        finalize_stream(result, temp_path, final_path, repo_path, config, expected_checksum)

      {:error, posix} ->
        {:error,
         Error.new(
           :invalid_response,
           "could not open temp file for streaming: #{inspect(posix)}",
           %{
             file_path: final_path,
             reason: posix
           }
         )}
    end
  end

  # Build a temp file in the SAME directory as `final_path`, so the
  # `File.rename/2` at the end stays within one filesystem (atomic
  # on POSIX). Filename uses `System.unique_integer/1` (monotonic,
  # never repeats within a VM) plus 8 bytes of crypto randomness so
  # concurrent processes across VMs can't collide either.
  defp open_temp_file(final_path) do
    dir = Path.dirname(final_path)
    base = Path.basename(final_path)
    unique = System.unique_integer([:positive])
    rand = :crypto.strong_rand_bytes(8) |> Base.encode16(case: :lower)
    temp_path = Path.join(dir, ".#{base}.hex_api.#{unique}.#{rand}.tmp")

    case File.open(temp_path, [:write, :binary]) do
      {:ok, io} -> {:ok, temp_path, io}
      {:error, _} = err -> err
    end
  end

  # Streaming collector: writes each chunk to disk, feeds it into
  # the incremental SHA-256 hash, and tracks total bytes for the
  # size cap. Hash state lives in `resp.private[:hexapi_hash]` so
  # we don't need an external mutable cell.
  defp streaming_collector(io, max_size) do
    fn {:data, chunk}, {req, resp} ->
      previous_size = Req.Response.get_private(resp, :hexapi_size, 0)
      total = previous_size + byte_size(chunk)

      cond do
        total > max_size ->
          resp = Req.Response.put_private(resp, :hexapi_size_exceeded, {total, max_size})
          {:halt, {req, resp}}

        true ->
          case IO.binwrite(io, chunk) do
            :ok ->
              hash_state =
                Req.Response.get_private(resp, :hexapi_hash) || :crypto.hash_init(:sha256)

              new_hash_state = :crypto.hash_update(hash_state, chunk)

              resp =
                resp
                |> Req.Response.put_private(:hexapi_size, total)
                |> Req.Response.put_private(:hexapi_hash, new_hash_state)

              {:cont, {req, resp}}

            {:error, posix} ->
              resp = Req.Response.put_private(resp, :hexapi_write_error, posix)
              {:halt, {req, resp}}
          end
      end
    end
  end

  # Branch on stream outcome:
  #   * success + 2xx + checksum matches → atomic rename to final
  #   * any error path → remove temp; leave final untouched
  defp finalize_stream(
         {:ok, %Req.Response{} = resp},
         temp_path,
         final_path,
         repo_path,
         config,
         expected_checksum
       ) do
    cond do
      exceeded = Req.Response.get_private(resp, :hexapi_size_exceeded) ->
        _ = File.rm(temp_path)
        {observed, cap} = exceeded

        {:error,
         Error.new(
           :invalid_response,
           "Repository response exceeded the configured size limit (#{observed} > #{cap} bytes)",
           %{
             observed: observed,
             max_size: cap,
             path: repo_path,
             url: config.repo_url <> repo_path
           }
         )}

      write_error = Req.Response.get_private(resp, :hexapi_write_error) ->
        _ = File.rm(temp_path)

        {:error,
         Error.new(:invalid_response, "I/O error writing tarball: #{inspect(write_error)}", %{
           reason: write_error,
           path: repo_path
         })}

      resp.status in 200..299 ->
        verify_streamed_then_rename(resp, temp_path, final_path, repo_path, expected_checksum)

      resp.status == 404 ->
        _ = File.rm(temp_path)

        {:error,
         Error.new(:not_found, "Repository path not found: #{repo_path}", %{
           path: repo_path,
           url: config.repo_url <> repo_path
         })}

      true ->
        _ = File.rm(temp_path)
        type = if resp.status >= 500, do: :server_error, else: :unknown_error

        {:error,
         Error.new(type, "Repository request failed with HTTP #{resp.status}", %{
           status: resp.status,
           path: repo_path,
           url: config.repo_url <> repo_path
         })}
    end
  end

  defp finalize_stream(
         {:error, exception},
         temp_path,
         _final_path,
         repo_path,
         config,
         _expected_checksum
       ) do
    _ = File.rm(temp_path)

    {:error,
     Error.new(:network_error, Exception.message(exception), %{
       exception: exception,
       url: config.repo_url <> repo_path
     })}
  end

  # On success, compute the final hash from the incremental state,
  # verify against the caller-supplied checksum (if any), and only
  # rename when both succeed. Empty-body case (no chunks → no hash
  # state) is handled explicitly.
  defp verify_streamed_then_rename(resp, temp_path, final_path, repo_path, expected_checksum) do
    actual_hash =
      case Req.Response.get_private(resp, :hexapi_hash) do
        nil -> :crypto.hash(:sha256, "")
        state -> :crypto.hash_final(state)
      end

    case verify_streamed_checksum(actual_hash, expected_checksum) do
      :ok ->
        case File.rename(temp_path, final_path) do
          :ok ->
            :ok

          {:error, posix} ->
            _ = File.rm(temp_path)

            {:error,
             Error.new(
               :invalid_response,
               "could not rename temp file to #{final_path}: #{inspect(posix)}",
               %{file_path: final_path, reason: posix, path: repo_path}
             )}
        end

      {:error, _} = err ->
        _ = File.rm(temp_path)
        err
    end
  end

  defp verify_streamed_checksum(_actual_hash, nil), do: :ok

  defp verify_streamed_checksum(actual_hash, expected) do
    case normalize_checksum(expected) do
      :error ->
        {:error,
         Error.new(:config_invalid, "expected_checksum must be a hex string or 32-byte binary", %{
           expected: expected
         })}

      ^actual_hash ->
        :ok

      expected_bin ->
        {:error,
         Error.new(:checksum_mismatch, "tarball checksum did not match expected", %{
           expected: Base.encode16(expected_bin, case: :lower),
           actual: Base.encode16(actual_hash, case: :lower)
         })}
    end
  end

  defp resolve_max_size(%Config{} = config, opts) do
    case Keyword.get(opts, :max_size) do
      nil -> config.repo_max_response_size
      :infinity -> :infinity
      n when is_integer(n) and n > 0 -> n
      _ -> config.repo_max_response_size
    end
  end

  defp verify_checksum(bytes, expected) do
    actual = :crypto.hash(:sha256, bytes)
    expected_bin = normalize_checksum(expected)

    cond do
      expected_bin == :error ->
        {:error,
         Error.new(:config_invalid, "expected_checksum must be a hex string or 32-byte binary", %{
           expected: expected
         })}

      expected_bin == actual ->
        {:ok, bytes}

      true ->
        {:error,
         Error.new(:checksum_mismatch, "tarball checksum did not match expected", %{
           expected: Base.encode16(expected_bin, case: :lower),
           actual: Base.encode16(actual, case: :lower)
         })}
    end
  end

  defp normalize_checksum(<<bin::binary-size(32)>>), do: bin

  defp normalize_checksum(s) when is_binary(s) do
    case Base.decode16(s, case: :mixed) do
      {:ok, <<bin::binary-size(32)>>} -> bin
      _ -> :error
    end
  end

  defp normalize_checksum(_), do: :error
end
