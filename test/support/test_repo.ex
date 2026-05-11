defmodule HexApi.TestRepo do
  @moduledoc false
  # Helpers for testing the signed Repository API.
  #
  # Generates an RSA keypair once, exposes a PEM-encoded public key
  # for the SDK config, and signs raw protobuf payloads the same way
  # repo.hex.pm does.

  @doc """
  Get-or-generate the test keypair.

  Cached in the application env so every test in the suite shares
  one keypair (RSA generation is slow). Returns
  `{public_pem_binary, private_key_record}`.
  """
  def keypair do
    case Application.get_env(:hex_api, :test_keypair) do
      nil ->
        kp = generate_keypair()
        Application.put_env(:hex_api, :test_keypair, kp)
        kp

      kp ->
        kp
    end
  end

  defp generate_keypair do
    private = :public_key.generate_key({:rsa, 2048, 65_537})

    public =
      {:RSAPublicKey, elem(private, 2), elem(private, 3)}

    pem_entry = :public_key.pem_entry_encode(:SubjectPublicKeyInfo, public)
    pem = :public_key.pem_encode([pem_entry])

    {pem, private}
  end

  @doc """
  Sign a payload and wrap in a Signed envelope.

  Mirrors `repo.hex.pm`'s wire format: SHA-512 RSA signature,
  payload + signature encoded into the `Signed` protobuf.
  """
  def sign_payload(payload) when is_binary(payload) do
    {_pem, private} = keypair()
    signature = :public_key.sign(payload, :sha512, private)
    :hex_pb_signed.encode_msg(%{payload: payload, signature: signature}, :Signed)
  end

  @doc """
  Build a sample `/names` payload with the given list of package names.

  Pass `:repository` to override the `repository` origin field
  (default `"hexpm"`).
  """
  def encode_names(names, opts \\ []) when is_list(names) do
    msg = %{
      packages: Enum.map(names, fn n -> %{name: n} end),
      repository: Keyword.get(opts, :repository, "hexpm")
    }

    :hex_pb_names.encode_msg(msg, :Names)
  end

  @doc """
  Build a sample `/versions` payload.

  `entries` is a list of `{name, [versions], [retired_indices]}` tuples.
  """
  def encode_versions(entries, opts \\ []) when is_list(entries) do
    msg = %{
      packages:
        Enum.map(entries, fn {name, versions, retired} ->
          %{name: name, versions: versions, retired: retired}
        end),
      repository: Keyword.get(opts, :repository, "hexpm")
    }

    :hex_pb_versions.encode_msg(msg, :Versions)
  end

  @doc """
  Build a sample `/packages/<name>` payload.

  `releases` is a list of maps with `:version`, `:inner_checksum`,
  `:outer_checksum`, and optional `:dependencies` and `:retired`.

  Pass `:repository` and `:name` to override the origin / package-name
  fields (defaults `"hexpm"` and `"jason"`).
  """
  def encode_package(releases, opts \\ []) when is_list(releases) do
    msg = %{
      releases: releases,
      name: Keyword.get(opts, :name, "jason"),
      repository: Keyword.get(opts, :repository, "hexpm")
    }

    :hex_pb_package.encode_msg(msg, :Package)
  end
end
