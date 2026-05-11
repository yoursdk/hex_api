defmodule HexApi.RepositoryTest do
  use ExUnit.Case, async: false

  alias HexApi.{Config, Repository, TestRepo}
  alias HexApi.Repository.{PackageRef, Release, VersionList}

  defp config(stub, opts \\ []) do
    {pem, _priv} = TestRepo.keypair()

    base = [
      repo_url: "http://repo.localhost",
      repo_public_key: pem,
      req_options: [plug: {Req.Test, stub}]
    ]

    Config.new(Keyword.merge(base, opts))
  end

  defp serve_signed(payload), do: TestRepo.sign_payload(payload)

  defp serve_octet_stream(conn, body) do
    conn
    |> Plug.Conn.put_resp_content_type("application/octet-stream")
    |> Plug.Conn.send_resp(200, body)
  end

  test "fetch_names/1 returns PackageRefs from a signed payload" do
    payload = TestRepo.encode_names(["jason", "phoenix"])
    signed = serve_signed(payload)

    Req.Test.stub(:repo_names, fn conn ->
      assert conn.request_path == "/names"
      serve_octet_stream(conn, signed)
    end)

    assert {:ok, [%PackageRef{name: "jason"}, %PackageRef{name: "phoenix"}]} =
             Repository.fetch_names(config(:repo_names))
  end

  test "fetch_names/1 fails with :signature_invalid on tampered payload" do
    Req.Test.stub(:repo_names_bad, fn conn ->
      good = TestRepo.encode_names(["jason"])
      signed = TestRepo.sign_payload(good)

      decoded = :hex_pb_signed.decode_msg(signed, :Signed)
      tampered_inner = TestRepo.encode_names(["evil"])
      tampered = :hex_pb_signed.encode_msg(%{decoded | payload: tampered_inner}, :Signed)

      serve_octet_stream(conn, tampered)
    end)

    assert {:error, %HexApi.Error{type: :signature_invalid}} =
             Repository.fetch_names(config(:repo_names_bad))
  end

  test "fetch_names/1 with repo_verify?: false skips signature check" do
    Req.Test.stub(:repo_names_unverified, fn conn ->
      good = TestRepo.encode_names(["jason"])
      signed = TestRepo.sign_payload(good)
      decoded = :hex_pb_signed.decode_msg(signed, :Signed)

      tampered_inner = TestRepo.encode_names(["evil"])
      tampered = :hex_pb_signed.encode_msg(%{decoded | payload: tampered_inner}, :Signed)
      serve_octet_stream(conn, tampered)
    end)

    config = config(:repo_names_unverified, repo_verify?: false)
    assert {:ok, [%PackageRef{name: "evil"}]} = Repository.fetch_names(config)
  end

  test "fetch_versions/1 returns VersionLists" do
    payload = TestRepo.encode_versions([{"jason", ["1.0.0", "1.1.0"], [0]}])
    signed = serve_signed(payload)

    Req.Test.stub(:repo_versions, fn conn ->
      assert conn.request_path == "/versions"
      serve_octet_stream(conn, signed)
    end)

    assert {:ok, [%VersionList{name: "jason", versions: ["1.0.0", "1.1.0"], retired: [0]} = vl]} =
             Repository.fetch_versions(config(:repo_versions))

    assert VersionList.retired_versions(vl) == ["1.0.0"]
  end

  test "fetch_package/2 returns Releases with checksums and dependencies" do
    inner = :crypto.strong_rand_bytes(32)
    outer = :crypto.strong_rand_bytes(32)

    payload =
      TestRepo.encode_package([
        %{
          version: "1.0.0",
          inner_checksum: inner,
          outer_checksum: outer,
          dependencies: [
            %{package: "telemetry", requirement: "~> 1.0", optional: false}
          ]
        }
      ])

    signed = serve_signed(payload)

    Req.Test.stub(:repo_pkg, fn conn ->
      assert conn.request_path == "/packages/jason"
      serve_octet_stream(conn, signed)
    end)

    assert {:ok,
            [%Release{version: "1.0.0", inner_checksum: ^inner, outer_checksum: ^outer} = rel]} =
             Repository.fetch_package(config(:repo_pkg), "jason")

    assert [%HexApi.Repository.Dependency{package: "telemetry", requirement: "~> 1.0"}] =
             rel.dependencies

    assert Release.outer_checksum_hex(rel) == Base.encode16(outer, case: :lower)
  end

  test "fetch_tarball/4 returns raw bytes" do
    Req.Test.stub(:repo_tar, fn conn ->
      assert conn.request_path == "/tarballs/jason-1.0.0.tar"
      serve_octet_stream(conn, "tarball-bytes")
    end)

    assert {:ok, "tarball-bytes"} = Repository.fetch_tarball(config(:repo_tar), "jason", "1.0.0")
  end

  test "fetch_tarball/4 verifies expected_checksum (binary)" do
    bytes = "expected payload"
    checksum = :crypto.hash(:sha256, bytes)

    Req.Test.stub(:repo_tar_ok, fn conn -> serve_octet_stream(conn, bytes) end)

    assert {:ok, ^bytes} =
             Repository.fetch_tarball(config(:repo_tar_ok), "jason", "1.0.0",
               expected_checksum: checksum
             )
  end

  test "fetch_tarball/4 verifies expected_checksum (hex string)" do
    bytes = "another payload"
    hex = :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)

    Req.Test.stub(:repo_tar_hex, fn conn -> serve_octet_stream(conn, bytes) end)

    assert {:ok, ^bytes} =
             Repository.fetch_tarball(config(:repo_tar_hex), "jason", "1.0.0",
               expected_checksum: hex
             )
  end

  test "fetch_tarball/4 returns :checksum_mismatch on bad checksum" do
    bad = :crypto.strong_rand_bytes(32)
    Req.Test.stub(:repo_tar_bad, fn conn -> serve_octet_stream(conn, "anything") end)

    assert {:error, %HexApi.Error{type: :checksum_mismatch, details: details}} =
             Repository.fetch_tarball(config(:repo_tar_bad), "jason", "1.0.0",
               expected_checksum: bad
             )

    assert details[:expected] == Base.encode16(bad, case: :lower)
  end

  test "fetch_tarball/4 with malformed expected_checksum returns :config_invalid" do
    Req.Test.stub(:repo_tar_cfg, fn conn -> serve_octet_stream(conn, "x") end)

    assert {:error, %HexApi.Error{type: :config_invalid}} =
             Repository.fetch_tarball(config(:repo_tar_cfg), "jason", "1.0.0",
               expected_checksum: "not-hex"
             )
  end

  test "fetch_tarball_to_file/5 writes bytes to disk" do
    Req.Test.stub(:repo_tar_file, fn conn -> serve_octet_stream(conn, "abc") end)

    path = Path.join(System.tmp_dir!(), "hex_api_tar_#{System.unique_integer([:positive])}.tar")
    on_exit(fn -> File.rm(path) end)

    assert :ok = Repository.fetch_tarball_to_file(config(:repo_tar_file), "jason", "1.0.0", path)
    assert File.read!(path) == "abc"
  end

  test "fetch_docs/3 returns tarball bytes" do
    Req.Test.stub(:repo_docs, fn conn ->
      assert conn.request_path == "/docs/jason-1.0.0.tar.gz"
      serve_octet_stream(conn, "docs-bytes")
    end)

    assert {:ok, "docs-bytes"} = Repository.fetch_docs(config(:repo_docs), "jason", "1.0.0")
  end

  test "fetch_docs_to_file/4 writes the docs to disk" do
    Req.Test.stub(:repo_docs_file, fn conn -> serve_octet_stream(conn, "doc-bytes") end)

    path =
      Path.join(System.tmp_dir!(), "hex_api_docs_#{System.unique_integer([:positive])}.tar.gz")

    on_exit(fn -> File.rm(path) end)

    assert :ok = Repository.fetch_docs_to_file(config(:repo_docs_file), "jason", "1.0.0", path)
    assert File.read!(path) == "doc-bytes"
  end

  test "fetch_public_key/1 returns the PEM" do
    Req.Test.stub(:repo_pk, fn conn ->
      assert conn.request_path == "/public_key"
      serve_octet_stream(conn, "-----BEGIN PUBLIC KEY-----\nXXX\n-----END PUBLIC KEY-----\n")
    end)

    assert {:ok, pem} = Repository.fetch_public_key(config(:repo_pk))
    assert pem =~ "BEGIN PUBLIC KEY"
  end

  test "fetch_hex_installs/1 returns CSV bytes" do
    Req.Test.stub(:repo_installs, fn conn ->
      assert conn.request_path == "/installs/hex-1.x.csv"
      serve_octet_stream(conn, "elixir,hex\n1.15,2.0\n")
    end)

    assert {:ok, "elixir,hex\n1.15,2.0\n"} = Repository.fetch_hex_installs(config(:repo_installs))
  end

  test "uses :repo_key for repo auth when present" do
    self_pid = self()

    Req.Test.stub(:repo_auth, fn conn ->
      send(self_pid, {:headers, conn.req_headers})
      serve_octet_stream(conn, "x")
    end)

    config = config(:repo_auth, repo_key: "rk")
    assert {:ok, "x"} = Repository.fetch_hex_installs(config)
    assert_received {:headers, headers}
    assert {"authorization", "rk"} in headers
  end

  test "does NOT fall back to :api_key for repo auth — anonymous when :repo_key missing" do
    self_pid = self()

    Req.Test.stub(:repo_no_fallback, fn conn ->
      send(self_pid, {:headers, conn.req_headers})
      serve_octet_stream(conn, "x")
    end)

    # Config has only :api_key set; no :repo_key.
    # Repository requests must NOT carry the JSON API token to repo_url.
    config = config(:repo_no_fallback, api_key: "json-api-token")
    assert {:ok, "x"} = Repository.fetch_hex_installs(config)
    assert_received {:headers, headers}

    auth = List.keyfind(headers, "authorization", 0)
    assert auth == nil, "expected no authorization header but got: #{inspect(auth)}"
    refute Enum.any?(headers, fn {_k, v} -> v == "json-api-token" end)
  end

  test "fetch_names/1 maps 404 to :not_found and includes url in details" do
    Req.Test.stub(:repo_404, fn conn -> Plug.Conn.send_resp(conn, 404, "") end)

    assert {:error, %HexApi.Error{type: :not_found, url: url}} =
             Repository.fetch_names(config(:repo_404))

    assert url == "http://repo.localhost/names"
  end

  describe "origin verification" do
    test "fetch_names/1 rejects a payload whose repository field doesn't match repo_name" do
      Req.Test.stub(:repo_bad_origin, fn conn ->
        payload = TestRepo.encode_names(["jason"], repository: "attacker-org")
        serve_octet_stream(conn, TestRepo.sign_payload(payload))
      end)

      # default repo_name is "hexpm"; signed payload claims "attacker-org"
      assert {:error, %HexApi.Error{type: :signature_invalid, message: msg}} =
               Repository.fetch_names(config(:repo_bad_origin))

      assert msg =~ "origin"
    end

    test "fetch_names/1 accepts a matching origin when scoped via for_organization/2" do
      Req.Test.stub(:repo_org_origin, fn conn ->
        payload = TestRepo.encode_names(["internal_lib"], repository: "acme")
        serve_octet_stream(conn, TestRepo.sign_payload(payload))
      end)

      config = config(:repo_org_origin) |> HexApi.Config.for_organization("acme")
      assert {:ok, [%PackageRef{name: "internal_lib"}]} = Repository.fetch_names(config)
    end

    test "fetch_names/1 with repo_verify_origin?: false skips origin check" do
      Req.Test.stub(:repo_origin_off, fn conn ->
        payload = TestRepo.encode_names(["whatever"], repository: "anything")
        serve_octet_stream(conn, TestRepo.sign_payload(payload))
      end)

      config = config(:repo_origin_off, repo_verify_origin?: false)
      assert {:ok, [%PackageRef{name: "whatever"}]} = Repository.fetch_names(config)
    end

    test "fetch_package/2 rejects a payload whose name doesn't match the requested package" do
      Req.Test.stub(:repo_bad_name, fn conn ->
        payload =
          TestRepo.encode_package(
            [
              %{
                version: "1.0.0",
                inner_checksum: :crypto.strong_rand_bytes(32),
                outer_checksum: :crypto.strong_rand_bytes(32)
              }
            ],
            name: "lookalike"
          )

        serve_octet_stream(conn, TestRepo.sign_payload(payload))
      end)

      assert {:error, %HexApi.Error{type: :signature_invalid}} =
               Repository.fetch_package(config(:repo_bad_name), "jason")
    end

    test "fetch_versions/1 rejects a bad origin" do
      Req.Test.stub(:repo_bad_versions_origin, fn conn ->
        payload = TestRepo.encode_versions([{"jason", ["1.0.0"], []}], repository: "wrong")
        serve_octet_stream(conn, TestRepo.sign_payload(payload))
      end)

      assert {:error, %HexApi.Error{type: :signature_invalid}} =
               Repository.fetch_versions(config(:repo_bad_versions_origin))
    end
  end

  describe "gzip handling" do
    test "fetch_names/1 transparently gunzips application-layer gzipped responses" do
      payload = TestRepo.encode_names(["jason", "phoenix"])
      signed = TestRepo.sign_payload(payload)
      gzipped = :zlib.gzip(signed)

      Req.Test.stub(:repo_gzip, fn conn -> serve_octet_stream(conn, gzipped) end)

      assert {:ok, [%PackageRef{name: "jason"}, %PackageRef{name: "phoenix"}]} =
               Repository.fetch_names(config(:repo_gzip))
    end
  end

  describe ":raw field on Repository structs" do
    test "PackageRef preserves the decoded protobuf map" do
      Req.Test.stub(:repo_raw_names, fn conn ->
        payload = TestRepo.encode_names(["jason"])
        serve_octet_stream(conn, TestRepo.sign_payload(payload))
      end)

      assert {:ok, [%PackageRef{name: "jason", raw: raw}]} =
               Repository.fetch_names(config(:repo_raw_names))

      assert is_map(raw)
      assert raw[:name] == "jason"
    end
  end
end
