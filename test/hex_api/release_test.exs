defmodule HexApi.ReleaseTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Release}

  defp config(stub_name, opts \\ []) do
    Config.new(
      Keyword.merge(
        [api_url: "http://api.localhost", req_options: [plug: {Req.Test, stub_name}]],
        opts
      )
    )
  end

  defp authed(stub_name), do: config(stub_name, api_key: "k")

  test "get/3 fetches a single release" do
    Req.Test.stub(:rel_get, fn conn ->
      assert conn.request_path == "/packages/jason/releases/1.4.0"

      Req.Test.json(conn, %{
        "version" => "1.4.0",
        "has_docs" => true,
        "checksum" => "abcd"
      })
    end)

    assert {:ok, %Release{version: "1.4.0", has_docs: true, checksum: "abcd"}} =
             Release.get(config(:rel_get), "jason", "1.4.0")
  end

  test "publish/3 sends raw bytes with octet-stream + content-length" do
    self_pid = self()

    Req.Test.stub(:rel_pub, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/publish"
      {:ok, body, _conn} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, body})
      send(self_pid, {:headers, conn.req_headers})
      Req.Test.json(conn, %{"version" => "1.0.0"})
    end)

    {:ok, %Release{version: "1.0.0"}} = Release.publish(authed(:rel_pub), "tarball-bytes")
    assert_received {:body, "tarball-bytes"}
    assert_received {:headers, headers}
    assert {"content-type", "application/octet-stream"} in headers
    assert {"content-length", "13"} in headers
  end

  test "publish/3 with :replace adds the query parameter" do
    Req.Test.stub(:rel_pub_replace, fn conn ->
      assert conn.query_string =~ "replace=true"
      Req.Test.json(conn, %{"version" => "1.0.0"})
    end)

    assert {:ok, _} = Release.publish(authed(:rel_pub_replace), "bytes", replace: true)
  end

  test "publish/3 with :repository hits the org publish endpoint" do
    Req.Test.stub(:rel_pub_org, fn conn ->
      assert conn.request_path == "/repos/acme/publish"
      Req.Test.json(conn, %{"version" => "1.0.0"})
    end)

    assert {:ok, _} = Release.publish(authed(:rel_pub_org), "bytes", repository: "acme")
  end

  test "create/4 publishes at the named-package endpoint" do
    Req.Test.stub(:rel_create, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/packages/jason/releases"
      Req.Test.json(conn, %{"version" => "1.0.0"})
    end)

    assert {:ok, %Release{version: "1.0.0"}} =
             Release.create(authed(:rel_create), "jason", "bytes")
  end

  test "publish/3 returns :config_invalid error when credentials are missing" do
    config = config(:never_called)

    assert {:error, %HexApi.Error{type: :config_invalid, message: msg}} =
             Release.publish(config, "bytes")

    assert msg =~ "requires credentials"
  end

  test "retire/5 with valid reason posts the reason and message" do
    self_pid = self()

    Req.Test.stub(:rel_retire, fn conn ->
      assert conn.request_path == "/packages/jason/releases/1.0.0/retire"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Release.retire(authed(:rel_retire), "jason", "1.0.0", :security, "CVE-X")
    assert_received {:body, %{"reason" => "security", "message" => "CVE-X"}}
  end

  test "retire/5 rejects an unknown reason" do
    assert {:error, %HexApi.Error{type: :config_invalid, message: msg}} =
             Release.retire(authed(:never_called), "p", "1.0", :nope)

    assert msg =~ ":nope"
  end

  test "unretire/4 deletes the retire endpoint" do
    Req.Test.stub(:rel_unretire, fn conn ->
      assert conn.method == "DELETE"
      assert conn.request_path == "/packages/jason/releases/1.0.0/retire"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Release.unretire(authed(:rel_unretire), "jason", "1.0.0")
  end

  test "delete/4 removes the release" do
    Req.Test.stub(:rel_delete, fn conn ->
      assert conn.method == "DELETE"
      assert conn.request_path == "/packages/jason/releases/1.0.0"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Release.delete(authed(:rel_delete), "jason", "1.0.0")
  end
end
