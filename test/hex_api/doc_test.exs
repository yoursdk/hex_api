defmodule HexApi.DocTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Doc}

  defp authed(stub) do
    Config.new(
      api_url: "http://api.localhost",
      api_key: "k",
      req_options: [plug: {Req.Test, stub}]
    )
  end

  test "publish/5 sends docs tarball as octet-stream with content-length" do
    self_pid = self()

    Req.Test.stub(:d_pub, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/packages/jason/releases/1.4.0/docs"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, body})
      send(self_pid, {:headers, conn.req_headers})
      Plug.Conn.send_resp(conn, 201, "")
    end)

    assert :ok = Doc.publish(authed(:d_pub), "jason", "1.4.0", "docs-bytes")
    assert_received {:body, "docs-bytes"}
    assert_received {:headers, headers}
    assert {"content-type", "application/octet-stream"} in headers
    assert {"content-length", "10"} in headers
  end

  test "get/4 returns raw tarball bytes" do
    Req.Test.stub(:d_get, fn conn ->
      assert conn.method == "GET"
      assert conn.request_path == "/packages/jason/releases/1.4.0/docs"

      conn
      |> Plug.Conn.put_resp_content_type("application/octet-stream")
      |> Plug.Conn.send_resp(200, "the docs tarball")
    end)

    assert {:ok, "the docs tarball"} = Doc.get(authed(:d_get), "jason", "1.4.0")
  end

  test "delete/4 removes docs" do
    Req.Test.stub(:d_del, fn conn ->
      assert conn.method == "DELETE"
      assert conn.request_path == "/packages/jason/releases/1.4.0/docs"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Doc.delete(authed(:d_del), "jason", "1.4.0")
  end

  test "publish/5 returns :config_invalid error without credentials" do
    config = Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :never}])

    assert {:error, %HexApi.Error{type: :config_invalid}} =
             Doc.publish(config, "p", "1.0", "bytes")
  end
end
