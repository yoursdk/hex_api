defmodule HexApi.RequestTest do
  use ExUnit.Case, async: true

  alias HexApi.Config

  describe "request/4 (JSON API escape hatch)" do
    test "issues a GET against the API base URL with credentials" do
      self_pid = self()

      Req.Test.stub(:raw_req_get, fn conn ->
        send(self_pid, {:request_path, conn.request_path})
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"name" => "jason", "future_field" => "X"})
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "k",
          req_options: [plug: {Req.Test, :raw_req_get}]
        )

      assert {:ok, %Req.Response{status: 200, body: %{"future_field" => "X"} = body}} =
               HexApi.request(config, :get, ["packages", "jason"])

      assert body["name"] == "jason"
      assert_received {:request_path, "/packages/jason"}
      assert_received {:headers, headers}
      assert {"authorization", "k"} in headers
    end

    test "accepts a string path and forwards opts (params, json, ...) to Req" do
      Req.Test.stub(:raw_req_string, fn conn ->
        assert conn.request_path == "/packages"
        assert conn.query_string =~ "search=req"
        Req.Test.json(conn, [%{"name" => "req"}])
      end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :raw_req_string}]
        )

      assert {:ok, %Req.Response{body: [%{"name" => "req"}]}} =
               HexApi.request(config, :get, "/packages", params: [search: "req"])
    end

    test "surfaces error responses as %HexApi.Error{}" do
      Req.Test.stub(:raw_req_err, fn conn -> Plug.Conn.send_resp(conn, 404, "{}") end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :raw_req_err}])

      assert {:error, %HexApi.Error{type: :not_found}} =
               HexApi.request(config, :get, ["packages", "missing"])
    end
  end

  describe "repository_request/4 (Repository API escape hatch)" do
    test "targets repo_url, uses :repo_key for auth, returns raw bytes" do
      self_pid = self()

      Req.Test.stub(:raw_repo_req, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        send(self_pid, {:path, conn.request_path})

        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, "raw-bytes")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_key: "rk",
          req_options: [plug: {Req.Test, :raw_repo_req}]
        )

      assert {:ok, %Req.Response{status: 200, body: "raw-bytes"}} =
               HexApi.repository_request(config, :get, "/public_key")

      assert_received {:path, "/public_key"}
      assert_received {:headers, headers}
      assert {"authorization", "rk"} in headers
    end

    test "supports list-form paths via Client.path/1" do
      Req.Test.stub(:raw_repo_list, fn conn ->
        assert conn.request_path == "/tarballs/jason-1.4.0.tar"
        Plug.Conn.send_resp(conn, 200, "tar")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          req_options: [plug: {Req.Test, :raw_repo_list}]
        )

      assert {:ok, %Req.Response{body: "tar"}} =
               HexApi.repository_request(config, :get, ["tarballs", "jason-1.4.0.tar"])
    end
  end
end
