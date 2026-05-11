defmodule HexApi.AuthTest do
  use ExUnit.Case, async: true

  alias HexApi.{Auth, Config}

  defp authed(stub) do
    Config.new(
      api_url: "http://api.localhost",
      api_key: "k",
      req_options: [plug: {Req.Test, stub}]
    )
  end

  test "test/3 hits /auth with domain+resource params and returns :ok on 204" do
    Req.Test.stub(:auth_ok, fn conn ->
      assert conn.method == "GET"
      assert conn.request_path == "/auth"
      assert conn.query_string =~ "domain=api"
      assert conn.query_string =~ "resource=write"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Auth.test(authed(:auth_ok), "api", "write")
  end

  test "test/3 returns :forbidden when the server says 403" do
    Req.Test.stub(:auth_no, fn conn -> Plug.Conn.send_resp(conn, 403, "") end)

    assert {:error, %HexApi.Error{type: :forbidden}} =
             Auth.test(authed(:auth_no), "api", "write")
  end
end
