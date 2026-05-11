defmodule HexApi.UserTest do
  use ExUnit.Case, async: true

  alias HexApi.{AuditEntry, Config, User}

  defp config(stub, opts \\ []) do
    Config.new(
      Keyword.merge(
        [api_url: "http://api.localhost", req_options: [plug: {Req.Test, stub}]],
        opts
      )
    )
  end

  test "me/1 hits /users/me" do
    Req.Test.stub(:u_me, fn conn ->
      assert conn.request_path == "/users/me"
      Req.Test.json(conn, %{"username" => "alice", "email" => "a@x.com"})
    end)

    assert {:ok, %User{username: "alice", email: "a@x.com"}} =
             User.me(config(:u_me, api_key: "k"))
  end

  test "get/2 hits /users/:name" do
    Req.Test.stub(:u_get, fn conn ->
      assert conn.request_path == "/users/alice"
      Req.Test.json(conn, %{"username" => "alice"})
    end)

    assert {:ok, %User{username: "alice"}} = User.get(config(:u_get), "alice")
  end

  test "create/2 posts the registration body" do
    self_pid = self()

    Req.Test.stub(:u_create, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/users"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Req.Test.json(conn, %{"username" => "alice"})
    end)

    {:ok, %User{username: "alice"}} =
      User.create(config(:u_create), username: "alice", email: "a@x.com", password: "pw")

    assert_received {:body, %{"username" => "alice", "email" => "a@x.com", "password" => "pw"}}
  end

  test "reset_password/2 posts to reset path" do
    Req.Test.stub(:u_reset, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/users/alice/reset"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = User.reset_password(config(:u_reset), "alice")
  end

  test "audit_logs/2 returns AuditEntry list" do
    Req.Test.stub(:u_audit, fn conn ->
      assert conn.request_path == "/users/me/audit-logs"
      Req.Test.json(conn, [%{"action" => "login"}])
    end)

    assert {:ok, [%AuditEntry{action: "login"}]} =
             User.audit_logs(config(:u_audit, api_key: "k"))
  end
end
