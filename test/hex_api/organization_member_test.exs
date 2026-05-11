defmodule HexApi.OrganizationMemberTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, OrganizationMember}

  defp authed(stub) do
    Config.new(
      api_url: "http://api.localhost",
      api_key: "k",
      req_options: [plug: {Req.Test, stub}]
    )
  end

  test "list/2 returns members" do
    Req.Test.stub(:om_list, fn conn ->
      assert conn.request_path == "/orgs/acme/members"
      Req.Test.json(conn, [%{"username" => "alice", "role" => "admin"}])
    end)

    assert {:ok, [%OrganizationMember{username: "alice", role: "admin"}]} =
             OrganizationMember.list(authed(:om_list), "acme")
  end

  test "get/3 fetches a single member" do
    Req.Test.stub(:om_get, fn conn ->
      assert conn.request_path == "/orgs/acme/members/alice"
      Req.Test.json(conn, %{"username" => "alice", "role" => "write"})
    end)

    assert {:ok, %OrganizationMember{username: "alice", role: "write"}} =
             OrganizationMember.get(authed(:om_get), "acme", "alice")
  end

  test "add/4 posts the role payload" do
    self_pid = self()

    Req.Test.stub(:om_add, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/orgs/acme/members"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = OrganizationMember.add(authed(:om_add), "acme", "bob@x.com", :write)
    assert_received {:body, %{"name" => "bob@x.com", "role" => "write"}}
  end

  test "add/4 rejects unknown role" do
    assert {:error, %HexApi.Error{type: :config_invalid}} =
             OrganizationMember.add(authed(:never), "acme", "bob", :superuser)
  end

  test "update/4 posts the role" do
    self_pid = self()

    Req.Test.stub(:om_upd, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/orgs/acme/members/alice"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = OrganizationMember.update(authed(:om_upd), "acme", "alice", :admin)
    assert_received {:body, %{"role" => "admin"}}
  end

  test "remove/3 deletes the member" do
    Req.Test.stub(:om_rm, fn conn ->
      assert conn.method == "DELETE"
      assert conn.request_path == "/orgs/acme/members/alice"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = OrganizationMember.remove(authed(:om_rm), "acme", "alice")
  end
end
