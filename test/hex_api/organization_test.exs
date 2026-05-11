defmodule HexApi.OrganizationTest do
  use ExUnit.Case, async: true

  alias HexApi.{AuditEntry, Config, Organization}

  defp authed(stub) do
    Config.new(
      api_url: "http://api.localhost",
      api_key: "k",
      req_options: [plug: {Req.Test, stub}]
    )
  end

  test "list/1 returns orgs" do
    Req.Test.stub(:o_list, fn conn ->
      assert conn.request_path == "/orgs"
      Req.Test.json(conn, [%{"name" => "acme", "billing_active" => true, "seats" => 5}])
    end)

    assert {:ok, [%Organization{name: "acme", billing_active: true, seats: 5}]} =
             Organization.list(authed(:o_list))
  end

  test "get/2 returns an org" do
    Req.Test.stub(:o_get, fn conn ->
      assert conn.request_path == "/orgs/acme"
      Req.Test.json(conn, %{"name" => "acme"})
    end)

    assert {:ok, %Organization{name: "acme"}} = Organization.get(authed(:o_get), "acme")
  end

  test "update_seats/3 posts the seats body" do
    self_pid = self()

    Req.Test.stub(:o_seats, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/orgs/acme"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Req.Test.json(conn, %{"name" => "acme", "seats" => 10})
    end)

    assert {:ok, %Organization{seats: 10}} =
             Organization.update_seats(authed(:o_seats), "acme", 10)

    assert_received {:body, %{"seats" => 10}}
  end

  test "audit_logs/3 returns AuditEntry list" do
    Req.Test.stub(:o_audit, fn conn ->
      assert conn.request_path == "/orgs/acme/audit-logs"
      Req.Test.json(conn, [%{"action" => "member.add"}])
    end)

    assert {:ok, [%AuditEntry{action: "member.add"}]} =
             Organization.audit_logs(authed(:o_audit), "acme")
  end
end
