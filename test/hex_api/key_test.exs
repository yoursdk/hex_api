defmodule HexApi.KeyTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Key}

  defp config(stub, opts) do
    Config.new(
      Keyword.merge(
        [api_url: "http://api.localhost", req_options: [plug: {Req.Test, stub}]],
        opts
      )
    )
  end

  test "list/2 hits /keys" do
    Req.Test.stub(:k_list, fn conn ->
      assert conn.request_path == "/keys"
      Req.Test.json(conn, [%{"name" => "ci", "permissions" => []}])
    end)

    assert {:ok, [%Key{name: "ci"}]} = Key.list(config(:k_list, basic_auth: {"a", "b"}))
  end

  test "get/3 returns a single key" do
    Req.Test.stub(:k_get, fn conn ->
      assert conn.request_path == "/keys/ci"
      Req.Test.json(conn, %{"name" => "ci"})
    end)

    assert {:ok, %Key{name: "ci"}} = Key.get(config(:k_get, api_key: "k"), "ci")
  end

  test "create/4 returns the key with secret" do
    Req.Test.stub(:k_create, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/keys"
      Req.Test.json(conn, %{"name" => "ci", "secret" => "secret-value"})
    end)

    assert {:ok, %Key{name: "ci", secret: "secret-value"}} =
             Key.create(config(:k_create, basic_auth: {"a", "b"}), "ci", [
               %{"domain" => "api", "resource" => "write"}
             ])
  end

  test "delete_all/2 hits the bulk endpoint" do
    Req.Test.stub(:k_da, fn conn ->
      assert conn.method == "DELETE"
      assert conn.request_path == "/keys"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Key.delete_all(config(:k_da, api_key: "k"))
  end

  test "list/2 with :organization hits the org keys path" do
    Req.Test.stub(:k_org_list, fn conn ->
      assert conn.request_path == "/orgs/acme/keys"
      Req.Test.json(conn, [])
    end)

    assert {:ok, []} = Key.list(config(:k_org_list, api_key: "k"), organization: "acme")
  end

  test "create/4 with :organization hits the org keys path" do
    Req.Test.stub(:k_org_create, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/orgs/acme/keys"
      Req.Test.json(conn, %{"name" => "ci", "secret" => "s"})
    end)

    assert {:ok, %Key{name: "ci"}} =
             Key.create(config(:k_org_create, api_key: "k"), "ci", [], organization: "acme")
  end
end
