defmodule HexApi.OwnerTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Owner}

  defp authed(stub) do
    Config.new(
      api_url: "http://api.localhost",
      api_key: "k",
      req_options: [plug: {Req.Test, stub}]
    )
  end

  test "list/3 returns owners" do
    Req.Test.stub(:own_list, fn conn ->
      assert conn.request_path == "/packages/jason/owners"
      Req.Test.json(conn, [%{"email" => "a@x.com", "level" => "full"}])
    end)

    assert {:ok, [%Owner{email: "a@x.com", level: "full"}]} =
             Owner.list(authed(:own_list), "jason")
  end

  test "add/4 PUTs to owner path with payload (encodes @ in email)" do
    self_pid = self()

    Req.Test.stub(:own_add, fn conn ->
      assert conn.method == "PUT"
      assert conn.request_path == "/packages/jason/owners/b%40x.com"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Owner.add(authed(:own_add), "jason", "b@x.com", level: :maintainer)
    assert_received {:body, %{"level" => "maintainer", "transfer" => false}}
  end

  test "add/4 rejects unknown level" do
    assert {:error, %HexApi.Error{type: :config_invalid}} =
             Owner.add(authed(:never), "p", "b@x.com", level: :owner)
  end

  test "remove/4 deletes the owner (encodes @ in email)" do
    Req.Test.stub(:own_rm, fn conn ->
      assert conn.method == "DELETE"
      assert conn.request_path == "/packages/jason/owners/b%40x.com"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = Owner.remove(authed(:own_rm), "jason", "b@x.com")
  end
end
