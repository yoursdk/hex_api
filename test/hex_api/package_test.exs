defmodule HexApi.PackageTest do
  use ExUnit.Case, async: true

  alias HexApi.{AuditEntry, Config, Package}

  defp config(stub_name, opts \\ []) do
    Config.new(
      Keyword.merge(
        [api_url: "http://api.localhost", req_options: [plug: {Req.Test, stub_name}]],
        opts
      )
    )
  end

  test "list/2 hits /packages and parses array" do
    Req.Test.stub(:pkg_list, fn conn ->
      assert conn.method == "GET"
      assert conn.request_path == "/packages"
      assert conn.query_string =~ "search=phoenix"
      assert conn.query_string =~ "page=2"

      Req.Test.json(conn, [
        %{"name" => "phoenix", "downloads" => %{"all" => 100}},
        %{"name" => "phoenix_pubsub"}
      ])
    end)

    assert {:ok, [%Package{name: "phoenix"}, %Package{name: "phoenix_pubsub"}]} =
             Package.list(config(:pkg_list), search: "phoenix", page: 2)
  end

  test "list/2 supports per_page param" do
    Req.Test.stub(:pkg_per_page, fn conn ->
      assert conn.query_string =~ "per_page=50"
      Req.Test.json(conn, [])
    end)

    assert {:ok, []} = Package.list(config(:pkg_per_page), per_page: 50)
  end

  test "list/2 with :repository hits the org-scoped path" do
    Req.Test.stub(:pkg_list_repo, fn conn ->
      assert conn.request_path == "/repos/acme/packages"
      Req.Test.json(conn, [])
    end)

    assert {:ok, []} = Package.list(config(:pkg_list_repo), repository: "acme")
  end

  test "search/3 delegates to list with :search" do
    Req.Test.stub(:pkg_search, fn conn ->
      assert conn.query_string =~ "search=req"
      Req.Test.json(conn, [%{"name" => "req"}])
    end)

    assert {:ok, [%Package{name: "req"}]} = Package.search(config(:pkg_search), "req")
  end

  test "get/3 hits /packages/:name and parses object" do
    Req.Test.stub(:pkg_get, fn conn ->
      assert conn.request_path == "/packages/jason"

      Req.Test.json(conn, %{
        "name" => "jason",
        "latest_version" => "1.4.0",
        "downloads" => %{"all" => 99}
      })
    end)

    assert {:ok, %Package{name: "jason", latest_version: "1.4.0", downloads: %{"all" => 99}}} =
             Package.get(config(:pkg_get), "jason")
  end

  test "get/3 with :repository scopes to org" do
    Req.Test.stub(:pkg_get_repo, fn conn ->
      assert conn.request_path == "/repos/acme/packages/internal"
      Req.Test.json(conn, %{"name" => "internal"})
    end)

    assert {:ok, %Package{name: "internal"}} =
             Package.get(config(:pkg_get_repo), "internal", repository: "acme")
  end

  test "get/3 supports :etag opt as If-None-Match" do
    self_pid = self()

    Req.Test.stub(:pkg_etag, fn conn ->
      send(self_pid, {:headers, conn.req_headers})
      Req.Test.json(conn, %{"name" => "jason"})
    end)

    {:ok, _} = Package.get(config(:pkg_etag), "jason", etag: "abc123")
    assert_received {:headers, headers}
    assert {"if-none-match", "abc123"} in headers
  end

  test "get/3 surfaces 404 as :not_found" do
    Req.Test.stub(:pkg_get_404, fn conn -> Plug.Conn.send_resp(conn, 404, "{}") end)

    assert {:error, %HexApi.Error{type: :not_found}} =
             Package.get(config(:pkg_get_404), "missing")
  end

  test "get/3 url-encodes the package name strictly" do
    Req.Test.stub(:pkg_get_enc, fn conn ->
      assert conn.request_path == "/packages/weird%20name"
      Req.Test.json(conn, %{"name" => "weird name"})
    end)

    assert {:ok, %Package{name: "weird name"}} = Package.get(config(:pkg_get_enc), "weird name")
  end

  test "audit_logs/3 returns AuditEntry list" do
    Req.Test.stub(:pkg_audit, fn conn ->
      assert conn.request_path == "/packages/jason/audit-logs"

      Req.Test.json(conn, [
        %{"action" => "release.publish", "params" => %{"version" => "1.4.0"}}
      ])
    end)

    assert {:ok, [%AuditEntry{action: "release.publish", params: %{"version" => "1.4.0"}}]} =
             Package.audit_logs(config(:pkg_audit), "jason")
  end

  test "get/3 preserves the full response body in :raw for forward compatibility" do
    Req.Test.stub(:pkg_raw, fn conn ->
      Req.Test.json(conn, %{
        "name" => "jason",
        "latest_version" => "1.4.0",
        "future_field_added_by_hex_pm" => %{"shape" => "we don't know yet"}
      })
    end)

    assert {:ok, %Package{name: "jason", raw: raw}} = Package.get(config(:pkg_raw), "jason")
    assert raw["future_field_added_by_hex_pm"] == %{"shape" => "we don't know yet"}
    assert raw["name"] == "jason"
    assert raw["latest_version"] == "1.4.0"
  end
end
