defmodule HexApi.PolymorphicArgTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Package, Release, ShortUrl}

  describe "Config.ensure/1" do
    test "returns a %Config{} unchanged" do
      config = Config.new(api_key: "k")
      assert Config.ensure(config) == config
    end

    test "builds a %Config{} from a keyword list" do
      config = Config.ensure(api_key: "k", access_token: "t")
      assert %Config{api_key: "k", access_token: "t"} = config
    end

    test "an empty keyword list yields a default config" do
      assert %Config{api_url: "https://hex.pm/api"} = Config.ensure([])
    end

    test "raises ArgumentError on nil" do
      assert_raise ArgumentError, ~r/expects a %HexApi.Config{}/, fn ->
        Config.ensure(nil)
      end
    end

    test "raises ArgumentError on a plain string" do
      assert_raise ArgumentError, ~r/expects a %HexApi.Config{}/, fn ->
        Config.ensure("not a config")
      end
    end

    test "raises ArgumentError on a non-keyword list" do
      assert_raise ArgumentError, ~r/non-keyword list/, fn ->
        Config.ensure([1, 2, 3])
      end
    end

    test "raises ArgumentError on an arbitrary struct" do
      assert_raise ArgumentError, ~r/expects a %HexApi.Config{}/, fn ->
        Config.ensure(%URI{})
      end
    end
  end

  describe "Config.for_organization/2 polymorphic" do
    test "accepts a keyword list and builds + scopes a config" do
      config = Config.for_organization([api_key: "k"], "acme")
      assert config.api_key == "k"
      assert config.repo_url == "https://repo.hex.pm/repos/acme"
      assert config.repo_name == "acme"
    end

    test "still accepts a %Config{} (back-compat)" do
      config = Config.new(api_key: "k") |> Config.for_organization("acme")
      assert config.repo_name == "acme"
    end

    test "encodes special characters in the org name" do
      assert %Config{repo_url: "https://repo.hex.pm/repos/my%20org"} =
               Config.for_organization([], "my org")
    end
  end

  describe "resource modules accept keyword list first arg" do
    test "Package.get/3 with keyword first arg" do
      Req.Test.stub(:poly_pkg, fn conn ->
        assert conn.request_path == "/packages/jason"
        Req.Test.json(conn, %{"name" => "jason"})
      end)

      assert {:ok, %Package{name: "jason"}} =
               Package.get(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :poly_pkg}]],
                 "jason"
               )
    end

    test "Package.list/2 with keyword first arg" do
      Req.Test.stub(:poly_pkg_list, fn conn ->
        assert conn.request_path == "/packages"
        Req.Test.json(conn, [%{"name" => "req"}])
      end)

      assert {:ok, [%Package{name: "req"}]} =
               Package.list(
                 api_url: "http://api.localhost",
                 req_options: [plug: {Req.Test, :poly_pkg_list}]
               )
    end

    test "Release.publish/3 with keyword first arg containing api_key" do
      Req.Test.stub(:poly_rel_pub, fn conn ->
        assert conn.method == "POST"
        Req.Test.json(conn, %{"version" => "1.0.0"})
      end)

      assert {:ok, %Release{version: "1.0.0"}} =
               Release.publish(
                 [
                   api_url: "http://api.localhost",
                   api_key: "k",
                   req_options: [plug: {Req.Test, :poly_rel_pub}]
                 ],
                 "tarball-bytes"
               )
    end

    test "Release.publish/3 with keyword first arg lacking credentials still fails cleanly" do
      assert {:error, %HexApi.Error{type: :config_invalid}} =
               Release.publish(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :unused}]],
                 "bytes"
               )
    end

    test "ShortUrl.create/2 with keyword first arg" do
      Req.Test.stub(:poly_short, fn conn ->
        Req.Test.json(conn, %{"url" => "https://hex.pm/l/abc"})
      end)

      assert {:ok, "https://hex.pm/l/abc"} =
               ShortUrl.create(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :poly_short}]],
                 "https://hex.pm/packages/jason"
               )
    end

    test "HexApi.request/4 (escape hatch) with keyword first arg" do
      Req.Test.stub(:poly_raw, fn conn ->
        assert conn.request_path == "/anything"
        Req.Test.json(conn, %{"ok" => true})
      end)

      assert {:ok, %Req.Response{body: %{"ok" => true}}} =
               HexApi.request(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :poly_raw}]],
                 :get,
                 "/anything"
               )
    end
  end
end
