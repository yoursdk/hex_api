defmodule HexApi.RepoTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Repo}

  defp authed(stub) do
    Config.new(
      api_url: "http://api.localhost/",
      api_key: "k",
      req_options: [plug: {Req.Test, stub}]
    )
  end

  test "list/1 returns repositories" do
    Req.Test.stub(:r_list, fn conn ->
      assert conn.request_path == "/repos"
      Req.Test.json(conn, [%{"name" => "hexpm", "public" => true}])
    end)

    assert {:ok, [%Repo{name: "hexpm", public: true}]} = Repo.list(authed(:r_list))
  end

  test "get/2 fetches by name" do
    Req.Test.stub(:r_get, fn conn ->
      assert conn.request_path == "/repos/acme"
      Req.Test.json(conn, %{"name" => "acme", "public" => false})
    end)

    assert {:ok, %Repo{name: "acme", public: false}} = Repo.get(authed(:r_get), "acme")
  end
end
