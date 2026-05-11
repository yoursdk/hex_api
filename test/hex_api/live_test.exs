defmodule HexApi.LiveTest do
  # Live integration smoke tests against real hex.pm. Excluded by
  # default; enable with `HEX_API_LIVE=1 mix test --include live`.
  use ExUnit.Case, async: false

  @moduletag :live

  alias HexApi.{Config, Package, Repository}

  # Gating happens in `test_helper.exs`: when HEX_API_LIVE isn't set,
  # the `:live` tag is added to the exclude list, so these tests
  # don't run. Users opt in with either env var or
  # `mix test --include live`. No setup callback needed — and
  # critically, `{:skip, reason}` is NOT a valid setup return in
  # ExUnit, so returning that would fail the suite instead of
  # skipping it.

  test "fetches the req package metadata" do
    assert {:ok, %Package{name: "req"}} = Package.get(Config.new(), "req")
  end

  test "fetches signed names and verifies the signature" do
    assert {:ok, refs} = Repository.fetch_names(Config.new())
    assert length(refs) > 100
    assert Enum.any?(refs, fn r -> r.name == "req" end)
  end

  test "fetches the bundled hex.pm public key" do
    assert {:ok, pem} = Repository.fetch_public_key(Config.new())
    assert pem =~ "BEGIN PUBLIC KEY"
  end

  @tag :authenticated
  test "fetches the authenticated user when HEX_API_KEY is set" do
    if key = System.get_env("HEX_API_KEY") do
      assert {:ok, %HexApi.User{}} = HexApi.User.me(Config.new(api_key: key))
    end
  end
end
