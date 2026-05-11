defmodule HexApi.InspectTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, Error, Key}
  alias HexApi.OAuth.{DeviceAuthorization, Token}

  describe "Config" do
    test "redacts api_key, access_token, repo_key, otp, basic_auth password" do
      config =
        Config.new(
          api_key: "super-secret-key",
          access_token: "bearer-tok-shhh",
          repo_key: "rk-classified",
          otp: "654321",
          basic_auth: {"alice", "hunter2"}
        )

      output = inspect(config)

      refute output =~ "super-secret-key"
      refute output =~ "bearer-tok-shhh"
      refute output =~ "rk-classified"
      refute output =~ "654321"
      refute output =~ "hunter2"
      assert output =~ "[REDACTED]"
    end

    test "leaves non-sensitive fields visible" do
      config = Config.new(api_url: "https://hex.pm/api", user_agent: "my-tool/1.0")
      output = inspect(config)

      assert output =~ "https://hex.pm/api"
      assert output =~ "my-tool/1.0"
    end

    test "uses the #HexApi.Config<...> envelope" do
      assert inspect(Config.new()) =~ "#HexApi.Config<"
    end
  end

  describe "Key" do
    test "redacts the :secret field" do
      key = %Key{name: "ci-publish", secret: "key-secret-XXX"}
      output = inspect(key)

      refute output =~ "key-secret-XXX"
      assert output =~ "[REDACTED]"
      assert output =~ "ci-publish"
    end
  end

  describe "OAuth.Token" do
    test "redacts access_token and refresh_token but keeps non-secret fields" do
      token = %Token{
        access_token: "tok-XXX",
        refresh_token: "rtok-YYY",
        token_type: "Bearer",
        expires_in: 3600,
        scope: "api"
      }

      output = inspect(token)
      refute output =~ "tok-XXX"
      refute output =~ "rtok-YYY"
      assert output =~ "Bearer"
      assert output =~ "3600"
      assert output =~ "[REDACTED]"
    end
  end

  describe "OAuth.DeviceAuthorization" do
    test "redacts the :device_code but keeps :user_code (meant for display)" do
      da = %DeviceAuthorization{
        device_code: "dc-XXX",
        user_code: "ABCD-EFGH",
        verification_uri: "https://hex.pm/device",
        expires_in: 1800
      }

      output = inspect(da)
      refute output =~ "dc-XXX"
      assert output =~ "ABCD-EFGH"
      assert output =~ "https://hex.pm/device"
    end
  end

  describe "Error" do
    test "redacts sensitive keys inside :details map" do
      err =
        Error.new(:unauthorized, "bad creds", %{
          status: 401,
          body: %{"api_key" => "leak-XXX", "msg" => "nope"},
          headers: %{"authorization" => ["leak-YYY"]}
        })

      output = inspect(err)
      refute output =~ "leak-XXX"
      refute output =~ "leak-YYY"
      assert output =~ "[REDACTED]"
      assert output =~ "bad creds"
    end
  end

  test "Redactor handles nested maps and keyword lists" do
    data = %{
      "outer" => %{
        "api_key" => "secret-1",
        "child" => [%{"access_token" => "secret-2", "ok" => "shown"}]
      }
    }

    redacted = HexApi.Redactor.redact(data)
    inspected = inspect(redacted)

    refute inspected =~ "secret-1"
    refute inspected =~ "secret-2"
    assert inspected =~ "[REDACTED]"
    assert inspected =~ "shown"
  end
end
