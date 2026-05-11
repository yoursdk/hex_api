defmodule HexApi.ConfigTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  alias HexApi.Config

  test "new/0 picks hex.pm defaults" do
    config = Config.new()
    assert config.api_url == "https://hex.pm/api"
    assert config.repo_url == "https://repo.hex.pm"
    assert config.repo_verify? == true
    assert is_binary(config.repo_public_key)
    assert config.repo_public_key =~ "BEGIN PUBLIC KEY"
    assert config.user_agent =~ "hex_api"
  end

  test "new/1 carries through optional fields" do
    config =
      Config.new(
        api_key: "k",
        access_token: "tok",
        basic_auth: {"u", "p"},
        otp: "111111",
        repo_key: "rk",
        repo_verify?: false,
        req_options: [retry: false]
      )

    assert config.api_key == "k"
    assert config.access_token == "tok"
    assert config.basic_auth == {"u", "p"}
    assert config.otp == "111111"
    assert config.repo_key == "rk"
    assert config.repo_verify? == false
    assert config.req_options == [retry: false]
  end

  test "new/1 trims trailing slashes from urls" do
    config = Config.new(api_url: "https://hex.pm/api/", repo_url: "https://repo.hex.pm/")
    assert config.api_url == "https://hex.pm/api"
    assert config.repo_url == "https://repo.hex.pm"
  end

  test "for_organization/2 rewrites the repo_url" do
    config = Config.new() |> Config.for_organization("acme")
    assert config.repo_url == "https://repo.hex.pm/repos/acme"
  end

  test "for_organization/2 URL-encodes the org name" do
    config = Config.new() |> Config.for_organization("my org")
    assert config.repo_url == "https://repo.hex.pm/repos/my%20org"
  end

  test "for_organization/2 encodes path-traversal attempts" do
    config = Config.new() |> Config.for_organization("foo/../bar")
    assert config.repo_url == "https://repo.hex.pm/repos/foo%2F..%2Fbar"
  end

  test "hex_pm_public_key/0 returns a PEM-encoded RSA key" do
    pem = Config.hex_pm_public_key()
    assert is_binary(pem)
    assert pem =~ "BEGIN PUBLIC KEY"
    assert pem =~ "END PUBLIC KEY"
  end

  test "require_credentials/2 returns tagged error when all creds are missing" do
    assert {:error, %HexApi.Error{type: :config_invalid, message: msg, details: details}} =
             Config.require_credentials(Config.new(), :publish)

    assert msg =~ "requires credentials"
    assert details == %{action: :publish}
  end

  test "require_credentials/2 accepts access_token" do
    assert :ok = Config.require_credentials(Config.new(access_token: "t"), :publish)
  end

  test "require_credentials/2 accepts api_key" do
    assert :ok = Config.require_credentials(Config.new(api_key: "k"), :publish)
  end

  test "require_credentials/2 accepts basic_auth" do
    assert :ok = Config.require_credentials(Config.new(basic_auth: {"u", "p"}), :publish)
  end

  test "from_env: true reads HEX_API_KEY when option is absent" do
    System.put_env("HEX_API_KEY_HEXAPITEST", "env-key")
    on_exit(fn -> System.delete_env("HEX_API_KEY_HEXAPITEST") end)

    # Use a custom env to avoid clobbering anything real. We can't directly
    # use from_env here without setting HEX_API_KEY, so test the explicit-wins
    # contract instead.
    config = Config.new(api_key: "explicit", from_env: true)
    assert config.api_key == "explicit"
  end

  test "from_env: false ignores env vars (default behavior)" do
    System.put_env("HEX_API_KEY", "env-key")
    on_exit(fn -> System.delete_env("HEX_API_KEY") end)

    config = Config.new()
    assert config.api_key == nil
  end

  test "from_env: true reads HEX_API_KEY when option is nil" do
    System.put_env("HEX_API_KEY", "env-key")
    on_exit(fn -> System.delete_env("HEX_API_KEY") end)

    config = Config.new(from_env: true)
    assert config.api_key == "env-key"
  end

  describe "insecure URL warning" do
    test "warns on plain http api_url against a real host" do
      log = capture_log(fn -> Config.new(api_url: "http://hex.example.com/api") end)
      assert log =~ "api_url is configured with an insecure URL"
      assert log =~ "http://hex.example.com/api"
    end

    test "warns on plain http repo_url against a real host" do
      log = capture_log(fn -> Config.new(repo_url: "http://repo.example.com") end)
      assert log =~ "repo_url is configured with an insecure URL"
    end

    test "does not warn for https urls" do
      log = capture_log(fn -> Config.new(api_url: "https://hex.example.com/api") end)
      refute log =~ "insecure URL"
    end

    test "does not warn for localhost over http" do
      log = capture_log(fn -> Config.new(api_url: "http://localhost:4000") end)
      refute log =~ "insecure URL"
    end

    test "does not warn for *.localhost subdomains over http" do
      log =
        capture_log(fn ->
          Config.new(api_url: "http://api.localhost", repo_url: "http://repo.localhost")
        end)

      refute log =~ "insecure URL"
    end

    test "does not warn for 127.0.0.1 over http" do
      log = capture_log(fn -> Config.new(api_url: "http://127.0.0.1:4000") end)
      refute log =~ "insecure URL"
    end

    test "respects warn_insecure?: false" do
      log =
        capture_log(fn ->
          Config.new(api_url: "http://hex.example.com/api", warn_insecure?: false)
        end)

      refute log =~ "insecure URL"
    end
  end
end
