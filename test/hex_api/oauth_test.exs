defmodule HexApi.OAuthTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, OAuth}
  alias HexApi.OAuth.{DeviceAuthorization, Token}

  defp config(stub) do
    Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, stub}])
  end

  describe "generate_pkce/0" do
    test "returns a {verifier, challenge} pair" do
      assert {verifier, challenge} = OAuth.generate_pkce()
      assert is_binary(verifier)
      assert is_binary(challenge)
    end

    test "verifier is 43 chars (32 random bytes, base64url no-pad)" do
      {verifier, _} = OAuth.generate_pkce()
      assert byte_size(verifier) == 43
      refute verifier =~ "="
      refute verifier =~ "+"
      refute verifier =~ "/"
    end

    test "challenge is SHA-256 of verifier, base64url-encoded" do
      {verifier, challenge} = OAuth.generate_pkce()

      expected =
        :crypto.hash(:sha256, verifier)
        |> Base.url_encode64(padding: false)

      assert challenge == expected
    end

    test "each call returns different values" do
      {v1, c1} = OAuth.generate_pkce()
      {v2, c2} = OAuth.generate_pkce()
      assert v1 != v2
      assert c1 != c2
    end
  end

  describe "generate_state/1" do
    test "default produces 22-char base64url (16 random bytes)" do
      state = OAuth.generate_state()
      assert is_binary(state)
      assert byte_size(state) == 22
      refute state =~ "="
    end

    test "custom byte count" do
      state = OAuth.generate_state(32)
      # 32 bytes → 43 base64url chars (no pad)
      assert byte_size(state) == 43
    end

    test "each call returns different values" do
      assert OAuth.generate_state() != OAuth.generate_state()
    end
  end

  describe "authorize_url/5" do
    test "builds the URL with PKCE params" do
      url =
        OAuth.authorize_url(
          Config.new(),
          "http://app/cb",
          ["api", "repository"],
          "challenge-abc",
          state: "nonce-xyz"
        )

      assert url =~ "https://hex.pm/api/oauth/authorize?"
      assert url =~ "response_type=code"
      assert url =~ "client_id=#{OAuth.default_client_id()}"
      assert url =~ "redirect_uri=http"
      assert url =~ "scope=api+repository"
      assert url =~ "code_challenge=challenge-abc"
      assert url =~ "code_challenge_method=S256"
      assert url =~ "state=nonce-xyz"
    end
  end

  test "exchange_code/5 posts the authorization_code grant" do
    self_pid = self()

    Req.Test.stub(:o_exchange, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/oauth/token"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})

      Req.Test.json(conn, %{
        "access_token" => "tok",
        "token_type" => "Bearer",
        "expires_in" => 3600,
        "refresh_token" => "r-tok",
        "scope" => "api"
      })
    end)

    assert {:ok,
            %Token{
              access_token: "tok",
              token_type: "Bearer",
              expires_in: 3600,
              refresh_token: "r-tok",
              scope: "api"
            }} =
             OAuth.exchange_code(config(:o_exchange), "code-1", "http://cb", "verifier-1")

    assert_received {:body, body}

    assert body["grant_type"] == "authorization_code"
    assert body["code"] == "code-1"
    assert body["redirect_uri"] == "http://cb"
    assert body["code_verifier"] == "verifier-1"
    assert body["client_id"] == OAuth.default_client_id()
  end

  describe "device_authorization/3 — RFC field validation" do
    test "rejects responses missing user_code (RFC 8628 required)" do
      Req.Test.stub(:oda_no_uc, fn conn ->
        Req.Test.json(conn, %{
          "device_code" => "dc",
          "verification_uri" => "x",
          "expires_in" => 1800
        })
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.device_authorization(config(:oda_no_uc), "api")

      assert msg =~ "user_code"
    end

    test "rejects responses missing verification_uri (RFC 8628 required)" do
      Req.Test.stub(:oda_no_vu, fn conn ->
        Req.Test.json(conn, %{
          "device_code" => "dc",
          "user_code" => "X",
          "expires_in" => 1800
        })
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.device_authorization(config(:oda_no_vu), "api")

      assert msg =~ "verification_uri"
    end

    test "rejects responses missing expires_in (RFC 8628 required)" do
      Req.Test.stub(:oda_no_exp, fn conn ->
        Req.Test.json(conn, %{
          "device_code" => "dc",
          "user_code" => "X",
          "verification_uri" => "x"
        })
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.device_authorization(config(:oda_no_exp), "api")

      assert msg =~ "expires_in"
    end

    test "rejects responses missing device_code (RFC 8628 required)" do
      Req.Test.stub(:oda_no_dc, fn conn ->
        Req.Test.json(conn, %{
          "user_code" => "X",
          "verification_uri" => "x",
          "expires_in" => 1800
        })
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.device_authorization(config(:oda_no_dc), "api")

      assert msg =~ "device_code"
    end
  end

  test "device_authorization/3 posts client_id+scope and returns the struct" do
    Req.Test.stub(:o_device, fn conn ->
      assert conn.request_path == "/oauth/device_authorization"

      Req.Test.json(conn, %{
        "device_code" => "dc",
        "user_code" => "ABCD-EFGH",
        "verification_uri" => "https://hex.pm/device",
        "verification_uri_complete" => "https://hex.pm/device?u=ABCD-EFGH",
        "expires_in" => 1800,
        "interval" => 5
      })
    end)

    assert {:ok,
            %DeviceAuthorization{
              device_code: "dc",
              user_code: "ABCD-EFGH",
              verification_uri: "https://hex.pm/device",
              verification_uri_complete: "https://hex.pm/device?u=ABCD-EFGH",
              expires_in: 1800,
              interval: 5
            }} = OAuth.device_authorization(config(:o_device), ["api", "repository"])
  end

  test "poll_token/3 uses the device_code grant_type" do
    self_pid = self()

    Req.Test.stub(:o_poll, fn conn ->
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Req.Test.json(conn, %{"access_token" => "tok"})
    end)

    assert {:ok, %Token{access_token: "tok"}} = OAuth.poll_token(config(:o_poll), "dc")
    assert_received {:body, body}
    assert body["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"
    assert body["device_code"] == "dc"
  end

  test "client_credentials_token/4 sends api_key as client_secret" do
    self_pid = self()

    Req.Test.stub(:o_cc, fn conn ->
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Req.Test.json(conn, %{"access_token" => "short-tok"})
    end)

    assert {:ok, %Token{access_token: "short-tok"}} =
             OAuth.client_credentials_token(config(:o_cc), "my-api-key", ["api"])

    assert_received {:body, body}
    assert body["grant_type"] == "client_credentials"
    assert body["client_secret"] == "my-api-key"
    assert body["scope"] == "api"
  end

  test "refresh_token/3 sends the refresh_token grant" do
    self_pid = self()

    Req.Test.stub(:o_refresh, fn conn ->
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Req.Test.json(conn, %{"access_token" => "new-tok"})
    end)

    assert {:ok, %Token{access_token: "new-tok"}} =
             OAuth.refresh_token(config(:o_refresh), "old-refresh")

    assert_received {:body, body}
    assert body["grant_type"] == "refresh_token"
    assert body["refresh_token"] == "old-refresh"
  end

  test "revoke_token/3 posts to /oauth/revoke" do
    Req.Test.stub(:o_revoke, fn conn ->
      assert conn.request_path == "/oauth/revoke"
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = OAuth.revoke_token(config(:o_revoke), "tok")
  end

  test "revoke_by_hash/2 posts to /oauth/revoke_by_hash" do
    self_pid = self()

    Req.Test.stub(:o_rbh, fn conn ->
      assert conn.request_path == "/oauth/revoke_by_hash"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})
      Plug.Conn.send_resp(conn, 204, "")
    end)

    assert :ok = OAuth.revoke_by_hash(config(:o_rbh), "h4sh")
    assert_received {:body, %{"token_hash" => "h4sh"}}
  end
end
