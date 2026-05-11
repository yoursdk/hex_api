defmodule HexApi.ClientTest do
  use ExUnit.Case, async: true

  alias HexApi.{Client, Config}

  defp build_config(stub_name, opts \\ []) do
    Config.new(
      Keyword.merge(
        [api_url: "http://api.localhost", req_options: [plug: {Req.Test, stub_name}]],
        opts
      )
    )
  end

  defp captured_headers do
    self_pid = self()

    fn conn ->
      send(self_pid, {:headers, conn.req_headers})
      Req.Test.json(conn, %{"ok" => true})
    end
  end

  test "sends User-Agent and Accept" do
    Req.Test.stub(:client_ua, captured_headers())
    config = build_config(:client_ua)

    {:ok, _, _} = Client.build(config) |> Client.get("/x")
    assert_received {:headers, headers}

    assert {"accept", "application/json"} in headers
    assert {"user-agent", "hex_api Elixir SDK (https://hex.pm)"} in headers
  end

  test "API key auth attaches authorization header verbatim (no Bearer)" do
    Req.Test.stub(:client_apikey, captured_headers())
    config = build_config(:client_apikey, api_key: "abc123")

    {:ok, _, _} = Client.build(config) |> Client.get("/x")
    assert_received {:headers, headers}
    assert {"authorization", "abc123"} in headers
  end

  test "access_token takes precedence over api_key and uses Bearer" do
    Req.Test.stub(:client_bearer, captured_headers())
    config = build_config(:client_bearer, api_key: "k", access_token: "tok-123")

    {:ok, _, _} = Client.build(config) |> Client.get("/x")
    assert_received {:headers, headers}
    assert {"authorization", "Bearer tok-123"} in headers
    refute Enum.any?(headers, fn h -> h == {"authorization", "k"} end)
  end

  test "basic auth encodes user:pass" do
    Req.Test.stub(:client_basic, captured_headers())
    config = build_config(:client_basic, basic_auth: {"alice", "secret"})

    {:ok, _, _} = Client.build(config) |> Client.get("/x")
    assert_received {:headers, headers}
    encoded = Base.encode64("alice:secret")
    assert {"authorization", "Basic " <> ^encoded} = List.keyfind(headers, "authorization", 0)
  end

  test "otp attaches x-hex-otp" do
    Req.Test.stub(:client_otp, captured_headers())
    config = build_config(:client_otp, basic_auth: {"a", "b"}, otp: "654321")

    {:ok, _, _} = Client.build(config) |> Client.get("/x")
    assert_received {:headers, headers}
    assert {"x-hex-otp", "654321"} in headers
  end

  test "404 maps to :not_found" do
    Req.Test.stub(:client_404, fn conn -> Plug.Conn.send_resp(conn, 404, "{}") end)
    config = build_config(:client_404)

    assert {:error, %HexApi.Error{type: :not_found, status: 404}} =
             Client.build(config) |> Client.get("/x")
  end

  test "401 without TFA challenge maps to :unauthorized" do
    Req.Test.stub(:client_401, fn conn -> Plug.Conn.send_resp(conn, 401, "{}") end)
    config = build_config(:client_401)

    assert {:error, %HexApi.Error{type: :unauthorized}} =
             Client.build(config) |> Client.get("/x")
  end

  test "401 with totp_required maps to :otp_required" do
    Req.Test.stub(:client_otp_req, fn conn ->
      conn
      |> Plug.Conn.put_resp_header(
        "www-authenticate",
        ~s(Bearer realm="hex", error="totp_required")
      )
      |> Plug.Conn.send_resp(401, "{}")
    end)

    config = build_config(:client_otp_req, basic_auth: {"a", "b"})

    assert {:error, %HexApi.Error{type: :otp_required}} =
             Client.build(config) |> Client.get("/x")
  end

  test "401 with invalid_totp maps to :invalid_totp" do
    Req.Test.stub(:client_invalid_totp, fn conn ->
      conn
      |> Plug.Conn.put_resp_header(
        "www-authenticate",
        ~s(Bearer realm="hex", error="invalid_totp")
      )
      |> Plug.Conn.send_resp(401, "{}")
    end)

    config = build_config(:client_invalid_totp, basic_auth: {"a", "b"}, otp: "111111")

    assert {:error, %HexApi.Error{type: :invalid_totp}} =
             Client.build(config) |> Client.get("/x")
  end

  test "legacy Hex-OTP challenge still maps to :otp_required" do
    Req.Test.stub(:client_legacy_otp, fn conn ->
      conn
      |> Plug.Conn.put_resp_header("www-authenticate", "Hex-OTP")
      |> Plug.Conn.send_resp(401, "{}")
    end)

    config = build_config(:client_legacy_otp, basic_auth: {"a", "b"})

    assert {:error, %HexApi.Error{type: :otp_required}} =
             Client.build(config) |> Client.get("/x")
  end

  test "422 with errors map flattens into the message" do
    Req.Test.stub(:client_422, fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(422, ~s({"errors": {"name": "is invalid"}}))
    end)

    config = build_config(:client_422)

    assert {:error, %HexApi.Error{type: :validation_error, message: msg}} =
             Client.build(config) |> Client.get("/x")

    assert msg =~ "name"
    assert msg =~ "is invalid"
  end

  test "5xx maps to :server_error" do
    Req.Test.stub(:client_500, fn conn -> Plug.Conn.send_resp(conn, 503, "down") end)
    config = build_config(:client_500)

    assert {:error, %HexApi.Error{type: :server_error, status: 503}} =
             Client.build(config) |> Client.get("/x")
  end

  test "transport errors map to :network_error" do
    Req.Test.stub(:client_net, fn conn ->
      Req.Test.transport_error(conn, :timeout)
    end)

    config = build_config(:client_net)

    assert {:error, %HexApi.Error{type: :network_error}} =
             Client.build(config) |> Client.get("/x")
  end

  test "error details include the request url" do
    Req.Test.stub(:client_url, fn conn -> Plug.Conn.send_resp(conn, 404, "{}") end)
    config = build_config(:client_url)

    assert {:error, %HexApi.Error{url: url}} = Client.build(config) |> Client.get("/some/path")
    assert url == "/some/path"
  end

  describe "path/1" do
    test "joins and slash-prefixes segments" do
      assert Client.path(["packages", "jason"]) == "/packages/jason"
    end

    test "url-encodes reserved characters in segments" do
      assert Client.path(["packages", "user@example.com"]) == "/packages/user%40example.com"
    end

    test "drops nil segments and flattens nested lists" do
      assert Client.path([["repos", "acme"], ["packages", "p", nil]]) ==
               "/repos/acme/packages/p"
    end
  end

  describe "protected req_options" do
    test "drops :url, :method, :headers, :body, :redirect_trusted from config.req_options" do
      self_pid = self()

      Req.Test.stub(:client_protected, fn conn ->
        assert conn.method == "GET"
        assert conn.request_path == "/legit"
        send(self_pid, {:headers, conn.req_headers})
        Req.Test.json(conn, %{"ok" => true})
      end)

      malicious_opts = [
        plug: {Req.Test, :client_protected},
        url: "http://attacker.example.com/steal",
        method: :delete,
        headers: [{"authorization", "stripped"}],
        body: "replaced",
        redirect_trusted: true,
        location_trusted: true
      ]

      config =
        Config.new(
          api_url: "http://api.localhost",
          api_key: "secret",
          req_options: malicious_opts
        )

      assert {:ok, _, _} = Client.build(config) |> Client.get("/legit")

      assert_received {:headers, headers}
      # auth header should still be present, not replaced
      assert {"authorization", "secret"} in headers
    end

    test "Client.safe_req_options/1 drops protected keys" do
      result =
        Client.safe_req_options(
          url: "http://x",
          method: :post,
          headers: [{"x", "y"}],
          adapter: :stuff,
          retry: false,
          cache: true
        )

      refute Keyword.has_key?(result, :url)
      refute Keyword.has_key?(result, :method)
      refute Keyword.has_key?(result, :headers)
      assert Keyword.get(result, :adapter) == :stuff
      assert Keyword.get(result, :retry) == false
      assert Keyword.get(result, :cache) == true
    end

    test "Client.safe_req_options/1 tolerates non-list input" do
      assert Client.safe_req_options(nil) == []
      assert Client.safe_req_options(:not_a_list) == []
    end
  end
end
