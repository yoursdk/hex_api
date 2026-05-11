defmodule HexApi.ImprovementsTest do
  @moduledoc """
  Final-iteration improvements:

    * 304 Not Modified handling for `:etag` (Package.get/list).
    * `HexApi.OAuth.authorize_device/3` device-flow helper.
    * `HexApi.version/0`.
    * `Client.build_repository/1` (used by both `HexApi.repository_request/4`
      and `Repository.fetch_raw/2`).
  """

  use ExUnit.Case, async: true

  alias HexApi.{Config, OAuth, Package}
  alias HexApi.OAuth.Token

  describe "304 Not Modified handling for :etag" do
    test "Package.get/3 returns {:ok, :not_modified} on 304" do
      Req.Test.stub(:pkg_get_304, fn conn ->
        assert {"if-none-match", "abc123"} in conn.req_headers
        Plug.Conn.send_resp(conn, 304, "")
      end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :pkg_get_304}])

      assert {:ok, :not_modified} = Package.get(config, "jason", etag: "abc123")
    end

    test "Package.get/3 still returns the typed struct on 200" do
      Req.Test.stub(:pkg_get_200, fn conn ->
        Req.Test.json(conn, %{"name" => "jason", "latest_version" => "1.4.0"})
      end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :pkg_get_200}])

      assert {:ok, %Package{name: "jason"}} = Package.get(config, "jason", etag: "abc123")
    end

    test "Package.list/2 returns {:ok, :not_modified} on 304" do
      Req.Test.stub(:pkg_list_304, fn conn -> Plug.Conn.send_resp(conn, 304, "") end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :pkg_list_304}]
        )

      assert {:ok, :not_modified} = Package.list(config, etag: "xyz", search: "phoenix")
    end

    test "304 without :etag still returns :not_modified (server has its own ETag cache)" do
      Req.Test.stub(:pkg_304_unsolicited, fn conn -> Plug.Conn.send_resp(conn, 304, "") end)

      config =
        Config.new(
          api_url: "http://api.localhost",
          req_options: [plug: {Req.Test, :pkg_304_unsolicited}]
        )

      assert {:ok, :not_modified} = Package.get(config, "jason")
    end
  end

  describe "OAuth.authorize_device/3" do
    test "happy path: returns {:ok, Token} after one pending then success" do
      {:ok, counter} = Agent.start_link(fn -> 0 end)

      Req.Test.stub(:od_happy, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "ABCD-EFGH",
              "verification_uri" => "https://hex.pm/device",
              "verification_uri_complete" => "https://hex.pm/device?u=ABCD-EFGH",
              "expires_in" => 1800,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            n = Agent.get_and_update(counter, fn x -> {x, x + 1} end)

            if n == 0 do
              conn
              |> Plug.Conn.put_resp_content_type("application/json")
              |> Plug.Conn.send_resp(400, ~s({"error": "authorization_pending"}))
            else
              Req.Test.json(conn, %{"access_token" => "tok-final", "token_type" => "Bearer"})
            end
        end
      end)

      self_pid = self()

      assert {:ok, %Token{access_token: "tok-final"}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :od_happy}]],
                 ["api"],
                 on_user_code: fn da -> send(self_pid, {:user_code, da.user_code}) end,
                 min_polling_interval_ms: 0
               )

      assert_received {:user_code, "ABCD-EFGH"}
      assert Agent.get(counter, & &1) == 2
    end

    test "honors slow_down by bumping the interval (but still succeeds)" do
      {:ok, counter} = Agent.start_link(fn -> 0 end)

      Req.Test.stub(:od_slow_down, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "X",
              "verification_uri" => "https://hex.pm/device",
              "verification_uri_complete" => "x",
              "expires_in" => 1800,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            n = Agent.get_and_update(counter, fn x -> {x, x + 1} end)

            cond do
              n == 0 ->
                conn
                |> Plug.Conn.put_resp_content_type("application/json")
                |> Plug.Conn.send_resp(400, ~s({"error": "slow_down"}))

              true ->
                Req.Test.json(conn, %{"access_token" => "tok"})
            end
        end
      end)

      assert {:ok, %Token{access_token: "tok"}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :od_slow_down}]
                 ],
                 ["api"],
                 min_polling_interval_ms: 0
               )
    end

    test "maps access_denied to {:error, %Error{type: :access_denied}}" do
      Req.Test.stub(:od_denied, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "X",
              "verification_uri" => "x",
              "verification_uri_complete" => "x",
              "expires_in" => 1800,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            conn
            |> Plug.Conn.put_resp_content_type("application/json")
            |> Plug.Conn.send_resp(400, ~s({"error": "access_denied"}))
        end
      end)

      assert {:error, %HexApi.Error{type: :access_denied}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :od_denied}]],
                 "api",
                 min_polling_interval_ms: 0
               )
    end

    test "maps expired_token to {:error, %Error{type: :expired_token}}" do
      Req.Test.stub(:od_expired, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "X",
              "verification_uri" => "x",
              "verification_uri_complete" => "x",
              "expires_in" => 1800,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            conn
            |> Plug.Conn.put_resp_content_type("application/json")
            |> Plug.Conn.send_resp(400, ~s({"error": "expired_token"}))
        end
      end)

      assert {:error, %HexApi.Error{type: :expired_token}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :od_expired}]],
                 "api",
                 min_polling_interval_ms: 0
               )
    end

    test "wall-clock expiry returns :expired_token when server never resolves" do
      {:ok, counter} = Agent.start_link(fn -> 0 end)

      Req.Test.stub(:od_wallclock, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "X",
              "verification_uri" => "x",
              "verification_uri_complete" => "x",
              # expires immediately for the test
              "expires_in" => 0,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            Agent.update(counter, &(&1 + 1))

            conn
            |> Plug.Conn.put_resp_content_type("application/json")
            |> Plug.Conn.send_resp(400, ~s({"error": "authorization_pending"}))
        end
      end)

      assert {:error, %HexApi.Error{type: :expired_token, message: msg}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :od_wallclock}]
                 ],
                 "api"
               )

      assert msg =~ "expired"
      # Wall-clock check fires before the first poll
      assert Agent.get(counter, & &1) == 0
    end

    test "device_authorization failure short-circuits without polling" do
      Req.Test.stub(:od_da_fail, fn conn ->
        assert conn.request_path == "/oauth/device_authorization"
        Plug.Conn.send_resp(conn, 500, "")
      end)

      assert {:error, %HexApi.Error{type: :server_error}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :od_da_fail}]],
                 "api"
               )
    end
  end

  describe "HexApi.version/0" do
    test "returns the mix.exs version string" do
      assert HexApi.version() =~ ~r/^\d+\.\d+\.\d+/
    end

    test "is captured at compile time and is a binary" do
      assert is_binary(HexApi.version())
    end
  end

  describe "Client.build_repository/1" do
    test "is used by HexApi.repository_request/4" do
      self_pid = self()

      Req.Test.stub(:br_used, fn conn ->
        send(self_pid, {:headers, conn.req_headers})
        send(self_pid, {:path, conn.request_path})

        conn
        |> Plug.Conn.put_resp_content_type("application/octet-stream")
        |> Plug.Conn.send_resp(200, "ok")
      end)

      config =
        Config.new(
          repo_url: "http://repo.localhost",
          repo_key: "rk-XXX",
          req_options: [plug: {Req.Test, :br_used}]
        )

      assert {:ok, %Req.Response{body: "ok"}} =
               HexApi.repository_request(config, :get, "/public_key")

      assert_received {:headers, headers}
      assert_received {:path, "/public_key"}
      # repo-scoped auth applied
      assert {"authorization", "rk-XXX"} in headers
    end
  end

  describe "OAuth.authorize_device input validation (P2 from review)" do
    # The DeviceAuthorization struct is built from raw server JSON.
    # If the server returns garbage we MUST NOT crash inside the SDK —
    # we either normalize the value or return :invalid_response.

    defp da_with(extras) do
      Map.merge(
        %{
          "device_code" => "dc",
          "user_code" => "X",
          "verification_uri" => "x",
          "verification_uri_complete" => "x",
          "expires_in" => 0,
          "interval" => 0
        },
        Map.new(extras)
      )
    end

    defp stub_flow(name, da_json, token_response) do
      Req.Test.stub(name, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, da_json)

          conn.request_path == "/oauth/token" ->
            token_response.(conn)
        end
      end)
    end

    test "returns :invalid_response when device_code is missing" do
      stub_flow(
        :odv_missing_dc,
        da_with(%{"device_code" => nil}),
        fn _conn -> raise "poll should never be reached" end
      )

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_missing_dc}]
                 ],
                 "api"
               )

      assert msg =~ "device_code"
    end

    test "returns :invalid_response when device_code is an empty string" do
      stub_flow(
        :odv_empty_dc,
        da_with(%{"device_code" => ""}),
        fn _conn -> raise "poll should never be reached" end
      )

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_empty_dc}]
                 ],
                 "api"
               )
    end

    test "negative interval is normalized (no FunctionClauseError from Process.sleep)" do
      stub_flow(
        :odv_neg_interval,
        # expires_in: 0 → immediate wall-clock expiry → never polls
        da_with(%{"interval" => -1, "expires_in" => 0}),
        fn _conn -> raise "poll should never be reached after expiry check" end
      )

      # Without the fix this would raise FunctionClauseError on
      # Process.sleep(-1000). With the fix interval is clamped to the
      # default 5, but we exit at the wall-clock check before sleeping.
      assert {:error, %HexApi.Error{type: :expired_token}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_neg_interval}]
                 ],
                 "api"
               )
    end

    test "string interval is normalized (no ArithmeticError on `interval * 1000`)" do
      stub_flow(
        :odv_str_interval,
        da_with(%{"interval" => "5", "expires_in" => 0}),
        fn _conn -> raise "should not poll" end
      )

      # Without the fix this would raise ArithmeticError on "5" * 1000.
      assert {:error, %HexApi.Error{type: :expired_token}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_str_interval}]
                 ],
                 "api"
               )
    end

    test "string expires_in is now REJECTED (RFC 8628 marks it required + integer)" do
      # Previously normalized to a default; after the P3 fix in this round,
      # missing/invalid required fields surface as :invalid_response
      # before any polling happens.
      stub_flow(
        :odv_str_expires,
        da_with(%{"expires_in" => "huge"}),
        fn _conn -> raise "poll must not be reached after validation fails" end
      )

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_str_expires}]
                 ],
                 "api",
                 min_polling_interval_ms: 0
               )

      assert msg =~ "expires_in"
    end

    test "P3: missing user_code is rejected" do
      stub_flow(
        :odv_no_uc,
        da_with(%{"user_code" => nil}),
        fn _conn -> raise "poll must not be reached after validation fails" end
      )

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :odv_no_uc}]],
                 "api"
               )

      assert msg =~ "user_code"
    end

    test "P3: empty user_code is rejected" do
      stub_flow(:odv_empty_uc, da_with(%{"user_code" => ""}), fn _conn ->
        raise "no poll"
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_empty_uc}]
                 ],
                 "api"
               )

      assert msg =~ "user_code"
    end

    test "P3: missing verification_uri is rejected" do
      stub_flow(:odv_no_vu, da_with(%{"verification_uri" => nil}), fn _conn ->
        raise "no poll"
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :odv_no_vu}]],
                 "api"
               )

      assert msg =~ "verification_uri"
    end

    test "P3: missing expires_in is rejected (not silently defaulted)" do
      stub_flow(:odv_no_exp, da_with(%{"expires_in" => nil}), fn _conn ->
        raise "no poll"
      end)

      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :odv_no_exp}]],
                 "api"
               )

      assert msg =~ "expires_in"
    end

    test "P4: does NOT poll after local deadline (re-check after sleep)" do
      # Reviewer's exact probe: expires_in: 1, interval: 10. Before the
      # fix, we slept ~1000ms (clamped to remaining), then polled once.
      # If the server returned a token at ~1023ms, we accepted it
      # despite our local deadline having elapsed.
      #
      # After the fix, the post-sleep deadline re-check fires and we
      # return :expired_token without polling. The stub records whether
      # the token endpoint was hit; the assertion is zero polls.
      {:ok, poll_counter} = Agent.start_link(fn -> 0 end)

      stub_flow(
        :odv_no_late_poll,
        da_with(%{"expires_in" => 1, "interval" => 10}),
        fn conn ->
          Agent.update(poll_counter, &(&1 + 1))
          # Server would happily issue a token — but we shouldn't poll.
          Req.Test.json(conn, %{"access_token" => "leaked-late", "token_type" => "Bearer"})
        end
      )

      assert {:error, %HexApi.Error{type: :expired_token}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_no_late_poll}]
                 ],
                 "api",
                 min_polling_interval_ms: 0
               )

      assert Agent.get(poll_counter, & &1) == 0,
             "SDK polled the token endpoint after the local deadline elapsed"
    end

    test "P4: min_polling_interval_ms validation rejects non-integers, negatives, etc." do
      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :never}])

      for bad <- [-1, "5", nil, 1.5, :infinity, [], %{}] do
        assert {:error, %HexApi.Error{type: :config_invalid, message: msg, details: details}} =
                 OAuth.authorize_device(config, "api", min_polling_interval_ms: bad)

        assert msg =~ "min_polling_interval_ms"
        assert details[:value] == bad
      end
    end

    test "P4: min_polling_interval_ms validation accepts 0 (escape hatch for tests)" do
      stub_flow(
        :odv_validation_ok,
        da_with(%{"expires_in" => 0}),
        fn _conn -> raise "no poll" end
      )

      assert {:error, %HexApi.Error{type: :expired_token}} =
               OAuth.authorize_device(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :odv_validation_ok}]
                 ],
                 "api",
                 min_polling_interval_ms: 0
               )
    end

    test "sleep is clamped to remaining time-until-deadline (does not oversleep)" do
      # expires_in: 1s, interval: 10s. Without clamping, we'd sleep 10s
      # past the 1s deadline. With clamping, we sleep ~1s, poll once
      # (server says pending), recurse, deadline check fires → return
      # :expired_token in ~1s of real time.
      stub_flow(
        :odv_clamp,
        da_with(%{"expires_in" => 1, "interval" => 10}),
        fn conn ->
          conn
          |> Plug.Conn.put_resp_content_type("application/json")
          |> Plug.Conn.send_resp(400, ~s({"error": "authorization_pending"}))
        end
      )

      start = System.monotonic_time(:millisecond)

      assert {:error, %HexApi.Error{type: :expired_token}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :odv_clamp}]],
                 "api",
                 min_polling_interval_ms: 0
               )

      elapsed_ms = System.monotonic_time(:millisecond) - start

      # Without clamping, this would be ~10s. With clamping, ~1s.
      assert elapsed_ms < 5_000,
             "sleep oversaw past expiry: elapsed #{elapsed_ms}ms (expected <5000ms)"
    end

    test "default min_polling_interval_ms is 1000 — interval: 0 does NOT tight-loop" do
      # P2 regression: with no min_polling_interval_ms opt, the SDK
      # MUST floor the inter-poll sleep at the documented 1000ms.
      # Before the fix, interval: 0 produced ~21k polls/second; after
      # the fix, consecutive polls are at least 1 second apart.
      {:ok, recorder} = Agent.start_link(fn -> [] end)

      Req.Test.stub(:tight_loop, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "X",
              "verification_uri" => "x",
              "verification_uri_complete" => "x",
              "expires_in" => 1800,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            t = System.monotonic_time(:millisecond)
            count = Agent.get_and_update(recorder, fn ts -> {length(ts), [t | ts]} end)

            if count >= 1 do
              Req.Test.json(conn, %{"access_token" => "tok", "token_type" => "Bearer"})
            else
              conn
              |> Plug.Conn.put_resp_content_type("application/json")
              |> Plug.Conn.send_resp(400, ~s({"error": "authorization_pending"}))
            end
        end
      end)

      assert {:ok, %Token{access_token: "tok"}} =
               OAuth.authorize_device(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :tight_loop}]],
                 "api"
                 # Note: no min_polling_interval_ms — relies on the default 1000.
               )

      [t2, t1] = Agent.get(recorder, & &1)
      gap_ms = t2 - t1

      assert gap_ms >= 1000,
             "polls were #{gap_ms}ms apart (expected >= 1000ms with default floor)"
    end

    test "P3: token endpoint returning 2xx with {\"error\": \"authorization_pending\"} is rejected" do
      # Reviewer's exact probe: server returns 200 with an OAuth error
      # body instead of an access_token. Without the fix, build_token
      # produced %Token{access_token: nil}; with the fix, we reject.
      Req.Test.stub(:bad_2xx, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "dc",
              "user_code" => "X",
              "verification_uri" => "x",
              "verification_uri_complete" => "x",
              "expires_in" => 0,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            Req.Test.json(conn, %{"error" => "authorization_pending"})
        end
      end)

      # Drive directly through poll_token/3 — the lower-level function.
      assert {:error, %HexApi.Error{type: :invalid_response, message: msg}} =
               OAuth.poll_token(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :bad_2xx}]],
                 "dc"
               )

      assert msg =~ "access_token"
    end

    test "P3: token endpoint with 2xx and empty access_token is rejected" do
      Req.Test.stub(:empty_at, fn conn ->
        Req.Test.json(conn, %{"access_token" => "", "token_type" => "Bearer"})
      end)

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               OAuth.poll_token(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :empty_at}]],
                 "dc"
               )
    end

    test "P3: token endpoint with 2xx and non-string access_token is rejected" do
      Req.Test.stub(:nonstring_at, fn conn ->
        Req.Test.json(conn, %{"access_token" => 123, "token_type" => "Bearer"})
      end)

      assert {:error, %HexApi.Error{type: :invalid_response}} =
               OAuth.poll_token(
                 [
                   api_url: "http://api.localhost",
                   req_options: [plug: {Req.Test, :nonstring_at}]
                 ],
                 "dc"
               )
    end

    test "P3: valid token responses still succeed (regression check)" do
      Req.Test.stub(:good_token, fn conn ->
        Req.Test.json(conn, %{
          "access_token" => "real-token",
          "token_type" => "Bearer",
          "expires_in" => 3600
        })
      end)

      assert {:ok, %Token{access_token: "real-token", expires_in: 3600}} =
               OAuth.poll_token(
                 [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :good_token}]],
                 "dc"
               )
    end
  end

  describe "Package.search/3 spec includes :not_modified (P4 from review)" do
    test "search/3 surfaces {:ok, :not_modified} on 304 just like list/2" do
      Req.Test.stub(:search_304, fn conn ->
        assert conn.query_string =~ "search=phoenix"
        Plug.Conn.send_resp(conn, 304, "")
      end)

      config =
        Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :search_304}])

      assert {:ok, :not_modified} = Package.search(config, "phoenix", etag: "cached")
    end
  end

  describe "device_code redaction in error details" do
    test "an Error returned from authorize_device does not leak device_code via Inspect" do
      Req.Test.stub(:dc_redact, fn conn ->
        cond do
          conn.request_path == "/oauth/device_authorization" ->
            Req.Test.json(conn, %{
              "device_code" => "DEVICE-CODE-SHOULD-NOT-LEAK",
              "user_code" => "X",
              "verification_uri" => "x",
              "verification_uri_complete" => "x",
              "expires_in" => 1800,
              "interval" => 0
            })

          conn.request_path == "/oauth/token" ->
            conn
            |> Plug.Conn.put_resp_content_type("application/json")
            |> Plug.Conn.send_resp(
              400,
              ~s({"error": "access_denied", "device_code": "DEVICE-CODE-SHOULD-NOT-LEAK"})
            )
        end
      end)

      {:error, err} =
        OAuth.authorize_device(
          [api_url: "http://api.localhost", req_options: [plug: {Req.Test, :dc_redact}]],
          "api",
          min_polling_interval_ms: 0
        )

      assert err.type == :access_denied

      inspected = inspect(err)
      refute inspected =~ "DEVICE-CODE-SHOULD-NOT-LEAK"
    end
  end
end
