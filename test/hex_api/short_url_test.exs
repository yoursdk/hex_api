defmodule HexApi.ShortUrlTest do
  use ExUnit.Case, async: true

  alias HexApi.{Config, ShortUrl}

  test "create/2 posts the url and returns the shortened URL string" do
    self_pid = self()

    Req.Test.stub(:short_create, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/short_url"
      {:ok, body, _} = Plug.Conn.read_body(conn)
      send(self_pid, {:body, Jason.decode!(body)})

      # hex.pm returns ONLY the shortened url, in the `url` field
      Req.Test.json(conn, %{"url" => "https://hex.pm/l/abcde"})
    end)

    config =
      Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :short_create}])

    assert {:ok, "https://hex.pm/l/abcde"} =
             ShortUrl.create(config, "https://hex.pm/packages/jason")

    assert_received {:body, %{"url" => "https://hex.pm/packages/jason"}}
  end

  test "create/2 returns :invalid_response when the body lacks `url`" do
    Req.Test.stub(:short_bad, fn conn -> Req.Test.json(conn, %{"oops" => true}) end)

    config =
      Config.new(api_url: "http://api.localhost", req_options: [plug: {Req.Test, :short_bad}])

    assert {:error, %HexApi.Error{type: :invalid_response}} =
             ShortUrl.create(config, "https://hex.pm/")
  end
end
