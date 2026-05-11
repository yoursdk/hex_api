defmodule HexApi.ErrorTest do
  use ExUnit.Case, async: true

  alias HexApi.Error

  test "new/3 builds the struct and surfaces :status from details" do
    err = Error.new(:not_found, "no", %{status: 404, body: "x"})
    assert %Error{type: :not_found, message: "no", status: 404} = err
    assert err.details == %{status: 404, body: "x"}
  end

  test "new/2 defaults details to %{}" do
    err = Error.new(:network_error, "boom")
    assert err.details == %{}
    assert err.status == nil
  end

  test "implements Exception" do
    err = Error.new(:unauthorized, "bad key")
    assert is_exception(err)
    assert Exception.message(err) == "bad key"
  end

  describe "truncate_exception/2" do
    test "passes short strings through unchanged" do
      assert Error.truncate_exception("hello") == "hello"
    end

    test "truncates long strings with an ellipsis suffix" do
      long = String.duplicate("x", 1000)
      truncated = Error.truncate_exception(long)

      assert byte_size(truncated) == 512 + 3
      assert String.ends_with?(truncated, "...")
    end

    test "extracts message from an Exception struct" do
      e = %RuntimeError{message: "boom"}
      assert Error.truncate_exception(e) == "boom"
    end

    test "honors a custom max size" do
      long = String.duplicate("x", 100)
      truncated = Error.truncate_exception(long, 10)
      assert byte_size(truncated) == 13
      assert String.starts_with?(truncated, "xxxxxxxxxx")
      assert String.ends_with?(truncated, "...")
    end
  end
end
