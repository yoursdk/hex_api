defmodule HexApi.SignatureTest do
  use ExUnit.Case, async: false

  alias HexApi.{Signature, TestRepo}

  test "verify/2 returns the inner payload for a valid signature" do
    {pem, _priv} = TestRepo.keypair()
    payload = "hello, registry"
    signed = TestRepo.sign_payload(payload)

    assert {:ok, ^payload} = Signature.verify(signed, pem)
  end

  test "verify/2 returns :signature_invalid when payload is tampered" do
    {pem, _priv} = TestRepo.keypair()
    payload = "original"
    signed = TestRepo.sign_payload(payload)

    # Re-encode the same Signed message but with a different inner payload
    decoded = :hex_pb_signed.decode_msg(signed, :Signed)
    tampered = :hex_pb_signed.encode_msg(%{decoded | payload: "tampered"}, :Signed)

    assert {:error, %HexApi.Error{type: :signature_invalid}} = Signature.verify(tampered, pem)
  end

  test "verify/2 returns :config_invalid when public key is missing" do
    payload = "x"
    signed = TestRepo.sign_payload(payload)

    assert {:error, %HexApi.Error{type: :config_invalid}} = Signature.verify(signed, nil)
  end

  test "verify/2 returns :config_invalid when PEM is malformed" do
    signed = TestRepo.sign_payload("x")

    assert {:error, %HexApi.Error{type: :config_invalid}} =
             Signature.verify(signed, "not a real pem")
  end

  test "verify/2 returns :invalid_response on garbage signed envelope" do
    {pem, _priv} = TestRepo.keypair()

    assert {:error, %HexApi.Error{type: :invalid_response}} =
             Signature.verify(<<0xFF, 0xFE, 0xFD>>, pem)
  end

  test "unwrap/1 returns the payload regardless of signature" do
    payload = "x"
    signed = TestRepo.sign_payload(payload)

    assert {:ok, ^payload} = Signature.unwrap(signed)
  end
end
