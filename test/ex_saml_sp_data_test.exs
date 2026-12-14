defmodule ExSamlSpDataTest do
  use ExUnit.Case
  import ExUnit.CaptureLog
  alias ExSaml.SpData

  @sp_config1 %{
    id: "sp1",
    entity_id: "urn:test:sp1",
    certfile: "test/data/test.crt",
    keyfile: "test/data/test.pem"
  }

  test "valid-sp-config-1" do
    %SpData{} = sp_data = SpData.load_provider(@sp_config1)
    assert sp_data.valid?
  end

  test "cert-unspecified-sp-config" do
    sp_config = %{@sp_config1 | certfile: ""}
    %SpData{cert: :undefined} = sp_data = SpData.load_provider(sp_config)
    assert sp_data.valid?
  end

  test "key-unspecified-sp-config" do
    sp_config = %{@sp_config1 | keyfile: ""}
    %SpData{key: :undefined} = sp_data = SpData.load_provider(sp_config)
    assert sp_data.valid?
  end

  test "invalid-sp-config-1" do
    sp_config = %{@sp_config1 | id: ""}

    log =
      capture_log(fn ->
        %SpData{} = sp_data = SpData.load_provider(sp_config)
        refute sp_data.valid?
      end)

    assert log =~ "Invalid SP Config"
  end

  test "invalid-sp-config-2" do
    sp_config = %{@sp_config1 | certfile: "non-existent.crt"}

    log =
      capture_log(fn ->
        %SpData{} = sp_data = SpData.load_provider(sp_config)
        refute sp_data.valid?
      end)

    assert log =~ "Failed load SP certfile"
  end

  test "invalid-sp-config-3" do
    sp_config = %{@sp_config1 | keyfile: "non-existent.pem"}

    log =
      capture_log(fn ->
        %SpData{} = sp_data = SpData.load_provider(sp_config)
        refute sp_data.valid?
      end)

    assert log =~ "Failed load SP keyfile"
  end

  test "invalid-sp-config-4" do
    sp_config = %{@sp_config1 | certfile: "test/data/test.pem"}

    log =
      capture_log(fn ->
        %SpData{} = sp_data = SpData.load_provider(sp_config)
        refute sp_data.valid?
      end)

    assert log =~ "Failed load SP certfile"
  end

  test "invalid-sp-config-5" do
    sp_config = %{@sp_config1 | keyfile: "test/data/test.crt"}

    log =
      capture_log(fn ->
        %SpData{} = sp_data = SpData.load_provider(sp_config)
        refute sp_data.valid?
      end)

    assert log =~ "Failed load SP keyfile"
  end

  describe "the next key and certificate of a rotation" do
    setup do
      %{cert: cert, key: key} =
        :public_key.pkix_test_root_cert(~c"sp next", key: {:rsa, 2048, 65_537})

      {:ok, next_cert: cert, next_key: key}
    end

    test "are none by default" do
      assert %SpData{next_cert: :undefined, next_key: :undefined} =
               SpData.load_provider(@sp_config1)
    end

    test "are loaded beside the current ones", %{next_cert: cert, next_key: key} do
      sp_config = Map.merge(@sp_config1, %{next_cert: cert, next_key: key})

      assert %SpData{next_cert: ^cert, next_key: ^key, valid?: true} =
               sp_data = SpData.load_provider(sp_config)

      assert sp_data.cert != cert
      assert sp_data.key != key
    end

    test "are ignored, and the provider kept, when one comes without the other",
         %{next_cert: cert} do
      log =
        capture_log(fn ->
          assert %SpData{next_cert: :undefined, next_key: :undefined, valid?: true} =
                   SpData.load_provider(Map.put(@sp_config1, :next_cert, cert))
        end)

      assert log =~ "next_cert (DER binary) and next_key (key record) go together"
    end
  end
end
