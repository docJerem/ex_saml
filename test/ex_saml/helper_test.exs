defmodule ExSaml.HelperTest do
  use ExUnit.Case, async: true

  alias ExSaml.Core.{Contact, Org, SpConfig}
  alias ExSaml.Helper

  describe "sp_metadata/1" do
    test "is well-formed UTF-8 with a non-ASCII organization name" do
      xml = Helper.sp_metadata(sp_config(sp_sign_metadata: false))

      assert String.valid?(xml)
      assert xml =~ "Sécurité sociale"
      assert {:ok, _} = ExSaml.Metadata.validate(xml)
    end

    test "is well-formed UTF-8 once signed" do
      key = "test/data/test.pem" |> File.read!() |> decode_pem()
      cert = "test/data/test.crt" |> File.read!() |> decode_pem(:der)

      xml = Helper.sp_metadata(sp_config(sp_sign_metadata: true, key: key, certificate: cert))

      assert String.valid?(xml)
      assert xml =~ "ds:SignatureValue"

      # xmerl reads the bytes as UTF-8, as an IdP does: it exits on a lone 0xE9.
      {doc, _} = xml |> :erlang.binary_to_list() |> :xmerl_scan.string(namespace_conformant: true)

      assert [name | _] =
               :xmerl_xpath.string(~c"//*[local-name()='OrganizationName']/text()", doc)

      assert name |> elem(4) |> List.to_string() == "Sécurité sociale"
    end
  end

  defp sp_config(overrides) do
    struct!(
      SpConfig,
      Keyword.merge(
        [
          org: %Org{
            name: String.to_charlist("Sécurité sociale"),
            displayname: String.to_charlist("Sécurité sociale"),
            url: ~c"https://example.com"
          },
          tech: %Contact{name: String.to_charlist("Hélène"), email: ~c"admin@example.com"},
          sp_sign_requests: false,
          metadata_uri: ~c"https://sp.example.com/sp/metadata/idp",
          consume_uri: ~c"https://sp.example.com/sp/consume/idp",
          logout_uri: ~c"https://sp.example.com/sp/logout/idp",
          entity_id: ~c"https://sp.example.com/saml"
        ],
        overrides
      )
    )
  end

  defp decode_pem(pem, as \\ :key) do
    [entry] = :public_key.pem_decode(pem)

    case as do
      :key -> :public_key.pem_entry_decode(entry)
      :der -> elem(entry, 1)
    end
  end
end
