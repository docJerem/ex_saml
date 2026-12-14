defmodule ExSaml.Core.SpRotationTest do
  @moduledoc """
  A service provider whose key and certificate are being rotated: the current
  ones and the next ones, both known until the next ones take over.
  """
  use ExUnit.Case, async: true

  alias ExSaml.Core.{Assertion, Contact, Org, Sp, SpConfig, Util}
  alias ExSaml.Core.Xml.Dsig

  require Record

  Record.defrecord(:xmlElement, Record.extract(:xmlElement, from_lib: "xmerl/include/xmerl.hrl"))

  @consume_uri "https://sp.example.com/consume"
  @entity_id "https://sp.example.com/metadata"

  setup_all do
    {:ok, current: key_pair("sp current"), next: key_pair("sp next"), idp: key_pair("idp")}
  end

  describe "validate_assertion/2 with an encrypted assertion" do
    test "decrypts with the current key and says so", ctx do
      response = response(ctx.idp, encrypt_for: ctx.current)

      assert {:ok, %Assertion{decrypted_with: :current}} =
               Sp.validate_assertion(response, sp(ctx))
    end

    test "decrypts with the next key and says so", ctx do
      response = response(ctx.idp, encrypt_for: ctx.next)

      assert {:ok, %Assertion{decrypted_with: :next}} = Sp.validate_assertion(response, sp(ctx))
    end

    test "is refused when encrypted for the next key of a service provider without one", ctx do
      response = response(ctx.idp, encrypt_for: ctx.next)
      sp = %{sp(ctx) | next_key: nil, next_certificate: nil}

      assert {:error, :bad_assertion} = Sp.validate_assertion(response, sp)
    end

    test "is refused when encrypted for neither key", ctx do
      response = response(ctx.idp, encrypt_for: key_pair("someone else"))

      assert {:error, :bad_assertion} = Sp.validate_assertion(response, sp(ctx))
    end
  end

  describe "validate_assertion/2 with a plain assertion" do
    test "names no decryption key", ctx do
      assert {:ok, %Assertion{decrypted_with: nil}} =
               Sp.validate_assertion(response(ctx.idp), sp(ctx))
    end

    test "returns the certificate its signature was verified with", ctx do
      idp_cert = ctx.idp.cert

      assert {:ok, %Assertion{signing_certificates: [^idp_cert]}} =
               Sp.validate_assertion(response(ctx.idp), sp(ctx))
    end

    test "returns the one certificate, among several trusted, the IdP signed with", ctx do
      # An IdP that signs with the service provider's key pair (the PFX it
      # imported), in the middle of a rotation: both certificates are trusted.
      sp = %{sp(ctx) | trusted_fingerprints: fingerprints([ctx.current, ctx.next])}

      current_cert = ctx.current.cert
      next_cert = ctx.next.cert

      assert {:ok, %Assertion{signing_certificates: [^current_cert]}} =
               Sp.validate_assertion(response(ctx.current), sp)

      assert {:ok, %Assertion{signing_certificates: [^next_cert]}} =
               Sp.validate_assertion(response(ctx.next), sp)
    end

    test "names no certificate when no signature is required", ctx do
      sp = %{sp(ctx) | idp_signs_assertions: false, idp_signs_envelopes: false}

      assert {:ok, %Assertion{signing_certificates: []}} =
               Sp.validate_assertion(response(ctx.idp), sp)
    end
  end

  describe "generate_authn_request/3" do
    test "is signed with the current key, whatever the next one", ctx do
      request = Sp.generate_authn_request("https://idp.example.com/sso", sp(ctx), :unknown)

      assert {:ok, ctx.current.cert} == Dsig.verify_with_certificate(request, :any)
    end

    test "is signed with the next key by the configuration of the next credentials", ctx do
      {:ok, next_sp} = SpConfig.with_next_credentials(sp(ctx))
      request = Sp.generate_authn_request("https://idp.example.com/sso", next_sp, :unknown)

      assert {:ok, ctx.next.cert} == Dsig.verify_with_certificate(request, :any)
    end
  end

  describe "SpConfig.with_next_credentials/1" do
    test "is an error without a next key and certificate", ctx do
      assert :error = SpConfig.with_next_credentials(%{sp(ctx) | next_key: nil})
      assert :error = SpConfig.with_next_credentials(%{sp(ctx) | next_certificate: nil})
    end
  end

  describe "generate_metadata/1" do
    test "publishes the current certificate alone when there is no next one", ctx do
      sp = %{sp(ctx) | next_key: nil, next_certificate: nil}

      assert key_descriptors(sp) == [
               {"signing", [ctx.current.cert]},
               {"encryption", [ctx.current.cert]}
             ]
    end

    test "publishes the next certificate beside the current one, each in its own descriptor",
         ctx do
      assert key_descriptors(sp(ctx)) == [
               {"signing", [ctx.current.cert]},
               {"signing", [ctx.next.cert]},
               {"encryption", [ctx.current.cert]},
               {"encryption", [ctx.next.cert]}
             ]
    end
  end

  # ---------------------------------------------------------------------------
  # Helpers
  # ---------------------------------------------------------------------------

  defp sp(ctx) do
    %SpConfig{
      metadata_uri: @entity_id,
      consume_uri: @consume_uri,
      org: %Org{name: "Test Org", displayname: "Test Org Display", url: "https://example.com"},
      tech: %Contact{name: "Admin", email: "admin@example.com"},
      key: ctx.current.key,
      certificate: ctx.current.cert,
      next_key: ctx.next.key,
      next_certificate: ctx.next.cert,
      sp_sign_requests: true,
      idp_signs_assertions: true,
      idp_signs_envelopes: false,
      trusted_fingerprints: fingerprints([ctx.idp])
    }
  end

  defp fingerprints(key_pairs),
    do: Enum.map(key_pairs, &{:sha256, :crypto.hash(:sha256, &1.cert)})

  defp key_pair(name) do
    %{cert: cert, key: key} =
      :public_key.pkix_test_root_cert(String.to_charlist(name), key: {:rsa, 2048, 65_537})

    %{cert: cert, key: key}
  end

  # A successful Response whose assertion is signed by `signer`, and encrypted
  # for the certificate of `:encrypt_for` when given.
  defp response(signer, opts \\ []) do
    signed =
      assertion_xml()
      |> parse()
      |> Dsig.sign(signer.key, signer.cert)
      |> serialize()

    assertion =
      case Keyword.get(opts, :encrypt_for) do
        nil -> signed
        recipient -> encrypt(signed, recipient)
      end

    parse("""
    <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" \
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" ID="_response">\
    <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>\
    </samlp:Status>#{assertion}</samlp:Response>\
    """)
  end

  defp assertion_xml do
    now = :calendar.universal_time()
    now_seconds = :calendar.datetime_to_gregorian_seconds(now)
    stamp = &Util.datetime_to_saml(:calendar.gregorian_seconds_to_datetime(now_seconds + &1))

    """
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" \
    ID="_assertion" IssueInstant="#{stamp.(0)}"><saml:Issuer>https://idp.example.com</saml:Issuer>\
    <saml:Subject><saml:NameID>user@example.com</saml:NameID>\
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">\
    <saml:SubjectConfirmationData Recipient="#{@consume_uri}" NotOnOrAfter="#{stamp.(60)}"/>\
    </saml:SubjectConfirmation></saml:Subject>\
    <saml:Conditions NotBefore="#{stamp.(-60)}" NotOnOrAfter="#{stamp.(60)}">\
    <saml:AudienceRestriction><saml:Audience>#{@entity_id}</saml:Audience>\
    </saml:AudienceRestriction></saml:Conditions></saml:Assertion>\
    """
  end

  # AES-256-CBC for the assertion, RSA-OAEP for its key: what an IdP sends.
  defp encrypt(assertion, %{key: {:RSAPrivateKey, _, modulus, exponent, _, _, _, _, _, _, _}}) do
    symmetric_key = :crypto.strong_rand_bytes(32)
    iv = :crypto.strong_rand_bytes(16)

    cipher =
      :crypto.crypto_one_time(:aes_256_cbc, symmetric_key, iv, pad(assertion), true)

    encrypted_key =
      :public_key.encrypt_public(symmetric_key, {:RSAPublicKey, modulus, exponent},
        rsa_padding: :rsa_pkcs1_oaep_padding
      )

    """
    <saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">\
    <xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" \
    Type="http://www.w3.org/2001/04/xmlenc#Element">\
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>\
    <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey>\
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>\
    <xenc:CipherData><xenc:CipherValue>#{Base.encode64(encrypted_key)}</xenc:CipherValue>\
    </xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>\
    <xenc:CipherData><xenc:CipherValue>#{Base.encode64(iv <> cipher)}</xenc:CipherValue>\
    </xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>\
    """
  end

  # XML Encryption padding, kept under a full block: the library strips the
  # trailing bytes below 16.
  defp pad(data) do
    data = if rem(byte_size(data), 16) == 0, do: data <> " ", else: data
    size = 16 - rem(byte_size(data), 16)

    data <> :binary.copy(<<size>>, size)
  end

  defp parse(xml) do
    {element, _rest} =
      xml |> String.to_charlist() |> :xmerl_scan.string(namespace_conformant: true)

    element
  end

  defp serialize(element),
    do: [element] |> :xmerl.export_simple(:xmerl_xml, prolog: []) |> IO.chardata_to_string()

  # The certificates (DER) of each KeyDescriptor of the metadata, with its use.
  defp key_descriptors(sp) do
    ns = [
      namespace: [
        {~c"md", ~c"urn:oasis:names:tc:SAML:2.0:metadata"},
        {~c"dsig", ~c"http://www.w3.org/2000/09/xmldsig#"}
      ]
    ]

    metadata = sp |> Sp.generate_metadata() |> serialize() |> parse()

    for descriptor <- :xmerl_xpath.string(~c"//md:KeyDescriptor", metadata, ns) do
      [use] = :xmerl_xpath.string(~c"string(@use)", descriptor, ns) |> xpath_string()

      certificates =
        for text <- :xmerl_xpath.string(~c".//dsig:X509Certificate/text()", descriptor, ns) do
          text |> elem(4) |> to_string() |> Base.decode64!()
        end

      {use, certificates}
    end
  end

  defp xpath_string({:xmlObj, :string, value}), do: [to_string(value)]
end
