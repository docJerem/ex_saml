defmodule ExSaml.Core.SpConfig do
  @moduledoc """
  Represents a SAML Service Provider configuration.

  Ported from the Erlang `esaml_sp` record. Holds all configuration
  needed for SP operations including keys, certificates, and signing options.

  ## Rotating the key and certificate

  `next_key` and `next_certificate` are the ones about to replace `key` and
  `certificate`. Until they do, `key` signs everything; an encrypted assertion
  is decrypted with either, the metadata publishes both certificates, and
  `with_next_credentials/1` gives the configuration that signs with the next
  ones, for the request that tests them.
  """

  alias ExSaml.Core.{Contact, Org}

  defstruct org: %Org{},
            tech: %Contact{},
            key: nil,
            certificate: nil,
            cert_chain: [],
            next_key: nil,
            next_certificate: nil,
            sp_sign_requests: false,
            idp_signs_assertions: true,
            idp_signs_envelopes: true,
            idp_signs_logout_requests: true,
            sp_sign_metadata: false,
            trusted_fingerprints: [],
            metadata_uri: "",
            consume_uri: "",
            logout_uri: nil,
            encrypt_mandatory: false,
            entity_id: nil

  @type t :: %__MODULE__{
          org: Org.t(),
          tech: Contact.t(),
          key: term() | nil,
          certificate: binary() | nil,
          cert_chain: [binary()],
          next_key: term() | nil,
          next_certificate: binary() | nil,
          sp_sign_requests: boolean(),
          idp_signs_assertions: boolean(),
          idp_signs_envelopes: boolean(),
          idp_signs_logout_requests: boolean(),
          sp_sign_metadata: boolean(),
          trusted_fingerprints: [String.t() | binary()],
          metadata_uri: String.t(),
          consume_uri: String.t(),
          logout_uri: String.t() | nil,
          encrypt_mandatory: boolean(),
          entity_id: String.t() | nil
        }

  @doc """
  The configuration that signs with the next key and certificate, or `:error`
  when it has none.
  """
  @spec with_next_credentials(t()) :: {:ok, t()} | :error
  def with_next_credentials(%__MODULE__{next_key: key, next_certificate: certificate} = sp)
      when is_tuple(key) and is_binary(certificate) do
    {:ok, %{sp | key: key, certificate: certificate, next_key: nil, next_certificate: nil}}
  end

  def with_next_credentials(%__MODULE__{}), do: :error
end
