defmodule ExSaml.Core.Assertion do
  @moduledoc """
  Represents a SAML Assertion element.

  Ported from the Erlang `esaml_assertion` record.

  `ExSaml.Core.Sp.validate_assertion/3` also says how it was received:
  `decrypted_with` is the service provider key an encrypted assertion was
  decrypted with (`:current`, or `:next` for the one of a rotation; `nil` when
  it was not encrypted), and `signing_certificates` the certificates (DER) the
  signatures of the response and of the assertion were verified with.
  """

  alias ExSaml.Core.Subject

  defstruct version: "2.0",
            issue_instant: "",
            recipient: "",
            issuer: "",
            subject: %Subject{},
            conditions: [],
            attributes: [],
            authn: [],
            decrypted_with: nil,
            signing_certificates: []

  @type t :: %__MODULE__{
          version: String.t(),
          issue_instant: String.t(),
          recipient: String.t(),
          issuer: String.t(),
          subject: Subject.t(),
          conditions: keyword(),
          attributes: keyword(),
          authn: keyword(),
          decrypted_with: :current | :next | nil,
          signing_certificates: [binary()]
        }
end
