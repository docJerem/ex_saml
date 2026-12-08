defmodule ExSaml.AuthHandlerTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Plug.Conn
  import Plug.Test

  alias ExSaml.AuthHandler

  setup do
    previous_idps = Application.get_env(:ex_saml, :identity_providers)
    Application.put_env(:ex_saml, :identity_providers, %{})

    on_exit(fn ->
      if previous_idps do
        Application.put_env(:ex_saml, :identity_providers, previous_idps)
      else
        Application.delete_env(:ex_saml, :identity_providers)
      end
    end)

    opts =
      Plug.Session.init(
        store: :cookie,
        key: "_ex_saml_auth_handler_test_session",
        encryption_salt: "salty enc",
        signing_salt: "salty signing",
        key_length: 64
      )

    conn =
      conn(:get, "/request/code")
      |> Plug.Session.call(opts)
      |> fetch_session()

    {:ok, conn: conn}
  end

  describe "request_idp/2" do
    test "answers 403 and halts for an IdP that is not loaded", %{conn: conn} do
      log =
        capture_log(fn ->
          conn = AuthHandler.request_idp(conn, "unknown-idp")

          send(self(), {:conn, conn})
        end)

      assert_received {:conn, conn}
      assert conn.status == 403
      assert conn.resp_body == "invalid_request unknown IdP"
      assert conn.halted
      refute Map.has_key?(conn.private, :ex_saml_idp)
      assert log =~ ~s(unknown IdP "unknown-idp")
    end
  end
end
