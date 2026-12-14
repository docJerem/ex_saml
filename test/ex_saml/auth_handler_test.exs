defmodule ExSaml.AuthHandlerTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Plug.Conn
  import Plug.Test

  alias ExSaml.{AuthHandler, IdpData, SpData}
  alias ExSaml.Core.Xml.Dsig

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
        key_length: 32
      )

    conn =
      conn(:get, "/request/code")
      |> Plug.Session.call(opts)
      |> fetch_session()

    {:ok, conn: conn}
  end

  defmodule StubCache do
    def put(_key, _value, _opts), do: :ok
    def delete(_key), do: :ok
  end

  describe "request_idp/3 with sp_credentials: :next" do
    setup %{conn: conn} do
      previous_cache = Application.get_env(:ex_saml, :cache)
      Application.put_env(:ex_saml, :cache, StubCache)

      on_exit(fn ->
        if previous_cache,
          do: Application.put_env(:ex_saml, :cache, previous_cache),
          else: Application.delete_env(:ex_saml, :cache)
      end)

      %{cert: cert, key: key} =
        :public_key.pkix_test_root_cert(~c"sp next", key: {:rsa, 2048, 65_537})

      sp = %{
        id: "sp1",
        entity_id: "urn:test:sp1",
        certfile: "test/data/test.crt",
        keyfile: "test/data/test.pem"
      }

      idp = %{
        id: "idp1",
        sp_id: "sp1",
        base_url: "http://sp.example.com/sso",
        metadata_file: "test/data/idp_metadata.xml"
      }

      load = fn sp ->
        sps = SpData.load_providers([sp])
        Application.put_env(:ex_saml, :identity_providers, IdpData.load_providers([idp], sps))
        sps["sp1"]
      end

      # The nonce of the form's script, as on the routes that send a request.
      conn =
        conn
        |> Map.put(:secret_key_base, String.duplicate("k", 64))
        |> ExSaml.SecurityPlug.call(ExSaml.SecurityPlug.init([]))

      {:ok, conn: conn, load: load, sp: sp, next_cert: cert, next_key: key}
    end

    test "signs the request with the next key", ctx do
      ctx.load.(Map.merge(ctx.sp, %{next_cert: ctx.next_cert, next_key: ctx.next_key}))

      conn = AuthHandler.request_idp(ctx.conn, "idp1", sp_credentials: :next)

      assert conn.status == 200
      assert signing_certificate(conn) == ctx.next_cert
      # What the response is consumed with is the loaded provider, untouched.
      assert conn.private[:ex_saml_idp].id == "idp1"
    end

    test "signs with the current key by default, whatever the next one", ctx do
      sp = ctx.load.(Map.merge(ctx.sp, %{next_cert: ctx.next_cert, next_key: ctx.next_key}))

      assert ctx.conn |> AuthHandler.request_idp("idp1") |> signing_certificate() == sp.cert

      assert ctx.conn
             |> AuthHandler.request_idp("idp1", sp_credentials: :current)
             |> signing_certificate() == sp.cert
    end

    test "answers 403 and halts, signing nothing, without a next key loaded", ctx do
      ctx.load.(ctx.sp)

      log =
        capture_log(fn ->
          send(self(), {:conn, AuthHandler.request_idp(ctx.conn, "idp1", sp_credentials: :next)})
        end)

      assert_received {:conn, conn}
      assert conn.status == 403
      assert conn.resp_body == "invalid_request no next service provider credentials"
      assert conn.halted
      assert log =~ ~s(no next key and certificate loaded for IdP "idp1")
    end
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

  # The certificate (DER) the AuthnRequest of a response was signed with.
  defp signing_certificate(conn) do
    [_, encoded] = Regex.run(~r/name="SAMLRequest" value="([^"]+)"/, conn.resp_body)

    {request, _rest} =
      encoded
      |> Base.decode64!()
      |> String.to_charlist()
      |> :xmerl_scan.string(namespace_conformant: true)

    {:ok, certificate} = Dsig.verify_with_certificate(request, :any)
    certificate
  end
end
