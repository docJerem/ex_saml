defmodule ExSaml.AuthHandler do
  @moduledoc """
  Handles SAML authentication requests (sign-in and sign-out) with the Identity Provider.

  ## Functions

    * `request_idp/3` - Initiates a full SAML SSO request to a specific IdP
    * `send_signin_req/1` - Sends a sign-in request using the IdP from `conn.private[:ex_saml_idp]`
    * `send_signout_req/1` - Sends a sign-out request for the current session
  """

  require Logger
  import Plug.Conn
  alias ExSaml.{Assertion, Helper, IdpData, RelayStateCache, State, Subject}
  alias ExSaml.Core.SpConfig

  import ExSaml.RouterUtil, only: [ensure_sp_uris_set: 2, send_saml_request: 6, redirect: 3]

  @relay_state_cache_ttl :timer.minutes(5)

  @doc """
  Handles the full SAML request to the IdP without requiring an intermediate HTML form.
  Can be called directly in a Phoenix controller action.

  You do not need to call initiate_sso_req, then send_signin_req: the full processus is
  done.

  An `idp_id` that is not among the loaded identity providers is answered with a 403
  `invalid_request unknown IdP` and the conn is halted, as `ExSaml.RouterUtil.check_idp_id/2`
  does on the router.

  ## Options

    * `:sp_credentials` - `:current` (default), or `:next` to sign this one request with the
      service provider's next key and certificate (`next_key` and `next_cert` of its
      configuration): the request that tests them before they replace the current ones. A
      service provider with none loaded is answered with a 403 and the conn is halted, never
      signed with the current key in their place.
  """
  def request_idp(conn, idp_id, opts \\ []) do
    with %IdpData{id: ^idp_id} = idp <- Helper.get_idp(idp_id),
         {:ok, idp} <- with_sp_credentials(idp, Keyword.get(opts, :sp_credentials, :current)) do
      conn
      |> put_private(:ex_saml_idp, idp)
      |> do_request_idp(idp)
    else
      :no_next_credentials ->
        Logger.error(
          "[ExSaml] request_idp: no next key and certificate loaded for IdP #{inspect(idp_id)}"
        )

        conn
        |> send_resp(403, "invalid_request no next service provider credentials")
        |> halt()

      _unknown ->
        Logger.error("[ExSaml] request_idp: unknown IdP #{inspect(idp_id)}")

        conn
        |> send_resp(403, "invalid_request unknown IdP")
        |> halt()
    end
  end

  defp with_sp_credentials(%IdpData{} = idp, :current), do: {:ok, idp}

  # Never the current key in their place: the request is the test of the next
  # ones, and would pass for a key the IdP has not been given.
  defp with_sp_credentials(%IdpData{sp_config: sp_config} = idp, :next) do
    case SpConfig.with_next_credentials(sp_config) do
      {:ok, sp_config} -> {:ok, %IdpData{idp | sp_config: sp_config}}
      :error -> :no_next_credentials
    end
  end

  defp do_request_idp(conn, %IdpData{id: idp_id, idp_metadata: idp_meta, sp_config: sp_cfg} = idp) do
    sp = ensure_sp_uris_set(sp_cfg, conn)
    assertion_key = get_session(conn, "ex_saml_assertion_key")
    relay_state = State.gen_id()
    session_id = get_session(conn, :session_id)
    target_url = conn.private[:ex_saml_target_url] || "/"

    RelayStateCache.put(
      relay_state,
      %{
        relay_state: relay_state,
        session_id: session_id,
        saml_nonce: resolve_saml_nonce(conn),
        idp_id: idp_id,
        user_token: get_session(conn, :user_token),
        redirect_uri: get_session(conn, :redirect_uri),
        target_url: target_url
      },
      ttl: @relay_state_cache_ttl
    )

    {idp_signin_url, req_xml_frag} =
      Helper.gen_idp_signin_req(sp, idp_meta, Map.get(idp, :nameid_format))

    conn
    |> State.delete_assertion(assertion_key)
    # NOTE: conflict with the current Gateway User session ?
    # # if yes then we need to add an option to put back the user token session
    |> configure_session(renew: true)
    |> put_session("relay_state", relay_state)
    |> put_session("idp_id", idp_id)
    |> put_session("target_url", target_url)
    |> send_saml_request(
      idp_signin_url,
      idp.use_redirect_for_req,
      req_xml_frag,
      relay_state,
      idp.remove_saml_encoding
    )
  end

  @doc """
  Sends a SAML sign-in request to the IdP.

  Expects `conn.private[:ex_saml_idp]` and `conn.private[:ex_saml_target_url]` to be set.
  If the user already has a valid assertion for this IdP, redirects to the target URL.
  """
  def send_signin_req(conn) do
    %IdpData{id: idp_id} = idp = conn.private[:ex_saml_idp]
    %IdpData{idp_metadata: idp_meta, sp_config: sp_cfg} = idp
    sp = ensure_sp_uris_set(sp_cfg, conn)

    target_url = conn.private[:ex_saml_target_url] || "/"
    assertion_key = get_session(conn, "ex_saml_assertion_key")

    case State.get_assertion(conn, assertion_key) do
      %Assertion{idp_id: ^idp_id} ->
        conn |> redirect(302, target_url)

      _ ->
        relay_state = State.gen_id()

        session_id = get_session(conn, :session_id)

        RelayStateCache.put(
          relay_state,
          %{
            relay_state: relay_state,
            session_id: session_id,
            saml_nonce: resolve_saml_nonce(conn),
            idp_id: idp_id,
            target_url: target_url,
            user_token: get_session(conn, :user_token),
            redirect_uri: get_session(conn, :redirect_uri)
          },
          ttl: @relay_state_cache_ttl
        )

        {idp_signin_url, req_xml_frag} =
          Helper.gen_idp_signin_req(sp, idp_meta, Map.get(idp, :nameid_format))

        conn
        |> State.delete_assertion(assertion_key)
        |> configure_session(renew: true)
        |> put_session("relay_state", relay_state)
        |> put_session("idp_id", idp_id)
        |> put_session("target_url", target_url)
        |> send_saml_request(
          idp_signin_url,
          idp.use_redirect_for_req,
          req_xml_frag,
          relay_state,
          idp.remove_saml_encoding
        )
    end

    # rescue
    #   error ->
    #     Logger.error("#{inspect error}")
    #     conn |> send_resp(500, "request_failed")
  end

  @doc """
  Sends a SAML sign-out request to the IdP.

  Expects `conn.private[:ex_saml_idp]` to be set. Requires an active assertion
  for the current IdP, otherwise returns 403.
  """
  def send_signout_req(conn) do
    %IdpData{id: idp_id} = idp = conn.private[:ex_saml_idp]
    %IdpData{idp_metadata: idp_meta, sp_config: sp_cfg} = idp
    sp = ensure_sp_uris_set(sp_cfg, conn)

    target_url = conn.private[:ex_saml_target_url] || "/"
    assertion_key = get_session(conn, "ex_saml_assertion_key")

    case State.get_assertion(conn, assertion_key) do
      %Assertion{idp_id: ^idp_id, authn: authn, subject: subject} ->
        session_index = Map.get(authn, "session_index", "")
        core_subject = Subject.to_core(subject)

        {idp_signout_url, req_xml_frag} =
          Helper.gen_idp_signout_req(sp, idp_meta, core_subject, session_index)

        conn = State.delete_assertion(conn, assertion_key)
        relay_state = State.gen_id()

        conn
        |> put_session("target_url", target_url)
        |> put_session("relay_state", relay_state)
        |> put_session("idp_id", idp_id)
        |> delete_session("ex_saml_assertion_key")
        |> send_saml_request(
          idp_signout_url,
          idp.use_redirect_for_req,
          req_xml_frag,
          relay_state,
          idp.remove_saml_encoding
        )

      _ ->
        conn |> send_resp(403, "access_denied")
    end

    # rescue
    #   error ->
    #     Logger.error("#{inspect error}")
    #     conn |> send_resp(500, "request_failed")
  end

  # Prefer a caller-assigned nonce so the SP can persist auxiliary state
  # (e.g. redirect_uri) under the same key the IdP response will resolve to
  # — `put_resp_cookie` does not populate `req_cookies`, so on the first
  # round-trip the cookie fallback can't see what we just set.
  defp resolve_saml_nonce(conn) do
    conn.assigns[:saml_nonce] ||
      fetch_cookies(conn, encrypted: ~w(saml_nonce)).cookies["saml_nonce"] ||
      UUID.uuid4()
  end
end
