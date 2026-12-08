defmodule ExSaml.SecurityPlugTest do
  use ExUnit.Case, async: true

  import Plug.Test

  alias ExSaml.SecurityPlug

  test "no header value starts or ends with whitespace" do
    conn =
      :get
      |> conn("/")
      |> SecurityPlug.call(SecurityPlug.init([]))
      |> Plug.Conn.send_resp(200, "")

    for {name, value} <- conn.resp_headers do
      assert value == String.trim(value), "#{name}: #{inspect(value)}"
    end
  end

  test "the content-security-policy carries the nonce of the request" do
    conn =
      :get
      |> conn("/")
      |> SecurityPlug.call(SecurityPlug.init([]))
      |> Plug.Conn.send_resp(200, "")

    [csp] = Plug.Conn.get_resp_header(conn, "content-security-policy")

    assert csp =~ "'nonce-#{conn.private[:ex_saml_nonce]}'"
  end
end
