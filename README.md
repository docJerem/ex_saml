# ExSaml

[![Hex.pm](https://img.shields.io/hexpm/v/ex_saml.svg)](https://hex.pm/packages/ex_saml)
[![Docs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/ex_saml)

SAML 2.0 Service Provider (SP) library for Elixir/Phoenix applications.

Originally built from the [Samly](https://hex.pm/packages/samly) codebase (by [handnot2](https://github.com/handnot2/samly)), before the [Dropbox fork](https://github.com/dropbox/samly) was created. Dropbox's fork has since been [declared unmaintained](https://github.com/dropbox/samly/pull/23#issuecomment-2537921498). ExSaml is the actively maintained successor, with enhanced security, configurable caching, and streamlined routing.

## Features

- SP-initiated and IdP-initiated SSO flows
- Single Logout (SLO) support
- SP metadata generation, and validation of SP and IdP metadata against the SAML 2.0 specification (`ExSaml.Metadata.validate/2`)
- RSA (SHA-256/384/512) and ECDSA (P-256, P-384, P-521) signatures
- Multi-IdP support with per-IdP configuration
- IdP identification via path segment or subdomain
- Pluggable assertion storage (ETS, Session, Nebulex cache)
- Relay state cache with anti-replay protection
- Security headers plug (CSP with nonce, X-Frame-Options, etc.)
- Support for many IdP types: ADFS, Azure AD, Google, Keycloak, Okta, OneLogin, PingFederate, PingOne, IBM Security Verify, LemonLDAP

## Installation

Add `ex_saml` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:ex_saml, "~> 1.2"}
  ]
end
```

## Configuration

### Service Provider

```elixir
config :ex_saml, ExSaml.Provider,
  service_providers: [
    %{
      id: "my_sp",
      entity_id: "urn:myapp:sp",
      certfile: "path/to/sp.crt",
      keyfile: "path/to/sp.key",
      # Optional
      contact_name: "Admin",
      contact_email: "admin@example.com",
      org_name: "My Org",
      org_displayname: "My Organization",
      org_url: "https://example.com"
    }
  ]
```

You can also provide `cert` and `key` directly instead of file paths.

### Identity Provider

```elixir
config :ex_saml, ExSaml.Provider,
  identity_providers: [
    %{
      id: "my_idp",
      sp_id: "my_sp",
      base_url: "https://myapp.example.com",
      metadata_file: "path/to/idp_metadata.xml",
      # Or inline: metadata: "<EntityDescriptor ...>",
      nameid_format: :email,
      sign_requests: true,
      sign_metadata: true,
      signed_assertion_in_resp: true,
      signed_envelopes_in_resp: false,
      allow_idp_initiated_flow: true,
      use_redirect_for_req: false,
      use_redirect_for_slo: false,
      allowed_target_urls: ["https://myapp.example.com/dashboard"]
    }
  ],
  idp_id_from: :path_segment  # or :subdomain
```

Supported `nameid_format` values: `:email`, `:x509`, `:windows`, `:krb`, `:persistent`, `:transient`. When the option is absent, the format declared in the IdP metadata is used.

The boolean options above are shown with their default values. One more exists, `remove_saml_encoding` (default `false`): it drops the `SAMLEncoding` query parameter from HTTP-Redirect requests, for the IdPs that reject it (LemonLDAP).

An IdP whose configuration is invalid (unreadable metadata, unknown `sp_id`, SP certificate or key missing while `sign_requests` or `sign_metadata` is set) is logged and skipped.

### Fallback Target URL

After a sign-in, the user is redirected to the target URL of the request. When there is none, `fallback_target_url` is used (default `"/"`):

```elixir
config :ex_saml, fallback_target_url: "https://myapp.example.com/"
```

### State Store

Choose where authenticated assertions are stored:

```elixir
# ETS (default)
config :ex_saml, ExSaml.State,
  store: ExSaml.State.ETS

# Plug Session
config :ex_saml, ExSaml.State,
  store: ExSaml.State.Session

# Nebulex Cache
config :ex_saml, ExSaml.State,
  store: ExSaml.State.Cache
```

The ETS and session stores take options: `opts: [table: :my_ets_table]` for the name of the ETS table, `opts: [key: :my_assertion]` for the session key. A custom store implements the `ExSaml.State.Store` behaviour.

### Cache

Configure the [Nebulex](https://hex.pm/packages/nebulex) cache module (Nebulex 2.x) used for the relay state, the authorization codes and, with `ExSaml.State.Cache`, the assertions:

```elixir
config :ex_saml, cache: MyApp.Cache
```

The relay state of every sign-in request goes through this cache, so it is required whichever state store is chosen.

### Dynamic Provider Loading

For loading providers from a database at runtime:

```elixir
config :ex_saml,
  service_providers_accessor: &MyApp.Saml.service_providers/0,
  identity_providers_accessor: &MyApp.Saml.identity_providers/0
```

Each function returns a list of maps of the same shape as the `service_providers` and `identity_providers` lists above, which they replace. They are called shortly after the application starts, with retries while the database is not ready, and again on every `ExSaml.BoostrapProvidersLoader.reload/0`, to call after a provider is created, changed or deleted.

## Setup

### Supervision Tree

Nothing to add: the `:ex_saml` application starts `ExSaml.Provider` and the providers loader in its own supervision tree.

After changing the `ExSaml.Provider` configuration at runtime, call `ExSaml.Provider.refresh_providers/0` to apply it.

### Router

Forward SAML routes in your Phoenix router:

```elixir
forward "/sso", ExSaml.Router
```

This exposes:
- `POST /sso/auth/signin/:idp_id` - Initiate sign-in
- `POST /sso/auth/signout/:idp_id` - Initiate sign-out
- `GET /sso/sp/metadata/:idp_id` - SP metadata
- `POST /sso/sp/consume/:idp_id` - Assertion Consumer Service (ACS)
- `POST /sso/sp/logout/:idp_id` - Single Logout (request or response from the IdP)
- `POST /sso/csp-report` - CSP violation report endpoint

The `/sso/auth` routes are protected by `Plug.CSRFProtection`. With `idp_id_from: :subdomain`, the IdP is read from the subdomain of the host instead of the path.

`ExSaml.get_metadata_uri/3`, `ExSaml.get_acs_uri/3` and `ExSaml.get_signin_uri/3` build these URLs, e.g. to give them to the administrator of an IdP:

```elixir
ExSaml.get_acs_uri("https://myapp.example.com", "/sso", "my_idp")
# "https://myapp.example.com/sso/sp/consume/my_idp"
```

## Usage

### Requesting an IdP Directly

```elixir
ExSaml.AuthHandler.request_idp(conn, idp_id)
```

It sends the sign-in request from a controller action, without the intermediate form. An `idp_id` that is not among the loaded identity providers is answered with a 403 and the conn is halted.

### Rotating a Service Provider's Key and Certificate

A service provider is given the key and certificate that are about to replace its own, beside them:

```elixir
%{
  id: "my_sp",
  cert: current_certificate_der,
  key: current_private_key,
  next_cert: next_certificate_der,
  next_key: next_private_key
}
```

Until they take over, sign-ins go on as before: the current key signs every request. Meanwhile:

- an encrypted assertion is decrypted with either key, since the IdP encrypts with whichever certificate it holds;
- the SP metadata publishes both certificates, each in its own `KeyDescriptor`;
- `ExSaml.AuthHandler.request_idp(conn, idp_id, sp_credentials: :next)` signs one request with the next key and certificate, to test them. Without a next key loaded it answers a 403 and halts the conn, rather than sign with the current key.

The assertion says how it was received: `decrypted_with` is `:current`, `:next` or `nil` (not encrypted), and `signing_certificates` holds the certificates (DER) its signatures were verified with.

For an IdP that signs with a certificate its metadata does not hold yet, `extra_signing_certs: [base64_der]` on the identity provider trusts it beside the ones of the metadata.

Once the test has passed, load the service provider with the next key and certificate as `key` and `cert`, and call `ExSaml.BoostrapProvidersLoader.reload/0`.

### Initiating Sign-In

```elixir
ExSaml.AuthHandler.send_signin_req(conn)
```

### Initiating Sign-Out

```elixir
ExSaml.AuthHandler.send_signout_req(conn)
```

### Retrieving the Active Assertion

```elixir
assertion = ExSaml.get_active_assertion(conn)
```

To get a specific attribute:

```elixir
email = ExSaml.get_attribute(assertion, "email")
# a list when the attribute is multi-valued
groups = ExSaml.get_attribute(assertion, "groups")
```

The `ExSaml.Assertion` struct contains:
- `idp_id` - Identity Provider identifier
- `subject` - User identity (`name`, `in_response_to`, `notonorafter`)
- `issuer` - IdP entity ID
- `attributes` - IdP-provided attributes
- `computed` - Locally computed attributes
- `conditions` / `authn` - Additional SAML metadata

### Validating Metadata

`ExSaml.Metadata.validate/2` checks an SP or IdP metadata document against the SAML 2.0 specification, e.g. before storing the metadata an administrator uploads:

```elixir
case ExSaml.Metadata.validate(xml) do
  {:ok, _result} -> :ok
  {:error, %ExSaml.Metadata.ValidationResult{errors: errors}} -> {:error, errors}
end
```

The `:ignore` option takes a list of violation codes to silence.

## Architecture

```
Request
  |
  v
ExSaml.Router
  |
  v
ExSaml.SecurityPlug (CSP nonce, security headers)
  |
  |-- /auth/*      -> ExSaml.AuthRouter -> ExSaml.AuthHandler (sign-in, sign-out requests)
  |-- /sp/*        -> ExSaml.SPRouter   -> ExSaml.SPHandler (metadata, ACS, SLO)
  |-- /csp-report  -> ExSaml.CsprRouter
  |
  v
ExSaml.State (assertion storage: ETS | Session | Cache)

ExSaml.Provider (GenServer loading the SP/IdP configuration at start)
```

## Security

ExSaml includes hardened defaults for SAML processing:

- **XXE protection** — All XML parsing uses `allow_entities: false` ([CVE-2026-28809](https://cna.erlef.org/cves/CVE-2026-28809.html))
- **NotBefore validation** — Assertions are rejected if issued in the future (with 5s clock skew tolerance)
- **Algorithm whitelist** — RSA-SHA256/384/512 and ECDSA-SHA256/384/512 (P-256, P-384, P-521) are accepted; unknown signature algorithms return a clean error instead of crashing; RSA-SHA1 is rejected
- **Namespace-conformant parsing** — All `xmerl_scan` calls enforce `namespace_conformant: true`

To report a security issue, email security@cryptr.co.

## Migrating from Samly

If you're coming from [Samly](https://hex.pm/packages/samly) or the [Dropbox fork](https://github.com/dropbox/samly), see the [Migration Guide](guides/migrating_from_samly.md) for a step-by-step walkthrough covering module renaming, config changes, removed features, and a migration checklist.

### Key Differences

- **Security Plug** - Centralized security headers with CSP nonce support
- **Configurable cache backend** - Cache module set via `config.exs` instead of hardcoded
- **Nonce validation** - Cryptographic nonce generated and validated during auth flow
- **Relay state anti-replay** - `RelayStateCache.take/1` atomically reads and deletes relay state
- **Streamlined routing** - Removed unused routes, simplified session handling

## Documentation

Full documentation is available on [HexDocs](https://hexdocs.pm/ex_saml).

## License

See [LICENSE](LICENSE) for details.
