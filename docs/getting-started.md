# Getting started

`laravel-rust-saml2` provides a pure-Rust SAML 2.0 Service Provider (`laravel-rust-saml2-core`) and
a Laravel for Rust `0.2` adapter (`laravel-rust-saml2`).

## Installation

Add `laravel-rust-saml2` to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-saml2 = "0.1"
```

If you do not need Laravel container integration, depend on `laravel-rust-saml2-core` directly.

## Configuration

Register `Saml2ServiceProvider` in your Laravel application and configure `SAML2_*` environment
variables:

```dotenv
SAML2_SP_ENTITYID=https://sp.example.com/saml2/metadata
SAML2_SP_ACS_URL=https://sp.example.com/saml2/acs
SAML2_SP_SLS_URL=https://sp.example.com/saml2/sls
SAML2_IDP_ENTITYID=https://idp.example.com/metadata
SAML2_IDP_SSO=https://idp.example.com/sso
SAML2_IDP_SLO=https://idp.example.com/slo
SAML2_IDP_x509="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
```

For Identity Provider certificate rollover, supply multiple concatenated PEM blocks or
comma-separated Base64 certificates in `SAML2_IDP_CERTS` (or `SAML2_IDP_x509`).

## Login and ACS flow

1. Generate an `AuthnRequest` with `Saml2Auth::login(&AuthnRequestOptions::new())`.
2. Persist `login.id` in the user's session before redirecting the browser to `login.redirect_url`.
3. In your `POST /saml2/acs` handler, retrieve and remove the stored request ID, then call
   `auth.acs(&saml_response_b64, Some(&stored_request_id))`.
4. Insert `user.assertion().assertion_id` into a shared cache with an atomic insert-if-absent that
   keeps it until at least the returned `user.assertion().replay_cache_until` timestamp (which
   covers every interval in which the verifier can accept the assertion, including clock skew and
   any additional bearer confirmation), and reject the login if it was already there. This blocks
   assertion replay.
5. Validate `RelayState` with `Saml2User::intended_url(relay_state, &["https://sp.example.com"])`
   before redirecting.

## IdP metadata import

To bootstrap `IdpConfig` from an Identity Provider metadata XML document:

```rust,no_run
use laravel_rust_saml2::{IdpConfig, parse_idp_metadata};

# fn example(xml: &str) -> laravel_rust_saml2::Result<()> {
let metadata = parse_idp_metadata(xml)?;
let idp = IdpConfig::from_metadata(&metadata)?;
assert!(!idp.certificates.is_empty());
# Ok(())
# }
```

## Single Logout (SLO)

- SP-initiated logout: call `auth.logout(&LogoutRequestOptions { name_id, session_index, .. })`,
  store `result.id`, and redirect to `result.redirect_url`. Verify the returning IdP query string
  with `auth.sls_response(raw_query, Some(&stored_logout_id))`.
- IdP-initiated logout: pass the raw HTTP request query string (without re-encoding) to
  `auth.sls_request(raw_query)`, terminate the local session, and redirect to
  `auth.logout_response(&req.id, req.relay_state.as_deref(), None)?.redirect_url`.
