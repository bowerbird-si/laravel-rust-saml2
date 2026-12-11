# Getting started

Install `laravel-rust-saml2`, configure `SAML2_*` environment variables, register `Saml2ServiceProvider`, and run your first SAML 2.0 login flow.

## Choose a crate

| Crate | Framework dependency | Use when |
| --- | --- | --- |
| `laravel-rust-saml2` | `laravel-rust` 0.3 | Adding SAML 2.0 SSO, SLO, and BookStack-style attribute mapping to a Laravel for Rust app. |
| `laravel-rust-saml2-core` | none | Embedding pure-Rust SAML 2.0, Exclusive C14N, and XML-DSig verification in any Rust service. |

Both crates enforce `#![forbid(unsafe_code)]` with zero OpenSSL, `libxml2`, or `xmlsec1` dependencies.

## Installation

Add the Laravel adapter from crates.io:

```sh
cargo add laravel-rust-saml2@0.2
```

Or add it to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-saml2 = "0.2"
```

If you do not need Laravel container integration, depend on `laravel-rust-saml2-core = "0.2"` directly.

## Laravel for Rust setup

Register `Saml2ServiceProvider` during application bootstrap:

```rust
use laravel::foundation::Application;
use laravel_rust_saml2::Saml2ServiceProvider;

fn configure() {
    let _app = Application::configure().with_providers(|providers| {
        providers.add(Saml2ServiceProvider::new());
    });
}
```

Configure `SAML2_*` environment variables in `.env`:

```dotenv
SAML2_SP_ENTITYID=https://sp.example.com/saml2/metadata
SAML2_SP_ACS_URL=https://sp.example.com/saml2/acs
SAML2_SP_SLS_URL=https://sp.example.com/saml2/sls
SAML2_IDP_ENTITYID=https://idp.example.com/metadata
SAML2_IDP_SSO=https://idp.example.com/sso
SAML2_IDP_SLO=https://idp.example.com/slo
SAML2_IDP_x509="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
```

| Environment variable | Alias | Default | Purpose |
| --- | --- | --- | --- |
| `SAML2_SP_ENTITYID` | `SAML2_SP_ENTITY_ID` | `""` | Service Provider Entity ID URI. |
| `SAML2_SP_ACS_URL` | — | `""` | SP Assertion Consumer Service HTTPS URL. |
| `SAML2_SP_SLS_URL` | — | unset | Optional SP Single Logout Service HTTPS URL. |
| `SAML2_SP_NAMEID_FORMAT` | — | `persistent` URI | Requested `NameIDFormat` URI. |
| `SAML2_SP_CERT_x509` | `SAML2_SP_x509` | unset | Optional SP signing certificate (PEM or Base64). |
| `SAML2_SP_CERT_PRIVATEKEY` | `SAML2_SP_x509_KEY` | `""` | Optional SP signing private key PEM (redacted, zeroized). |
| `SAML2_IDP_ENTITYID` | `SAML2_IDP_ENTITY_ID` | `""` | Identity Provider Entity ID URI. |
| `SAML2_IDP_SSO` | `SAML2_IDP_SSO_URL` | `""` | IdP Single Sign-On HTTPS URL. |
| `SAML2_IDP_SLO` | `SAML2_IDP_SLO_URL` | unset | Optional IdP Single Logout HTTPS URL. |
| `SAML2_IDP_SLO_RESPONSE_URL` | — | unset | Optional IdP SLO response HTTPS URL. |
| `SAML2_IDP_CERTS` | `SAML2_IDP_x509` | `[]` | One or more IdP signing X.509 certs (concatenated PEM blocks or comma-separated Base64). |
| `SAML2_WANT_ASSERTIONS_SIGNED` | — | `true` | Require `<saml:Assertion>` XML-DSig signature. |
| `SAML2_WANT_MESSAGES_SIGNED` | — | `false` | Require `<samlp:Response>` XML-DSig signature (at least one signature check must stay `true`). |
| `SAML2_AUTHN_REQUESTS_SIGNED` | — | `false` | Sign outgoing `AuthnRequest` messages (requires SP private key). |
| `SAML2_LOGOUT_REQUESTS_SIGNED` | — | `false` | Sign outgoing `LogoutRequest` messages. |
| `SAML2_LOGOUT_RESPONSES_SIGNED` | — | `false` | Sign outgoing `LogoutResponse` messages. |
| `SAML2_SIGN_METADATA` | — | `false` | Sign generated SP metadata XML. |
| `SAML2_ALLOW_UNSOLICITED_RESPONSES` | — | `false` | Allow IdP-initiated responses without an `InResponseTo` match. |
| `SAML2_ALLOW_INSECURE_HTTP` | — | `false` | Dev-only opt-in for non-localhost `http://` endpoints. |
| `SAML2_CLOCK_SKEW_SECONDS` | — | `180` | Allowed clock skew in seconds (hard ceiling `600`). |
| `SAML2_EMAIL_ATTRIBUTE` | — | `"email"` | Assertion attribute carrying the user's email. |
| `SAML2_DISPLAY_NAME_ATTRIBUTES` | — | `"username"` | `\|`-separated attributes joined into display name (e.g. `givenName\|sn`). |
| `SAML2_EXTERNAL_ID_ATTRIBUTE` | — | unset | Optional attribute used as `external_id` instead of `NameID`. |
| `SAML2_GROUP_ATTRIBUTE` | — | `"group"` | Assertion attribute carrying group memberships. |
| `SAML2_USER_TO_GROUPS` | — | `false` | Extract groups into `Saml2UserDetails::groups`. |
| `SAML2_REMOVE_FROM_GROUPS` | — | `false` | Application flag for removing groups absent from assertion. |
| `SAML2_IDP_AUTHNCONTEXT` | — | `"true"` | `"true"` (default context), `"false"` (omit), or space-separated URIs. |

When SP and IdP fields are populated, `Saml2ServiceProvider::boot` validates `Saml2Config::to_client_config()` eagerly and registers container singletons for `Saml2Client`, `Saml2Auth`, and `Saml2Service`.

## Login and ACS flow

1. Generate an `AuthnRequest` with `auth.login(&AuthnRequestOptions::new())?`.
2. Persist `login.id` in the user's server-side session before redirecting the browser to `login.redirect_url`.
3. In your `POST /saml2/acs` handler, retrieve and remove the stored request ID, then call `auth.acs(&saml_response_b64, Some(&stored_request_id))?`.
4. Insert `user.assertion().assertion_id` into a shared cache with an atomic insert-if-absent kept at least until `user.assertion().replay_cache_until` (covering every eligible bearer confirmation plus clock skew), and reject the login if it already exists.
5. Validate `RelayState` with `Saml2User::intended_url(relay_state, &["https://sp.example.com"])?` before redirecting.

Run the offline quickstart example (building SP metadata and a signed-ready `AuthnRequest` redirect with zero network calls):

```sh
cargo run --example quickstart
```

## IdP metadata import

To bootstrap `IdpConfig` from an Identity Provider metadata XML document:

```rust
use laravel_rust_saml2::{IdpConfig, parse_idp_metadata};

fn load_idp(xml: &str) -> laravel_rust_saml2::Result<IdpConfig> {
    let metadata = parse_idp_metadata(xml)?;
    let idp = IdpConfig::from_metadata(&metadata)?;
    assert!(!idp.certificates.is_empty());
    Ok(idp)
}
```

## Single Logout (SLO)

- **SP-initiated logout:** call `auth.logout(&LogoutRequestOptions { name_id, session_index, ..Default::default() })?`, store `result.id`, and redirect to `result.redirect_url`. Verify the returning IdP query string with `auth.sls_response(raw_query, Some(&stored_logout_id))?`.
- **IdP-initiated logout:** pass the unmodified raw HTTP request query string to `auth.sls_request(raw_query)?`, terminate the local session, and redirect to `auth.logout_response(&req.id, req.relay_state.as_deref(), None)?.redirect_url`.

## Next steps

- Copy complete ACS replay cache, attribute extraction, cert rollover, SLO, and signing recipes from the [Cookbook](cookbook.md).
- Review XML parser hardening, XSW 1–8 defenses, and caller obligations in [Security](security.md).
- Diagnose `Saml2Error` variants and IdP compatibility issues in [Troubleshooting](troubleshooting.md).
- Map `scaler-tech/laravel-saml2` and `onelogin/php-saml` calls in [Migrating from PHP](migrating-from-php.md).
