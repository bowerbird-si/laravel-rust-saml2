# Cookbook

Tested recipes for ACS replay caches, BookStack attribute mapping, IdP certificate rollover, Single Logout, SP signing, and multi-tenant SAML.

## 1. Complete SP-initiated login and ACS handler with atomic replay cache

**Goal:** Correlate `InResponseTo` through the user's browser session, verify the SAML Response, block assertion replay with an atomic cache using `replay_cache_until`, and validate `RelayState` against an explicit origin allowlist.

```rust
use laravel_rust_saml2::{
    AuthnRequestOptions, Saml2Auth, Saml2Error, Saml2User, validate_relay_state,
};

fn begin_sso(
    auth: &Saml2Auth,
    requested_return_path: &str,
    save_request_id: impl FnOnce(String),
) -> Result<String, Saml2Error> {
    let safe_relay = validate_relay_state(requested_return_path, &["https://sp.example.com"])?;
    let mut opts = AuthnRequestOptions::new();
    opts.relay_state = Some(safe_relay);

    let login = auth.login(&opts)?;
    save_request_id(login.id);
    Ok(login.redirect_url)
}

fn complete_acs(
    auth: &Saml2Auth,
    saml_response_b64: &str,
    relay_state: Option<&str>,
    take_request_id: impl FnOnce() -> Option<String>,
    atomic_insert_replay_id: impl FnOnce(&str, i64) -> bool,
) -> Result<(Saml2User, String), Saml2Error> {
    // Consume the saved AuthnRequest ID before verifying so it can never be reused.
    let expected_id = take_request_id().ok_or_else(|| Saml2Error::InvalidInResponseTo {
        expected: "stored AuthnRequest ID".to_owned(),
        actual: None,
    })?;

    let user = auth.acs(saml_response_b64, Some(&expected_id))?;
    let assertion = user.assertion();

    // Always expire the replay key at or after `assertion.replay_cache_until`
    // (for example Redis `SET saml:jti:<id> 1 NX EXAT <replay_cache_until>`).
    if !atomic_insert_replay_id(&assertion.assertion_id, assertion.replay_cache_until) {
        return Err(Saml2Error::InvalidInResponseTo {
            expected: "unseen assertion ID".to_owned(),
            actual: Some(assertion.assertion_id.clone()),
        });
    }

    let redirect_to = Saml2User::intended_url(relay_state, &["https://sp.example.com"])?
        .unwrap_or_else(|| "/".to_owned());
    Ok((user, redirect_to))
}
```

**Pitfalls:**
- Always use `assertion.replay_cache_until` verbatim rather than computing your own cutoff from `not_on_or_after`, because `replay_cache_until` accounts for multiple bearer confirmations, `SessionNotOnOrAfter`, and configured clock skew.
- Rotate the local application session ID after sign-in completes to prevent session fixation.

## 2. Extract mapped user details and groups with `Saml2Service`

**Goal:** Map OID or friendly SAML attributes into `external_id`, composite `name`, `email`, and `groups` using `Saml2Service` (BookStack style) or `Saml2User::parse_attributes`.

```rust
use laravel_rust_saml2::{Saml2Service, Saml2User, Saml2UserDetails};

fn map_user(service: &Saml2Service, user: &Saml2User) -> Saml2UserDetails {
    // Uses SAML2_EMAIL_ATTRIBUTE, SAML2_DISPLAY_NAME_ATTRIBUTES (e.g. "givenName|sn"),
    // SAML2_EXTERNAL_ID_ATTRIBUTE, and SAML2_GROUP_ATTRIBUTE when SAML2_USER_TO_GROUPS=true.
    let details = service.extract_user_details(user.assertion());

    // Or pull explicit SAML attributes into a property map directly:
    let _mapped = user.parse_attributes(&[
        ("email", "urn:oid:0.9.2342.19200300.100.1.3"),
        ("department", "department"),
    ]);

    details
}
```

**How it works:**
- `Saml2User`, `Saml2UserDetails`, and `SamlAssertion` all implement redacted `Debug` output (printing metadata, counts, and timestamps only—never `NameID`, email, or attribute values).

## 3. Zero-downtime IdP certificate rollover and metadata import

**Goal:** Trust both the active and upcoming IdP signing certificates during a scheduled key rotation, either via `SAML2_IDP_CERTS` or by refreshing `IdpConfig` from HTTPS IdP metadata XML.

```dotenv
# Concatenate multiple PEM blocks (or pass comma-separated Base64 certs):
SAML2_IDP_CERTS="-----BEGIN CERTIFICATE-----
...current-cert...
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
...next-cert...
-----END CERTIFICATE-----"
```

Or bootstrap directly from IdP metadata XML fetched over HTTPS from your configured metadata URL:

```rust
use laravel_rust_saml2::{IdpConfig, Saml2Auth, Saml2ClientConfig, SpConfig, parse_idp_metadata};

fn auth_from_idp_metadata(idp_metadata_xml: &str) -> laravel_rust_saml2::Result<Saml2Auth> {
    let sp = SpConfig::new(
        "https://sp.example.com/saml2/metadata",
        "https://sp.example.com/saml2/acs",
    );
    let parsed = parse_idp_metadata(idp_metadata_xml)?;
    let idp = IdpConfig::from_metadata(&parsed)?;
    Saml2Auth::from_config(Saml2ClientConfig::new(sp, idp))
}
```

**Pitfalls:**
- `parse_idp_metadata` does not fetch remote URLs or verify XML-DSig metadata signatures; fetch metadata exclusively over HTTPS from the trusted IdP URL.
- Any `<md:KeyDescriptor use="...">` with a value other than `signing` or `encryption` rejects the metadata fail-closed.

## 4. SP-initiated and IdP-initiated Single Logout (SLO)

**Goal:** Handle both directions of HTTP-Redirect Single Logout while verifying signatures over the unmodified raw HTTP query string.

```rust
use laravel_rust_saml2::{LogoutRequestOptions, Saml2Auth, Saml2Error};

fn start_sp_logout(
    auth: &Saml2Auth,
    name_id: String,
    session_index: Option<String>,
    save_logout_id: impl FnOnce(String),
) -> Result<String, Saml2Error> {
    let mut opts = LogoutRequestOptions::default();
    opts.name_id = Some(name_id);
    opts.session_index = session_index;
    opts.relay_state = Some("/signed-out".to_owned());

    let result = auth.logout(&opts)?;
    save_logout_id(result.id);
    Ok(result.redirect_url)
}

fn finish_sp_logout(
    auth: &Saml2Auth,
    raw_http_query: &str,
    expected_logout_id: &str,
) -> Result<(), Saml2Error> {
    // Pass the raw unmodified HTTP query string (never re-serialized query params).
    let _parsed = auth.sls_response(raw_http_query, Some(expected_logout_id))?;
    Ok(())
}

fn handle_idp_logout(auth: &Saml2Auth, raw_http_query: &str) -> Result<String, Saml2Error> {
    let req = auth.sls_request(raw_http_query)?;
    // Destroy the local user session for `req.name_id` / `req.session_index` here.
    let response = auth.logout_response(&req.id, req.relay_state.as_deref(), None)?;
    Ok(response.redirect_url)
}
```

**Pitfalls:**
- Signed HTTP-Redirect SLO requires `SpConfig::sls_url` (`SAML2_SP_SLS_URL`) to be configured and to match the incoming message's `Destination` attribute exactly.

## 5. Sign outgoing `AuthnRequest`, SLO, and SP metadata with an SP key

**Goal:** Attach an SP X.509 certificate and RSA/ECDSA private key so outgoing requests and published SP metadata are signed.

```rust
use laravel_rust_saml2::{
    IdpConfig, Saml2Auth, Saml2ClientConfig, SigningKey, SpConfig, X509Certificate,
};

fn build_signed_sp(
    sp_cert_pem: &str,
    sp_key_pem: &str,
    idp_cert_pem: &str,
) -> laravel_rust_saml2::Result<Saml2Auth> {
    let mut sp = SpConfig::new(
        "https://sp.example.com/saml2/metadata",
        "https://sp.example.com/saml2/acs",
    );
    sp.sls_url = Some("https://sp.example.com/saml2/sls".to_owned());
    sp.certificate = Some(X509Certificate::from_pem_or_base64(sp_cert_pem)?);
    let key = SigningKey::from_pem(sp_key_pem)?;
    let sig_alg = key.default_algorithm();
    sp.private_key = Some(key);

    let idp = IdpConfig::new(
        "https://idp.example.com/metadata",
        "https://idp.example.com/sso",
        vec![X509Certificate::from_pem_or_base64(idp_cert_pem)?],
    );

    let mut cfg = Saml2ClientConfig::new(sp, idp);
    cfg.security.signature_algorithm = sig_alg;
    cfg.security.authn_requests_signed = true;
    cfg.security.logout_requests_signed = true;
    cfg.security.logout_responses_signed = true;
    cfg.security.sign_metadata = true;

    Saml2Auth::from_config(cfg)
}
```

## 6. Multi-tenant SAML and deterministic clock tests

**Goal:** Build isolated `Saml2Auth` instances per tenant from your own database table and verify SAML assertions deterministically in tests using `acs_at`.

```rust
use laravel_rust_saml2::{Saml2Auth, Saml2ClientConfig, Saml2Error, Saml2User};

fn verify_tenant_response_at(
    tenant_config: Saml2ClientConfig,
    saml_response_b64: &str,
    expected_request_id: &str,
    fixed_unix_secs: i64,
) -> Result<Saml2User, Saml2Error> {
    let auth = Saml2Auth::from_config(tenant_config)?;
    auth.acs_at(saml_response_b64, Some(expected_request_id), fixed_unix_secs)
}
```

In Laravel for Rust tests, inject a prebuilt client configuration with `Saml2ServiceProvider::new().with_config(client_cfg)` without mutating environment variables.
