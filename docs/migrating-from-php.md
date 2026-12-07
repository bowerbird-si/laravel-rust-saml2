# Migrating from PHP

Map `scaler-tech/laravel-saml2` v2.7.2, `onelogin/php-saml` v4.6.0, and BookStack's `Saml2Service` calls to `laravel-rust-saml2`.

## API mapping

| PHP (`scaler-tech/laravel-saml2` / `onelogin/php-saml`) | Rust (`laravel-rust-saml2`) |
| --- | --- |
| `Slides\Saml2\ServiceProvider` | `Saml2ServiceProvider` |
| `config/saml2.php` | `Saml2Config` (`#[derive(Section)]`) |
| `Slides\Saml2\Auth::getMetadata()` | `Saml2Auth::metadata()` / `build_sp_metadata()` |
| `OneLogin\Saml2\IdPMetadataParser::parseXML()` | `parse_idp_metadata()` / `parse_idp_metadata_with_options()` |
| `Slides\Saml2\Auth::login()` | `Saml2Auth::login(&AuthnRequestOptions)` |
| `Slides\Saml2\Auth::acs()` | `Saml2Auth::acs(b64, expected_in_response_to)` |
| `Slides\Saml2\Saml2User::getUserId()` | `Saml2User::user_id()` |
| `Slides\Saml2\Saml2User::getNameId()` | `Saml2User::name_id()` |
| `Slides\Saml2\Saml2User::getSessionIndex()` | `Saml2User::session_index()` |
| `Slides\Saml2\Saml2User::getAttributes()` | `Saml2User::attributes()` |
| `Slides\Saml2\Saml2User::getAttribute($name)` | `Saml2User::attribute(name)` |
| `Slides\Saml2\Saml2User::getAttributesWithFriendlyName()` | `Saml2User::attributes_with_friendly_name()` |
| `Slides\Saml2\Saml2User::parseAttributes($map)` | `Saml2User::parse_attributes(&[...])` |
| `Slides\Saml2\Saml2User::getIntendedUrl()` | `Saml2User::intended_url(relay_state, allowed_origins)` |
| `Slides\Saml2\Auth::logout()` | `Saml2Auth::logout(&LogoutRequestOptions)` |
| `Slides\Saml2\Auth::sls()` | `Saml2Auth::sls_request(raw_query)` / `Saml2Auth::sls_response(raw_query, id)` |
| `BookStack\Access\Saml2Service::getUserDetails()` | `Saml2Service::extract_user_details(&assertion)` |

## Key differences from PHP

1. **No global PHP superglobals:** Rust never reads `$_POST`, `$_GET`, or `$_SERVER`. Pass the
   Base64 `SAMLResponse` string to `acs()` and the raw HTTP query string to `sls_request()` /
   `sls_response()`.
2. **Fail-closed signature defaults:** `want_assertions_signed` defaults to `true`, and disabling
   both `want_assertions_signed` and `want_messages_signed` returns `Saml2Error::Configuration`.
3. **No SHA-1 or fingerprint-only trust:** `rsa-sha1`, `sha1`, `hmac-*`, and `certFingerprint`
   validation are rejected unconditionally. Configure full X.509 IdP certificates instead.
4. **Strict `InResponseTo` by default:** `allow_unsolicited_responses` defaults to `false`. Set it
   to `true` only if you intentionally support IdP-initiated SSO.
5. **No XML Encryption in 0.1.0:** `<saml:EncryptedAssertion>` and `<saml:EncryptedID>` return
   typed errors (`EncryptedAssertionUnsupported`, `EncryptedNameIdUnsupported`).
6. **Validated `RelayState`:** `Saml2User::intended_url()` requires an explicit allowed-origins
   slice and rejects protocol-relative URLs, non-HTTP(S) schemes, and untrusted hosts.
7. **HTTPS endpoints:** `SAML2_SP_ACS_URL`, `SAML2_SP_SLS_URL`, `SAML2_IDP_SSO`, `SAML2_IDP_SLO` and
   endpoints read from IdP metadata must be absolute `https://` URLs. Plain `http` works for
   `localhost`; elsewhere set `SAML2_ALLOW_INSECURE_HTTP=true` (or
   `SecurityConfig::allow_insecure_http_endpoints`) for development only.
8. **Exclusive C14N signatures only:** the IdP must sign with the `enveloped-signature` and
   `xml-exc-c14n#` transforms, which every mainstream IdP does. Inclusive C14N, XPath and XSLT
   transforms are rejected.
9. **Unsolicited responses carrying `InResponseTo`:** with `allow_unsolicited_responses` on, PHP
   accepts an assertion issued for another login; Rust rejects it
   (`reject_unsolicited_responses_with_in_response_to`, default `true`).
10. **Repeated attribute names** fail like PHP's default (`allowRepeatAttributeName = false`); set
    `SecurityConfig::allow_repeat_attribute_name` to merge them.
11. **Application-owned routes and tenants:** `laravel-rust-saml2` does not install Eloquent tenant
   migrations or built-in routes. Construct per-tenant `Saml2Client` instances from your own store
   or use `Saml2ServiceProvider::with_config()`.

## Next steps

- Copy ACS replay cache, attribute extraction, certificate rollover, and SLO patterns from the [Cookbook](cookbook.md).
- Review XML hardening, XSW 1–8 defenses, and caller obligations in [Security](security.md).
- Diagnose `Saml2Error` variants and IdP compatibility issues in [Troubleshooting](troubleshooting.md).
