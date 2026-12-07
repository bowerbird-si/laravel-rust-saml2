# Troubleshooting

Diagnose `Saml2Error` variants, XML-DSig algorithm and C14N rejections, raw SLO query signatures, certificate rollover, and clock skew.

## `Saml2Error` reference

| Category | Variants | Typical fix |
| --- | --- | --- |
| Configuration | `Configuration`, `InvalidKey`, `InvalidMetadata`, `SingleLogoutNotSupported` | Check HTTPS URLs, IdP X.509 cert PEM/Base64, non-empty signing policy, `SAML2_IDP_SLO`, and `clock_skew <= 600`. |
| XML & limits | `InvalidXml`, `DtdForbidden`, `ProcessingInstructionForbidden`, `DuplicateId`, `CommentSplitting`, `XmlLimitExceeded`, `PayloadTooLarge`, `DecompressionLimitExceeded` | Reject malformed/hostile XML; inspect unexpected DTDs, comments in `<NameID>`, or oversized payloads (> 256 KiB / 512 KiB inflated). |
| XML-DSig | `UnsupportedAlgorithm`, `UnsupportedTransform`, `SignatureMissing`, `SignatureStructure`, `DigestMismatch`, `InvalidSignature` | Switch IdP to RSA-SHA256+ or ECDSA-P256/P384 with Exclusive C14N (`xml-exc-c14n#`), and verify `SAML2_IDP_CERTS` includes the active signing cert. |
| Encryption | `EncryptedAssertionUnsupported`, `EncryptedNameIdUnsupported` | Disable XML encryption on the IdP for `0.1.0` (keep HTTPS + XML-DSig signing enabled). |
| Claims & timing | `StatusNotSuccess`, `InvalidIssuer`, `InvalidDestination`, `InvalidInResponseTo`, `InvalidSubjectConfirmation`, `InvalidAudience`, `AssertionNotYetValid`, `AssertionExpired`, `SessionExpired`, `InvalidAuthnStatementCount`, `UnsupportedCondition`, `MissingAssertion`, `MultipleAssertions`, `DuplicateAttributeName`, `MissingNameId` | Align SP/IdP Entity IDs and ACS/SLS URLs, check NTP clock sync, store/pass `InResponseTo`, or inspect `allow_repeat_attribute_name`. |
| Bindings & redirects | `Base64Decode`, `Decompression`, `InvalidBinding`, `InvalidRelayState`, `SigningFailed` | Pass unmodified raw HTTP query strings to SLO helpers and allowlist trusted origins in `validate_relay_state`. |

## Common symptoms and fixes

### `UnsupportedAlgorithm` (`rsa-sha1` / `sha1`) or `UnsupportedTransform`

- **Cause:** `laravel-rust-saml2` rejects deprecated SHA-1 signatures/digests, symmetric `hmac-*`, XPath/XSLT transforms, and inclusive C14N. Only `RSA-SHA256/384/512` and `ECDSA-P256-SHA256`/`P384-SHA384` with `enveloped-signature` + Exclusive C14N (`xml-exc-c14n#`) are accepted.
- **Fix:** Update your Identity Provider's SP configuration to sign assertions (or responses) with `RSA-SHA256` and Exclusive C14N.

### `InvalidSignature` or `DigestMismatch` after an IdP certificate rollover

- **Cause:** Incoming `<ds:KeyInfo>` is intentionally ignored; verification checks only the pinned certificates in `IdpConfig::certificates` (`SAML2_IDP_CERTS` / `SAML2_IDP_x509`).
- **Fix:** List both the outgoing and incoming IdP certificates in `SAML2_IDP_CERTS` (concatenated PEM blocks or comma-separated Base64) during the rotation window, then remove the retired certificate once rollover finishes.

### `InvalidSignature` on HTTP-Redirect Single Logout (`sls_request` or `sls_response`)

- **Cause:** Two common reasons:
  1. The web framework decoded and re-encoded the query parameters before passing them to `sls_request` / `sls_response`, changing percent-encoding case or parameter order and breaking the raw query signature.
  2. `SAML2_SP_SLS_URL` is unset or does not match the signed message's `Destination` attribute exactly.
- **Fix:** Pass the **unmodified raw HTTP query string** straight from the incoming request URI to `auth.sls_request(raw_query)` / `auth.sls_response(raw_query, Some(&logout_id))`, and ensure `SAML2_SP_SLS_URL` matches the exact public HTTPS SLS URL registered at the IdP.

### `Configuration` error when setting `SAML2_WANT_ASSERTIONS_SIGNED=false`

- **Cause:** Disabling both `want_assertions_signed` and `want_messages_signed` is rejected fail-closed at configuration time so assertions are never accepted unsigned.
- **Fix:** If your IdP signs only the outer `<samlp:Response>` instead of the inner `<saml:Assertion>`, enable message signing before disabling assertion signing:

```dotenv
SAML2_WANT_ASSERTIONS_SIGNED=false
SAML2_WANT_MESSAGES_SIGNED=true
```

### `InvalidInResponseTo` on IdP-initiated SSO

- **Cause:** `allow_unsolicited_responses` defaults to `false`. Even when enabled (`SAML2_ALLOW_UNSOLICITED_RESPONSES=true`), an assertion carrying a non-empty `InResponseTo` (meaning it was minted for an SP-initiated flow) is still rejected by default (`reject_unsolicited_responses_with_in_response_to = true`).
- **Fix:** Prefer SP-initiated SSO with a stored request ID. If you must support true IdP-initiated SSO, set `SAML2_ALLOW_UNSOLICITED_RESPONSES=true` and verify the IdP omits `InResponseTo` on unsolicited assertions.

### `InvalidAudience` or `InvalidDestination` behind a reverse proxy

- **Cause:** The IdP's `<Audience>` or `Destination` uses the public `https://` URL, while `SAML2_SP_ENTITYID` or `SAML2_SP_ACS_URL` was configured with an internal hostname or mismatched trailing slash.
- **Fix:** Set `SAML2_SP_ENTITYID`, `SAML2_SP_ACS_URL`, and `SAML2_SP_SLS_URL` to the exact external HTTPS URIs registered in the IdP, and regenerate SP metadata if needed.

### `DuplicateAttributeName` on login

- **Cause:** The IdP emitted two separate `<saml:Attribute>` elements with the same `Name` (or `FriendlyName`), which fails closed by default (`allow_repeat_attribute_name = false`).
- **Fix:** Merge repeated attributes on `SecurityConfig`:

```rust
client_config.security.allow_repeat_attribute_name = true;
```

### `Configuration` error for `http://` URLs during local development

- **Cause:** All SP and IdP endpoints must use `https://` by default (plain `http://` is automatically accepted only on `localhost`).
- **Fix:** Use `http://localhost:...` for local tests, or set `SAML2_ALLOW_INSECURE_HTTP=true` exclusively in isolated non-production environments.

### `AssertionExpired`, `AssertionNotYetValid`, or `SessionExpired`

- **Cause:** Server clocks drifted apart beyond `clock_skew` (default 180 seconds, hard max 600 seconds), or the IdP issued a very short `SessionNotOnOrAfter`.
- **Fix:** Sync server time via NTP, or adjust `SAML2_CLOCK_SKEW_SECONDS` within `0..=600`.

## Next steps

- Copy complete ACS replay cache, rollover, SLO, and signing recipes from the [Cookbook](cookbook.md).
- Review XML hardening, XSW 1–8 defenses, and caller obligations in [Security](security.md).
- Map `scaler-tech/laravel-saml2` and `onelogin/php-saml` differences in [Migrating from PHP](migrating-from-php.md).
