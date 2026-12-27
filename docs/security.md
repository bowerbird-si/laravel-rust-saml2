# Security

Review XML parser hardening, XSW 1–8 defenses, XML-DSig algorithm pinning, sanitized logging, and caller obligations in `laravel-rust-saml2`.

## XML parser hardening

- **No DTD or external entities:** `<!DOCTYPE` and `<!ENTITY` declarations are rejected in any letter
  case (`Saml2Error::DtdForbidden`).
- **No processing instructions:** any processing instruction other than the leading XML declaration
  is rejected (`Saml2Error::ProcessingInstructionForbidden`).
- **Unique `ID` attributes:** duplicate values across `ID`, `Id`, `id`, or `xml:id` anywhere in the
  document are rejected (`Saml2Error::DuplicateId`).
- **Namespace well-formedness:** a prefix bound to an empty namespace (`xmlns:p=""`, XML 1.1 only) is
  rejected, so every XML stack reads the same element names. A prefixed attribute named `xmlns`
  (`p:xmlns="..."`) is rejected too.
- **Comment-splitting defense:** XML comments, processing instructions or child elements inside
  `<saml:NameID>`, `<saml:AttributeValue>`, `<saml:Issuer>`, `<saml:Audience>`, `<ds:DigestValue>`,
  `<ds:SignatureValue>` and the other identity-bearing text values are rejected
  (`Saml2Error::CommentSplitting`).
- **Bounded resources:** payloads default to a 256 KiB cap; nesting is limited to 64 levels and
  namespace inheritance to a fixed budget before any tree is built; trees are capped at 50,000
  nodes; HTTP-Redirect DEFLATE inflation streams through `Read::take` with a 512 KiB cap
  (`Saml2Error::DecompressionLimitExceeded`); canonical output is capped
  (`Saml2Error::XmlLimitExceeded`).

## XML-DSig and XSW defenses

- **Pinned asymmetric algorithms:** only `RSA-SHA256`, `RSA-SHA384`, `RSA-SHA512`,
  `ECDSA-P256-SHA256`, and `ECDSA-P384-SHA384` with `SHA-256`, `SHA-384`, or `SHA-512` digests are
  accepted. `rsa-sha1`, `sha1`, `hmac-*`, and unknown URIs are rejected.
- **Exact signature shape:** `<ds:Signature>` is accepted only as a direct child of
  `<samlp:Response>` or the single direct-child `<saml:Assertion>`, and must contain exactly
  `<ds:SignedInfo>`, `<ds:SignatureValue>` and an optional `<ds:KeyInfo>` (no `<ds:Object>`).
  `<ds:SignedInfo>` holds exactly one canonicalization method, signature method and
  `<ds:Reference>`, whose `URI` must equal `#<target ID>`. The transforms must be exactly
  `enveloped-signature` followed by Exclusive C14N; XPath, XSLT and inclusive C14N are rejected.
- **XSW 1–8 structural invariant:** a SAML Response must contain exactly one `<saml:Assertion>` in
  the entire document and it must be a direct child of `<samlp:Response>`. Every claim is read from
  that verified `<saml:Assertion>`.
- **Pinned IdP certificates:** `<ds:KeyInfo>` embedded in an incoming signature is ignored.
  Verification always uses the configured `IdpConfig::certificates` list. RSA keys must be
  2048–8192 bits with a sane exponent; EC keys must be P-256 or P-384.
- **Constant-time digest comparison** with `subtle`.

## Protocol checks

- `Issuer`, `Audience` (every `AudienceRestriction`), bearer `SubjectConfirmation` `Recipient`,
  `NotBefore`/`NotOnOrAfter`, `InResponseTo`, `Destination` (required when the Response is signed)
  and `StatusCode` (no non-Success second-level code) are all checked.
- **Authentication evidence:** the verified assertion must carry exactly one direct
  `<saml:AuthnStatement>`, and its `SessionNotOnOrAfter` (when present) must not have passed,
  allowing for the clock skew (`InvalidAuthnStatementCount`, `SessionExpired`).
- **Conditions fail closed:** every child of `<saml:Conditions>` is inspected. `AudienceRestriction`,
  `OneTimeUse` and `ProxyRestriction` are evaluated; any other condition, including a
  `<saml:Condition xsi:type="...">` extension, rejects the assertion (`UnsupportedCondition`, SAML
  Core §2.5.1.1).
- **Clock skew cap:** `SecurityConfig::clock_skew` defaults to 180 seconds and is capped at 600.
- **Unsolicited responses** are off by default; when enabled, an assertion that carries an
  `InResponseTo` (it was issued for an SP-initiated login) is still rejected.
- **Repeated attribute names** are rejected unless `SecurityConfig::allow_repeat_attribute_name`
  is set, as in `php-saml`.
- **HTTP-Redirect:** signatures are verified over the raw query string. Duplicate or
  percent-encoded binding parameter names, and a query that carries both `SAMLRequest` and
  `SAMLResponse`, are rejected. The raw query and each binding parameter (`SAMLRequest` or
  `SAMLResponse`, `RelayState`, `SigAlg`, `Signature`) are size-checked before any Base64 decoding
  or signature work.
- **Signed logout messages are bound to the SLS endpoint:** a signed HTTP-Redirect `LogoutRequest`
  or `LogoutResponse` requires a configured `SpConfig::sls_url` and a `Destination` equal to it
  (SAML Bindings §3.4.5.2).
- **IdP metadata keys:** a `<md:KeyDescriptor>` `use` must be `signing`, `encryption` or absent
  (both); any other value rejects the metadata instead of creating a signing key.
- **HTTPS endpoints:** every SP and IdP endpoint URL, including those from IdP metadata, must be an
  absolute `https://` URL (plain `http` only for `localhost`, or with
  `SecurityConfig::allow_insecure_http_endpoints` / `SAML2_ALLOW_INSECURE_HTTP=true`).

## Secrets and logging

- `Saml2Config::sp_private_key` is a `Zeroizing<String>`; `Saml2Config`, `SigningKey` and
  `X509Certificate` redact key material in `Debug`, and key-parsing errors never echo their input.
- `Saml2Error`'s messages escape control characters, mask URL userinfo (`https://***@host`) and
  truncate values copied from untrusted input, so logging an error can't forge log lines; its
  `Debug` prints the same sanitized message. Metadata URL errors name the field and the rule, never
  the URL.
- `SamlAssertion`, `Saml2User`, `Saml2UserDetails`, the parsed logout messages, the decoded binding
  structs (`RedirectBindingParams`, `HttpPostBinding`) and the request results have redacted
  `Debug` output: IDs, timestamps and sizes only, never the `NameID`, attribute values,
  `SessionIndex`, decoded XML or `RelayState`.

## Assurance

- 34 fixtures generated by `onelogin/php-saml` 4.6.0 on PHP 8.4.
- An XSW 1–8 corpus against both PHP-signed RSA and Rust-signed ECDSA responses.
- A differential corpus comparing Exclusive C14N with libxml2: of 500 random namespace-heavy
  documents, the 319 libxml2 canonicalized are all compared byte for byte, plus 16 fixed cases
  where both refuse relative namespace URIs or accept absolute ones.
- Three `cargo fuzz` targets (XML and C14N, SAML responses, metadata and bindings) whose oracles
  fail if an assertion that was never signed is accepted.

## Caller responsibilities

1. **Assertion replay cache:** record each verified `SamlAssertion::assertion_id` with an
   atomic insert-if-absent (for example `SET key NX EXAT <t>` in Redis, or a unique-key `INSERT`)
   that keeps it at least until the returned `SamlAssertion::replay_cache_until`, and reject the
   login when the ID is already present. Always use `replay_cache_until` directly rather than
   computing a deadline from `not_on_or_after`: `replay_cache_until` covers the latest eligible
   bearer confirmation (bounded by `Conditions` and `SessionNotOnOrAfter`) plus the configured
   clock skew, so the verifier accepts the assertion only while `now < replay_cache_until`.
   Expiring an ID earlier (for example at `not_on_or_after` or `not_on_or_after + skew` when an
   assertion carries multiple bearer confirmations) can allow replay. A check-then-insert that is
   not atomic lets two concurrent requests both win.
2. **Request correlation (`InResponseTo`):** store the `AuthnRequestResult::id` in a server-side
   session bound to the browser, pass it to `process_response()`, and use it once.
3. **Raw query strings for SLO:** pass the unmodified HTTP request query string to
   `process_logout_request_redirect()` and `process_logout_response_redirect()`.
4. **RelayState allowlist:** pass your application's trusted origins to `validate_relay_state()` or
   `Saml2User::intended_url()`, and redirect to the value it returns.
5. **Sessions and accounts:** rotate the session at login and map users by a stable identifier
   (a persistent NameID or an immutable attribute) rather than a display name.
6. **Metadata trust:** fetch IdP metadata over HTTPS from the IdP you intend to trust; the library
   does not verify metadata signatures.
7. **Private key hygiene:** never log raw PEM values or commit production private keys.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md) for private disclosure instructions and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Copy atomic replay-cache, rollover, SLO, and signing recipes from the [Cookbook](cookbook.md).
- Diagnose `Saml2Error` variants and IdP setup issues in [Troubleshooting](troubleshooting.md).
