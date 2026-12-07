# Security

`laravel-rust-saml2` parses untrusted XML and enforces authentication boundaries. The defaults
fail closed across XML parsing, canonicalization, signature verification, and claim validation.

## XML parser hardening

- **No DTD or external entities:** `<!DOCTYPE` and `<!ENTITY` declarations are unconditionally
  rejected (`Saml2Error::DtdForbidden`).
- **No processing instructions:** Any processing instruction other than the leading XML declaration
  is rejected (`Saml2Error::ProcessingInstructionForbidden`).
- **Unique `ID` attributes:** Duplicate values across `ID`, `Id`, `id`, or `xml:id` anywhere in the
  document are rejected (`Saml2Error::DuplicateId`).
- **Comment-splitting defense:** XML comments inside `<saml:NameID>`, `<saml:AttributeValue>`,
  `<saml:Issuer>`, `<saml:Audience>`, `<ds:DigestValue>`, and `<ds:SignatureValue>` are rejected
  (`Saml2Error::CommentSplitting`).
- **Bounded payloads and DEFLATE inflation:** Base64 and raw XML payloads default to a 256 KiB cap.
  HTTP-Redirect DEFLATE inflation streams through `Read::take` with a 512 KiB cap to prevent zip
  bombs (`Saml2Error::DecompressionLimitExceeded`).

## XML-DSig and XSW defenses

- **Pinned asymmetric algorithms:** Only `RSA-SHA256`, `RSA-SHA384`, `RSA-SHA512`,
  `ECDSA-P256-SHA256`, and `ECDSA-P384-SHA384` with `SHA-256`, `SHA-384`, or `SHA-512` digests are
  accepted. `rsa-sha1`, `sha1`, `hmac-*`, and unknown URIs are rejected.
- **Strict enveloped-signature structure:** `<ds:Signature>` is accepted only as a direct child of
  `<samlp:Response>` or the single direct-child `<saml:Assertion>`. `<ds:SignedInfo>` must contain
  exactly one `<ds:Reference>` whose `URI` equals `#<target_ID>` and only `enveloped-signature` and
  Exclusive C14N transforms. XPath and XSLT transforms are rejected.
- **XSW 1–8 structural invariant:** A SAML Response must contain exactly one `<saml:Assertion>` in
  the entire document and it must be a direct child of `<samlp:Response>`. Every claim is extracted
  solely from that verified `<saml:Assertion>` subtree.
- **Pinned IdP certificates:** `<ds:KeyInfo>` embedded in an incoming signature is ignored.
  Verification always uses the caller's configured `IdpConfig::certificates` list.
- **Clock skew cap:** `SecurityConfig::clock_skew` defaults to 180 seconds and is capped at 600
  seconds.

## Caller responsibilities

1. **Assertion replay cache:** Record each verified `SamlAssertion::assertion_id` in a shared cache
   until `SamlAssertion::not_on_or_after` and reject duplicates.
2. **Request correlation (`InResponseTo`):** Store the `AuthnRequestResult::id` in a server-side
   session bound to the browser and pass it to `process_response()`.
3. **Raw query strings for SLO:** Pass the unmodified HTTP request query string to
   `process_logout_request_redirect()` and `process_logout_response_redirect()`.
4. **RelayState allowlist:** Pass your application's trusted origins to `validate_relay_state()` or
   `Saml2User::intended_url()`.
5. **Private key hygiene:** `Saml2Config::sp_private_key` uses `Zeroizing<String>` and redacts
   `Debug` output; never log raw PEM values or commit production private keys.
