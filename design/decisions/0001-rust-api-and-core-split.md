# ADR 0001: Two-Crate Split and Clean-Room Pure-Rust XML-DSig

- **Status:** Accepted
- **Date:** 2026-12-07

## Context

`scaler-tech/laravel-saml2` wraps `onelogin/php-saml`, which relies on PHP `ext-dom` (`libxml2`),
`ext-openssl`, and `robrichards/xmlseclibs`. Porting this stack to Rust requires:

1. Keeping the published crate plain MIT with zero code from `robrichards/xmlseclibs`.
2. Avoiding C system dependencies (`openssl-sys`, `libxml2`, `xmlsec1`, `libz-sys`).
3. Eliminating PHP superglobal coupling (`$_POST`, `$_GET`, `$_SERVER`) and allowing non-Laravel
   callers to use the SAML 2.0 engine directly.
4. Enforcing strict XML Signature Wrapping (XSW) and algorithm-pinning invariants by construction.

## Decision

1. Split the workspace into `laravel-rust-saml2-core` (framework-free) and `laravel-rust-saml2`
   (Laravel for Rust `0.2` adapter re-exporting core).
2. Implement XML parsing on `roxmltree` (`allow_dtd: false`), Exclusive C14N directly from W3C
   `xml-exc-c14n#`, XML-DSig directly from W3C XML-DSig 1.1, X.509 parsing on `der`/`spki`/
   `pem-rfc7468`, cryptography on `ring` + `subtle`, and HTTP-Redirect DEFLATE on `flate2` with
   `rust_backend` (`miniz_oxide`).
3. Verify Exclusive C14N and XML-DSig interoperability against PHP 8.4 and `onelogin/php-saml 4.6.0`
   via a committed differential conformance fixture suite (`conformance/`).
4. Pass HTTP payloads (`SAMLResponse`, raw query strings, `RelayState`, expected `InResponseTo`)
   explicitly as function parameters instead of reading global request state.

## Consequences

- Zero C XML or OpenSSL dependencies; `#![forbid(unsafe_code)]` across both workspace crates.
- All XSW 1–8 attacks fail structurally before claim extraction because claims are read only from
  the single verified direct-child `<saml:Assertion>` of `<samlp:Response>`.
- Applications remain responsible for storing pending `InResponseTo` IDs in session state and
  recording verified `assertion_id` values in a replay cache until `not_on_or_after`.
