# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- `laravel-rust-saml2-core` framework-free pure-Rust SAML 2.0 Service Provider engine with zero
  OpenSSL, `libxml2`, `xmlsec1`, or `robrichards/xmlseclibs` code.
- Strict XXE/DTD-safe XML parser rejecting `<!DOCTYPE`, `<!ENTITY`, processing instructions,
  duplicate `ID` attributes, comment-split `<NameID>` and `<AttributeValue>` elements, and
  oversized payloads or DEFLATE zip bombs.
- Clean-room W3C Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#` and
  `xml-exc-c14n#WithComments`) with `InclusiveNamespaces PrefixList` support, verified against 18
  PHP 8.4 `DOMNode::C14N` differential fixtures.
- Clean-room XML-DSig verifier and signer (`RSA-SHA256`, `RSA-SHA384`, `RSA-SHA512`,
  `ECDSA-P256-SHA256`, `ECDSA-P384-SHA384`; `SHA-256`, `SHA-384`, `SHA-512`) with X.509
  certificate rollover, strict enveloped-signature structure checks, and XML Signature Wrapping
  (XSW 1–8) defense.
- Full SAML 2.0 SP flows: SP metadata generation, IdP metadata parsing, `AuthnRequest` generation
  (HTTP-Redirect and HTTP-POST), `Response` and `Assertion` verification, Single Logout (SLO)
  requests and responses, and `RelayState` open-redirect validation.
- `laravel-rust-saml2` adapter for Laravel for Rust `0.2`: `Saml2Config` (`#[derive(Section)]`
  with `Zeroizing<String>` private key and redacted `Debug`), `Saml2ServiceProvider`, `Saml2Auth`,
  `Saml2User`, and `Saml2Service`.
- Differential PHP 8.4 conformance suite (34 fixtures generated with `onelogin/php-saml 4.6.0`)
  and XSW 1–8 attack corpus.
