# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.5.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Fixed

- XML with a prefixed attribute named `xmlns`, such as `p:xmlns="..."`, is refused. The parser read it as a default
  namespace declaration.

### Migration from 0.4
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-saml2 = "0.4"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-saml2 = "0.5"
```

If you use only `laravel-rust-saml2-core`, update it to `"0.5"`. The core crate remains independent of Laravel.

## [0.4.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands, requirement lines and framework version mentions in the guides name the current versions.

### Migration from 0.3

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-saml2 = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-saml2 = "0.4"
```

If you use only `laravel-rust-saml2-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-saml2 = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-saml2 = "0.3"
```

If you use only `laravel-rust-saml2-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-11

Requires `laravel-rust` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.3 (was 0.2).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before

```toml
[dependencies]
laravel-rust = "0.2"
laravel-rust-saml2 = "0.1"
```

After

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-saml2 = "0.2"
```

If you use only `laravel-rust-saml2-core`, update it to `"0.2"`.
The core crate remains independent of Laravel.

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
- `validate_endpoint_url`, `SecurityConfig::allow_insecure_http_endpoints` (`SAML2_ALLOW_INSECURE_HTTP`),
  `SecurityConfig::allow_repeat_attribute_name`, `SigningKey::supports`, and the
  `XmlLimitExceeded` and `DuplicateAttributeName` errors.
- Threat model (`design/threat-model.md`), three `cargo fuzz` targets with seed corpora, and a
  libxml2 differential corpus for Exclusive C14N.

### Security

- XML nesting is capped at 64 levels and namespace inheritance is budgeted before the tree is
  built; Exclusive C14N output, depth and `PrefixList` length are bounded and canonicalization is
  linear in the number of elements.
- `<ds:Signature>` must match the schema exactly: no `<ds:Object>` or foreign children, one
  `SignedInfo`/`Reference`/method each, and transforms exactly `enveloped-signature` then
  Exclusive C14N.
- RSA keys are checked by significant bits (2048–8192), exponent and `rsaEncryption` parameters.
- HTTP-Redirect queries with percent-encoded binding parameter names or both `SAMLRequest` and
  `SAMLResponse` are rejected.
- Unsolicited responses whose assertion carries an `InResponseTo`, `Success` statuses with a
  non-Success second-level code, and repeated attribute names (as in `php-saml`) are rejected.
- Endpoint URLs from configuration and IdP metadata must be absolute `https://` URLs;
  `RelayState` is returned normalized and may not carry surrounding whitespace.
- Prefixes bound to an empty namespace and XML-illegal characters in configured values are
  rejected; error messages escape and truncate untrusted values.
- An assertion must carry exactly one `AuthnStatement` whose `SessionNotOnOrAfter` has not passed
  (`InvalidAuthnStatementCount`, `SessionExpired`), and any `<saml:Conditions>` child other than
  `AudienceRestriction`, `OneTimeUse` and `ProxyRestriction` rejects it (`UnsupportedCondition`).
- `SamlAssertion::replay_cache_until` gives the skew-inclusive cutoff a replay cache must cover.
- Signed HTTP-Redirect logout messages require `sp.sls_url` and a matching `Destination`.
- HTTP-Redirect queries and each binding parameter are size-checked before decoding or signature
  verification (`max_redirect_query_bytes`, `MAX_REDIRECT_SIG_ALG_BYTES`,
  `MAX_REDIRECT_SIGNATURE_BYTES`).
- Bare `#ID` XML-DSig references are digested without comments (XML-DSig §4.4.3.3), and relative
  namespace URIs fail canonicalization (Canonical XML 1.0 §2.1).
- IdP metadata with a `KeyDescriptor use` other than `signing` or `encryption` is rejected, and
  metadata URL errors no longer echo the URL.
- `Saml2Error`'s `Debug` is sanitized like its `Display` and masks URL userinfo; assertion, user,
  logout, binding and request types have redacted `Debug` output.
- `sign_enveloped_xml` finds the root start tag's end with a quote-aware scan and supports a
  self-closing root.
