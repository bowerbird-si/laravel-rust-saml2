# laravel-rust-saml2 Design Specification

## Scope

`laravel-rust-saml2` is a pure-Rust SAML 2.0 Service Provider (SP) library and Laravel for Rust `0.2`
integration porting [`scaler-tech/laravel-saml2`](https://github.com/scaler-tech/laravel-saml2)
`2.7.2` and [`onelogin/php-saml`](https://github.com/SAML-Toolkits/php-saml) `4.6.0`.

All XML parsing, Exclusive XML Canonicalization (`xml-exc-c14n#`), and XML-DSig verification and
signing are implemented clean-room in pure Rust directly from W3C and OASIS specifications. Zero
code is copied or translated from `robrichards/xmlseclibs`, OpenSSL, `libxml2`, or `xmlsec1`.

## Crate Split

1. `laravel-rust-saml2-core` (`crates/core`):
   - Framework-free SAML 2.0 SP engine (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`).
   - Strict XML parser (`xml.rs`): size caps, a lexical pre-scan bounding nesting depth (64) and
     namespace inheritance, DTD/ENTITY rejection, processing instruction rejection,
     document-wide duplicate `ID` detection, empty-prefix-binding rejection, and comment-splitting
     rejection in every identity-bearing text value.
   - Exclusive C14N (`c14n.rs`): W3C Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#` and
     `xml-exc-c14n#WithComments`) with `InclusiveNamespaces PrefixList`, exact written prefix
     preservation, namespace deduplication, `(ns_uri, local_name)` attribute sorting, canonical
     escaping, and expanded empty elements; bounded depth, `PrefixList` length and output size,
     linear in the number of elements. Checked against libxml2 with a differential corpus.
   - Cryptography (`crypto.rs`): `ring`, `der`, `spki`, and `pem-rfc7468` backing X.509
     certificate parsing, RSA-SHA256/384/512 and ECDSA-P256-SHA256 / ECDSA-P384-SHA384 (IEEE P1363
     raw `r || s`) verification and signing, and SHA-256/384/512 digests.
   - XML-DSig (`xmldsig.rs`): strict direct-child enveloped signature verification and generation
     requiring the exact schema shape (`SignedInfo`, `SignatureValue`, optional `KeyInfo`; one
     `<ds:Reference URI="#<target_ID>">`; transforms exactly `enveloped-signature` then Exclusive
     C14N), pinned algorithms, RSA 2048–8192-bit / P-256 / P-384 keys, constant-time digest
     checks, and configured IdP certificate rollover.
   - Bindings (`binding.rs`): HTTP-Redirect raw DEFLATE (pure-Rust `flate2`/`miniz_oxide`) with
     bounded streaming inflation, Base64, RFC 3986 percent-encoding, raw query-string signature
     verification per SAML 2.0 Bindings section 3.4.4.1 (rejecting duplicate, conflicting or
     percent-encoded binding parameters), HTTP-POST payloads, `RelayState` open-redirect
     validation, and `https`-by-default endpoint URL validation.
   - Metadata (`metadata.rs`): SP metadata XML builder with optional signing `KeyDescriptor` and
     enveloped signature, and IdP metadata XML parser with entity selection and rollover
     certificates.
   - Protocol (`saml.rs`): `Saml2Client` implementing `AuthnRequest`, `Response`/`Assertion`
     verification, and Single Logout (`LogoutRequest` / `LogoutResponse`).

2. `laravel-rust-saml2` (`crates/laravel-rust-saml2`):
   - Thin Laravel for Rust `0.2` adapter (`laravel-rust = { version = "0.2", default-features = false }`).
   - `Saml2Config` (`#[derive(Section)]`) with `Zeroizing<String>` SP private key and redacted
     `Debug`, supporting both `scaler-tech/laravel-saml2` and BookStack `SAML2_*` environment
     variables.
   - `Saml2ServiceProvider`, `Saml2Auth`, `Saml2User`, and `Saml2Service`.

## Non-Goals for 0.1.0

- XML Encryption decryption (`<saml:EncryptedAssertion>`, `<saml:EncryptedID>`): rejected with
  typed errors rather than falling back to unsigned content.
- Multi-tenant database migrations and built-in Artisan commands: applications resolve per-tenant
  `Saml2ClientConfig` values explicitly.
- SHA-1 algorithms (`rsa-sha1`, `sha1`), symmetric `hmac-*`, and `certFingerprint`-only trust:
  excluded by design.

## Security design

The threat model, with every mitigation and its tests, is [`threat-model.md`](threat-model.md).
`fuzz/` holds three `cargo fuzz` targets (`xml_and_c14n`, `saml_response`,
`metadata_and_bindings`) with committed seed corpora; `fuzz/make_seeds.py` regenerates the seeds
from the PHP fixtures.
