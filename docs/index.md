# laravel-rust-saml2

Rust port of `scaler-tech/laravel-saml2` v2.7.2 and `onelogin/php-saml` v4.6.0: pure-Rust SAML 2.0 Service Provider, Exclusive C14N, and XML-DSig.

`laravel-rust-saml2-core` implements XML parsing, Exclusive Canonicalization (`xml-exc-c14n#`), and XML-DSig verification clean-room in pure Rust with zero OpenSSL, `libxml2`, or `xmlsec1` C dependencies. `laravel-rust-saml2` adds `Saml2Config`, `Saml2ServiceProvider`, `Saml2Auth`, `Saml2User`, and `Saml2Service` for Laravel for Rust `0.3`, tested against 34 PHP 8.4 fixtures, an XSW 1–8 corpus, and 319 libxml2 C14N documents.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the crate, configure `SAML2_*` variables, and wire your first login and ACS flow | [Getting started](getting-started.md) |

## Recipes and operations

| If you want to… | Read |
| --- | --- |
| Follow complete patterns for ACS replay caches, attributes, cert rollover, SLO, and signing | [Cookbook](cookbook.md) |
| Review XML hardening, XSW 1–8 defenses, XML-DSig pinning, and caller obligations | [Security](security.md) |
| Diagnose `Saml2Error` variants, SHA-1/C14N rejections, raw SLO queries, and clock skew | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `scaler-tech/laravel-saml2`, `onelogin/php-saml`, and BookStack SAML calls to Rust | [Migrating from PHP](migrating-from-php.md) |

## Crates and design documents

- `laravel-rust-saml2` provides `Saml2Config` (`#[derive(Section)]`), `Saml2ServiceProvider`, `Saml2Auth`, `Saml2User`, `Saml2Service`, and `Saml2UserDetails`, and re-exports every public core item (with `laravel_rust_saml2::core` available as a namespace).
- `laravel-rust-saml2-core` provides `Saml2Client`, `Saml2ClientConfig`, `SpConfig`, `IdpConfig`, `SecurityConfig`, `X509Certificate`, `SigningKey`, `parse_idp_metadata`, `validate_relay_state`, and Exclusive C14N with `#![forbid(unsafe_code)]`.
- Detailed specification, threat model, and PHP parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
