//! Rust port of [`scaler-tech/laravel-saml2`](https://github.com/scaler-tech/laravel-saml2) and
//! [`onelogin/php-saml`](https://github.com/SAML-Toolkits/php-saml): pure-Rust SAML 2.0 Service
//! Provider, Exclusive XML Canonicalization (`xml-exc-c14n#`), clean-room XML-DSig verification,
//! and Laravel for Rust integration.
//! Community package, not affiliated with Laravel.
//!
//! Framework-free SAML 2.0 logic lives in [`laravel_rust_saml2_core`] and is re-exported here
//! alongside [`Saml2Config`], [`Saml2ServiceProvider`], [`Saml2Auth`], [`Saml2User`], and
//! [`Saml2Service`] for Laravel for Rust `0.2`.
//!
//! ```
//! use laravel_rust_saml2::{C14nMode, canonicalize_xml, validate_relay_state};
//!
//! let xml = r#"<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.com</saml:Issuer>"#;
//! assert_eq!(canonicalize_xml(xml, C14nMode::Exclusive, &[])?, xml);
//! assert_eq!(validate_relay_state("/dashboard", &[])?, "/dashboard");
//! # Ok::<(), laravel_rust_saml2::Saml2Error>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod auth;
pub mod config;
pub mod provider;
pub mod service;

pub use auth::{Saml2Auth, Saml2User};
pub use config::Saml2Config;
pub use laravel_rust_saml2_core as core;
pub use laravel_rust_saml2_core::*;
pub use provider::Saml2ServiceProvider;
pub use service::{Saml2Service, Saml2UserDetails};

/// The version of `laravel-rust-saml2`.
///
/// ```
/// assert!(!laravel_rust_saml2::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
