//! Rust port of scaler-tech/laravel-saml2: pure-Rust SAML 2.0 Service Provider, Exclusive C14N, XML-DSig verification, and Laravel integration.
//!
//! Upstream: <https://github.com/scaler-tech/laravel-saml2>
//!
//! ```
//! assert_eq!(laravel_rust_saml2::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_saml2::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
