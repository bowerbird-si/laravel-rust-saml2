//! Rust port of [`scaler-tech/laravel-saml2`](https://github.com/scaler-tech/laravel-saml2) and
//! [`onelogin/php-saml`](https://github.com/SAML-Toolkits/php-saml): framework-free pure-Rust
//! SAML 2.0 Service Provider, Exclusive XML Canonicalization (`xml-exc-c14n#`), and clean-room
//! XML-DSig verification.
//! Community package, not affiliated with Laravel.
//!
//! Zero OpenSSL, zero `libxml2`, zero `xmlsec1`, and zero `robrichards/xmlseclibs` code.
//!
//! ```
//! use laravel_rust_saml2_core::{C14nMode, canonicalize_xml, validate_relay_state};
//!
//! let xml = r#"<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:unused="urn:x">alice@example.com</saml:NameID>"#;
//! let canonical = canonicalize_xml(xml, C14nMode::Exclusive, &[])?;
//! assert_eq!(
//!     canonical,
//!     r#"<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">alice@example.com</saml:NameID>"#
//! );
//! assert_eq!(validate_relay_state("/home", &[])?, "/home");
//! # Ok::<(), laravel_rust_saml2_core::Saml2Error>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod binding;
pub mod c14n;
pub mod constants;
pub mod crypto;
pub mod error;
pub mod metadata;
pub mod saml;
pub mod xml;
pub mod xmldsig;

pub use binding::{
    HttpPostBinding, MAX_REDIRECT_SIG_ALG_BYTES, MAX_REDIRECT_SIGNATURE_BYTES, MAX_RELAY_STATE_BYTES,
    RedirectBindingParams, build_redirect_url, current_unix_secs, decode_redirect_payload,
    encode_redirect_payload, format_saml_timestamp, generate_saml_id, max_redirect_query_bytes,
    parse_and_verify_redirect_query, parse_saml_timestamp, rfc3986_encode, validate_endpoint_url,
    validate_relay_state,
};
pub use c14n::{
    C14nMode, canonicalize_element_by_id, canonicalize_node, canonicalize_xml, parse_prefix_list,
};
pub use constants::{
    AC_PASSWORD_PROTECTED, BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, C14N_EXCLUSIVE,
    C14N_EXCLUSIVE_WITH_COMMENTS, CM_BEARER, DEFAULT_CLOCK_SKEW, DEFAULT_MAX_INFLATED_BYTES,
    DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_XML_NODES, DEFAULT_METADATA_CACHE_SECONDS,
    DEFAULT_METADATA_VALID_SECONDS, MAX_CLOCK_SKEW, MAX_PREFIX_LIST_ENTRIES, MAX_XML_DEPTH,
    MAX_XML_NAMESPACE_COPIES, MIN_C14N_OUTPUT_BUDGET, NAMEID_EMAIL_ADDRESS, NAMEID_ENTITY, NAMEID_PERSISTENT,
    NAMEID_TRANSIENT, NAMEID_UNSPECIFIED, NS_DS, NS_EXC_C14N, NS_MD, NS_SAML, NS_SAMLP, NS_XENC, NS_XML,
    STATUS_REQUESTER, STATUS_RESPONDER, STATUS_SUCCESS, TRANSFORM_ENVELOPED_SIGNATURE,
};
pub use crypto::{
    ALG_ECDSA_SHA256, ALG_ECDSA_SHA384, ALG_RSA_SHA256, ALG_RSA_SHA384, ALG_RSA_SHA512, DIGEST_SHA256,
    DIGEST_SHA384, DIGEST_SHA512, DigestAlgorithm, SignatureAlgorithm, SigningKey, X509Certificate,
};
pub use error::{Result, Saml2Error};
pub use metadata::{
    IdpMetadata, IdpMetadataParseOptions, MetadataEndpoint, build_sp_metadata, build_sp_metadata_at,
    parse_idp_metadata, parse_idp_metadata_with_options,
};
pub use saml::{
    AuthnRequestOptions, AuthnRequestResult, ContactPerson, IdpConfig, LogoutRequestOptions,
    LogoutRequestResult, LogoutResponseResult, OrganizationInfo, ParsedLogoutRequest, ParsedLogoutResponse,
    RequestedAuthnContext, Saml2Client, Saml2ClientConfig, SamlAssertion, SecurityConfig, SpConfig,
};
pub use xml::{
    escape_xml_attr, escape_xml_text, parse_strict_xml, parse_strict_xml_default, strict_element_text,
};
pub use xmldsig::{VerifiedSignature, sign_enveloped_xml, verify_enveloped_signature};
