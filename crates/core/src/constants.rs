//! SAML 2.0, XML-DSig, and Exclusive C14N protocol constants and security limits.

use std::time::Duration;

/// SAML 2.0 Assertion XML namespace (`urn:oasis:names:tc:SAML:2.0:assertion`).
pub const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// SAML 2.0 Protocol XML namespace (`urn:oasis:names:tc:SAML:2.0:protocol`).
pub const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 Metadata XML namespace (`urn:oasis:names:tc:SAML:2.0:metadata`).
pub const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// XML Signature XML namespace (`http://www.w3.org/2000/09/xmldsig#`).
pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// Exclusive XML Canonicalization 1.0 namespace (`http://www.w3.org/2001/10/xml-exc-c14n#`).
pub const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// XML Encryption namespace (`http://www.w3.org/2001/04/xmlenc#`).
pub const NS_XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
/// Standard XML namespace (`http://www.w3.org/XML/1998/namespace`).
pub const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";

/// Exclusive XML Canonicalization 1.0 (without comments) URI.
pub const C14N_EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// Exclusive XML Canonicalization 1.0 (with comments) URI.
pub const C14N_EXCLUSIVE_WITH_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
/// XML-DSig enveloped signature transform URI.
pub const TRANSFORM_ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// SAML 2.0 HTTP-POST binding URI.
pub const BINDING_HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
/// SAML 2.0 HTTP-Redirect binding URI.
pub const BINDING_HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

/// SAML 2.0 StatusCode `Success`.
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
/// SAML 2.0 StatusCode `Requester`.
pub const STATUS_REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";
/// SAML 2.0 StatusCode `Responder`.
pub const STATUS_RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";

/// SAML 2.0 Bearer SubjectConfirmation method.
pub const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/// SAML 1.1 Email Address NameID format.
pub const NAMEID_EMAIL_ADDRESS: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
/// SAML 1.1 Unspecified NameID format.
pub const NAMEID_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
/// SAML 2.0 Persistent NameID format.
pub const NAMEID_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
/// SAML 2.0 Transient NameID format.
pub const NAMEID_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
/// SAML 2.0 Entity NameID format.
pub const NAMEID_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

/// Default SAML 2.0 AuthnContextClassRef (`PasswordProtectedTransport`).
pub const AC_PASSWORD_PROTECTED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

/// Default maximum encoded or raw XML payload size (256 KiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Default maximum inflated XML size for HTTP-Redirect DEFLATE streams (512 KiB).
pub const DEFAULT_MAX_INFLATED_BYTES: usize = 512 * 1024;
/// Maximum XML tree node count accepted by the strict XML parser.
pub const DEFAULT_MAX_XML_NODES: u32 = 50_000;
/// Maximum element nesting depth accepted by the strict XML parser (stack-exhaustion defense).
///
/// Real SAML 2.0 responses nest about 10 levels deep and federation metadata about 12.
pub const MAX_XML_DEPTH: usize = 64;
/// Maximum number of in-scope namespace bindings the strict XML parser lets the underlying
/// tree builder copy across the whole document (quadratic namespace-inheritance defense).
pub const MAX_XML_NAMESPACE_COPIES: usize = 262_144;
/// Maximum number of tokens accepted in an `InclusiveNamespaces/@PrefixList`.
pub const MAX_PREFIX_LIST_ENTRIES: usize = 64;
/// Minimum canonical-output budget in bytes for one Exclusive C14N run (the effective cap is the
/// larger of this and four times the source document size).
pub const MIN_C14N_OUTPUT_BUDGET: usize = 4 * 1024 * 1024;
/// Default allowed clock skew (180 seconds, matching `OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT`).
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(180);
/// Hard upper bound on allowed clock skew (600 seconds / 10 minutes).
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(600);
/// Default SP metadata `validUntil` offset (2 days, matching `OneLogin\Saml2\Metadata::TIME_VALID`).
pub const DEFAULT_METADATA_VALID_SECONDS: u64 = 172_800;
/// Default SP metadata `cacheDuration` (1 week, matching `OneLogin\Saml2\Metadata::TIME_CACHED`).
pub const DEFAULT_METADATA_CACHE_SECONDS: u64 = 604_800;
