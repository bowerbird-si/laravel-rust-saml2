//! Typed error enum for `laravel-rust-saml2-core`.

use thiserror::Error;

/// Longest attacker-influenced value rendered by [`Saml2Error`]'s `Display`, in characters.
const MAX_DISPLAY_CHARS: usize = 256;

/// Renders a possibly attacker-controlled value for an error message: control characters
/// (CR, LF, ESC, …) are escaped so they can't forge log lines, and long values are truncated.
fn untrusted(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_DISPLAY_CHARS));
    for (count, ch) in value.chars().enumerate() {
        if count == MAX_DISPLAY_CHARS {
            out.push('…');
            break;
        }
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

fn untrusted_opt(value: Option<&str>) -> String {
    value.map_or_else(|| "none".to_owned(), untrusted)
}

/// Result alias using [`Saml2Error`].
pub type Result<T> = std::result::Result<T, Saml2Error>;

/// Errors produced during SAML 2.0 configuration, XML parsing, canonicalization,
/// cryptographic verification, and protocol processing.
///
/// Error messages never include private key material or raw secrets. Values copied from untrusted
/// input are rendered with control characters escaped and truncated to 256 characters, so an error
/// written to a log can't inject log lines.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Saml2Error {
    /// Invalid or incomplete Service Provider, Identity Provider, or security configuration.
    #[error("SAML2 configuration error: {}", untrusted(.0))]
    Configuration(String),

    /// Malformed XML or structural violation.
    #[error("invalid XML: {}", untrusted(.0))]
    InvalidXml(String),

    /// XML contained a forbidden `<!DOCTYPE>` or `<!ENTITY>` declaration (XXE defense).
    #[error("XML DTD and entity declarations are forbidden")]
    DtdForbidden,

    /// XML exceeded a structural resource limit (nesting depth, namespace-inheritance budget, or
    /// canonical-output size).
    #[error("XML resource limit exceeded: {}", untrusted(.0))]
    XmlLimitExceeded(String),

    /// XML contained a forbidden processing instruction (other than the XML declaration).
    #[error("XML processing instructions are forbidden")]
    ProcessingInstructionForbidden,

    /// Duplicate `ID` attribute value detected anywhere in the XML document (XSW defense).
    #[error("duplicate XML ID attribute detected: `{}`", untrusted(.0))]
    DuplicateId(String),

    /// XML comment detected inside a security-sensitive text element such as `<NameID>` or
    /// `<AttributeValue>` (comment-splitting attack defense).
    #[error("XML comment inside `{}` is forbidden", untrusted(.0))]
    CommentSplitting(String),

    /// Input payload exceeded the configured byte size limit.
    #[error("payload size {actual} bytes exceeds limit of {limit} bytes")]
    PayloadTooLarge {
        /// Maximum permitted size in bytes.
        limit: usize,
        /// Observed size in bytes.
        actual: usize,
    },

    /// Inflated HTTP-Redirect DEFLATE stream exceeded the configured byte size limit (zip-bomb defense).
    #[error("decompressed payload exceeded limit of {limit} bytes")]
    DecompressionLimitExceeded {
        /// Maximum permitted inflated size in bytes.
        limit: usize,
    },

    /// Base64 decoding failed.
    #[error("base64 decode error: {}", untrusted(.0))]
    Base64Decode(String),

    /// DEFLATE compression or inflation failed.
    #[error("DEFLATE error: {}", untrusted(.0))]
    Decompression(String),

    /// Exclusive XML Canonicalization failed.
    #[error("canonicalization error: {}", untrusted(.0))]
    Canonicalization(String),

    /// Unsupported, deprecated (e.g. SHA-1), or unpinned signature or digest algorithm.
    #[error("unsupported or disallowed algorithm: `{}`", untrusted(.0))]
    UnsupportedAlgorithm(String),

    /// Unsupported or unsafe XML-DSig transform (e.g. XPath, XSLT).
    #[error("unsupported or disallowed XML-DSig transform: `{}`", untrusted(.0))]
    UnsupportedTransform(String),

    /// Invalid X.509 certificate, SPKI public key, or private signing key.
    #[error("invalid cryptographic key or certificate: {}", untrusted(.0))]
    InvalidKey(String),

    /// Required XML-DSig or HTTP-Redirect signature is missing.
    #[error("required signature is missing: {}", untrusted(.0))]
    SignatureMissing(String),

    /// Malformed `<ds:Signature>` structure or invalid reference target.
    #[error("invalid XML-DSig signature structure: {}", untrusted(.0))]
    SignatureStructure(String),

    /// Computed XML-DSig `<ds:DigestValue>` did not match the signed reference.
    #[error("XML-DSig reference digest mismatch")]
    DigestMismatch,

    /// Cryptographic signature verification failed against all configured IdP certificates.
    #[error("cryptographic signature verification failed")]
    InvalidSignature,

    /// `<saml:EncryptedAssertion>` was received; encrypted assertions are not supported and
    /// never silently bypassed.
    #[error("encrypted SAML assertions are not supported")]
    EncryptedAssertionUnsupported,

    /// `<saml:EncryptedID>` was received; encrypted NameIDs are not supported.
    #[error("encrypted SAML NameIDs are not supported")]
    EncryptedNameIdUnsupported,

    /// SAML Response or LogoutResponse status code was not `Success`.
    #[error("SAML status was not Success: `{}`", untrusted(.status_code))]
    StatusNotSuccess {
        /// Reported SAML status code URI.
        status_code: String,
        /// Optional status message from the IdP.
        status_message: Option<String>,
    },

    /// Message or assertion `<Issuer>` did not match the configured IdP entity ID.
    #[error("SAML issuer mismatch: expected `{}`, got `{}`", untrusted(.expected), untrusted(.actual))]
    InvalidIssuer {
        /// Expected IdP entity ID.
        expected: String,
        /// Actual issuer value found in the message or assertion.
        actual: String,
    },

    /// `Destination` attribute did not match the expected SP endpoint URL.
    #[error("SAML destination mismatch: expected `{}`, got `{}`", untrusted(.expected), untrusted(.actual))]
    InvalidDestination {
        /// Expected SP endpoint URL.
        expected: String,
        /// Actual `Destination` value found in the message.
        actual: String,
    },

    /// `InResponseTo` did not match the expected request ID (or an unsolicited response was rejected).
    #[error("SAML InResponseTo mismatch: expected `{}`, got `{}`", untrusted(.expected), untrusted_opt(.actual.as_deref()))]
    InvalidInResponseTo {
        /// Expected request ID (or policy description).
        expected: String,
        /// Actual `InResponseTo` attribute value, if any.
        actual: Option<String>,
    },

    /// `<saml:SubjectConfirmation>` failed validation (method, recipient, or expiry).
    #[error("invalid SAML SubjectConfirmation: {}", untrusted(.0))]
    InvalidSubjectConfirmation(String),

    /// `<saml:AudienceRestriction>` did not include the configured SP entity ID.
    #[error("SAML assertion audience does not include SP entity ID `{}`", untrusted(.expected))]
    InvalidAudience {
        /// Expected SP entity ID.
        expected: String,
    },

    /// Assertion `NotBefore` is in the future beyond allowed clock skew.
    #[error("SAML assertion is not yet valid (NotBefore in the future)")]
    AssertionNotYetValid,

    /// Assertion or SubjectConfirmation `NotOnOrAfter` has expired beyond allowed clock skew.
    #[error("SAML assertion has expired (NotOnOrAfter passed)")]
    AssertionExpired,

    /// SAML Response did not contain an assertion.
    #[error("SAML response contains no assertion")]
    MissingAssertion,

    /// SAML Response contained more than one assertion (or an assertion outside `<Response>`).
    #[error("SAML response must contain exactly one direct-child assertion, found {0}")]
    MultipleAssertions(usize),

    /// Two `<saml:Attribute>` elements share a `Name` (or `FriendlyName`) while
    /// `SecurityConfig::allow_repeat_attribute_name` is `false`.
    #[error("SAML assertion repeats attribute name `{}`", untrusted(.0))]
    DuplicateAttributeName(String),

    /// Assertion or LogoutRequest did not contain a valid `<saml:NameID>`.
    #[error("SAML assertion is missing a valid NameID")]
    MissingNameId,

    /// Invalid ISO-8601 / SAML 2.0 UTC timestamp.
    #[error("invalid SAML timestamp: {}", untrusted(.0))]
    InvalidTimestamp(String),

    /// Invalid SAML 2.0 metadata XML.
    #[error("invalid SAML metadata: {}", untrusted(.0))]
    InvalidMetadata(String),

    /// Unsafe or malformed `RelayState` value (control chars, non-HTTP(S) scheme, or open redirect).
    #[error("invalid RelayState: {}", untrusted(.0))]
    InvalidRelayState(String),

    /// Invalid SAML binding or query string encoding.
    #[error("invalid SAML binding: {}", untrusted(.0))]
    InvalidBinding(String),

    /// Single Logout (SLO) was requested, but no IdP SLO endpoint is configured.
    #[error("Single Logout (SLO) is not configured for this Identity Provider")]
    SingleLogoutNotSupported,

    /// Cryptographic signing operation failed.
    #[error("signing failed: {}", untrusted(.0))]
    SigningFailed(String),
}
