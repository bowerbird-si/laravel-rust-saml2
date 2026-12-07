//! Core SAML 2.0 Service Provider configuration, AuthnRequest generation, Response/Assertion
//! verification, and Single Logout (SLO) processing.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use roxmltree::Node;

use crate::binding::{
    HttpPostBinding, build_redirect_url, current_unix_secs, format_saml_timestamp, generate_saml_id,
    parse_and_verify_redirect_query, parse_saml_timestamp, validate_endpoint_url,
};
use crate::constants::{
    AC_PASSWORD_PROTECTED, BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, CM_BEARER, DEFAULT_CLOCK_SKEW,
    DEFAULT_MAX_INFLATED_BYTES, DEFAULT_MAX_PAYLOAD_BYTES, MAX_CLOCK_SKEW, NAMEID_ENTITY, NAMEID_PERSISTENT,
    NAMEID_UNSPECIFIED, NS_DS, NS_SAML, NS_SAMLP, STATUS_SUCCESS,
};
use crate::crypto::{DigestAlgorithm, SignatureAlgorithm, SigningKey, X509Certificate};
use crate::error::{Result, Saml2Error};
use crate::metadata::{IdpMetadata, build_sp_metadata};
use crate::xml::{
    direct_children, ensure_xml_chars, escape_xml_attr, escape_xml_text, parse_strict_xml,
    strict_element_text,
};
use crate::xmldsig::{sign_enveloped_xml, verify_enveloped_signature};

/// Service Provider (SP) identity, endpoints, and optional signing credentials.
#[derive(Debug, Clone)]
pub struct SpConfig {
    /// SP Entity ID URI.
    pub entity_id: String,
    /// Assertion Consumer Service (ACS) endpoint URL.
    pub acs_url: String,
    /// ACS binding URI (defaults to `HTTP-POST`).
    pub acs_binding: String,
    /// Optional Single Logout Service (SLS) endpoint URL.
    pub sls_url: Option<String>,
    /// SLS binding URI (defaults to `HTTP-Redirect`).
    pub sls_binding: String,
    /// Requested `NameIDFormat` URI (defaults to `persistent`).
    pub name_id_format: String,
    /// Optional SP X.509 signing certificate (published in SP metadata and `<ds:KeyInfo>`).
    pub certificate: Option<X509Certificate>,
    /// Optional SP private signing key (redacted in `Debug`).
    pub private_key: Option<SigningKey>,
}

impl SpConfig {
    /// Creates an [`SpConfig`] with required `entity_id` and `acs_url` and standard SAML 2.0 defaults.
    #[must_use]
    pub fn new(entity_id: impl Into<String>, acs_url: impl Into<String>) -> Self {
        Self {
            entity_id: entity_id.into(),
            acs_url: acs_url.into(),
            acs_binding: BINDING_HTTP_POST.to_owned(),
            sls_url: None,
            sls_binding: BINDING_HTTP_REDIRECT.to_owned(),
            name_id_format: NAMEID_PERSISTENT.to_owned(),
            certificate: None,
            private_key: None,
        }
    }

    /// Validates that required SP fields are present and well-formed.
    pub fn validate(&self) -> Result<()> {
        if self.entity_id.trim().is_empty() {
            return Err(Saml2Error::Configuration(
                "SP `entity_id` must not be empty".to_owned(),
            ));
        }
        if self.acs_url.trim().is_empty() {
            return Err(Saml2Error::Configuration(
                "SP `acs_url` must not be empty".to_owned(),
            ));
        }
        ensure_xml_chars("sp.entity_id", &self.entity_id)?;
        ensure_xml_chars("sp.acs_url", &self.acs_url)?;
        ensure_xml_chars("sp.acs_binding", &self.acs_binding)?;
        ensure_xml_chars("sp.sls_url", self.sls_url.as_deref().unwrap_or(""))?;
        ensure_xml_chars("sp.sls_binding", &self.sls_binding)?;
        ensure_xml_chars("sp.name_id_format", &self.name_id_format)?;
        Ok(())
    }
}

/// Identity Provider (IdP) identity, endpoints, and pinned X.509 verification certificates.
///
/// Supports multiple X.509 certificates simultaneously for zero-downtime IdP certificate rollover.
/// Fingerprint-only validation (`certFingerprint`) is intentionally not supported.
#[derive(Debug, Clone)]
pub struct IdpConfig {
    /// IdP Entity ID URI.
    pub entity_id: String,
    /// IdP Single Sign-On endpoint URL.
    pub sso_url: String,
    /// IdP SSO binding URI (defaults to `HTTP-Redirect`).
    pub sso_binding: String,
    /// Optional IdP Single Logout endpoint URL.
    pub slo_url: Option<String>,
    /// Optional IdP Single Logout `ResponseLocation` URL (falls back to `slo_url` when `None`).
    pub slo_response_url: Option<String>,
    /// IdP SLO binding URI (defaults to `HTTP-Redirect`).
    pub slo_binding: String,
    /// Trusted IdP signing X.509 certificates (rollover supported; must be non-empty).
    pub certificates: Vec<X509Certificate>,
}

impl IdpConfig {
    /// Creates an [`IdpConfig`] with required `entity_id`, `sso_url`, and trusted signing certificates.
    #[must_use]
    pub fn new(
        entity_id: impl Into<String>,
        sso_url: impl Into<String>,
        certificates: Vec<X509Certificate>,
    ) -> Self {
        Self {
            entity_id: entity_id.into(),
            sso_url: sso_url.into(),
            sso_binding: BINDING_HTTP_REDIRECT.to_owned(),
            slo_url: None,
            slo_response_url: None,
            slo_binding: BINDING_HTTP_REDIRECT.to_owned(),
            certificates,
        }
    }

    /// Builds an [`IdpConfig`] from parsed [`IdpMetadata`].
    pub fn from_metadata(meta: &IdpMetadata) -> Result<Self> {
        let sso = meta.sso_service.as_ref().ok_or_else(|| {
            Saml2Error::InvalidMetadata("IdP metadata does not declare any SingleSignOnService".to_owned())
        })?;
        if meta.signing_certificates.is_empty() {
            return Err(Saml2Error::InvalidMetadata(
                "IdP metadata does not declare any signing X.509 certificate".to_owned(),
            ));
        }
        Ok(Self {
            entity_id: meta.entity_id.clone(),
            sso_url: sso.location.clone(),
            sso_binding: sso.binding.clone(),
            slo_url: meta.slo_service.as_ref().map(|e| e.location.clone()),
            slo_response_url: meta
                .slo_service
                .as_ref()
                .and_then(|e| e.response_location.clone()),
            slo_binding: meta
                .slo_service
                .as_ref()
                .map_or_else(|| BINDING_HTTP_REDIRECT.to_owned(), |e| e.binding.clone()),
            certificates: meta.signing_certificates.clone(),
        })
    }

    /// Validates that required IdP fields and at least one X.509 certificate are configured.
    pub fn validate(&self) -> Result<()> {
        if self.entity_id.trim().is_empty() {
            return Err(Saml2Error::Configuration(
                "IdP `entity_id` must not be empty".to_owned(),
            ));
        }
        if self.sso_url.trim().is_empty() {
            return Err(Saml2Error::Configuration(
                "IdP `sso_url` must not be empty".to_owned(),
            ));
        }
        if self.certificates.is_empty() {
            return Err(Saml2Error::Configuration(
                "IdP `certificates` must contain at least one X.509 certificate".to_owned(),
            ));
        }
        ensure_xml_chars("idp.entity_id", &self.entity_id)?;
        ensure_xml_chars("idp.sso_url", &self.sso_url)?;
        ensure_xml_chars("idp.slo_url", self.slo_url.as_deref().unwrap_or(""))?;
        ensure_xml_chars(
            "idp.slo_response_url",
            self.slo_response_url.as_deref().unwrap_or(""),
        )?;
        Ok(())
    }
}

/// Requested `<samlp:RequestedAuthnContext>` policy for outgoing `AuthnRequest` messages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestedAuthnContext {
    /// Do not emit `<samlp:RequestedAuthnContext>`.
    Disabled,
    /// Emit `Comparison="exact"` with `PasswordProtectedTransport` (matching `php-saml` `true`).
    Default,
    /// Emit `Comparison="exact"` with explicit `AuthnContextClassRef` URIs.
    Exact(Vec<String>),
    /// Emit custom `Comparison` (`exact`, `minimum`, `maximum`, `better`) with explicit URIs.
    Custom {
        /// SAML `Comparison` attribute value.
        comparison: String,
        /// `AuthnContextClassRef` URIs.
        contexts: Vec<String>,
    },
}

/// Cryptographic and protocol verification security settings.
///
/// Defaults fail closed:
/// - `want_assertions_signed = true` (at least one of `want_assertions_signed` or
///   `want_messages_signed` MUST be `true` — disabling both is rejected by [`Self::validate`]).
/// - `allowed_signature_algorithms` excludes SHA-1 and HMAC.
/// - `clock_skew` is bounded to [`MAX_CLOCK_SKEW`] (600 seconds).
/// - `allow_unsolicited_responses = false` (strict `InResponseTo` matching by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityConfig {
    /// Require `<saml:Assertion>` to carry a valid direct-child XML-DSig signature (default `true`).
    pub want_assertions_signed: bool,
    /// Require `<samlp:Response>` to carry a valid direct-child XML-DSig signature (default `false`).
    pub want_messages_signed: bool,
    /// Sign outgoing `<samlp:AuthnRequest>` messages (default `false`).
    pub authn_requests_signed: bool,
    /// Sign outgoing `<samlp:LogoutRequest>` messages (default `false`).
    pub logout_requests_signed: bool,
    /// Sign outgoing `<samlp:LogoutResponse>` messages (default `false`).
    pub logout_responses_signed: bool,
    /// Require incoming `<samlp:LogoutRequest>` messages to be signed (default `true`).
    pub want_logout_requests_signed: bool,
    /// Require incoming `<samlp:LogoutResponse>` messages to be signed (default `true`).
    pub want_logout_responses_signed: bool,
    /// Sign generated SP metadata XML (default `false`).
    pub sign_metadata: bool,
    /// Algorithm used when the SP signs requests/responses/metadata (default `RSA-SHA256`).
    pub signature_algorithm: SignatureAlgorithm,
    /// Digest algorithm used when the SP signs XML (default `SHA-256`).
    pub digest_algorithm: DigestAlgorithm,
    /// Pinned allowlist of accepted IdP signature algorithms (default: RSA-SHA256/384/512,
    /// ECDSA-SHA256/384; SHA-1 and HMAC are never included).
    pub allowed_signature_algorithms: Vec<SignatureAlgorithm>,
    /// Allowed clock skew for `NotBefore` / `NotOnOrAfter` checks (default 180s, max 600s).
    pub clock_skew: Duration,
    /// Allow IdP-initiated unsolicited responses when `expected_in_response_to` is `None`
    /// (default `false`).
    pub allow_unsolicited_responses: bool,
    /// Reject unsolicited responses that still carry an unexpected `InResponseTo` attribute
    /// (default `true`).
    pub reject_unsolicited_responses_with_in_response_to: bool,
    /// Requested AuthnContext policy for `AuthnRequest` (default [`RequestedAuthnContext::Default`]).
    pub requested_authn_context: RequestedAuthnContext,
    /// Maximum Base64 / raw XML payload size in bytes (default 256 KiB).
    pub max_payload_bytes: usize,
    /// Maximum inflated XML size for HTTP-Redirect DEFLATE streams (default 512 KiB).
    pub max_inflated_bytes: usize,
    /// Accept plain `http://` SP and IdP endpoint URLs on non-loopback hosts (default `false`;
    /// `localhost`, `127.0.0.1` and `::1` are always accepted over `http`).
    pub allow_insecure_http_endpoints: bool,
    /// Accept several `<saml:Attribute>` elements with the same `Name` (or `FriendlyName`) and
    /// merge their values (default `false`: such an assertion is rejected, matching
    /// `OneLogin\Saml2` `security.allowRepeatAttributeName`).
    pub allow_repeat_attribute_name: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            want_assertions_signed: true,
            want_messages_signed: false,
            authn_requests_signed: false,
            logout_requests_signed: false,
            logout_responses_signed: false,
            want_logout_requests_signed: true,
            want_logout_responses_signed: true,
            sign_metadata: false,
            signature_algorithm: SignatureAlgorithm::RsaSha256,
            digest_algorithm: DigestAlgorithm::Sha256,
            allowed_signature_algorithms: SignatureAlgorithm::default_allowed(),
            clock_skew: DEFAULT_CLOCK_SKEW,
            allow_unsolicited_responses: false,
            reject_unsolicited_responses_with_in_response_to: true,
            requested_authn_context: RequestedAuthnContext::Default,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_inflated_bytes: DEFAULT_MAX_INFLATED_BYTES,
            allow_insecure_http_endpoints: false,
            allow_repeat_attribute_name: false,
        }
    }
}

impl SecurityConfig {
    /// Validates fail-closed security invariants.
    pub fn validate(&self) -> Result<()> {
        if !self.want_assertions_signed && !self.want_messages_signed {
            return Err(Saml2Error::Configuration(
                "at least one of `want_assertions_signed` or `want_messages_signed` must be true".to_owned(),
            ));
        }
        if self.allowed_signature_algorithms.is_empty() {
            return Err(Saml2Error::Configuration(
                "`allowed_signature_algorithms` must not be empty".to_owned(),
            ));
        }
        if self.clock_skew > MAX_CLOCK_SKEW {
            return Err(Saml2Error::Configuration(format!(
                "`clock_skew` ({}s) exceeds maximum allowed {}s",
                self.clock_skew.as_secs(),
                MAX_CLOCK_SKEW.as_secs()
            )));
        }
        if self.max_payload_bytes == 0 || self.max_inflated_bytes == 0 {
            return Err(Saml2Error::Configuration(
                "payload and inflation size limits must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Optional `<md:Organization>` block for SP metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationInfo {
    /// BCP 47 language tag (for example `"en-US"`).
    pub lang: String,
    /// Organization internal name.
    pub name: String,
    /// Human-readable display name (also used as `ProviderName` on `AuthnRequest` if set).
    pub display_name: String,
    /// Organization website URL.
    pub url: String,
}

/// Optional `<md:ContactPerson>` entry for SP metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactPerson {
    /// Contact type (`"technical"`, `"support"`, `"administrative"`, `"billing"`, `"other"`).
    pub contact_type: String,
    /// Contact given name.
    pub given_name: String,
    /// Contact address or identifier.
    pub email_address: String,
}

/// Complete validated configuration for [`Saml2Client`].
#[derive(Debug, Clone)]
pub struct Saml2ClientConfig {
    /// Service Provider settings.
    pub sp: SpConfig,
    /// Identity Provider settings.
    pub idp: IdpConfig,
    /// Security and verification settings.
    pub security: SecurityConfig,
    /// Optional SP metadata organization block.
    pub organization: Option<OrganizationInfo>,
    /// Optional SP metadata contact entries.
    pub contacts: Vec<ContactPerson>,
}

impl Saml2ClientConfig {
    /// Creates a new configuration with default fail-closed [`SecurityConfig`].
    #[must_use]
    pub fn new(sp: SpConfig, idp: IdpConfig) -> Self {
        Self {
            sp,
            idp,
            security: SecurityConfig::default(),
            organization: None,
            contacts: Vec::new(),
        }
    }

    /// Validates all SP, IdP, and security configuration invariants.
    ///
    /// Every endpoint URL (SP ACS/SLS, IdP SSO/SLO/SLO response) must be an absolute `https` URL
    /// (see [`validate_endpoint_url`]); `http` is accepted for loopback hosts, or everywhere when
    /// [`SecurityConfig::allow_insecure_http_endpoints`] is set.
    pub fn validate(&self) -> Result<()> {
        self.sp.validate()?;
        self.idp.validate()?;
        self.security.validate()?;

        let insecure = self.security.allow_insecure_http_endpoints;
        validate_endpoint_url(&self.sp.acs_url, "sp.acs_url", insecure)?;
        if let Some(ref sls) = self.sp.sls_url {
            validate_endpoint_url(sls, "sp.sls_url", insecure)?;
        }
        validate_endpoint_url(&self.idp.sso_url, "idp.sso_url", insecure)?;
        if let Some(ref slo) = self.idp.slo_url {
            validate_endpoint_url(slo, "idp.slo_url", insecure)?;
        }
        if let Some(ref slo_resp) = self.idp.slo_response_url {
            validate_endpoint_url(slo_resp, "idp.slo_response_url", insecure)?;
        }

        let needs_sp_key = self.security.authn_requests_signed
            || self.security.logout_requests_signed
            || self.security.logout_responses_signed
            || self.security.sign_metadata;
        if needs_sp_key && self.sp.private_key.is_none() {
            return Err(Saml2Error::Configuration(
                "SP `private_key` is required when request/response/metadata signing is enabled".to_owned(),
            ));
        }
        if needs_sp_key
            && let Some(ref key) = self.sp.private_key
            && !key.supports(self.security.signature_algorithm)
        {
            return Err(Saml2Error::Configuration(format!(
                "SP `private_key` cannot sign with `{}`",
                self.security.signature_algorithm.uri()
            )));
        }

        Ok(())
    }
}

/// Options for generating a SAML 2.0 `<samlp:AuthnRequest>`.
///
/// `Debug` is redacted: the `RelayState` and the requested `NameID` are never printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuthnRequestOptions {
    /// Optional `RelayState` value sent alongside the request.
    pub relay_state: Option<String>,
    /// Set `ForceAuthn="true"`.
    pub force_authn: bool,
    /// Set `IsPassive="true"`.
    pub is_passive: bool,
    /// Emit `<samlp:NameIDPolicy>` (default `true`).
    pub set_name_id_policy: bool,
    /// Optional requested `<saml:Subject><saml:NameID>` hint.
    pub name_id_value_req: Option<String>,
    /// Optional explicit request ID (if `None`, generated via CSPRNG).
    pub request_id: Option<String>,
    /// Optional explicit `IssueInstant` Unix timestamp (if `None`, uses current wall-clock time).
    pub issue_instant_unix: Option<i64>,
}

impl std::fmt::Debug for AuthnRequestOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthnRequestOptions")
            .field("has_relay_state", &self.relay_state.is_some())
            .field("force_authn", &self.force_authn)
            .field("is_passive", &self.is_passive)
            .field("set_name_id_policy", &self.set_name_id_policy)
            .field("has_name_id_value_req", &self.name_id_value_req.is_some())
            .field("request_id", &self.request_id)
            .field("issue_instant_unix", &self.issue_instant_unix)
            .finish()
    }
}

impl AuthnRequestOptions {
    /// Creates default `AuthnRequestOptions` with `set_name_id_policy = true`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            relay_state: None,
            force_authn: false,
            is_passive: false,
            set_name_id_policy: true,
            name_id_value_req: None,
            request_id: None,
            issue_instant_unix: None,
        }
    }
}

/// Output of building an `AuthnRequest`: ID, raw XML, HTTP-Redirect URL, and HTTP-POST payload.
///
/// `Debug` is redacted: it prints the ID and sizes, never the XML or the URL (which carries the
/// `RelayState`).
#[derive(Clone, PartialEq, Eq)]
pub struct AuthnRequestResult {
    /// Generated `ID` attribute — store in session and pass to `process_response` as `expected_in_response_to`.
    pub id: String,
    /// Generated `<samlp:AuthnRequest>` XML (enveloped-signed if HTTP-POST + `authn_requests_signed`).
    pub xml: String,
    /// Complete HTTP-Redirect URL (raw DEFLATE + Base64 + RFC 3986 + optional detached signature).
    pub redirect_url: String,
    /// Complete HTTP-POST form payload (`action_url`, `SAMLRequest` Base64, optional `RelayState`).
    pub post_binding: HttpPostBinding,
}

/// Cryptographically verified SAML 2.0 Assertion claims extracted exclusively from the verified
/// `<saml:Assertion>` subtree.
///
/// `Debug` is redacted: it prints IDs, timestamps, flags and attribute *names* only, never the
/// `NameID`, attribute values or `SessionIndex`.
///
/// Replay protection: record [`Self::assertion_id`] in a shared store with an atomic
/// insert-if-absent and keep it at least until [`Self::replay_cache_until`]; reject the login when
/// the ID is already present.
#[derive(Clone, PartialEq, Eq)]
pub struct SamlAssertion {
    /// Outer `<samlp:Response>` `ID`.
    pub response_id: String,
    /// Verified `<saml:Assertion>` `ID` (record in a replay cache until [`Self::replay_cache_until`]).
    pub assertion_id: String,
    /// `InResponseTo` from `<samlp:Response>` or `<saml:SubjectConfirmationData>`.
    pub in_response_to: Option<String>,
    /// Verified `<saml:Issuer>` value (guaranteed equal to configured IdP `entity_id`).
    pub issuer: String,
    /// Verified `<saml:Subject>/<saml:NameID>` value.
    pub name_id: String,
    /// Optional `<saml:NameID Format="...">`.
    pub name_id_format: Option<String>,
    /// Optional `<saml:AuthnStatement SessionIndex="...">`.
    pub session_index: Option<String>,
    /// Optional `<saml:AuthnStatement SessionNotOnOrAfter="...">` as Unix timestamp seconds.
    pub session_not_on_or_after: Option<i64>,
    /// `<saml:AttributeStatement>` attributes keyed by `Name`.
    pub attributes: BTreeMap<String, Vec<String>>,
    /// `<saml:AttributeStatement>` attributes keyed by `FriendlyName` (only attributes that declare
    /// a non-empty `FriendlyName`, matching `OneLogin\Saml2\Response::getAttributesWithFriendlyName()`).
    pub friendly_attributes: BTreeMap<String, Vec<String>>,
    /// Effective `NotOnOrAfter` Unix timestamp seconds (minimum of the matched SubjectConfirmation
    /// and Conditions).
    pub not_on_or_after: i64,
    /// Unix timestamp (seconds) until which this assertion could still be accepted (covering the
    /// latest bearer `<saml:SubjectConfirmation>` for this SP, bounded by `<saml:Conditions
    /// NotOnOrAfter>` and `<saml:AuthnStatement SessionNotOnOrAfter>` when present, plus
    /// `clock_skew`). The verifier accepts the assertion only while `now < replay_cache_until`, so
    /// a replay cache must keep [`Self::assertion_id`] at least until this instant.
    pub replay_cache_until: i64,
    /// Whether the outer `<samlp:Response>` carried a verified signature.
    pub response_signed: bool,
    /// Whether the `<saml:Assertion>` carried a verified signature.
    pub assertion_signed: bool,
}

impl std::fmt::Debug for SamlAssertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlAssertion")
            .field("response_id", &self.response_id)
            .field("assertion_id", &self.assertion_id)
            .field("in_response_to", &self.in_response_to)
            .field("issuer", &self.issuer)
            .field("name_id", &"<redacted>")
            .field("name_id_format", &self.name_id_format)
            .field("has_session_index", &self.session_index.is_some())
            .field("session_not_on_or_after", &self.session_not_on_or_after)
            .field("attribute_names", &self.attributes.keys().collect::<Vec<_>>())
            .field("not_on_or_after", &self.not_on_or_after)
            .field("replay_cache_until", &self.replay_cache_until)
            .field("response_signed", &self.response_signed)
            .field("assertion_signed", &self.assertion_signed)
            .finish_non_exhaustive()
    }
}

impl SamlAssertion {
    /// Returns the attribute values for `name`, if present.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&[String]> {
        self.attributes.get(name).map(Vec::as_slice)
    }

    /// Returns the first attribute value for `name`, if present and non-empty.
    #[must_use]
    pub fn first_attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(name)
            .and_then(|vals| vals.first())
            .map(String::as_str)
    }
}

/// Options for building a SAML 2.0 `<samlp:LogoutRequest>`.
///
/// `Debug` is redacted: the `NameID`, its qualifiers, the `SessionIndex` and the `RelayState` are
/// never printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LogoutRequestOptions {
    /// Subject `NameID` to log out.
    pub name_id: Option<String>,
    /// Optional `NameID` format URI.
    pub name_id_format: Option<String>,
    /// Optional `NameID` `NameQualifier`.
    pub name_id_name_qualifier: Option<String>,
    /// Optional `NameID` `SPNameQualifier`.
    pub name_id_sp_name_qualifier: Option<String>,
    /// Optional `SessionIndex` from the verified login assertion.
    pub session_index: Option<String>,
    /// Optional `RelayState`.
    pub relay_state: Option<String>,
    /// Optional explicit request ID.
    pub request_id: Option<String>,
    /// Optional explicit `IssueInstant` Unix timestamp.
    pub issue_instant_unix: Option<i64>,
}

/// Generated `<samlp:LogoutRequest>` and HTTP-Redirect URL.
///
/// `Debug` is redacted: it prints the ID and sizes, never the XML (which carries the `NameID`) or
/// the URL.
#[derive(Clone, PartialEq, Eq)]
pub struct LogoutRequestResult {
    /// Generated `ID` attribute — pass to `process_logout_response_redirect` as `expected_in_response_to`.
    pub id: String,
    /// Generated `<samlp:LogoutRequest>` XML.
    pub xml: String,
    /// Complete HTTP-Redirect URL to the IdP SLO endpoint.
    pub redirect_url: String,
}

/// Generated `<samlp:LogoutResponse>` and HTTP-Redirect URL.
///
/// `Debug` is redacted: it prints the ID and sizes, never the XML or the URL.
#[derive(Clone, PartialEq, Eq)]
pub struct LogoutResponseResult {
    /// Generated `ID` attribute.
    pub id: String,
    /// Generated `<samlp:LogoutResponse>` XML.
    pub xml: String,
    /// Complete HTTP-Redirect URL to the IdP SLO response endpoint.
    pub redirect_url: String,
}

/// Verified incoming IdP-initiated `<samlp:LogoutRequest>` parsed from HTTP-Redirect.
///
/// `Debug` is redacted: the `NameID`, `SessionIndex` values and `RelayState` are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedLogoutRequest {
    /// `ID` of the incoming `LogoutRequest` (pass to `build_logout_response` as `in_response_to`).
    pub id: String,
    /// Verified `<saml:Issuer>`.
    pub issuer: String,
    /// `<saml:NameID>` value.
    pub name_id: String,
    /// Optional `<saml:NameID Format="...">`.
    pub name_id_format: Option<String>,
    /// All `<samlp:SessionIndex>` values present on the `LogoutRequest`.
    pub session_indexes: Vec<String>,
    /// Optional `RelayState` from the query string.
    pub relay_state: Option<String>,
}

/// Verified incoming `<samlp:LogoutResponse>` parsed from HTTP-Redirect.
///
/// `Debug` is redacted: the `RelayState` is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedLogoutResponse {
    /// `ID` of the incoming `LogoutResponse`.
    pub id: String,
    /// `InResponseTo` attribute, if present.
    pub in_response_to: Option<String>,
    /// Verified `<saml:Issuer>`.
    pub issuer: String,
    /// Status code URI (guaranteed `Success`).
    pub status_code: String,
    /// Optional `RelayState` from the query string.
    pub relay_state: Option<String>,
}

impl std::fmt::Debug for AuthnRequestResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthnRequestResult")
            .field("id", &self.id)
            .field("xml_len", &self.xml.len())
            .field("redirect_url_len", &self.redirect_url.len())
            .field("post_binding", &self.post_binding)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LogoutRequestOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutRequestOptions")
            .field("has_name_id", &self.name_id.is_some())
            .field("name_id_format", &self.name_id_format)
            .field("has_session_index", &self.session_index.is_some())
            .field("has_relay_state", &self.relay_state.is_some())
            .field("request_id", &self.request_id)
            .field("issue_instant_unix", &self.issue_instant_unix)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LogoutRequestResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutRequestResult")
            .field("id", &self.id)
            .field("xml_len", &self.xml.len())
            .field("redirect_url_len", &self.redirect_url.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LogoutResponseResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutResponseResult")
            .field("id", &self.id)
            .field("xml_len", &self.xml.len())
            .field("redirect_url_len", &self.redirect_url.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ParsedLogoutRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedLogoutRequest")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("name_id", &"<redacted>")
            .field("name_id_format", &self.name_id_format)
            .field("session_index_count", &self.session_indexes.len())
            .field("has_relay_state", &self.relay_state.is_some())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ParsedLogoutResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedLogoutResponse")
            .field("id", &self.id)
            .field("in_response_to", &self.in_response_to)
            .field("issuer", &self.issuer)
            .field("status_code", &self.status_code)
            .field("has_relay_state", &self.relay_state.is_some())
            .finish_non_exhaustive()
    }
}

/// Pure-Rust SAML 2.0 Service Provider client.
///
/// PHP equivalent: `OneLogin\Saml2\Auth` in `onelogin/php-saml` and `Slides\Saml2\Auth` in
/// `scaler-tech/laravel-saml2`.
#[derive(Debug, Clone)]
pub struct Saml2Client {
    config: Saml2ClientConfig,
}

impl Saml2Client {
    /// Creates and validates a new [`Saml2Client`].
    pub fn new(config: Saml2ClientConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns a reference to the validated client configuration.
    #[must_use]
    pub fn config(&self) -> &Saml2ClientConfig {
        &self.config
    }

    /// Generates SP Metadata XML (`<md:EntityDescriptor>`).
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::getMetadata()` / `OneLogin\Saml2\Settings::getSPMetadata()`.
    pub fn build_sp_metadata(&self) -> Result<String> {
        build_sp_metadata(&self.config)
    }

    /// Builds a SAML 2.0 `<samlp:AuthnRequest>` along with its HTTP-Redirect URL and HTTP-POST
    /// form payload.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::login()` / `OneLogin\Saml2\AuthnRequest`.
    pub fn build_authn_request(&self, options: &AuthnRequestOptions) -> Result<AuthnRequestResult> {
        ensure_xml_chars("request_id", options.request_id.as_deref().unwrap_or(""))?;
        ensure_xml_chars(
            "name_id_value_req",
            options.name_id_value_req.as_deref().unwrap_or(""),
        )?;
        if let Some(ref org) = self.config.organization {
            ensure_xml_chars("organization.display_name", &org.display_name)?;
        }
        if let RequestedAuthnContext::Exact(ref contexts)
        | RequestedAuthnContext::Custom { ref contexts, .. } = self.config.security.requested_authn_context
        {
            for ctx in contexts {
                ensure_xml_chars("requested_authn_context", ctx)?;
            }
        }
        if let RequestedAuthnContext::Custom { ref comparison, .. } =
            self.config.security.requested_authn_context
        {
            ensure_xml_chars("requested_authn_context.comparison", comparison)?;
        }
        let id = match options.request_id {
            Some(ref explicit) if !explicit.is_empty() => explicit.clone(),
            _ => generate_saml_id()?,
        };
        let issue_instant = match options.issue_instant_unix {
            Some(ts) => format_saml_timestamp(ts)?,
            None => format_saml_timestamp(current_unix_secs()?)?,
        };

        let mut attrs = String::new();
        if let Some(ref org) = self.config.organization
            && !org.display_name.trim().is_empty()
        {
            attrs.push_str(&format!(
                "\n    ProviderName=\"{}\"",
                escape_xml_attr(org.display_name.trim())
            ));
        }
        if options.force_authn {
            attrs.push_str("\n    ForceAuthn=\"true\"");
        }
        if options.is_passive {
            attrs.push_str("\n    IsPassive=\"true\"");
        }

        let mut subject_xml = String::new();
        if let Some(ref name_id_val) = options.name_id_value_req {
            subject_xml = format!(
                concat!(
                    "\n    <saml:Subject>\n",
                    "        <saml:NameID Format=\"{fmt}\">{val}</saml:NameID>\n",
                    "        <saml:SubjectConfirmation Method=\"{cm}\"></saml:SubjectConfirmation>\n",
                    "    </saml:Subject>"
                ),
                fmt = escape_xml_attr(&self.config.sp.name_id_format),
                val = escape_xml_text(name_id_val),
                cm = CM_BEARER,
            );
        }

        let mut name_id_policy_xml = String::new();
        if options.set_name_id_policy {
            name_id_policy_xml = format!(
                "\n    <samlp:NameIDPolicy Format=\"{}\" AllowCreate=\"true\" />",
                escape_xml_attr(&self.config.sp.name_id_format)
            );
        }

        let authn_ctx_xml = render_requested_authn_context(&self.config.security.requested_authn_context);

        let unsigned_xml = format!(
            concat!(
                "<samlp:AuthnRequest",
                "\n    xmlns:samlp=\"{ns_samlp}\"",
                "\n    xmlns:saml=\"{ns_saml}\"",
                "\n    ID=\"{id}\"",
                "\n    Version=\"2.0\"{extra_attrs}",
                "\n    IssueInstant=\"{issue_instant}\"",
                "\n    Destination=\"{destination}\"",
                "\n    ProtocolBinding=\"{acs_binding}\"",
                "\n    AssertionConsumerServiceURL=\"{acs_url}\">",
                "\n    <saml:Issuer>{sp_entity_id}</saml:Issuer>{subject_xml}{name_id_policy_xml}{authn_ctx_xml}",
                "\n</samlp:AuthnRequest>"
            ),
            ns_samlp = NS_SAMLP,
            ns_saml = NS_SAML,
            id = escape_xml_attr(&id),
            extra_attrs = attrs,
            issue_instant = issue_instant,
            destination = escape_xml_attr(&self.config.idp.sso_url),
            acs_binding = escape_xml_attr(&self.config.sp.acs_binding),
            acs_url = escape_xml_attr(&self.config.sp.acs_url),
            sp_entity_id = escape_xml_text(&self.config.sp.entity_id),
            subject_xml = subject_xml,
            name_id_policy_xml = name_id_policy_xml,
            authn_ctx_xml = authn_ctx_xml,
        );

        let (redirect_key, redirect_alg) = if self.config.security.authn_requests_signed {
            (
                self.config.sp.private_key.as_ref(),
                Some(self.config.security.signature_algorithm),
            )
        } else {
            (None, None)
        };

        // Per SAML 2.0 Bindings §3.4.4.1, HTTP-Redirect signs the query string (XML itself has no
        // embedded <ds:Signature>), whereas HTTP-POST uses an enveloped XML-DSig signature.
        let redirect_url = build_redirect_url(
            &self.config.idp.sso_url,
            "SAMLRequest",
            &unsigned_xml,
            options.relay_state.as_deref(),
            redirect_key,
            redirect_alg,
        )?;

        let post_xml = if self.config.security.authn_requests_signed {
            let key = self.config.sp.private_key.as_ref().ok_or_else(|| {
                Saml2Error::Configuration(
                    "SP private_key is required when `authn_requests_signed` is true".to_owned(),
                )
            })?;
            sign_enveloped_xml(
                &unsigned_xml,
                key,
                self.config.sp.certificate.as_ref(),
                self.config.security.signature_algorithm,
                self.config.security.digest_algorithm,
            )?
        } else {
            unsigned_xml.clone()
        };

        let post_binding = HttpPostBinding {
            action_url: self.config.idp.sso_url.clone(),
            field_name: "SAMLRequest".to_owned(),
            saml_message: BASE64_STANDARD.encode(post_xml.as_bytes()),
            relay_state: options.relay_state.clone(),
        };

        Ok(AuthnRequestResult {
            id,
            xml: unsigned_xml,
            redirect_url,
            post_binding,
        })
    }

    /// Processes and cryptographically verifies a Base64-encoded SAML 2.0 HTTP-POST
    /// `SAMLResponse` using the current wall-clock time.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::acs()` / `OneLogin\Saml2\Auth::processResponse()`.
    pub fn process_response(
        &self,
        saml_response_base64: &str,
        expected_in_response_to: Option<&str>,
    ) -> Result<SamlAssertion> {
        let now = current_unix_secs()?;
        self.process_response_at(saml_response_base64, expected_in_response_to, now)
    }

    /// Processes and cryptographically verifies a Base64-encoded SAML 2.0 HTTP-POST
    /// `SAMLResponse` at an explicit Unix timestamp `now_unix_secs`.
    pub fn process_response_at(
        &self,
        saml_response_base64: &str,
        expected_in_response_to: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<SamlAssertion> {
        if saml_response_base64.len() > self.config.security.max_payload_bytes {
            return Err(Saml2Error::PayloadTooLarge {
                limit: self.config.security.max_payload_bytes,
                actual: saml_response_base64.len(),
            });
        }

        let compact: String = saml_response_base64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let raw_bytes = BASE64_STANDARD
            .decode(compact.as_bytes())
            .map_err(|err| Saml2Error::Base64Decode(err.to_string()))?;

        if raw_bytes.len() > self.config.security.max_payload_bytes {
            return Err(Saml2Error::PayloadTooLarge {
                limit: self.config.security.max_payload_bytes,
                actual: raw_bytes.len(),
            });
        }

        let xml = String::from_utf8(raw_bytes)
            .map_err(|err| Saml2Error::InvalidXml(format!("SAMLResponse is not valid UTF-8: {err}")))?;

        self.process_response_xml_at(&xml, expected_in_response_to, now_unix_secs)
    }

    /// Processes and cryptographically verifies a raw XML SAML 2.0 `<samlp:Response>` at
    /// `now_unix_secs`.
    pub fn process_response_xml_at(
        &self,
        xml: &str,
        expected_in_response_to: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<SamlAssertion> {
        let doc = parse_strict_xml(xml, self.config.security.max_payload_bytes)?;
        let response = doc.root_element();

        // 1. Validate root <samlp:Response>.
        if response.tag_name().namespace() != Some(NS_SAMLP) || response.tag_name().name() != "Response" {
            return Err(Saml2Error::InvalidXml(format!(
                "expected root `<samlp:Response>`, found `<{}>`",
                response.tag_name().name()
            )));
        }

        if response.attribute("Version") != Some("2.0") {
            return Err(Saml2Error::InvalidXml(
                "SAML Response `Version` must be `2.0`".to_owned(),
            ));
        }

        let response_id = response
            .attribute("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Saml2Error::InvalidXml("SAML Response is missing non-empty `ID`".to_owned()))?
            .to_owned();

        // 2. Reject any <saml:EncryptedAssertion> anywhere in the document (never silently bypass).
        let has_encrypted_assertion = doc.descendants().any(|n| {
            n.is_element()
                && n.tag_name().namespace() == Some(NS_SAML)
                && n.tag_name().name() == "EncryptedAssertion"
        });
        if has_encrypted_assertion {
            return Err(Saml2Error::EncryptedAssertionUnsupported);
        }

        // 3. Enforce XSW structural invariant:
        //    EXACTLY ONE <saml:Assertion> in the ENTIRE document, and it MUST be a direct child of
        //    the root <samlp:Response>.
        let all_assertions: Vec<Node<'_, '_>> = doc
            .descendants()
            .filter(|n| {
                n.is_element()
                    && n.tag_name().namespace() == Some(NS_SAML)
                    && n.tag_name().name() == "Assertion"
            })
            .collect();

        let direct_assertions = direct_children(response, NS_SAML, "Assertion");

        if all_assertions.is_empty() {
            // Check status first so non-Success responses (e.g. Requester/Responder error) report
            // StatusNotSuccess rather than MissingAssertion.
            validate_response_status(response)?;
            return Err(Saml2Error::MissingAssertion);
        }
        if all_assertions.len() != 1 || direct_assertions.len() != 1 {
            return Err(Saml2Error::MultipleAssertions(all_assertions.len()));
        }
        let assertion = direct_assertions[0];

        // 4. Verify XML-DSig signatures BEFORE trusting any claim!
        //    Only direct-child <ds:Signature> on <samlp:Response> or on the single direct-child
        //    <saml:Assertion> are accepted.
        let response_sigs = direct_children(response, NS_DS, "Signature");
        let assertion_sigs = direct_children(assertion, NS_DS, "Signature");

        let mut response_signed = false;
        let mut assertion_signed = false;

        if !response_sigs.is_empty() {
            verify_enveloped_signature(
                response,
                &self.config.idp.certificates,
                &self.config.security.allowed_signature_algorithms,
            )?;
            response_signed = true;
        }

        if !assertion_sigs.is_empty() {
            verify_enveloped_signature(
                assertion,
                &self.config.idp.certificates,
                &self.config.security.allowed_signature_algorithms,
            )?;
            assertion_signed = true;
        }

        if self.config.security.want_messages_signed && !response_signed {
            return Err(Saml2Error::SignatureMissing(
                "SAML Response message must be signed (`want_messages_signed = true`)".to_owned(),
            ));
        }
        if self.config.security.want_assertions_signed && !assertion_signed {
            return Err(Saml2Error::SignatureMissing(
                "SAML Assertion must be signed (`want_assertions_signed = true`)".to_owned(),
            ));
        }
        if !response_signed && !assertion_signed {
            return Err(Saml2Error::SignatureMissing(
                "neither SAML Response nor Assertion is signed".to_owned(),
            ));
        }

        // 5. Validate Status == Success.
        validate_response_status(response)?;

        // 6. Validate Destination on <Response>.
        match response.attribute("Destination") {
            Some(dest) => {
                if dest != self.config.sp.acs_url {
                    return Err(Saml2Error::InvalidDestination {
                        expected: self.config.sp.acs_url.clone(),
                        actual: dest.to_owned(),
                    });
                }
            }
            None if response_signed => {
                return Err(Saml2Error::InvalidDestination {
                    expected: self.config.sp.acs_url.clone(),
                    actual: String::new(),
                });
            }
            None => {}
        }

        // 7. Validate InResponseTo on <Response>.
        let response_in_response_to = response.attribute("InResponseTo").map(ToOwned::to_owned);
        match expected_in_response_to {
            Some(expected) => {
                if response_in_response_to.as_deref() != Some(expected) {
                    return Err(Saml2Error::InvalidInResponseTo {
                        expected: expected.to_owned(),
                        actual: response_in_response_to,
                    });
                }
            }
            None => {
                if !self.config.security.allow_unsolicited_responses {
                    return Err(Saml2Error::InvalidInResponseTo {
                        expected: "expected request ID (unsolicited responses are disabled)".to_owned(),
                        actual: response_in_response_to,
                    });
                }
                if self
                    .config
                    .security
                    .reject_unsolicited_responses_with_in_response_to
                    && response_in_response_to.is_some()
                {
                    return Err(Saml2Error::InvalidInResponseTo {
                        expected: "none (unsolicited response)".to_owned(),
                        actual: response_in_response_to,
                    });
                }
            }
        }

        // 8. Validate optional direct <saml:Issuer> on <Response>.
        let resp_issuers = direct_children(response, NS_SAML, "Issuer");
        if resp_issuers.len() > 1 {
            return Err(Saml2Error::InvalidXml(
                "SAML Response must contain at most one `<saml:Issuer>`".to_owned(),
            ));
        }
        if let Some(&resp_issuer_node) = resp_issuers.first() {
            let resp_issuer = strict_element_text(resp_issuer_node, "saml:Issuer")?;
            if resp_issuer.trim() != self.config.idp.entity_id {
                return Err(Saml2Error::InvalidIssuer {
                    expected: self.config.idp.entity_id.clone(),
                    actual: resp_issuer.trim().to_owned(),
                });
            }
        }

        // 9. Validate ALL claims EXCLUSIVELY from the single verified direct-child <saml:Assertion>.
        let skew = i64::try_from(self.config.security.clock_skew.as_secs()).unwrap_or(600);

        if assertion.attribute("Version") != Some("2.0") {
            return Err(Saml2Error::InvalidXml(
                "SAML Assertion `Version` must be `2.0`".to_owned(),
            ));
        }
        let assertion_id = assertion
            .attribute("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Saml2Error::InvalidXml("SAML Assertion is missing non-empty `ID`".to_owned()))?
            .to_owned();

        // Assertion <saml:Issuer> (required).
        let assertion_issuers = direct_children(assertion, NS_SAML, "Issuer");
        if assertion_issuers.len() != 1 {
            return Err(Saml2Error::InvalidXml(
                "SAML Assertion must contain exactly one direct `<saml:Issuer>`".to_owned(),
            ));
        }
        let assertion_issuer = strict_element_text(assertion_issuers[0], "saml:Issuer")?;
        let assertion_issuer = assertion_issuer.trim().to_owned();
        if assertion_issuer != self.config.idp.entity_id {
            return Err(Saml2Error::InvalidIssuer {
                expected: self.config.idp.entity_id.clone(),
                actual: assertion_issuer,
            });
        }

        // Assertion <saml:Subject>.
        let subjects = direct_children(assertion, NS_SAML, "Subject");
        if subjects.len() != 1 {
            return Err(Saml2Error::InvalidSubjectConfirmation(
                "SAML Assertion must contain exactly one direct `<saml:Subject>`".to_owned(),
            ));
        }
        let subject = subjects[0];

        if !direct_children(subject, NS_SAML, "EncryptedID").is_empty() {
            return Err(Saml2Error::EncryptedNameIdUnsupported);
        }

        let name_id_nodes = direct_children(subject, NS_SAML, "NameID");
        if name_id_nodes.len() != 1 {
            return Err(Saml2Error::MissingNameId);
        }
        let name_id_node = name_id_nodes[0];
        let name_id = strict_element_text(name_id_node, "saml:NameID")?;
        if name_id.is_empty() {
            return Err(Saml2Error::MissingNameId);
        }
        let name_id_format = name_id_node.attribute("Format").map(ToOwned::to_owned);

        // <saml:SubjectConfirmation Method="...bearer"> and <saml:SubjectConfirmationData>.
        let sc = validate_subject_confirmation(
            subject,
            &self.config.sp.acs_url,
            expected_in_response_to,
            now_unix_secs,
            skew,
        )?;
        let sc_not_on_or_after = sc.not_on_or_after;
        let sc_in_response_to = sc.in_response_to;

        // An unsolicited response must not carry a (signed) SubjectConfirmationData InResponseTo
        // either: that assertion was issued for some other SP-initiated login and is being
        // replayed as IdP-initiated. The Response-level attribute alone may be unsigned.
        if expected_in_response_to.is_none()
            && self
                .config
                .security
                .reject_unsolicited_responses_with_in_response_to
            && sc_in_response_to.is_some()
        {
            return Err(Saml2Error::InvalidInResponseTo {
                expected: "none (unsolicited response)".to_owned(),
                actual: sc_in_response_to,
            });
        }

        // <saml:Conditions> (required, validates NotBefore, NotOnOrAfter, AudienceRestriction).
        let cond_not_on_or_after =
            validate_conditions(assertion, &self.config.sp.entity_id, now_unix_secs, skew)?;

        let effective_not_on_or_after = match cond_not_on_or_after {
            Some(c_noa) => sc_not_on_or_after.min(c_noa),
            None => sc_not_on_or_after,
        };

        // <saml:AuthnStatement>: exactly one direct child is the authentication evidence
        // (PHP `Response::checkOneAuthnStatement()`); its SessionNotOnOrAfter must not have passed.
        let authn_stmts = direct_children(assertion, NS_SAML, "AuthnStatement");
        let [stmt] = authn_stmts.as_slice() else {
            return Err(Saml2Error::InvalidAuthnStatementCount(authn_stmts.len()));
        };
        let session_index = stmt
            .attribute("SessionIndex")
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let session_not_on_or_after = match stmt.attribute("SessionNotOnOrAfter") {
            Some(snoa) => {
                let snoa = parse_saml_timestamp(snoa)?;
                if now_unix_secs >= snoa.saturating_add(skew) {
                    return Err(Saml2Error::SessionExpired);
                }
                Some(snoa)
            }
            None => None,
        };

        // <saml:AttributeStatement> (rejects comment-splitting inside every <saml:AttributeValue>).
        let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut friendly_attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for attr_stmt in direct_children(assertion, NS_SAML, "AttributeStatement") {
            for attr_node in direct_children(attr_stmt, NS_SAML, "Attribute") {
                let Some(attr_name) = attr_node.attribute("Name").filter(|s| !s.is_empty()) else {
                    continue;
                };
                let friendly_name = attr_node.attribute("FriendlyName").filter(|s| !s.is_empty());

                let mut values = Vec::new();
                for val_node in direct_children(attr_node, NS_SAML, "AttributeValue") {
                    let val = strict_element_text(val_node, "saml:AttributeValue")?;
                    values.push(val);
                }

                let allow_repeat = self.config.security.allow_repeat_attribute_name;
                if !allow_repeat && attributes.contains_key(attr_name) {
                    return Err(Saml2Error::DuplicateAttributeName(attr_name.to_owned()));
                }
                attributes
                    .entry(attr_name.to_owned())
                    .or_default()
                    .extend(values.iter().cloned());
                if let Some(fname) = friendly_name {
                    if !allow_repeat && friendly_attributes.contains_key(fname) {
                        return Err(Saml2Error::DuplicateAttributeName(fname.to_owned()));
                    }
                    friendly_attributes
                        .entry(fname.to_owned())
                        .or_default()
                        .extend(values);
                }
            }
        }

        let mut replay_not_on_or_after = sc.max_replay_not_on_or_after;
        if let Some(c_noa) = cond_not_on_or_after {
            replay_not_on_or_after = replay_not_on_or_after.min(c_noa);
        }
        if let Some(s_noa) = session_not_on_or_after {
            replay_not_on_or_after = replay_not_on_or_after.min(s_noa);
        }

        Ok(SamlAssertion {
            response_id,
            assertion_id,
            in_response_to: response_in_response_to.or(sc_in_response_to),
            issuer: assertion_issuer,
            name_id,
            name_id_format,
            session_index,
            session_not_on_or_after,
            attributes,
            friendly_attributes,
            not_on_or_after: effective_not_on_or_after,
            replay_cache_until: replay_not_on_or_after.saturating_add(skew),
            response_signed,
            assertion_signed,
        })
    }

    /// Builds an SP-initiated `<samlp:LogoutRequest>` and its HTTP-Redirect URL.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::logout()` / `OneLogin\Saml2\LogoutRequest`.
    pub fn build_logout_request(&self, options: &LogoutRequestOptions) -> Result<LogoutRequestResult> {
        for (label, value) in [
            ("name_id", &options.name_id),
            ("name_id_format", &options.name_id_format),
            ("name_id_name_qualifier", &options.name_id_name_qualifier),
            ("name_id_sp_name_qualifier", &options.name_id_sp_name_qualifier),
            ("session_index", &options.session_index),
            ("request_id", &options.request_id),
        ] {
            ensure_xml_chars(label, value.as_deref().unwrap_or(""))?;
        }
        let slo_url = self
            .config
            .idp
            .slo_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(Saml2Error::SingleLogoutNotSupported)?;

        let id = match options.request_id {
            Some(ref explicit) if !explicit.is_empty() => explicit.clone(),
            _ => generate_saml_id()?,
        };
        let issue_instant = match options.issue_instant_unix {
            Some(ts) => format_saml_timestamp(ts)?,
            None => format_saml_timestamp(current_unix_secs()?)?,
        };

        let (name_id_value, mut format, mut name_qual, mut sp_name_qual) = match options.name_id {
            Some(ref nid) if !nid.is_empty() => {
                let fmt = options.name_id_format.clone().or_else(|| {
                    if self.config.sp.name_id_format != NAMEID_UNSPECIFIED {
                        Some(self.config.sp.name_id_format.clone())
                    } else {
                        None
                    }
                });
                (
                    nid.as_str(),
                    fmt,
                    options.name_id_name_qualifier.clone(),
                    options.name_id_sp_name_qualifier.clone(),
                )
            }
            _ => (
                self.config.idp.entity_id.as_str(),
                Some(NAMEID_ENTITY.to_owned()),
                None,
                None,
            ),
        };

        // Per SAML 2.0 Core §8.3.6, omit qualifiers for `entity` format; omit Format for `unspecified`.
        if format.as_deref() == Some(NAMEID_ENTITY) {
            name_qual = None;
            sp_name_qual = None;
        }
        if format.as_deref() == Some(NAMEID_UNSPECIFIED) {
            format = None;
        }

        let mut nid_attrs = String::new();
        if let Some(ref sq) = sp_name_qual {
            nid_attrs.push_str(&format!(" SPNameQualifier=\"{}\"", escape_xml_attr(sq)));
        }
        if let Some(ref fmt) = format {
            nid_attrs.push_str(&format!(" Format=\"{}\"", escape_xml_attr(fmt)));
        }
        if let Some(ref nq) = name_qual {
            nid_attrs.push_str(&format!(" NameQualifier=\"{}\"", escape_xml_attr(nq)));
        }

        let session_index_xml = match options.session_index {
            Some(ref si) if !si.is_empty() => {
                format!(
                    "\n    <samlp:SessionIndex>{}</samlp:SessionIndex>",
                    escape_xml_text(si)
                )
            }
            _ => String::new(),
        };

        let xml = format!(
            concat!(
                "<samlp:LogoutRequest",
                "\n    xmlns:samlp=\"{ns_samlp}\"",
                "\n    xmlns:saml=\"{ns_saml}\"",
                "\n    ID=\"{id}\"",
                "\n    Version=\"2.0\"",
                "\n    IssueInstant=\"{issue_instant}\"",
                "\n    Destination=\"{destination}\">",
                "\n    <saml:Issuer>{sp_entity_id}</saml:Issuer>",
                "\n    <saml:NameID{nid_attrs}>{name_id}</saml:NameID>{session_index_xml}",
                "\n</samlp:LogoutRequest>"
            ),
            ns_samlp = NS_SAMLP,
            ns_saml = NS_SAML,
            id = escape_xml_attr(&id),
            issue_instant = issue_instant,
            destination = escape_xml_attr(slo_url),
            sp_entity_id = escape_xml_text(&self.config.sp.entity_id),
            nid_attrs = nid_attrs,
            name_id = escape_xml_text(name_id_value),
            session_index_xml = session_index_xml,
        );

        let (signing_key, sig_alg) = if self.config.security.logout_requests_signed {
            (
                self.config.sp.private_key.as_ref(),
                Some(self.config.security.signature_algorithm),
            )
        } else {
            (None, None)
        };

        let redirect_url = build_redirect_url(
            slo_url,
            "SAMLRequest",
            &xml,
            options.relay_state.as_deref(),
            signing_key,
            sig_alg,
        )?;

        Ok(LogoutRequestResult {
            id,
            xml,
            redirect_url,
        })
    }

    /// Builds a `<samlp:LogoutResponse>` (in response to an IdP-initiated `LogoutRequest`) and
    /// its HTTP-Redirect URL.
    ///
    /// PHP equivalent: `OneLogin\Saml2\LogoutResponse::build()`.
    pub fn build_logout_response(
        &self,
        in_response_to: &str,
        relay_state: Option<&str>,
        status_code: Option<&str>,
    ) -> Result<LogoutResponseResult> {
        let now = current_unix_secs()?;
        self.build_logout_response_at(in_response_to, relay_state, status_code, None, now)
    }

    /// Builds a `<samlp:LogoutResponse>` with explicit ID and timestamp (for deterministic tests).
    pub fn build_logout_response_at(
        &self,
        in_response_to: &str,
        relay_state: Option<&str>,
        status_code: Option<&str>,
        response_id: Option<&str>,
        issue_instant_unix: i64,
    ) -> Result<LogoutResponseResult> {
        ensure_xml_chars("in_response_to", in_response_to)?;
        ensure_xml_chars("status_code", status_code.unwrap_or(""))?;
        ensure_xml_chars("response_id", response_id.unwrap_or(""))?;
        let slo_resp_url = self
            .config
            .idp
            .slo_response_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.config
                    .idp
                    .slo_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            })
            .ok_or(Saml2Error::SingleLogoutNotSupported)?;

        let id = match response_id {
            Some(explicit) if !explicit.is_empty() => explicit.to_owned(),
            _ => generate_saml_id()?,
        };
        let issue_instant = format_saml_timestamp(issue_instant_unix)?;
        let status = status_code.unwrap_or(STATUS_SUCCESS);

        let xml = format!(
            concat!(
                "<samlp:LogoutResponse",
                "\n    xmlns:samlp=\"{ns_samlp}\"",
                "\n    xmlns:saml=\"{ns_saml}\"",
                "\n    ID=\"{id}\"",
                "\n    Version=\"2.0\"",
                "\n    IssueInstant=\"{issue_instant}\"",
                "\n    Destination=\"{destination}\"",
                "\n    InResponseTo=\"{in_response_to}\">",
                "\n    <saml:Issuer>{sp_entity_id}</saml:Issuer>",
                "\n    <samlp:Status>",
                "\n        <samlp:StatusCode Value=\"{status}\" />",
                "\n    </samlp:Status>",
                "\n</samlp:LogoutResponse>"
            ),
            ns_samlp = NS_SAMLP,
            ns_saml = NS_SAML,
            id = escape_xml_attr(&id),
            issue_instant = issue_instant,
            destination = escape_xml_attr(slo_resp_url),
            in_response_to = escape_xml_attr(in_response_to),
            sp_entity_id = escape_xml_text(&self.config.sp.entity_id),
            status = escape_xml_attr(status),
        );

        let (signing_key, sig_alg) = if self.config.security.logout_responses_signed {
            (
                self.config.sp.private_key.as_ref(),
                Some(self.config.security.signature_algorithm),
            )
        } else {
            (None, None)
        };

        let redirect_url = build_redirect_url(
            slo_resp_url,
            "SAMLResponse",
            &xml,
            relay_state,
            signing_key,
            sig_alg,
        )?;

        Ok(LogoutResponseResult {
            id,
            xml,
            redirect_url,
        })
    }

    /// Verifies and parses an incoming HTTP-Redirect `<samlp:LogoutRequest>` from `raw_query`.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::sls()` / `OneLogin\Saml2\LogoutRequest::isValid()`.
    pub fn process_logout_request_redirect(&self, raw_query: &str) -> Result<ParsedLogoutRequest> {
        let now = current_unix_secs()?;
        self.process_logout_request_redirect_at(raw_query, now)
    }

    /// Verifies and parses an incoming HTTP-Redirect `<samlp:LogoutRequest>` at `now_unix_secs`.
    pub fn process_logout_request_redirect_at(
        &self,
        raw_query: &str,
        now_unix_secs: i64,
    ) -> Result<ParsedLogoutRequest> {
        let params = parse_and_verify_redirect_query(
            raw_query,
            "SAMLRequest",
            self.config.security.want_logout_requests_signed,
            &self.config.idp.certificates,
            &self.config.security.allowed_signature_algorithms,
            self.config.security.max_payload_bytes,
            self.config.security.max_inflated_bytes,
        )?;

        let doc = parse_strict_xml(&params.xml, self.config.security.max_inflated_bytes)?;
        let root = doc.root_element();

        if root.tag_name().namespace() != Some(NS_SAMLP) || root.tag_name().name() != "LogoutRequest" {
            return Err(Saml2Error::InvalidXml(format!(
                "expected `<samlp:LogoutRequest>`, found `<{}>`",
                root.tag_name().name()
            )));
        }

        if root.attribute("Version") != Some("2.0") {
            return Err(Saml2Error::InvalidXml(
                "LogoutRequest `Version` must be `2.0`".to_owned(),
            ));
        }

        let id = root
            .attribute("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Saml2Error::InvalidXml("LogoutRequest is missing non-empty `ID`".to_owned()))?
            .to_owned();

        let skew = i64::try_from(self.config.security.clock_skew.as_secs()).unwrap_or(600);
        if let Some(noa_raw) = root.attribute("NotOnOrAfter") {
            let noa = parse_saml_timestamp(noa_raw)?;
            if now_unix_secs >= noa.saturating_add(skew) {
                return Err(Saml2Error::AssertionExpired);
            }
        }

        self.validate_logout_destination(root, params.verified_algorithm.is_some())?;

        let issuers = direct_children(root, NS_SAML, "Issuer");
        if issuers.len() != 1 {
            return Err(Saml2Error::InvalidXml(
                "LogoutRequest must contain exactly one `<saml:Issuer>`".to_owned(),
            ));
        }
        let issuer = strict_element_text(issuers[0], "saml:Issuer")?.trim().to_owned();
        if issuer != self.config.idp.entity_id {
            return Err(Saml2Error::InvalidIssuer {
                expected: self.config.idp.entity_id.clone(),
                actual: issuer,
            });
        }

        if !direct_children(root, NS_SAML, "EncryptedID").is_empty() {
            return Err(Saml2Error::EncryptedNameIdUnsupported);
        }

        let name_ids = direct_children(root, NS_SAML, "NameID");
        if name_ids.len() != 1 {
            return Err(Saml2Error::MissingNameId);
        }
        let name_id = strict_element_text(name_ids[0], "saml:NameID")?;
        if name_id.is_empty() {
            return Err(Saml2Error::MissingNameId);
        }
        let name_id_format = name_ids[0].attribute("Format").map(ToOwned::to_owned);

        let mut session_indexes = Vec::new();
        for si in direct_children(root, NS_SAMLP, "SessionIndex") {
            let text = strict_element_text(si, "samlp:SessionIndex")?;
            if !text.is_empty() {
                session_indexes.push(text);
            }
        }

        Ok(ParsedLogoutRequest {
            id,
            issuer,
            name_id,
            name_id_format,
            session_indexes,
            relay_state: params.relay_state,
        })
    }

    /// Verifies and parses an incoming HTTP-Redirect `<samlp:LogoutResponse>` from `raw_query`.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::sls()` / `OneLogin\Saml2\LogoutResponse::isValid()`.
    pub fn process_logout_response_redirect(
        &self,
        raw_query: &str,
        expected_in_response_to: Option<&str>,
    ) -> Result<ParsedLogoutResponse> {
        let params = parse_and_verify_redirect_query(
            raw_query,
            "SAMLResponse",
            self.config.security.want_logout_responses_signed,
            &self.config.idp.certificates,
            &self.config.security.allowed_signature_algorithms,
            self.config.security.max_payload_bytes,
            self.config.security.max_inflated_bytes,
        )?;

        let doc = parse_strict_xml(&params.xml, self.config.security.max_inflated_bytes)?;
        let root = doc.root_element();

        if root.tag_name().namespace() != Some(NS_SAMLP) || root.tag_name().name() != "LogoutResponse" {
            return Err(Saml2Error::InvalidXml(format!(
                "expected `<samlp:LogoutResponse>`, found `<{}>`",
                root.tag_name().name()
            )));
        }

        if root.attribute("Version") != Some("2.0") {
            return Err(Saml2Error::InvalidXml(
                "LogoutResponse `Version` must be `2.0`".to_owned(),
            ));
        }

        let id = root
            .attribute("ID")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Saml2Error::InvalidXml("LogoutResponse is missing non-empty `ID`".to_owned()))?
            .to_owned();

        let in_response_to = root.attribute("InResponseTo").map(ToOwned::to_owned);
        if let Some(expected) = expected_in_response_to
            && in_response_to.as_deref() != Some(expected)
        {
            return Err(Saml2Error::InvalidInResponseTo {
                expected: expected.to_owned(),
                actual: in_response_to,
            });
        }

        self.validate_logout_destination(root, params.verified_algorithm.is_some())?;

        let issuers = direct_children(root, NS_SAML, "Issuer");
        if issuers.len() != 1 {
            return Err(Saml2Error::InvalidXml(
                "LogoutResponse must contain exactly one `<saml:Issuer>`".to_owned(),
            ));
        }
        let issuer = strict_element_text(issuers[0], "saml:Issuer")?.trim().to_owned();
        if issuer != self.config.idp.entity_id {
            return Err(Saml2Error::InvalidIssuer {
                expected: self.config.idp.entity_id.clone(),
                actual: issuer,
            });
        }

        validate_response_status(root)?;

        Ok(ParsedLogoutResponse {
            id,
            in_response_to,
            issuer,
            status_code: STATUS_SUCCESS.to_owned(),
            relay_state: params.relay_state,
        })
    }
}

impl Saml2Client {
    /// Checks a logout message's `Destination` against the SP SLS URL.
    ///
    /// A signed HTTP-Redirect message is bound to its receiving endpoint (SAML 2.0 Bindings
    /// §3.4.5.2): it requires a configured `sp.sls_url` and a `Destination` equal to it. An unsigned
    /// message (accepted only when signatures are not required) is checked when both are present.
    fn validate_logout_destination(&self, root: Node<'_, '_>, signed: bool) -> Result<()> {
        let destination = root.attribute("Destination");
        let sls_url = self.config.sp.sls_url.as_deref().filter(|s| !s.trim().is_empty());
        match (sls_url, destination) {
            (Some(expected), Some(actual)) if actual != expected => Err(Saml2Error::InvalidDestination {
                expected: expected.to_owned(),
                actual: actual.to_owned(),
            }),
            (Some(expected), None) if signed => Err(Saml2Error::InvalidDestination {
                expected: expected.to_owned(),
                actual: String::new(),
            }),
            (None, _) if signed => Err(Saml2Error::Configuration(
                "SP `sls_url` must be configured to accept signed logout messages".to_owned(),
            )),
            _ => Ok(()),
        }
    }
}

fn render_requested_authn_context(policy: &RequestedAuthnContext) -> String {
    match policy {
        RequestedAuthnContext::Disabled => String::new(),
        RequestedAuthnContext::Default => format!(
            concat!(
                "\n    <samlp:RequestedAuthnContext Comparison=\"exact\">\n",
                "        <saml:AuthnContextClassRef>{ac}</saml:AuthnContextClassRef>\n",
                "    </samlp:RequestedAuthnContext>"
            ),
            ac = AC_PASSWORD_PROTECTED
        ),
        RequestedAuthnContext::Exact(contexts) => {
            if contexts.is_empty() {
                return String::new();
            }
            let mut out = String::from("\n    <samlp:RequestedAuthnContext Comparison=\"exact\">");
            for ctx in contexts {
                out.push_str(&format!(
                    "\n        <saml:AuthnContextClassRef>{}</saml:AuthnContextClassRef>",
                    escape_xml_text(ctx)
                ));
            }
            out.push_str("\n    </samlp:RequestedAuthnContext>");
            out
        }
        RequestedAuthnContext::Custom { comparison, contexts } => {
            if contexts.is_empty() {
                return String::new();
            }
            let mut out = format!(
                "\n    <samlp:RequestedAuthnContext Comparison=\"{}\">",
                escape_xml_attr(comparison)
            );
            for ctx in contexts {
                out.push_str(&format!(
                    "\n        <saml:AuthnContextClassRef>{}</saml:AuthnContextClassRef>",
                    escape_xml_text(ctx)
                ));
            }
            out.push_str("\n    </samlp:RequestedAuthnContext>");
            out
        }
    }
}

fn validate_response_status(response: Node<'_, '_>) -> Result<()> {
    let statuses = direct_children(response, NS_SAMLP, "Status");
    if statuses.len() != 1 {
        return Err(Saml2Error::InvalidXml(
            "expected exactly one direct `<samlp:Status>`".to_owned(),
        ));
    }
    let status = statuses[0];
    let codes = direct_children(status, NS_SAMLP, "StatusCode");
    if codes.len() != 1 {
        return Err(Saml2Error::InvalidXml(
            "expected exactly one `<samlp:StatusCode>` inside `<samlp:Status>`".to_owned(),
        ));
    }
    let value = codes[0]
        .attribute("Value")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Saml2Error::InvalidXml("`<samlp:StatusCode>` is missing `Value` attribute".to_owned())
        })?;

    // A top-level Success must not carry a non-Success second-level status.
    if value == STATUS_SUCCESS {
        for nested in codes[0].descendants().skip(1).filter(Node::is_element) {
            let is_status_code =
                nested.tag_name().namespace() == Some(NS_SAMLP) && nested.tag_name().name() == "StatusCode";
            let nested_value = nested.attribute("Value").unwrap_or("");
            if !is_status_code || nested_value != STATUS_SUCCESS {
                return Err(Saml2Error::StatusNotSuccess {
                    status_code: if is_status_code {
                        nested_value.to_owned()
                    } else {
                        value.to_owned()
                    },
                    status_message: None,
                });
            }
        }
    }

    if value != STATUS_SUCCESS {
        let msg = direct_children(status, NS_SAMLP, "StatusMessage")
            .first()
            .and_then(|n| strict_element_text(*n, "samlp:StatusMessage").ok());
        return Err(Saml2Error::StatusNotSuccess {
            status_code: value.to_owned(),
            status_message: msg,
        });
    }
    Ok(())
}

struct SubjectConfirmationMatch {
    /// `NotOnOrAfter` of the selected valid bearer confirmation.
    not_on_or_after: i64,
    /// Latest `NotOnOrAfter` across every bearer confirmation targeting this SP's ACS URL,
    /// ensuring the replay cache covers any later confirmation that could still be accepted after
    /// the selected one expires.
    max_replay_not_on_or_after: i64,
    in_response_to: Option<String>,
}

fn validate_subject_confirmation(
    subject: Node<'_, '_>,
    expected_acs_url: &str,
    expected_in_response_to: Option<&str>,
    now_unix_secs: i64,
    skew: i64,
) -> Result<SubjectConfirmationMatch> {
    let confirmations = direct_children(subject, NS_SAML, "SubjectConfirmation");
    let mut last_error: Option<Saml2Error> = None;
    let mut selected: Option<(i64, Option<String>)> = None;
    let mut max_replay_noa: Option<i64> = None;

    for sc in confirmations {
        if sc.attribute("Method") != Some(CM_BEARER) {
            continue;
        }
        let data_nodes = direct_children(sc, NS_SAML, "SubjectConfirmationData");
        if data_nodes.len() != 1 {
            if selected.is_none() {
                last_error = Some(Saml2Error::InvalidSubjectConfirmation(
                    "bearer SubjectConfirmation must have exactly one `<saml:SubjectConfirmationData>`"
                        .to_owned(),
                ));
            }
            continue;
        }
        let data = data_nodes[0];

        let recipient = match data.attribute("Recipient") {
            Some(r) if r == expected_acs_url => r,
            Some(r) => {
                if selected.is_none() {
                    last_error = Some(Saml2Error::InvalidSubjectConfirmation(format!(
                        "Recipient mismatch: expected `{expected_acs_url}`, got `{r}`"
                    )));
                }
                continue;
            }
            None => {
                if selected.is_none() {
                    last_error = Some(Saml2Error::InvalidSubjectConfirmation(
                        "SubjectConfirmationData is missing `Recipient`".to_owned(),
                    ));
                }
                continue;
            }
        };
        let _ = recipient;

        let noa_raw = match data.attribute("NotOnOrAfter") {
            Some(v) => v,
            None => {
                if selected.is_none() {
                    last_error = Some(Saml2Error::InvalidSubjectConfirmation(
                        "SubjectConfirmationData is missing `NotOnOrAfter`".to_owned(),
                    ));
                }
                continue;
            }
        };
        let noa = match parse_saml_timestamp(noa_raw) {
            Ok(noa) => noa,
            Err(err) if selected.is_none() => return Err(err),
            Err(_) => continue,
        };
        // Track the latest parseable `NotOnOrAfter` across every bearer confirmation for our ACS,
        // including confirmations whose `NotBefore` is in the future or whose `InResponseTo` differs,
        // so `replay_cache_until` covers every interval in which this assertion could be accepted.
        max_replay_noa = Some(max_replay_noa.map_or(noa, |prev| prev.max(noa)));

        if selected.is_some() {
            continue;
        }

        if now_unix_secs >= noa.saturating_add(skew) {
            last_error = Some(Saml2Error::AssertionExpired);
            continue;
        }

        if let Some(nb_raw) = data.attribute("NotBefore") {
            let nb = parse_saml_timestamp(nb_raw)?;
            if nb > now_unix_secs.saturating_add(skew) {
                last_error = Some(Saml2Error::AssertionNotYetValid);
                continue;
            }
        }

        let sc_irt = data.attribute("InResponseTo").map(ToOwned::to_owned);
        if let Some(expected_irt) = expected_in_response_to
            && sc_irt.as_deref() != Some(expected_irt)
        {
            last_error = Some(Saml2Error::InvalidInResponseTo {
                expected: expected_irt.to_owned(),
                actual: sc_irt,
            });
            continue;
        }

        selected = Some((noa, sc_irt));
    }

    if let Some((not_on_or_after, in_response_to)) = selected {
        return Ok(SubjectConfirmationMatch {
            not_on_or_after,
            max_replay_not_on_or_after: max_replay_noa.unwrap_or(not_on_or_after),
            in_response_to,
        });
    }

    Err(last_error.unwrap_or_else(|| {
        Saml2Error::InvalidSubjectConfirmation(
            "no valid bearer `<saml:SubjectConfirmation>` found".to_owned(),
        )
    }))
}

fn validate_conditions(
    assertion: Node<'_, '_>,
    sp_entity_id: &str,
    now_unix_secs: i64,
    skew: i64,
) -> Result<Option<i64>> {
    let conditions_nodes = direct_children(assertion, NS_SAML, "Conditions");
    if conditions_nodes.len() != 1 {
        return Err(Saml2Error::InvalidXml(
            "SAML Assertion must contain exactly one direct `<saml:Conditions>`".to_owned(),
        ));
    }
    let conditions = conditions_nodes[0];

    for attr in conditions.attributes() {
        let valid = attr.namespace().is_none() && matches!(attr.name(), "NotBefore" | "NotOnOrAfter");
        if !valid {
            return Err(Saml2Error::UnsupportedCondition(
                "`<saml:Conditions>` accepts only `NotBefore` and `NotOnOrAfter` attributes".to_owned(),
            ));
        }
    }

    if let Some(nb_raw) = conditions.attribute("NotBefore") {
        let nb = parse_saml_timestamp(nb_raw)?;
        if nb > now_unix_secs.saturating_add(skew) {
            return Err(Saml2Error::AssertionNotYetValid);
        }
    }

    let cond_noa = match conditions.attribute("NotOnOrAfter") {
        Some(noa_raw) => {
            let noa = parse_saml_timestamp(noa_raw)?;
            if now_unix_secs >= noa.saturating_add(skew) {
                return Err(Saml2Error::AssertionExpired);
            }
            Some(noa)
        }
        None => None,
    };

    // SAML 2.0 Core §2.5.1.1: a condition the relying party cannot evaluate makes the assertion
    // invalid. Inspect every child; only the standard, evaluable conditions are accepted.
    let mut audience_restrictions = 0usize;
    let mut one_time_use = 0usize;
    let mut proxy_restrictions = 0usize;
    for child in conditions.children() {
        match child.node_type() {
            roxmltree::NodeType::Element => {}
            roxmltree::NodeType::Text => {
                if child.text().is_some_and(|t| !is_xml_whitespace_only(t)) {
                    return Err(Saml2Error::UnsupportedCondition(
                        "`<saml:Conditions>` must not contain character data".to_owned(),
                    ));
                }
                continue;
            }
            _ => continue,
        }
        let (namespace, name) = (child.tag_name().namespace(), child.tag_name().name());
        if namespace != Some(NS_SAML) {
            return Err(Saml2Error::UnsupportedCondition(format!(
                "unknown condition element `{name}`"
            )));
        }
        match name {
            "AudienceRestriction" => {
                // Per SAML 2.0 Core §2.5.1.4, every <AudienceRestriction> must be structurally
                // valid (no foreign children, attributes, or stray text) and include our SP entity ID.
                audience_restrictions += 1;
                validate_audience_restriction(child, sp_entity_id)?;
            }
            "OneTimeUse" => {
                // §2.5.1.5: at most one, empty. The SP consumes assertions once (the replay cache
                // enforces it) and never caches them for reuse, so the condition is satisfied.
                one_time_use += 1;
                if one_time_use > 1 || child.has_children() || child.attributes().next().is_some() {
                    return Err(Saml2Error::UnsupportedCondition(
                        "`<saml:OneTimeUse>` must appear at most once and be empty".to_owned(),
                    ));
                }
            }
            "ProxyRestriction" => {
                // §2.5.1.6: at most one; it limits assertions the relying party issues on the
                // basis of this one. This SP never issues assertions, so only the shape is checked.
                proxy_restrictions += 1;
                if proxy_restrictions > 1 {
                    return Err(Saml2Error::UnsupportedCondition(
                        "`<saml:ProxyRestriction>` must appear at most once".to_owned(),
                    ));
                }
                validate_proxy_restriction(child)?;
            }
            other => {
                // Includes `<saml:Condition xsi:type="...">` extensions, which this SP can't evaluate.
                return Err(Saml2Error::UnsupportedCondition(format!(
                    "unknown condition element `saml:{other}`"
                )));
            }
        }
    }

    if audience_restrictions == 0 {
        return Err(Saml2Error::InvalidAudience {
            expected: sp_entity_id.to_owned(),
        });
    }

    Ok(cond_noa)
}

/// Validates a `<saml:AudienceRestriction>`: no attributes (such as `xsi:type`), no stray
/// character data, only `<saml:Audience>` children (each without attributes), and at least one
/// audience matching `sp_entity_id`.
fn validate_audience_restriction(node: Node<'_, '_>, sp_entity_id: &str) -> Result<()> {
    if node.attributes().next().is_some() {
        return Err(Saml2Error::UnsupportedCondition(
            "`<saml:AudienceRestriction>` must not carry attributes".to_owned(),
        ));
    }
    let mut matched = false;
    for child in node.children() {
        match child.node_type() {
            roxmltree::NodeType::Element => {
                if child.tag_name().namespace() != Some(NS_SAML)
                    || child.tag_name().name() != "Audience"
                    || child.attributes().next().is_some()
                {
                    return Err(Saml2Error::UnsupportedCondition(
                        "`<saml:AudienceRestriction>` may only contain `<saml:Audience>`".to_owned(),
                    ));
                }
                let aud_text = strict_element_text(child, "saml:Audience")?;
                if aud_text.trim() == sp_entity_id {
                    matched = true;
                }
            }
            roxmltree::NodeType::Text if child.text().is_some_and(|t| !is_xml_whitespace_only(t)) => {
                return Err(Saml2Error::UnsupportedCondition(
                    "`<saml:AudienceRestriction>` must not contain character data".to_owned(),
                ));
            }
            _ => {}
        }
    }
    if !matched {
        return Err(Saml2Error::InvalidAudience {
            expected: sp_entity_id.to_owned(),
        });
    }
    Ok(())
}

/// Checks the shape of a `<saml:ProxyRestriction>`: an optional non-negative integer `Count`, no
/// stray character data, and only `<saml:Audience>` children (without attributes).
fn validate_proxy_restriction(node: Node<'_, '_>) -> Result<()> {
    for attr in node.attributes() {
        let valid = attr.namespace().is_none()
            && attr.name() == "Count"
            && !attr.value().is_empty()
            && attr.value().bytes().all(|b| b.is_ascii_digit());
        if !valid {
            return Err(Saml2Error::UnsupportedCondition(
                "`<saml:ProxyRestriction>` accepts only a non-negative integer `Count`".to_owned(),
            ));
        }
    }
    for child in node.children() {
        match child.node_type() {
            roxmltree::NodeType::Element => {
                if child.tag_name().namespace() != Some(NS_SAML)
                    || child.tag_name().name() != "Audience"
                    || child.attributes().next().is_some()
                {
                    return Err(Saml2Error::UnsupportedCondition(
                        "`<saml:ProxyRestriction>` may only contain `<saml:Audience>`".to_owned(),
                    ));
                }
                strict_element_text(child, "saml:Audience")?;
            }
            roxmltree::NodeType::Text if child.text().is_some_and(|t| !is_xml_whitespace_only(t)) => {
                return Err(Saml2Error::UnsupportedCondition(
                    "`<saml:ProxyRestriction>` must not contain character data".to_owned(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Returns `true` when every character in `text` is one of the four XML 1.0 §2.3 whitespace
/// characters (`#x20`, `#x9`, `#xD`, `#xA`). Unicode spaces such as `U+00A0` are character data
/// in XML and return `false`.
fn is_xml_whitespace_only(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}
