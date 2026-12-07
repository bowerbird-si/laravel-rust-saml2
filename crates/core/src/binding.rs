//! SAML 2.0 HTTP-Redirect and HTTP-POST bindings, bounded DEFLATE inflation, RelayState
//! validation, SAML timestamps, and CSPRNG ID generation.

use std::io::{Cursor, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use ring::rand::{SecureRandom, SystemRandom};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

use crate::crypto::{SignatureAlgorithm, SigningKey, X509Certificate};
use crate::error::{Result, Saml2Error};

/// RFC 3986 unreserved set (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), matching PHP `rawurlencode`.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Maximum permitted byte length of a `RelayState` value.
pub const MAX_RELAY_STATE_BYTES: usize = 2048;

/// Maximum raw (still percent-encoded) byte length of an HTTP-Redirect `SigAlg` parameter.
pub const MAX_REDIRECT_SIG_ALG_BYTES: usize = 256;

/// Maximum raw (still percent-encoded) byte length of an HTTP-Redirect `Signature` parameter.
///
/// An 8192-bit RSA signature is 1024 bytes, 1368 Base64 characters, and at most three times that
/// once every character is percent-encoded.
pub const MAX_REDIRECT_SIGNATURE_BYTES: usize = 4200;

/// Percent-encoding can triple a value's length on the wire.
const PERCENT_ENCODING_FACTOR: usize = 3;

/// Room for parameter names, separators and a few unrelated application parameters.
const REDIRECT_QUERY_OVERHEAD_BYTES: usize = 2048;

/// The longest raw HTTP-Redirect query string accepted for a given decoded payload limit.
#[must_use]
pub fn max_redirect_query_bytes(max_b64_bytes: usize) -> usize {
    max_b64_bytes
        .saturating_add(MAX_RELAY_STATE_BYTES)
        .saturating_mul(PERCENT_ENCODING_FACTOR)
        .saturating_add(MAX_REDIRECT_SIG_ALG_BYTES)
        .saturating_add(MAX_REDIRECT_SIGNATURE_BYTES)
        .saturating_add(REDIRECT_QUERY_OVERHEAD_BYTES)
}

/// Payload for submitting a SAML 2.0 message via the HTTP-POST binding (`<form method="POST">`).
///
/// `Debug` is redacted: it shows the field name and sizes, never the target URL, encoded message,
/// or `RelayState`.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpPostBinding {
    /// Target IdP or SP endpoint URL (`form action`).
    pub action_url: String,
    /// Form field name (`"SAMLRequest"` or `"SAMLResponse"`).
    pub field_name: String,
    /// Standard Base64-encoded XML message (not deflated for HTTP-POST).
    pub saml_message: String,
    /// Optional `RelayState` form field value.
    pub relay_state: Option<String>,
}

/// Parsed parameters extracted from an incoming HTTP-Redirect raw query string.
///
/// `Debug` is redacted: it shows sizes and the verified algorithm, never the decoded XML or the
/// `RelayState`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectBindingParams {
    /// Decoded and inflated SAML XML message.
    pub xml: String,
    /// Optional percent-decoded `RelayState` value.
    pub relay_state: Option<String>,
    /// Verified signature algorithm if a `Signature` parameter was present and verified.
    pub verified_algorithm: Option<SignatureAlgorithm>,
}

impl std::fmt::Debug for HttpPostBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPostBinding")
            .field("action_url_len", &self.action_url.len())
            .field("field_name", &self.field_name)
            .field("saml_message_len", &self.saml_message.len())
            .field("has_relay_state", &self.relay_state.is_some())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RedirectBindingParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectBindingParams")
            .field("xml_len", &self.xml.len())
            .field("has_relay_state", &self.relay_state.is_some())
            .field("verified_algorithm", &self.verified_algorithm)
            .finish_non_exhaustive()
    }
}

/// Percent-encodes `input` per RFC 3986 §2.3 with uppercase hex digits (matching PHP `rawurlencode`).
#[must_use]
pub fn rfc3986_encode(input: &str) -> String {
    utf8_percent_encode(input, RFC3986_ENCODE_SET).to_string()
}

/// Generates a cryptographically random SAML 2.0 XML NCName identifier (`_<40 lowercase hex chars>`).
///
/// Always begins with `_` so it is a valid XML `ID` / `NCName`.
pub fn generate_saml_id() -> Result<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 20];
    rng.fill(&mut bytes)
        .map_err(|_| Saml2Error::SigningFailed("CSPRNG failed to generate SAML ID".to_owned()))?;
    let mut out = String::with_capacity(41);
    out.push('_');
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Formats a Unix timestamp (seconds) as a SAML 2.0 UTC ISO-8601 string (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// PHP equivalent: `OneLogin\Saml2\Utils::parseTime2SAML()`.
pub fn format_saml_timestamp(unix_secs: i64) -> Result<String> {
    let dt = OffsetDateTime::from_unix_timestamp(unix_secs)
        .map_err(|err| Saml2Error::InvalidTimestamp(err.to_string()))?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// Parses a SAML 2.0 ISO-8601 UTC timestamp into Unix seconds.
///
/// PHP equivalent: `OneLogin\Saml2\Utils::parseSAML2Time()`.
pub fn parse_saml_timestamp(raw: &str) -> Result<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Saml2Error::InvalidTimestamp("empty timestamp".to_owned()));
    }
    let dt = OffsetDateTime::parse(trimmed, &Rfc3339)
        .map_err(|err| Saml2Error::InvalidTimestamp(format!("`{trimmed}`: {err}")))?;
    if !dt.offset().is_utc() {
        return Err(Saml2Error::InvalidTimestamp(format!(
            "SAML timestamp `{trimmed}` must be in UTC (`Z` or `+00:00`)"
        )));
    }
    Ok(dt.unix_timestamp())
}

/// Returns the current wall-clock Unix timestamp in seconds.
pub fn current_unix_secs() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Saml2Error::InvalidTimestamp("system clock is before UNIX epoch".to_owned()))?;
    i64::try_from(dur.as_secs())
        .map_err(|_| Saml2Error::InvalidTimestamp("system clock timestamp overflow".to_owned()))
}

/// Encodes XML for SAML 2.0 HTTP-Redirect binding: raw DEFLATE (RFC 1951) followed by Base64.
///
/// PHP equivalent: `base64_encode(gzdeflate($xml))` in `OneLogin\Saml2\AuthnRequest::getRequest()`.
pub fn encode_redirect_payload(xml: &str) -> Result<String> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|err| Saml2Error::Decompression(err.to_string()))?;
    let deflated = encoder
        .finish()
        .map_err(|err| Saml2Error::Decompression(err.to_string()))?;
    Ok(BASE64_STANDARD.encode(deflated))
}

/// Decodes a SAML 2.0 HTTP-Redirect payload (Base64 + bounded raw DEFLATE inflation).
///
/// Enforces both `max_b64_bytes` before Base64 decoding and `max_inflated_bytes` via streaming
/// `Read::take` to prevent zip-bomb memory exhaustion.
pub fn decode_redirect_payload(
    encoded_b64: &str,
    max_b64_bytes: usize,
    max_inflated_bytes: usize,
) -> Result<String> {
    if encoded_b64.len() > max_b64_bytes {
        return Err(Saml2Error::PayloadTooLarge {
            limit: max_b64_bytes,
            actual: encoded_b64.len(),
        });
    }

    let compact: String = encoded_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let compressed = BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| Saml2Error::Base64Decode(err.to_string()))?;

    let mut decoder = DeflateDecoder::new(Cursor::new(compressed));
    let mut inflated = Vec::new();
    let cap = u64::try_from(max_inflated_bytes).unwrap_or(u64::MAX);
    let mut bounded = (&mut decoder).take(cap.saturating_add(1));
    bounded
        .read_to_end(&mut inflated)
        .map_err(|err| Saml2Error::Decompression(err.to_string()))?;

    if inflated.len() > max_inflated_bytes {
        return Err(Saml2Error::DecompressionLimitExceeded {
            limit: max_inflated_bytes,
        });
    }

    String::from_utf8(inflated)
        .map_err(|err| Saml2Error::InvalidXml(format!("inflated SAML payload is not UTF-8: {err}")))
}

/// Builds a SAML 2.0 HTTP-Redirect URL with optional detached query-string signature per
/// SAML 2.0 Bindings §3.4.4.1.
///
/// When `signing_key` and `sig_alg` are provided, signs the exact byte sequence:
/// `{param_name}={urlenc(payload)}[&RelayState={urlenc(relay_state)}]&SigAlg={urlenc(sig_alg_uri)}`.
pub fn build_redirect_url(
    target_url: &str,
    param_name: &str,
    xml: &str,
    relay_state: Option<&str>,
    signing_key: Option<&SigningKey>,
    sig_alg: Option<SignatureAlgorithm>,
) -> Result<String> {
    let encoded_payload = rfc3986_encode(&encode_redirect_payload(xml)?);
    let mut query = format!("{param_name}={encoded_payload}");

    if let Some(rs) = relay_state
        && !rs.is_empty()
    {
        query.push_str("&RelayState=");
        query.push_str(&rfc3986_encode(rs));
    }

    if let Some(key) = signing_key {
        let alg = sig_alg.unwrap_or_else(|| key.default_algorithm());
        query.push_str("&SigAlg=");
        query.push_str(&rfc3986_encode(alg.uri()));
        let sig_bytes = key.sign(alg, query.as_bytes())?;
        let sig_b64 = BASE64_STANDARD.encode(&sig_bytes);
        query.push_str("&Signature=");
        query.push_str(&rfc3986_encode(&sig_b64));
    }

    let separator = if target_url.contains('?') { '&' } else { '?' };
    Ok(format!("{target_url}{separator}{query}"))
}

/// Parses and optionally cryptographically verifies an incoming HTTP-Redirect raw query string
/// per SAML 2.0 Bindings §3.4.4.1.
///
/// Operates directly on the raw query string (e.g. from the HTTP request URI without re-encoding)
/// so lowercase percent-encoding emitted by IdPs such as ADFS verifies identically.
///
/// - Rejects duplicate query parameters (`SAMLRequest`, `SAMLResponse`, `RelayState`, `SigAlg`,
///   `Signature`), a query carrying both `SAMLRequest` and `SAMLResponse`, and binding parameter
///   names that are percent-encoded (`SAML%52equest`) so a decoded view can't disagree.
/// - Bounds the raw query ([`max_redirect_query_bytes`]) and every binding parameter (`max_b64_bytes`
///   for the message, [`MAX_RELAY_STATE_BYTES`], [`MAX_REDIRECT_SIG_ALG_BYTES`],
///   [`MAX_REDIRECT_SIGNATURE_BYTES`]) before any Base64 decoding, signed-query allocation or
///   signature verification; DEFLATE inflation is separately capped at `max_inflated_bytes`.
/// - When `require_signature` is `true`, rejects unsigned queries with [`Saml2Error::SignatureMissing`].
/// - Whenever `Signature` (or `SigAlg`) is present, verifies it against `idp_certs` and
///   `allowed_algorithms` (even if `require_signature` is `false`).
#[allow(clippy::too_many_arguments)]
pub fn parse_and_verify_redirect_query(
    raw_query: &str,
    param_name: &str,
    require_signature: bool,
    idp_certs: &[X509Certificate],
    allowed_algorithms: &[SignatureAlgorithm],
    max_b64_bytes: usize,
    max_inflated_bytes: usize,
) -> Result<RedirectBindingParams> {
    let max_query = max_redirect_query_bytes(max_b64_bytes);
    if raw_query.len() > max_query {
        return Err(Saml2Error::PayloadTooLarge {
            limit: max_query,
            actual: raw_query.len(),
        });
    }
    let stripped = raw_query.strip_prefix('?').unwrap_or(raw_query);

    let mut raw_payload: Option<&str> = None;
    let mut raw_relay_state: Option<&str> = None;
    let mut raw_sig_alg: Option<&str> = None;
    let mut raw_signature: Option<&str> = None;

    // The other SAML message parameter: a query carrying both is ambiguous and rejected.
    let other_message_param = if param_name == "SAMLRequest" {
        "SAMLResponse"
    } else {
        "SAMLRequest"
    };

    for pair in stripped.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };

        // A framework's decoded view of the query (`SAML%52equest`, `Sig+Alg`…) must never see a
        // binding parameter this raw parser skipped: reject non-canonically encoded binding keys.
        let decoded_key = percent_decode_str(&key.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned();
        let is_binding_key = [
            param_name,
            other_message_param,
            "RelayState",
            "SigAlg",
            "Signature",
        ]
        .contains(&decoded_key.as_str());
        if is_binding_key && decoded_key != key {
            return Err(Saml2Error::InvalidBinding(format!(
                "percent-encoded query parameter name `{decoded_key}`"
            )));
        }

        let raw_limit = if key == param_name || key == other_message_param {
            max_b64_bytes.saturating_mul(PERCENT_ENCODING_FACTOR)
        } else if key == "RelayState" {
            MAX_RELAY_STATE_BYTES.saturating_mul(PERCENT_ENCODING_FACTOR)
        } else if key == "SigAlg" {
            MAX_REDIRECT_SIG_ALG_BYTES
        } else if key == "Signature" {
            MAX_REDIRECT_SIGNATURE_BYTES
        } else {
            usize::MAX
        };
        if value.len() > raw_limit {
            return Err(Saml2Error::InvalidBinding(format!(
                "query parameter `{key}` exceeds {raw_limit} bytes"
            )));
        }

        if key == param_name {
            if raw_payload.replace(value).is_some() {
                return Err(Saml2Error::InvalidBinding(format!(
                    "duplicate query parameter `{param_name}`"
                )));
            }
        } else if key == other_message_param {
            return Err(Saml2Error::InvalidBinding(
                "query carries both `SAMLRequest` and `SAMLResponse`".to_owned(),
            ));
        } else if key == "RelayState" {
            if raw_relay_state.replace(value).is_some() {
                return Err(Saml2Error::InvalidBinding(
                    "duplicate query parameter `RelayState`".to_owned(),
                ));
            }
        } else if key == "SigAlg" {
            if raw_sig_alg.replace(value).is_some() {
                return Err(Saml2Error::InvalidBinding(
                    "duplicate query parameter `SigAlg`".to_owned(),
                ));
            }
        } else if key == "Signature" && raw_signature.replace(value).is_some() {
            return Err(Saml2Error::InvalidBinding(
                "duplicate query parameter `Signature`".to_owned(),
            ));
        }
    }

    let raw_payload = raw_payload
        .ok_or_else(|| Saml2Error::InvalidBinding(format!("missing query parameter `{param_name}`")))?;

    // Decode the bounded text parameters and enforce their decoded limits before any signature
    // work, so an oversized value fails without touching Base64, DEFLATE or the public-key code.
    let decoded_payload_b64 = percent_decode_str(raw_payload)
        .decode_utf8()
        .map_err(|err| Saml2Error::InvalidBinding(format!("invalid `{param_name}` UTF-8: {err}")))?;
    if decoded_payload_b64.len() > max_b64_bytes {
        return Err(Saml2Error::PayloadTooLarge {
            limit: max_b64_bytes,
            actual: decoded_payload_b64.len(),
        });
    }
    let relay_state = match raw_relay_state {
        Some(rs_raw) => {
            let decoded = percent_decode_str(rs_raw)
                .decode_utf8()
                .map_err(|err| Saml2Error::InvalidBinding(format!("invalid `RelayState` UTF-8: {err}")))?
                .into_owned();
            if decoded.len() > MAX_RELAY_STATE_BYTES {
                return Err(Saml2Error::InvalidBinding(format!(
                    "`RelayState` exceeds {MAX_RELAY_STATE_BYTES} bytes"
                )));
            }
            Some(decoded)
        }
        None => None,
    };

    let verified_algorithm = match (raw_sig_alg, raw_signature) {
        (Some(alg_raw), Some(sig_raw)) => {
            if idp_certs.is_empty() {
                return Err(Saml2Error::Configuration(
                    "at least one IdP X.509 certificate is required to verify HTTP-Redirect signature"
                        .to_owned(),
                ));
            }
            let alg_uri = percent_decode_str(alg_raw)
                .decode_utf8()
                .map_err(|err| Saml2Error::InvalidBinding(format!("invalid SigAlg UTF-8: {err}")))?;
            let sig_alg = SignatureAlgorithm::from_uri(&alg_uri)?;
            if !allowed_algorithms.contains(&sig_alg) {
                return Err(Saml2Error::UnsupportedAlgorithm(alg_uri.into_owned()));
            }

            let sig_b64 = percent_decode_str(sig_raw)
                .decode_utf8()
                .map_err(|err| Saml2Error::InvalidBinding(format!("invalid Signature UTF-8: {err}")))?;
            let compact_sig: String = sig_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let sig_bytes = BASE64_STANDARD
                .decode(compact_sig.as_bytes())
                .map_err(|err| Saml2Error::Base64Decode(err.to_string()))?;

            // SAML 2.0 Bindings §3.4.4.1 exact signed byte sequence using raw wire encodings.
            let mut signed_query = format!("{param_name}={raw_payload}");
            if let Some(rs_raw) = raw_relay_state {
                signed_query.push_str("&RelayState=");
                signed_query.push_str(rs_raw);
            }
            signed_query.push_str("&SigAlg=");
            signed_query.push_str(alg_raw);

            let mut verified = false;
            for cert in idp_certs {
                if cert.verify(sig_alg, signed_query.as_bytes(), &sig_bytes).is_ok() {
                    verified = true;
                    break;
                }
            }
            if !verified {
                return Err(Saml2Error::InvalidSignature);
            }
            Some(sig_alg)
        }
        (None, None) => {
            if require_signature {
                return Err(Saml2Error::SignatureMissing(
                    "HTTP-Redirect `Signature` and `SigAlg` parameters are required".to_owned(),
                ));
            }
            None
        }
        _ => {
            return Err(Saml2Error::SignatureStructure(
                "HTTP-Redirect query must include both `SigAlg` and `Signature`".to_owned(),
            ));
        }
    };

    let xml = decode_redirect_payload(&decoded_payload_b64, max_b64_bytes, max_inflated_bytes)?;

    Ok(RedirectBindingParams {
        xml,
        relay_state,
        verified_algorithm,
    })
}

/// Validates a `RelayState` redirect target to prevent header injection, non-HTTP(S) scheme
/// execution (`javascript:`, `data:`), and open redirects.
///
/// Rules:
/// - Rejects control characters, leading/trailing whitespace, backslashes (`\`), and values
///   exceeding [`MAX_RELAY_STATE_BYTES`].
/// - Relative paths starting with a single `/` (not `//`) are accepted.
/// - Absolute URLs MUST use `https://` or `http://`, MUST NOT contain userinfo (`user@host`),
///   and their origin (`scheme://host[:port]`) MUST match one of `allowed_origins`.
///   When `allowed_origins` is empty, only safe relative paths are accepted. An accepted absolute
///   URL is returned in its normalized serialization.
///
/// ```
/// use laravel_rust_saml2_core::validate_relay_state;
///
/// assert_eq!(validate_relay_state("/dashboard?tab=1", &[])?, "/dashboard?tab=1");
/// assert_eq!(
///     validate_relay_state("https://app.example.com/books", &["https://app.example.com"])?,
///     "https://app.example.com/books"
/// );
/// assert!(validate_relay_state("https://evil.example/phish", &["https://app.example.com"]).is_err());
/// assert!(validate_relay_state("//evil.example/phish", &["https://app.example.com"]).is_err());
/// assert!(validate_relay_state("javascript:alert(1)", &["https://app.example.com"]).is_err());
/// # Ok::<(), laravel_rust_saml2_core::Saml2Error>(())
/// ```
pub fn validate_relay_state(relay_state: &str, allowed_origins: &[&str]) -> Result<String> {
    if relay_state.is_empty() {
        return Err(Saml2Error::InvalidRelayState(
            "RelayState must not be empty".to_owned(),
        ));
    }
    if relay_state.len() > MAX_RELAY_STATE_BYTES {
        return Err(Saml2Error::InvalidRelayState(format!(
            "RelayState exceeds {MAX_RELAY_STATE_BYTES} bytes"
        )));
    }
    if relay_state.chars().any(char::is_control) {
        return Err(Saml2Error::InvalidRelayState(
            "RelayState must not contain control characters".to_owned(),
        ));
    }
    if relay_state.trim() != relay_state {
        return Err(Saml2Error::InvalidRelayState(
            "RelayState must not have leading or trailing whitespace".to_owned(),
        ));
    }
    if relay_state.contains('\\') {
        return Err(Saml2Error::InvalidRelayState(
            "RelayState must not contain backslashes".to_owned(),
        ));
    }

    if relay_state.starts_with('/') {
        if relay_state.starts_with("//") {
            return Err(Saml2Error::InvalidRelayState(
                "protocol-relative RelayState URLs are forbidden".to_owned(),
            ));
        }
        return Ok(relay_state.to_owned());
    }

    let parsed = Url::parse(relay_state)
        .map_err(|err| Saml2Error::InvalidRelayState(format!("invalid RelayState URL: {err}")))?;

    match parsed.scheme() {
        "https" | "http" => {}
        other => {
            return Err(Saml2Error::InvalidRelayState(format!(
                "disallowed RelayState scheme `{other}`"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Saml2Error::InvalidRelayState(
            "RelayState URL must not contain userinfo".to_owned(),
        ));
    }

    let candidate_origin = parsed.origin().ascii_serialization();
    let allowed = allowed_origins.iter().any(|allowed_raw| {
        Url::parse(allowed_raw)
            .ok()
            .is_some_and(|u| u.origin().ascii_serialization() == candidate_origin)
    });

    if !allowed {
        return Err(Saml2Error::InvalidRelayState(format!(
            "RelayState origin `{candidate_origin}` is not in the allowed origins list"
        )));
    }

    // Return the parser's serialization, not the raw input: a browser then interprets exactly the
    // URL that was checked (`https:app.example.com/x` becomes `https://app.example.com/x`).
    Ok(parsed.into())
}

/// Validates a configured or metadata-supplied SAML endpoint URL (IdP SSO/SLO, SP ACS/SLS).
///
/// The URL must be absolute and written as `scheme://host…` (no `https:/host` or backslash forms
/// that parsers repair differently), use `https` (or `http` when `allow_insecure_http` is `true`, or the
/// host is a loopback address such as `localhost`), and carry no userinfo or fragment. This keeps
/// `javascript:`/`data:` URLs out of redirect `Location` headers and form `action`s.
///
/// ```
/// use laravel_rust_saml2_core::validate_endpoint_url;
///
/// assert!(validate_endpoint_url("https://idp.example.com/sso", "sso_url", false).is_ok());
/// assert!(validate_endpoint_url("http://localhost:8000/acs", "acs_url", false).is_ok());
/// assert!(validate_endpoint_url("http://idp.example.com/sso", "sso_url", false).is_err());
/// assert!(validate_endpoint_url("javascript:alert(1)", "sso_url", true).is_err());
/// ```
pub fn validate_endpoint_url(url: &str, label: &str, allow_insecure_http: bool) -> Result<()> {
    match endpoint_url_violation(url, allow_insecure_http) {
        Some(why) => Err(Saml2Error::Configuration(format!("`{label}` {why}"))),
        None => Ok(()),
    }
}

/// Why `url` is not an acceptable endpoint URL, or `None` when it is. The reason never echoes the
/// URL itself (which may carry `user:pass@` credentials).
pub(crate) fn endpoint_url_violation(url: &str, allow_insecure_http: bool) -> Option<&'static str> {
    endpoint_url_check(url, allow_insecure_http).err()
}

fn endpoint_url_check(url: &str, allow_insecure_http: bool) -> std::result::Result<(), &'static str> {
    if url.trim() != url || url.chars().any(char::is_control) {
        return Err("must not contain whitespace padding or control characters");
    }
    let parsed = Url::parse(url).map_err(|_| "must be an absolute URL")?;
    // The WHATWG parser silently repairs `https:/host`, `https:host` and `https:\\host`; require
    // the literal `scheme://` form so the stored string means the same thing everywhere.
    let has_authority = url
        .get(..parsed.scheme().len() + 3)
        .is_some_and(|head| head.eq_ignore_ascii_case(&format!("{}://", parsed.scheme())));
    if !has_authority || url.contains('\\') {
        return Err("must start with `https://` and contain no backslashes");
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http || is_loopback_host(&parsed) => {}
        "http" => {
            return Err("must use https (http is allowed only for loopback hosts)");
        }
        _ => return Err("must use the https scheme"),
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("must have a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain userinfo");
    }
    if parsed.fragment().is_some() {
        return Err("must not contain a fragment");
    }
    Ok(())
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}
