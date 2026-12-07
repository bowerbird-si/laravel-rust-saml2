//! Regression tests for the final release-gate review: authentication evidence and session expiry,
//! fail-closed assertion conditions, the skew-inclusive replay window, signed Single Logout
//! destinations, XML-DSig reference comment handling and relative namespace URIs, redacted
//! diagnostics, early HTTP-Redirect size limits, metadata `KeyDescriptor use`, and the generic
//! signer's insertion point.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use laravel_rust_saml2_core::{
    AuthnRequestOptions, C14nMode, DigestAlgorithm, IdpConfig, MAX_REDIRECT_SIGNATURE_BYTES,
    MAX_RELAY_STATE_BYTES, Saml2Client, Saml2ClientConfig, Saml2Error, SignatureAlgorithm, SigningKey,
    SpConfig, TRANSFORM_ENVELOPED_SIGNATURE, X509Certificate, build_redirect_url, canonicalize_node,
    canonicalize_xml, encode_redirect_payload, max_redirect_query_bytes, parse_and_verify_redirect_query,
    parse_idp_metadata, parse_strict_xml_default, rfc3986_encode, sign_enveloped_xml,
    verify_enveloped_signature,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/saml2/metadata";
const SP_ACS_URL: &str = "https://sp.example.com/saml2/acs";
const SP_SLS_URL: &str = "https://sp.example.com/saml2/sls";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const IDP_SSO_URL: &str = "https://idp.example.com/sso";
const IDP_SLO_URL: &str = "https://idp.example.com/slo";
const REQ_ID: &str = "_req_gate_001";
const NOW: i64 = 1_796_640_000; // 2026-12-07T10:40:00Z
const NOT_ON_OR_AFTER: i64 = 1_796_643_000; // 2026-12-07T11:30:00Z
const SKEW: i64 = 180; // SecurityConfig::default().clock_skew
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";

// ---------------------------------------------------------------------------------------------
// Key helpers
// ---------------------------------------------------------------------------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap();
        let sig = &bytes[first..];
        out.push(0x80 | u8::try_from(sig.len()).unwrap());
        out.extend_from_slice(sig);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    der_tlv(0x30, &parts.concat())
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00];
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

/// A structurally valid (self-issued, unverified) certificate around an arbitrary SPKI.
fn cert_der_with_spki(spki: &[u8]) -> Vec<u8> {
    let sig_alg = der_seq(&[&[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]]);
    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);
    let serial = [0x02, 0x01, 0x01];
    let cn = der_seq(&[
        &[0x06, 0x03, 0x55, 0x04, 0x03],
        &der_tlv(0x0C, b"gate.example.com"),
    ]);
    let name = der_seq(&[&der_tlv(0x31, &cn)]);
    let validity = der_seq(&[&der_tlv(0x17, b"260101000000Z"), &der_tlv(0x17, b"360101000000Z")]);
    let tbs = der_seq(&[&version, &serial, &sig_alg, &name, &validity, &name, spki]);
    der_seq(&[&tbs, &sig_alg, &der_bit_string(&[0u8; 8])])
}

fn ecdsa_p256() -> (SigningKey, X509Certificate) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let asn1 = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let ec_oid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let p256_oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let spki = der_seq(&[
        &der_seq(&[&ec_oid, &p256_oid]),
        &der_bit_string(asn1.public_key().as_ref()),
    ]);
    let cert = X509Certificate::from_der(&cert_der_with_spki(&spki)).unwrap();
    (SigningKey::from_pkcs8_der(pkcs8.as_ref()).unwrap(), cert)
}

// ---------------------------------------------------------------------------------------------
// SAML helpers
// ---------------------------------------------------------------------------------------------

const AUTHN_STATEMENT: &str =
    "<saml:AuthnStatement AuthnInstant=\"2026-12-07T10:39:50Z\" SessionIndex=\"_s1\"/>";

struct Assertion<'a> {
    name_id: &'a str,
    conditions_extra: &'a str,
    authn: &'a str,
    attributes: &'a str,
}

impl Default for Assertion<'_> {
    fn default() -> Self {
        Self {
            name_id: "alice@example.com",
            conditions_extra: "",
            authn: AUTHN_STATEMENT,
            attributes: "",
        }
    }
}

impl Assertion<'_> {
    fn xml(&self) -> String {
        format!(
            concat!(
                "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a_gate\" ",
                "IssueInstant=\"2026-12-07T10:39:50Z\" Version=\"2.0\">",
                "<saml:Issuer>{idp}</saml:Issuer>",
                "<saml:Subject><saml:NameID>{name_id}</saml:NameID>",
                "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
                "<saml:SubjectConfirmationData InResponseTo=\"{req}\" NotOnOrAfter=\"2026-12-07T11:30:00Z\" Recipient=\"{acs}\"/>",
                "</saml:SubjectConfirmation></saml:Subject>",
                "<saml:Conditions NotBefore=\"2026-12-07T10:00:00Z\" NotOnOrAfter=\"2026-12-07T11:30:00Z\">",
                "<saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction>",
                "{extra}</saml:Conditions>{authn}{attributes}</saml:Assertion>"
            ),
            idp = IDP_ENTITY_ID,
            name_id = self.name_id,
            req = REQ_ID,
            acs = SP_ACS_URL,
            sp = SP_ENTITY_ID,
            extra = self.conditions_extra,
            authn = self.authn,
            attributes = self.attributes,
        )
    }
}

fn sign(xml: &str, key: &SigningKey, cert: &X509Certificate) -> String {
    sign_enveloped_xml(
        xml,
        key,
        Some(cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign")
}

/// A `<samlp:Response>` wrapping `assertion`, whose assertion carries a valid IdP signature.
fn signed_response(assertion: &Assertion<'_>, key: &SigningKey, cert: &X509Certificate) -> String {
    format!(
        concat!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_gate\" Version=\"2.0\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\" Destination=\"{acs}\" InResponseTo=\"{req}\">",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
            "{assertion}</samlp:Response>"
        ),
        acs = SP_ACS_URL,
        req = REQ_ID,
        idp = IDP_ENTITY_ID,
        assertion = sign(&assertion.xml(), key, cert),
    )
}

fn client(cert: X509Certificate, configure: impl FnOnce(&mut Saml2ClientConfig)) -> Saml2Client {
    let mut sp = SpConfig::new(SP_ENTITY_ID, SP_ACS_URL);
    sp.sls_url = Some(SP_SLS_URL.to_owned());
    let mut idp = IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert]);
    idp.slo_url = Some(IDP_SLO_URL.to_owned());
    let mut cfg = Saml2ClientConfig::new(sp, idp);
    configure(&mut cfg);
    Saml2Client::new(cfg).expect("client")
}

// ---------------------------------------------------------------------------------------------
// 1. Authentication evidence: exactly one AuthnStatement, SessionNotOnOrAfter enforced
// ---------------------------------------------------------------------------------------------

#[test]
fn acs_requires_exactly_one_authn_statement() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});

    let missing = signed_response(
        &Assertion {
            authn: "",
            ..Assertion::default()
        },
        &key,
        &cert,
    );
    assert_eq!(
        sp.process_response_xml_at(&missing, Some(REQ_ID), NOW),
        Err(Saml2Error::InvalidAuthnStatementCount(0))
    );

    let two = format!("{AUTHN_STATEMENT}{}", AUTHN_STATEMENT.replace("_s1", "_s2"));
    let duplicate = signed_response(
        &Assertion {
            authn: &two,
            ..Assertion::default()
        },
        &key,
        &cert,
    );
    assert_eq!(
        sp.process_response_xml_at(&duplicate, Some(REQ_ID), NOW),
        Err(Saml2Error::InvalidAuthnStatementCount(2))
    );

    // A nested AuthnStatement is not a direct child and is not evidence.
    let nested = format!("<saml:Advice>{AUTHN_STATEMENT}</saml:Advice>");
    let nested = signed_response(
        &Assertion {
            authn: &nested,
            ..Assertion::default()
        },
        &key,
        &cert,
    );
    assert_eq!(
        sp.process_response_xml_at(&nested, Some(REQ_ID), NOW),
        Err(Saml2Error::InvalidAuthnStatementCount(0))
    );

    let one = signed_response(&Assertion::default(), &key, &cert);
    let assertion = sp
        .process_response_xml_at(&one, Some(REQ_ID), NOW)
        .expect("one statement");
    assert_eq!(assertion.session_index.as_deref(), Some("_s1"));
}

#[test]
fn expired_session_not_on_or_after_is_rejected_with_skew() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});
    // SessionNotOnOrAfter = NOW (2026-12-07T10:40:00Z).
    let authn = "<saml:AuthnStatement AuthnInstant=\"2026-12-07T10:39:50Z\" SessionIndex=\"_s1\" \
                 SessionNotOnOrAfter=\"2026-12-07T10:40:00Z\"/>";
    let xml = signed_response(
        &Assertion {
            authn,
            ..Assertion::default()
        },
        &key,
        &cert,
    );

    let ok = sp
        .process_response_xml_at(&xml, Some(REQ_ID), NOW + SKEW - 1)
        .expect("inside the skew window");
    assert_eq!(ok.session_not_on_or_after, Some(NOW));
    assert_eq!(
        sp.process_response_xml_at(&xml, Some(REQ_ID), NOW + SKEW),
        Err(Saml2Error::SessionExpired)
    );

    // Long expired.
    let authn = "<saml:AuthnStatement AuthnInstant=\"2026-12-07T09:00:00Z\" SessionIndex=\"_s1\" \
                 SessionNotOnOrAfter=\"2026-12-07T09:30:00Z\"/>";
    let xml = signed_response(
        &Assertion {
            authn,
            ..Assertion::default()
        },
        &key,
        &cert,
    );
    assert_eq!(
        sp.process_response_xml_at(&xml, Some(REQ_ID), NOW),
        Err(Saml2Error::SessionExpired)
    );
}

// ---------------------------------------------------------------------------------------------
// 2. Conditions fail closed (SAML Core §2.5.1.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn unknown_or_malformed_conditions_are_rejected() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});
    for extra in [
        // The abstract <Condition> extension point with an xsi:type this SP can't evaluate.
        "<saml:Condition xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
         xmlns:ext=\"urn:example:ext\" xsi:type=\"ext:GeoFence\"/>",
        // A foreign-namespace custom condition.
        "<ext:DeviceBound xmlns:ext=\"urn:example:ext\"/>",
        // An unknown SAML-namespace element.
        "<saml:Bogus/>",
        // Malformed standard conditions.
        "<saml:OneTimeUse/><saml:OneTimeUse/>",
        "<saml:OneTimeUse>later</saml:OneTimeUse>",
        "<saml:ProxyRestriction Count=\"-1\"/>",
        "<saml:ProxyRestriction/><saml:ProxyRestriction/>",
        "<saml:ProxyRestriction><saml:Issuer>x</saml:Issuer></saml:ProxyRestriction>",
        // Stray character data inside <ProxyRestriction> (including XML-significant U+00A0).
        "<saml:ProxyRestriction>stray proxy text</saml:ProxyRestriction>",
        "<saml:ProxyRestriction>&#xA0;</saml:ProxyRestriction>",
        "<saml:ProxyRestriction><saml:Audience>https://other.example.com</saml:Audience>stray</saml:ProxyRestriction>",
        // Foreign element, stray text (including U+00A0), or xsi:type inside/on <AudienceRestriction>.
        "<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience><ext:Extra xmlns:ext=\"urn:example:ext\"/></saml:AudienceRestriction>",
        "<saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience>stray audience text</saml:AudienceRestriction>",
        "<saml:AudienceRestriction>&#xA0;<saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>",
        "<saml:AudienceRestriction xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:ext=\"urn:example:ext\" xsi:type=\"ext:CustomAudience\"><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>",
        // Character data inside <Conditions> (including XML-significant U+00A0).
        "stray text",
        "&#xA0;",
    ] {
        let xml = signed_response(
            &Assertion {
                conditions_extra: extra,
                ..Assertion::default()
            },
            &key,
            &cert,
        );
        let err = sp
            .process_response_xml_at(&xml, Some(REQ_ID), NOW)
            .expect_err(extra);
        assert!(
            matches!(err, Saml2Error::UnsupportedCondition(_)),
            "{extra}: {err:?}"
        );
    }
}

#[test]
fn standard_evaluable_conditions_are_accepted() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});
    for extra in [
        "<saml:OneTimeUse/>",
        "<saml:ProxyRestriction Count=\"0\"/>",
        "<saml:ProxyRestriction Count=\"2\"><saml:Audience>https://other.example.com</saml:Audience></saml:ProxyRestriction>",
        "<saml:OneTimeUse/><saml:ProxyRestriction/><saml:AudienceRestriction><saml:Audience>https://sp.example.com/saml2/metadata</saml:Audience></saml:AudienceRestriction>",
    ] {
        let xml = signed_response(
            &Assertion {
                conditions_extra: extra,
                ..Assertion::default()
            },
            &key,
            &cert,
        );
        sp.process_response_xml_at(&xml, Some(REQ_ID), NOW)
            .unwrap_or_else(|err| panic!("{extra}: {err}"));
    }
}

// ---------------------------------------------------------------------------------------------
// 3. Replay window includes the clock skew
// ---------------------------------------------------------------------------------------------

#[test]
fn replay_cache_until_matches_the_verifier_cutoff() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});
    let xml = signed_response(&Assertion::default(), &key, &cert);

    // Last accepted second: not_on_or_after + skew - 1.
    let last = NOT_ON_OR_AFTER + SKEW - 1;
    let accepted = sp
        .process_response_xml_at(&xml, Some(REQ_ID), last)
        .expect("still valid");
    assert_eq!(accepted.not_on_or_after, NOT_ON_OR_AFTER);
    assert_eq!(accepted.replay_cache_until, NOT_ON_OR_AFTER + SKEW);
    assert!(
        last < accepted.replay_cache_until,
        "an accepted assertion is inside the replay window"
    );

    for at in [accepted.replay_cache_until, accepted.replay_cache_until + 1] {
        assert_eq!(
            sp.process_response_xml_at(&xml, Some(REQ_ID), at),
            Err(Saml2Error::AssertionExpired),
            "at {at}"
        );
    }

    // A custom skew moves the window with it.
    let sp_zero = client(cert, |c| c.security.clock_skew = std::time::Duration::ZERO);
    let accepted = sp_zero
        .process_response_xml_at(&xml, Some(REQ_ID), NOT_ON_OR_AFTER - 1)
        .expect("valid");
    assert_eq!(accepted.replay_cache_until, NOT_ON_OR_AFTER);
    assert_eq!(
        sp_zero.process_response_xml_at(&xml, Some(REQ_ID), NOT_ON_OR_AFTER),
        Err(Saml2Error::AssertionExpired)
    );
}

#[test]
fn replay_cache_until_covers_multiple_bearer_confirmations() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});

    // First bearer confirmation expires at 11:00:00Z (1796641200); a second bearer confirmation
    // for the same SP remains valid until 11:20:00Z (1796642400) (and only becomes active later
    // via NotBefore). Conditions NotOnOrAfter is 11:30:00Z (1796643000).
    let first_noa: i64 = 1_796_641_200; // 2026-12-07T11:00:00Z
    let second_noa: i64 = 1_796_642_400; // 2026-12-07T11:20:00Z
    let assertion_xml = format!(
        concat!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a_multi_sc\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\" Version=\"2.0\">",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "<saml:Subject><saml:NameID>alice@example.com</saml:NameID>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
            "<saml:SubjectConfirmationData InResponseTo=\"{req}\" NotOnOrAfter=\"2026-12-07T11:00:00Z\" Recipient=\"{acs}\"/>",
            "</saml:SubjectConfirmation>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
            "<saml:SubjectConfirmationData InResponseTo=\"{req}\" NotBefore=\"2026-12-07T11:05:00Z\" NotOnOrAfter=\"2026-12-07T11:20:00Z\" Recipient=\"{acs}\"/>",
            "</saml:SubjectConfirmation>",
            "</saml:Subject>",
            "<saml:Conditions NotBefore=\"2026-12-07T10:00:00Z\" NotOnOrAfter=\"2026-12-07T11:30:00Z\">",
            "<saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction>",
            "</saml:Conditions>{authn}</saml:Assertion>"
        ),
        idp = IDP_ENTITY_ID,
        req = REQ_ID,
        acs = SP_ACS_URL,
        sp = SP_ENTITY_ID,
        authn = AUTHN_STATEMENT,
    );
    let xml = format!(
        concat!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_multi_sc\" Version=\"2.0\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\" Destination=\"{acs}\" InResponseTo=\"{req}\">",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
            "{assertion}</samlp:Response>"
        ),
        acs = SP_ACS_URL,
        req = REQ_ID,
        idp = IDP_ENTITY_ID,
        assertion = sign(&assertion_xml, &key, &cert),
    );

    let accepted = sp
        .process_response_xml_at(&xml, Some(REQ_ID), NOW)
        .expect("first confirmation valid at NOW");
    assert_eq!(accepted.not_on_or_after, first_noa);
    assert_eq!(accepted.replay_cache_until, second_noa + SKEW);

    // After the first confirmation has expired (even past skew), the second confirmation is still
    // accepted by the verifier, and remains strictly inside `replay_cache_until`.
    let during_second = first_noa + SKEW + 300;
    assert!(during_second < accepted.replay_cache_until);
    sp.process_response_xml_at(&xml, Some(REQ_ID), during_second)
        .expect("second confirmation still acceptable");
    sp.process_response_xml_at(&xml, Some(REQ_ID), second_noa + SKEW - 1)
        .expect("last valid second of second confirmation");

    // Once `replay_cache_until` is reached, no confirmation can be accepted.
    assert_eq!(
        sp.process_response_xml_at(&xml, Some(REQ_ID), accepted.replay_cache_until),
        Err(Saml2Error::AssertionExpired)
    );
}

// ---------------------------------------------------------------------------------------------
// 4. Signed HTTP-Redirect logout messages require an authenticated Destination
// ---------------------------------------------------------------------------------------------

fn logout_request_xml(destination: Option<&str>) -> String {
    let dest = destination.map_or_else(String::new, |d| format!(" Destination=\"{d}\""));
    format!(
        concat!(
            "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_lreq_idp\" Version=\"2.0\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\"{dest}>",
            "<saml:Issuer>{idp}</saml:Issuer><saml:NameID>NAMEID-MARKER</saml:NameID>",
            "<samlp:SessionIndex>SESSION-MARKER</samlp:SessionIndex></samlp:LogoutRequest>"
        ),
        dest = dest,
        idp = IDP_ENTITY_ID,
    )
}

fn logout_response_xml(destination: Option<&str>) -> String {
    let dest = destination.map_or_else(String::new, |d| format!(" Destination=\"{d}\""));
    format!(
        concat!(
            "<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_lres_idp\" Version=\"2.0\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\" InResponseTo=\"_lreq_sp\"{dest}>",
            "<saml:Issuer>{idp}</saml:Issuer><samlp:Status>",
            "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
            "</samlp:LogoutResponse>"
        ),
        dest = dest,
        idp = IDP_ENTITY_ID,
    )
}

fn redirect_query(param: &str, xml: &str, relay_state: Option<&str>, key: Option<&SigningKey>) -> String {
    let url = build_redirect_url(
        SP_SLS_URL,
        param,
        xml,
        relay_state,
        key,
        key.map(|_| SignatureAlgorithm::EcdsaSha256),
    )
    .expect("redirect URL");
    url.split_once('?').expect("query").1.to_owned()
}

#[test]
fn signed_logout_request_requires_matching_destination() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});

    let ok = redirect_query(
        "SAMLRequest",
        &logout_request_xml(Some(SP_SLS_URL)),
        None,
        Some(&key),
    );
    sp.process_logout_request_redirect_at(&ok, NOW)
        .expect("matching Destination");

    let missing = redirect_query("SAMLRequest", &logout_request_xml(None), None, Some(&key));
    assert!(matches!(
        sp.process_logout_request_redirect_at(&missing, NOW),
        Err(Saml2Error::InvalidDestination { ref actual, .. }) if actual.is_empty()
    ));

    let other = redirect_query(
        "SAMLRequest",
        &logout_request_xml(Some("https://other-sp.example.com/sls")),
        None,
        Some(&key),
    );
    assert!(matches!(
        sp.process_logout_request_redirect_at(&other, NOW),
        Err(Saml2Error::InvalidDestination { .. })
    ));

    // A signed message can't be accepted without a configured SLS URL to bind it to.
    let no_sls = client(cert.clone(), |c| c.sp.sls_url = None);
    assert!(matches!(
        no_sls.process_logout_request_redirect_at(&ok, NOW),
        Err(Saml2Error::Configuration(_))
    ));

    // Unsigned messages (only when signatures are not required) keep the lenient check.
    let lenient = client(cert, |c| c.security.want_logout_requests_signed = false);
    let unsigned = redirect_query("SAMLRequest", &logout_request_xml(None), None, None);
    lenient
        .process_logout_request_redirect_at(&unsigned, NOW)
        .expect("unsigned without Destination");
}

#[test]
fn signed_logout_response_requires_matching_destination() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |_| {});

    let ok = redirect_query(
        "SAMLResponse",
        &logout_response_xml(Some(SP_SLS_URL)),
        None,
        Some(&key),
    );
    sp.process_logout_response_redirect(&ok, Some("_lreq_sp"))
        .expect("matching Destination");

    let missing = redirect_query("SAMLResponse", &logout_response_xml(None), None, Some(&key));
    assert!(matches!(
        sp.process_logout_response_redirect(&missing, Some("_lreq_sp")),
        Err(Saml2Error::InvalidDestination { ref actual, .. }) if actual.is_empty()
    ));

    let other = redirect_query(
        "SAMLResponse",
        &logout_response_xml(Some("https://sp.example.com/saml2/sls/other")),
        None,
        Some(&key),
    );
    assert!(matches!(
        sp.process_logout_response_redirect(&other, Some("_lreq_sp")),
        Err(Saml2Error::InvalidDestination { .. })
    ));

    let no_sls = client(cert, |c| c.sp.sls_url = None);
    assert!(matches!(
        no_sls.process_logout_response_redirect(&ok, Some("_lreq_sp")),
        Err(Saml2Error::Configuration(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// 5. XML-DSig: bare `#ID` references drop comments; relative namespace URIs fail C14N
// ---------------------------------------------------------------------------------------------

const COMMENTED_TARGET: &str =
    "<r:Root xmlns:r=\"urn:example:root\" ID=\"_t1\"><r:A>1<!-- inner -->2</r:A><!-- tail --></r:Root>";

struct CustomSignature {
    signed_info_c14n: C14nMode,
    reference_transform: C14nMode,
    digest_with_comments: bool,
    signed_info_comment: bool,
    sign_with_comments: bool,
}

fn custom_signed(spec: &CustomSignature, key: &SigningKey) -> String {
    let mode = |with: bool| {
        if with {
            C14nMode::ExclusiveWithComments
        } else {
            C14nMode::Exclusive
        }
    };
    let canonical_target = canonicalize_xml(COMMENTED_TARGET, mode(spec.digest_with_comments), &[]).unwrap();
    let digest = BASE64.encode(DigestAlgorithm::Sha256.compute(canonical_target.as_bytes()));
    let comment = if spec.signed_info_comment {
        "<!-- signed-info note -->"
    } else {
        ""
    };
    let signed_info = format!(
        concat!(
            "<ds:SignedInfo xmlns:ds=\"{ds}\">{comment}",
            "<ds:CanonicalizationMethod Algorithm=\"{si_c14n}\"></ds:CanonicalizationMethod>",
            "<ds:SignatureMethod Algorithm=\"{sig}\"></ds:SignatureMethod>",
            "<ds:Reference URI=\"#_t1\"><ds:Transforms>",
            "<ds:Transform Algorithm=\"{env}\"></ds:Transform>",
            "<ds:Transform Algorithm=\"{ref_c14n}\"></ds:Transform>",
            "</ds:Transforms><ds:DigestMethod Algorithm=\"{dig}\"></ds:DigestMethod>",
            "<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        ),
        ds = NS_DS,
        comment = comment,
        si_c14n = spec.signed_info_c14n.uri(),
        sig = SignatureAlgorithm::EcdsaSha256.uri(),
        env = TRANSFORM_ENVELOPED_SIGNATURE,
        ref_c14n = spec.reference_transform.uri(),
        dig = DigestAlgorithm::Sha256.uri(),
        digest = digest,
    );
    let canonical_si = canonicalize_xml(&signed_info, mode(spec.sign_with_comments), &[]).unwrap();
    let signature = BASE64.encode(
        key.sign(SignatureAlgorithm::EcdsaSha256, canonical_si.as_bytes())
            .unwrap(),
    );
    let inner_si = signed_info.replacen(&format!(" xmlns:ds=\"{NS_DS}\""), "", 1);
    let block = format!(
        "<ds:Signature xmlns:ds=\"{NS_DS}\">{inner_si}<ds:SignatureValue>{signature}</ds:SignatureValue></ds:Signature>"
    );
    COMMENTED_TARGET.replacen("ID=\"_t1\">", &format!("ID=\"_t1\">{block}"), 1)
}

fn verify_root(xml: &str, cert: &X509Certificate) -> Result<(), Saml2Error> {
    let doc = parse_strict_xml_default(xml)?;
    verify_enveloped_signature(
        doc.root_element(),
        std::slice::from_ref(cert),
        &SignatureAlgorithm::default_allowed(),
    )
    .map(|_| ())
}

#[test]
fn bare_id_reference_is_digested_without_comments_even_with_a_with_comments_transform() {
    let (key, cert) = ecdsa_p256();
    let base = CustomSignature {
        signed_info_c14n: C14nMode::Exclusive,
        reference_transform: C14nMode::ExclusiveWithComments,
        digest_with_comments: false,
        signed_info_comment: false,
        sign_with_comments: false,
    };
    // XML-DSig §4.4.3.3: `URI="#_t1"` removes comments before the WithComments transform runs.
    verify_root(&custom_signed(&base, &key), &cert).expect("comment-free digest verifies");

    // A digest that kept the comments does not match.
    let with_comments = CustomSignature {
        digest_with_comments: true,
        ..base
    };
    assert_eq!(
        verify_root(&custom_signed(&with_comments, &key), &cert),
        Err(Saml2Error::DigestMismatch)
    );
}

#[test]
fn signed_info_uses_its_declared_canonicalization_mode() {
    let (key, cert) = ecdsa_p256();
    // CanonicalizationMethod = WithComments: the comment inside <ds:SignedInfo> is signed.
    let keep = CustomSignature {
        signed_info_c14n: C14nMode::ExclusiveWithComments,
        reference_transform: C14nMode::Exclusive,
        digest_with_comments: false,
        signed_info_comment: true,
        sign_with_comments: true,
    };
    verify_root(&custom_signed(&keep, &key), &cert).expect("WithComments SignedInfo verifies");
    let dropped = CustomSignature {
        sign_with_comments: false,
        ..keep
    };
    assert_eq!(
        verify_root(&custom_signed(&dropped, &key), &cert),
        Err(Saml2Error::InvalidSignature)
    );

    // CanonicalizationMethod = exclusive (no comments): the comment is not part of what is signed.
    let plain = CustomSignature {
        signed_info_c14n: C14nMode::Exclusive,
        sign_with_comments: false,
        ..keep
    };
    verify_root(&custom_signed(&plain, &key), &cert).expect("comment-free SignedInfo verifies");
    let kept = CustomSignature {
        sign_with_comments: true,
        ..plain
    };
    assert_eq!(
        verify_root(&custom_signed(&kept, &key), &cert),
        Err(Saml2Error::InvalidSignature)
    );
}

#[test]
fn relative_namespace_uris_fail_canonicalization() {
    for xml in [
        "<a:r xmlns:a=\"relative/path\"/>",
        "<r xmlns=\"relative\"/>",
        "<r xmlns:a=\"urn:ok\"><c xmlns:q=\"../up\"/></r>",
        "<r xmlns:p=\"\"/>",
        "<r xmlns:a=\"1bad:scheme\"/>",
        "<r xmlns:a=\":no-scheme\"/>",
        "<r xmlns:a=\"#frag\"/>",
    ] {
        for mode in [C14nMode::Exclusive, C14nMode::ExclusiveWithComments] {
            let err = canonicalize_xml(xml, mode, &[]).expect_err(xml);
            assert!(matches!(err, Saml2Error::Canonicalization(_)), "{xml}: {err:?}");
        }
    }

    // A relative URI declared on an ancestor and in scope at the canonicalized subtree.
    let doc = parse_strict_xml_default("<r xmlns:a=\"rel\"><c ID=\"_c\"/></r>").unwrap();
    let child = doc.root_element().first_element_child().unwrap();
    assert!(matches!(
        canonicalize_node(child, C14nMode::Exclusive, &[], &[]),
        Err(Saml2Error::Canonicalization(_))
    ));

    // Absolute URIs and the default-namespace undeclaration are fine.
    for xml in [
        "<a:r xmlns:a=\"urn:example:a\"/>",
        "<r xmlns=\"https://example.com/ns\"><c xmlns=\"\"/></r>",
        "<a:r xmlns:a=\"x+y-z.w:opaque\"/>",
        "<r xmlns:a=\"urn:&lt;q&gt;\"/>",
    ] {
        canonicalize_xml(xml, C14nMode::Exclusive, &[]).unwrap_or_else(|err| panic!("{xml}: {err}"));
    }
}

#[test]
fn signature_over_a_relative_namespace_document_is_rejected() {
    let (key, cert) = ecdsa_p256();
    // sign_enveloped_xml canonicalizes too, so it refuses as well.
    let xml = "<r:Root xmlns:r=\"relative-ns\" ID=\"_rel\"><r:A/></r:Root>";
    assert!(matches!(
        sign_enveloped_xml(
            xml,
            &key,
            Some(&cert),
            SignatureAlgorithm::EcdsaSha256,
            DigestAlgorithm::Sha256
        ),
        Err(Saml2Error::Canonicalization(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// 6. Diagnostics never expose assertion content, decoded messages or URL credentials
// ---------------------------------------------------------------------------------------------

const MARKERS: [&str; 4] = [
    "NAMEID-MARKER",
    "ATTRVALUE-MARKER",
    "SESSION-MARKER",
    "RELAY-MARKER",
];

fn assert_no_markers(rendered: &str) {
    for marker in MARKERS {
        assert!(!rendered.contains(marker), "`{marker}` leaked: {rendered}");
    }
    assert!(!rendered.contains("SECRETPASS"), "credential leaked: {rendered}");
}

#[test]
fn assertion_and_binding_debug_output_is_redacted() {
    let (key, cert) = ecdsa_p256();
    let sp = client(cert.clone(), |c| c.security.want_logout_requests_signed = false);
    let authn =
        "<saml:AuthnStatement AuthnInstant=\"2026-12-07T10:39:50Z\" SessionIndex=\"SESSION-MARKER\"/>";
    let attributes = "<saml:AttributeStatement><saml:Attribute Name=\"mail\">\
                      <saml:AttributeValue>ATTRVALUE-MARKER</saml:AttributeValue>\
                      </saml:Attribute></saml:AttributeStatement>";
    let xml = signed_response(
        &Assertion {
            name_id: "NAMEID-MARKER",
            authn,
            attributes,
            ..Assertion::default()
        },
        &key,
        &cert,
    );
    let assertion = sp
        .process_response_xml_at(&xml, Some(REQ_ID), NOW)
        .expect("valid");
    assert_eq!(assertion.name_id, "NAMEID-MARKER");
    let dbg = format!("{assertion:?} {assertion:#?}");
    assert_no_markers(&dbg);
    assert!(
        dbg.contains("_a_gate") && dbg.contains("mail"),
        "metadata stays visible: {dbg}"
    );

    // AuthnRequest output (POST form + redirect URL carry the RelayState).
    let mut opts = AuthnRequestOptions::new();
    opts.relay_state = Some("RELAY-MARKER".to_owned());
    opts.name_id_value_req = Some("NAMEID-MARKER".to_owned());
    let request = sp.build_authn_request(&opts).expect("authn request");
    assert_no_markers(&format!("{request:?} {opts:?} {:?}", request.post_binding));
    assert!(!format!("{request:?}").contains("<samlp:"));

    // `HttpPostBinding` redacts `action_url` too, even if constructed with a secret URL.
    let secret_post = laravel_rust_saml2_core::HttpPostBinding {
        action_url: "https://admin:SECRETPASS@idp.example/sso?token=RELAY-MARKER".to_owned(),
        field_name: "SAMLRequest".to_owned(),
        saml_message: "c2VjcmV0".to_owned(),
        relay_state: Some("RELAY-MARKER".to_owned()),
    };
    let post_dbg = format!("{secret_post:?}");
    assert_no_markers(&post_dbg);
    assert!(!post_dbg.contains("idp.example"), "{post_dbg}");
    assert!(post_dbg.contains("action_url_len"), "{post_dbg}");

    // Decoded HTTP-Redirect parameters and the parsed LogoutRequest.
    let query = redirect_query(
        "SAMLRequest",
        &logout_request_xml(Some(SP_SLS_URL)),
        Some("RELAY-MARKER"),
        None,
    );
    let params = parse_and_verify_redirect_query(
        &query,
        "SAMLRequest",
        false,
        std::slice::from_ref(&cert),
        &SignatureAlgorithm::default_allowed(),
        256 * 1024,
        512 * 1024,
    )
    .expect("params");
    assert_eq!(params.relay_state.as_deref(), Some("RELAY-MARKER"));
    assert_no_markers(&format!("{params:?}"));
    assert!(!format!("{params:?}").contains("LogoutRequest"));

    let parsed = sp
        .process_logout_request_redirect_at(&query, NOW)
        .expect("logout request");
    assert_eq!(parsed.name_id, "NAMEID-MARKER");
    assert_no_markers(&format!("{parsed:?}"));
}

#[test]
fn error_debug_and_display_are_sanitized_and_mask_url_credentials() {
    let long = format!("evil\r\nFORGED-LOG-LINE\u{1b}[31m{}", "x".repeat(5000));
    let err = Saml2Error::InvalidIssuer {
        expected: IDP_ENTITY_ID.to_owned(),
        actual: long,
    };
    for rendered in [err.to_string(), format!("{err:?}")] {
        assert!(!rendered.contains('\r') && !rendered.contains('\n') && !rendered.contains('\u{1b}'));
        assert!(
            rendered.chars().count() < 700,
            "length capped: {}",
            rendered.len()
        );
    }
    assert!(format!("{err:?}").starts_with("InvalidIssuer("));

    for url in [
        "https://admin:SECRETPASS@evil.example/sls?x=1",
        "https://admin:o'SECRETPASS@evil.example/sls?x=1",
        "'https://admin:o'SECRETPASS@evil.example'",
    ] {
        let err = Saml2Error::InvalidDestination {
            expected: SP_SLS_URL.to_owned(),
            actual: url.to_owned(),
        };
        for rendered in [err.to_string(), format!("{err:?}")] {
            assert_no_markers(&rendered);
            assert!(rendered.contains("https://***@evil.example"), "{url}: {rendered}");
        }
    }

    // Status messages are never rendered at all.
    let err = Saml2Error::StatusNotSuccess {
        status_code: "urn:oasis:names:tc:SAML:2.0:status:Responder".to_owned(),
        status_message: Some("NAMEID-MARKER".to_owned()),
    };
    assert_no_markers(&format!("{err} {err:?}"));
}

#[test]
fn metadata_url_errors_name_the_field_not_the_url() {
    let (_, cert) = ecdsa_p256();
    for location in [
        "https://admin:SECRETPASS@idp.example.com/sso",
        "javascript:SECRETPASS",
        "https://idp.example.com/sso#SECRETPASS",
    ] {
        let xml = idp_metadata(None, &cert.to_base64(), location);
        let err = parse_idp_metadata(&xml).expect_err(location);
        assert!(matches!(err, Saml2Error::InvalidMetadata(_)), "{err:?}");
        for rendered in [err.to_string(), format!("{err:?}")] {
            assert_no_markers(&rendered);
            assert!(rendered.contains("Location"), "{rendered}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// 7. HTTP-Redirect size limits apply before decoding and verification
// ---------------------------------------------------------------------------------------------

fn parse_query(query: &str, max_b64: usize) -> Result<(), Saml2Error> {
    // No certificates: reaching the signature step would report a configuration error instead.
    parse_and_verify_redirect_query(
        query,
        "SAMLRequest",
        true,
        &[],
        &SignatureAlgorithm::default_allowed(),
        max_b64,
        512 * 1024,
    )
    .map(|_| ())
}

#[test]
fn oversized_redirect_input_fails_before_any_decoding_or_crypto() {
    let payload = rfc3986_encode(&encode_redirect_payload("<x/>").unwrap());
    let sig_alg = rfc3986_encode(SignatureAlgorithm::RsaSha256.uri());

    // Whole query.
    let max = max_redirect_query_bytes(1024);
    let huge = format!("SAMLRequest={payload}&Pad={}", "A".repeat(max));
    assert!(matches!(
        parse_query(&huge, 1024),
        Err(Saml2Error::PayloadTooLarge { limit, .. }) if limit == max
    ));

    // Message parameter: raw and decoded.
    // 3030 raw bytes (inside the 3x raw bound) that decode to 1030 bytes.
    let raw = format!(
        "SAMLRequest={}{}&SigAlg={sig_alg}&Signature=AAAA",
        "%41".repeat(1000),
        "A".repeat(30)
    );
    assert!(matches!(
        parse_query(&raw, 1024),
        Err(Saml2Error::PayloadTooLarge { limit: 1024, .. })
    ));
    let raw = format!(
        "SAMLRequest={}&SigAlg={sig_alg}&Signature=AAAA",
        "A".repeat(3 * 1024 + 1)
    );
    assert!(matches!(
        parse_query(&raw, 1024),
        Err(Saml2Error::InvalidBinding(_))
    ));

    // RelayState: raw (percent-encoded) and decoded bounds.
    let raw_relay = format!(
        "SAMLRequest={payload}&RelayState={}&SigAlg={sig_alg}&Signature=AAAA",
        "a".repeat(3 * MAX_RELAY_STATE_BYTES + 1)
    );
    assert!(matches!(
        parse_query(&raw_relay, 256 * 1024),
        Err(Saml2Error::InvalidBinding(ref m)) if m.contains("RelayState")
    ));
    let decoded_relay = format!(
        "SAMLRequest={payload}&RelayState={}&SigAlg={sig_alg}&Signature=AAAA",
        "a".repeat(MAX_RELAY_STATE_BYTES + 1)
    );
    assert!(matches!(
        parse_query(&decoded_relay, 256 * 1024),
        Err(Saml2Error::InvalidBinding(ref m)) if m.contains("RelayState")
    ));

    // Signature and SigAlg: rejected before Base64 decoding (the value isn't even Base64).
    let sig = format!(
        "SAMLRequest={payload}&SigAlg={sig_alg}&Signature={}",
        "!".repeat(MAX_REDIRECT_SIGNATURE_BYTES + 1)
    );
    assert!(matches!(
        parse_query(&sig, 256 * 1024),
        Err(Saml2Error::InvalidBinding(ref m)) if m.contains("Signature")
    ));
    let alg = format!("SAMLRequest={payload}&SigAlg={}&Signature=AAAA", "x".repeat(257));
    assert!(matches!(
        parse_query(&alg, 256 * 1024),
        Err(Saml2Error::InvalidBinding(ref m)) if m.contains("SigAlg")
    ));

    // Within the limits, the same query reaches the signature step.
    let fine = format!("SAMLRequest={payload}&SigAlg={sig_alg}&Signature=AAAA");
    assert!(matches!(
        parse_query(&fine, 256 * 1024),
        Err(Saml2Error::Configuration(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// 8. Metadata KeyDescriptor `use` must be exact
// ---------------------------------------------------------------------------------------------

fn idp_metadata(key_use: Option<&str>, cert_b64: &str, sso_location: &str) -> String {
    let use_attr = key_use.map_or_else(String::new, |u| format!(" use=\"{u}\""));
    format!(
        concat!(
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" ",
            "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"{idp}\">",
            "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">",
            "<md:KeyDescriptor{use_attr}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}",
            "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
            "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" ",
            "Location=\"{sso}\"/></md:IDPSSODescriptor></md:EntityDescriptor>"
        ),
        idp = IDP_ENTITY_ID,
        use_attr = use_attr,
        cert = cert_b64,
        sso = sso_location,
    )
}

#[test]
fn key_descriptor_use_must_be_signing_encryption_or_absent() {
    let (_, cert) = ecdsa_p256();
    let b64 = cert.to_base64();
    for (key_use, signing, encryption) in [(None, 1, 1), (Some("signing"), 1, 0), (Some("encryption"), 0, 1)]
    {
        let meta = parse_idp_metadata(&idp_metadata(key_use, &b64, IDP_SSO_URL)).expect("valid");
        assert_eq!(meta.signing_certificates.len(), signing, "{key_use:?}");
        assert_eq!(meta.encryption_certificates.len(), encryption, "{key_use:?}");
    }
    for bad in [
        "",
        "Signing",
        "SIGNING",
        " signing",
        "signing ",
        "unknown",
        "encryption signing",
    ] {
        let err = parse_idp_metadata(&idp_metadata(Some(bad), &b64, IDP_SSO_URL)).expect_err(bad);
        assert!(matches!(err, Saml2Error::InvalidMetadata(_)), "{bad:?}: {err:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// 11. Generic signer: quote-aware start tag scan and self-closing roots
// ---------------------------------------------------------------------------------------------

#[test]
fn signer_inserts_after_the_real_start_tag_end() {
    let (key, cert) = ecdsa_p256();
    for (xml, prefix, suffix) in [
        (
            "<Root ID=\"_r1\" note=\"a>b\"><Child/></Root>",
            "<Root ID=\"_r1\" note=\"a>b\"><ds:Signature ",
            "</ds:Signature><Child/></Root>",
        ),
        (
            "<p:Root xmlns:p=\"urn:p\" ID=\"_r2\" note='q>\"/'  ><p:C/></p:Root>",
            "<p:Root xmlns:p=\"urn:p\" ID=\"_r2\" note='q>\"/'  ><ds:Signature ",
            "</ds:Signature><p:C/></p:Root>",
        ),
        (
            "<Root ID=\"_r3\" note=\"x/>y\"/>",
            "<Root ID=\"_r3\" note=\"x/>y\"><ds:Signature ",
            "</ds:Signature></Root>",
        ),
        (
            "<p:Root xmlns:p=\"urn:p\" ID=\"_r4\" a=\"1\" />",
            "<p:Root xmlns:p=\"urn:p\" ID=\"_r4\" a=\"1\" ><ds:Signature ",
            "</ds:Signature></p:Root>",
        ),
    ] {
        let signed = sign(xml, &key, &cert);
        assert!(signed.starts_with(prefix), "{signed}");
        assert!(signed.ends_with(suffix), "{signed}");
        verify_root(&signed, &cert).unwrap_or_else(|err| panic!("{xml}: {err}"));
    }

    // Foreign-namespace `<Issuer>` must not hijack the SAML `<saml:Issuer>` insertion point.
    let foreign_issuer =
        "<Root ID=\"_r5\"><ext:Issuer xmlns:ext=\"urn:example:ext\">x</ext:Issuer><Child/></Root>";
    let signed_foreign = sign(foreign_issuer, &key, &cert);
    assert!(
        signed_foreign.starts_with("<Root ID=\"_r5\"><ds:Signature "),
        "{signed_foreign}"
    );
    assert!(
        signed_foreign.ends_with(
            "</ds:Signature><ext:Issuer xmlns:ext=\"urn:example:ext\">x</ext:Issuer><Child/></Root>"
        ),
        "{signed_foreign}"
    );
    verify_root(&signed_foreign, &cert).expect("foreign Issuer verifies");

    // A real `<saml:Issuer>` still receives `<ds:Signature>` immediately after it.
    let saml_issuer = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
        xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_r6\">\
        <saml:Issuer>https://sp.example.com</saml:Issuer></samlp:AuthnRequest>";
    let signed_saml = sign(saml_issuer, &key, &cert);
    assert!(
        signed_saml.contains("</saml:Issuer><ds:Signature "),
        "{signed_saml}"
    );
    verify_root(&signed_saml, &cert).expect("SAML Issuer verifies");
}

#[test]
fn c14n_linear_namespace_check_decodes_entities_and_handles_many_declarations() {
    // Entity-encoded absolute URI succeeds; entity-encoded relative URI fails.
    let ok_xml = "<r><c xmlns:a=\"&#x75;rn:example:ok\"/></r>";
    laravel_rust_saml2_core::canonicalize_xml(ok_xml, laravel_rust_saml2_core::C14nMode::Exclusive, &[])
        .expect("entity-encoded absolute URI");

    let bad_xml = "<r><c xmlns:a=\"&#x72;elative/path\"/></r>";
    let err =
        laravel_rust_saml2_core::canonicalize_xml(bad_xml, laravel_rust_saml2_core::C14nMode::Exclusive, &[])
            .expect_err("entity-encoded relative URI must fail");
    assert!(matches!(err, Saml2Error::Canonicalization(_)), "{err:?}");

    // Many namespace declarations on a descendant element stay fast and linear.
    let mut big = String::from("<r><c");
    for i in 0..300 {
        big.push_str(&format!(" xmlns:p{i}=\"urn:ns:{i}\""));
    }
    big.push_str("/></r>");
    laravel_rust_saml2_core::canonicalize_xml(&big, laravel_rust_saml2_core::C14nMode::Exclusive, &[])
        .expect("300 declarations canonicalize linearly");
}
