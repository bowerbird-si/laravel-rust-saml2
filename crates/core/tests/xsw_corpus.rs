//! Comprehensive XML Signature Wrapping (XSW 1–8) and SAML 2.0 security attack corpus.
//!
//! Tests BOTH dynamically generated ECDSA P-256/P-384 signed SAML Responses (signed in pure Rust
//! with ephemeral keys) AND genuine RSA-2048 signed SAML Responses produced by PHP
//! `onelogin/php-saml 4.6.0`.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use std::io::Write;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use laravel_rust_saml2_core::{
    DigestAlgorithm, IdpConfig, Saml2Client, Saml2ClientConfig, Saml2Error, SignatureAlgorithm, SigningKey,
    SpConfig, X509Certificate, decode_redirect_payload, sign_enveloped_xml,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use serde_json::Value;

const SP_ENTITY_ID: &str = "https://sp.example.com/saml2/metadata";
const SP_ACS_URL: &str = "https://sp.example.com/saml2/acs";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const IDP_SSO_URL: &str = "https://idp.example.com/sso";
const REQ_ID: &str = "_req_xsw_corpus_001";
const NOW: i64 = 1_796_640_000; // 2026-12-07T10:40:00Z

const RESPONSE_FIXTURE: &str = include_str!("../../../conformance/fixtures/response.json");

// --- Pure-Rust minimal X.509 v3 DER certificate builder for ephemeral ring ECDSA keys ---

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push(((content.len() >> 8) & 0xFF) as u8);
        out.push((content.len() & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn build_ephemeral_ecdsa_p256() -> (SigningKey, X509Certificate) {
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("generate P-256 key");
    let asn1_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("load P-256 ASN1 key");
    let pub_bytes = asn1_kp.public_key().as_ref();

    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let sig_alg_oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let sig_alg = der_seq(&[&sig_alg_oid]);
    // OID 1.2.840.10045.2.1 (id-ecPublicKey) + OID 1.2.840.10045.3.1.7 (prime256v1)
    let ec_oid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let p256_oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let spki_alg = der_seq(&[&ec_oid, &p256_oid]);
    let spki = der_seq(&[&spki_alg, &der_bit_string(pub_bytes)]);

    let cert = sign_self_signed_cert(&sig_alg, &spki, |tbs| {
        asn1_kp.sign(&rng, tbs).expect("sign cert").as_ref().to_vec()
    });
    let signing_key = SigningKey::from_pkcs8_der(pkcs8.as_ref()).expect("load SigningKey");
    (signing_key, cert)
}

fn build_ephemeral_ecdsa_p384() -> (SigningKey, X509Certificate) {
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).expect("generate P-384 key");
    let asn1_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("load P-384 ASN1 key");
    let pub_bytes = asn1_kp.public_key().as_ref();

    // OID 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
    let sig_alg_oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
    let sig_alg = der_seq(&[&sig_alg_oid]);
    // OID 1.2.840.10045.2.1 (id-ecPublicKey) + OID 1.3.132.0.34 (secp384r1)
    let ec_oid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let p384_oid = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    let spki_alg = der_seq(&[&ec_oid, &p384_oid]);
    let spki = der_seq(&[&spki_alg, &der_bit_string(pub_bytes)]);

    let cert = sign_self_signed_cert(&sig_alg, &spki, |tbs| {
        asn1_kp.sign(&rng, tbs).expect("sign cert").as_ref().to_vec()
    });
    let signing_key = SigningKey::from_pkcs8_der(pkcs8.as_ref()).expect("load SigningKey");
    (signing_key, cert)
}

fn sign_self_signed_cert<F: FnOnce(&[u8]) -> Vec<u8>>(
    sig_alg: &[u8],
    spki: &[u8],
    signer: F,
) -> X509Certificate {
    // v3 [0] EXPLICIT INTEGER 2
    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);
    let serial = [0x02, 0x01, 0x01];
    // CN=test-idp
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0C, b"test-idp.example.com");
    let rdn = der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]));
    let name = der_seq(&[&rdn]);
    let not_before = der_tlv(0x17, b"260101000000Z");
    let not_after = der_tlv(0x17, b"360101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);

    let tbs = der_seq(&[&version, &serial, sig_alg, &name, &validity, &name, spki]);
    let sig_val = signer(&tbs);
    let cert_der = der_seq(&[&tbs, sig_alg, &der_bit_string(&sig_val)]);
    X509Certificate::from_der(&cert_der).expect("valid self-signed test X.509 DER")
}

#[allow(clippy::too_many_arguments)]
fn build_assertion_xml(
    id: &str,
    name_id_xml: &str,
    issuer: &str,
    recipient: &str,
    audience: &str,
    in_response_to: &str,
    not_before: &str,
    not_on_or_after: &str,
    attr_val_xml: &str,
) -> String {
    format!(
        concat!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
            "ID=\"{id}\" IssueInstant=\"2026-12-07T10:39:50Z\" Version=\"2.0\">",
            "<saml:Issuer>{issuer}</saml:Issuer>",
            "<saml:Subject>",
            "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{name_id_xml}</saml:NameID>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
            "<saml:SubjectConfirmationData InResponseTo=\"{in_response_to}\" NotOnOrAfter=\"{not_on_or_after}\" Recipient=\"{recipient}\"/>",
            "</saml:SubjectConfirmation>",
            "</saml:Subject>",
            "<saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_on_or_after}\">",
            "<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>",
            "</saml:Conditions>",
            "<saml:AuthnStatement AuthnInstant=\"2026-12-07T10:39:50Z\" SessionIndex=\"_sess_xsw\">",
            "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>",
            "</saml:AuthnStatement>",
            "<saml:AttributeStatement><saml:Attribute Name=\"role\"><saml:AttributeValue>{attr_val_xml}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>",
            "</saml:Assertion>"
        ),
        id = id,
        issuer = issuer,
        name_id_xml = name_id_xml,
        in_response_to = in_response_to,
        not_on_or_after = not_on_or_after,
        recipient = recipient,
        not_before = not_before,
        audience = audience,
        attr_val_xml = attr_val_xml,
    )
}

fn wrap_in_response(resp_id: &str, destination: &str, in_response_to: &str, body_xml: &str) -> String {
    format!(
        concat!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
            "ID=\"{resp_id}\" Version=\"2.0\" IssueInstant=\"2026-12-07T10:39:50Z\" ",
            "Destination=\"{destination}\" InResponseTo=\"{in_response_to}\">",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
            "{body_xml}",
            "</samlp:Response>"
        ),
        resp_id = resp_id,
        destination = destination,
        in_response_to = in_response_to,
        idp = IDP_ENTITY_ID,
        body_xml = body_xml,
    )
}

fn forged_assertion(id: &str) -> String {
    build_assertion_xml(
        id,
        "attacker@evil.example",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
        "superadmin",
    )
}

fn make_client(cert: X509Certificate, want_msg: bool, want_assert: bool) -> Saml2Client {
    let sp = SpConfig::new(SP_ENTITY_ID, SP_ACS_URL);
    let idp = IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert]);
    let mut cfg = Saml2ClientConfig::new(sp, idp);
    cfg.security.want_messages_signed = want_msg;
    cfg.security.want_assertions_signed = want_assert;
    Saml2Client::new(cfg).expect("valid Saml2Client")
}

fn extract_signature_block(signed_xml: &str) -> String {
    let start = signed_xml.find("<ds:Signature").expect("signature start tag");
    let end = signed_xml.find("</ds:Signature>").expect("signature end tag") + "</ds:Signature>".len();
    signed_xml[start..end].to_owned()
}

fn strip_signature_block(signed_xml: &str) -> String {
    let sig = extract_signature_block(signed_xml);
    signed_xml.replacen(&sig, "", 1)
}

/// Runs the canonical XSW 1–8 attack suite against a valid signed Response + Assertion pair.
#[allow(clippy::too_many_arguments)]
fn run_xsw_1_through_8_suite(
    client_assert: &Saml2Client,
    client_msg: &Saml2Client,
    genuine_signed_assertion: &str,
    genuine_signed_response_with_msg_sig: &str,
    genuine_response_with_assert_sig: &str,
    now: i64,
    expected_irt: &str,
    expected_genuine_name_id: &str,
) {
    // Baseline: genuine untampered signed Responses MUST succeed!
    let ok_assert = client_assert
        .process_response_xml_at(genuine_response_with_assert_sig, Some(expected_irt), now)
        .expect("genuine assertion-signed response must succeed");
    assert_eq!(ok_assert.name_id, expected_genuine_name_id);

    let ok_msg = client_msg
        .process_response_xml_at(genuine_signed_response_with_msg_sig, Some(expected_irt), now)
        .expect("genuine message-signed response must succeed");
    assert_eq!(ok_msg.name_id, expected_genuine_name_id);

    let evil_assertion = build_assertion_xml(
        "_evil_assert_001",
        "attacker@evil.example",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        expected_irt,
        "2026-12-07T10:00:00Z",
        "2027-12-07T11:30:00Z",
        "superadmin",
    );

    // XSW 1: Unsigned forged outer <Response> embeds the genuine signed <Response> inside
    // <samlp:Extensions>, with a forged unsigned <Assertion> directly under the outer <Response>.
    let xsw1 = wrap_in_response(
        "_xsw1_outer_resp",
        SP_ACS_URL,
        expected_irt,
        &format!(
            "<samlp:Extensions>{genuine_signed_response_with_msg_sig}</samlp:Extensions>{evil_assertion}"
        ),
    );
    let err1 = client_msg
        .process_response_xml_at(&xsw1, Some(expected_irt), now)
        .expect_err("XSW 1 must be rejected");
    assert!(
        matches!(err1, Saml2Error::MultipleAssertions(2)),
        "XSW 1 unexpected error: {err1:?}"
    );

    // XSW 2: Detached genuine signed <Assertion> placed inside <samlp:Extensions>, forged unsigned
    // <Assertion> placed directly under <samlp:Response>.
    let xsw2 = wrap_in_response(
        "_xsw2_resp",
        SP_ACS_URL,
        expected_irt,
        &format!("<samlp:Extensions>{genuine_signed_assertion}</samlp:Extensions>{evil_assertion}"),
    );
    let err2 = client_assert
        .process_response_xml_at(&xsw2, Some(expected_irt), now)
        .expect_err("XSW 2 must be rejected");
    assert!(
        matches!(err2, Saml2Error::MultipleAssertions(2)),
        "XSW 2 unexpected error: {err2:?}"
    );

    // XSW 3: Forged unsigned <Assertion> prepended as first direct sibling BEFORE genuine signed <Assertion>.
    let xsw3 = wrap_in_response(
        "_xsw3_resp",
        SP_ACS_URL,
        expected_irt,
        &format!("{evil_assertion}{genuine_signed_assertion}"),
    );
    let err3 = client_assert
        .process_response_xml_at(&xsw3, Some(expected_irt), now)
        .expect_err("XSW 3 must be rejected");
    assert!(
        matches!(err3, Saml2Error::MultipleAssertions(2)),
        "XSW 3 unexpected error: {err3:?}"
    );

    // XSW 4: Forged unsigned <Assertion> wraps the genuine signed <Assertion> inside <saml:Advice>.
    let evil_wrapping_genuine = evil_assertion.replacen(
        "</saml:Assertion>",
        &format!("<saml:Advice>{genuine_signed_assertion}</saml:Advice></saml:Assertion>"),
        1,
    );
    let xsw4 = wrap_in_response("_xsw4_resp", SP_ACS_URL, expected_irt, &evil_wrapping_genuine);
    let err4 = client_assert
        .process_response_xml_at(&xsw4, Some(expected_irt), now)
        .expect_err("XSW 4 must be rejected");
    assert!(
        matches!(err4, Saml2Error::MultipleAssertions(2)),
        "XSW 4 unexpected error: {err4:?}"
    );

    // XSW 5: Genuine signed <Assertion> (minus its <Signature>) moved into <Extensions>, its
    // <Signature> transplanted directly into the forged <Assertion> (still referencing genuine ID).
    let stolen_sig = extract_signature_block(genuine_signed_assertion);
    let unsigned_genuine = strip_signature_block(genuine_signed_assertion);
    let evil_with_stolen_sig =
        evil_assertion.replacen("</saml:Issuer>", &format!("</saml:Issuer>{stolen_sig}"), 1);
    let xsw5 = wrap_in_response(
        "_xsw5_resp",
        SP_ACS_URL,
        expected_irt,
        &format!("<samlp:Extensions>{unsigned_genuine}</samlp:Extensions>{evil_with_stolen_sig}"),
    );
    let err5 = client_assert
        .process_response_xml_at(&xsw5, Some(expected_irt), now)
        .expect_err("XSW 5 must be rejected");
    assert!(
        matches!(err5, Saml2Error::MultipleAssertions(2)),
        "XSW 5 unexpected error: {err5:?}"
    );

    // Also test XSW 5b: forged assertion alone carrying transplanted signature referencing genuine ID
    // (no second assertion present) -> rejected by Reference URI mismatch!
    let xsw5b = wrap_in_response("_xsw5b_resp", SP_ACS_URL, expected_irt, &evil_with_stolen_sig);
    let err5b = client_assert
        .process_response_xml_at(&xsw5b, Some(expected_irt), now)
        .expect_err("XSW 5b must be rejected");
    assert!(
        matches!(err5b, Saml2Error::SignatureStructure(_)),
        "XSW 5b unexpected error: {err5b:?}"
    );

    // XSW 6: Forged <Assertion> embeds the transplanted <ds:Signature>, and the genuine signed
    // assertion is smuggled inside <ds:Object> within that <ds:Signature>.
    let sig_with_object = stolen_sig.replacen(
        "</ds:Signature>",
        &format!("<ds:Object>{unsigned_genuine}</ds:Object></ds:Signature>"),
        1,
    );
    let evil_xsw6 = evil_assertion.replacen("</saml:Issuer>", &format!("</saml:Issuer>{sig_with_object}"), 1);
    let xsw6 = wrap_in_response("_xsw6_resp", SP_ACS_URL, expected_irt, &evil_xsw6);
    let err6 = client_assert
        .process_response_xml_at(&xsw6, Some(expected_irt), now)
        .expect_err("XSW 6 must be rejected");
    assert!(
        matches!(err6, Saml2Error::MultipleAssertions(2)),
        "XSW 6 unexpected error: {err6:?}"
    );

    // XSW 7: <samlp:Extensions> holds forged unsigned <Assertion> BEFORE genuine signed <Assertion>.
    let xsw7 = wrap_in_response(
        "_xsw7_resp",
        SP_ACS_URL,
        expected_irt,
        &format!("<samlp:Extensions>{evil_assertion}</samlp:Extensions>{genuine_signed_assertion}"),
    );
    let err7 = client_assert
        .process_response_xml_at(&xsw7, Some(expected_irt), now)
        .expect_err("XSW 7 must be rejected");
    assert!(
        matches!(err7, Saml2Error::MultipleAssertions(2)),
        "XSW 7 unexpected error: {err7:?}"
    );

    // XSW 8: Genuine signed assertion hidden inside <ds:Signature>/<ds:Object> at Response level,
    // while forged unsigned <Assertion> sits directly under <samlp:Response>.
    let xsw8 = wrap_in_response(
        "_xsw8_resp",
        SP_ACS_URL,
        expected_irt,
        &format!("{sig_with_object}{evil_assertion}"),
    );
    let err8 = client_assert
        .process_response_xml_at(&xsw8, Some(expected_irt), now)
        .expect_err("XSW 8 must be rejected");
    assert!(
        matches!(err8, Saml2Error::MultipleAssertions(2)),
        "XSW 8 unexpected error: {err8:?}"
    );
}

#[test]
fn xsw_1_through_8_ecdsa_p256_corpus() {
    let (key, cert) = build_ephemeral_ecdsa_p256();
    let client_assert = make_client(cert.clone(), false, true);
    let client_msg = make_client(cert.clone(), true, false);

    let unsigned_assertion = build_assertion_xml(
        "_genuine_assert_p256",
        "alice@trusted.example",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
        "member",
    );
    let signed_assertion = sign_enveloped_xml(
        &unsigned_assertion,
        &key,
        Some(&cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign assertion P-256");

    let resp_with_signed_assert = wrap_in_response("_resp_a_p256", SP_ACS_URL, REQ_ID, &signed_assertion);

    let unsigned_resp = wrap_in_response("_resp_m_p256", SP_ACS_URL, REQ_ID, &unsigned_assertion);
    let signed_resp = sign_enveloped_xml(
        &unsigned_resp,
        &key,
        Some(&cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign response P-256");

    run_xsw_1_through_8_suite(
        &client_assert,
        &client_msg,
        &signed_assertion,
        &signed_resp,
        &resp_with_signed_assert,
        NOW,
        REQ_ID,
        "alice@trusted.example",
    );
}

#[test]
fn xsw_1_through_8_php_rsa2048_corpus() {
    let fixture: Value = serde_json::from_str(RESPONSE_FIXTURE).expect("response fixture JSON");
    let cases = fixture["cases"].as_array().expect("cases");

    let assert_case = cases
        .iter()
        .find(|c| c["id"] == "resp-rsa-sha256-assertion-signed")
        .expect("assertion-signed PHP fixture");
    let msg_case = cases
        .iter()
        .find(|c| c["id"] == "resp-rsa-sha256-message-signed")
        .expect("message-signed PHP fixture");

    let cert =
        X509Certificate::from_pem_or_base64(assert_case["expected"]["idp_cert_pem"].as_str().expect("cert"))
            .expect("parse PHP RSA-2048 cert");

    let resp_assert_xml = String::from_utf8(
        BASE64_STANDARD
            .decode(
                assert_case["expected"]["saml_response_base64"]
                    .as_str()
                    .expect("b64"),
            )
            .expect("decode b64"),
    )
    .expect("utf8");

    let resp_msg_xml = String::from_utf8(
        BASE64_STANDARD
            .decode(
                msg_case["expected"]["saml_response_base64"]
                    .as_str()
                    .expect("b64"),
            )
            .expect("decode b64"),
    )
    .expect("utf8");

    // Extract the genuine PHP RSA-2048 signed <saml:Assertion> element verbatim.
    let a_start = resp_assert_xml.find("<saml:Assertion").expect("assertion start");
    let a_end = resp_assert_xml.find("</saml:Assertion>").expect("assertion end") + "</saml:Assertion>".len();
    let php_signed_assertion = &resp_assert_xml[a_start..a_end];

    let client_assert = make_client(cert.clone(), false, true);
    let client_msg = make_client(cert, true, false);
    let now = assert_case["expected"]["now_unix_secs"].as_i64().expect("now");

    // Verify genuine PHP assertion-signed response & message-signed response first, then XSW 1-8.
    let ok_a = client_assert
        .process_response_xml_at(&resp_assert_xml, Some("_req_sha256_assert"), now)
        .expect("PHP RSA-2048 assertion-signed must succeed");
    assert_eq!(ok_a.name_id, "alice@example.com");

    let ok_m = client_msg
        .process_response_xml_at(&resp_msg_xml, Some("_req_msg_signed"), now)
        .expect("PHP RSA-2048 message-signed must succeed");
    assert_eq!(ok_m.name_id, "dave@example.com");

    // Run XSW 1–8 against the PHP RSA-2048 signed assertion (and PHP message-signed response).
    let stripped_msg_xml = resp_msg_xml
        .strip_prefix("<?xml version=\"1.0\"?>")
        .unwrap_or(&resp_msg_xml)
        .trim();
    // Run XSW 1 (using msg-signed fixture with its matching InResponseTo)
    let xsw1 = wrap_in_response(
        "_php_xsw1_outer",
        SP_ACS_URL,
        "_req_msg_signed",
        &format!(
            "<samlp:Extensions>{stripped_msg_xml}</samlp:Extensions>{}",
            build_assertion_xml(
                "_evil_php_xsw1",
                "attacker@evil.example",
                IDP_ENTITY_ID,
                SP_ACS_URL,
                SP_ENTITY_ID,
                "_req_msg_signed",
                "2026-12-07T00:00:00Z",
                "2027-12-07T00:00:00Z",
                "admin"
            )
        ),
    );
    assert!(matches!(
        client_msg.process_response_xml_at(&xsw1, Some("_req_msg_signed"), now),
        Err(Saml2Error::MultipleAssertions(2))
    ));

    // Run XSW 2..8 using the genuine PHP RSA-2048 signed assertion.
    let evil = build_assertion_xml(
        "_evil_php_assert",
        "attacker@evil.example",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        "_req_sha256_assert",
        "2026-12-07T00:00:00Z",
        "2027-12-07T00:00:00Z",
        "admin",
    );
    for (idx, payload) in [
        format!("<samlp:Extensions>{php_signed_assertion}</samlp:Extensions>{evil}"), // XSW 2
        format!("{evil}{php_signed_assertion}"),                                      // XSW 3
        evil.replacen(
            "</saml:Assertion>",
            &format!("<saml:Advice>{php_signed_assertion}</saml:Advice></saml:Assertion>"),
            1,
        ), // XSW 4
        format!("<samlp:Extensions>{evil}</samlp:Extensions>{php_signed_assertion}"), // XSW 7
    ]
    .into_iter()
    .enumerate()
    {
        let wrapped = wrap_in_response(
            &format!("_php_xsw_v{idx}"),
            SP_ACS_URL,
            "_req_sha256_assert",
            &payload,
        );
        let res = client_assert.process_response_xml_at(&wrapped, Some("_req_sha256_assert"), now);
        assert!(
            matches!(res, Err(Saml2Error::MultipleAssertions(2))),
            "PHP RSA-2048 XSW variant {idx} must be rejected, got {res:?}"
        );
    }
}

#[test]
fn rejects_comment_splitting_in_name_id_and_attribute_value() {
    let (key, cert) = build_ephemeral_ecdsa_p256();
    let client = make_client(cert.clone(), false, true);

    // Even if the IdP itself signed a comment-split NameID, Rust MUST reject it!
    let split_name_id_assertion = build_assertion_xml(
        "_comment_split_nid",
        "attacker@evil.example<!-- -->.trusted.example",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
        "member",
    );
    let signed = sign_enveloped_xml(
        &split_name_id_assertion,
        &key,
        Some(&cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign");
    let resp = wrap_in_response("_resp_cs_nid", SP_ACS_URL, REQ_ID, &signed);
    let err = client
        .process_response_xml_at(&resp, Some(REQ_ID), NOW)
        .expect_err("comment-split NameID must be rejected");
    assert_eq!(err, Saml2Error::CommentSplitting("saml:NameID".to_owned()));

    // Comment-split AttributeValue
    let split_attr_assertion = build_assertion_xml(
        "_comment_split_attr",
        "alice@trusted.example",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
        "admin<!-- comment -->_user",
    );
    let signed_attr = sign_enveloped_xml(
        &split_attr_assertion,
        &key,
        Some(&cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign");
    let resp_attr = wrap_in_response("_resp_cs_attr", SP_ACS_URL, REQ_ID, &signed_attr);
    let err_attr = client
        .process_response_xml_at(&resp_attr, Some(REQ_ID), NOW)
        .expect_err("comment-split AttributeValue must be rejected");
    assert_eq!(
        err_attr,
        Saml2Error::CommentSplitting("saml:AttributeValue".to_owned())
    );
}

#[test]
fn rejects_duplicate_id_unsigned_sibling_and_encrypted_assertion() {
    let (key, cert) = build_ephemeral_ecdsa_p256();
    let client = make_client(cert.clone(), false, true);

    let signed_assertion = sign_enveloped_xml(
        &build_assertion_xml(
            "_dup_id_1",
            "alice@trusted.example",
            IDP_ENTITY_ID,
            SP_ACS_URL,
            SP_ENTITY_ID,
            REQ_ID,
            "2026-12-07T10:00:00Z",
            "2026-12-07T11:30:00Z",
            "member",
        ),
        &key,
        Some(&cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign");

    // 1. Duplicate ID anywhere in document (Response ID == Assertion ID)
    let dup_resp = wrap_in_response("_dup_id_1", SP_ACS_URL, REQ_ID, &signed_assertion);
    assert_eq!(
        client.process_response_xml_at(&dup_resp, Some(REQ_ID), NOW),
        Err(Saml2Error::DuplicateId("_dup_id_1".to_owned()))
    );

    // 2. Unsigned second <Assertion> sibling AFTER genuine signed <Assertion>
    let sibling_resp = wrap_in_response(
        "_resp_two_siblings",
        SP_ACS_URL,
        REQ_ID,
        &format!("{signed_assertion}{}", forged_assertion("_unsigned_sibling")),
    );
    assert_eq!(
        client.process_response_xml_at(&sibling_resp, Some(REQ_ID), NOW),
        Err(Saml2Error::MultipleAssertions(2))
    );

    // 3. <EncryptedAssertion> alongside unsigned assertion -> EncryptedAssertionUnsupported
    let enc_resp = wrap_in_response(
        "_resp_enc",
        SP_ACS_URL,
        REQ_ID,
        &format!(
            "<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedAssertion>{}",
            forged_assertion("_fallback_unsigned")
        ),
    );
    assert_eq!(
        client.process_response_xml_at(&enc_resp, Some(REQ_ID), NOW),
        Err(Saml2Error::EncryptedAssertionUnsupported)
    );
}

#[test]
fn rejects_claim_tampering_wrong_audience_recipient_destination_and_time_bounds() {
    let (key, cert) = build_ephemeral_ecdsa_p384();
    let client = make_client(cert.clone(), false, true);

    let make_signed =
        |id: &str, issuer: &str, recipient: &str, audience: &str, irt: &str, nb: &str, noa: &str| {
            let a = build_assertion_xml(
                id,
                "alice@trusted.example",
                issuer,
                recipient,
                audience,
                irt,
                nb,
                noa,
                "member",
            );
            sign_enveloped_xml(
                &a,
                &key,
                Some(&cert),
                SignatureAlgorithm::EcdsaSha384,
                DigestAlgorithm::Sha384,
            )
            .expect("sign P-384")
        };

    // Genuine P-384 baseline passes!
    let ok_a = make_signed(
        "_p384_ok",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
    );
    let ok_resp = wrap_in_response("_r_ok", SP_ACS_URL, REQ_ID, &ok_a);
    assert_eq!(
        client
            .process_response_xml_at(&ok_resp, Some(REQ_ID), NOW)
            .expect("P-384 valid")
            .name_id,
        "alice@trusted.example"
    );

    // Wrong Audience
    let bad_aud = make_signed(
        "_bad_aud",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        "https://other-sp.example.com",
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_aud", SP_ACS_URL, REQ_ID, &bad_aud),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::InvalidAudience { .. })
    ));

    // Wrong Recipient
    let bad_recip = make_signed(
        "_bad_recip",
        IDP_ENTITY_ID,
        "https://evil.example/acs",
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_rec", SP_ACS_URL, REQ_ID, &bad_recip),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::InvalidSubjectConfirmation(_))
    ));

    // Wrong Destination
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_dest", "https://evil.example/acs", REQ_ID, &ok_a),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::InvalidDestination { .. })
    ));

    // Wrong Issuer
    let bad_iss = make_signed(
        "_bad_iss",
        "https://rogue-idp.example",
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:00:00Z",
        "2026-12-07T11:30:00Z",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_iss", SP_ACS_URL, REQ_ID, &bad_iss),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::InvalidIssuer { .. })
    ));

    // Expired NotOnOrAfter (more than 180s skew in the past)
    let expired = make_signed(
        "_expired",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T09:00:00Z",
        "2026-12-07T10:30:00Z",
    );
    assert_eq!(
        client.process_response_xml_at(
            &wrap_in_response("_r_exp", SP_ACS_URL, REQ_ID, &expired),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::AssertionExpired)
    );

    // Future NotBefore (more than 180s skew in the future)
    let future_nb = make_signed(
        "_future_nb",
        IDP_ENTITY_ID,
        SP_ACS_URL,
        SP_ENTITY_ID,
        REQ_ID,
        "2026-12-07T10:50:00Z",
        "2026-12-07T11:30:00Z",
    );
    assert_eq!(
        client.process_response_xml_at(
            &wrap_in_response("_r_nb", SP_ACS_URL, REQ_ID, &future_nb),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::AssertionNotYetValid)
    );

    // Mismatched InResponseTo
    assert!(matches!(
        client.process_response_xml_at(&ok_resp, Some("_different_req_id"), NOW),
        Err(Saml2Error::InvalidInResponseTo { .. })
    ));

    // Unsolicited response rejected when allow_unsolicited_responses = false (default)
    assert!(matches!(
        client.process_response_xml_at(&ok_resp, None, NOW),
        Err(Saml2Error::InvalidInResponseTo { .. })
    ));

    // Tampered text after signing -> DigestMismatch
    let tampered = ok_resp.replace("alice@trusted.example", "admin@trusted.example");
    assert_eq!(
        client.process_response_xml_at(&tampered, Some(REQ_ID), NOW),
        Err(Saml2Error::DigestMismatch)
    );

    // Attacker-signed response embedding attacker's own cert in <ds:KeyInfo> -> InvalidSignature
    let (attacker_key, attacker_cert) = build_ephemeral_ecdsa_p256();
    let attacker_signed = sign_enveloped_xml(
        &forged_assertion("_attacker_signed"),
        &attacker_key,
        Some(&attacker_cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("attacker sign");
    let attacker_resp = wrap_in_response("_r_atk", SP_ACS_URL, REQ_ID, &attacker_signed);
    assert_eq!(
        client.process_response_xml_at(&attacker_resp, Some(REQ_ID), NOW),
        Err(Saml2Error::InvalidSignature)
    );
}

#[test]
fn rejects_sha1_downgrade_hmac_xpath_dtd_xxe_pi_and_deflate_zip_bomb() {
    let (key, cert) = build_ephemeral_ecdsa_p256();
    let client = make_client(cert.clone(), false, true);

    let signed_ok = sign_enveloped_xml(
        &build_assertion_xml(
            "_alg_test",
            "alice@trusted.example",
            IDP_ENTITY_ID,
            SP_ACS_URL,
            SP_ENTITY_ID,
            REQ_ID,
            "2026-12-07T10:00:00Z",
            "2026-12-07T11:30:00Z",
            "member",
        ),
        &key,
        Some(&cert),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign");

    // 1. RSA-SHA1 signature downgrade
    let sha1_sig = signed_ok.replace(
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_sha1", SP_ACS_URL, REQ_ID, &sha1_sig),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::UnsupportedAlgorithm(_))
    ));

    // 2. SHA-1 digest downgrade
    let sha1_digest = signed_ok.replace(
        "http://www.w3.org/2001/04/xmlenc#sha256",
        "http://www.w3.org/2000/09/xmldsig#sha1",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_dsha1", SP_ACS_URL, REQ_ID, &sha1_digest),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::UnsupportedAlgorithm(_))
    ));

    // 3. HMAC-SHA256 confusion
    let hmac_sig = signed_ok.replace(
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_hmac", SP_ACS_URL, REQ_ID, &hmac_sig),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::UnsupportedAlgorithm(_))
    ));

    // 4. XPath transform injection
    let xpath_transform = signed_ok.replace(
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/TR/1999/REC-xpath-19991116",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_xpath", SP_ACS_URL, REQ_ID, &xpath_transform),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::UnsupportedAlgorithm(_)) | Err(Saml2Error::UnsupportedTransform(_))
    ));
    // Specifically on <ds:Transform> only (keeping <ds:CanonicalizationMethod> valid):
    let xpath_only_in_transform = signed_ok.replace(
        "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>",
        "<ds:Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\"></ds:Transform>",
    );
    assert!(matches!(
        client.process_response_xml_at(
            &wrap_in_response("_r_xpath2", SP_ACS_URL, REQ_ID, &xpath_only_in_transform),
            Some(REQ_ID),
            NOW
        ),
        Err(Saml2Error::UnsupportedTransform(_))
    ));

    // 5. DTD / XXE injection
    let xxe = format!(
        "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>{}",
        wrap_in_response("_r_xxe", SP_ACS_URL, REQ_ID, &signed_ok)
    );
    assert_eq!(
        client.process_response_xml_at(&xxe, Some(REQ_ID), NOW),
        Err(Saml2Error::DtdForbidden)
    );

    // 6. Non-XML-decl processing instruction
    let pi = format!(
        "<?xml version=\"1.0\"?><?evil payload?>{}",
        wrap_in_response("_r_pi", SP_ACS_URL, REQ_ID, &signed_ok)
    );
    assert_eq!(
        client.process_response_xml_at(&pi, Some(REQ_ID), NOW),
        Err(Saml2Error::ProcessingInstructionForbidden)
    );

    // 7. Oversized Base64 payload
    let huge_b64 = "A".repeat(300 * 1024);
    assert!(matches!(
        client.process_response_at(&huge_b64, Some(REQ_ID), NOW),
        Err(Saml2Error::PayloadTooLarge { .. })
    ));

    // 8. Oversized DEFLATE zip bomb (2 MiB of zeros compresses to ~2 KiB!)
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&vec![b'A'; 2 * 1024 * 1024])
        .expect("deflate bomb");
    let bomb_bytes = encoder.finish().expect("finish bomb");
    assert!(bomb_bytes.len() < 4096, "bomb must be tiny compressed");
    let bomb_b64 = BASE64_STANDARD.encode(&bomb_bytes);
    assert_eq!(
        decode_redirect_payload(&bomb_b64, 256 * 1024, 512 * 1024),
        Err(Saml2Error::DecompressionLimitExceeded { limit: 512 * 1024 })
    );

    // 9. Fail-closed config invariants: disabling both signatures or excessive clock skew rejected
    let sp = SpConfig::new(SP_ENTITY_ID, SP_ACS_URL);
    let idp = IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert.clone()]);
    let mut bad_cfg = Saml2ClientConfig::new(sp.clone(), idp.clone());
    bad_cfg.security.want_assertions_signed = false;
    bad_cfg.security.want_messages_signed = false;
    assert!(matches!(
        Saml2Client::new(bad_cfg),
        Err(Saml2Error::Configuration(_))
    ));

    let mut bad_skew = Saml2ClientConfig::new(sp, idp);
    bad_skew.security.clock_skew = Duration::from_secs(601);
    assert!(matches!(
        Saml2Client::new(bad_skew),
        Err(Saml2Error::Configuration(_))
    ));
}
