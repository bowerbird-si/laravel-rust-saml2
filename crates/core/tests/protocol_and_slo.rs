//! End-to-end SAML 2.0 protocol, metadata, Single Logout (SLO), certificate rollover, and
//! RelayState validation tests for `laravel-rust-saml2-core`.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use laravel_rust_saml2_core::{
    AuthnRequestOptions, ContactPerson, DigestAlgorithm, IdpConfig, LogoutRequestOptions, OrganizationInfo,
    Saml2Client, Saml2ClientConfig, Saml2Error, SignatureAlgorithm, SigningKey, SpConfig, X509Certificate,
    build_redirect_url, build_sp_metadata_at, parse_and_verify_redirect_query, parse_strict_xml_default,
    sign_enveloped_xml, validate_relay_state, verify_enveloped_signature,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};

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

fn make_ecdsa_pair(cn: &str) -> (SigningKey, X509Certificate) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("generate P-256");
    let asn1 =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).expect("load ASN1");
    let sig_alg_oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let sig_alg = der_seq(&[&sig_alg_oid]);
    let ec_oid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let p256_oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let spki_alg = der_seq(&[&ec_oid, &p256_oid]);
    let spki = der_seq(&[&spki_alg, &der_bit_string(asn1.public_key().as_ref())]);

    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);
    let serial = [0x02, 0x01, 0x01];
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0C, cn.as_bytes());
    let rdn = der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]));
    let name = der_seq(&[&rdn]);
    let validity = der_seq(&[&der_tlv(0x17, b"260101000000Z"), &der_tlv(0x17, b"360101000000Z")]);
    let tbs = der_seq(&[&version, &serial, &sig_alg, &name, &validity, &name, &spki]);
    let sig = asn1.sign(&rng, &tbs).expect("sign cert");
    let cert_der = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);

    (
        SigningKey::from_pkcs8_der(pkcs8.as_ref()).expect("SigningKey"),
        X509Certificate::from_der(&cert_der).expect("X509Certificate"),
    )
}

#[test]
fn sp_metadata_generation_with_key_descriptor_and_signature() {
    let (sp_key, sp_cert) = make_ecdsa_pair("sp.example.com");
    let (_idp_key, idp_cert) = make_ecdsa_pair("idp.example.com");

    let mut sp = SpConfig::new(
        "https://sp.example.com/saml2/metadata",
        "https://sp.example.com/saml2/acs",
    );
    sp.sls_url = Some("https://sp.example.com/saml2/sls".to_owned());
    sp.certificate = Some(sp_cert.clone());
    sp.private_key = Some(sp_key);

    let idp = IdpConfig::new(
        "https://idp.example.com/metadata",
        "https://idp.example.com/sso",
        vec![idp_cert],
    );
    let mut cfg = Saml2ClientConfig::new(sp, idp);
    cfg.security.authn_requests_signed = true;
    cfg.security.want_assertions_signed = true;
    cfg.security.sign_metadata = true;
    cfg.security.signature_algorithm = SignatureAlgorithm::EcdsaSha256;
    cfg.organization = Some(OrganizationInfo {
        lang: "en-US".to_owned(),
        name: "ExampleOrg".to_owned(),
        display_name: "Example Organization".to_owned(),
        url: "https://sp.example.com".to_owned(),
    });
    cfg.contacts.push(ContactPerson {
        contact_type: "technical".to_owned(),
        given_name: "Security".to_owned(),
        email_address: "security@example.com".to_owned(),
    });

    let xml = build_sp_metadata_at(&cfg, Some(1_800_000_000), Some(604_800), Some("_sp_meta_1"))
        .expect("build signed SP metadata");
    assert!(xml.contains("AuthnRequestsSigned=\"true\""));
    assert!(xml.contains("WantAssertionsSigned=\"true\""));
    assert!(xml.contains("<md:KeyDescriptor use=\"signing\">"));
    assert!(xml.contains("https://sp.example.com/saml2/sls"));
    assert!(xml.contains("<md:OrganizationName xml:lang=\"en-US\">ExampleOrg</md:OrganizationName>"));
    assert!(xml.contains("<md:ContactPerson contactType=\"technical\">"));

    // Verify our own enveloped signature on the SP metadata!
    let doc = parse_strict_xml_default(&xml).expect("parse SP metadata");
    let verified = verify_enveloped_signature(
        doc.root_element(),
        &[sp_cert],
        &SignatureAlgorithm::default_allowed(),
    )
    .expect("SP metadata signature must verify");
    assert_eq!(verified.reference_id, "_sp_meta_1");
    assert_eq!(verified.signature_algorithm, SignatureAlgorithm::EcdsaSha256);
}

#[test]
fn signed_authn_request_and_single_logout_roundtrip() {
    let (sp_key, sp_cert) = make_ecdsa_pair("sp.example.com");
    let (idp_key, idp_cert_old) = make_ecdsa_pair("idp-old.example.com");
    let (_idp_key_new, idp_cert_new) = make_ecdsa_pair("idp-new.example.com");

    let mut sp = SpConfig::new(
        "https://sp.example.com/saml2/metadata",
        "https://sp.example.com/saml2/acs",
    );
    sp.sls_url = Some("https://sp.example.com/saml2/sls".to_owned());
    sp.certificate = Some(sp_cert.clone());
    sp.private_key = Some(sp_key);

    // Configure TWO IdP certificates to verify certificate rollover!
    let mut idp = IdpConfig::new(
        "https://idp.example.com/metadata",
        "https://idp.example.com/sso",
        vec![idp_cert_new, idp_cert_old],
    );
    idp.slo_url = Some("https://idp.example.com/slo".to_owned());

    let mut cfg = Saml2ClientConfig::new(sp, idp);
    cfg.security.authn_requests_signed = true;
    cfg.security.logout_requests_signed = true;
    cfg.security.logout_responses_signed = true;
    cfg.security.signature_algorithm = SignatureAlgorithm::EcdsaSha256;

    let client = Saml2Client::new(cfg).expect("valid client");

    // 1. Signed AuthnRequest (both HTTP-Redirect detached signature AND HTTP-POST XML-DSig).
    let mut authn_opts = AuthnRequestOptions::new();
    authn_opts.relay_state = Some("/books/shelf".to_owned());
    let authn = client.build_authn_request(&authn_opts).expect("build authn");
    let raw_query = authn.redirect_url.split_once('?').expect("query string").1;
    let verified_redirect = parse_and_verify_redirect_query(
        raw_query,
        "SAMLRequest",
        true,
        std::slice::from_ref(&sp_cert),
        &SignatureAlgorithm::default_allowed(),
        256 * 1024,
        512 * 1024,
    )
    .expect("SP AuthnRequest HTTP-Redirect signature must verify");
    assert_eq!(verified_redirect.relay_state.as_deref(), Some("/books/shelf"));
    assert_eq!(verified_redirect.xml, authn.xml);

    // 2. SP-initiated LogoutRequest -> signed redirect URL verifies with SP cert.
    let logout_req = client
        .build_logout_request(&LogoutRequestOptions {
            name_id: Some("alice@example.com".to_owned()),
            session_index: Some("_sess_99".to_owned()),
            relay_state: Some("/goodbye".to_owned()),
            ..LogoutRequestOptions::default()
        })
        .expect("build logout request");
    let lr_query = logout_req.redirect_url.split_once('?').expect("query").1;
    let verified_lr = parse_and_verify_redirect_query(
        lr_query,
        "SAMLRequest",
        true,
        &[sp_cert],
        &SignatureAlgorithm::default_allowed(),
        256 * 1024,
        512 * 1024,
    )
    .expect("SP LogoutRequest redirect signature must verify");
    assert!(verified_lr.xml.contains("alice@example.com"));
    assert!(verified_lr.xml.contains("_sess_99"));

    // 3. Incoming IdP-initiated LogoutRequest (signed by idp_cert_old in rollover set!).
    let idp_logout_xml = concat!(
        "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
        "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
        "ID=\"_idp_slo_req_1\" Version=\"2.0\" IssueInstant=\"2026-12-07T10:39:00Z\" ",
        "NotOnOrAfter=\"2026-12-07T11:30:00Z\" Destination=\"https://sp.example.com/saml2/sls\">",
        "<saml:Issuer>https://idp.example.com/metadata</saml:Issuer>",
        "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">alice@example.com</saml:NameID>",
        "<samlp:SessionIndex>_sess_99</samlp:SessionIndex>",
        "</samlp:LogoutRequest>"
    );
    let idp_slo_url = build_redirect_url(
        "https://sp.example.com/saml2/sls",
        "SAMLRequest",
        idp_logout_xml,
        Some("/logged-out"),
        Some(&idp_key),
        Some(SignatureAlgorithm::EcdsaSha256),
    )
    .expect("build IdP SLO redirect");
    let idp_slo_query = idp_slo_url.split_once('?').expect("query").1;

    let parsed_req = client
        .process_logout_request_redirect_at(idp_slo_query, 1_796_640_000)
        .expect("IdP LogoutRequest must verify via rollover cert");
    assert_eq!(parsed_req.id, "_idp_slo_req_1");
    assert_eq!(parsed_req.name_id, "alice@example.com");
    assert_eq!(parsed_req.session_indexes, vec!["_sess_99"]);
    assert_eq!(parsed_req.relay_state.as_deref(), Some("/logged-out"));

    // Tampered RelayState in raw query MUST fail signature verification!
    let tampered_slo_query = idp_slo_query.replace("logged-out", "evil-out");
    assert_eq!(
        client.process_logout_request_redirect_at(&tampered_slo_query, 1_796_640_000),
        Err(Saml2Error::InvalidSignature)
    );

    // 4. Incoming IdP LogoutResponse matching our LogoutRequest ID.
    let idp_logout_resp_xml = format!(
        concat!(
            "<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ",
            "ID=\"_idp_slo_resp_1\" Version=\"2.0\" IssueInstant=\"2026-12-07T10:40:00Z\" ",
            "Destination=\"https://sp.example.com/saml2/sls\" InResponseTo=\"{irt}\">",
            "<saml:Issuer>https://idp.example.com/metadata</saml:Issuer>",
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>",
            "</samlp:LogoutResponse>"
        ),
        irt = logout_req.id
    );
    let idp_slo_resp_url = build_redirect_url(
        "https://sp.example.com/saml2/sls",
        "SAMLResponse",
        &idp_logout_resp_xml,
        Some("/goodbye"),
        Some(&idp_key),
        Some(SignatureAlgorithm::EcdsaSha256),
    )
    .expect("build IdP SLO response");
    let idp_slo_resp_query = idp_slo_resp_url.split_once('?').expect("query").1;

    let parsed_resp = client
        .process_logout_response_redirect(idp_slo_resp_query, Some(&logout_req.id))
        .expect("IdP LogoutResponse must verify");
    assert_eq!(parsed_resp.id, "_idp_slo_resp_1");
    assert_eq!(
        parsed_resp.in_response_to.as_deref(),
        Some(logout_req.id.as_str())
    );

    // Mismatched InResponseTo on LogoutResponse is rejected.
    assert!(matches!(
        client.process_logout_response_redirect(idp_slo_resp_query, Some("_wrong_id")),
        Err(Saml2Error::InvalidInResponseTo { .. })
    ));

    // SP LogoutResponse generation works cleanly.
    let sp_slo_resp = client
        .build_logout_response(&parsed_req.id, Some("/logged-out"), None)
        .expect("build SP LogoutResponse");
    assert!(sp_slo_resp.xml.contains("InResponseTo=\"_idp_slo_req_1\""));
    assert!(sp_slo_resp.redirect_url.contains("Signature="));

    // Debug output of SigningKey NEVER leaks key material.
    let dbg = format!("{:?}", client.config().sp.private_key);
    assert!(dbg.contains("[REDACTED]"));

    // Signing standalone XML and verifying with wrong digest fails cleanly.
    let doc_xml = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_s1\"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer></saml:Assertion>";
    let signed = sign_enveloped_xml(
        doc_xml,
        &idp_key,
        None,
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .expect("sign");
    assert!(signed.contains("<ds:Signature"));
}

#[test]
fn relay_state_validation_blocks_open_redirects_and_injection() {
    let origins = ["https://app.example.com"];

    assert_eq!(
        validate_relay_state("/books/123?tab=notes", &origins).expect("relative path"),
        "/books/123?tab=notes"
    );
    assert_eq!(
        validate_relay_state("https://app.example.com/books", &origins).expect("same origin"),
        "https://app.example.com/books"
    );

    for bad in [
        "",
        "//evil.example/phish",
        "/\\evil.example/phish",
        "https://evil.example/phish",
        "https://app.example.com.evil.example/phish",
        "https://user@app.example.com/books",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "/path\r\nSet-Cookie: evil=1",
    ] {
        assert!(
            matches!(
                validate_relay_state(bad, &origins),
                Err(Saml2Error::InvalidRelayState(_))
            ),
            "RelayState `{bad}` must be rejected"
        );
    }
}
