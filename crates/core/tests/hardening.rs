//! Regression tests for the pre-release security audit: XML resource limits, strict XML-DSig
//! structure, X.509/SPKI key bounds, HTTP-Redirect query smuggling, RelayState and endpoint URL
//! validation, unsolicited-response replay, nested status codes, and log-safe error rendering.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use laravel_rust_saml2_core::{
    C14nMode, DigestAlgorithm, IdpConfig, MAX_XML_DEPTH, Saml2Client, Saml2ClientConfig, Saml2Error,
    SignatureAlgorithm, SigningKey, SpConfig, X509Certificate, build_sp_metadata_at, canonicalize_node,
    canonicalize_xml, encode_redirect_payload, parse_and_verify_redirect_query, parse_idp_metadata,
    parse_strict_xml_default, rfc3986_encode, sign_enveloped_xml, validate_endpoint_url,
    validate_relay_state, verify_enveloped_signature,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};

const SP_ENTITY_ID: &str = "https://sp.example.com/saml2/metadata";
const SP_ACS_URL: &str = "https://sp.example.com/saml2/acs";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";
const IDP_SSO_URL: &str = "https://idp.example.com/sso";
const REQ_ID: &str = "_req_hardening_001";
const NOW: i64 = 1_796_640_000; // 2026-12-07T10:40:00Z

// ---------------------------------------------------------------------------------------------
// DER / key helpers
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

fn der_uint(be: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    if be.first().is_some_and(|b| b & 0x80 != 0) {
        body.push(0x00);
    }
    body.extend_from_slice(be);
    der_tlv(0x02, &body)
}

/// A structurally valid (unverified, self-issued) certificate around an arbitrary SPKI.
fn cert_der_with_spki(spki: &[u8]) -> Vec<u8> {
    let sig_alg = der_seq(&[&[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]]);
    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]);
    let serial = [0x02, 0x01, 0x01];
    let cn = der_seq(&[
        &[0x06, 0x03, 0x55, 0x04, 0x03],
        &der_tlv(0x0C, b"hardening.example.com"),
    ]);
    let name = der_seq(&[&der_tlv(0x31, &cn)]);
    let validity = der_seq(&[&der_tlv(0x17, b"260101000000Z"), &der_tlv(0x17, b"360101000000Z")]);
    let tbs = der_seq(&[&version, &serial, &sig_alg, &name, &validity, &name, spki]);
    der_seq(&[&tbs, &sig_alg, &der_bit_string(&[0u8; 8])])
}

const OID_RSA: [u8; 11] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const NULL: [u8; 2] = [0x05, 0x00];

fn rsa_spki(n: &[u8], e: &[u8], params: Option<&[u8]>) -> Vec<u8> {
    let alg = match params {
        Some(p) => der_seq(&[&OID_RSA, p]),
        None => der_seq(&[&OID_RSA]),
    };
    let key = der_seq(&[&der_uint(n), &der_uint(e)]);
    der_seq(&[&alg, &der_bit_string(&key)])
}

fn modulus_with_bits(bits: usize) -> Vec<u8> {
    let bytes = bits.div_ceil(8);
    let mut n = vec![0xA5u8; bytes];
    let top_bits = bits - (bytes - 1) * 8;
    n[0] = 1u8 << (top_bits - 1) | 0x01;
    let last = n.len() - 1;
    n[last] |= 1; // odd
    n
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

fn assertion_xml(id: &str, scd_in_response_to: Option<&str>) -> String {
    let irt = scd_in_response_to.map_or_else(String::new, |v| format!(" InResponseTo=\"{v}\""));
    format!(
        concat!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{id}\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\" Version=\"2.0\">",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "<saml:Subject><saml:NameID>alice@example.com</saml:NameID>",
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">",
            "<saml:SubjectConfirmationData{irt} NotOnOrAfter=\"2026-12-07T11:30:00Z\" Recipient=\"{acs}\"/>",
            "</saml:SubjectConfirmation></saml:Subject>",
            "<saml:Conditions NotBefore=\"2026-12-07T10:00:00Z\" NotOnOrAfter=\"2026-12-07T11:30:00Z\">",
            "<saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction>",
            "</saml:Conditions>",
            "<saml:AuthnStatement AuthnInstant=\"2026-12-07T10:39:50Z\" SessionIndex=\"_s1\"/>",
            "</saml:Assertion>"
        ),
        id = id,
        idp = IDP_ENTITY_ID,
        irt = irt,
        acs = SP_ACS_URL,
        sp = SP_ENTITY_ID,
    )
}

fn response_xml(in_response_to: Option<&str>, status: &str, body: &str) -> String {
    let irt = in_response_to.map_or_else(String::new, |v| format!(" InResponseTo=\"{v}\""));
    format!(
        concat!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ",
            "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_h1\" Version=\"2.0\" ",
            "IssueInstant=\"2026-12-07T10:39:50Z\" Destination=\"{acs}\"{irt}>",
            "<saml:Issuer>{idp}</saml:Issuer>",
            "<samlp:Status>{status}</samlp:Status>{body}</samlp:Response>"
        ),
        acs = SP_ACS_URL,
        irt = irt,
        idp = IDP_ENTITY_ID,
        status = status,
        body = body,
    )
}

const SUCCESS: &str = "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/>";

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

fn client(cert: X509Certificate, configure: impl FnOnce(&mut Saml2ClientConfig)) -> Saml2Client {
    let sp = SpConfig::new(SP_ENTITY_ID, SP_ACS_URL);
    let idp = IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert]);
    let mut cfg = Saml2ClientConfig::new(sp, idp);
    configure(&mut cfg);
    Saml2Client::new(cfg).expect("client")
}

// ---------------------------------------------------------------------------------------------
// XML parser limits
// ---------------------------------------------------------------------------------------------

#[test]
fn deep_nesting_is_rejected_before_tree_building() {
    let depth = 10_000;
    let xml = format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
    assert!(matches!(
        parse_strict_xml_default(&xml),
        Err(Saml2Error::XmlLimitExceeded(_))
    ));

    let ok = format!("{}{}", "<a>".repeat(MAX_XML_DEPTH), "</a>".repeat(MAX_XML_DEPTH));
    assert!(parse_strict_xml_default(&ok).is_ok());
    let over = format!(
        "{}{}",
        "<a>".repeat(MAX_XML_DEPTH + 1),
        "</a>".repeat(MAX_XML_DEPTH + 1)
    );
    assert!(matches!(
        parse_strict_xml_default(&over),
        Err(Saml2Error::XmlLimitExceeded(_))
    ));

    // Self-closing siblings and comments/CDATA containing '<' don't count as nesting.
    let flat = format!(
        "<r>{}<!-- <a><a><a> --><![CDATA[<a><a>]]></r>",
        "<a/>".repeat(5_000)
    );
    assert!(parse_strict_xml_default(&flat).is_ok());
}

#[test]
fn quadratic_namespace_inheritance_is_rejected() {
    // One wide parent with thousands of declarations and children that each declare one more.
    let decls: String = (0..3_000).map(|i| format!(" xmlns:p{i}=\"urn:p\"")).collect();
    let kids: String = (0..3_000).map(|i| format!("<k xmlns:q{i}=\"urn:q\"/>")).collect();
    let xml = format!("<r{decls}>{kids}</r>");
    assert!(xml.len() < 256 * 1024);
    assert!(matches!(
        parse_strict_xml_default(&xml),
        Err(Saml2Error::XmlLimitExceeded(_))
    ));

    // Ordinary per-AttributeValue xs/xsi declarations stay well within budget.
    let values: String = (0..500)
        .map(|_| "<v xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">x</v>")
        .collect();
    assert!(parse_strict_xml_default(&format!("<r xmlns=\"urn:r\">{values}</r>")).is_ok());
}

#[test]
fn dtd_entity_and_processing_instruction_variants_are_rejected() {
    for xml in [
        "<!DOCTYPE r [<!ENTITY x \"y\">]><r>&x;</r>",
        "<!doctype r><r/>",
        "<!DocType r SYSTEM \"file:///etc/passwd\"><r/>",
        "<r><!-- <!ENTITY e 'x'> --></r>",
        "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]><r>&lol2;</r>",
    ] {
        assert!(
            matches!(parse_strict_xml_default(xml), Err(Saml2Error::DtdForbidden)),
            "{xml}"
        );
    }
    for xml in [
        "<r><?php echo 1; ?></r>",
        "<?xml-stylesheet href=\"x\"?><r/>",
        "<r/><?pi?>",
    ] {
        assert!(parse_strict_xml_default(xml).is_err(), "{xml}");
    }
    assert!(parse_strict_xml_default("<?xml version=\"1.0\" encoding=\"UTF-8\"?><r/>").is_ok());
}

#[test]
fn empty_prefix_bindings_are_rejected() {
    // Found by fuzzing: `xmlns:p=""` is XML 1.1 only; roxmltree left `p:x` un-namespaced.
    for xml in [
        "<ns:r xmlns:ns=\"\"/>",
        "<ns:r xmlns=\"urn:d\" xmlns:ns=\"\" xmlns:extra=\"urn:extra\"><ns:c/></ns:r>",
        "<r xmlns:a=\"urn:a\"><c xmlns:a=\"\" a:x=\"1\"/></r>",
    ] {
        assert!(
            matches!(parse_strict_xml_default(xml), Err(Saml2Error::InvalidXml(_))),
            "{xml}"
        );
    }
}

#[test]
fn a_prefixed_attribute_named_xmlns_is_rejected() {
    // An attribute in the namespace of `p`; roxmltree reads it as `xmlns="..."`.
    for xml in [
        "<r xmlns:p=\"urn:p\" p:xmlns=\"urn:d\"/>",
        "<r xmlns:p=\"urn:p\"><c p:xmlns=\"urn:d\"/></r>",
        "<r xmlns:p=\"urn:p\"><c a=\"1\"\n\tp:xmlns = 'urn:d'>x</c></r>",
        "<p:r xmlns:p=\"urn:p\" xmlns=\"urn:o\" p:xmlns=\"urn:d\"/>",
        "<r xmlns:xmlns=\"urn:d\"/>",
    ] {
        assert!(
            matches!(parse_strict_xml_default(xml), Err(Saml2Error::InvalidXml(_))),
            "{xml}"
        );
    }

    // The same characters elsewhere are ordinary content.
    for xml in [
        "<r xmlns:p=\"urn:p\" a=\" p:xmlns='urn:d' \">p:xmlns=\"urn:d\"</r>",
        "<r xmlns:p=\"urn:p\"><!-- <c p:xmlns=\"urn:d\"/> --><![CDATA[<c p:xmlns=\"urn:d\"/>]]></r>",
        "<p:xmlns xmlns:p=\"urn:p\" a=\"1\"></p:xmlns>",
        "<p:xmlns xmlns:p=\"urn:p\" ></p:xmlns >",
        "<r xmlns:p=\"urn:p\" p:xmlnsx=\"1\" p:x=\"2\"/>",
    ] {
        assert!(parse_strict_xml_default(xml).is_ok(), "{xml}");
    }
}

#[test]
fn duplicate_ids_across_id_attribute_spellings_are_rejected() {
    for xml in [
        "<r ID=\"x\"><c ID=\"x\"/></r>",
        "<r ID=\"x\"><c Id=\"x\"/></r>",
        "<r id=\"x\"><c ID=\"x\"/></r>",
        "<r ID=\"x\"><c xml:id=\"x\"/></r>",
    ] {
        assert!(
            matches!(parse_strict_xml_default(xml), Err(Saml2Error::DuplicateId(_))),
            "{xml}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Exclusive C14N
// ---------------------------------------------------------------------------------------------

#[test]
fn c14n_spec_edge_cases() {
    // xml:* attributes are not inherited from ancestors in Exclusive C14N.
    let doc = parse_strict_xml_default("<r xml:lang=\"en\" xmlns:a=\"urn:a\"><a:c/></r>").unwrap();
    let c = doc.root_element().first_element_child().unwrap();
    let out = String::from_utf8(canonicalize_node(c, C14nMode::Exclusive, &[], &[]).unwrap()).unwrap();
    assert_eq!(out, "<a:c xmlns:a=\"urn:a\"></a:c>");

    // xmlns="" is rendered only when the nearest output ancestor rendered a non-empty default.
    assert_eq!(
        canonicalize_xml("<r xmlns=\"urn:d\"><c xmlns=\"\"/></r>", C14nMode::Exclusive, &[]).unwrap(),
        "<r xmlns=\"urn:d\"><c xmlns=\"\"></c></r>"
    );
    assert_eq!(
        canonicalize_xml(
            "<a:r xmlns:a=\"urn:a\"><c xmlns=\"\"/></a:r>",
            C14nMode::Exclusive,
            &[]
        )
        .unwrap(),
        "<a:r xmlns:a=\"urn:a\"><c></c></a:r>"
    );

    // PrefixList: #default, duplicates, unbound prefixes, and `xml`/`xmlns` are handled.
    assert_eq!(
        canonicalize_xml(
            "<r xmlns=\"urn:d\" xmlns:u=\"urn:u\" xmlns:v=\"urn:v\"><c/></r>",
            C14nMode::Exclusive,
            &["#default", "u", "u", "zz", "xml", "xmlns"],
        )
        .unwrap(),
        "<r xmlns=\"urn:d\" xmlns:u=\"urn:u\"><c></c></r>"
    );

    // Namespace and attribute sort order, escaping.
    assert_eq!(
        canonicalize_xml(
            "<r xmlns:b=\"urn:b\" xmlns:a=\"urn:a\" b:x=\"1\" a:y=\"&quot;&#9;&#10;&#13;\" z=\"&lt;&gt;\">&#13;&gt;&amp;</r>",
            C14nMode::Exclusive,
            &[],
        )
        .unwrap(),
        "<r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" z=\"&lt;>\" a:y=\"&quot;&#x9;&#xA;&#xD;\" b:x=\"1\">&#xD;&gt;&amp;</r>"
    );

    // Comments only in WithComments mode.
    let xml = "<r><!--c-->t</r>";
    assert_eq!(
        canonicalize_xml(xml, C14nMode::Exclusive, &[]).unwrap(),
        "<r>t</r>"
    );
    assert_eq!(
        canonicalize_xml(xml, C14nMode::ExclusiveWithComments, &[]).unwrap(),
        "<r><!--c-->t</r>"
    );
}

#[test]
fn c14n_output_amplification_and_prefix_list_are_bounded() {
    // An unused ancestor declaration with a long URI is re-rendered on every child.
    let uri = format!("urn:{}", "x".repeat(100_000));
    let kids = "<a:k/>".repeat(2_000);
    let xml = format!("<r xmlns:a=\"{uri}\"><w>{kids}</w></r>");
    let doc = parse_strict_xml_default(&xml).unwrap();
    let w = doc.root_element().first_element_child().unwrap();
    assert!(matches!(
        canonicalize_node(w, C14nMode::Exclusive, &[], &[]),
        Err(Saml2Error::XmlLimitExceeded(_))
    ));

    let many: Vec<String> = (0..65).map(|i| format!("p{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(canonicalize_xml("<r/>", C14nMode::Exclusive, &many).is_err());
}

#[test]
fn c14n_wide_namespace_fanout_stays_linear() {
    // One element renders many declarations; thousands of children must not clone them.
    let decls: String = (0..1_500)
        .map(|i| format!(" xmlns:p{i}=\"urn:p{i}\" p{i}:a=\"1\""))
        .collect();
    let kids = "<k/>".repeat(5_000);
    let xml = format!("<r{decls}>{kids}</r>");
    let start = std::time::Instant::now();
    let out = canonicalize_xml(&xml, C14nMode::Exclusive, &[]).unwrap();
    assert!(out.ends_with("<k></k></r>"));
    assert!(start.elapsed().as_secs() < 10);
}

// ---------------------------------------------------------------------------------------------
// XML-DSig structure
// ---------------------------------------------------------------------------------------------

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
fn signature_structure_must_match_the_schema_exactly() {
    let (key, cert) = ecdsa_p256();
    let signed = sign(&assertion_xml("_a1", Some(REQ_ID)), &key, &cert);
    verify_root(&signed, &cert).expect("baseline verifies");

    let enveloped =
        "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>";
    let exc = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>";
    let sig_method = "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>";
    let digest_method =
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>";

    let mutations: Vec<(&str, String)> = vec![
        // <ds:Object> outside SignedInfo leaves the signature itself valid: must still be rejected.
        ("object", signed.replacen("</ds:Signature>", "<ds:Object><x/></ds:Object></ds:Signature>", 1)),
        ("foreign child", signed.replacen("</ds:Signature>", "<evil xmlns=\"urn:e\"/></ds:Signature>", 1)),
        ("two KeyInfo", signed.replacen("</ds:Signature>", "<ds:KeyInfo></ds:KeyInfo></ds:Signature>", 1)),
        ("duplicate SignatureMethod", signed.replacen(sig_method, &format!("{sig_method}{sig_method}"), 1)),
        ("reordered SignedInfo", {
            let c14n = "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>";
            signed.replacen(&format!("{c14n}{sig_method}"), &format!("{sig_method}{c14n}"), 1)
        }),
        ("HMACOutputLength", signed.replacen(
            sig_method,
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"><ds:HMACOutputLength>8</ds:HMACOutputLength></ds:SignatureMethod>",
            1,
        )),
        ("duplicate DigestMethod", signed.replacen(digest_method, &format!("{digest_method}{digest_method}"), 1)),
        ("only enveloped", signed.replacen(exc, "", 1)),
        ("reversed transforms", signed.replacen(&format!("{enveloped}{exc}"), &format!("{exc}{enveloped}"), 1)),
        ("three transforms", signed.replacen(exc, &format!("{exc}{exc}"), 1)),
        ("inclusive c14n", signed.replacen(
            exc,
            "<ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:Transform>",
            1,
        )),
        ("xpath", signed.replacen(
            exc,
            "<ds:Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\"><ds:XPath>not(ancestor-or-self::ds:Signature)</ds:XPath></ds:Transform>",
            1,
        )),
        ("enveloped with params", signed.replacen(
            enveloped,
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"><x/></ds:Transform>",
            1,
        )),
        ("empty URI", signed.replacen("URI=\"#_a1\"", "URI=\"\"", 1)),
        ("external URI", signed.replacen("URI=\"#_a1\"", "URI=\"https://evil.example/a.xml\"", 1)),
        ("missing URI", signed.replacen(" URI=\"#_a1\"", "", 1)),
        ("two Transforms containers", signed.replacen("</ds:Transforms>", "</ds:Transforms><ds:Transforms></ds:Transforms>", 1)),
        ("two InclusiveNamespaces", signed.replacen(
            exc,
            "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"\"/><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"\"/></ds:Transform>",
            1,
        )),
        ("comment in DigestValue", signed.replacen("<ds:DigestValue>", "<ds:DigestValue><!---->", 1)),
        ("comment in SignatureValue", signed.replacen("<ds:SignatureValue>", "<ds:SignatureValue><!---->", 1)),
    ];

    for (label, xml) in mutations {
        assert_ne!(xml, signed, "mutation `{label}` did not apply");
        let err = verify_root(&xml, &cert).expect_err(label);
        assert!(
            matches!(
                err,
                Saml2Error::SignatureStructure(_)
                    | Saml2Error::UnsupportedTransform(_)
                    | Saml2Error::CommentSplitting(_)
            ),
            "`{label}` gave {err:?}"
        );
    }
}

#[test]
fn embedded_key_info_is_never_trusted() {
    let (_, cert) = ecdsa_p256();
    let (attacker_key, attacker_cert) = ecdsa_p256();
    // Signed by the attacker, carrying the attacker's certificate in <ds:KeyInfo>.
    let forged = sign(&assertion_xml("_a1", Some(REQ_ID)), &attacker_key, &attacker_cert);
    assert!(matches!(
        verify_root(&forged, &cert),
        Err(Saml2Error::InvalidSignature)
    ));
}

#[test]
fn enveloped_transform_excludes_only_the_signature_being_verified() {
    let (key, cert) = ecdsa_p256();
    let signed_assertion = sign(&assertion_xml("_a1", Some(REQ_ID)), &key, &cert);
    let signed_response = sign(
        &response_xml(Some(REQ_ID), SUCCESS, &signed_assertion),
        &key,
        &cert,
    );

    let both = client(cert.clone(), |c| c.security.want_messages_signed = true);
    let ok = both
        .process_response_xml_at(&signed_response, Some(REQ_ID), NOW)
        .expect("both signed");
    assert!(ok.response_signed && ok.assertion_signed);

    // The assertion's own <ds:Signature> is part of the Response digest: altering its KeyInfo
    // (not covered by the assertion's signature) must break the Response signature.
    let start = signed_response.rfind("<ds:KeyInfo>").unwrap();
    let mut tampered = signed_response.clone();
    tampered.insert_str(start + "<ds:KeyInfo>".len(), "<ds:KeyName>x</ds:KeyName>");
    assert!(matches!(
        both.process_response_xml_at(&tampered, Some(REQ_ID), NOW),
        Err(Saml2Error::DigestMismatch)
    ));
}

#[test]
fn message_signed_only_still_extracts_from_the_single_direct_assertion() {
    let (key, cert) = ecdsa_p256();
    let signed_response = sign(
        &response_xml(Some(REQ_ID), SUCCESS, &assertion_xml("_a1", Some(REQ_ID))),
        &key,
        &cert,
    );
    let msg_only = client(cert, |c| {
        c.security.want_messages_signed = true;
        c.security.want_assertions_signed = false;
    });
    let ok = msg_only
        .process_response_xml_at(&signed_response, Some(REQ_ID), NOW)
        .expect("message signed");
    assert!(ok.response_signed && !ok.assertion_signed);
    assert_eq!(ok.assertion_id, "_a1");

    // An extra unsigned assertion anywhere is rejected even though the Response is signed.
    let extra = signed_response.replacen(
        "</samlp:Response>",
        &format!("{}</samlp:Response>", assertion_xml("_a2", Some(REQ_ID))),
        1,
    );
    assert!(matches!(
        msg_only.process_response_xml_at(&extra, Some(REQ_ID), NOW),
        Err(Saml2Error::MultipleAssertions(2))
    ));
}

#[test]
fn signed_response_requires_destination() {
    let (key, cert) = ecdsa_p256();
    let xml = response_xml(Some(REQ_ID), SUCCESS, &assertion_xml("_a1", Some(REQ_ID))).replacen(
        &format!(" Destination=\"{SP_ACS_URL}\""),
        "",
        1,
    );
    let signed = sign(&xml, &key, &cert);
    let msg_only = client(cert, |c| {
        c.security.want_messages_signed = true;
        c.security.want_assertions_signed = false;
    });
    assert!(matches!(
        msg_only.process_response_xml_at(&signed, Some(REQ_ID), NOW),
        Err(Saml2Error::InvalidDestination { .. })
    ));
}

// ---------------------------------------------------------------------------------------------
// Protocol checks
// ---------------------------------------------------------------------------------------------

#[test]
fn unsolicited_response_cannot_replay_a_solicited_assertion() {
    let (key, cert) = ecdsa_p256();
    let unsolicited = client(cert, |c| c.security.allow_unsolicited_responses = true);

    // Signed assertion issued for an SP-initiated login (SCD InResponseTo), Response-level
    // InResponseTo stripped by the attacker.
    let solicited = sign(
        &assertion_xml("_a1", Some(REQ_ID)),
        &key,
        &cert_clone(&unsolicited),
    );
    let replay = response_xml(None, SUCCESS, &solicited);
    assert!(matches!(
        unsolicited.process_response_xml_at(&replay, None, NOW),
        Err(Saml2Error::InvalidInResponseTo { .. })
    ));

    // A genuine IdP-initiated assertion (no InResponseTo anywhere) is accepted.
    let idp_initiated = sign(&assertion_xml("_a2", None), &key, &cert_clone(&unsolicited));
    let ok = unsolicited
        .process_response_xml_at(&response_xml(None, SUCCESS, &idp_initiated), None, NOW)
        .expect("IdP-initiated");
    assert_eq!(ok.in_response_to, None);
}

fn cert_clone(client: &Saml2Client) -> X509Certificate {
    client.config().idp.certificates[0].clone()
}

#[test]
fn success_with_nested_error_status_is_rejected() {
    let (key, cert) = ecdsa_p256();
    let assertion = sign(&assertion_xml("_a1", Some(REQ_ID)), &key, &cert);
    let c = client(cert, |_| {});
    let nested = "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:AuthnFailed\"/></samlp:StatusCode>";
    let err = c
        .process_response_xml_at(&response_xml(Some(REQ_ID), nested, &assertion), Some(REQ_ID), NOW)
        .expect_err("nested error");
    assert!(
        matches!(err, Saml2Error::StatusNotSuccess { ref status_code, .. } if status_code.ends_with("AuthnFailed"))
    );
    c.process_response_xml_at(
        &response_xml(Some(REQ_ID), SUCCESS, &assertion),
        Some(REQ_ID),
        NOW,
    )
    .expect("plain success");
}

#[test]
fn comment_splitting_in_issuer_and_audience_is_rejected() {
    let (key, cert) = ecdsa_p256();
    let c = client(cert.clone(), |_| {});
    for (from, to) in [
        (
            format!("<saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>"),
            "<saml:Issuer>https://idp.example.com<!---->/metadata</saml:Issuer>".to_owned(),
        ),
        (
            format!("<saml:Audience>{SP_ENTITY_ID}</saml:Audience>"),
            "<saml:Audience>https://sp.example.com<!---->/saml2/metadata</saml:Audience>".to_owned(),
        ),
    ] {
        let signed = sign(
            &assertion_xml("_a1", Some(REQ_ID)).replacen(&from, &to, 1),
            &key,
            &cert,
        );
        let err = c
            .process_response_xml_at(&response_xml(Some(REQ_ID), SUCCESS, &signed), Some(REQ_ID), NOW)
            .expect_err("comment split");
        assert!(matches!(err, Saml2Error::CommentSplitting(_)), "{err:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// X.509 / SPKI
// ---------------------------------------------------------------------------------------------

#[test]
fn rsa_key_bounds_exponent_and_parameters_are_enforced() {
    let e = [0x01, 0x00, 0x01];
    let parse = |spki: Vec<u8>| X509Certificate::from_der(&cert_der_with_spki(&spki));

    assert!(parse(rsa_spki(&modulus_with_bits(2048), &e, Some(&NULL))).is_ok());
    assert!(parse(rsa_spki(&modulus_with_bits(4096), &e, None)).is_ok());
    assert!(parse(rsa_spki(&modulus_with_bits(8192), &e, Some(&NULL))).is_ok());

    // 256 bytes but only 2047 significant bits, and an oversized modulus.
    assert!(matches!(
        parse(rsa_spki(&modulus_with_bits(2047), &e, Some(&NULL))),
        Err(Saml2Error::InvalidKey(_))
    ));
    assert!(matches!(
        parse(rsa_spki(&modulus_with_bits(8200), &e, Some(&NULL))),
        Err(Saml2Error::InvalidKey(_))
    ));
    assert!(matches!(
        parse(rsa_spki(&modulus_with_bits(1024), &e, Some(&NULL))),
        Err(Saml2Error::InvalidKey(_))
    ));

    // Bad exponents.
    for bad_e in [
        &[0x01][..],
        &[0x02],
        &[0x01, 0x00, 0x00],
        &[0x04, 0x00, 0x00, 0x00, 0x01],
    ] {
        assert!(
            parse(rsa_spki(&modulus_with_bits(2048), bad_e, None)).is_err(),
            "{bad_e:?}"
        );
    }

    // rsaEncryption with non-NULL parameters.
    let oid_param = [0x06, 0x03, 0x2A, 0x03, 0x04];
    assert!(parse(rsa_spki(&modulus_with_bits(2048), &e, Some(&oid_param))).is_err());

    // Unknown / parameterized algorithms (RSASSA-PSS, Ed25519) and unsupported curves.
    let pss = der_seq(&[
        &der_seq(&[&[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A]]),
        &der_bit_string(&[0u8; 32]),
    ]);
    assert!(parse(pss).is_err());
    let ed25519 = der_seq(&[
        &der_seq(&[&[0x06, 0x03, 0x2B, 0x65, 0x70]]),
        &der_bit_string(&[0u8; 32]),
    ]);
    assert!(parse(ed25519).is_err());
    let p521 = der_seq(&[
        &der_seq(&[
            &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01],
            &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23],
        ]),
        &der_bit_string(&[0x04; 133]),
    ]);
    assert!(parse(p521).is_err());

    // Trailing bytes after the certificate.
    let mut trailing = cert_der_with_spki(&rsa_spki(&modulus_with_bits(2048), &e, None));
    trailing.push(0);
    assert!(X509Certificate::from_der(&trailing).is_err());
}

// ---------------------------------------------------------------------------------------------
// HTTP-Redirect, RelayState, endpoints, metadata
// ---------------------------------------------------------------------------------------------

#[test]
fn redirect_query_smuggling_is_rejected() {
    let payload = rfc3986_encode(&encode_redirect_payload("<x/>").unwrap());
    let parse = |q: &str| {
        parse_and_verify_redirect_query(
            q,
            "SAMLRequest",
            false,
            &[],
            &SignatureAlgorithm::default_allowed(),
            4096,
            4096,
        )
    };

    parse(&format!("SAMLRequest={payload}")).expect("plain unsigned query");
    let ok = parse(&format!("SAMLRequest={payload}&foo=bar")).expect("unknown params ignored");
    assert_eq!(ok.relay_state, None);

    for q in [
        format!("SAMLRequest={payload}&SAML%52equest={payload}"),
        format!("SAML%52equest={payload}"),
        format!("SAMLRequest={payload}&Sig%41lg=x&Signature=y"),
        format!("SAMLRequest={payload}&Relay%53tate=%2F"),
        format!("SAMLRequest={payload}&SAMLResponse={payload}"),
        format!("SAMLRequest={payload}&SAMLRequest={payload}"),
        format!("SAMLRequest={payload}&RelayState=a&RelayState=b"),
        format!("SAMLRequest={payload}&SigAlg=a&SigAlg=b&Signature=c"),
    ] {
        assert!(matches!(parse(&q), Err(Saml2Error::InvalidBinding(_))), "{q}");
    }

    // Weak or unknown SigAlg is rejected before any key is used.
    let (_, cert) = ecdsa_p256();
    for alg in [
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    ] {
        let q = format!(
            "SAMLRequest={payload}&SigAlg={}&Signature=AAAA",
            rfc3986_encode(alg)
        );
        let res = parse_and_verify_redirect_query(
            &q,
            "SAMLRequest",
            true,
            std::slice::from_ref(&cert),
            &SignatureAlgorithm::default_allowed(),
            4096,
            4096,
        );
        assert!(matches!(res, Err(Saml2Error::UnsupportedAlgorithm(_))), "{alg}");
    }
}

#[test]
fn relay_state_rejects_redirect_tricks_and_normalizes() {
    let allowed = ["https://app.example.com"];
    for bad in [
        "//evil.example",
        "\\/evil.example",
        "/\\evil.example",
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,x",
        "/ok\r\nSet-Cookie: x=1",
        "/ok\u{0}",
        " /ok",
        "/ok ",
        "https://evil.example/",
        "https://app.example.com@evil.example/",
        "https://user:pw@app.example.com/",
        "dashboard",
    ] {
        assert!(validate_relay_state(bad, &allowed).is_err(), "{bad:?}");
    }
    assert_eq!(
        validate_relay_state("https:app.example.com/x", &allowed).unwrap(),
        "https://app.example.com/x"
    );
    assert_eq!(
        validate_relay_state("/a/b?c=d#e", &allowed).unwrap(),
        "/a/b?c=d#e"
    );
}

#[test]
fn endpoint_urls_must_be_https_absolute() {
    for bad in [
        "javascript:alert(1)",
        "data:text/html,x",
        "/relative",
        "ftp://idp.example.com",
        "https://u:p@idp.example.com/",
        "https://idp.example.com/#f",
        "https:/idp.example.com/sso",
        "https:idp.example.com/sso",
        "https:\\\\idp.example.com/sso",
        "https://idp.example.com\\@evil.example/",
        " https://idp.example.com/",
    ] {
        assert!(validate_endpoint_url(bad, "x", true).is_err(), "{bad}");
    }
    assert!(validate_endpoint_url("http://idp.example.com/sso", "x", false).is_err());
    assert!(validate_endpoint_url("http://idp.example.com/sso", "x", true).is_ok());
    for loopback in [
        "http://localhost/acs",
        "http://127.0.0.1:8000/acs",
        "http://[::1]/acs",
    ] {
        assert!(validate_endpoint_url(loopback, "x", false).is_ok(), "{loopback}");
    }

    let (_, cert) = ecdsa_p256();
    let sp = SpConfig::new(SP_ENTITY_ID, SP_ACS_URL);
    let idp = IdpConfig::new(IDP_ENTITY_ID, "javascript:alert(1)", vec![cert.clone()]);
    assert!(matches!(
        Saml2Client::new(Saml2ClientConfig::new(sp, idp)),
        Err(Saml2Error::Configuration(_))
    ));

    let sp = SpConfig::new(SP_ENTITY_ID, "http://sp.example.com/acs");
    let idp = IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert.clone()]);
    let mut cfg = Saml2ClientConfig::new(sp, idp);
    assert!(Saml2Client::new(cfg.clone()).is_err());
    cfg.security.allow_insecure_http_endpoints = true;
    assert!(Saml2Client::new(cfg).is_ok());
}

#[test]
fn idp_metadata_rejects_script_endpoints() {
    let meta = |loc: &str| {
        format!(
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{IDP_ENTITY_ID}\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"{loc}\"/></md:IDPSSODescriptor></md:EntityDescriptor>"
        )
    };
    assert!(parse_idp_metadata(&meta(IDP_SSO_URL)).is_ok());
    for bad in ["javascript:alert(1)", "data:text/html,x", "/sso"] {
        assert!(
            matches!(
                parse_idp_metadata(&meta(bad)),
                Err(Saml2Error::InvalidMetadata(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn sp_metadata_escapes_every_configured_value() {
    let (key, cert) = ecdsa_p256();
    let evil_entity = "https://sp.example.com/\"><md:Evil/><x a=\"";
    let mut sp = SpConfig::new(evil_entity, "https://sp.example.com/acs?a=1&b=\"2\"");
    sp.sls_url = Some("https://sp.example.com/sls?<x>".to_owned());
    sp.name_id_format = "urn:x</md:NameIDFormat><md:Evil/>".to_owned();
    sp.certificate = Some(cert.clone());
    sp.private_key = Some(key);
    let idp = IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert]);
    let mut cfg = Saml2ClientConfig::new(sp, idp);
    cfg.security.sign_metadata = true;
    cfg.security.signature_algorithm = SignatureAlgorithm::EcdsaSha256;

    let xml = build_sp_metadata_at(&cfg, Some(NOW), Some(60), Some("_md\"1")).expect("metadata");
    let doc = parse_strict_xml_default(&xml).expect("metadata stays well-formed");
    let root = doc.root_element();
    assert_eq!(root.attribute("entityID"), Some(evil_entity));
    assert!(!doc.descendants().any(|n| n.tag_name().name() == "Evil"));
    verify_root(&xml, &cfg.idp.certificates[0]).expect("signed metadata verifies with escaped ID");
}

// ---------------------------------------------------------------------------------------------
// Secrets and error rendering
// ---------------------------------------------------------------------------------------------

#[test]
fn errors_escape_control_characters_and_truncate() {
    let err = Saml2Error::InvalidIssuer {
        expected: IDP_ENTITY_ID.to_owned(),
        actual: format!("evil\r\n2026-12-07 INFO forged log line{}", "A".repeat(10_000)),
    };
    let shown = err.to_string();
    assert!(!shown.contains('\n') && !shown.contains('\r'));
    assert!(shown.contains("\\r\\n"));
    assert!(shown.len() < 1_000);
}

#[test]
fn private_keys_never_appear_in_debug_or_errors() {
    let (key, cert) = ecdsa_p256();
    let mut sp = SpConfig::new(SP_ENTITY_ID, SP_ACS_URL);
    sp.private_key = Some(key);
    let cfg = Saml2ClientConfig::new(sp, IdpConfig::new(IDP_ENTITY_ID, IDP_SSO_URL, vec![cert]));
    let client = Saml2Client::new(cfg).unwrap();
    let dbg = format!("{client:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("PRIVATE KEY"));

    let secret_pem = "-----BEGIN PRIVATE KEY-----\nU0VDUkVUX0tFWV9NQVRFUklBTA==\n-----END PRIVATE KEY-----";
    let err = SigningKey::from_pem(secret_pem).expect_err("not a key");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("U0VDUkVUX0tFWV9NQVRFUklBTA"));
    let err = SigningKey::from_pem("not pem at all SECRETVALUE").expect_err("not pem");
    assert!(!format!("{err} {err:?}").contains("SECRETVALUE"));
}

#[test]
fn repeated_attribute_names_are_rejected_by_default() {
    let (key, cert) = ecdsa_p256();
    let statement = concat!(
        "<saml:AttributeStatement>",
        "<saml:Attribute Name=\"role\" FriendlyName=\"r\"><saml:AttributeValue>user</saml:AttributeValue></saml:Attribute>",
        "<saml:Attribute Name=\"role\"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>",
        "</saml:AttributeStatement></saml:Assertion>"
    );
    let signed = sign(
        &assertion_xml("_a1", Some(REQ_ID)).replacen("</saml:Assertion>", statement, 1),
        &key,
        &cert,
    );
    let response = response_xml(Some(REQ_ID), SUCCESS, &signed);

    let strict = client(cert.clone(), |_| {});
    assert!(matches!(
        strict.process_response_xml_at(&response, Some(REQ_ID), NOW),
        Err(Saml2Error::DuplicateAttributeName(ref name)) if name == "role"
    ));

    let merging = client(cert, |c| c.security.allow_repeat_attribute_name = true);
    let ok = merging
        .process_response_xml_at(&response, Some(REQ_ID), NOW)
        .expect("merged");
    assert_eq!(
        ok.attribute("role"),
        Some(&["user".to_owned(), "admin".to_owned()][..])
    );
}
