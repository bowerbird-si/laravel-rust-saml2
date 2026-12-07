//! Differential PHP 8.4 (`onelogin/php-saml 4.6.0`) conformance test suite.
//!
//! Verifies byte-for-byte Exclusive C14N parity, cross-implementation XML-DSig & SAML Response
//! verification, IdP metadata parsing parity, and AuthnRequest HTTP-Redirect encoding parity.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use laravel_rust_saml2_core::{
    AuthnRequestOptions, C14nMode, IdpConfig, IdpMetadataParseOptions, RequestedAuthnContext, Saml2Client,
    Saml2ClientConfig, SpConfig, X509Certificate, build_redirect_url, canonicalize_element_by_id,
    canonicalize_xml, decode_redirect_payload, encode_redirect_payload, parse_idp_metadata_with_options,
    parse_strict_xml_default,
};
use serde_json::Value;

const C14N_FIXTURE: &str = include_str!("../../../conformance/fixtures/c14n.json");
const RESPONSE_FIXTURE: &str = include_str!("../../../conformance/fixtures/response.json");
const METADATA_FIXTURE: &str = include_str!("../../../conformance/fixtures/metadata.json");
const AUTHN_REQUEST_FIXTURE: &str = include_str!("../../../conformance/fixtures/authn_request.json");

const EXPECTED_TOTAL_FIXTURES: usize = 34;

fn parse_fixture(raw: &str) -> Value {
    serde_json::from_str(raw).expect("valid conformance fixture JSON")
}

#[test]
fn conformance_total_fixture_count_matches_parity_contract() {
    let total: usize = [
        C14N_FIXTURE,
        RESPONSE_FIXTURE,
        METADATA_FIXTURE,
        AUTHN_REQUEST_FIXTURE,
    ]
    .iter()
    .map(|raw| parse_fixture(raw)["cases"].as_array().expect("cases array").len())
    .sum();
    assert_eq!(total, EXPECTED_TOTAL_FIXTURES);
}

#[test]
fn conformance_c14n_group() {
    let fixture = parse_fixture(C14N_FIXTURE);
    let cases = fixture["cases"].as_array().expect("c14n cases array");
    assert_eq!(cases.len(), 18);

    for case in cases {
        let id = case["id"].as_str().expect("case id");
        let input = &case["input"];
        let expected = case["expected"]["canonical"]
            .as_str()
            .expect("expected canonical XML");

        let xml = input["xml"].as_str().expect("xml input");
        let with_comments = input["with_comments"].as_bool().expect("with_comments");
        let mode = if with_comments {
            C14nMode::ExclusiveWithComments
        } else {
            C14nMode::Exclusive
        };
        let prefixes: Vec<&str> = input["inclusive_prefixes"]
            .as_array()
            .expect("inclusive_prefixes")
            .iter()
            .map(|v| v.as_str().expect("prefix string"))
            .collect();

        let actual = match input["target_id"].as_str() {
            Some(target_id) => canonicalize_element_by_id(xml, target_id, mode, &prefixes),
            None => canonicalize_xml(xml, mode, &prefixes),
        }
        .unwrap_or_else(|err| panic!("C14N failed for case `{id}`: {err}"));

        assert_eq!(
            actual, expected,
            "Exclusive C14N byte mismatch for PHP 8.4 fixture `{id}`"
        );
    }
}

#[test]
fn conformance_response_group() {
    let fixture = parse_fixture(RESPONSE_FIXTURE);
    let cases = fixture["cases"].as_array().expect("response cases array");
    assert_eq!(cases.len(), 6);

    for case in cases {
        let id = case["id"].as_str().expect("case id");
        let input = &case["input"];
        let expected = &case["expected"];

        let sp = SpConfig::new(
            expected["sp_entity_id"].as_str().expect("sp_entity_id"),
            expected["sp_acs_url"].as_str().expect("sp_acs_url"),
        );
        let idp_cert =
            X509Certificate::from_pem_or_base64(expected["idp_cert_pem"].as_str().expect("idp_cert_pem"))
                .unwrap_or_else(|err| panic!("failed to parse IdP cert for `{id}`: {err}"));
        let idp = IdpConfig::new(
            expected["idp_entity_id"].as_str().expect("idp_entity_id"),
            "https://idp.example.com/sso",
            vec![idp_cert],
        );

        let mut cfg = Saml2ClientConfig::new(sp, idp);
        cfg.security.want_messages_signed = input["sign_response"].as_bool().expect("sign_response");
        cfg.security.want_assertions_signed = input["sign_assertion"].as_bool().expect("sign_assertion");

        let client =
            Saml2Client::new(cfg).unwrap_or_else(|err| panic!("client config invalid for `{id}`: {err}"));

        let saml_response_b64 = expected["saml_response_base64"]
            .as_str()
            .expect("saml_response_base64");
        let in_response_to = input["in_response_to"].as_str().expect("in_response_to");
        let now = expected["now_unix_secs"].as_i64().expect("now_unix_secs");

        let assertion = client
            .process_response_at(saml_response_b64, Some(in_response_to), now)
            .unwrap_or_else(|err| panic!("Rust failed to verify PHP-signed SAML Response `{id}`: {err}"));

        assert_eq!(
            assertion.response_id,
            expected["response_id"].as_str().expect("response_id"),
            "response_id mismatch for `{id}`"
        );
        assert_eq!(
            assertion.assertion_id,
            expected["assertion_id"].as_str().expect("assertion_id"),
            "assertion_id mismatch for `{id}`"
        );
        assert_eq!(
            assertion.issuer,
            expected["idp_entity_id"].as_str().expect("idp_entity_id"),
            "issuer mismatch for `{id}`"
        );
        assert_eq!(
            assertion.name_id,
            expected["name_id"].as_str().expect("name_id"),
            "name_id mismatch for `{id}`"
        );
        assert_eq!(
            assertion.name_id_format.as_deref(),
            expected["name_id_format"].as_str(),
            "name_id_format mismatch for `{id}`"
        );
        assert_eq!(
            assertion.session_index.as_deref(),
            expected["session_index"].as_str(),
            "session_index mismatch for `{id}`"
        );
        assert_eq!(
            assertion.response_signed,
            input["sign_response"].as_bool().expect("sign_response"),
            "response_signed mismatch for `{id}`"
        );
        assert_eq!(
            assertion.assertion_signed,
            input["sign_assertion"].as_bool().expect("sign_assertion"),
            "assertion_signed mismatch for `{id}`"
        );

        let expected_attrs = json_to_string_map(&expected["attributes"]);
        assert_eq!(
            assertion.attributes, expected_attrs,
            "attributes mismatch for `{id}`"
        );

        let expected_friendly = json_to_string_map(&expected["friendly_attributes"]);
        assert_eq!(
            assertion.friendly_attributes, expected_friendly,
            "friendly_attributes mismatch for `{id}`"
        );
    }
}

#[test]
fn conformance_metadata_group() {
    let fixture = parse_fixture(METADATA_FIXTURE);
    let cases = fixture["cases"].as_array().expect("metadata cases array");
    assert_eq!(cases.len(), 5);

    for case in cases {
        let id = case["id"].as_str().expect("case id");
        let input = &case["input"];
        let expected = &case["expected"];

        let opts = IdpMetadataParseOptions {
            entity_id: input["entity_id"].as_str().map(ToOwned::to_owned),
            desired_sso_binding: input["desired_sso_binding"]
                .as_str()
                .expect("desired_sso_binding")
                .to_owned(),
            desired_slo_binding: input["desired_slo_binding"]
                .as_str()
                .expect("desired_slo_binding")
                .to_owned(),
            desired_name_id_format: input["desired_name_id_format"].as_str().map(ToOwned::to_owned),
            ..IdpMetadataParseOptions::default()
        };

        let parsed = parse_idp_metadata_with_options(input["xml"].as_str().expect("metadata xml"), &opts)
            .unwrap_or_else(|err| panic!("metadata parse failed for `{id}`: {err}"));

        assert_eq!(
            parsed.entity_id,
            expected["entity_id"].as_str().expect("entity_id"),
            "entity_id mismatch for `{id}`"
        );
        assert_eq!(
            parsed.sso_service.as_ref().map(|e| e.location.as_str()),
            expected["sso_url"].as_str(),
            "sso_url mismatch for `{id}`"
        );
        assert_eq!(
            parsed.sso_service.as_ref().map(|e| e.binding.as_str()),
            expected["sso_binding"].as_str(),
            "sso_binding mismatch for `{id}`"
        );
        assert_eq!(
            parsed.slo_service.as_ref().map(|e| e.location.as_str()),
            expected["slo_url"].as_str(),
            "slo_url mismatch for `{id}`"
        );
        assert_eq!(
            parsed
                .slo_service
                .as_ref()
                .and_then(|e| e.response_location.as_deref()),
            expected["slo_response_url"].as_str(),
            "slo_response_url mismatch for `{id}`"
        );
        assert_eq!(
            parsed.slo_service.as_ref().map(|e| e.binding.as_str()),
            expected["slo_binding"].as_str(),
            "slo_binding mismatch for `{id}`"
        );
        assert_eq!(
            parsed.name_id_format.as_deref(),
            expected["name_id_format"].as_str(),
            "name_id_format mismatch for `{id}`"
        );

        let actual_signing: Vec<String> = parsed
            .signing_certificates
            .iter()
            .map(X509Certificate::to_base64)
            .collect();
        let expected_signing: Vec<String> = expected["signing_certs"]
            .as_array()
            .expect("signing_certs")
            .iter()
            .map(|v| v.as_str().expect("cert str").to_owned())
            .collect();
        assert_eq!(
            actual_signing, expected_signing,
            "signing_certs mismatch for `{id}`"
        );

        let actual_encryption: Vec<String> = parsed
            .encryption_certificates
            .iter()
            .map(X509Certificate::to_base64)
            .collect();
        let expected_encryption: Vec<String> = expected["encryption_certs"]
            .as_array()
            .expect("encryption_certs")
            .iter()
            .map(|v| v.as_str().expect("cert str").to_owned())
            .collect();
        assert_eq!(
            actual_encryption, expected_encryption,
            "encryption_certs mismatch for `{id}`"
        );
    }
}

#[test]
fn conformance_authn_request_group() {
    let fixture = parse_fixture(AUTHN_REQUEST_FIXTURE);
    let cases = fixture["cases"].as_array().expect("authn_request cases array");
    assert_eq!(cases.len(), 5);

    // Pull a valid public cert from response fixtures for constructing Saml2Client.
    let resp_fixture = parse_fixture(RESPONSE_FIXTURE);
    let cert_pem = resp_fixture["cases"][0]["expected"]["idp_cert_pem"]
        .as_str()
        .expect("idp_cert_pem");
    let idp_cert = X509Certificate::from_pem_or_base64(cert_pem).expect("valid cert");

    for case in cases {
        let id = case["id"].as_str().expect("case id");
        let input = &case["input"];
        let expected = &case["expected"];

        let php_xml = expected["xml"].as_str().expect("php xml");
        let php_deflated_b64 = expected["deflated_base64"].as_str().expect("deflated_base64");
        let php_redirect_url = expected["redirect_url"].as_str().expect("redirect_url");

        // 1. Rust must inflate PHP's deflated+Base64 AuthnRequest back to exact PHP XML.
        let inflated = decode_redirect_payload(php_deflated_b64, 256 * 1024, 512 * 1024)
            .unwrap_or_else(|err| panic!("failed to inflate PHP AuthnRequest `{id}`: {err}"));
        assert_eq!(inflated, php_xml, "inflated XML mismatch for `{id}`");

        // 2. Rust's HTTP-Redirect encoder on the same XML must inflate identically and produce
        //    the same query parameter structure and RelayState encoding as PHP.
        let rust_b64 = encode_redirect_payload(php_xml).expect("rust deflate");
        let rust_inflated =
            decode_redirect_payload(&rust_b64, 256 * 1024, 512 * 1024).expect("rust inflate roundtrip");
        assert_eq!(rust_inflated, php_xml);

        let idp_sso_url = input["idp_sso_url"].as_str().expect("idp_sso_url");
        let relay_state = input["relay_state"].as_str();
        let rust_redirect = build_redirect_url(idp_sso_url, "SAMLRequest", php_xml, relay_state, None, None)
            .expect("build_redirect_url");

        let php_parsed = url::Url::parse(php_redirect_url).expect("php redirect URL");
        let rust_parsed = url::Url::parse(&rust_redirect).expect("rust redirect URL");
        assert_eq!(php_parsed.origin(), rust_parsed.origin());
        assert_eq!(php_parsed.path(), rust_parsed.path());

        let php_params: BTreeMap<String, String> = php_parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let rust_params: BTreeMap<String, String> = rust_parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        assert_eq!(
            php_params.get("RelayState"),
            rust_params.get("RelayState"),
            "RelayState mismatch for `{id}`"
        );
        assert_eq!(
            php_params.get("tenant"),
            rust_params.get("tenant"),
            "preserved query param mismatch for `{id}`"
        );
        assert_eq!(
            decode_redirect_payload(
                rust_params.get("SAMLRequest").expect("SAMLRequest param"),
                256 * 1024,
                512 * 1024
            )
            .expect("inflate rust param"),
            php_xml
        );

        // 3. Build an AuthnRequest via Rust Saml2Client with identical options and verify
        //    structural equivalence to PHP's generated AuthnRequest XML.
        let sp = SpConfig::new(
            "https://sp.example.com/saml2/metadata",
            "https://sp.example.com/saml2/acs",
        );
        let idp = IdpConfig::new(
            "https://idp.example.com/metadata",
            idp_sso_url,
            vec![idp_cert.clone()],
        );
        let mut cfg = Saml2ClientConfig::new(sp, idp);
        cfg.security.requested_authn_context = match &input["requested_authn_context"] {
            Value::Bool(true) => RequestedAuthnContext::Default,
            Value::Bool(false) => RequestedAuthnContext::Disabled,
            Value::Array(arr) => RequestedAuthnContext::Exact(
                arr.iter()
                    .map(|v| v.as_str().expect("ctx uri").to_owned())
                    .collect(),
            ),
            other => panic!("unexpected requested_authn_context: {other}"),
        };

        let client = Saml2Client::new(cfg).expect("valid client");
        let mut req_opts = AuthnRequestOptions::new();
        req_opts.force_authn = input["force_authn"].as_bool().expect("force_authn");
        req_opts.is_passive = input["is_passive"].as_bool().expect("is_passive");
        req_opts.set_name_id_policy = input["set_name_id_policy"].as_bool().expect("set_name_id_policy");
        req_opts.relay_state = relay_state.map(ToOwned::to_owned);

        let built = client.build_authn_request(&req_opts).expect("build authn");
        let rust_doc = parse_strict_xml_default(&built.xml).expect("parse rust authn XML");
        let php_doc = parse_strict_xml_default(php_xml).expect("parse php authn XML");

        let r_root = rust_doc.root_element();
        let p_root = php_doc.root_element();
        assert_eq!(r_root.tag_name().name(), p_root.tag_name().name());
        assert_eq!(r_root.attribute("Version"), p_root.attribute("Version"));
        assert_eq!(r_root.attribute("Destination"), p_root.attribute("Destination"));
        assert_eq!(
            r_root.attribute("ProtocolBinding"),
            p_root.attribute("ProtocolBinding")
        );
        assert_eq!(
            r_root.attribute("AssertionConsumerServiceURL"),
            p_root.attribute("AssertionConsumerServiceURL")
        );
        assert_eq!(r_root.attribute("ForceAuthn"), p_root.attribute("ForceAuthn"));
        assert_eq!(r_root.attribute("IsPassive"), p_root.attribute("IsPassive"));

        let r_has_nid_policy = r_root
            .children()
            .any(|n| n.is_element() && n.tag_name().name() == "NameIDPolicy");
        let p_has_nid_policy = p_root
            .children()
            .any(|n| n.is_element() && n.tag_name().name() == "NameIDPolicy");
        assert_eq!(r_has_nid_policy, p_has_nid_policy);

        let r_ctx_refs: Vec<&str> = rust_doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "AuthnContextClassRef")
            .filter_map(|n| n.text())
            .collect();
        let p_ctx_refs: Vec<&str> = php_doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "AuthnContextClassRef")
            .filter_map(|n| n.text())
            .collect();
        assert_eq!(r_ctx_refs, p_ctx_refs, "AuthnContextClassRef mismatch for `{id}`");
    }
}

fn json_to_string_map(val: &Value) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            let items = v
                .as_array()
                .expect("attribute value array")
                .iter()
                .map(|item| item.as_str().expect("attr str").to_owned())
                .collect();
            map.insert(k.clone(), items);
        }
    }
    map
}
