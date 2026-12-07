//! Arbitrary and mutated SAML responses through `Saml2Client::process_response_xml_at` /
//! `process_response_at` (strict XML parsing, XSW structure checks, XML-DSig verification against
//! the pinned PHP conformance IdP certificate, and claim validation).
//!
//! Input layout: `flags`, `request selector`, then the response (raw XML, or Base64 when flag
//! bit 4 is set).
//!
//! Oracle: the fuzzer cannot forge an RSA signature, so every accepted assertion must carry
//! exactly the claims of one of the genuinely signed PHP fixture assertions with the same `ID`.
//! Anything else is a signature bypass or a wrapping attack. Never panics.

#![no_main]

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use laravel_rust_saml2_core::{
    IdpConfig, Saml2Client, Saml2ClientConfig, SamlAssertion, SpConfig, X509Certificate,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const RESPONSES: &str = include_str!("../../conformance/fixtures/response.json");

struct Harness {
    /// Clients indexed by the low 3 flag bits: messages signed, assertions signed, unsolicited.
    clients: Vec<Saml2Client>,
    /// Request IDs of the fixtures (selectable as `expected_in_response_to`).
    request_ids: Vec<String>,
    /// Genuinely signed assertions, as verified at `now`.
    genuine: Vec<SamlAssertion>,
    now: i64,
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let fixture: Value = serde_json::from_str(RESPONSES).expect("response fixture");
        let cases = fixture["cases"].as_array().expect("cases");
        let first = &cases[0]["expected"];
        let cert = X509Certificate::from_pem_or_base64(first["idp_cert_pem"].as_str().expect("cert"))
            .expect("fixture certificate");
        let now = cases
            .iter()
            .map(|c| c["expected"]["now_unix_secs"].as_i64().expect("now"))
            .max()
            .expect("now");

        let mut clients = Vec::new();
        for bits in 0u8..8 {
            let sp = SpConfig::new(
                first["sp_entity_id"].as_str().expect("sp"),
                first["sp_acs_url"].as_str().expect("acs"),
            );
            let idp = IdpConfig::new(
                first["idp_entity_id"].as_str().expect("idp"),
                "https://idp.example.com/sso",
                vec![cert.clone()],
            );
            let mut cfg = Saml2ClientConfig::new(sp, idp);
            cfg.security.want_messages_signed = bits & 1 != 0;
            cfg.security.want_assertions_signed = bits & 2 != 0 || bits & 1 == 0;
            cfg.security.allow_unsolicited_responses = bits & 4 != 0;
            clients.push(Saml2Client::new(cfg).expect("client"));
        }

        let mut request_ids = Vec::new();
        let mut genuine = Vec::new();
        for case in cases {
            let irt = case["input"]["in_response_to"].as_str().expect("irt").to_owned();
            let b64 = case["expected"]["saml_response_base64"].as_str().expect("b64");
            // Assertion-signed fixtures verify with the default client, message-only signed ones
            // with the messages-only client.
            let assertion = clients[0b000]
                .process_response_at(b64, Some(&irt), now)
                .or_else(|_| clients[0b001].process_response_at(b64, Some(&irt), now))
                .expect("genuine fixture verifies");
            request_ids.push(irt);
            genuine.push(assertion);
        }
        Harness {
            clients,
            request_ids,
            genuine,
            now,
        }
    })
}

fn assert_genuine(h: &Harness, accepted: &SamlAssertion) {
    let Some(original) = h.genuine.iter().find(|g| g.assertion_id == accepted.assertion_id) else {
        panic!("accepted an assertion that was never signed: {accepted:?}");
    };
    assert_eq!(accepted.issuer, original.issuer, "issuer changed");
    assert_eq!(accepted.name_id, original.name_id, "NameID changed");
    assert_eq!(
        accepted.name_id_format, original.name_id_format,
        "NameID format changed"
    );
    assert_eq!(
        accepted.session_index, original.session_index,
        "SessionIndex changed"
    );
    assert_eq!(accepted.attributes, original.attributes, "attributes changed");
    assert_eq!(
        accepted.friendly_attributes, original.friendly_attributes,
        "friendly attributes changed"
    );
    assert_eq!(
        accepted.not_on_or_after, original.not_on_or_after,
        "validity changed"
    );
}

fuzz_target!(|data: &[u8]| {
    let [flags, selector, body @ ..] = data else {
        return;
    };
    let h = harness();
    let client = &h.clients[usize::from(flags & 0b111)];
    let expected_irt = if flags & 0b1000 != 0 {
        None
    } else {
        Some(h.request_ids[usize::from(*selector) % h.request_ids.len()].as_str())
    };

    let result = if flags & 0b1_0000 != 0 {
        // Treat the body as the raw form field (exercises Base64 and size checks).
        let Ok(text) = std::str::from_utf8(body) else {
            return;
        };
        client.process_response_at(text, expected_irt, h.now)
    } else if flags & 0b10_0000 != 0 {
        client.process_response_at(&BASE64_STANDARD.encode(body), expected_irt, h.now)
    } else {
        let Ok(xml) = std::str::from_utf8(body) else {
            return;
        };
        client.process_response_xml_at(xml, expected_irt, h.now)
    };

    if let Ok(accepted) = result {
        let security = &client.config().security;
        assert!(
            accepted.response_signed || accepted.assertion_signed,
            "unsigned response accepted"
        );
        assert!(
            !security.want_messages_signed || accepted.response_signed,
            "want_messages_signed bypassed"
        );
        assert!(
            !security.want_assertions_signed || accepted.assertion_signed,
            "want_assertions_signed bypassed"
        );
        if let Some(expected) = expected_irt {
            assert_eq!(
                accepted.in_response_to.as_deref(),
                Some(expected),
                "InResponseTo bypassed"
            );
        }
        assert_genuine(h, &accepted);
    }
});
