//! IdP metadata parsing, HTTP-Redirect DEFLATE inflation, HTTP-Redirect query verification,
//! Single Logout request/response processing, `RelayState` validation, and SP metadata generation
//! from hostile configuration strings.
//!
//! Input layout: `selector`, then the payload.
//!
//! Invariants: never panics; inflation never returns more than its limit; a client that requires
//! signed SLO messages never accepts one (the fuzzer can't sign with the pinned IdP key); an
//! accepted `RelayState` is a same-site path or an allowlisted origin; parsed metadata endpoints are
//! `http(s)` URLs; generated SP metadata is always well-formed and round-trips every value.

#![no_main]

use std::sync::OnceLock;

use laravel_rust_saml2_core::{
    IdpConfig, Saml2Client, Saml2ClientConfig, SignatureAlgorithm, SpConfig, X509Certificate,
    build_sp_metadata_at, decode_redirect_payload, parse_and_verify_redirect_query, parse_idp_metadata,
    parse_strict_xml_default, validate_relay_state,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const RESPONSES: &str = include_str!("../../conformance/fixtures/response.json");
const ALLOWED_ORIGINS: [&str; 2] = ["https://app.example.com", "http://localhost:8080"];
const INFLATE_LIMIT: usize = 64 * 1024;

struct Harness {
    cert: X509Certificate,
    strict: Saml2Client,
    lenient: Saml2Client,
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let fixture: Value = serde_json::from_str(RESPONSES).expect("response fixture");
        let pem = fixture["cases"][0]["expected"]["idp_cert_pem"]
            .as_str()
            .expect("cert");
        let cert = X509Certificate::from_pem_or_base64(pem).expect("fixture certificate");
        let build = |signed: bool| {
            let mut sp = SpConfig::new(
                "https://sp.example.com/saml2/metadata",
                "https://sp.example.com/saml2/acs",
            );
            sp.sls_url = Some("https://sp.example.com/saml2/sls".to_owned());
            let mut idp = IdpConfig::new(
                "https://idp.example.com/metadata",
                "https://idp.example.com/sso",
                vec![cert.clone()],
            );
            idp.slo_url = Some("https://idp.example.com/slo".to_owned());
            let mut cfg = Saml2ClientConfig::new(sp, idp);
            cfg.security.want_logout_requests_signed = signed;
            cfg.security.want_logout_responses_signed = signed;
            Saml2Client::new(cfg).expect("client")
        };
        Harness {
            strict: build(true),
            lenient: build(false),
            cert,
        }
    })
}

fn check_relay_state(input: &str) {
    if let Ok(accepted) = validate_relay_state(input, &ALLOWED_ORIGINS) {
        assert!(
            !accepted.chars().any(char::is_control),
            "control character in RelayState"
        );
        assert!(!accepted.contains('\\'), "backslash in RelayState");
        if accepted.starts_with('/') {
            assert!(!accepted.starts_with("//"), "protocol-relative RelayState");
        } else {
            let url = url_origin(&accepted).expect("accepted absolute RelayState has an origin");
            assert!(
                ALLOWED_ORIGINS.contains(&url.as_str()),
                "RelayState escaped the allowlist: {accepted}"
            );
        }
    }
}

/// `scheme://host[:port]` of an absolute `http(s)` URL, computed independently of the library.
fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

fn check_sp_metadata(fields: &[&str]) {
    let h = harness();
    let get = |i: usize| fields.get(i).copied().unwrap_or("");
    let mut sp = SpConfig::new(
        format!("https://sp.example.com/{}", get(0)),
        "https://sp.example.com/acs",
    );
    sp.name_id_format = get(1).to_owned();
    sp.acs_binding = get(2).to_owned();
    sp.sls_url = Some(format!("https://sp.example.com/sls?{}", get(3)));
    let idp = IdpConfig::new(
        "https://idp.example.com/metadata",
        "https://idp.example.com/sso",
        vec![h.cert.clone()],
    );
    let cfg = Saml2ClientConfig::new(sp, idp);
    let Ok(xml) = build_sp_metadata_at(&cfg, Some(1_796_640_000), Some(60), Some(get(4))) else {
        return;
    };
    // Values XML can't represent are refused up front, so whatever is generated must parse.
    let doc = parse_strict_xml_default(&xml)
        .unwrap_or_else(|err| panic!("generated metadata is not well-formed: {err:?}\n{xml}"));
    let root = doc.root_element();
    assert_eq!(
        root.attribute("entityID"),
        Some(cfg.sp.entity_id.as_str()),
        "entityID did not round-trip"
    );
    assert_eq!(root.attribute("ID"), Some(get(4)), "ID did not round-trip");
    assert_eq!(
        doc.descendants().filter(|n| n.is_element()).count(),
        5,
        "metadata structure changed"
    );
}

fuzz_target!(|data: &[u8]| {
    let [selector, payload @ ..] = data else {
        return;
    };
    let h = harness();
    let text = String::from_utf8_lossy(payload);

    match selector % 6 {
        0 => {
            if let Ok(meta) = parse_idp_metadata(&text) {
                assert!(!meta.entity_id.is_empty());
                for ep in meta.sso_services.iter().chain(&meta.slo_services) {
                    for url in std::iter::once(ep.location.as_str()).chain(ep.response_location.as_deref()) {
                        assert!(
                            url_origin(url).is_some(),
                            "non-http(s) metadata endpoint accepted: {url}"
                        );
                    }
                }
            }
        }
        1 => {
            if let Ok(xml) = decode_redirect_payload(&text, 16 * 1024, INFLATE_LIMIT) {
                assert!(xml.len() <= INFLATE_LIMIT, "inflate limit bypassed");
            }
            // Raw bytes as a Base64 DEFLATE stream (the classic zip-bomb shape).
            let b64 = base64_of(payload);
            if let Ok(xml) = decode_redirect_payload(&b64, 64 * 1024, INFLATE_LIMIT) {
                assert!(xml.len() <= INFLATE_LIMIT, "inflate limit bypassed");
            }
        }
        2 => {
            let certs = std::slice::from_ref(&h.cert);
            let algs = SignatureAlgorithm::default_allowed();
            for name in ["SAMLRequest", "SAMLResponse"] {
                let signed = parse_and_verify_redirect_query(
                    &text,
                    name,
                    true,
                    certs,
                    &algs,
                    16 * 1024,
                    INFLATE_LIMIT,
                );
                assert!(signed.is_err(), "forged HTTP-Redirect signature accepted");
                if let Ok(params) = parse_and_verify_redirect_query(
                    &text,
                    name,
                    false,
                    certs,
                    &algs,
                    16 * 1024,
                    INFLATE_LIMIT,
                ) {
                    assert!(params.verified_algorithm.is_none(), "forged signature verified");
                    assert!(params.xml.len() <= INFLATE_LIMIT);
                }
            }
        }
        3 => {
            assert!(
                h.strict
                    .process_logout_request_redirect_at(&text, 1_796_640_000)
                    .is_err(),
                "unsigned LogoutRequest accepted"
            );
            assert!(
                h.strict.process_logout_response_redirect(&text, None).is_err(),
                "unsigned LogoutResponse accepted"
            );
            if let Ok(req) = h.lenient.process_logout_request_redirect_at(&text, 1_796_640_000) {
                assert_eq!(req.issuer, "https://idp.example.com/metadata");
                assert!(!req.name_id.is_empty());
            }
            if let Ok(resp) = h.lenient.process_logout_response_redirect(&text, Some("_req")) {
                assert_eq!(resp.in_response_to.as_deref(), Some("_req"));
            }
        }
        4 => check_relay_state(&text),
        _ => {
            let fields: Vec<&str> = text.split('\u{1f}').collect();
            check_sp_metadata(&fields);
        }
    }
});

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
