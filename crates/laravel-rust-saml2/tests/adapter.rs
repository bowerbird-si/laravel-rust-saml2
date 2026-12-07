//! Integration tests for the `laravel-rust-saml2` Laravel for Rust adapter (`Saml2Config`,
//! `Saml2ServiceProvider`, `Saml2Auth`, `Saml2User`, `Saml2Service`).

#![forbid(unsafe_code)]

use laravel::config::{Config, Env};
use laravel::foundation::ServiceProvider;
use laravel_rust_saml2::{
    AuthnRequestOptions, Saml2Auth, Saml2Config, Saml2Service, Saml2ServiceProvider, Saml2User,
};
use serde_json::Value;

const RESPONSE_FIXTURE: &str = include_str!("../../../conformance/fixtures/response.json");

#[test]
fn saml2_config_loads_laravel_and_bookstack_env_vars_and_redacts_private_key() {
    let fixture: Value = serde_json::from_str(RESPONSE_FIXTURE).expect("response fixture");
    let cert_pem = fixture["cases"][0]["expected"]["idp_cert_pem"]
        .as_str()
        .expect("cert pem");

    let env = Env::from_iter([
        ("SAML2_SP_ENTITYID", "https://sp.example.com/saml2/metadata"),
        ("SAML2_SP_ACS_URL", "https://sp.example.com/saml2/acs"),
        ("SAML2_SP_SLS_URL", "https://sp.example.com/saml2/sls"),
        ("SAML2_SP_CERT_PRIVATEKEY", "SUPER_SECRET_SP_KEY_VALUE"),
        ("SAML2_IDP_ENTITYID", "https://idp.example.com/metadata"),
        ("SAML2_IDP_SSO", "https://idp.example.com/sso"),
        ("SAML2_IDP_SLO", "https://idp.example.com/slo"),
        ("SAML2_IDP_x509", cert_pem),
        ("SAML2_EMAIL_ATTRIBUTE", "urn:oid:0.9.2342.19200300.100.1.3"),
        ("SAML2_DISPLAY_NAME_ATTRIBUTES", "givenName|sn"),
        ("SAML2_USER_TO_GROUPS", "true"),
        ("SAML2_GROUP_ATTRIBUTE", "group"),
    ]);

    let cfg = Saml2Config::from_env(&env);
    assert!(cfg.is_configured());
    assert_eq!(cfg.sp_entity_id, "https://sp.example.com/saml2/metadata");
    assert_eq!(cfg.sp_acs_url, "https://sp.example.com/saml2/acs");
    assert_eq!(cfg.idp_entity_id, "https://idp.example.com/metadata");
    assert_eq!(cfg.idp_sso_url, "https://idp.example.com/sso");
    assert_eq!(cfg.display_name_attributes, vec!["givenName", "sn"]);
    assert!(cfg.user_to_groups);
    assert!(cfg.want_assertions_signed);

    // Private key MUST NEVER appear in Debug output!
    let debug_str = format!("{cfg:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("SUPER_SECRET_SP_KEY_VALUE"));
}

#[test]
fn service_provider_discovers_config_and_auth_and_service_verify_php_response() {
    let fixture: Value = serde_json::from_str(RESPONSE_FIXTURE).expect("response fixture");
    let multi_case = fixture["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"] == "resp-multivalued-attributes-and-friendly-names")
        .expect("multivalued fixture");

    let cert_pem = multi_case["expected"]["idp_cert_pem"].as_str().expect("cert");
    let saml_response_b64 = multi_case["expected"]["saml_response_base64"]
        .as_str()
        .expect("saml_response_base64");
    let in_response_to = multi_case["input"]["in_response_to"]
        .as_str()
        .expect("in_response_to");
    let now = multi_case["expected"]["now_unix_secs"].as_i64().expect("now");

    let env = Env::from_iter([
        ("SAML2_SP_ENTITYID", "https://sp.example.com/saml2/metadata"),
        ("SAML2_SP_ACS_URL", "https://sp.example.com/saml2/acs"),
        ("SAML2_IDP_ENTITYID", "https://idp.example.com/metadata"),
        ("SAML2_IDP_SSO", "https://idp.example.com/sso"),
        ("SAML2_IDP_x509", cert_pem),
        ("SAML2_EMAIL_ATTRIBUTE", "urn:oid:0.9.2342.19200300.100.1.3"),
        ("SAML2_DISPLAY_NAME_ATTRIBUTES", "givenName|sn"),
        ("SAML2_USER_TO_GROUPS", "true"),
        ("SAML2_GROUP_ATTRIBUTE", "group"),
    ]);

    // Verify provider config discovery directly.
    let mut config = Config::default();
    Saml2ServiceProvider::new().config(&mut config, &env);
    let section = config.section::<Saml2Config>().clone();
    assert!(section.is_configured());
    let client_cfg = section.to_client_config().expect("valid Saml2ClientConfig");

    let auth = Saml2Auth::from_config(client_cfg).expect("valid Saml2Auth");
    assert!(auth.metadata().expect("metadata").contains("SPSSODescriptor"));

    let login = auth
        .login(&AuthnRequestOptions::new())
        .expect("build AuthnRequest");
    assert!(
        login
            .redirect_url
            .starts_with("https://idp.example.com/sso?SAMLRequest=")
    );

    let user = auth
        .acs_at(saml_response_b64, Some(in_response_to), now)
        .expect("ACS must verify PHP-signed response");
    assert_eq!(user.user_id(), "frank@example.com");
    assert_eq!(user.name_id(), "frank@example.com");
    assert_eq!(user.session_index(), Some("_sess_006"));
    assert_eq!(
        user.attribute("group"),
        Some(&["admins".to_owned(), "editors".to_owned(), "readers".to_owned()][..])
    );
    let mapped = user.parse_attributes(&[("email", "urn:oid:0.9.2342.19200300.100.1.3")]);
    assert_eq!(mapped.get("email"), Some(&vec!["frank@example.com".to_owned()]));

    // Intended URL helper blocks open redirects.
    assert_eq!(
        Saml2User::intended_url(Some("/books"), &["https://sp.example.com"]).expect("safe"),
        Some("/books".to_owned())
    );
    assert!(Saml2User::intended_url(Some("https://evil.example"), &["https://sp.example.com"]).is_err());

    // BookStack-style Saml2Service attribute extraction.
    let service = Saml2Service::new(section);
    let details = service.extract_user_details(user.assertion());
    assert_eq!(details.email.as_deref(), Some("frank@example.com"));
    assert_eq!(details.name, "Frank Example");
    assert_eq!(details.external_id, "frank@example.com");
    assert_eq!(details.groups, vec!["admins", "editors", "readers"]);

    // Debug output of the authenticated user and the mapped details is metadata only.
    let rendered = format!("{user:?} {details:?} {:?}", user.assertion());
    for secret in [
        "frank@example.com",
        "Frank Example",
        "_sess_006",
        "admins",
        "editors",
    ] {
        assert!(!rendered.contains(secret), "`{secret}` leaked: {rendered}");
    }
    assert!(rendered.contains("Saml2User") && rendered.contains("replay_cache_until"));
}

fn base_env(cert_pem: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "SAML2_SP_ENTITYID",
            "https://sp.example.com/saml2/metadata".to_owned(),
        ),
        ("SAML2_SP_ACS_URL", "https://sp.example.com/saml2/acs".to_owned()),
        (
            "SAML2_IDP_ENTITYID",
            "https://idp.example.com/metadata".to_owned(),
        ),
        ("SAML2_IDP_SSO", "https://idp.example.com/sso".to_owned()),
        ("SAML2_IDP_x509", cert_pem.to_owned()),
    ]
}

fn config_with(cert_pem: &str, extra: &[(&'static str, &str)]) -> Saml2Config {
    let mut vars = base_env(cert_pem);
    vars.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
    Saml2Config::from_env(&Env::from_iter(vars.iter().map(|(k, v)| (*k, v.as_str()))))
}

#[test]
fn environment_flags_cannot_disable_fail_closed_validation() {
    let fixture: Value = serde_json::from_str(RESPONSE_FIXTURE).expect("response fixture");
    let cert_pem = fixture["cases"][0]["expected"]["idp_cert_pem"]
        .as_str()
        .expect("cert pem");

    config_with(cert_pem, &[])
        .to_client_config()
        .expect("baseline config");

    // Both signature requirements off.
    let both_off = config_with(
        cert_pem,
        &[
            ("SAML2_WANT_ASSERTIONS_SIGNED", "false"),
            ("SAML2_WANT_MESSAGES_SIGNED", "false"),
        ],
    );
    assert!(both_off.to_client_config().is_err());

    // Clock skew above the 600 s ceiling.
    assert!(
        config_with(cert_pem, &[("SAML2_CLOCK_SKEW_SECONDS", "601")])
            .to_client_config()
            .is_err()
    );

    // Plain-http and script endpoints; http only with the explicit opt-in.
    assert!(
        config_with(cert_pem, &[("SAML2_IDP_SSO", "javascript:alert(1)")])
            .to_client_config()
            .is_err()
    );
    let http = [("SAML2_SP_ACS_URL", "http://sp.example.com/saml2/acs")];
    assert!(config_with(cert_pem, &http).to_client_config().is_err());
    let opted_in = [http[0], ("SAML2_ALLOW_INSECURE_HTTP", "true")];
    assert!(config_with(cert_pem, &opted_in).to_client_config().is_ok());

    // No IdP certificate at all.
    let mut no_cert = config_with(cert_pem, &[]);
    no_cert.idp_x509_certs.clear();
    assert!(no_cert.to_client_config().is_err());
}

#[test]
fn private_key_material_never_reaches_debug_or_errors() {
    let fixture: Value = serde_json::from_str(RESPONSE_FIXTURE).expect("response fixture");
    let cert_pem = fixture["cases"][0]["expected"]["idp_cert_pem"]
        .as_str()
        .expect("cert pem");
    let secret = "-----BEGIN PRIVATE KEY-----\nU1VQRVJTRUNSRVRLRVlNQVRFUklBTA==\n-----END PRIVATE KEY-----";

    let cfg = config_with(cert_pem, &[("SAML2_SP_CERT_PRIVATEKEY", secret)]);
    assert_eq!(cfg.sp_private_key.as_str(), secret);
    let debug = format!("{cfg:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("U1VQRVJTRUNSRVRLRVlNQVRFUklBTA"));

    let err = cfg.to_client_config().expect_err("not a usable key");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("U1VQRVJTRUNSRVRLRVlNQVRFUklBTA"), "{shown}");

    let provider = Saml2ServiceProvider::new();
    assert!(!format!("{provider:?}").contains("PRIVATE KEY"));
}
