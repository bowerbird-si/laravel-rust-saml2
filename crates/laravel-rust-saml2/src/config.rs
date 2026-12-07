//! Laravel for Rust configuration section (`Saml2Config`) loaded from `SAML2_*` environment variables.

use std::fmt;
use std::time::Duration;

use laravel::config::{Env, Section};
use laravel_rust_saml2_core::{
    IdpConfig, NAMEID_PERSISTENT, RequestedAuthnContext, Result, Saml2ClientConfig, Saml2Error,
    SecurityConfig, SigningKey, SpConfig, X509Certificate,
};
use zeroize::Zeroizing;

/// SAML 2.0 Service Provider settings loaded from the Laravel environment (`SAML2_*`).
///
/// Mirrors `config/saml2.php` in `scaler-tech/laravel-saml2` and BookStack's `app/Config/saml2.php`.
///
/// `sp_private_key` is stored in [`Zeroizing<String>`] and always redacted in [`fmt::Debug`].
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_saml2::Saml2Config;
///
/// let env = Env::from_iter([
///     ("SAML2_SP_ENTITYID", "https://sp.example.com/saml2/metadata"),
///     ("SAML2_SP_ACS_URL", "https://sp.example.com/saml2/acs"),
///     ("SAML2_SP_CERT_PRIVATEKEY", "secret-private-key-material"),
/// ]);
/// let cfg = Saml2Config::from_env(&env);
/// assert_eq!(cfg.sp_entity_id, "https://sp.example.com/saml2/metadata");
/// assert!(cfg.want_assertions_signed);
/// assert!(!format!("{cfg:?}").contains("secret-private-key-material"));
/// ```
#[derive(Clone, Section)]
pub struct Saml2Config {
    /// SP Entity ID URI (`SAML2_SP_ENTITYID` or `SAML2_SP_ENTITY_ID`).
    #[env(with = sp_entity_id_from_env, default = String::new())]
    pub sp_entity_id: String,
    /// SP Assertion Consumer Service URL (`SAML2_SP_ACS_URL`).
    #[env("SAML2_SP_ACS_URL", default = "")]
    pub sp_acs_url: String,
    /// Optional SP Single Logout Service URL (`SAML2_SP_SLS_URL`).
    #[env("SAML2_SP_SLS_URL")]
    pub sp_sls_url: Option<String>,
    /// Requested SP `NameIDFormat` (`SAML2_SP_NAMEID_FORMAT`).
    #[env("SAML2_SP_NAMEID_FORMAT", default = NAMEID_PERSISTENT.to_owned())]
    pub sp_name_id_format: String,
    /// Optional SP signing X.509 certificate PEM/Base64 (`SAML2_SP_CERT_x509` or `SAML2_SP_x509`).
    #[env(with = sp_cert_from_env)]
    pub sp_x509_cert: Option<String>,
    /// Optional SP private key PEM (`SAML2_SP_CERT_PRIVATEKEY` or `SAML2_SP_x509_KEY`).
    /// Redacted in `Debug` and zeroized on drop.
    #[env(with = sp_private_key_from_env, default = Zeroizing::new(String::new()))]
    pub sp_private_key: Zeroizing<String>,
    /// IdP Entity ID URI (`SAML2_IDP_ENTITYID` or `SAML2_IDP_ENTITY_ID`).
    #[env(with = idp_entity_id_from_env, default = String::new())]
    pub idp_entity_id: String,
    /// IdP Single Sign-On endpoint URL (`SAML2_IDP_SSO` or `SAML2_IDP_SSO_URL`).
    #[env(with = idp_sso_url_from_env, default = String::new())]
    pub idp_sso_url: String,
    /// Optional IdP Single Logout endpoint URL (`SAML2_IDP_SLO` or `SAML2_IDP_SLO_URL`).
    #[env(with = idp_slo_url_from_env)]
    pub idp_slo_url: Option<String>,
    /// Optional IdP Single Logout Response URL (`SAML2_IDP_SLO_RESPONSE_URL`).
    #[env("SAML2_IDP_SLO_RESPONSE_URL")]
    pub idp_slo_response_url: Option<String>,
    /// Trusted IdP signing X.509 certificates (`SAML2_IDP_x509` or `SAML2_IDP_CERTS`).
    /// Multiple certificates may be separated by `,` or concatenated as PEM blocks for rollover.
    #[env(with = idp_certs_from_env, default = Vec::new())]
    pub idp_x509_certs: Vec<String>,
    /// Require `<saml:Assertion>` to be signed (`SAML2_WANT_ASSERTIONS_SIGNED`, default `true`).
    #[env("SAML2_WANT_ASSERTIONS_SIGNED", default = true)]
    pub want_assertions_signed: bool,
    /// Require `<samlp:Response>` to be signed (`SAML2_WANT_MESSAGES_SIGNED`, default `false`).
    #[env("SAML2_WANT_MESSAGES_SIGNED", default = false)]
    pub want_messages_signed: bool,
    /// Sign outgoing `AuthnRequest` messages (`SAML2_AUTHN_REQUESTS_SIGNED`, default `false`).
    #[env("SAML2_AUTHN_REQUESTS_SIGNED", default = false)]
    pub authn_requests_signed: bool,
    /// Sign outgoing `LogoutRequest` messages (`SAML2_LOGOUT_REQUESTS_SIGNED`, default `false`).
    #[env("SAML2_LOGOUT_REQUESTS_SIGNED", default = false)]
    pub logout_requests_signed: bool,
    /// Sign outgoing `LogoutResponse` messages (`SAML2_LOGOUT_RESPONSES_SIGNED`, default `false`).
    #[env("SAML2_LOGOUT_RESPONSES_SIGNED", default = false)]
    pub logout_responses_signed: bool,
    /// Sign generated SP metadata (`SAML2_SIGN_METADATA`, default `false`).
    #[env("SAML2_SIGN_METADATA", default = false)]
    pub sign_metadata: bool,
    /// Allow unsolicited IdP-initiated responses (`SAML2_ALLOW_UNSOLICITED_RESPONSES`, default `false`).
    #[env("SAML2_ALLOW_UNSOLICITED_RESPONSES", default = false)]
    pub allow_unsolicited_responses: bool,
    /// Accept plain `http://` SP/IdP endpoint URLs on non-loopback hosts
    /// (`SAML2_ALLOW_INSECURE_HTTP`, default `false`; `localhost` is always allowed).
    #[env("SAML2_ALLOW_INSECURE_HTTP", default = false)]
    pub allow_insecure_http: bool,
    /// Allowed clock skew in seconds (`SAML2_CLOCK_SKEW_SECONDS`, default `180`, max `600`).
    #[env("SAML2_CLOCK_SKEW_SECONDS", default = 180)]
    pub clock_skew_seconds: u64,
    /// Optional login redirect route (`SAML2_LOGIN_URL`).
    #[env("SAML2_LOGIN_URL")]
    pub login_route: Option<String>,
    /// Optional logout redirect route (`SAML2_LOGOUT_URL`).
    #[env("SAML2_LOGOUT_URL")]
    pub logout_route: Option<String>,
    /// Optional error redirect route (`SAML2_ERROR_URL`).
    #[env("SAML2_ERROR_URL")]
    pub error_route: Option<String>,
    /// Attribute name carrying the user's email address (`SAML2_EMAIL_ATTRIBUTE`, default `"email"`).
    #[env("SAML2_EMAIL_ATTRIBUTE", default = "email")]
    pub email_attribute: String,
    /// Pipe-separated attribute names joined to form the display name
    /// (`SAML2_DISPLAY_NAME_ATTRIBUTES`, default `["username"]`).
    #[env(with = display_name_attrs_from_env, default = vec!["username".to_owned()])]
    pub display_name_attributes: Vec<String>,
    /// Optional attribute name used as external user ID (`SAML2_EXTERNAL_ID_ATTRIBUTE`).
    #[env("SAML2_EXTERNAL_ID_ATTRIBUTE")]
    pub external_id_attribute: Option<String>,
    /// Attribute name carrying user group memberships (`SAML2_GROUP_ATTRIBUTE`, default `"group"`).
    #[env("SAML2_GROUP_ATTRIBUTE", default = "group")]
    pub group_attribute: String,
    /// Sync SAML groups to application groups (`SAML2_USER_TO_GROUPS`, default `false`).
    #[env("SAML2_USER_TO_GROUPS", default = false)]
    pub user_to_groups: bool,
    /// Remove user from groups absent from SAML assertion (`SAML2_REMOVE_FROM_GROUPS`, default `false`).
    #[env("SAML2_REMOVE_FROM_GROUPS", default = false)]
    pub remove_from_groups: bool,
    /// Optional AuthnContext setting (`SAML2_IDP_AUTHNCONTEXT`, default `"true"`).
    #[env("SAML2_IDP_AUTHNCONTEXT", default = "true")]
    pub idp_authn_context: String,
}

impl fmt::Debug for Saml2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saml2Config")
            .field("sp_entity_id", &self.sp_entity_id)
            .field("sp_acs_url", &self.sp_acs_url)
            .field("sp_sls_url", &self.sp_sls_url)
            .field("sp_name_id_format", &self.sp_name_id_format)
            .field("sp_x509_cert", &self.sp_x509_cert.as_ref().map(|_| "[SET]"))
            .field("sp_private_key", &"[REDACTED]")
            .field("idp_entity_id", &self.idp_entity_id)
            .field("idp_sso_url", &self.idp_sso_url)
            .field("idp_slo_url", &self.idp_slo_url)
            .field("idp_x509_certs_count", &self.idp_x509_certs.len())
            .field("want_assertions_signed", &self.want_assertions_signed)
            .field("want_messages_signed", &self.want_messages_signed)
            .field("authn_requests_signed", &self.authn_requests_signed)
            .field("logout_requests_signed", &self.logout_requests_signed)
            .field("logout_responses_signed", &self.logout_responses_signed)
            .field("sign_metadata", &self.sign_metadata)
            .field("allow_unsolicited_responses", &self.allow_unsolicited_responses)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("clock_skew_seconds", &self.clock_skew_seconds)
            .finish_non_exhaustive()
    }
}

impl Saml2Config {
    /// Returns `true` when minimum SP and IdP settings are populated.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.sp_entity_id.trim().is_empty()
            && !self.sp_acs_url.trim().is_empty()
            && !self.idp_entity_id.trim().is_empty()
            && !self.idp_sso_url.trim().is_empty()
            && !self.idp_x509_certs.is_empty()
    }

    /// Converts this Laravel configuration section into a validated [`Saml2ClientConfig`].
    pub fn to_client_config(&self) -> Result<Saml2ClientConfig> {
        let mut sp = SpConfig::new(self.sp_entity_id.trim(), self.sp_acs_url.trim());
        sp.sls_url = non_empty(self.sp_sls_url.as_deref());
        if !self.sp_name_id_format.trim().is_empty() {
            sp.name_id_format = self.sp_name_id_format.trim().to_owned();
        }
        if let Some(ref cert_raw) = self.sp_x509_cert
            && !cert_raw.trim().is_empty()
        {
            sp.certificate = Some(X509Certificate::from_pem_or_base64(cert_raw)?);
        }
        if !self.sp_private_key.trim().is_empty() {
            sp.private_key = Some(SigningKey::from_pem(self.sp_private_key.as_str())?);
        }

        let mut idp_certs = Vec::with_capacity(self.idp_x509_certs.len());
        for raw_cert in &self.idp_x509_certs {
            let trimmed = raw_cert.trim();
            if trimmed.is_empty() {
                continue;
            }
            idp_certs.push(X509Certificate::from_pem_or_base64(trimmed)?);
        }
        if idp_certs.is_empty() {
            return Err(Saml2Error::Configuration(
                "at least one IdP X.509 certificate must be configured via `SAML2_IDP_x509` or `SAML2_IDP_CERTS`"
                    .to_owned(),
            ));
        }

        let mut idp = IdpConfig::new(self.idp_entity_id.trim(), self.idp_sso_url.trim(), idp_certs);
        idp.slo_url = non_empty(self.idp_slo_url.as_deref());
        idp.slo_response_url = non_empty(self.idp_slo_response_url.as_deref());

        let mut security = SecurityConfig {
            want_assertions_signed: self.want_assertions_signed,
            want_messages_signed: self.want_messages_signed,
            authn_requests_signed: self.authn_requests_signed,
            logout_requests_signed: self.logout_requests_signed,
            logout_responses_signed: self.logout_responses_signed,
            sign_metadata: self.sign_metadata,
            allow_unsolicited_responses: self.allow_unsolicited_responses,
            allow_insecure_http_endpoints: self.allow_insecure_http,
            clock_skew: Duration::from_secs(self.clock_skew_seconds),
            requested_authn_context: parse_authn_context(&self.idp_authn_context),
            ..SecurityConfig::default()
        };

        if let Some(ref key) = sp.private_key {
            security.signature_algorithm = key.default_algorithm();
        }

        let mut cfg = Saml2ClientConfig::new(sp, idp);
        cfg.security = security;
        cfg.validate()?;
        Ok(cfg)
    }
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn parse_authn_context(raw: &str) -> RequestedAuthnContext {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" || trimmed.is_empty() {
        return RequestedAuthnContext::Disabled;
    }
    if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
        return RequestedAuthnContext::Default;
    }
    let contexts: Vec<String> = trimmed.split_ascii_whitespace().map(ToOwned::to_owned).collect();
    if contexts.is_empty() {
        RequestedAuthnContext::Disabled
    } else {
        RequestedAuthnContext::Exact(contexts)
    }
}

fn sp_entity_id_from_env(env: &Env) -> Option<String> {
    env.get::<String>("SAML2_SP_ENTITYID")
        .or_else(|| env.get::<String>("SAML2_SP_ENTITY_ID"))
}

fn sp_cert_from_env(env: &Env) -> Option<String> {
    env.get::<String>("SAML2_SP_CERT_x509")
        .or_else(|| env.get::<String>("SAML2_SP_x509"))
}

fn sp_private_key_from_env(env: &Env) -> Option<Zeroizing<String>> {
    env.get::<String>("SAML2_SP_CERT_PRIVATEKEY")
        .or_else(|| env.get::<String>("SAML2_SP_x509_KEY"))
        .map(Zeroizing::new)
}

fn idp_entity_id_from_env(env: &Env) -> Option<String> {
    env.get::<String>("SAML2_IDP_ENTITYID")
        .or_else(|| env.get::<String>("SAML2_IDP_ENTITY_ID"))
}

fn idp_sso_url_from_env(env: &Env) -> Option<String> {
    env.get::<String>("SAML2_IDP_SSO")
        .or_else(|| env.get::<String>("SAML2_IDP_SSO_URL"))
}

fn idp_slo_url_from_env(env: &Env) -> Option<String> {
    env.get::<String>("SAML2_IDP_SLO")
        .or_else(|| env.get::<String>("SAML2_IDP_SLO_URL"))
}

fn idp_certs_from_env(env: &Env) -> Option<Vec<String>> {
    let raw = env
        .get::<String>("SAML2_IDP_CERTS")
        .or_else(|| env.get::<String>("SAML2_IDP_x509"))?;
    Some(split_certificates(&raw))
}

fn split_certificates(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        let end_marker = "-----END CERTIFICATE-----";
        let mut certs = Vec::new();
        let mut rest = trimmed;
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            let from_start = &rest[start..];
            if let Some(end) = from_start.find(end_marker) {
                let block = &from_start[..end + end_marker.len()];
                certs.push(block.to_owned());
                rest = &from_start[end + end_marker.len()..];
            } else {
                certs.push(from_start.to_owned());
                break;
            }
        }
        return certs;
    }

    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn display_name_attrs_from_env(env: &Env) -> Option<Vec<String>> {
    env.get::<String>("SAML2_DISPLAY_NAME_ATTRIBUTES").map(|raw| {
        raw.split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}
