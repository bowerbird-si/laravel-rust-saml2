//! SAML 2.0 Service Provider metadata generation and Identity Provider metadata parsing.

use crate::binding::{current_unix_secs, endpoint_url_violation, format_saml_timestamp};
use crate::constants::{
    BINDING_HTTP_REDIRECT, DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_METADATA_CACHE_SECONDS,
    DEFAULT_METADATA_VALID_SECONDS, NS_DS, NS_MD, NS_SAMLP,
};
use crate::crypto::X509Certificate;
use crate::error::{Result, Saml2Error};
use crate::saml::{ContactPerson, OrganizationInfo, Saml2ClientConfig};
use crate::xml::{
    direct_children, ensure_xml_chars, escape_xml_attr, escape_xml_text, parse_strict_xml,
    strict_element_text,
};
use crate::xmldsig::sign_enveloped_xml;

/// A single SAML 2.0 metadata service endpoint (`SingleSignOnService` or `SingleLogoutService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataEndpoint {
    /// Binding URI (for example `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect`).
    pub binding: String,
    /// Endpoint location URL.
    pub location: String,
    /// Optional `ResponseLocation` URL (used on `SingleLogoutService`).
    pub response_location: Option<String>,
}

/// Parsed SAML 2.0 Identity Provider metadata (`<md:EntityDescriptor>` / `<md:IDPSSODescriptor>`).
///
/// PHP equivalent: array returned by `OneLogin\Saml2\IdPMetadataParser::parseXML()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpMetadata {
    /// IdP `entityID`.
    pub entity_id: String,
    /// Selected Single Sign-On endpoint (matching the desired binding, or first listed).
    pub sso_service: Option<MetadataEndpoint>,
    /// All advertised Single Sign-On endpoints.
    pub sso_services: Vec<MetadataEndpoint>,
    /// Selected Single Logout endpoint (matching the desired binding, or first listed).
    pub slo_service: Option<MetadataEndpoint>,
    /// All advertised Single Logout endpoints.
    pub slo_services: Vec<MetadataEndpoint>,
    /// Signing X.509 certificates (`use="signing"` or omitted `use`, never `use="encryption"`; any
    /// other `use` value rejects the metadata).
    pub signing_certificates: Vec<X509Certificate>,
    /// Encryption X.509 certificates (`use="encryption"` or omitted `use`).
    pub encryption_certificates: Vec<X509Certificate>,
    /// Selected `NameIDFormat` (matching desired format, or first listed).
    pub name_id_format: Option<String>,
    /// All advertised `NameIDFormat` values.
    pub name_id_formats: Vec<String>,
    /// Whether the IdP advertises `WantAuthnRequestsSigned="true"`.
    pub want_authn_requests_signed: bool,
}

/// Options controlling IdP metadata selection when multiple entities, bindings, or NameID formats
/// appear in a metadata XML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpMetadataParseOptions {
    /// Optional target `entityID` to select from an `<md:EntitiesDescriptor>` federation bundle.
    pub entity_id: Option<String>,
    /// Preferred SSO binding URI (defaults to `HTTP-Redirect`).
    pub desired_sso_binding: String,
    /// Preferred SLO binding URI (defaults to `HTTP-Redirect`).
    pub desired_slo_binding: String,
    /// Optional preferred `NameIDFormat` URI.
    pub desired_name_id_format: Option<String>,
    /// Maximum allowed metadata XML size in bytes.
    pub max_bytes: usize,
}

impl Default for IdpMetadataParseOptions {
    fn default() -> Self {
        Self {
            entity_id: None,
            desired_sso_binding: BINDING_HTTP_REDIRECT.to_owned(),
            desired_slo_binding: BINDING_HTTP_REDIRECT.to_owned(),
            desired_name_id_format: None,
            max_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }
}

/// Parses SAML 2.0 IdP metadata XML using default options (`HTTP-Redirect` binding preference).
///
/// PHP equivalent: `OneLogin\Saml2\IdPMetadataParser::parseXML($xml)`.
pub fn parse_idp_metadata(xml: &str) -> Result<IdpMetadata> {
    parse_idp_metadata_with_options(xml, &IdpMetadataParseOptions::default())
}

/// Parses SAML 2.0 IdP metadata XML with explicit entity, binding, and NameID selection options.
///
/// Enforces strict XXE/DTD/PI/duplicate-ID XML parsing and validates every X.509 certificate.
///
/// PHP equivalent: `OneLogin\Saml2\IdPMetadataParser::parseXML(...)`.
pub fn parse_idp_metadata_with_options(xml: &str, options: &IdpMetadataParseOptions) -> Result<IdpMetadata> {
    let doc = parse_strict_xml(xml, options.max_bytes)?;

    // Locate matching <md:EntityDescriptor> containing a direct <md:IDPSSODescriptor>.
    let mut matched_pair = None;
    for node in doc.descendants() {
        if node.is_element()
            && node.tag_name().namespace() == Some(NS_MD)
            && node.tag_name().name() == "EntityDescriptor"
        {
            let node_entity_id = node.attribute("entityID").unwrap_or("");
            if let Some(ref wanted) = options.entity_id
                && node_entity_id != wanted
            {
                continue;
            }
            let idp_descs = direct_children(node, NS_MD, "IDPSSODescriptor");
            if let Some(&idp_desc) = idp_descs.first() {
                matched_pair = Some((node, idp_desc));
                break;
            }
        }
    }

    let (entity_node, idp_desc) = matched_pair.ok_or_else(|| {
        Saml2Error::InvalidMetadata(
            "no matching `<md:EntityDescriptor>` with `<md:IDPSSODescriptor>` found".to_owned(),
        )
    })?;

    let entity_id = entity_node
        .attribute("entityID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Saml2Error::InvalidMetadata(
                "`<md:EntityDescriptor>` is missing a non-empty `entityID` attribute".to_owned(),
            )
        })?
        .to_owned();

    let want_authn_requests_signed = idp_desc
        .attribute("WantAuthnRequestsSigned")
        .is_some_and(|v| v == "true" || v == "1");

    let sso_services = parse_endpoints(idp_desc, "SingleSignOnService")?;
    let sso_service = select_endpoint(&sso_services, &options.desired_sso_binding);

    let slo_services = parse_endpoints(idp_desc, "SingleLogoutService")?;
    let slo_service = select_endpoint(&slo_services, &options.desired_slo_binding);

    let mut signing_certificates = Vec::new();
    let mut encryption_certificates = Vec::new();

    for key_desc in direct_children(idp_desc, NS_MD, "KeyDescriptor") {
        // SAML 2.0 Metadata §2.4.1.1: `use` is `signing` or `encryption`; absent means both. Any
        // other value (wrong case, empty, unknown) is a malformed descriptor and never a signing key.
        let (is_signing, is_encryption) = match key_desc.attribute("use") {
            None => (true, true),
            Some("signing") => (true, false),
            Some("encryption") => (false, true),
            Some(_) => {
                return Err(Saml2Error::InvalidMetadata(
                    "`<md:KeyDescriptor>` has an unsupported `use` value (expected `signing` or `encryption`)"
                        .to_owned(),
                ));
            }
        };

        for key_info in direct_children(key_desc, NS_DS, "KeyInfo") {
            for x509_data in direct_children(key_info, NS_DS, "X509Data") {
                for cert_node in direct_children(x509_data, NS_DS, "X509Certificate") {
                    let raw_b64 = strict_element_text(cert_node, "ds:X509Certificate")?;
                    let cert = X509Certificate::from_pem_or_base64(&raw_b64)?;
                    if is_signing {
                        signing_certificates.push(cert.clone());
                    }
                    if is_encryption {
                        encryption_certificates.push(cert);
                    }
                }
            }
        }
    }

    let mut name_id_formats = Vec::new();
    for nid_node in direct_children(idp_desc, NS_MD, "NameIDFormat") {
        let value = strict_element_text(nid_node, "md:NameIDFormat")?;
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            name_id_formats.push(trimmed.to_owned());
        }
    }

    let name_id_format = if let Some(ref desired) = options.desired_name_id_format {
        name_id_formats
            .iter()
            .find(|f| f.as_str() == desired.as_str())
            .cloned()
            .or_else(|| name_id_formats.first().cloned())
    } else {
        name_id_formats.first().cloned()
    };

    Ok(IdpMetadata {
        entity_id,
        sso_service,
        sso_services,
        slo_service,
        slo_services,
        signing_certificates,
        encryption_certificates,
        name_id_format,
        name_id_formats,
        want_authn_requests_signed,
    })
}

/// Collects `<md:{local_name}>` endpoints. Entries missing `Binding` or `Location` are skipped
/// (as in PHP); a `Location`/`ResponseLocation` that is not an absolute `http(s)` URL rejects the
/// whole document, so a `javascript:` or `data:` endpoint never reaches a redirect or form.
/// `https` itself is enforced later by [`Saml2ClientConfig::validate`].
fn parse_endpoints(idp_desc: roxmltree::Node<'_, '_>, local_name: &str) -> Result<Vec<MetadataEndpoint>> {
    let mut endpoints = Vec::new();
    for ep in direct_children(idp_desc, NS_MD, local_name) {
        let (Some(binding), Some(location)) = (ep.attribute("Binding"), ep.attribute("Location")) else {
            continue;
        };
        let (binding, location) = (binding.trim(), location.trim());
        if binding.is_empty() || location.is_empty() {
            continue;
        }
        let response_location = ep
            .attribute("ResponseLocation")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        for (attr, url) in std::iter::once(("Location", location))
            .chain(response_location.as_deref().map(|r| ("ResponseLocation", r)))
        {
            // Name the field and the violated rule only: the rejected URL may carry credentials.
            if let Some(why) = endpoint_url_violation(url, true) {
                return Err(Saml2Error::InvalidMetadata(format!(
                    "`<md:{local_name}>` `{attr}` {why}"
                )));
            }
        }
        endpoints.push(MetadataEndpoint {
            binding: binding.to_owned(),
            location: location.to_owned(),
            response_location,
        });
    }
    Ok(endpoints)
}

fn select_endpoint(endpoints: &[MetadataEndpoint], desired_binding: &str) -> Option<MetadataEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.binding == desired_binding)
        .cloned()
        .or_else(|| endpoints.first().cloned())
}

/// Generates SAML 2.0 Service Provider metadata XML (`<md:EntityDescriptor>`).
///
/// PHP equivalent: `OneLogin\Saml2\Metadata::builder()` and `Slides\Saml2\Auth::getMetadata()`.
pub fn build_sp_metadata(config: &Saml2ClientConfig) -> Result<String> {
    let now = current_unix_secs()?;
    build_sp_metadata_at(
        config,
        Some(now + i64::try_from(DEFAULT_METADATA_VALID_SECONDS).unwrap_or(172_800)),
        Some(DEFAULT_METADATA_CACHE_SECONDS),
        None,
    )
}

/// Generates SAML 2.0 Service Provider metadata XML with explicit `validUntil`, `cacheDuration`,
/// and optional `ID` (used when signing metadata or in deterministic tests).
pub fn build_sp_metadata_at(
    config: &Saml2ClientConfig,
    valid_until_unix: Option<i64>,
    cache_duration_secs: Option<u64>,
    metadata_id: Option<&str>,
) -> Result<String> {
    config.sp.validate()?;
    ensure_xml_chars("metadata_id", metadata_id.unwrap_or(""))?;
    if let Some(ref org) = config.organization {
        for (label, value) in [
            ("organization.lang", &org.lang),
            ("organization.name", &org.name),
            ("organization.display_name", &org.display_name),
            ("organization.url", &org.url),
        ] {
            ensure_xml_chars(label, value)?;
        }
    }
    for contact in &config.contacts {
        ensure_xml_chars("contact.contact_type", &contact.contact_type)?;
        ensure_xml_chars("contact.given_name", &contact.given_name)?;
        ensure_xml_chars("contact.email_address", &contact.email_address)?;
    }

    let mut entity_attrs = String::new();
    if let Some(id) = metadata_id {
        entity_attrs.push_str(" ID=\"");
        entity_attrs.push_str(&escape_xml_attr(id));
        entity_attrs.push('"');
    } else if config.security.sign_metadata {
        let generated_id = crate::binding::generate_saml_id()?;
        entity_attrs.push_str(" ID=\"");
        entity_attrs.push_str(&escape_xml_attr(&generated_id));
        entity_attrs.push('"');
    }

    if let Some(vu) = valid_until_unix {
        let vu_str = format_saml_timestamp(vu)?;
        entity_attrs.push_str(" validUntil=\"");
        entity_attrs.push_str(&vu_str);
        entity_attrs.push('"');
    }

    if let Some(cd) = cache_duration_secs {
        entity_attrs.push_str(&format!(" cacheDuration=\"PT{cd}S\""));
    }

    let authn_signed = if config.security.authn_requests_signed {
        "true"
    } else {
        "false"
    };
    let want_assertions_signed = if config.security.want_assertions_signed {
        "true"
    } else {
        "false"
    };

    let mut key_desc_xml = String::new();
    if let Some(ref cert) = config.sp.certificate {
        key_desc_xml = format!(
            concat!(
                "        <md:KeyDescriptor use=\"signing\">\n",
                "            <ds:KeyInfo xmlns:ds=\"{ns_ds}\">\n",
                "                <ds:X509Data>\n",
                "                    <ds:X509Certificate>{cert}</ds:X509Certificate>\n",
                "                </ds:X509Data>\n",
                "            </ds:KeyInfo>\n",
                "        </md:KeyDescriptor>\n"
            ),
            ns_ds = NS_DS,
            cert = cert.to_base64(),
        );
    }

    let mut sls_xml = String::new();
    if let Some(ref sls_url) = config.sp.sls_url
        && !sls_url.trim().is_empty()
    {
        sls_xml = format!(
            "        <md:SingleLogoutService Binding=\"{}\" Location=\"{}\" />\n",
            escape_xml_attr(&config.sp.sls_binding),
            escape_xml_attr(sls_url.trim()),
        );
    }

    let mut org_xml = String::new();
    if let Some(ref org) = config.organization {
        org_xml = render_organization(org);
    }

    let mut contacts_xml = String::new();
    for contact in &config.contacts {
        contacts_xml.push_str(&render_contact(contact));
    }

    let xml = format!(
        concat!(
            "<?xml version=\"1.0\"?>\n",
            "<md:EntityDescriptor xmlns:md=\"{ns_md}\"{entity_attrs} entityID=\"{entity_id}\">\n",
            "    <md:SPSSODescriptor AuthnRequestsSigned=\"{authn_signed}\" WantAssertionsSigned=\"{want_assertions_signed}\" protocolSupportEnumeration=\"{ns_samlp}\">\n",
            "{key_desc_xml}{sls_xml}",
            "        <md:NameIDFormat>{name_id_format}</md:NameIDFormat>\n",
            "        <md:AssertionConsumerService Binding=\"{acs_binding}\" Location=\"{acs_url}\" index=\"1\" />\n",
            "    </md:SPSSODescriptor>{org_xml}{contacts_xml}\n",
            "</md:EntityDescriptor>"
        ),
        ns_md = NS_MD,
        entity_attrs = entity_attrs,
        entity_id = escape_xml_attr(&config.sp.entity_id),
        authn_signed = authn_signed,
        want_assertions_signed = want_assertions_signed,
        ns_samlp = NS_SAMLP,
        key_desc_xml = key_desc_xml,
        sls_xml = sls_xml,
        name_id_format = escape_xml_text(&config.sp.name_id_format),
        acs_binding = escape_xml_attr(&config.sp.acs_binding),
        acs_url = escape_xml_attr(&config.sp.acs_url),
        org_xml = org_xml,
        contacts_xml = contacts_xml,
    );

    if config.security.sign_metadata {
        let key = config.sp.private_key.as_ref().ok_or_else(|| {
            Saml2Error::Configuration("SP private_key is required when `sign_metadata` is enabled".to_owned())
        })?;
        return sign_enveloped_xml(
            &xml,
            key,
            config.sp.certificate.as_ref(),
            config.security.signature_algorithm,
            config.security.digest_algorithm,
        );
    }

    Ok(xml)
}

fn render_organization(org: &OrganizationInfo) -> String {
    let lang = escape_xml_attr(&org.lang);
    format!(
        concat!(
            "\n    <md:Organization>\n",
            "        <md:OrganizationName xml:lang=\"{lang}\">{name}</md:OrganizationName>\n",
            "        <md:OrganizationDisplayName xml:lang=\"{lang}\">{display}</md:OrganizationDisplayName>\n",
            "        <md:OrganizationURL xml:lang=\"{lang}\">{url}</md:OrganizationURL>\n",
            "    </md:Organization>"
        ),
        lang = lang,
        name = escape_xml_text(&org.name),
        display = escape_xml_text(&org.display_name),
        url = escape_xml_text(&org.url),
    )
}

fn render_contact(contact: &ContactPerson) -> String {
    format!(
        concat!(
            "\n    <md:ContactPerson contactType=\"{ct}\">\n",
            "        <md:GivenName>{name}</md:GivenName>\n",
            "        <md:EmailAddress>{email}</md:EmailAddress>\n",
            "    </md:ContactPerson>"
        ),
        ct = escape_xml_attr(&contact.contact_type),
        name = escape_xml_text(&contact.given_name),
        email = escape_xml_text(&contact.email_address),
    )
}
