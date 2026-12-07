//! Clean-room XML-DSig 1.0/1.1 enveloped signature verification and generation for SAML 2.0.
//!
//! Implemented strictly from the W3C XML Signature Syntax and Processing specification
//! (<https://www.w3.org/TR/xmldsig-core1/>) with zero `robrichards/xmlseclibs` code.
//!
//! Security invariants enforced on verification:
//! - `<ds:Signature>` MUST be a direct child of the target element being verified.
//! - `<ds:SignedInfo>` MUST contain exactly one `<ds:Reference>` whose `URI` equals
//!   `#<target_element/@ID>`.
//! - Only `enveloped-signature` (mandatory) and Exclusive C14N (`xml-exc-c14n#` or
//!   `xml-exc-c14n#WithComments`) transforms are permitted; XPath, XSLT, and unknown transforms
//!   are rejected.
//! - Algorithm pinning: SHA-1 (`rsa-sha1`, `sha1`), HMAC, and any algorithm not in
//!   `allowed_algorithms` are rejected.
//! - Embedded `<ds:KeyInfo>` is never trusted to choose a verification key; verification uses
//!   only the caller's configured IdP [`X509Certificate`] set.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use roxmltree::Node;
use subtle::ConstantTimeEq;

use crate::c14n::{C14nMode, canonicalize_node, parse_prefix_list};
use crate::constants::{NS_DS, NS_EXC_C14N, TRANSFORM_ENVELOPED_SIGNATURE};
use crate::crypto::{DigestAlgorithm, SignatureAlgorithm, SigningKey, X509Certificate};
use crate::error::{Result, Saml2Error};
use crate::xml::{direct_children, parse_strict_xml_default, strict_element_text};

/// Metadata returned after a valid enveloped XML-DSig signature is cryptographically verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    /// Verified asymmetric signature algorithm.
    pub signature_algorithm: SignatureAlgorithm,
    /// Verified digest algorithm.
    pub digest_algorithm: DigestAlgorithm,
    /// Element `ID` covered by `<ds:Reference URI="#...">`.
    pub reference_id: String,
}

/// Verifies the direct-child enveloped `<ds:Signature>` of `target_element` against `idp_certs`.
///
/// Returns `Ok(VerifiedSignature)` only when:
/// 1. `target_element` has a non-empty `ID` attribute and exactly one direct `<ds:Signature>` child.
/// 2. `<ds:SignedInfo>` has one `<ds:CanonicalizationMethod>` (Exclusive C14N), one pinned
///    `<ds:SignatureMethod>`, and one `<ds:Reference URI="#<ID>">` with allowed transforms.
/// 3. The digest of canonicalized `target_element` (excluding `<ds:Signature>`) matches
///    `<ds:DigestValue>` in constant time.
/// 4. `<ds:SignatureValue>` verifies over canonicalized `<ds:SignedInfo>` with at least one
///    certificate in `idp_certs`.
pub fn verify_enveloped_signature(
    target_element: Node<'_, '_>,
    idp_certs: &[X509Certificate],
    allowed_algorithms: &[SignatureAlgorithm],
) -> Result<VerifiedSignature> {
    if idp_certs.is_empty() {
        return Err(Saml2Error::Configuration(
            "at least one IdP X.509 certificate is required for signature verification".to_owned(),
        ));
    }

    let target_id = target_element
        .attribute("ID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Saml2Error::SignatureStructure(format!(
                "signed target `<{}>` is missing a non-empty `ID` attribute",
                target_element.tag_name().name()
            ))
        })?;

    let sig_nodes = direct_children(target_element, NS_DS, "Signature");
    if sig_nodes.is_empty() {
        return Err(Saml2Error::SignatureMissing(format!(
            "missing direct `<ds:Signature>` child on `<{}>`",
            target_element.tag_name().name()
        )));
    }
    if sig_nodes.len() > 1 {
        return Err(Saml2Error::SignatureStructure(format!(
            "expected at most one direct `<ds:Signature>` child on `<{}>`, found {}",
            target_element.tag_name().name(),
            sig_nodes.len()
        )));
    }
    let sig_node = sig_nodes[0];

    // Exactly one <ds:SignedInfo> and one <ds:SignatureValue>.
    let signed_info_nodes = direct_children(sig_node, NS_DS, "SignedInfo");
    if signed_info_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:SignedInfo>` inside `<ds:Signature>`".to_owned(),
        ));
    }
    let signed_info = signed_info_nodes[0];

    let sig_val_nodes = direct_children(sig_node, NS_DS, "SignatureValue");
    if sig_val_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:SignatureValue>` inside `<ds:Signature>`".to_owned(),
        ));
    }
    let sig_val_node = sig_val_nodes[0];

    // CanonicalizationMethod on <ds:SignedInfo>.
    let c14n_nodes = direct_children(signed_info, NS_DS, "CanonicalizationMethod");
    if c14n_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:CanonicalizationMethod>` in `<ds:SignedInfo>`".to_owned(),
        ));
    }
    let c14n_alg_uri = c14n_nodes[0].attribute("Algorithm").ok_or_else(|| {
        Saml2Error::SignatureStructure(
            "`<ds:CanonicalizationMethod>` is missing `Algorithm` attribute".to_owned(),
        )
    })?;
    let signed_info_c14n_mode = C14nMode::from_uri(c14n_alg_uri)?;
    let signed_info_prefix_list = extract_inclusive_prefix_list(c14n_nodes[0])?;

    // SignatureMethod on <ds:SignedInfo>.
    let sig_method_nodes = direct_children(signed_info, NS_DS, "SignatureMethod");
    if sig_method_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:SignatureMethod>` in `<ds:SignedInfo>`".to_owned(),
        ));
    }
    let sig_method_uri = sig_method_nodes[0].attribute("Algorithm").ok_or_else(|| {
        Saml2Error::SignatureStructure("`<ds:SignatureMethod>` is missing `Algorithm` attribute".to_owned())
    })?;
    let sig_alg = SignatureAlgorithm::from_uri(sig_method_uri)?;
    if !allowed_algorithms.contains(&sig_alg) {
        return Err(Saml2Error::UnsupportedAlgorithm(sig_method_uri.to_owned()));
    }

    // Exactly one <ds:Reference> targeting `#<target_id>`.
    let ref_nodes = direct_children(signed_info, NS_DS, "Reference");
    if ref_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(format!(
            "expected exactly one `<ds:Reference>` in `<ds:SignedInfo>`, found {}",
            ref_nodes.len()
        )));
    }
    let reference = ref_nodes[0];

    let ref_uri = reference.attribute("URI").ok_or_else(|| {
        Saml2Error::SignatureStructure("`<ds:Reference>` is missing `URI` attribute".to_owned())
    })?;
    let expected_uri = format!("#{target_id}");
    if ref_uri != expected_uri {
        return Err(Saml2Error::SignatureStructure(format!(
            "`<ds:Reference URI>` mismatch: expected `{expected_uri}`, got `{ref_uri}`"
        )));
    }

    // Validate <ds:Transforms>.
    let transforms_containers = direct_children(reference, NS_DS, "Transforms");
    if transforms_containers.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:Transforms>` inside `<ds:Reference>`".to_owned(),
        ));
    }
    let transform_nodes = direct_children(transforms_containers[0], NS_DS, "Transform");
    if transform_nodes.is_empty() || transform_nodes.len() > 2 {
        return Err(Saml2Error::SignatureStructure(format!(
            "expected 1 or 2 `<ds:Transform>` entries, found {}",
            transform_nodes.len()
        )));
    }

    let mut has_enveloped = false;
    let mut ref_c14n_mode: Option<C14nMode> = None;
    let mut ref_prefix_list: Vec<String> = Vec::new();

    for tnode in transform_nodes {
        let alg = tnode.attribute("Algorithm").ok_or_else(|| {
            Saml2Error::SignatureStructure("`<ds:Transform>` is missing `Algorithm` attribute".to_owned())
        })?;

        if alg == TRANSFORM_ENVELOPED_SIGNATURE {
            if has_enveloped {
                return Err(Saml2Error::SignatureStructure(
                    "duplicate enveloped-signature transform".to_owned(),
                ));
            }
            has_enveloped = true;
        } else if let Ok(mode) = C14nMode::from_uri(alg) {
            if ref_c14n_mode.is_some() {
                return Err(Saml2Error::SignatureStructure(
                    "duplicate canonicalization transform".to_owned(),
                ));
            }
            ref_c14n_mode = Some(mode);
            ref_prefix_list = extract_inclusive_prefix_list(tnode)?;
        } else {
            return Err(Saml2Error::UnsupportedTransform(alg.to_owned()));
        }
    }

    if !has_enveloped {
        return Err(Saml2Error::SignatureStructure(
            "enveloped-signature transform is required".to_owned(),
        ));
    }

    let effective_ref_c14n = ref_c14n_mode.unwrap_or(C14nMode::Exclusive);

    // DigestMethod & DigestValue.
    let digest_method_nodes = direct_children(reference, NS_DS, "DigestMethod");
    if digest_method_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:DigestMethod>` in `<ds:Reference>`".to_owned(),
        ));
    }
    let digest_uri = digest_method_nodes[0].attribute("Algorithm").ok_or_else(|| {
        Saml2Error::SignatureStructure("`<ds:DigestMethod>` is missing `Algorithm` attribute".to_owned())
    })?;
    let digest_alg = DigestAlgorithm::from_uri(digest_uri)?;

    let digest_val_nodes = direct_children(reference, NS_DS, "DigestValue");
    if digest_val_nodes.len() != 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected exactly one `<ds:DigestValue>` in `<ds:Reference>`".to_owned(),
        ));
    }
    let digest_b64 = strict_element_text(digest_val_nodes[0], "ds:DigestValue")?;
    let expected_digest = decode_base64_whitespace_tolerant(&digest_b64)?;

    // Step 1: Verify cryptographic signature over canonicalized <ds:SignedInfo> first, or verify
    // digest and signature together. Checking both ensures neither is bypassed.
    let sig_b64 = strict_element_text(sig_val_node, "ds:SignatureValue")?;
    let sig_bytes = decode_base64_whitespace_tolerant(&sig_b64)?;

    let si_prefixes: Vec<&str> = signed_info_prefix_list.iter().map(String::as_str).collect();
    let canonical_signed_info = canonicalize_node(signed_info, signed_info_c14n_mode, &si_prefixes, &[])?;

    let mut sig_verified = false;
    for cert in idp_certs {
        if cert.verify(sig_alg, &canonical_signed_info, &sig_bytes).is_ok() {
            sig_verified = true;
            break;
        }
    }
    if !sig_verified {
        return Err(Saml2Error::InvalidSignature);
    }

    // Step 2: Canonicalize target_element excluding <ds:Signature> and check digest in constant time.
    let ref_prefixes: Vec<&str> = ref_prefix_list.iter().map(String::as_str).collect();
    let canonical_target = canonicalize_node(
        target_element,
        effective_ref_c14n,
        &ref_prefixes,
        &[sig_node.id()],
    )?;
    let computed_digest = digest_alg.compute(&canonical_target);

    if computed_digest.len() != expected_digest.len() || !bool::from(computed_digest.ct_eq(&expected_digest))
    {
        return Err(Saml2Error::DigestMismatch);
    }

    Ok(VerifiedSignature {
        signature_algorithm: sig_alg,
        digest_algorithm: digest_alg,
        reference_id: target_id.to_owned(),
    })
}

/// Signs the root element of `xml` with an enveloped XML-DSig `<ds:Signature>` using Exclusive
/// C14N (`http://www.w3.org/2001/10/xml-exc-c14n#`).
///
/// The root element MUST have a non-empty `ID` attribute. The `<ds:Signature>` element is inserted
/// immediately after the first direct `<saml:Issuer>` closing tag if present (matching SAML 2.0
/// schema ordering), or immediately after the root element's opening tag otherwise.
pub fn sign_enveloped_xml(
    xml: &str,
    signing_key: &SigningKey,
    certificate: Option<&X509Certificate>,
    sig_alg: SignatureAlgorithm,
    digest_alg: DigestAlgorithm,
) -> Result<String> {
    let doc = parse_strict_xml_default(xml)?;
    let root = doc.root_element();

    let target_id = root.attribute("ID").filter(|s| !s.is_empty()).ok_or_else(|| {
        Saml2Error::SigningFailed("root XML element must have a non-empty `ID` attribute to sign".to_owned())
    })?;

    // Canonicalize the unsigned root element (identical to enveloped-signature transform result).
    let canonical_target = canonicalize_node(root, C14nMode::Exclusive, &[], &[])?;
    let digest_b64 = BASE64_STANDARD.encode(digest_alg.compute(&canonical_target));

    let signed_info_xml = format!(
        concat!(
            "<ds:SignedInfo xmlns:ds=\"{ns_ds}\">",
            "<ds:CanonicalizationMethod Algorithm=\"{c14n}\"></ds:CanonicalizationMethod>",
            "<ds:SignatureMethod Algorithm=\"{sig_alg}\"></ds:SignatureMethod>",
            "<ds:Reference URI=\"#{id}\">",
            "<ds:Transforms>",
            "<ds:Transform Algorithm=\"{enveloped}\"></ds:Transform>",
            "<ds:Transform Algorithm=\"{c14n}\"></ds:Transform>",
            "</ds:Transforms>",
            "<ds:DigestMethod Algorithm=\"{digest_alg}\"></ds:DigestMethod>",
            "<ds:DigestValue>{digest}</ds:DigestValue>",
            "</ds:Reference>",
            "</ds:SignedInfo>"
        ),
        ns_ds = NS_DS,
        c14n = C14nMode::Exclusive.uri(),
        sig_alg = sig_alg.uri(),
        id = target_id,
        enveloped = TRANSFORM_ENVELOPED_SIGNATURE,
        digest_alg = digest_alg.uri(),
        digest = digest_b64,
    );

    // Canonicalize <ds:SignedInfo> using our own C14N engine so signing & verification match
    // byte-for-byte.
    let si_doc = parse_strict_xml_default(&signed_info_xml)?;
    let canonical_signed_info = canonicalize_node(si_doc.root_element(), C14nMode::Exclusive, &[], &[])?;

    let signature_bytes = signing_key.sign(sig_alg, &canonical_signed_info)?;
    let signature_b64 = BASE64_STANDARD.encode(&signature_bytes);

    let key_info_xml = match certificate {
        Some(cert) => format!(
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            cert.to_base64()
        ),
        None => String::new(),
    };

    // Note: <ds:SignedInfo> inherits `xmlns:ds` from `<ds:Signature xmlns:ds="...">`, which
    // Exclusive C14N renders onto `<ds:SignedInfo>` identically to `signed_info_xml` above.
    let inner_signed_info = signed_info_xml.replacen(
        &format!("<ds:SignedInfo xmlns:ds=\"{NS_DS}\">"),
        "<ds:SignedInfo>",
        1,
    );

    let signature_block = format!(
        "<ds:Signature xmlns:ds=\"{NS_DS}\">{inner_signed_info}<ds:SignatureValue>{signature_b64}</ds:SignatureValue>{key_info_xml}</ds:Signature>"
    );

    // Find insertion point: after direct `<saml:Issuer>...</saml:Issuer>` if present, else right
    // after the root element's start tag `>`.
    let insert_offset = if let Some(issuer) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Issuer")
    {
        issuer.range().end
    } else {
        let root_slice = &xml[root.range()];
        let gt_rel = root_slice
            .find('>')
            .ok_or_else(|| Saml2Error::SigningFailed("malformed root element opening tag".to_owned()))?;
        root.range().start + gt_rel + 1
    };

    let mut signed_xml = String::with_capacity(xml.len() + signature_block.len());
    signed_xml.push_str(&xml[..insert_offset]);
    signed_xml.push_str(&signature_block);
    signed_xml.push_str(&xml[insert_offset..]);
    Ok(signed_xml)
}

fn extract_inclusive_prefix_list(node: Node<'_, '_>) -> Result<Vec<String>> {
    let inc_nodes = direct_children(node, NS_EXC_C14N, "InclusiveNamespaces");
    if inc_nodes.len() > 1 {
        return Err(Saml2Error::SignatureStructure(
            "expected at most one `<ec:InclusiveNamespaces>` element".to_owned(),
        ));
    }
    if let Some(inc) = inc_nodes.first()
        && let Some(raw) = inc.attribute("PrefixList")
    {
        return Ok(parse_prefix_list(raw)
            .into_iter()
            .map(ToOwned::to_owned)
            .collect());
    }
    Ok(Vec::new())
}

fn decode_base64_whitespace_tolerant(raw: &str) -> Result<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| Saml2Error::Base64Decode(err.to_string()))
}
