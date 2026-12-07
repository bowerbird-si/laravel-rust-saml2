//! Clean-room XML-DSig 1.0/1.1 enveloped signature verification and generation for SAML 2.0.
//!
//! Implemented strictly from the W3C XML Signature Syntax and Processing specification
//! (<https://www.w3.org/TR/xmldsig-core1/>) with zero `robrichards/xmlseclibs` code.
//!
//! Security invariants enforced on verification:
//! - `<ds:Signature>` MUST be a direct child of the target element being verified.
//! - `<ds:SignedInfo>` MUST contain exactly one `<ds:Reference>` whose `URI` equals
//!   `#<target_element/@ID>`.
//! - `<ds:Signature>`, `<ds:SignedInfo>`, `<ds:Reference>` and `<ds:Transforms>` must have exactly
//!   the schema's children in order (one each; `<ds:KeyInfo>` optional; no `<ds:Object>`, no
//!   foreign or duplicate elements).
//! - `<ds:Transforms>` must be exactly `enveloped-signature` followed by one Exclusive C14N
//!   transform (`xml-exc-c14n#` or `xml-exc-c14n#WithComments`); XPath, XSLT, inclusive C14N,
//!   duplicate and unknown transforms are rejected.
//! - Algorithm pinning: SHA-1 (`rsa-sha1`, `sha1`), HMAC, and any algorithm not in
//!   `allowed_algorithms` are rejected.
//! - Embedded `<ds:KeyInfo>` is never trusted to choose a verification key; verification uses
//!   only the caller's configured IdP [`X509Certificate`] set.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use roxmltree::Node;
use subtle::ConstantTimeEq;

use crate::c14n::{C14nMode, canonicalize_node, parse_prefix_list};
use crate::constants::{MAX_PREFIX_LIST_ENTRIES, NS_DS, NS_EXC_C14N, NS_SAML, TRANSFORM_ENVELOPED_SIGNATURE};
use crate::crypto::{DigestAlgorithm, SignatureAlgorithm, SigningKey, X509Certificate};
use crate::error::{Result, Saml2Error};
use crate::xml::{
    direct_children, element_qname, escape_xml_attr, parse_strict_xml_default, strict_element_text,
};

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

    // <ds:Signature> = SignedInfo, SignatureValue, KeyInfo? — nothing else (no <ds:Object>,
    // no foreign elements a different verifier could be confused by).
    let sig_children = element_children(sig_node);
    let (signed_info, sig_val_node) = match sig_children.as_slice() {
        [si, sv] | [si, sv, _] => (*si, *sv),
        _ => {
            return Err(structure(
                "`<ds:Signature>` must contain exactly `<ds:SignedInfo>`, `<ds:SignatureValue>` and an optional `<ds:KeyInfo>`",
            ));
        }
    };
    expect_ds(signed_info, "SignedInfo")?;
    expect_ds(sig_val_node, "SignatureValue")?;
    if let Some(&key_info) = sig_children.get(2) {
        // Parsed for shape only; embedded keys are never used to verify.
        expect_ds(key_info, "KeyInfo")?;
    }

    // <ds:SignedInfo> = CanonicalizationMethod, SignatureMethod, Reference — exactly one each.
    let si_children = element_children(signed_info);
    let [c14n_node, sig_method_node, reference] = si_children.as_slice() else {
        return Err(structure(
            "`<ds:SignedInfo>` must contain exactly one `<ds:CanonicalizationMethod>`, `<ds:SignatureMethod>` and `<ds:Reference>`",
        ));
    };
    let (c14n_node, sig_method_node, reference) = (*c14n_node, *sig_method_node, *reference);
    expect_ds(c14n_node, "CanonicalizationMethod")?;
    expect_ds(sig_method_node, "SignatureMethod")?;
    expect_ds(reference, "Reference")?;

    let c14n_alg_uri = algorithm_attr(c14n_node, "ds:CanonicalizationMethod")?;
    let signed_info_c14n_mode = C14nMode::from_uri(c14n_alg_uri)?;
    let signed_info_prefix_list = extract_inclusive_prefix_list(c14n_node)?;

    // <ds:SignatureMethod> takes no parameters (rejects HMACOutputLength truncation tricks).
    if !element_children(sig_method_node).is_empty() {
        return Err(structure("`<ds:SignatureMethod>` must not have child elements"));
    }
    let sig_method_uri = algorithm_attr(sig_method_node, "ds:SignatureMethod")?;
    let sig_alg = SignatureAlgorithm::from_uri(sig_method_uri)?;
    if !allowed_algorithms.contains(&sig_alg) {
        return Err(Saml2Error::UnsupportedAlgorithm(sig_method_uri.to_owned()));
    }

    // <ds:Reference URI="#<target ID>"> — no same-document `URI=""`, no external URIs.
    let ref_uri = reference.attribute("URI").ok_or_else(|| {
        Saml2Error::SignatureStructure("`<ds:Reference>` is missing `URI` attribute".to_owned())
    })?;
    let expected_uri = format!("#{target_id}");
    if ref_uri != expected_uri {
        return Err(Saml2Error::SignatureStructure(format!(
            "`<ds:Reference URI>` mismatch: expected `{expected_uri}`, got `{ref_uri}`"
        )));
    }

    // <ds:Reference> = Transforms, DigestMethod, DigestValue — exactly one each.
    let ref_children = element_children(reference);
    let [transforms_node, digest_method_node, digest_value_node] = ref_children.as_slice() else {
        return Err(structure(
            "`<ds:Reference>` must contain exactly one `<ds:Transforms>`, `<ds:DigestMethod>` and `<ds:DigestValue>`",
        ));
    };
    let (transforms_node, digest_method_node, digest_value_node) =
        (*transforms_node, *digest_method_node, *digest_value_node);
    expect_ds(transforms_node, "Transforms")?;
    expect_ds(digest_method_node, "DigestMethod")?;
    expect_ds(digest_value_node, "DigestValue")?;

    // <ds:Transforms> = enveloped-signature, then one Exclusive C14N transform. Nothing else: no
    // XPath, XSLT, Base64, inclusive C14N, duplicates or reordering.
    let transform_nodes = element_children(transforms_node);
    let [enveloped_node, c14n_transform_node] = transform_nodes.as_slice() else {
        return Err(Saml2Error::SignatureStructure(format!(
            "expected exactly 2 `<ds:Transform>` entries (enveloped-signature, Exclusive C14N), found {}",
            transform_nodes.len()
        )));
    };
    let (enveloped_node, c14n_transform_node) = (*enveloped_node, *c14n_transform_node);
    expect_ds(enveloped_node, "Transform")?;
    expect_ds(c14n_transform_node, "Transform")?;

    let enveloped_alg = algorithm_attr(enveloped_node, "ds:Transform")?;
    if enveloped_alg != TRANSFORM_ENVELOPED_SIGNATURE {
        return Err(if C14nMode::from_uri(enveloped_alg).is_ok() {
            structure("the enveloped-signature transform must come first")
        } else {
            Saml2Error::UnsupportedTransform(enveloped_alg.to_owned())
        });
    }
    if !element_children(enveloped_node).is_empty() {
        return Err(structure("the enveloped-signature transform takes no parameters"));
    }

    let c14n_transform_alg = algorithm_attr(c14n_transform_node, "ds:Transform")?;
    if c14n_transform_alg == TRANSFORM_ENVELOPED_SIGNATURE {
        return Err(structure("duplicate enveloped-signature transform"));
    }
    // XML-DSig §4.4.3.3: dereferencing a bare same-document `#ID` reference yields the element's
    // node-set *with comments removed*, before any transform runs. A `...#WithComments` transform
    // therefore has no comments left to keep, and the reference is always digested without them.
    // `<ds:SignedInfo>` itself is canonicalized with its own declared CanonicalizationMethod.
    C14nMode::from_uri(c14n_transform_alg)
        .map_err(|_| Saml2Error::UnsupportedTransform(c14n_transform_alg.to_owned()))?;
    let effective_ref_c14n = C14nMode::Exclusive;
    let ref_prefix_list = extract_inclusive_prefix_list(c14n_transform_node)?;

    // DigestMethod & DigestValue.
    if !element_children(digest_method_node).is_empty() {
        return Err(structure("`<ds:DigestMethod>` must not have child elements"));
    }
    let digest_uri = algorithm_attr(digest_method_node, "ds:DigestMethod")?;
    let digest_alg = DigestAlgorithm::from_uri(digest_uri)?;

    let digest_b64 = strict_element_text(digest_value_node, "ds:DigestValue")?;
    let expected_digest = decode_base64_whitespace_tolerant(&digest_b64)?;

    // Verify the cryptographic signature over canonicalized <ds:SignedInfo> first, then the
    // reference digest. Both must pass.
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
/// schema ordering), or immediately after the root element's opening tag otherwise (found with a
/// quote-aware scan, so `>` inside an attribute value is skipped; a self-closing `<Root .../>` is
/// expanded to `<Root ...><ds:Signature>…</ds:Signature></Root>`).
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
        id = escape_xml_attr(target_id),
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

    let mut signed_xml = String::with_capacity(xml.len() + signature_block.len() + 64);

    // Insertion point: after a direct `<saml:Issuer>...</saml:Issuer>` if present, else right after
    // the root element's start tag.
    if let Some(issuer) = root.children().find(|n| {
        n.is_element() && n.tag_name().namespace() == Some(NS_SAML) && n.tag_name().name() == "Issuer"
    }) {
        let offset = issuer.range().end;
        signed_xml.push_str(&xml[..offset]);
        signed_xml.push_str(&signature_block);
        signed_xml.push_str(&xml[offset..]);
        return Ok(signed_xml);
    }

    let start = root.range().start;
    let (tag_end, self_closing) = scan_start_tag_end(&xml[start..root.range().end])
        .ok_or_else(|| Saml2Error::SigningFailed("malformed root element opening tag".to_owned()))?;
    let tag_end = start + tag_end;
    if self_closing {
        // `<Root a="1"/>` becomes `<Root a="1"><ds:Signature>…</ds:Signature></Root>`, which
        // canonicalizes identically to the signed (empty) element.
        let slash = xml[..tag_end - 1].trim_end().len() - 1;
        signed_xml.push_str(&xml[..slash]);
        signed_xml.push('>');
        signed_xml.push_str(&signature_block);
        signed_xml.push_str("</");
        signed_xml.push_str(element_qname(root));
        signed_xml.push('>');
    } else {
        signed_xml.push_str(&xml[..tag_end]);
        signed_xml.push_str(&signature_block);
    }
    signed_xml.push_str(&xml[tag_end..]);
    Ok(signed_xml)
}

/// Scans an element start tag (`tag` begins with `<`) and returns the byte offset just past its
/// closing `>` and whether it is self-closing (`/>`). Quoted attribute values are skipped, so a
/// `>` or `/` inside `a="x>y"` is not mistaken for the end of the tag.
fn scan_start_tag_end(tag: &str) -> Option<(usize, bool)> {
    let bytes = tag.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut quote: Option<u8> = None;
    let mut last_significant = b'<';
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some((i + 1, last_significant == b'/')),
                _ => {}
            },
        }
        if quote.is_none() && !b.is_ascii_whitespace() && b != b'"' && b != b'\'' {
            last_significant = b;
        }
    }
    None
}

/// Reads the optional single `<ec:InclusiveNamespaces PrefixList="...">` parameter of a C14N
/// method. Any other child element, or more than one, is rejected.
fn extract_inclusive_prefix_list(node: Node<'_, '_>) -> Result<Vec<String>> {
    let children = element_children(node);
    let inc = match children.as_slice() {
        [] => return Ok(Vec::new()),
        [inc]
            if inc.tag_name().namespace() == Some(NS_EXC_C14N)
                && inc.tag_name().name() == "InclusiveNamespaces" =>
        {
            *inc
        }
        _ => {
            return Err(structure(
                "a canonicalization method may only carry one `<ec:InclusiveNamespaces>` parameter",
            ));
        }
    };
    if !element_children(inc).is_empty() {
        return Err(structure("`<ec:InclusiveNamespaces>` must be empty"));
    }
    let prefixes: Vec<String> = inc
        .attribute("PrefixList")
        .map(parse_prefix_list)
        .unwrap_or_default()
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    if prefixes.len() > MAX_PREFIX_LIST_ENTRIES {
        return Err(Saml2Error::SignatureStructure(format!(
            "`<ec:InclusiveNamespaces>` PrefixList has more than {MAX_PREFIX_LIST_ENTRIES} entries"
        )));
    }
    Ok(prefixes)
}

/// All element children of `node`, in document order.
fn element_children<'a, 'input>(node: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    node.children().filter(Node::is_element).collect()
}

/// Requires `node` to be the XML-DSig element `local_name`.
fn expect_ds(node: Node<'_, '_>, local_name: &str) -> Result<()> {
    if node.tag_name().namespace() == Some(NS_DS) && node.tag_name().name() == local_name {
        Ok(())
    } else {
        Err(Saml2Error::SignatureStructure(format!(
            "expected `<ds:{local_name}>`, found `<{}>`",
            node.tag_name().name()
        )))
    }
}

/// The required `Algorithm` attribute of an XML-DSig method element.
fn algorithm_attr<'a>(node: Node<'a, '_>, label: &str) -> Result<&'a str> {
    node.attribute("Algorithm").ok_or_else(|| {
        Saml2Error::SignatureStructure(format!("`<{label}>` is missing `Algorithm` attribute"))
    })
}

fn structure(message: &str) -> Saml2Error {
    Saml2Error::SignatureStructure(message.to_owned())
}

fn decode_base64_whitespace_tolerant(raw: &str) -> Result<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| Saml2Error::Base64Decode(err.to_string()))
}
