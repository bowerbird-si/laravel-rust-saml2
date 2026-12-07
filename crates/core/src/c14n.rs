//! Clean-room W3C Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#`).
//!
//! Implemented directly from the W3C Exclusive XML Canonicalization 1.0 Recommendation
//! (<https://www.w3.org/TR/xml-exc-c14n/>) and Canonical XML 1.0 (<https://www.w3.org/TR/xml-c14n>).

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Node, NodeId, NodeType};

use crate::constants::{C14N_EXCLUSIVE, C14N_EXCLUSIVE_WITH_COMMENTS};
use crate::error::{Result, Saml2Error};
use crate::xml::{attribute_qname, element_qname, parse_strict_xml_default, split_qname};

/// Exclusive XML Canonicalization mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum C14nMode {
    /// `http://www.w3.org/2001/10/xml-exc-c14n#` (comments omitted).
    Exclusive,
    /// `http://www.w3.org/2001/10/xml-exc-c14n#WithComments` (comments preserved).
    ExclusiveWithComments,
}

impl C14nMode {
    /// Parses a W3C Exclusive C14N algorithm URI.
    pub fn from_uri(uri: &str) -> Result<Self> {
        match uri {
            C14N_EXCLUSIVE => Ok(Self::Exclusive),
            C14N_EXCLUSIVE_WITH_COMMENTS => Ok(Self::ExclusiveWithComments),
            other => Err(Saml2Error::UnsupportedAlgorithm(other.to_owned())),
        }
    }

    /// Returns the canonical W3C algorithm URI for this mode.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Exclusive => C14N_EXCLUSIVE,
            Self::ExclusiveWithComments => C14N_EXCLUSIVE_WITH_COMMENTS,
        }
    }
}

/// Canonicalizes a parsed XML element node using W3C Exclusive XML Canonicalization 1.0.
///
/// - `inclusive_prefixes` is the optional `InclusiveNamespaces/@PrefixList` list of prefixes
///   (where `"#default"` refers to the default namespace `""`).
/// - `excluded_nodes` lists element [`NodeId`]s whose subtrees are omitted (used by the XML-DSig
///   `enveloped-signature` transform to exclude `<ds:Signature>`).
pub fn canonicalize_node(
    node: Node<'_, '_>,
    mode: C14nMode,
    inclusive_prefixes: &[&str],
    excluded_nodes: &[NodeId],
) -> Result<Vec<u8>> {
    if !node.is_element() {
        return Err(Saml2Error::Canonicalization(
            "Exclusive C14N target node must be an XML element".to_owned(),
        ));
    }

    let mut out = String::new();
    let rendered_ns: BTreeMap<String, String> = BTreeMap::new();
    render_element(
        node,
        mode,
        inclusive_prefixes,
        excluded_nodes,
        &rendered_ns,
        &mut out,
    )?;
    Ok(out.into_bytes())
}

/// Parses an XML string with the strict parser and canonicalizes its root element using W3C
/// Exclusive XML Canonicalization 1.0.
///
/// ```
/// use laravel_rust_saml2_core::{C14nMode, canonicalize_xml};
///
/// let xml = r#"<b:Root xmlns:a="urn:a" xmlns:b="urn:b" z="1" a="2"/>"#;
/// let c14n = canonicalize_xml(xml, C14nMode::Exclusive, &[])?;
/// assert_eq!(c14n, r#"<b:Root xmlns:b="urn:b" a="2" z="1"></b:Root>"#);
/// # Ok::<(), laravel_rust_saml2_core::Saml2Error>(())
/// ```
pub fn canonicalize_xml(xml: &str, mode: C14nMode, inclusive_prefixes: &[&str]) -> Result<String> {
    let doc = parse_strict_xml_default(xml)?;
    let bytes = canonicalize_node(doc.root_element(), mode, inclusive_prefixes, &[])?;
    String::from_utf8(bytes)
        .map_err(|err| Saml2Error::Canonicalization(format!("invalid UTF-8 output: {err}")))
}

/// Parses an XML string with the strict parser and canonicalizes the unique element whose `ID`
/// attribute equals `id`.
pub fn canonicalize_element_by_id(
    xml: &str,
    id: &str,
    mode: C14nMode,
    inclusive_prefixes: &[&str],
) -> Result<String> {
    let doc = parse_strict_xml_default(xml)?;
    let target = doc
        .descendants()
        .find(|n| n.is_element() && n.attribute("ID") == Some(id))
        .ok_or_else(|| Saml2Error::Canonicalization(format!("no element found with ID `{id}`")))?;
    let bytes = canonicalize_node(target, mode, inclusive_prefixes, &[])?;
    String::from_utf8(bytes)
        .map_err(|err| Saml2Error::Canonicalization(format!("invalid UTF-8 output: {err}")))
}

/// Parses an `InclusiveNamespaces/@PrefixList` whitespace-separated attribute into prefix tokens.
#[must_use]
pub fn parse_prefix_list(raw: &str) -> Vec<&str> {
    raw.split_ascii_whitespace().filter(|s| !s.is_empty()).collect()
}

fn render_element(
    node: Node<'_, '_>,
    mode: C14nMode,
    inclusive_prefixes: &[&str],
    excluded_nodes: &[NodeId],
    parent_rendered_ns: &BTreeMap<String, String>,
    out: &mut String,
) -> Result<()> {
    if excluded_nodes.contains(&node.id()) {
        return Ok(());
    }

    let doc = node.document();
    let qname = element_qname(node);
    let (elem_prefix, _elem_local) = split_qname(qname);

    // 1. Collect all visibly utilized prefixes on this element (W3C Exclusive C14N §3).
    // Empty string "" represents the default namespace (`xmlns="..."`).
    let mut utilized: BTreeSet<&str> = BTreeSet::new();

    match elem_prefix {
        Some("xml") => {}
        Some(p) => {
            utilized.insert(p);
        }
        None => {
            utilized.insert("");
        }
    }

    let mut attrs: Vec<(&str, &str, &str, &str)> = Vec::new();
    for attr in node.attributes() {
        let attr_qn = attribute_qname(doc, &attr);
        let (attr_prefix, _attr_local) = split_qname(attr_qn);
        if let Some(p) = attr_prefix
            && p != "xml"
        {
            utilized.insert(p);
        }
        let ns_uri = attr.namespace().unwrap_or("");
        attrs.push((ns_uri, attr.name(), attr_qn, attr.value()));
    }

    for &inc in inclusive_prefixes {
        if inc == "#default" {
            utilized.insert("");
        } else if inc != "xml" && !inc.is_empty() {
            utilized.insert(inc);
        }
    }

    // 2. Determine namespace declarations to render on this element and update inherited state.
    let mut child_rendered_ns = parent_rendered_ns.clone();
    let mut ns_to_emit: Vec<(&str, &str)> = Vec::new();

    for prefix in utilized {
        if prefix.is_empty() {
            let current_uri = node.lookup_namespace_uri(None).unwrap_or("");
            let prev_uri = parent_rendered_ns.get("").map(String::as_str).unwrap_or("");
            if current_uri != prev_uri {
                ns_to_emit.push(("", current_uri));
                child_rendered_ns.insert(String::new(), current_uri.to_owned());
            }
        } else if let Some(current_uri) = node.lookup_namespace_uri(Some(prefix))
            && !current_uri.is_empty()
        {
            let prev_uri = parent_rendered_ns.get(prefix).map(String::as_str);
            if prev_uri != Some(current_uri) {
                ns_to_emit.push((prefix, current_uri));
                child_rendered_ns.insert(prefix.to_owned(), current_uri.to_owned());
            }
        }
    }

    // `utilized` is a BTreeSet<&str>, so `ns_to_emit` is already sorted with "" (default xmlns)
    // first, followed by prefixes in lexicographical UTF-8 / codepoint order.

    // 3. Sort attributes by (namespace_uri, local_name) where absent namespace is "".
    attrs.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

    // 4. Emit opening tag, namespace bindings, attributes, children, and expanded closing tag.
    out.push('<');
    out.push_str(qname);

    for (prefix, uri) in ns_to_emit {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(prefix);
            out.push_str("=\"");
        }
        push_c14n_attr_value(out, uri);
        out.push('"');
    }

    for (_ns_uri, _local, attr_qn, val) in attrs {
        out.push(' ');
        out.push_str(attr_qn);
        out.push_str("=\"");
        push_c14n_attr_value(out, val);
        out.push('"');
    }

    out.push('>');

    for child in node.children() {
        if excluded_nodes.contains(&child.id()) {
            continue;
        }
        match child.node_type() {
            NodeType::Element => {
                render_element(
                    child,
                    mode,
                    inclusive_prefixes,
                    excluded_nodes,
                    &child_rendered_ns,
                    out,
                )?;
            }
            NodeType::Text => {
                if let Some(text) = child.text() {
                    push_c14n_text(out, text);
                }
            }
            NodeType::Comment => {
                if mode == C14nMode::ExclusiveWithComments
                    && let Some(comment) = child.text()
                {
                    out.push_str("<!--");
                    push_c14n_comment(out, comment);
                    out.push_str("-->");
                }
            }
            NodeType::PI => {
                return Err(Saml2Error::ProcessingInstructionForbidden);
            }
            NodeType::Root => {}
        }
    }

    out.push_str("</");
    out.push_str(qname);
    out.push('>');

    Ok(())
}

/// W3C C14N 1.0 §2.3 attribute value escaping: `&`, `<`, `"`, `\t`, `\n`, `\r`.
fn push_c14n_attr_value(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

/// W3C C14N 1.0 §2.3 text node escaping: `&`, `<`, `>`, `\r`.
fn push_c14n_text(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

/// W3C C14N 1.0 comment text escaping (`\r` -> `&#xD;`).
fn push_c14n_comment(out: &mut String, comment: &str) {
    for ch in comment.chars() {
        if ch == '\r' {
            out.push_str("&#xD;");
        } else {
            out.push(ch);
        }
    }
}
