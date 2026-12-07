//! Clean-room W3C Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#`).
//!
//! Implemented directly from the W3C Exclusive XML Canonicalization 1.0 Recommendation
//! (<https://www.w3.org/TR/xml-exc-c14n/>) and Canonical XML 1.0 (<https://www.w3.org/TR/xml-c14n>).

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Node, NodeId, NodeType};

use crate::constants::{
    C14N_EXCLUSIVE, C14N_EXCLUSIVE_WITH_COMMENTS, MAX_PREFIX_LIST_ENTRIES, MAX_XML_DEPTH,
    MIN_C14N_OUTPUT_BUDGET,
};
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
///   `enveloped-signature` transform to exclude exactly the `<ds:Signature>` being verified).
///
/// Canonical XML 1.0 §2.1: a document with a relative namespace URI (one without a `scheme:`)
/// fails canonicalization. The empty URI is accepted only for the default-namespace undeclaration
/// `xmlns=""`.
///
/// Bounded: nesting deeper than [`MAX_XML_DEPTH`], a PrefixList longer than
/// [`MAX_PREFIX_LIST_ENTRIES`], or canonical output larger than the greater of
/// [`MIN_C14N_OUTPUT_BUDGET`] and four times the source document is rejected.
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

    if inclusive_prefixes.len() > MAX_PREFIX_LIST_ENTRIES {
        return Err(Saml2Error::Canonicalization(format!(
            "InclusiveNamespaces PrefixList has more than {MAX_PREFIX_LIST_ENTRIES} entries"
        )));
    }

    let budget = node
        .document()
        .input_text()
        .len()
        .saturating_mul(4)
        .max(MIN_C14N_OUTPUT_BUDGET);
    let ctx = RenderCtx {
        mode,
        inclusive_prefixes,
        excluded_nodes,
        budget,
    };
    // Everything in scope at the target (ancestor declarations included); each descendant's own
    // declarations are checked as it is rendered.
    for ns in node.namespaces() {
        check_namespace_uri(ns.name(), ns.uri())?;
    }

    let mut out = String::new();
    render_element(node, &ctx, None, 1, &mut out)?;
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

/// Namespace declarations rendered on one output element, chained to its nearest output ancestor.
///
/// Children borrow their parent's scope instead of cloning a map, so canonicalization stays linear
/// in the number of elements even when an ancestor renders thousands of declarations.
struct NsScope<'p, 'a> {
    parent: Option<&'p NsScope<'p, 'a>>,
    rendered: BTreeMap<&'a str, &'a str>,
}

impl<'a> NsScope<'_, 'a> {
    /// The URI most recently rendered for `prefix` by this element or an output ancestor.
    fn lookup(&self, prefix: &str) -> Option<&'a str> {
        let mut scope = Some(self);
        while let Some(s) = scope {
            if let Some(uri) = s.rendered.get(prefix) {
                return Some(uri);
            }
            scope = s.parent;
        }
        None
    }
}

struct RenderCtx<'x> {
    mode: C14nMode,
    inclusive_prefixes: &'x [&'x str],
    excluded_nodes: &'x [NodeId],
    budget: usize,
}

fn render_element<'a>(
    node: Node<'a, '_>,
    ctx: &RenderCtx<'_>,
    parent_scope: Option<&NsScope<'_, 'a>>,
    depth: usize,
    out: &mut String,
) -> Result<()> {
    if ctx.excluded_nodes.contains(&node.id()) {
        return Ok(());
    }
    if depth > MAX_XML_DEPTH {
        return Err(Saml2Error::XmlLimitExceeded(format!(
            "canonicalization nesting exceeds {MAX_XML_DEPTH} levels"
        )));
    }

    check_declared_namespace_uris(node)?;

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

    // InclusiveNamespaces PrefixList: these prefixes follow inclusive Canonical XML rules, i.e.
    // they are rendered whenever in scope, visibly utilized or not. `xml` and `xmlns` are never
    // rendered as namespace declarations.
    for &inc in ctx.inclusive_prefixes {
        if inc == "#default" {
            utilized.insert("");
        } else if inc != "xml" && inc != "xmlns" && !inc.is_empty() {
            utilized.insert(inc);
        }
    }

    // 2. Determine namespace declarations to render on this element (only those that differ from
    //    what the nearest output ancestor rendered).
    let mut scope = NsScope {
        parent: parent_scope,
        rendered: BTreeMap::new(),
    };
    let inherited = |prefix: &str| parent_scope.and_then(|p| p.lookup(prefix));

    for prefix in utilized {
        if prefix.is_empty() {
            let current_uri = node.lookup_namespace_uri(None).unwrap_or("");
            let prev_uri = inherited("").unwrap_or("");
            if current_uri != prev_uri {
                scope.rendered.insert("", current_uri);
            }
        } else if let Some(current_uri) = node.lookup_namespace_uri(Some(prefix))
            && !current_uri.is_empty()
            && inherited(prefix) != Some(current_uri)
        {
            scope.rendered.insert(prefix, current_uri);
        }
    }

    // 3. Sort attributes by (namespace_uri, local_name) where absent namespace is "".
    attrs.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

    // 4. Emit opening tag, namespace bindings (BTreeMap order: "" first, then prefixes in
    //    codepoint order), attributes, children, and expanded closing tag.
    out.push('<');
    out.push_str(qname);

    for (prefix, uri) in &scope.rendered {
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
    check_budget(out, ctx.budget)?;

    for child in node.children() {
        if ctx.excluded_nodes.contains(&child.id()) {
            continue;
        }
        match child.node_type() {
            NodeType::Element => {
                render_element(child, ctx, Some(&scope), depth + 1, out)?;
            }
            NodeType::Text => {
                if let Some(text) = child.text() {
                    push_c14n_text(out, text);
                }
            }
            NodeType::Comment => {
                if ctx.mode == C14nMode::ExclusiveWithComments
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
    check_budget(out, ctx.budget)
}

/// Rejects a relative namespace URI (Canonical XML 1.0 §2.1). The empty URI is accepted only for
/// the default namespace (`xmlns=""`).
fn check_namespace_uri(prefix: Option<&str>, uri: &str) -> Result<()> {
    let valid = if uri.is_empty() {
        prefix.is_none()
    } else {
        is_absolute_uri(uri)
    };
    if valid {
        return Ok(());
    }
    Err(Saml2Error::Canonicalization(format!(
        "relative namespace URI `{uri}` for prefix `{}` (Canonical XML 1.0 §2.1)",
        prefix.unwrap_or("#default")
    )))
}

/// Checks the namespace declarations written on `node`'s own start tag in a single linear pass.
///
/// `roxmltree` does not expose which bindings an element declares itself, so the start tag is
/// scanned once for `xmlns` / `xmlns:p` attributes and their quoted values are entity-decoded
/// directly without calling `lookup_namespace_uri` (keeping complexity strictly linear in the
/// start tag length rather than quadratic in the number of declarations).
fn check_declared_namespace_uris(node: Node<'_, '_>) -> Result<()> {
    let text = node.document().input_text();
    let Some(tag) = text.get(node.range()) else {
        return Ok(());
    };
    let bytes = tag.as_bytes();
    // Skip `<` and the element name.
    let mut i = 1;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'>' | b'/') {
        i += 1;
    }
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || matches!(bytes[i], b'>' | b'/') {
            return Ok(());
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = &tag[name_start..i];
        while i < bytes.len() && bytes[i] != b'"' && bytes[i] != b'\'' {
            i += 1;
        }
        let Some(&quote) = bytes.get(i) else {
            return Ok(());
        };
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let raw_val = &tag[val_start..i];
        if i < bytes.len() {
            i += 1;
        }

        let prefix = match name.strip_prefix("xmlns") {
            Some("") => None,
            Some(rest) => match rest.strip_prefix(':') {
                Some(p) => Some(p),
                None => continue,
            },
            None => continue,
        };
        if prefix == Some("xml") {
            continue;
        }
        let uri = decode_xml_attr_value(raw_val);
        check_namespace_uri(prefix, &uri)?;
    }
}

/// Decodes XML 1.0 §3.3.3 attribute value normalization and predefined/character references in
/// linear time (`O(raw.len())`). The XML parser has already validated well-formedness.
fn decode_xml_attr_value(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains('&') && !raw.bytes().any(|b| matches!(b, b'\t' | b'\n' | b'\r')) {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
                out.push(' ');
            }
            b'\n' | b'\t' => {
                out.push(' ');
                i += 1;
            }
            b'&' => {
                if let Some(rel_semi) = bytes[i + 1..].iter().position(|&b| b == b';') {
                    let entity = &raw[i + 1..i + 1 + rel_semi];
                    if let Some(ch) = decode_xml_entity(entity) {
                        out.push(ch);
                        i += rel_semi + 2;
                        continue;
                    }
                }
                out.push('&');
                i += 1;
            }
            _ => {
                let start = i;
                i += 1;
                while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n' | b'\t' | b'&') {
                    i += 1;
                }
                out.push_str(&raw[start..i]);
            }
        }
    }
    std::borrow::Cow::Owned(out)
}

fn decode_xml_entity(entity: &str) -> Option<char> {
    match entity {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => u32::from_str_radix(&entity[2..], 16)
            .ok()
            .and_then(char::from_u32),
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

/// `true` when `uri` starts with an RFC 3986 scheme: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`.
fn is_absolute_uri(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Exclusive C14N can amplify input (an unused ancestor declaration with a long URI is re-rendered
/// on every element that uses it), so the canonical output is capped.
fn check_budget(out: &str, budget: usize) -> Result<()> {
    if out.len() > budget {
        return Err(Saml2Error::XmlLimitExceeded(format!(
            "canonical output exceeds {budget} bytes"
        )));
    }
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
