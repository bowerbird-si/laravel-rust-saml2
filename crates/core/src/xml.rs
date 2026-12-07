//! Strict, XXE-safe XML parsing and security-hardened DOM helpers.

use std::collections::HashSet;

use roxmltree::{Attribute, Document, Node, NodeType, ParsingOptions};

use crate::constants::{DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_XML_NODES, NS_XML};
use crate::error::{Result, Saml2Error};

/// Parses an XML document with strict security controls:
///
/// - Enforces `max_bytes` payload cap.
/// - Unconditionally rejects `<!DOCTYPE` and `<!ENTITY` declarations (XXE / entity-expansion defense).
/// - Unconditionally rejects non-XML-declaration processing instructions (`<?...?>`).
/// - Unconditionally rejects duplicate `ID` (and `Id`/`id`/`xml:id`) attribute values across the
///   entire document (XML Signature Wrapping defense).
///
/// PHP equivalent: hardened replacement for `OneLogin\Saml2\Utils::loadXML()`.
pub fn parse_strict_xml(xml: &str, max_bytes: usize) -> Result<Document<'_>> {
    if xml.len() > max_bytes {
        return Err(Saml2Error::PayloadTooLarge {
            limit: max_bytes,
            actual: xml.len(),
        });
    }

    if contains_ascii_case_insensitive(xml.as_bytes(), b"<!doctype")
        || contains_ascii_case_insensitive(xml.as_bytes(), b"<!entity")
    {
        return Err(Saml2Error::DtdForbidden);
    }

    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: DEFAULT_MAX_XML_NODES,
        entity_resolver: None,
    };

    let doc = Document::parse_with_options(xml, options).map_err(|err| match err {
        roxmltree::Error::DtdDetected => Saml2Error::DtdForbidden,
        other => Saml2Error::InvalidXml(other.to_string()),
    })?;

    let mut seen_ids: HashSet<&str> = HashSet::new();

    for node in doc.descendants() {
        if node.node_type() == NodeType::PI {
            return Err(Saml2Error::ProcessingInstructionForbidden);
        }

        if node.is_element() {
            for attr in node.attributes() {
                if is_id_attribute(&attr) {
                    let val = attr.value();
                    if !seen_ids.insert(val) {
                        return Err(Saml2Error::DuplicateId(val.to_owned()));
                    }
                }
            }
        }
    }

    Ok(doc)
}

/// Parses an XML document using [`DEFAULT_MAX_PAYLOAD_BYTES`].
pub fn parse_strict_xml_default(xml: &str) -> Result<Document<'_>> {
    parse_strict_xml(xml, DEFAULT_MAX_PAYLOAD_BYTES)
}

/// Returns `true` if `attr` is an XML identifier attribute (`ID`, `Id`, `id`, or `xml:id`).
fn is_id_attribute(attr: &Attribute<'_, '_>) -> bool {
    let name = attr.name();
    if attr.namespace() == Some(NS_XML) {
        return name == "id";
    }
    if attr.namespace().is_none() {
        return matches!(name, "ID" | "Id" | "id");
    }
    false
}

/// Extracts text content from `node` while defending against XML comment-splitting attacks.
///
/// Rejects the element with [`Saml2Error::CommentSplitting`] if any direct child is an XML
/// comment (for example `<saml:NameID>attacker@evil.example<!-- -->.corp.example</saml:NameID>`),
/// and rejects unexpected nested child elements.
pub fn strict_element_text(node: Node<'_, '_>, element_label: &str) -> Result<String> {
    let mut out = String::new();
    for child in node.children() {
        match child.node_type() {
            NodeType::Text => {
                if let Some(t) = child.text() {
                    out.push_str(t);
                }
            }
            NodeType::Comment => {
                return Err(Saml2Error::CommentSplitting(element_label.to_owned()));
            }
            NodeType::Element => {
                return Err(Saml2Error::InvalidXml(format!(
                    "unexpected child element `<{}>` inside `{element_label}`",
                    child.tag_name().name()
                )));
            }
            NodeType::PI => {
                return Err(Saml2Error::ProcessingInstructionForbidden);
            }
            NodeType::Root => {}
        }
    }
    Ok(out)
}

/// Returns the exact raw qualified tag name (`prefix:local` or `local`) written in the source XML
/// for element `node`.
pub(crate) fn element_qname<'a>(node: Node<'a, '_>) -> &'a str {
    let input = node.document().input_text();
    let slice = &input[node.range()];
    let after_lt = slice.strip_prefix('<').unwrap_or(slice);
    let end = after_lt
        .find([' ', '\t', '\r', '\n', '>', '/'])
        .unwrap_or(after_lt.len());
    &after_lt[..end]
}

/// Splits a qualified name into `(Option<prefix>, local_name)`.
pub(crate) fn split_qname(qname: &str) -> (Option<&str>, &str) {
    match qname.split_once(':') {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, qname),
    }
}

/// Returns the exact raw qualified attribute name (`prefix:local` or `local`) written in the source
/// XML for `attr`.
pub(crate) fn attribute_qname<'a>(doc: &'a Document<'a>, attr: &Attribute<'a, '_>) -> &'a str {
    let slice = &doc.input_text()[attr.range()];
    let eq_pos = slice.find('=').unwrap_or(slice.len());
    slice[..eq_pos].trim()
}

/// Returns all direct child elements of `parent` matching `(namespace, local_name)`.
pub(crate) fn direct_children<'a, 'input>(
    parent: Node<'a, 'input>,
    namespace: &str,
    local_name: &str,
) -> Vec<Node<'a, 'input>> {
    parent
        .children()
        .filter(|n| {
            n.is_element() && n.tag_name().namespace() == Some(namespace) && n.tag_name().name() == local_name
        })
        .collect()
}

/// Escapes text for safe inclusion in an XML text node.
#[must_use]
pub fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes text for safe inclusion in a double-quoted XML attribute value.
#[must_use]
pub fn escape_xml_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    out
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|window| {
        window
            .iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}
