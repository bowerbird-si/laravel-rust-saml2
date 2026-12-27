//! Strict, XXE-safe XML parsing and security-hardened DOM helpers.

use std::collections::HashSet;

use roxmltree::{Attribute, Document, Node, NodeType, ParsingOptions};

use crate::constants::{
    DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_XML_NODES, MAX_XML_DEPTH, MAX_XML_NAMESPACE_COPIES, NS_XML,
};
use crate::error::{Result, Saml2Error};

/// Parses an XML document with strict security controls:
///
/// - Enforces `max_bytes` payload cap.
/// - Unconditionally rejects `<!DOCTYPE` and `<!ENTITY` declarations (XXE / entity-expansion defense).
/// - Rejects element nesting deeper than [`MAX_XML_DEPTH`] and documents whose namespace
///   declarations would make the tree builder copy more than [`MAX_XML_NAMESPACE_COPIES`]
///   in-scope bindings, before any tree is built (stack and quadratic-memory exhaustion defense).
/// - Rejects a prefixed attribute named `xmlns` (`p:xmlns="..."`), which the tree builder would
///   read as a default namespace declaration.
/// - Caps the tree at [`DEFAULT_MAX_XML_NODES`] nodes.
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

    prescan_structure(xml.as_bytes())?;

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
            // XML 1.0 Namespaces forbid `xmlns:p=""`; roxmltree accepts it and leaves `p:name`
            // un-namespaced, which other parsers (and canonical output) disagree about.
            if split_qname(element_qname(node)).0.is_some()
                && node.tag_name().namespace().is_none_or(str::is_empty)
            {
                return Err(Saml2Error::InvalidXml(format!(
                    "element prefix of `{}` is bound to an empty namespace",
                    element_qname(node)
                )));
            }
            for attr in node.attributes() {
                if attr.namespace().is_none_or(str::is_empty)
                    && split_qname(attribute_qname(&doc, &attr)).0.is_some()
                {
                    return Err(Saml2Error::InvalidXml(format!(
                        "attribute prefix of `{}` is bound to an empty namespace",
                        attribute_qname(&doc, &attr)
                    )));
                }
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

/// Fails with [`Saml2Error::Configuration`] when `value` contains a character that XML 1.0 can't
/// represent at all, escaped or not (C0 controls other than tab/LF/CR, U+FFFE, U+FFFF). Used on
/// every configured or caller-supplied value before it is written into generated XML.
pub(crate) fn ensure_xml_chars(label: &str, value: &str) -> Result<()> {
    let illegal = value
        .chars()
        .any(|c| (c < '\u{20}' && !matches!(c, '\t' | '\n' | '\r')) || matches!(c, '\u{FFFE}' | '\u{FFFF}'));
    if illegal {
        return Err(Saml2Error::Configuration(format!(
            "`{label}` contains a character that is not allowed in XML"
        )));
    }
    Ok(())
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

/// Cheap lexical pre-scan that bounds element nesting depth and the namespace-inheritance work the
/// tree builder would do, before `roxmltree` allocates anything.
///
/// `roxmltree` copies every in-scope namespace binding into each element that declares a new one,
/// so `n` nested (or sibling-under-a-wide-parent) declarations cost `O(n²)` memory. This scan
/// tracks an upper bound of that cost and the nesting depth. It is deliberately conservative: a
/// malformed document it misreads is still rejected by the real parser afterwards.
fn prescan_structure(xml: &[u8]) -> Result<()> {
    // Per open element: number of namespace bindings in scope (upper bound).
    let mut in_scope: Vec<usize> = Vec::new();
    let mut copies: usize = 0;
    let mut i = 0;
    let len = xml.len();

    while i < len {
        if xml[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &xml[i..];
        if rest.starts_with(b"<!--") {
            i = skip_past(xml, i + 4, b"-->");
            continue;
        }
        if rest.starts_with(b"<![CDATA[") {
            i = skip_past(xml, i + 9, b"]]>");
            continue;
        }
        if rest.starts_with(b"<?") {
            i = skip_past(xml, i + 2, b"?>");
            continue;
        }
        if rest.starts_with(b"<!") {
            // DOCTYPE/ENTITY were rejected earlier; anything else is malformed for roxmltree.
            i = skip_past(xml, i + 2, b">");
            continue;
        }
        if rest.starts_with(b"</") {
            in_scope.pop();
            i = skip_past(xml, i + 2, b">");
            continue;
        }

        // Start tag: walk to the closing `>` honouring quoted attribute values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        let mut declared = 0usize;
        let mut prev_ws = false;
        let mut in_attributes = false;
        let mut self_closing = false;
        while j < len {
            let b = xml[j];
            match quote {
                Some(q) => {
                    if b == q {
                        quote = None;
                    }
                }
                None => {
                    if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b'>' {
                        self_closing = j > i + 1 && xml[j - 1] == b'/';
                        break;
                    } else if prev_ws && xml[j..].starts_with(b"xmlns") {
                        let after = xml.get(j + 5).copied();
                        if matches!(after, Some(b':' | b'=' | b' ' | b'\t' | b'\r' | b'\n')) {
                            declared += 1;
                        }
                    } else if in_attributes && xml[j..].starts_with(b":xmlns") {
                        // `p:xmlns="..."` is an attribute in the namespace of `p`, but `roxmltree`
                        // reads it as a default namespace declaration. No SAML document needs it.
                        let after = xml.get(j + 6).copied();
                        if matches!(after, Some(b'=' | b' ' | b'\t' | b'\r' | b'\n')) {
                            return Err(Saml2Error::InvalidXml(
                                "an attribute named `xmlns` must not have a prefix".to_owned(),
                            ));
                        }
                    }
                }
            }
            prev_ws = quote.is_none() && matches!(b, b' ' | b'\t' | b'\r' | b'\n');
            in_attributes |= prev_ws;
            j += 1;
        }

        let parent = in_scope.last().copied().unwrap_or(1);
        let here = parent.saturating_add(declared);
        if declared > 0 {
            copies = copies.saturating_add(here);
            if copies > MAX_XML_NAMESPACE_COPIES {
                return Err(Saml2Error::XmlLimitExceeded(format!(
                    "namespace declarations exceed the {MAX_XML_NAMESPACE_COPIES}-binding budget"
                )));
            }
        }
        if !self_closing {
            in_scope.push(here);
            if in_scope.len() > MAX_XML_DEPTH {
                return Err(Saml2Error::XmlLimitExceeded(format!(
                    "element nesting exceeds {MAX_XML_DEPTH} levels"
                )));
            }
        }
        i = j.saturating_add(1);
    }
    Ok(())
}

/// Returns the index just past the first `needle` at or after `from`, or the input length.
fn skip_past(haystack: &[u8], from: usize, needle: &[u8]) -> usize {
    if from >= haystack.len() {
        return haystack.len();
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map_or(haystack.len(), |pos| from + pos + needle.len())
}
