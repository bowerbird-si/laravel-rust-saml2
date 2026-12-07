//! Arbitrary bytes through the strict XML parser and Exclusive C14N (with and without comments,
//! arbitrary `PrefixList`, arbitrary element and `ID` lookup).
//!
//! Input layout: `flags`, `element index`, then `PrefixList` text up to the first NUL, then the
//! XML document.
//!
//! Invariants: never panics, overflows the stack or allocates without bound; an accepted document
//! has no DTD, no processing instruction, no duplicate `ID`/`Id`/`id`/`xml:id` value and nests at
//! most `MAX_XML_DEPTH` levels; canonical output is well-formed XML and canonicalizing it again is
//! a fixed point.

#![no_main]

use std::collections::HashSet;

use laravel_rust_saml2_core::{
    C14nMode, MAX_XML_DEPTH, NS_XML, Saml2Error, canonicalize_element_by_id, canonicalize_node,
    parse_prefix_list, parse_strict_xml_default,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [flags, index, rest @ ..] = data else {
        return;
    };
    let (prefix_raw, xml_raw) = match rest.iter().position(|b| *b == 0) {
        Some(nul) => (&rest[..nul], &rest[nul + 1..]),
        None => (&[][..], rest),
    };
    let (Ok(prefix_text), Ok(xml)) = (std::str::from_utf8(prefix_raw), std::str::from_utf8(xml_raw)) else {
        return;
    };
    let prefixes = parse_prefix_list(prefix_text);
    let mode = if flags & 1 == 0 {
        C14nMode::Exclusive
    } else {
        C14nMode::ExclusiveWithComments
    };

    let has_dtd =
        xml.to_ascii_lowercase().contains("<!doctype") || xml.to_ascii_lowercase().contains("<!entity");

    let doc = match parse_strict_xml_default(xml) {
        Ok(doc) => doc,
        Err(_) => {
            // Exercise the by-ID entry point on rejected input too: it must fail the same way.
            let _ = canonicalize_element_by_id(xml, prefix_text, mode, &prefixes);
            return;
        }
    };
    assert!(!has_dtd, "a DTD or entity declaration was accepted");

    // Structural invariants of an accepted document.
    let mut ids = HashSet::new();
    for node in doc.descendants() {
        assert!(!node.is_pi(), "processing instruction accepted");
        if node.is_element() {
            assert!(
                node.ancestors().count() <= MAX_XML_DEPTH + 1,
                "nesting limit bypassed"
            );
            for attr in node.attributes() {
                let is_id = match attr.namespace() {
                    Some(ns) => ns == NS_XML && attr.name() == "id",
                    None => matches!(attr.name(), "ID" | "Id" | "id"),
                };
                if is_id {
                    assert!(ids.insert(attr.value()), "duplicate ID accepted");
                }
            }
        }
    }

    // Canonicalize an arbitrary element, optionally excluding one of its descendants (as the
    // enveloped-signature transform does).
    let elements: Vec<_> = doc.descendants().filter(|n| n.is_element()).collect();
    let target = elements[usize::from(*index) % elements.len()];
    let excluded: Vec<_> = if flags & 2 != 0 {
        target
            .descendants()
            .filter(|n| n.is_element())
            .skip(1)
            .take(1)
            .map(|n| n.id())
            .collect()
    } else {
        Vec::new()
    };

    match canonicalize_node(target, mode, &prefixes, &excluded) {
        Ok(first) => {
            let text = std::str::from_utf8(&first).expect("canonical output is UTF-8");
            match parse_strict_xml_default(text) {
                Ok(reparsed) => {
                    let second = canonicalize_node(reparsed.root_element(), mode, &prefixes, &[])
                        .expect("canonical output canonicalizes again");
                    assert_eq!(first, second, "Exclusive C14N is not a fixed point");
                }
                Err(Saml2Error::PayloadTooLarge { .. } | Saml2Error::XmlLimitExceeded(_)) => {}
                Err(other) => panic!("canonical output is not well-formed: {other:?}\n{text}"),
            }
        }
        Err(Saml2Error::XmlLimitExceeded(_) | Saml2Error::Canonicalization(_)) => {}
        Err(other) => panic!("unexpected canonicalization error: {other:?}"),
    }

    // ID lookup with an arbitrary ID string.
    if let Some(id) = target.attribute("ID") {
        let by_id = canonicalize_element_by_id(xml, id, mode, &prefixes);
        let direct = canonicalize_node(target, mode, &prefixes, &[]);
        match (by_id, direct) {
            (Ok(a), Ok(b)) => assert_eq!(a.as_bytes(), b.as_slice()),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("ID lookup disagrees with direct canonicalization: {a:?} vs {b:?}"),
        }
    }
    let _ = canonicalize_element_by_id(xml, prefix_text, mode, &prefixes);
});
