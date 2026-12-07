//! Differential test: Exclusive C14N output must match libxml2 (PHP `DOMNode::C14N`) byte for byte
//! on a seeded corpus of random namespace-heavy documents (`tests/data/c14n_libxml2.php`).

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use laravel_rust_saml2_core::{C14nMode, canonicalize_node, parse_strict_xml_default};
use serde_json::Value;

const CORPUS: &str = include_str!("data/c14n_libxml2.json");

#[test]
fn exclusive_c14n_matches_libxml2_on_random_documents() {
    let corpus: Value = serde_json::from_str(CORPUS).expect("corpus JSON");
    let cases = corpus["cases"].as_array().expect("cases");
    assert!(cases.len() > 300, "corpus unexpectedly small");

    let mut mismatches = Vec::new();
    for (n, case) in cases.iter().enumerate() {
        let xml = case["xml"].as_str().expect("xml");
        let index = usize::try_from(case["idx"].as_u64().expect("idx")).expect("index");
        let mode = if case["wc"].as_bool().expect("wc") {
            C14nMode::ExclusiveWithComments
        } else {
            C14nMode::Exclusive
        };
        let prefixes: Vec<&str> = case["pl"]
            .as_array()
            .expect("pl")
            .iter()
            .map(|p| p.as_str().expect("prefix"))
            .collect();
        let expected = case["expected"].as_str().expect("expected");

        // libxml2 accepts a few documents the strict parser rejects (duplicate expanded
        // attribute names); those are not canonicalization cases.
        let Ok(doc) = parse_strict_xml_default(xml) else {
            continue;
        };
        let element = doc
            .descendants()
            .filter(|n| n.is_element())
            .nth(index)
            .expect("element index");
        let actual = canonicalize_node(element, mode, &prefixes, &[]).expect("canonicalize");
        if actual != expected.as_bytes() {
            mismatches.push(format!(
                "case {n}: {xml}\n  expected {expected}\n  actual   {}",
                String::from_utf8_lossy(&actual)
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
