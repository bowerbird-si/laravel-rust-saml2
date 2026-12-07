//! Differential test: Exclusive C14N output must match libxml2 (PHP `DOMNode::C14N`) byte for byte
//! on a seeded corpus of random namespace-heavy documents (`tests/data/c14n_libxml2.php`).
//!
//! The generator produced 500 random documents; libxml2 loaded and canonicalized 319 of them, and
//! every one of those 319 is parsed and compared here. Nothing is skipped: a document the strict
//! parser rejects, or a canonicalization error, fails the test. The corpus also carries 16 fixed
//! oracle cases (Canonical XML 1.0 §2.1): where libxml2 refuses a relative namespace URI
//! (`"expected": null`) the Rust canonicalizer must refuse too.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use laravel_rust_saml2_core::{C14nMode, Saml2Error, canonicalize_node, parse_strict_xml_default};
use serde_json::Value;

const CORPUS: &str = include_str!("data/c14n_libxml2.json");

/// Random documents the generator produced (`php c14n_libxml2.php 2026 500`).
const GENERATED: u64 = 500;
/// Random documents libxml2 kept (loaded, unique IDs, canonicalized).
const RANDOM_RETAINED: usize = 319;
/// Fixed relative/absolute namespace URI oracle cases appended after the random ones.
const FIXED: usize = 16;

#[test]
fn exclusive_c14n_matches_libxml2_on_random_documents() {
    let corpus: Value = serde_json::from_str(CORPUS).expect("corpus JSON");
    let cases = corpus["cases"].as_array().expect("cases");
    assert_eq!(corpus["generated"].as_u64(), Some(GENERATED));
    assert_eq!(corpus["random_retained"].as_u64(), Some(RANDOM_RETAINED as u64));
    assert_eq!(corpus["fixed"].as_u64(), Some(FIXED as u64));
    assert_eq!(cases.len(), RANDOM_RETAINED + FIXED);

    let mut problems = Vec::new();
    let mut compared = 0usize;
    let mut refused = 0usize;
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

        let doc = match parse_strict_xml_default(xml) {
            Ok(doc) => doc,
            Err(err) => {
                problems.push(format!("case {n}: strict parser rejected {xml}: {err}"));
                continue;
            }
        };
        let element = doc
            .descendants()
            .filter(|n| n.is_element())
            .nth(index)
            .expect("element index");
        let actual = canonicalize_node(element, mode, &prefixes, &[]);

        match (case["expected"].as_str(), actual) {
            (Some(expected), Ok(actual)) => {
                compared += 1;
                if actual != expected.as_bytes() {
                    problems.push(format!(
                        "case {n}: {xml}\n  expected {expected}\n  actual   {}",
                        String::from_utf8_lossy(&actual)
                    ));
                }
            }
            (None, Err(Saml2Error::Canonicalization(_))) => refused += 1,
            (expected, actual) => problems.push(format!(
                "case {n}: {xml}\n  libxml2 {expected:?}\n  rust    {:?}",
                actual.map(|a| String::from_utf8_lossy(&a).into_owned())
            )),
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(compared + refused, cases.len());
    assert!(
        compared >= RANDOM_RETAINED,
        "every random case is compared byte for byte"
    );
    assert_eq!(
        refused, 12,
        "libxml2 and Rust both refuse the 12 relative-URI cases"
    );
}
