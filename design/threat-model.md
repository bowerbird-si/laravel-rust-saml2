# Threat model: `laravel-rust-saml2`

`laravel-rust-saml2` signs users in to a Laravel for Rust application through a SAML 2.0 Identity
Provider (IdP). It builds `AuthnRequest`s, verifies the IdP's `Response` and `Assertion` with its
own XML parser hardening, Exclusive XML Canonicalization and XML-DSig verifier, handles Single
Logout (SLO), parses IdP metadata and generates SP metadata. A flaw here lets someone sign in as
another user, so the package is `security_sensitive = true`.

This document lists what we protect, where untrusted data enters, the concrete attacks we
considered, the code that stops each one, and what remains the application's job. File paths are
relative to `crates/core/src/` unless stated.

## Assets

| Asset | Why it matters |
| --- | --- |
| The authenticated identity (`SamlAssertion.name_id`, `attributes`, `issuer`) | Applications create sessions, link accounts and grant roles from it. Forging it is account takeover. |
| The pinned IdP X.509 certificates (`IdpConfig::certificates`) | Whoever controls the trusted key set can mint identities. |
| The SP private key (`SpConfig::private_key`, `Saml2Config::sp_private_key`) | Signs `AuthnRequest`s, SLO messages and metadata; leaks let an attacker impersonate the SP to the IdP. |
| Request correlation (`AuthnRequestResult::id`, `InResponseTo`) | Binds a response to the browser session that started the login. |
| `RelayState` | Becomes a redirect target after login or logout. |
| Process availability | ACS and SLS handlers parse attacker-supplied XML before any signature check; they must not panic or be driven into unbounded CPU, memory or stack use. |

## Trust boundaries and inputs

| Boundary | Untrusted input | Entry point |
| --- | --- | --- |
| Browser → ACS (HTTP-POST) | `SAMLResponse` (Base64 XML), `RelayState` | `Saml2Client::process_response[_at]`, `process_response_xml_at`, `Saml2Auth::acs` |
| Browser → SLS (HTTP-Redirect) | Raw query string: `SAMLRequest`/`SAMLResponse` (DEFLATE+Base64), `RelayState`, `SigAlg`, `Signature` | `binding.rs::parse_and_verify_redirect_query`, `Saml2Client::process_logout_{request,response}_redirect` |
| Browser → post-login redirect | `RelayState` | `binding.rs::validate_relay_state`, `Saml2User::intended_url` (adapter) |
| IdP metadata (operator fetches it) | Metadata XML: entity IDs, endpoint URLs, certificates | `metadata.rs::parse_idp_metadata[_with_options]` |
| Operator configuration | Entity IDs, endpoint URLs, certificates, private key, security flags, `SAML2_*` env | `saml.rs::Saml2ClientConfig::validate`, `crates/laravel-rust-saml2/src/config.rs` |
| Application → library | Values interpolated into generated XML (`request_id`, NameID hints, SLO options, metadata organization/contact) | `saml.rs` builders, `metadata.rs::build_sp_metadata_at` |

Only the configured IdP key set is trusted to assert identities. Everything else that arrives in a
message, including certificates embedded in `<ds:KeyInfo>`, is attacker-controlled until the
signature over it verifies against that key set. The operator's configuration is trusted but
validated so mistakes fail closed.

## Threats and mitigations

### T1: XML Signature Wrapping (XSW 1–8), duplicate IDs, extra or nested assertions

- **Attack:** move the genuinely signed `<saml:Assertion>` (or `<samlp:Response>`) somewhere the
  verifier still finds it (`<samlp:Extensions>`, `<saml:Advice>`, `<ds:Object>`, a sibling) while the
  application reads a forged, unsigned assertion; or give two elements the same `ID` so the
  verifier and the claim extractor dereference different nodes.
- **Mitigation:**
  - `xml.rs::parse_strict_xml` rejects any repeated value across `ID`, `Id`, `id` and `xml:id`
    anywhere in the document (`DuplicateId`).
  - `saml.rs::process_response_xml_at` requires exactly one `<saml:Assertion>` in the whole
    document, and it must be a direct child of the root `<samlp:Response>` (`MultipleAssertions`).
    Nested assertions in `<Advice>`, `<Extensions>` or `<ds:Object>` count.
  - Signatures are verified on that exact node: `xmldsig.rs::verify_enveloped_signature` takes the
    target element, accepts only its direct-child `<ds:Signature>`, and requires
    `Reference/@URI == "#" + target/@ID`. There is no ID lookup that could resolve elsewhere.
  - Every claim is read from the same `assertion` node that was verified (or that is inside the
    verified `<Response>`), never from a document-wide search.
  - Signatures present on the Response or the Assertion are always verified, even when not
    required; a present-but-invalid signature fails the response.
- **Tests:** `tests/xsw_corpus.rs::xsw_1_through_8_{ecdsa_p256,php_rsa2048}_corpus`,
  `rejects_duplicate_id_unsigned_sibling_and_encrypted_assertion`,
  `tests/hardening.rs::duplicate_ids_across_id_attribute_spellings_are_rejected`,
  `message_signed_only_still_extracts_from_the_single_direct_assertion`; fuzz target
  `saml_response` (oracle: an accepted assertion must equal a genuinely signed fixture assertion).

### T2: Encrypted assertions and identifiers

- **Attack:** send `<saml:EncryptedAssertion>` or `<saml:EncryptedID>` hoping the SP falls back to
  a plaintext sibling or skips signature checks.
- **Mitigation:** XML Encryption is not implemented. Any `<saml:EncryptedAssertion>` anywhere fails
  with `EncryptedAssertionUnsupported`; `<saml:EncryptedID>` in the Subject or a LogoutRequest fails
  with `EncryptedNameIdUnsupported`. There is no fallback path.
- **Tests:** `tests/xsw_corpus.rs::rejects_duplicate_id_unsigned_sibling_and_encrypted_assertion`.

### T3: Comment and node splitting of identity values

- **Attack:** `<NameID>admin@corp.example<!---->.evil.example</NameID>`. Exclusive C14N drops
  comments, so the signature still verifies, while a naive text reader sees only the first text
  node (the classic 2018 SAML comment-truncation bugs). The same applies to `<Issuer>`,
  `<Audience>`, `<AttributeValue>`, `<DigestValue>` and `<SignatureValue>`.
- **Mitigation:** `xml.rs::strict_element_text` reads every security-relevant text value and
  rejects any comment, processing instruction or child element inside it (`CommentSplitting`).
  It is used for `NameID`, `Issuer` (Response, Assertion, LogoutRequest, LogoutResponse),
  `Audience`, `AttributeValue`, `SessionIndex`, `StatusMessage`, `DigestValue`, `SignatureValue`,
  metadata `X509Certificate` and `NameIDFormat`. CDATA sections and character references are
  concatenated with the surrounding text, exactly as C14N sees them.
- **Tests:** `tests/xsw_corpus.rs::rejects_comment_splitting_in_name_id_and_attribute_value`,
  `tests/hardening.rs::comment_splitting_in_issuer_and_audience_is_rejected`,
  `signature_structure_must_match_the_schema_exactly` (DigestValue, SignatureValue).

### T4: DTD, XXE, entity expansion and processing instructions

- **Attack:** `<!DOCTYPE>` with external entities (file or network reads, SSRF), billion laughs,
  or `<?xml-stylesheet?>`-style processing instructions that other tooling acts on.
- **Mitigation:** `parse_strict_xml` rejects `<!DOCTYPE` and `<!ENTITY` in any letter case before
  parsing (`DtdForbidden`), configures `roxmltree` with `allow_dtd: false` and no entity resolver,
  and rejects every processing instruction other than the XML declaration
  (`ProcessingInstructionForbidden`). `roxmltree` expands only the five predefined entities and
  character references and performs no I/O.
- **Tests:** `tests/hardening.rs::dtd_entity_and_processing_instruction_variants_are_rejected`,
  `tests/xsw_corpus.rs::rejects_sha1_downgrade_hmac_xpath_dtd_xxe_pi_and_deflate_zip_bomb`; fuzz
  target `xml_and_c14n` asserts no accepted document contains a DTD or PI.

### T5: Parser resource exhaustion (depth, namespaces, nodes, size)

- **Attack:** 10,000 nested elements to overflow the stack in recursive code; thousands of
  namespace declarations that `roxmltree` copies into every element that declares one more
  (quadratic memory); huge payloads.
- **Mitigation:** `parse_strict_xml` enforces `max_bytes` (default 256 KiB raw, 512 KiB inflated),
  then a lexical pre-scan (`xml.rs::prescan_structure`) rejects nesting deeper than
  `MAX_XML_DEPTH` (64) and namespace inheritance work above `MAX_XML_NAMESPACE_COPIES` (262,144
  bindings) before any tree is built (`XmlLimitExceeded`). The tree is capped at
  `DEFAULT_MAX_XML_NODES` (50,000). The C14N renderer re-checks the depth independently, because
  `canonicalize_node` is public and accepts trees parsed elsewhere.
- **Tests:** `tests/hardening.rs::deep_nesting_is_rejected_before_tree_building`,
  `quadratic_namespace_inheritance_is_rejected`; fuzz target `xml_and_c14n`.

### T6: Namespace confusion and parser differentials

- **Attack:** documents that different XML stacks read differently, so the IdP, our verifier and
  a downstream consumer disagree about which element is which. Found by fuzzing during the audit:
  `roxmltree` accepts the XML 1.1-only `xmlns:p=""` and then treats `<p:Assertion>` as having an
  empty namespace, which libxml2 rejects.
- **Mitigation:** `parse_strict_xml` rejects any prefixed element or attribute bound to an empty
  namespace. Element matching always uses `(namespace URI, local name)`, never prefixes. C14N
  reproduces the exact prefixes written in the source and the namespace URIs `roxmltree`
  resolved.
- **Tests:** `tests/hardening.rs::empty_prefix_bindings_are_rejected`.

### T7: Exclusive C14N correctness and namespace smuggling

- **Attack:** a canonicalizer that differs from the IdP's in any corner (namespace inheritance,
  `xmlns=""`, `PrefixList`, attribute order, escaping) either breaks valid logins or, worse, lets
  two different documents canonicalize to the same bytes.
- **Mitigation:** `c14n.rs` implements Exclusive XML Canonicalization 1.0 from the W3C text:
  only visibly utilized namespaces are rendered, relative to the nearest *output* ancestor;
  `xml:*` attributes are never inherited; `xmlns=""` is emitted only when the nearest output
  ancestor rendered a non-empty default; `InclusiveNamespaces/@PrefixList` prefixes (including
  `#default`) follow inclusive rules, unbound prefixes, duplicates, `xml` and `xmlns` are ignored;
  namespaces sort by prefix with the default first, attributes by (namespace URI, local name) with
  no-namespace first; text and attribute escaping follows C14N 1.0 §2.3 (`&#xD;`, `&#x9;`, `&#xA;`).
  The enveloped-signature transform excludes exactly the `<ds:Signature>` node being verified, so
  a nested signature (an assertion's, inside a signed Response) stays in the digest. A relative
  namespace URI (no `scheme:`) anywhere in scope fails canonicalization (Canonical XML 1.0 §2.1);
  the empty URI is accepted only as `xmlns=""`. A bare `#ID` reference is digested without
  comments even when its transform is `...#WithComments` (XML-DSig §4.4.3.3, as xmlseclibs does),
  while `<ds:SignedInfo>` follows its own declared CanonicalizationMethod.
- **Assurance:** 18 PHP conformance fixtures, plus a committed differential corpus generated by
  libxml2 (`tests/data/c14n_libxml2.php`): 500 random namespace-heavy documents were generated,
  libxml2 canonicalized 319 of them, and all 319 are compared byte for byte (the test fails on any
  strict-parser rejection or canonicalization error instead of skipping). 16 fixed cases follow:
  12 relative namespace URIs that libxml2 and this crate both refuse, and 4 absolute or `xmlns=""`
  cases both accept. During the audit 30,000 random cases ran with zero differences. One known libxml2 deviation is
  documented there: libxml2 writes `&` in a namespace URI as `&#38;`, the specification (and this
  crate) as `&amp;`. The fuzz target checks that canonical output is well-formed and a fixed point.
- **Tests:** `tests/c14n_differential.rs`, `tests/conformance.rs::conformance_c14n_group`,
  `tests/hardening.rs::c14n_spec_edge_cases`,
  `enveloped_transform_excludes_only_the_signature_being_verified`,
  `tests/release_gate.rs::relative_namespace_uris_fail_canonicalization`,
  `bare_id_reference_is_digested_without_comments_even_with_a_with_comments_transform`,
  `signed_info_uses_its_declared_canonicalization_mode`.

### T8: C14N amplification

- **Attack:** an unused ancestor namespace declaration with a very long URI is re-rendered on
  every descendant that uses the prefix, so a 256 KiB document can canonicalize to gigabytes; a
  huge `PrefixList` multiplies per-element work. `<ds:SignedInfo>` is canonicalized before the
  signature is checked, so this is reachable without a key.
- **Mitigation:** canonical output is capped at the larger of 4 MiB and four times the source
  document (`XmlLimitExceeded`); `PrefixList` is capped at 64 entries; rendered namespaces are kept
  in a borrowed scope chain, so wide declarations aren't cloned per child (linear time);
  `<ds:SignedInfo>` may only contain its three schema children (T9).
- **Tests:** `tests/hardening.rs::c14n_output_amplification_and_prefix_list_are_bounded`,
  `c14n_wide_namespace_fanout_stays_linear`.

### T9: XML-DSig structure confusion

- **Attack:** extra or duplicated `<ds:Reference>`, `<ds:SignedInfo>`, `<ds:SignatureMethod>` or
  `<ds:DigestValue>` elements that one implementation reads first and another reads last;
  `<ds:Object>` payloads; `URI=""` (whole document) or external URIs; transform chains with XPath,
  XSLT, Base64 or inclusive C14N.
- **Mitigation:** `xmldsig.rs::verify_enveloped_signature` requires the schema exactly, by
  position and namespace: `Signature = SignedInfo, SignatureValue, KeyInfo?` (no `Object`, no foreign
  elements); `SignedInfo = CanonicalizationMethod, SignatureMethod, Reference`;
  `Reference = Transforms, DigestMethod, DigestValue`; `Transforms` = exactly
  `enveloped-signature` followed by one Exclusive C14N transform; method elements take no
  parameters except one optional `<ec:InclusiveNamespaces>`; `Reference/@URI` must equal
  `#<target ID>`. Anything else is `SignatureStructure` or `UnsupportedTransform`.
- **Tests:** `tests/hardening.rs::signature_structure_must_match_the_schema_exactly` (21
  mutations), `tests/xsw_corpus.rs::rejects_sha1_downgrade_hmac_xpath_dtd_xxe_pi_and_deflate_zip_bomb`.

### T10: Algorithm downgrade, key confusion and weak keys

- **Attack:** `rsa-sha1`, `sha1` digests, `hmac-sha1` (using the public certificate as an HMAC
  key), `HMACOutputLength` truncation; a certificate in `<ds:KeyInfo>` chosen by the attacker;
  short or malformed RSA keys; curve confusion.
- **Mitigation:**
  - `crypto.rs::SignatureAlgorithm`/`DigestAlgorithm` only know RSA-SHA256/384/512,
    ECDSA-P256-SHA256, ECDSA-P384-SHA384 and SHA-256/384/512. There is no SHA-1, HMAC or DSA
    code. `SecurityConfig::allowed_signature_algorithms` further pins the accepted set, and both
    the XML `SignatureMethod` and the HTTP-Redirect `SigAlg` are checked against it before any key
    is used.
  - `<ds:KeyInfo>` is parsed for shape only and never used; verification iterates the configured
    `IdpConfig::certificates` (rollover). `X509Certificate::verify` binds algorithm to key type:
    RSA keys only verify `RSA-*`, P-256 only `ECDSA-SHA256`, P-384 only `ECDSA-SHA384`.
  - Certificate parsing (`parse_x509_cert_spki`) rejects trailing bytes; `rsaEncryption` keys
    must have NULL or absent parameters, a 2048–8192-bit modulus counted in significant bits (a
    256-byte modulus with a leading zero bit is 2047 bits and rejected), and an odd exponent in
    3..2^33. EC keys must name P-256 or P-384 and be uncompressed points of the right length.
    RSASSA-PSS, Ed25519, other curves and unknown OIDs are rejected. `ring` re-validates
    (`RSA_PKCS1_2048_8192_*`, point-on-curve checks).
  - ECDSA signatures use the XML-DSig 1.1 fixed `r || s` encoding (`ECDSA_*_FIXED`); DER-encoded
    signatures don't verify.
  - Certificate validity dates and chains are not checked: the IdP certificate is pinned
    configuration, as in `php-saml`.
- **Tests:** `tests/hardening.rs::rsa_key_bounds_exponent_and_parameters_are_enforced`,
  `embedded_key_info_is_never_trusted`, `redirect_query_smuggling_is_rejected` (SigAlg),
  `tests/xsw_corpus.rs::rejects_sha1_downgrade_hmac_xpath_dtd_xxe_pi_and_deflate_zip_bomb`.

### T11: Timing side channels

- **Attack:** learn the expected digest byte by byte from response timing.
- **Mitigation:** the reference digest is compared with `subtle::ConstantTimeEq` after a length
  check (lengths are public). Signature verification is `ring`'s. The signature is checked before
  the digest, so an attacker without a valid signature never reaches the digest comparison.

### T12: HTTP-Redirect binding: zip bombs and query smuggling

- **Attack:** a few kilobytes of DEFLATE that inflate to gigabytes; duplicate parameters so the
  verifier and the framework read different values; percent-encoded names (`SAML%52equest`)
  that a decoded view sees but a raw parser skips; both `SAMLRequest` and `SAMLResponse`; a
  `Signature` without `SigAlg`.
- **Mitigation:** `decode_redirect_payload` caps the Base64 length, then inflates through
  `Read::take(limit + 1)` and fails above the limit (`DecompressionLimitExceeded`).
  `parse_and_verify_redirect_query` works on the raw query string and rebuilds the signed octets
  exactly as SAML Bindings §3.4.4.1 specifies from the raw wire values (so IdPs that percent-encode
  in lowercase still verify); it rejects duplicate `SAMLRequest`/`SAMLResponse`/`RelayState`/
  `SigAlg`/`Signature`, a query carrying both message parameters, binding parameter names that
  are percent-encoded or use `+`, and a lone `SigAlg` or `Signature`. When a signature is present
  it is always verified, even if not required. Missing `RelayState` yields `None`. Before any
  Base64 decoding, signed-query allocation or signature check, the raw query is capped
  (`max_redirect_query_bytes`) and so is every binding parameter: the message at three times
  `max_payload_bytes` raw and `max_payload_bytes` decoded, `RelayState` at 2,048 bytes decoded,
  `SigAlg` at 256 and `Signature` at 4,200 raw bytes. A signed `LogoutRequest` or `LogoutResponse`
  must carry a `Destination` equal to the configured `sp.sls_url` (SAML Bindings §3.4.5.2), so a
  signed message for another endpoint can't be redirected here.
- **Tests:** `tests/hardening.rs::redirect_query_smuggling_is_rejected`,
  `tests/release_gate.rs::oversized_redirect_input_fails_before_any_decoding_or_crypto`,
  `signed_logout_request_requires_matching_destination`,
  `signed_logout_response_requires_matching_destination`,
  `tests/xsw_corpus.rs::rejects_sha1_downgrade_hmac_xpath_dtd_xxe_pi_and_deflate_zip_bomb`,
  `tests/protocol_and_slo.rs::signed_authn_request_and_single_logout_roundtrip`; fuzz target
  `metadata_and_bindings` (inflation never exceeds its limit, forged signatures never verify).

### T13: Replay, correlation and validity windows

- **Attack:** replay a captured response; inject an assertion issued for another login
  (login CSRF); replay a solicited assertion as IdP-initiated after stripping the unsigned
  Response-level `InResponseTo`; use an assertion meant for another SP, endpoint or time.
- **Mitigation:** `process_response_xml_at` checks, from the verified assertion: `Issuer` equals
  the IdP entity ID; at least one bearer `SubjectConfirmation` with `Recipient == acs_url`, a
  `NotOnOrAfter` in the future and, when a request ID is expected, `InResponseTo` equal to it;
  `Conditions` present with `NotBefore`/`NotOnOrAfter` honoured; every `AudienceRestriction`
  contains the SP entity ID, `OneTimeUse` and `ProxyRestriction` are at most one each and
  well-formed, and any other condition rejects the assertion (SAML Core §2.5.1.1); exactly one
  direct `AuthnStatement`, whose `SessionNotOnOrAfter` (with skew) has not passed;
  `Version="2.0"`. `SamlAssertion::replay_cache_until` reports the skew-inclusive cutoff for the
  caller's replay cache. The Response must have `StatusCode == Success`
  with no non-Success second-level code, a `Destination` equal to `acs_url` when present (and it
  must be present when the Response is signed, SAML Bindings §3.5.5.2), and `InResponseTo` equal
  to the expected ID. Unsolicited responses are rejected unless `allow_unsolicited_responses`;
  even then, a Response- or SubjectConfirmationData-level `InResponseTo` is rejected
  (`reject_unsolicited_responses_with_in_response_to`, default on). Clock skew defaults to 180 s and
  `SecurityConfig::validate` refuses more than 600 s. Repeated `Attribute/@Name` or `FriendlyName`
  fails (`DuplicateAttributeName`) unless `allow_repeat_attribute_name`, as `php-saml` does.
- **Tests:** `tests/xsw_corpus.rs::rejects_claim_tampering_wrong_audience_recipient_destination_and_time_bounds`,
  `tests/hardening.rs::unsolicited_response_cannot_replay_a_solicited_assertion`,
  `success_with_nested_error_status_is_rejected`, `signed_response_requires_destination`,
  `repeated_attribute_names_are_rejected_by_default`,
  `tests/release_gate.rs::acs_requires_exactly_one_authn_statement`,
  `expired_session_not_on_or_after_is_rejected_with_skew`,
  `unknown_or_malformed_conditions_are_rejected`, `standard_evaluable_conditions_are_accepted`,
  `replay_cache_until_matches_the_verifier_cutoff`.

### T14: Signature requirements switched off

- **Attack:** a configuration (or an environment variable) that accepts unsigned assertions.
- **Mitigation:** `want_assertions_signed` defaults to `true`; `SecurityConfig::validate` refuses
  configurations where both `want_assertions_signed` and `want_messages_signed` are `false`, and
  `process_response_xml_at` independently refuses a response where neither the Response nor the
  Assertion carried a verified signature. When only the Response is signed, the single
  direct-child assertion is covered by it and no other assertion may exist (T1).
  `Saml2Client::new` validates, and the client exposes its configuration read-only. The Laravel
  adapter funnels every `SAML2_*` flag through the same validation.
- **Tests:** `crates/laravel-rust-saml2/tests/adapter.rs::environment_flags_cannot_disable_fail_closed_validation`,
  fuzz target `saml_response` (`want_*` flags never bypassed).

### T15: Open redirects and header injection through `RelayState`

- **Attack:** `RelayState=//evil.example`, `\/evil.example`, `javascript:`, `data:`,
  `https://app.example.com@evil.example`, CRLF for header injection, `https:evil.example`
  (parsers repair it differently).
- **Mitigation:** `validate_relay_state` rejects empty values, more than 2,048 bytes, control
  characters (CR, LF, NUL…), leading or trailing whitespace and backslashes. A value starting with a
  single `/` is a same-site path. Anything else must parse as an absolute `http(s)` URL without
  userinfo whose origin is in the caller's allowlist, and the normalized serialization is returned,
  so the browser follows exactly the URL that was checked.
- **Tests:** `tests/hardening.rs::relay_state_rejects_redirect_tricks_and_normalizes`,
  `tests/protocol_and_slo.rs::relay_state_validation_blocks_open_redirects_and_injection`; fuzz
  target `metadata_and_bindings`.

### T16: Hostile or intercepted IdP metadata and endpoint URLs

- **Attack:** metadata fetched over plain HTTP and modified in transit (attacker certificate);
  endpoint `Location="javascript:…"` that ends up in a redirect or form `action`;
  `https:/host` forms that parsers repair differently (found by fuzzing during the audit).
- **Mitigation:** the library never fetches metadata; obtaining it over an authenticated channel
  and pinning it is the operator's job. `parse_idp_metadata` rejects any endpoint `Location` or
  `ResponseLocation` that is not an absolute `scheme://host` `http(s)` URL, naming the field and
  the rule but never echoing the URL. A `<md:KeyDescriptor>` whose `use` is not exactly `signing`
  or `encryption` (or absent, meaning both) rejects the document, so a typo never becomes a
  signing key. `Saml2ClientConfig::validate`
  requires every SP and IdP endpoint to be `https` (`http` only for loopback hosts or with
  `allow_insecure_http_endpoints` / `SAML2_ALLOW_INSECURE_HTTP`), without userinfo, fragment,
  backslashes or whitespace. Metadata signatures are not verified.
- **Tests:** `tests/hardening.rs::idp_metadata_rejects_script_endpoints`,
  `endpoint_urls_must_be_https_absolute`,
  `tests/release_gate.rs::key_descriptor_use_must_be_signing_encryption_or_absent`,
  `metadata_url_errors_name_the_field_not_the_url`; fuzz target `metadata_and_bindings`.

### T17: XML injection into generated messages and metadata

- **Attack:** an entity ID, URL, NameID hint or organization name containing `"><md:Evil/>` or
  characters XML can't represent, producing a different document than intended.
- **Mitigation:** every value written into `AuthnRequest`, `LogoutRequest`, `LogoutResponse`,
  SP metadata and `<ds:Reference URI>` goes through `escape_xml_attr`/`escape_xml_text`, and values
  containing characters outside the XML 1.0 `Char` production are refused (`Configuration`).
  `sign_enveloped_xml` finds the end of the root start tag with a quote-aware scan (a `>` inside
  an attribute value is skipped) and expands a self-closing root to hold the signature.
- **Tests:** `tests/hardening.rs::sp_metadata_escapes_every_configured_value`,
  `tests/release_gate.rs::signer_inserts_after_the_real_start_tag_end`; fuzz target
  `metadata_and_bindings` (generated metadata always parses and round-trips `entityID` and `ID`).

### T18: Secret exposure and log injection

- **Attack:** the SP private key in `Debug` output, panics or error messages; attacker-controlled
  values with CR/LF forging log lines when errors are logged.
- **Mitigation:** `Saml2Config::sp_private_key` is `Zeroizing<String>` and redacted in `Debug`;
  `SigningKey` and `X509Certificate` have redacting `Debug` impls; decoded key DER is held in
  `Zeroizing<Vec<u8>>`; key-parsing errors never include input. `Saml2Error`'s `Display` escapes
  control characters in every attacker-influenced value, masks URL userinfo and truncates it to 256
  characters, and its `Debug` prints only the variant name and that sanitized message.
  `SamlAssertion`, `Saml2User`, `Saml2UserDetails`, `ParsedLogoutRequest`/`Response`,
  `RedirectBindingParams`, `HttpPostBinding` and the request option/result types have redacted
  `Debug` output (never the `NameID`, attribute values, `SessionIndex`, decoded XML or `RelayState`).
  `ring`'s internal key schedule is not zeroized on drop (outside our control).
- **Tests:** `tests/hardening.rs::private_keys_never_appear_in_debug_or_errors`,
  `errors_escape_control_characters_and_truncate`,
  `tests/release_gate.rs::assertion_and_binding_debug_output_is_redacted`,
  `error_debug_and_display_are_sanitized_and_mask_url_credentials`,
  `crates/laravel-rust-saml2/tests/adapter.rs::private_key_material_never_reaches_debug_or_errors`.

### T19: Memory safety and dependencies

- **Mitigation:** `#![forbid(unsafe_code)]` in both crates. No OpenSSL, `native-tls`, `libxml2`
  or `xmlsec1`; no code from `robrichards/xmlseclibs`. Cryptography is `ring`; DER is `der`/`spki`;
  XML is `roxmltree`; DEFLATE is `flate2` on the pure-Rust `miniz_oxide` backend. `cargo deny`
  checks advisories, licences and sources.

## Application responsibilities (out of scope)

1. **Assertion replay cache.** The library is stateless. Record each `SamlAssertion::assertion_id`
   in a shared store with an atomic insert-if-absent that keeps it at least until the returned
   `SamlAssertion::replay_cache_until` timestamp, and reject repeats. Always use
   `replay_cache_until` directly rather than computing a cutoff from `not_on_or_after`: it covers
   the latest eligible bearer confirmation (bounded by `Conditions` and `SessionNotOnOrAfter`)
   plus the configured clock skew, so the verifier accepts only while `now < replay_cache_until`.
   Expiring the ID earlier (during the skew window or while another bearer confirmation remains
   valid) would reopen a replay window; a non-atomic check-then-insert lets concurrent replays
   through.
2. **Request correlation.** Store `AuthnRequestResult::id` in a server-side session bound to the
   browser, pass it to `process_response`, and delete it after one use. For SLO, do the same with
   `LogoutRequestResult::id`.
3. **Raw query strings.** Pass the unmodified request query string to the SLS handlers; a
   re-encoded query won't verify.
4. **`RelayState` allowlist.** Pass only origins you control to `validate_relay_state` /
   `Saml2User::intended_url`.
5. **Session management and account linking.** Rotate the session ID at login, decide how a
   NameID maps to a local account (prefer a persistent NameID or a stable attribute over email),
   and treat attribute values (groups, roles) as IdP-asserted data.
6. **Metadata trust.** Fetch IdP metadata over HTTPS from the IdP you intend to trust, review
   certificate changes, and keep the configured certificate set current.
7. **Unsigned SLO.** `want_logout_requests_signed`/`want_logout_responses_signed` default to `true`;
   turning them off lets anyone log users out.
8. **Key storage.** Keep the SP private key out of logs, crash reports and version control.

## Residual risks

- XML Encryption is unsupported; IdPs that encrypt assertions can't be used.
- Only Exclusive C14N is accepted for references and `SignedInfo`. IdPs that sign with inclusive
  C14N 1.0/1.1 or with only the enveloped transform are rejected (fail closed).
- `roxmltree` is the single XML parser; a bug there that changes which element is which would
  affect us. The strict pre-checks, the duplicate-ID rule and the libxml2 differential corpus
  reduce that exposure.
- Certificate expiry and revocation are not checked (pinned keys, as in `php-saml`).

## Audit record (pre-release, December 2026)

Findings fixed in this pass, each with a regression test in `tests/hardening.rs` unless noted:

| # | Finding | Fix |
| --- | --- | --- |
| 1 | No nesting limit: 10,000 nested tags reached recursive C14N | Pre-scan depth cap (64) and C14N depth guard |
| 2 | Quadratic namespace inheritance in `roxmltree` reachable pre-signature | Namespace-copy budget in the pre-scan |
| 3 | C14N cloned the rendered-namespace map per element (quadratic) and had no output cap | Borrowed scope chain; output budget; `PrefixList` cap |
| 4 | `<ds:Signature>` accepted `<ds:Object>` and foreign children; `SignedInfo`/`Reference`/method elements not checked for extra children; transforms order not enforced; enveloped-only fell back to Exclusive C14N | Exact schema shape; `[enveloped, exc-c14n]` only |
| 5 | RSA size checked in bytes (2041-bit keys passed), no upper bound, no exponent check; `rsaEncryption` parameters ignored | Significant-bit bounds 2048–8192, exponent and NULL-parameter checks |
| 6 | HTTP-Redirect: percent-encoded binding parameter names and `SAMLRequest`+`SAMLResponse` together were accepted | Rejected |
| 7 | Unsolicited mode accepted a signed assertion whose `SubjectConfirmationData` carried an `InResponseTo` | Rejected when `reject_unsolicited_responses_with_in_response_to` |
| 8 | `Success` with a nested non-Success status code accepted | Rejected |
| 9 | `RelayState` returned the raw string (`https:host` forms) and accepted surrounding whitespace | Normalized serialization; whitespace rejected |
| 10 | Endpoint URLs (config and metadata) not validated: `javascript:` IdP SSO URL reached redirects | `validate_endpoint_url`, https by default |
| 11 | Fuzzing: metadata `Location="https:/host"` accepted | Literal `scheme://` required |
| 12 | Fuzzing: `xmlns:p=""` accepted, prefixed names left un-namespaced | Rejected in the strict parser |
| 13 | Repeated `Attribute/@Name` silently merged (php-saml rejects by default) | `DuplicateAttributeName` unless `allow_repeat_attribute_name` |
| 14 | XML-illegal control characters in configured values produced ill-formed XML | Refused with `Configuration` |
| 15 | Error `Display` echoed attacker values verbatim (log injection) | Escaped and truncated |
| 16 | Signing key type vs `signature_algorithm` mismatch only failed at signing time | Checked in `Saml2ClientConfig::validate` |
| 17 | `Reference URI` built from an unescaped ID when signing | Escaped |

Fuzzing: three `cargo fuzz` targets (`fuzz/`): `xml_and_c14n`, `saml_response`,
`metadata_and_bindings`, with committed seed corpora.
