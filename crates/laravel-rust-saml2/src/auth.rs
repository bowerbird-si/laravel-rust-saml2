//! High-level SAML 2.0 authentication handler and authenticated user wrapper mirroring
//! `Slides\Saml2\Auth` and `Slides\Saml2\Saml2User` in `scaler-tech/laravel-saml2`.

use std::collections::BTreeMap;

use laravel_rust_saml2_core::{
    AuthnRequestOptions, AuthnRequestResult, LogoutRequestOptions, LogoutRequestResult, LogoutResponseResult,
    ParsedLogoutRequest, ParsedLogoutResponse, Result, Saml2Client, Saml2ClientConfig, SamlAssertion,
    validate_relay_state,
};

/// Authenticated SAML 2.0 user extracted from a verified [`SamlAssertion`].
///
/// PHP equivalent: `Slides\Saml2\Saml2User` in `scaler-tech/laravel-saml2`.
///
/// `Debug` is redacted like [`SamlAssertion`]'s: the `NameID`, attribute values and `SessionIndex`
/// are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Saml2User {
    assertion: SamlAssertion,
}

impl std::fmt::Debug for Saml2User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saml2User")
            .field("assertion", &self.assertion)
            .finish()
    }
}

impl Saml2User {
    /// Wraps a cryptographically verified [`SamlAssertion`].
    #[must_use]
    pub fn new(assertion: SamlAssertion) -> Self {
        Self { assertion }
    }

    /// Returns the user identifier (`NameID`).
    ///
    /// PHP equivalent: `Saml2User::getUserId()`.
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.assertion.name_id
    }

    /// Returns the subject `NameID`.
    ///
    /// PHP equivalent: `Saml2User::getNameId()`.
    #[must_use]
    pub fn name_id(&self) -> &str {
        &self.assertion.name_id
    }

    /// Returns the `NameID` format URI, if present.
    #[must_use]
    pub fn name_id_format(&self) -> Option<&str> {
        self.assertion.name_id_format.as_deref()
    }

    /// Returns the SAML `SessionIndex`, if present.
    ///
    /// PHP equivalent: `Saml2User::getSessionIndex()`.
    #[must_use]
    pub fn session_index(&self) -> Option<&str> {
        self.assertion.session_index.as_deref()
    }

    /// Returns all SAML attributes keyed by `Name`.
    ///
    /// PHP equivalent: `Saml2User::getAttributes()`.
    #[must_use]
    pub fn attributes(&self) -> &BTreeMap<String, Vec<String>> {
        &self.assertion.attributes
    }

    /// Returns a single SAML attribute's values by `Name`.
    ///
    /// PHP equivalent: `Saml2User::getAttribute($name)`.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&[String]> {
        self.assertion.attribute(name)
    }

    /// Returns all SAML attributes that carry a `FriendlyName`, keyed by `FriendlyName`.
    ///
    /// PHP equivalent: `Saml2User::getAttributesWithFriendlyName()`.
    #[must_use]
    pub fn attributes_with_friendly_name(&self) -> &BTreeMap<String, Vec<String>> {
        &self.assertion.friendly_attributes
    }

    /// Maps SAML attribute names into application property names.
    ///
    /// PHP equivalent: `Saml2User::parseAttributes($attributes)`.
    #[must_use]
    pub fn parse_attributes(&self, mapping: &[(&str, &str)]) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        for &(property_name, saml_attr) in mapping {
            if let Some(vals) = self.assertion.attributes.get(saml_attr) {
                out.insert(property_name.to_owned(), vals.clone());
            }
        }
        out
    }

    /// Returns a reference to the underlying verified [`SamlAssertion`].
    #[must_use]
    pub fn assertion(&self) -> &SamlAssertion {
        &self.assertion
    }

    /// Safely validates an optional `RelayState` intended redirect URL against `allowed_origins`.
    ///
    /// Hardened replacement for `Saml2User::getIntendedUrl()`: rejects open redirects,
    /// protocol-relative URLs, control characters, and non-HTTP(S) schemes.
    pub fn intended_url(relay_state: Option<&str>, allowed_origins: &[&str]) -> Result<Option<String>> {
        match relay_state.map(str::trim).filter(|s| !s.is_empty()) {
            Some(rs) => Ok(Some(validate_relay_state(rs, allowed_origins)?)),
            None => Ok(None),
        }
    }
}

/// Laravel SAML 2.0 authentication facade wrapping [`Saml2Client`].
///
/// PHP equivalent: `Slides\Saml2\Auth` in `scaler-tech/laravel-saml2`.
#[derive(Debug, Clone)]
pub struct Saml2Auth {
    client: Saml2Client,
}

impl Saml2Auth {
    /// Creates a new [`Saml2Auth`] from a validated [`Saml2Client`].
    #[must_use]
    pub fn new(client: Saml2Client) -> Self {
        Self { client }
    }

    /// Creates a new [`Saml2Auth`] directly from a [`Saml2ClientConfig`].
    pub fn from_config(config: Saml2ClientConfig) -> Result<Self> {
        Ok(Self {
            client: Saml2Client::new(config)?,
        })
    }

    /// Returns a reference to the underlying [`Saml2Client`].
    #[must_use]
    pub fn client(&self) -> &Saml2Client {
        &self.client
    }

    /// Initiates a SAML 2.0 login flow, returning the `AuthnRequest` ID, XML, HTTP-Redirect URL,
    /// and HTTP-POST payload.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::login()`.
    pub fn login(&self, options: &AuthnRequestOptions) -> Result<AuthnRequestResult> {
        self.client.build_authn_request(options)
    }

    /// Processes and verifies a Base64-encoded SAML 2.0 ACS `SAMLResponse`, returning the verified
    /// [`Saml2User`].
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::acs()` + `Slides\Saml2\Auth::getSaml2User()`.
    pub fn acs(
        &self,
        saml_response_base64: &str,
        expected_in_response_to: Option<&str>,
    ) -> Result<Saml2User> {
        let assertion = self
            .client
            .process_response(saml_response_base64, expected_in_response_to)?;
        Ok(Saml2User::new(assertion))
    }

    /// Deterministic-time variant of [`Self::acs`] for testing.
    pub fn acs_at(
        &self,
        saml_response_base64: &str,
        expected_in_response_to: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<Saml2User> {
        let assertion =
            self.client
                .process_response_at(saml_response_base64, expected_in_response_to, now_unix_secs)?;
        Ok(Saml2User::new(assertion))
    }

    /// Initiates a SAML 2.0 Single Logout flow.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::logout()`.
    pub fn logout(&self, options: &LogoutRequestOptions) -> Result<LogoutRequestResult> {
        self.client.build_logout_request(options)
    }

    /// Builds a SAML 2.0 `LogoutResponse` for an IdP-initiated Single Logout request.
    pub fn logout_response(
        &self,
        in_response_to: &str,
        relay_state: Option<&str>,
        status_code: Option<&str>,
    ) -> Result<LogoutResponseResult> {
        self.client
            .build_logout_response(in_response_to, relay_state, status_code)
    }

    /// Processes an incoming HTTP-Redirect IdP-initiated `LogoutRequest`.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::sls()` (request branch).
    pub fn sls_request(&self, raw_query: &str) -> Result<ParsedLogoutRequest> {
        self.client.process_logout_request_redirect(raw_query)
    }

    /// Processes an incoming HTTP-Redirect `LogoutResponse`.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::sls()` (response branch).
    pub fn sls_response(
        &self,
        raw_query: &str,
        expected_in_response_to: Option<&str>,
    ) -> Result<ParsedLogoutResponse> {
        self.client
            .process_logout_response_redirect(raw_query, expected_in_response_to)
    }

    /// Generates local Service Provider metadata XML.
    ///
    /// PHP equivalent: `Slides\Saml2\Auth::getMetadata()`.
    pub fn metadata(&self) -> Result<String> {
        self.client.build_sp_metadata()
    }
}
