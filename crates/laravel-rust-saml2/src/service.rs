//! Application-level SAML 2.0 attribute mapping service mirroring `BookStack\Access\Saml2Service`.

use laravel_rust_saml2_core::SamlAssertion;

use crate::config::Saml2Config;

/// Mapped application user details extracted from a verified [`SamlAssertion`].
///
/// Mirrors `BookStack\Access\Saml2Service::getUserDetails()` and `getUserGroups()`.
///
/// `Debug` is redacted: identifiers, the name, the email address and group names are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Saml2UserDetails {
    /// External identifier linking the IdP subject to the application user.
    pub external_id: String,
    /// Computed display name from `display_name_attributes` (or `external_id` fallback).
    pub name: String,
    /// Resolved email address (from `email_attribute`, or `NameID` if it looks like an email).
    pub email: Option<String>,
    /// Raw SAML `NameID`.
    pub saml_id: String,
    /// Group memberships extracted from `group_attribute` when `user_to_groups` is enabled.
    pub groups: Vec<String>,
}

impl std::fmt::Debug for Saml2UserDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saml2UserDetails")
            .field("has_email", &self.email.is_some())
            .field("group_count", &self.groups.len())
            .finish_non_exhaustive()
    }
}

/// Service that maps verified SAML 2.0 assertions into application user attributes and groups
/// according to [`Saml2Config`].
///
/// PHP equivalent: `BookStack\Access\Saml2Service`.
#[derive(Debug, Clone)]
pub struct Saml2Service {
    config: Saml2Config,
}

impl Saml2Service {
    /// Creates a new [`Saml2Service`] using the given [`Saml2Config`].
    #[must_use]
    pub fn new(config: Saml2Config) -> Self {
        Self { config }
    }

    /// Returns a reference to the underlying [`Saml2Config`].
    #[must_use]
    pub fn config(&self) -> &Saml2Config {
        &self.config
    }

    /// Extracts mapped user details (`external_id`, `name`, `email`, `saml_id`, `groups`) from a
    /// verified [`SamlAssertion`].
    ///
    /// PHP equivalent: `BookStack\Access\Saml2Service::getUserDetails()` and `getUserGroups()`.
    #[must_use]
    pub fn extract_user_details(&self, assertion: &SamlAssertion) -> Saml2UserDetails {
        let saml_id = assertion.name_id.clone();

        let external_id = self
            .config
            .external_id_attribute
            .as_deref()
            .filter(|k| !k.is_empty())
            .and_then(|key| assertion.first_attribute(key))
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| saml_id.clone());

        let default_email = if looks_like_email(&saml_id) {
            Some(saml_id.clone())
        } else {
            None
        };
        let email = assertion
            .first_attribute(&self.config.email_attribute)
            .map(ToOwned::to_owned)
            .or(default_email);

        let mut name_parts = Vec::new();
        for attr_key in &self.config.display_name_attributes {
            if let Some(val) = assertion.first_attribute(attr_key)
                && !val.is_empty()
            {
                name_parts.push(val);
            }
        }
        let name = if name_parts.is_empty() {
            external_id.clone()
        } else {
            name_parts.join(" ")
        };

        let groups = if self.config.user_to_groups {
            assertion
                .attribute(&self.config.group_attribute)
                .map(<[String]>::to_vec)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Saml2UserDetails {
            external_id,
            name,
            email,
            saml_id,
            groups,
        }
    }
}

fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && domain.contains('.') && !value.chars().any(char::is_whitespace)
}
