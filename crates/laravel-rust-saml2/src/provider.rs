//! Laravel for Rust service provider registering [`Saml2Config`], [`Saml2Client`], [`Saml2Auth`],
//! and [`Saml2Service`].

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_saml2_core::{Saml2Client, Saml2ClientConfig};

use crate::auth::Saml2Auth;
use crate::config::Saml2Config;
use crate::service::Saml2Service;

/// Service provider that discovers [`Saml2Config`] from the environment and registers singletons
/// for [`Saml2Client`], [`Saml2Auth`], and [`Saml2Service`] in the Laravel container.
///
/// PHP equivalent: `Slides\Saml2\ServiceProvider` in `scaler-tech/laravel-saml2`.
///
/// ```ignore
/// use laravel::foundation::Application;
/// use laravel_rust_saml2::Saml2ServiceProvider;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(Saml2ServiceProvider::new());
/// });
/// ```
#[derive(Debug, Default, Clone)]
pub struct Saml2ServiceProvider {
    config_override: Option<Saml2ClientConfig>,
}

impl Saml2ServiceProvider {
    /// Creates a service provider that configures SAML 2.0 from [`Saml2Config`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the client configuration explicitly (useful in tests or multi-tenant setups).
    #[must_use]
    pub fn with_config(mut self, config: Saml2ClientConfig) -> Self {
        self.config_override = Some(config);
        self
    }
}

impl ServiceProvider for Saml2ServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let override_client_cfg = self.config_override.clone();
        app.singleton(move |container: Container| {
            let override_cfg = override_client_cfg.clone();
            async move {
                let client_cfg = match override_cfg {
                    Some(cfg) => cfg,
                    None => container
                        .config()
                        .section::<Saml2Config>()
                        .to_client_config()
                        .map_err(|err| laravel::Error::msg(err.to_string()))?,
                };
                Saml2Client::new(client_cfg).map_err(|err| laravel::Error::msg(err.to_string()))
            }
        });

        let override_auth_cfg = self.config_override.clone();
        app.singleton(move |container: Container| {
            let override_cfg = override_auth_cfg.clone();
            async move {
                let client_cfg = match override_cfg {
                    Some(cfg) => cfg,
                    None => container
                        .config()
                        .section::<Saml2Config>()
                        .to_client_config()
                        .map_err(|err| laravel::Error::msg(err.to_string()))?,
                };
                Saml2Auth::from_config(client_cfg).map_err(|err| laravel::Error::msg(err.to_string()))
            }
        });

        app.singleton(move |container: Container| async move {
            let section = container.config().section::<Saml2Config>().clone();
            Ok::<Saml2Service, laravel::Error>(Saml2Service::new(section))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if let Some(ref cfg) = self.config_override {
            cfg.validate()
                .map_err(|err| laravel::Error::msg(err.to_string()))?;
        } else {
            let section = app.config().section::<Saml2Config>();
            if section.is_configured() {
                section
                    .to_client_config()
                    .map_err(|err| laravel::Error::msg(err.to_string()))?;
            }
        }
        Ok(())
    }
}
