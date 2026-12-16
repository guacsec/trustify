use super::{
    super::error::Error,
    {Credentials, TokenProvider},
};
use crate::client::Expires;
use crate::devmode;
use crate::discovery::discover;
use anyhow::Context;
use core::fmt::{self, Debug, Formatter};
use std::time::Duration;
use std::{ops::Deref, sync::Arc};
use tokio::sync::RwLock;
use trustify_common::time::HumanDuration;
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq, clap::Args)]
#[command(next_help_heading = "OIDC client configuration")]
pub struct OpenIdTokenProviderConfigArguments {
    #[arg(
        id = "oidc_client_id",
        long = "oidc-client-id",
        env = "OIDC_PROVIDER_CLIENT_ID",
        requires("OpenIdTokenProviderConfigArguments")
    )]
    pub client_id: Option<String>,
    #[arg(
        id = "oidc_client_secret",
        long = "oidc-client-secret",
        env = "OIDC_PROVIDER_CLIENT_SECRET",
        requires("OpenIdTokenProviderConfigArguments")
    )]
    pub client_secret: Option<String>,
    #[arg(
        id = "oidc_issuer_url",
        long = "oidc-issuer-url",
        env = "OIDC_PROVIDER_ISSUER_URL",
        requires("OpenIdTokenProviderConfigArguments")
    )]
    pub issuer_url: Option<String>,
    #[arg(
        id = "oidc_refresh_before",
        long = "oidc-refresh-before",
        env = "OIDC_PROVIDER_REFRESH_BEFORE",
        default_value = "30s"
    )]
    pub refresh_before: HumanDuration,
    /// Use insecure TLS when contacting the OIDC issuer
    #[arg(
        id = "oidc_insecure_tls",
        long = "oidc-insecure-tls",
        env = "OIDC_PROVIDER_TLS_INSECURE",
        default_value = "false"
    )]
    pub tls_insecure: bool,
    /// Allow a trusted OIDC issuer to use plain HTTP.
    #[arg(long = "oidc-allow-http", env = "OIDC_ALLOW_HTTP", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub allow_http: Option<bool>,
    /// OAuth scope(s) to request in the client_credentials token request.
    /// Space-separated when multiple scopes are needed. If unset, no scope parameter is sent.
    #[arg(id = "oidc_scope", long = "oidc-scope", env = "OIDC_PROVIDER_SCOPE")]
    pub scope: Option<String>,
}

impl OpenIdTokenProviderConfigArguments {
    pub fn devmode() -> OpenIdTokenProviderConfigArguments {
        Self {
            issuer_url: Some(devmode::issuer_url()),
            client_id: Some(devmode::SERVICE_CLIENT_ID.to_string()),
            client_secret: Some(devmode::SSO_CLIENT_SECRET.to_string()),
            refresh_before: Duration::from_secs(30).into(),
            tls_insecure: false,
            allow_http: Some(true),
            scope: None,
        }
    }
}

impl OpenIdTokenProviderConfigArguments {
    pub async fn into_provider(self) -> anyhow::Result<Arc<dyn TokenProvider>> {
        OpenIdTokenProviderConfig::new_provider(OpenIdTokenProviderConfig::from_args(self)).await
    }

    pub async fn into_provider_or_devmode(
        self,
        devmode: bool,
    ) -> anyhow::Result<Arc<dyn TokenProvider>> {
        let config = OpenIdTokenProviderConfig::from_args_or_devmode(self, devmode);

        OpenIdTokenProviderConfig::new_provider(config).await
    }
}

#[derive(Clone, Debug, PartialEq, Eq, clap::Args)]
pub struct OpenIdTokenProviderConfig {
    pub client_id: String,
    pub client_secret: String,
    pub issuer_url: String,
    pub refresh_before: HumanDuration,
    pub tls_insecure: bool,
    pub allow_http: bool,
    pub scope: Option<String>,
}

impl OpenIdTokenProviderConfig {
    pub fn devmode() -> Self {
        Self {
            issuer_url: devmode::issuer_url(),
            client_id: devmode::SERVICE_CLIENT_ID.to_string(),
            client_secret: devmode::SSO_CLIENT_SECRET.to_string(),
            refresh_before: Duration::from_secs(30).into(),
            tls_insecure: false,
            allow_http: true,
            scope: None,
        }
    }

    pub async fn new_provider(config: Option<Self>) -> anyhow::Result<Arc<dyn TokenProvider>> {
        Ok(match config {
            Some(config) => Arc::new(OpenIdTokenProvider::with_config(config).await?),
            None => Arc::new(()),
        })
    }

    pub fn from_args_or_devmode(
        arguments: OpenIdTokenProviderConfigArguments,
        devmode: bool,
    ) -> Option<Self> {
        if devmode {
            Some(Self {
                allow_http: arguments.allow_http.unwrap_or(true),
                ..Self::devmode()
            })
        } else {
            Self::from_args(arguments)
        }
    }

    pub fn from_args(arguments: OpenIdTokenProviderConfigArguments) -> Option<Self> {
        match (
            arguments.client_id,
            arguments.client_secret,
            arguments.issuer_url,
        ) {
            (Some(client_id), Some(client_secret), Some(issuer_url)) => {
                Some(OpenIdTokenProviderConfig {
                    client_id,
                    client_secret,
                    issuer_url,
                    refresh_before: arguments.refresh_before,
                    tls_insecure: arguments.tls_insecure,
                    allow_http: arguments.allow_http.unwrap_or(false),
                    scope: arguments.scope,
                })
            }
            _ => None,
        }
    }
}

impl From<OpenIdTokenProviderConfigArguments> for Option<OpenIdTokenProviderConfig> {
    fn from(value: OpenIdTokenProviderConfigArguments) -> Self {
        OpenIdTokenProviderConfig::from_args(value)
    }
}

/// A provider which provides access tokens for clients.
#[derive(Clone)]
pub struct OpenIdTokenProvider {
    client: Arc<openid::Client>,
    current_token: Arc<RwLock<Option<openid::TemporalBearerGuard>>>,
    refresh_before: time::Duration,
    scope: Option<String>,
}

impl Debug for OpenIdTokenProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenProvider")
            .field(
                "client",
                &format!("{} / {:?}", self.client.client_id, self.client.http_client),
            )
            .field("current_token", &"...")
            .finish()
    }
}

impl OpenIdTokenProvider {
    /// Create a new provider using the provided client.
    pub fn new(
        client: openid::Client,
        refresh_before: time::Duration,
        scope: Option<String>,
    ) -> Self {
        Self {
            client: Arc::new(client),
            current_token: Arc::new(RwLock::new(None)),
            refresh_before,
            scope,
        }
    }

    pub async fn with_config(config: OpenIdTokenProviderConfig) -> anyhow::Result<Self> {
        Self::with_config_and_client_builder(config, reqwest::Client::builder).await
    }

    /// Discover the issuer and obtain tokens using the caller's HTTP client policy.
    /// The factory can be called again for issuer-relative discovery with redirects disabled.
    pub async fn with_config_and_client_builder(
        config: OpenIdTokenProviderConfig,
        new_builder: impl Fn() -> reqwest::ClientBuilder,
    ) -> anyhow::Result<Self> {
        let issuer = Url::parse(&config.issuer_url).context("Parse issuer URL")?;

        if config.tls_insecure {
            tracing::warn!("Using insecure TLS when contacting the OIDC issuer");
        }

        let client = discover(
            || {
                let builder = new_builder();
                Ok(if config.tls_insecure {
                    builder
                        .danger_accept_invalid_certs(true)
                        .danger_accept_invalid_hostnames(true)
                } else {
                    builder
                })
            },
            config.client_id,
            Some(config.client_secret),
            issuer,
            config.allow_http,
        )
        .await
        .context("Discover OIDC client")?;
        Ok(Self::new(
            client,
            time::Duration::try_from(*config.refresh_before)?,
            config.scope,
        ))
    }

    /// return a fresh token, this may be an existing (non-expired) token
    /// a newly refreshed token.
    pub async fn provide_token(&self) -> Result<openid::Bearer, openid::error::Error> {
        match self.current_token.read().await.deref() {
            Some(token) if !token.expires_before(self.refresh_before) => {
                tracing::debug!("Token still valid");
                return Ok(token.as_ref().clone());
            }
            _ => {}
        }

        // fetch fresh token after releasing the read lock

        self.fetch_fresh_token().await
    }

    async fn fetch_fresh_token(&self) -> Result<openid::Bearer, openid::error::Error> {
        tracing::debug!("Fetching fresh token...");

        let mut lock = self.current_token.write().await;

        match lock.deref() {
            // check if someone else refreshed the token in the meantime
            Some(token) if !token.expires_before(self.refresh_before) => {
                tracing::debug!("Token already got refreshed");
                return Ok(token.as_ref().clone());
            }
            _ => {}
        }

        // we hold the write-lock now, and can perform the refresh operation

        let next_token = match lock.take() {
            // if we don't have any token, fetch an initial one
            None => {
                tracing::debug!("Fetching initial token... ");
                self.initial_token().await?
            }
            // if we have an expired one, refresh it
            Some(current_token) => {
                tracing::debug!("Refreshing token ... ");
                match current_token.as_ref().refresh_token.is_some() {
                    true => self
                        .client
                        .refresh_token(current_token, self.scope.as_deref())
                        .await?
                        .into(),
                    false => self.initial_token().await?,
                }
            }
        };

        tracing::debug!("Next token: {:?}", next_token.as_ref());

        let result = next_token.as_ref().clone();
        lock.replace(next_token);

        // done

        Ok(result)
    }

    async fn initial_token(&self) -> Result<openid::TemporalBearerGuard, openid::error::Error> {
        Ok(self
            .client
            .request_token_using_client_credentials(self.scope.as_deref())
            .await?
            .into())
    }
}

#[async_trait::async_trait]
impl TokenProvider for OpenIdTokenProvider {
    async fn provide_access_token(&self) -> Result<Option<Credentials>, Error> {
        Ok(self
            .provide_token()
            .await
            .map(|token| Some(Credentials::Bearer(token.access_token)))?)
    }
}
