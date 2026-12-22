#[cfg(feature = "garage-door")]
use crate::embedded_oidc;
use trustify_common::time::HumanDuration;

use crate::{
    endpoints,
    profile::{
        spawn_db_check,
        worker::{CorrelationWorkerArgs, JobContext, correlation_task},
    },
    sample_data,
    ui::EmbeddedUis,
};
use actix_web::web;
use anyhow::Context;
use bytesize::ByteSize;
use clap::builder::NonEmptyStringValueParser;
use futures::FutureExt;
use regex::Regex;
use std::{env, path::PathBuf, process::ExitCode, sync::Arc};
use trustify_api::{FrontendInfo, FrontendOidcInfo};
use url::Url;

fn parse_ui_end_session_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|err| err.to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("expected an HTTP(S) URL without credentials".into());
    }
    Ok(url)
}

/// Clap value parser for `TRUSTD_RECOMMEND_PATTERNS`: compiles the regex and validates it has exactly one capture group.
fn parse_recommend_pattern(s: &str) -> Result<Regex, String> {
    let re = Regex::new(s).map_err(|e| format!("invalid regex pattern {s:?}: {e}"))?;
    if re.captures_len() != 2 {
        return Err(format!(
            "pattern {s:?} must have exactly 1 capture group, found {}",
            re.captures_len() - 1
        ));
    }
    Ok(re)
}

fn parse_format_name(s: &str) -> Result<String, String> {
    if s == "*" {
        return Ok(s.into());
    }
    let concrete = trustify_module_ingestor::service::Format::concrete_variants();
    if concrete.contains(&s) {
        Ok(s.into())
    } else {
        Err(format!(
            "unknown format '{s}'; valid: {}",
            concrete.join(", ")
        ))
    }
}

fn parse_importer_name(s: &str) -> Result<String, String> {
    use strum::VariantNames;
    if s == "*" {
        return Ok(s.into());
    }
    let variants = trustify_module_importer::model::ImporterConfiguration::VARIANTS;
    if variants.contains(&s) {
        Ok(s.into())
    } else {
        Err(format!(
            "unknown importer '{s}'; valid: {}",
            variants.join(", ")
        ))
    }
}

use strum::VariantNames;
use tokio::sync::oneshot;
use trustify_auth::{
    auth::AuthConfigArguments,
    authenticator::Authenticator,
    authorizer::Authorizer,
    devmode::{FRONTEND_CLIENT_ID, ISSUER_URL},
    swagger_ui::{SwaggerUiOidc, SwaggerUiOidcConfig},
};
use trustify_common::{
    capability::{ActiveCapabilities, Capability, VariantFilter, Variants},
    config::{Database, DatabaseReadOnly},
    db::{
        self,
        change::ChangeBroadcaster,
        pagination_cache::{PaginationCache, PaginationConfig},
    },
    middleware::ReadOnlyState,
    model::BinaryByteSize,
};
use trustify_infrastructure::{
    Infrastructure, InfrastructureConfig, InitContext,
    app::{
        http::{HttpServerBuilder, HttpServerConfig},
        new_auth,
    },
    endpoint::Trustify,
    otel::{Metrics as OtelMetrics, Tracing},
};
use trustify_module_analysis::{config::AnalysisConfig, service::AnalysisService};
use trustify_module_correlation::service::tuning::WorkerConfig;
use trustify_module_exploit_intelligence::{
    auth::build_provider,
    runner::worker::start_worker,
    service::{ExploitIntelligenceConfig, ExploitIntelligenceService},
};
use trustify_module_ingestor::{
    graph::Graph,
    service::validation::{self, Validator, ValidatorsConfig},
};
use trustify_module_notification::config::NotificationConfig;
use trustify_module_storage::{config::StorageConfig, service::dispatch::DispatchBackend};
use utoipa::openapi::{Info, License};

/// Run the API server
#[derive(clap::Args, Debug)]
pub struct Run {
    #[arg(long, env)]
    pub devmode: bool,

    /// Allow trusted OIDC issuers to use plain HTTP. Defaults to enabled in development mode.
    #[arg(long, env = "OIDC_ALLOW_HTTP", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub oidc_allow_http: Option<bool>,

    /// Enable read-only mode, rejecting all mutating API requests
    #[arg(long, env = "TRUSTD_READ_ONLY")]
    pub read_only: bool,

    /// Disable the correlation API and background extraction and refresh worker
    #[arg(long, env = "TRUSTD_DISABLE_CORRELATION")]
    pub disable_correlation: bool,

    /// Don't run the correlation worker in this instance, leaving the work to `trustd worker`
    #[arg(long, env = "TRUSTD_DISABLE_CORRELATION_WORKER")]
    pub disable_correlation_worker: bool,

    /// Inject example importer configurations during startup
    #[arg(long, env)]
    pub sample_data: bool,

    /// Enable the embedded OIDC server (WARNING: this is insecure and should only be used for demos)
    #[cfg(feature = "garage-door")]
    #[arg(long, env)]
    pub embedded_oidc: bool,

    /// The size limit of SBOMs, uncompressed.
    #[arg(
        long,
        env = "TRUSTD_SBOM_UPLOAD_LIMIT",
        default_value_t = default::sbom_upload_limit()
    )]
    pub sbom_upload_limit: BinaryByteSize,

    /// The size limit of advisories, uncompressed.
    #[arg(
        long,
        env = "TRUSTD_ADVISORY_UPLOAD_LIMIT",
        default_value_t = default::advisory_upload_limit()
    )]
    pub advisory_upload_limit: BinaryByteSize,

    /// The maximum group name length
    #[arg(long, env = "TRUSTD_MAX_GROUP_NAME_LENGTH", default_value_t = 255)]
    pub max_group_name_length: usize,

    /// Comma-separated regex patterns for identifying vendor-rebuilt PURL versions in recommendations.
    /// Each pattern must have exactly one capture group extracting the upstream base version.
    /// Example: `^(.+)\.redhat-[0-9]+$,^(.+)\.SP[0-9]+-redhat-[0-9]+$`
    /// When absent or empty, the recommendation endpoint returns no results.
    #[arg(
        long,
        env = "TRUSTD_RECOMMEND_PATTERNS",
        value_delimiter = ',',
        value_parser = parse_recommend_pattern
    )]
    pub recommend_patterns: Vec<Regex>,

    /// The size limit of documents in a dataset, uncompressed.
    #[arg(
        long,
        env = "TRUSTD_DATASET_ENTRY_LIMIT",
        default_value_t = default::dataset_entry_limit()
    )]
    pub dataset_entry_limit: BinaryByteSize,

    /// The size limit of documents for a scan, uncompressed.
    #[arg(
        long,
        env = "TRUSTD_SCAN_LIMIT",
        default_value_t = default::scan_limit()
    )]
    pub scan_limit: BinaryByteSize,

    /// Path to a semantic validators configuration file (YAML).
    ///
    /// When unset (the default), no validators run and ingestion behaves as
    /// before. See ADR 00020.
    #[arg(long, env = "TRUSTD_VALIDATORS_CONFIG")]
    pub validators_config: Option<PathBuf>,

    /// Enable only these document formats (comma-separated). Switches to
    /// allowlist mode — all unlisted formats are rejected. Use `*` for all.
    #[arg(
        long,
        env = "TRUSTD_ENABLE_FORMATS",
        value_delimiter = ',',
        value_parser = parse_format_name,
        conflicts_with = "disable_format"
    )]
    pub enable_format: Vec<String>,

    /// Disable these document formats (comma-separated). Formats listed here
    /// are rejected during ingestion. Use `*` to disable all.
    #[arg(
        long,
        env = "TRUSTD_DISABLE_FORMATS",
        value_delimiter = ',',
        value_parser = parse_format_name
    )]
    pub disable_format: Vec<String>,

    /// Enable only these importer types (comma-separated). Switches to
    /// allowlist mode — all unlisted types are rejected. Use `*` for all.
    #[arg(
        long,
        env = "TRUSTD_ENABLE_IMPORTERS",
        value_delimiter = ',',
        value_parser = parse_importer_name,
        conflicts_with = "disable_importer"
    )]
    pub enable_importer: Vec<String>,

    /// Disable these importer types (comma-separated). Types listed here
    /// cannot be created. Use `*` to disable all.
    #[arg(
        long,
        env = "TRUSTD_DISABLE_IMPORTERS",
        value_delimiter = ',',
        value_parser = parse_importer_name
    )]
    pub disable_importer: Vec<String>,

    // flattened commands must go last
    //
    /// Analysis configuration
    #[command(flatten)]
    pub analysis: AnalysisConfig,

    /// Notification configuration
    #[command(flatten)]
    pub notification: NotificationConfig,

    /// Database configuration
    #[command(flatten)]
    pub database: Database,

    /// Read-only database configuration (optional, falls back to primary database)
    #[command(flatten)]
    pub database_ro: DatabaseReadOnly,

    /// Correlation worker settings
    #[command(flatten)]
    pub correlation: CorrelationWorkerArgs,

    /// Location of the storage
    #[command(flatten)]
    pub storage: StorageConfig,

    #[command(flatten)]
    pub infra: InfrastructureConfig,

    #[command(flatten)]
    pub auth: AuthConfigArguments,

    #[command(flatten)]
    pub http: HttpServerConfig<Trustify>,

    #[command(flatten)]
    pub swagger_ui_oidc: SwaggerUiOidcConfig,

    #[command(flatten)]
    pub pagination: PaginationConfig,

    #[command(flatten)]
    pub ui: UiConfig,

    /// Exploit Intelligence configuration
    #[command(flatten)]
    pub exploit_intelligence: ExploitIntelligenceArgs,
}

/// All Exploit Intelligence CLI arguments.
#[derive(clap::Args, Debug)]
#[command(next_help_heading = "Exploit Intelligence")]
pub struct ExploitIntelligenceArgs {
    /// Base URL of the Exploit Intelligence client service.
    #[arg(long, env = "EXPLOIT_INTELLIGENCE_URL")]
    pub exploit_intelligence_url: Option<String>,

    /// Base URL of the Exploit Intelligence web UI for deep-linking to reports.
    /// When not set, falls back to the main EI URL.
    #[arg(
        long,
        env = "EXPLOIT_INTELLIGENCE_UI_URL",
        requires = "exploit_intelligence_url"
    )]
    pub exploit_intelligence_ui_url: Option<String>,

    /// Maximum number of retry attempts before a job is marked as failed.
    #[arg(long, env = "EXPLOIT_INTELLIGENCE_MAX_RETRIES", default_value_t = 3)]
    pub exploit_intelligence_max_retries: usize,

    /// How often each worker loop checks for jobs, and the minimum interval
    /// between re-polling a Running job that is still in progress.
    #[arg(
        long = "exploit-intelligence-worker-poll-interval",
        env = "EXPLOIT_INTELLIGENCE_WORKER_POLL_INTERVAL",
        default_value = "5s"
    )]
    pub exploit_intelligence_worker_poll_interval: HumanDuration,

    /// Number of concurrent worker loops processing EI jobs.
    #[arg(long, env = "EXPLOIT_INTELLIGENCE_CONCURRENCY", default_value_t = 5)]
    pub exploit_intelligence_concurrency: usize,

    /// Authentication token for the Exploit Intelligence service (static token, for backward compatibility).
    #[arg(
        long,
        env = "EXPLOIT_INTELLIGENCE_AUTH_TOKEN",
        conflicts_with = "ei_oidc_client_id"
    )]
    pub exploit_intelligence_auth_token: Option<String>,

    #[command(flatten)]
    pub oidc: EiOidcArguments,
}

impl ExploitIntelligenceArgs {
    /// Convert CLI arguments into an optional `ExploitIntelligenceConfig`.
    ///
    /// Returns `None` when no EI URL is configured (capability disabled).
    pub async fn into_config(
        self,
        allow_http: bool,
    ) -> Result<Option<ExploitIntelligenceConfig>, anyhow::Error> {
        let Some(url) = self.exploit_intelligence_url else {
            return Ok(None);
        };

        let token_provider = build_provider(
            self.oidc.into_config(allow_http),
            self.exploit_intelligence_auth_token,
        )
        .await?;

        let ui_url = self
            .exploit_intelligence_ui_url
            .unwrap_or_else(|| url.clone());
        Ok(Some(ExploitIntelligenceConfig {
            url,
            ui_url: Some(ui_url),
            max_retries: self.exploit_intelligence_max_retries,
            worker_poll_interval: self.exploit_intelligence_worker_poll_interval.into(),
            concurrency: self.exploit_intelligence_concurrency,
            token_provider,
        }))
    }
}

/// Clap arguments for EI-specific OIDC credentials.
///
/// Separate from the main Trustify OIDC config because the EI service may
/// use a different IdP or client registration.
#[derive(clap::Args, Debug, Clone)]
#[command(next_help_heading = "Exploit Intelligence OIDC")]
pub struct EiOidcArguments {
    #[arg(
        id = "ei_oidc_client_id",
        long = "ei-oidc-client-id",
        env = "EXPLOIT_INTELLIGENCE_OIDC_CLIENT_ID",
        requires_all = ["ei_oidc_client_secret", "ei_oidc_issuer_url"]
    )]
    pub client_id: Option<String>,

    #[arg(
        id = "ei_oidc_client_secret",
        long = "ei-oidc-client-secret",
        env = "EXPLOIT_INTELLIGENCE_OIDC_CLIENT_SECRET",
        requires_all = ["ei_oidc_client_id", "ei_oidc_issuer_url"]
    )]
    pub client_secret: Option<String>,

    #[arg(
        id = "ei_oidc_issuer_url",
        long = "ei-oidc-issuer-url",
        env = "EXPLOIT_INTELLIGENCE_OIDC_ISSUER_URL",
        requires_all = ["ei_oidc_client_id", "ei_oidc_client_secret"]
    )]
    pub issuer_url: Option<String>,

    #[arg(
        id = "ei_oidc_refresh_before",
        long = "ei-oidc-refresh-before",
        env = "EXPLOIT_INTELLIGENCE_OIDC_REFRESH_BEFORE",
        default_value = "30s"
    )]
    pub refresh_before: HumanDuration,

    #[arg(
        id = "ei_oidc_tls_insecure",
        long = "ei-oidc-tls-insecure",
        env = "EXPLOIT_INTELLIGENCE_OIDC_TLS_INSECURE",
        default_value = "false"
    )]
    pub tls_insecure: bool,

    /// OAuth scope(s) to request in the client_credentials token request.
    /// Space-separated when multiple scopes are needed. If unset, no scope parameter is sent.
    #[arg(
        id = "ei_oidc_scope",
        long = "ei-oidc-scope",
        env = "EXPLOIT_INTELLIGENCE_OIDC_SCOPE"
    )]
    pub scope: Option<String>,
}

impl EiOidcArguments {
    fn into_config(
        self,
        allow_http: bool,
    ) -> Option<trustify_auth::client::OpenIdTokenProviderConfig> {
        // clap's `requires_all` guarantees all three are present or all absent.
        let (Some(client_id), Some(client_secret), Some(issuer_url)) =
            (self.client_id, self.client_secret, self.issuer_url)
        else {
            return None;
        };
        Some(trustify_auth::client::OpenIdTokenProviderConfig {
            client_id,
            client_secret,
            issuer_url,
            refresh_before: self.refresh_before,
            tls_insecure: self.tls_insecure,
            allow_http,
            scope: self.scope,
        })
    }
}

mod default {
    use bytesize::ByteSize;
    use trustify_common::model::BinaryByteSize;

    pub const fn sbom_upload_limit() -> BinaryByteSize {
        BinaryByteSize(ByteSize::gib(1))
    }

    pub const fn advisory_upload_limit() -> BinaryByteSize {
        BinaryByteSize(ByteSize::mib(128))
    }

    pub const fn dataset_entry_limit() -> BinaryByteSize {
        BinaryByteSize(ByteSize::gib(1))
    }

    pub const fn scan_limit() -> BinaryByteSize {
        BinaryByteSize(ByteSize::gib(1))
    }
}

#[derive(clap::Args, Debug, Clone, Default)]
#[command(next_help_heading = "UI")]
#[group(id = "ui")]
pub struct UiConfig {
    /// Issuer URL used by the UI
    #[arg(id = "ui-issuer-url", long, env = "UI_ISSUER_URL", default_value_t = ISSUER_URL.to_string()
    )]
    pub issuer_url: String,
    /// Client ID used by the UI
    #[arg(id = "ui-client-id", long, env = "UI_CLIENT_ID", default_value_t = FRONTEND_CLIENT_ID.to_string()
    )]
    pub client_id: String,
    /// Scopes to request
    #[arg(id = "ui-scope", long, env = "UI_SCOPE", default_value = "openid")]
    pub scope: String,
    /// Console logout endpoint override, including any fixed query parameters
    #[arg(id = "ui-end-session-url", long, env = "UI_END_SESSION_URL", value_parser = parse_ui_end_session_url)]
    pub end_session_url: Option<Url>,
    /// Console logout return URL parameter (defaults to post_logout_redirect_uri)
    #[arg(id = "ui-post-logout-redirect-name", long, env = "UI_POST_LOGOUT_REDIRECT_NAME", value_parser = NonEmptyStringValueParser::new())]
    pub post_logout_redirect_name: Option<String>,
    /// Whether to load user info
    #[arg(
        id = "ui-load-user",
        long,
        env = "UI_LOAD_USER",
        default_value_t = true
    )]
    pub load_user: bool,
}

const SERVICE_ID: &str = "trustify";

struct InitData {
    authenticator: Option<Arc<Authenticator>>,
    authorizer: Authorizer,
    db_rw: db::ReadWrite,
    db_ro: db::ReadOnly,
    cache: PaginationCache,
    storage: DispatchBackend,
    http: HttpServerConfig<Trustify>,
    tracing: Tracing,
    metrics: OtelMetrics,
    swagger_oidc: Option<Arc<SwaggerUiOidc>>,
    #[cfg(feature = "garage-door")]
    embedded_oidc: Option<embedded_oidc::EmbeddedOidc>,
    ui: UiConfig,
    frontend: FrontendInfo,
    config: ModuleConfig,
    analysis: AnalysisService,
    broadcaster: ChangeBroadcaster,
    read_only: bool,
    ei_config: Option<ExploitIntelligenceConfig>,
    capabilities: ActiveCapabilities,
    variants: Variants,
    validators: Vec<Arc<dyn Validator>>,
    format_filter: VariantFilter,
    importer_filter: VariantFilter,
    /// The settings of the in-process correlation worker, `None` when it is disabled.
    correlation: Option<WorkerConfig>,
}

/// Groups all module configurations.
#[derive(Clone, Default)]
pub(crate) struct ModuleConfig {
    fundamental: trustify_module_fundamental::endpoints::Config,
    ingestor: trustify_module_ingestor::endpoints::Config,
    ui: trustify_module_ui::endpoints::Config,
}

impl Run {
    pub async fn run(self) -> anyhow::Result<ExitCode> {
        // logging is only active once the infrastructure run method has been called
        Infrastructure::from(self.infra.clone())
            .run(
                SERVICE_ID,
                |context| async move { InitData::new(context, self).await },
                |context| async move { context.init_data.run().await },
            )
            .await?;

        Ok(ExitCode::SUCCESS)
    }
}

impl InitData {
    async fn new(context: InitContext, run: Run) -> anyhow::Result<Self> {
        // The devmode for the auth parts. This allows us to enable devmode for auth, but not
        // for other parts.
        #[allow(unused_mut)]
        let mut auth_devmode = run.devmode;

        #[cfg(feature = "garage-door")]
        let embedded_oidc = {
            // When running with the embedded OIDC server, re-use devmode. Running the embedded OIDC
            // without devmode doesn't make any sense. However, the pm-mode doesn't know about
            // devmode. Also, enabling devmode might trigger other logic.
            auth_devmode = auth_devmode || run.embedded_oidc;
            embedded_oidc::spawn(run.embedded_oidc, &run.http.bind_addr).await?
        };

        let allow_oidc_http = run.oidc_allow_http.unwrap_or(auth_devmode);
        let (authn, authz) = run.auth.split(auth_devmode)?.unzip();
        let authenticator: Option<Arc<Authenticator>> =
            Authenticator::from_config_with_http(authn, allow_oidc_http)
                .await?
                .map(Arc::new);
        let authorizer = Authorizer::new(authz);

        if authenticator.is_none() {
            log::warn!("Authentication is disabled");
        }

        let swagger_oidc = match authenticator.is_some() {
            true => SwaggerUiOidc::from_devmode_or_config_with_http(
                auth_devmode,
                run.swagger_ui_oidc,
                allow_oidc_http,
            )
            .await?
            .map(Arc::new),
            false => None,
        };

        let db = db::Database::new(&run.database).await?;

        let storage = run.storage.into_storage(run.devmode).await?;

        if run.devmode {
            let migrator = trustify_db::Migrator::new(storage.clone(), ());
            trustify_db::Database(&db).migrate(&migrator).await?;
        }

        let ro_config = run.database_ro.to_database_config(&run.database)?;
        let db_ro = db::ReadOnly::new(db::Database::new(&ro_config).await?);
        let db_rw = db::ReadWrite::new(db.clone());

        let cache = run.pagination.into_cache();

        if run.devmode || run.sample_data {
            sample_data(db.clone(), cache.clone()).await?;
        }

        context
            .health
            .readiness
            .register("database", spawn_db_check(db.clone())?)
            .await;

        let frontend = FrontendInfo {
            oidc: authenticator.is_some().then(|| FrontendOidcInfo {
                issuer_url: run.ui.issuer_url.clone(),
                client_id: run.ui.client_id.clone(),
                scope: run.ui.scope.clone(),
                end_session_url: run.ui.end_session_url.as_ref().map(ToString::to_string),
                post_logout_redirect_name: run.ui.post_logout_redirect_name.clone(),
            }),
        };
        let ui = run.ui;

        let http_client = reqwest::Client::builder()
            .user_agent(format!("trustify/{}", env!("CARGO_PKG_VERSION")))
            .build()?;

        let config = ModuleConfig {
            fundamental: trustify_module_fundamental::endpoints::Config {
                sbom_upload_limit: run.sbom_upload_limit.into(),
                advisory_upload_limit: run.advisory_upload_limit.into(),
                max_group_name_length: run.max_group_name_length,
                recommend_patterns: run.recommend_patterns,
                http_client,
                ..Default::default()
            },
            ingestor: trustify_module_ingestor::endpoints::Config {
                dataset_entry_limit: run.dataset_entry_limit.into(),
                upload_limit: run.sbom_upload_limit.into(),
            },
            ui: trustify_module_ui::endpoints::Config {
                scan_limit: run.scan_limit.into(),
            },
        };

        let ei_config = run
            .exploit_intelligence
            .into_config(allow_oidc_http)
            .await?;

        // Build the semantic validator set (ADR 00020). With no config file,
        // this is empty and ingestion behaves exactly as before.
        let validators = match &run.validators_config {
            Some(path) => {
                let raw = tokio::fs::read_to_string(path)
                    .await
                    .with_context(|| format!("reading validators config {}", path.display()))?;
                let config: ValidatorsConfig = serde_saphyr::from_str(&raw)
                    .with_context(|| format!("parsing validators config {}", path.display()))?;
                validation::build(&config)?
            }
            None => Vec::new(),
        };

        if validators.is_empty() {
            log::info!("Semantic validation disabled (no validators configured)");
        } else {
            log::info!("Semantic validators engaged ({}):", validators.len());
            for validator in &validators {
                log::info!("  - {validator:?}");
            }
        }

        let mut capabilities = ActiveCapabilities::default();
        if !run.disable_correlation {
            capabilities.insert(Capability::Correlation);
        }
        if ei_config.is_some() {
            capabilities.insert(Capability::ExploitIntelligence);
        }
        if !config.fundamental.recommend_patterns.is_empty() {
            capabilities.insert(Capability::Recommendations);
        }
        if run.validators_config.is_some() {
            capabilities.insert(Capability::SemanticValidation);
        }

        let format_filter = VariantFilter::new(
            "format",
            &trustify_module_ingestor::service::Format::concrete_variants(),
            &run.enable_format,
            &run.disable_format,
        );
        let importer_filter = VariantFilter::new(
            "importer",
            trustify_module_importer::model::ImporterConfiguration::VARIANTS,
            &run.enable_importer,
            &run.disable_importer,
        );

        let variants = Variants::from([
            (
                "formats".into(),
                format_filter
                    .as_sorted_vec(&trustify_module_ingestor::service::Format::concrete_variants()),
            ),
            (
                "importers".into(),
                importer_filter.as_sorted_vec(
                    trustify_module_importer::model::ImporterConfiguration::VARIANTS,
                ),
            ),
        ]);

        let broadcaster = ChangeBroadcaster::new(
            &db_rw,
            *run.notification.change_log_retention,
            *run.notification.change_log_poll_interval,
            *run.notification.change_log_cleanup_interval,
        )?;

        Ok(InitData {
            analysis: AnalysisService::new(run.analysis, db_ro.clone()),
            broadcaster,
            authenticator,
            authorizer,
            db_rw,
            db_ro,
            cache,
            config,
            http: run.http,
            tracing: run.infra.tracing,
            metrics: run.infra.metrics,
            swagger_oidc,
            storage,
            #[cfg(feature = "garage-door")]
            embedded_oidc,
            ui,
            frontend,
            read_only: run.read_only,
            ei_config,
            capabilities,
            variants,
            validators,
            format_filter,
            importer_filter,
            correlation: (!run.disable_correlation_worker).then(|| run.correlation.into()),
        })
    }

    #[allow(unused_mut)]
    async fn run(mut self) -> anyhow::Result<()> {
        let ui = EmbeddedUis::new(&self.ui, self.authenticator.is_some())?;

        let graph = Graph::new();
        let ei_service = ExploitIntelligenceService::new(self.ei_config.take())?;
        let (ei_worker_task, _ei_shutdown) =
            match build_ei_worker_task(&ei_service, &graph, &self, self.read_only) {
                Some((task, shutdown)) => (Some(task), Some(shutdown)),
                None => (None, None),
            };

        let correlation_worker_task = build_correlation_worker_task(&self);

        let http = {
            HttpServerBuilder::try_from(self.http)?
                .tracing(self.tracing)
                .metrics(self.metrics)
                .authorizer(self.authorizer)
                .swagger_ui_oidc(self.swagger_oidc.clone())
                .openapi_info(default_openapi_info())
                .configure(move |svc| {
                    configure(
                        svc,
                        Config {
                            config: self.config.clone(),
                            db_rw: self.db_rw.clone(),
                            db_ro: self.db_ro.clone(),
                            cache: self.cache.clone(),
                            storage: self.storage.clone(),
                            auth: self.authenticator.clone(),
                            analysis: self.analysis.clone(),
                            broadcaster: self.broadcaster.clone(),
                            read_only: self.read_only,
                            ei_service: ei_service.clone(),
                            graph: graph.clone(),
                            capabilities: self.capabilities.clone(),
                            variants: self.variants.clone(),
                            validators: self.validators.clone(),
                            format_filter: self.format_filter.clone(),
                            importer_filter: self.importer_filter.clone(),
                            frontend: self.frontend.clone(),
                        },
                    );
                })
                .post_configure(move |svc| ui.configure(svc))
        };
        let http = async { http.run().await }.boxed_local();

        #[allow(unused_mut)]
        let mut tasks = vec![http];

        tasks.extend(ei_worker_task);

        tasks.extend(correlation_worker_task);

        // track the embedded OIDC server task
        #[cfg(feature = "garage-door")]
        if let Some(embedded_oidc) = self.embedded_oidc.take() {
            tasks.push(
                async move {
                    let _ = embedded_oidc.0.await?;
                    Ok::<_, anyhow::Error>(())
                }
                .boxed_local(),
            );
        }

        let (result, _, _) = futures::future::select_all(tasks).await;

        log::info!("one of the server tasks returned, exiting: {result:?}");

        result
    }
}

type Task = futures::future::LocalBoxFuture<'static, anyhow::Result<()>>;

fn build_ei_worker_task(
    ei_service: &ExploitIntelligenceService,
    graph: &Graph,
    init: &InitData,
    read_only: bool,
) -> Option<(Task, oneshot::Sender<()>)> {
    let rt = ei_service.runtime()?;
    if read_only {
        return None;
    }
    let worker_poll_interval = rt.config.worker_poll_interval;
    let concurrency = rt.config.concurrency;
    let worker_service = ei_service.clone();
    let ingestor = trustify_module_ingestor::service::IngestorService::new(
        graph.clone(),
        init.storage.clone(),
        Some(init.analysis.clone()),
    );
    let db_rw = init.db_rw.clone();
    let (future, shutdown) = start_worker(
        worker_service,
        ingestor,
        db_rw,
        worker_poll_interval,
        concurrency,
    )
    .ok()?;
    Some((future.boxed_local(), shutdown))
}

fn build_correlation_worker_task(init: &InitData) -> Option<Task> {
    if init.read_only || !init.capabilities.contains(&Capability::Correlation) {
        return None;
    }
    let config = init.correlation.clone()?;
    Some(correlation_task(
        JobContext {
            db_rw: init.db_rw.clone(),
            db_ro: init.db_ro.clone(),
            broadcaster: init.broadcaster.clone(),
        },
        config,
    ))
}

pub fn default_openapi_info() -> Info {
    let mut info = Info::new("Trustify", env!("CARGO_PKG_VERSION"));
    info.description = Some("Software Supply-Chain Security API".into());
    info.license = {
        let mut license = License::new("Apache License, Version 2.0");
        license.identifier = Some("Apache-2.0".into());
        Some(license)
    };
    info
}

pub(crate) struct Config {
    pub(crate) config: ModuleConfig,
    pub(crate) db_rw: db::ReadWrite,
    pub(crate) db_ro: db::ReadOnly,
    pub(crate) cache: PaginationCache,
    pub(crate) storage: DispatchBackend,
    pub(crate) analysis: AnalysisService,
    pub(crate) broadcaster: ChangeBroadcaster,
    pub(crate) auth: Option<Arc<Authenticator>>,
    pub(crate) read_only: bool,
    pub(crate) ei_service: ExploitIntelligenceService,
    pub(crate) graph: Graph,
    pub(crate) capabilities: ActiveCapabilities,
    pub(crate) variants: Variants,
    pub(crate) validators: Vec<Arc<dyn Validator>>,
    pub(crate) format_filter: VariantFilter,
    pub(crate) importer_filter: VariantFilter,
    pub(crate) frontend: FrontendInfo,
}

pub(crate) fn configure(svc: &mut utoipa_actix_web::service_config::ServiceConfig, config: Config) {
    let Config {
        config:
            ModuleConfig {
                ingestor,
                fundamental,
                ui,
            },
        db_rw,
        db_ro,
        cache,
        storage,
        auth,
        analysis,
        broadcaster,
        read_only,
        ei_service,
        graph,
        capabilities,
        variants,
        validators,
        format_filter,
        importer_filter,
        frontend,
    } = config;

    let limit = ByteSize::gb(1).as_u64() as usize;

    svc.app_data(web::Data::new(ReadOnlyState(read_only)));
    svc.app_data(web::Data::new(capabilities));
    svc.app_data(web::Data::new(variants));
    svc.app_data(web::PayloadConfig::default().limit(limit));
    svc.app_data(graph.clone());

    // Notification endpoint lives outside the `/api` scope because it uses
    // QueryTokenInjector middleware — browsers' WebSocket API does not support
    // custom headers, so the auth token is passed via query string instead.
    svc.configure(|svc| {
        endpoints::configure(svc, auth.clone(), read_only, frontend);
        trustify_module_notification::endpoints::configure(svc, broadcaster, auth.clone());
    });

    svc.service(
        utoipa_actix_web::scope("/api")
            .map(|scope| scope.wrap(new_auth(auth)))
            .configure(|svc| {
                trustify_module_importer::endpoints::configure(
                    svc,
                    db_rw.clone(),
                    cache.clone(),
                    importer_filter,
                );
                trustify_module_ingestor::endpoints::configure(
                    svc,
                    ingestor,
                    db_rw.clone(),
                    storage.clone(),
                    Some(analysis.clone()),
                    validators.clone(),
                    format_filter.clone(),
                );
                trustify_module_fundamental::endpoints::configure(
                    svc,
                    fundamental,
                    db_rw.clone(),
                    db_ro.clone(),
                    storage,
                    analysis.clone(),
                    cache.clone(),
                    graph,
                    validators,
                    format_filter,
                );
                trustify_module_exploit_intelligence::endpoints::configure(
                    svc,
                    db_rw.clone(),
                    db_ro.clone(),
                    ei_service.clone(),
                );
                trustify_module_analysis::endpoints::configure(svc, db_ro.clone(), analysis);
                trustify_module_correlation::endpoints::configure(
                    svc,
                    db_ro.clone(),
                    db_rw.clone(),
                    cache,
                );
                trustify_module_user::endpoints::configure(svc);
                trustify_module_ui::endpoints::configure(svc, ui)
            }),
    );
}

#[cfg(test)]
mod test {
    use super::*;
    use actix_web::{
        App,
        http::{Method, StatusCode, header},
        test::{TestRequest, call_and_read_body, call_service},
    };
    use clap::{Args, Command, FromArgMatches};
    use rstest::rstest;
    use std::{str::from_utf8, time::Duration};
    use test_context::test_context;
    use test_log::test;
    use trustify_common::db::change::ChangeBroadcaster;
    use trustify_infrastructure::app::http::ApplyOpenApi;
    use trustify_test_context::{TrustifyContext, app::TestApp, call, call::CallService};
    use utoipa_actix_web::AppExt;

    #[test_context(TrustifyContext)]
    #[rstest]
    #[case::enabled_writable(false, false, false)]
    #[case::enabled_read_only(false, true, false)]
    #[case::disabled_writable(true, false, false)]
    #[case::disabled_read_only(true, true, false)]
    #[case::external_worker(false, false, true)]
    #[test_log::test(tokio::test)]
    async fn correlation_initialization(
        ctx: &TrustifyContext,
        #[case] disable_correlation: bool,
        #[case] read_only: bool,
        #[case] disable_worker: bool,
    ) -> anyhow::Result<()> {
        let context = InitContext::default();
        let port = ctx.port.to_string();
        let mut args = vec!["cmd", "--db-name", "test", "--db-port", &port];
        if disable_correlation {
            args.push("--disable-correlation");
        }
        if read_only {
            args.push("--read-only");
        }
        if disable_worker {
            args.push("--disable-correlation-worker");
        }
        let run =
            Run::from_arg_matches(&Run::augment_args(Command::new("cmd")).get_matches_from(args))?;
        let init = InitData::new(context, run).await?;
        assert_eq!(
            init.capabilities.contains(&Capability::Correlation),
            !disable_correlation
        );
        assert_eq!(
            build_correlation_worker_task(&init).is_some(),
            !disable_correlation && !read_only && !disable_worker
        );
        Ok(())
    }

    #[test_context(TrustifyContext, skip_teardown)]
    #[test(actix_web::test)]
    async fn routing(ctx: TrustifyContext) -> Result<(), anyhow::Error> {
        let ui = EmbeddedUis::new(&UiConfig::default(), false)?;
        let db_rw = db::ReadWrite::new(ctx.db.clone());
        let analysis =
            AnalysisService::new(AnalysisConfig::default(), db::ReadOnly::new(ctx.db.clone()));
        let broadcaster = ChangeBroadcaster::new(
            &db_rw,
            Duration::from_secs(86400),
            Duration::from_secs(30),
            Duration::from_secs(300),
        )?;
        let app = actix_web::test::init_service(
            App::new()
                .into_utoipa_app()
                .add_test_authorizer()
                .configure(|svc| {
                    configure(
                        svc,
                        Config {
                            config: ModuleConfig::default(),
                            db_rw,
                            db_ro: db::ReadOnly::new(ctx.db.clone()),
                            cache: PaginationCache::for_test(),
                            storage: ctx.storage.clone().into(),
                            auth: None,
                            analysis,
                            broadcaster,
                            read_only: false,
                            ei_service: ExploitIntelligenceService::new(None)
                                .expect("disabled EI service"),
                            graph: Graph::new(),
                            capabilities: ActiveCapabilities::default(),
                            variants: Variants::default(),
                            validators: Vec::new(),
                            format_filter: VariantFilter::default(),
                            importer_filter: VariantFilter::default(),
                            frontend: FrontendInfo { oidc: None },
                        },
                    );
                })
                .apply_openapi(None, None)
                .configure(|svc| ui.configure(svc)),
        )
        .await;

        // main UI

        let req = TestRequest::get().uri("/").to_request();
        let response = call_service(&app, req).await;
        if cfg!(any(feature = "trustify-ui", feature = "ui-console")) {
            assert_eq!(response.status(), StatusCode::OK);
        } else {
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        // redirect

        let req = TestRequest::get().uri("/anything/at/all").to_request();
        let response = call_service(&app, req).await;
        if cfg!(any(feature = "trustify-ui", feature = "ui-console")) {
            assert_eq!(response.status(), StatusCode::OK);
        } else {
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        // openapi redirects to swagger-ui

        let req = TestRequest::get().uri("/openapi/").to_request();
        let resp = call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = resp.headers().get(header::LOCATION);
        assert!(loc.is_some_and(|x| x.eq("/swagger-ui/")));

        // swagger ui

        let req = TestRequest::get().uri("/swagger-ui").to_request();
        let resp = call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let loc = resp.headers().get(header::LOCATION);
        assert!(loc.is_some_and(|x| x.eq("/swagger-ui/")));

        let req = TestRequest::get().uri("/swagger-ui/").to_request();
        let body = call_and_read_body(&app, req).await;
        let text = from_utf8(&body)?;
        assert!(text.contains("<title>Swagger UI</title>"));

        // API

        let req = TestRequest::get().uri("/api").to_request();
        let resp = call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let req = TestRequest::get().uri("/api/v3/advisory").to_request();
        let body = call_and_read_body(&app, req).await;
        let text = from_utf8(&body)?;
        assert!(text.contains("items"));

        Ok(())
    }

    /// Creates a fully configured test app with all server endpoints and standard middleware.
    async fn caller(ctx: &TrustifyContext, read_only: bool) -> impl CallService {
        let db_rw = db::ReadWrite::new(ctx.db.clone());
        let analysis =
            AnalysisService::new(AnalysisConfig::default(), db::ReadOnly::new(ctx.db.clone()));
        let ei_service = ExploitIntelligenceService::new(None).expect("disabled EI service");
        let graph = Graph::new();
        let broadcaster = ChangeBroadcaster::new(
            &db_rw,
            Duration::from_secs(86400),
            Duration::from_secs(30),
            Duration::from_secs(300),
        )
        .expect("failed to create change broadcaster");
        call::caller_app(move |svc| {
            configure(
                svc,
                Config {
                    config: ModuleConfig::default(),
                    db_rw,
                    db_ro: db::ReadOnly::new(ctx.db.clone()),
                    storage: ctx.storage.clone().into(),
                    cache: PaginationCache::for_test(),
                    auth: None,
                    analysis,
                    broadcaster,
                    read_only,
                    ei_service,
                    graph,
                    capabilities: ActiveCapabilities::default(),
                    variants: Variants::default(),
                    validators: Vec::new(),
                    format_filter: VariantFilter::default(),
                    importer_filter: VariantFilter::default(),
                    frontend: FrontendInfo { oidc: None },
                },
            );
        })
        .await
        .expect("failed to build test app")
    }

    #[test_context(TrustifyContext)]
    #[rstest]
    // read-only mode still allows GET
    #[case::ro_get(true, Method::GET, "/api/v3/advisory", StatusCode::OK)]
    // read-only mode rejects POST
    #[case::ro_post(
        true,
        Method::POST,
        "/api/v3/advisory",
        StatusCode::SERVICE_UNAVAILABLE
    )]
    // read-only mode rejects PUT
    #[case::ro_put(
        true,
        Method::PUT,
        "/api/v3/importer/foo",
        StatusCode::SERVICE_UNAVAILABLE
    )]
    // read-only mode rejects PATCH
    #[case::ro_patch(
        true,
        Method::PATCH,
        "/api/v3/importer/foo",
        StatusCode::SERVICE_UNAVAILABLE
    )]
    // read-only mode rejects DELETE
    #[case::ro_delete(
        true,
        Method::DELETE,
        "/api/v3/importer/foo",
        StatusCode::SERVICE_UNAVAILABLE
    )]
    // normal mode allows GET
    #[case::rw_get(false, Method::GET, "/api/v3/advisory", StatusCode::OK)]
    // normal mode lets POST through to handler
    #[case::rw_post(false, Method::POST, "/api/v3/advisory", StatusCode::BAD_REQUEST)]
    // normal mode lets PUT through to the JSON extractor
    #[case::rw_put(
        false,
        Method::PUT,
        "/api/v3/importer/foo",
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    )]
    // normal mode lets PATCH through to handler
    #[case::rw_patch(false, Method::PATCH, "/api/v3/importer/foo", StatusCode::NOT_FOUND)]
    // normal mode lets DELETE through to handler
    #[case::rw_delete(false, Method::DELETE, "/api/v3/importer/foo", StatusCode::NO_CONTENT)]
    #[test_log::test(actix_web::test)]
    async fn read_only_guards_mutations(
        ctx: &TrustifyContext,
        #[case] read_only: bool,
        #[case] method: Method,
        #[case] uri: &str,
        #[case] expected: StatusCode,
    ) -> Result<(), anyhow::Error> {
        let app = caller(ctx, read_only).await;
        let mut req = TestRequest::default().method(method.clone()).uri(uri);
        if method == Method::PATCH {
            req = req
                .insert_header(("content-type", "application/merge-patch+json"))
                .set_payload("{}");
        }
        let resp = app.call_service(req.to_request()).await;
        assert_eq!(resp.status(), expected);
        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[rstest]
    #[case::read_only(true)]
    #[case::read_write(false)]
    #[test_log::test(tokio::test)]
    async fn well_known_read_only_field(
        ctx: &TrustifyContext,
        #[case] read_only: bool,
    ) -> Result<(), anyhow::Error> {
        let app = caller(ctx, read_only).await;

        let req = TestRequest::get().uri("/.well-known/trustify").to_request();
        let resp: serde_json::Value = app.call_and_read_body_json(req).await;
        assert_eq!(resp["readOnly"], serde_json::json!(read_only));

        Ok(())
    }

    // -- EI config conversion tests --

    fn ei_args_disabled() -> ExploitIntelligenceArgs {
        ExploitIntelligenceArgs {
            exploit_intelligence_url: None,
            exploit_intelligence_ui_url: None,
            exploit_intelligence_max_retries: 3,
            exploit_intelligence_worker_poll_interval: "5s".parse().unwrap(),
            exploit_intelligence_concurrency: 1,
            exploit_intelligence_auth_token: None,
            oidc: EiOidcArguments {
                client_id: None,
                client_secret: None,
                issuer_url: None,
                refresh_before: "30s".parse().unwrap(),
                tls_insecure: false,
                scope: None,
            },
        }
    }

    #[test(tokio::test)]
    async fn ei_into_config_returns_none_when_disabled() {
        let result = ei_args_disabled().into_config(false).await.unwrap();
        assert!(result.is_none());
    }

    #[test(tokio::test)]
    async fn ei_into_config_returns_config_when_url_set() {
        let mut args = ei_args_disabled();
        args.exploit_intelligence_url = Some("http://ei.example.com".into());
        args.exploit_intelligence_ui_url = Some("http://ei-ui.example.com".into());

        let config = args
            .into_config(false)
            .await
            .unwrap()
            .expect("config should be Some");
        assert_eq!(config.url, "http://ei.example.com");
        assert_eq!(config.ui_url.as_deref(), Some("http://ei-ui.example.com"));
        assert_eq!(config.max_retries, 3);
        assert!(config.token_provider.is_none());
    }

    #[test(tokio::test)]
    async fn ei_into_config_with_static_token() {
        let mut args = ei_args_disabled();
        args.exploit_intelligence_url = Some("http://ei.example.com".into());
        args.exploit_intelligence_auth_token = Some("my-token".into());

        let config = args
            .into_config(false)
            .await
            .unwrap()
            .expect("config should be Some");
        assert!(config.token_provider.is_some());
    }

    #[test]
    fn oidc_into_config_returns_none_when_empty() {
        let args = EiOidcArguments {
            client_id: None,
            client_secret: None,
            issuer_url: None,
            refresh_before: "30s".parse().unwrap(),
            tls_insecure: false,
            scope: None,
        };
        assert!(args.into_config(false).is_none());
    }

    #[test]
    fn oidc_into_config_returns_config_when_all_set() {
        let args = EiOidcArguments {
            client_id: Some("client".into()),
            client_secret: Some("secret".into()),
            issuer_url: Some("https://idp.example.com".into()),
            refresh_before: "60s".parse().unwrap(),
            tls_insecure: true,
            scope: None,
        };
        let config = args.into_config(false).expect("config should be Some");
        assert_eq!(config.client_id, "client");
        assert_eq!(config.client_secret, "secret");
        assert_eq!(config.issuer_url, "https://idp.example.com");
        assert!(config.tls_insecure);
        assert!(config.scope.is_none());
    }

    #[test]
    fn oidc_into_config_propagates_scope() {
        let args = EiOidcArguments {
            client_id: Some("client".into()),
            client_secret: Some("secret".into()),
            issuer_url: Some("https://idp.example.com".into()),
            refresh_before: "60s".parse().unwrap(),
            tls_insecure: false,
            scope: Some("my-api/read my-api/write".into()),
        };
        let config = args.into_config(false).expect("config should be Some");
        assert_eq!(config.scope.as_deref(), Some("my-api/read my-api/write"));
    }

    #[test_context(TrustifyContext)]
    #[test(tokio::test)]
    async fn build_ei_worker_task_variants(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let init = InitData {
            http: HttpServerConfig::default(),
            tracing: Tracing::Disabled,
            metrics: OtelMetrics::Disabled,
            authorizer: Authorizer::new(None),
            authenticator: None,
            swagger_oidc: None,
            config: ModuleConfig::default(),
            db_rw: db::ReadWrite::new(ctx.db.clone()),
            db_ro: db::ReadOnly::new(ctx.db.clone()),
            cache: PaginationCache::for_test(),
            storage: ctx.storage.clone().into(),
            analysis: AnalysisService::new(
                AnalysisConfig::default(),
                db::ReadOnly::new(ctx.db.clone()),
            ),
            read_only: false,
            ei_config: None,
            capabilities: ActiveCapabilities::default(),
            variants: Variants::default(),
            broadcaster: ChangeBroadcaster::new(
                &db::ReadWrite::new(ctx.db.clone()),
                Duration::from_secs(86400),
                Duration::from_secs(30),
                Duration::from_secs(300),
            )
            .expect("failed to create change broadcaster"),
            #[cfg(feature = "garage-door")]
            embedded_oidc: None,
            ui: Default::default(),
            frontend: FrontendInfo { oidc: None },
            validators: Vec::new(),
            format_filter: VariantFilter::default(),
            importer_filter: VariantFilter::default(),
            correlation: Some(WorkerConfig::default()),
        };
        let graph = Graph::new();

        let disabled = ExploitIntelligenceService::new(None)?;
        assert!(build_ei_worker_task(&disabled, &graph, &init, false).is_none());

        let enabled = ExploitIntelligenceService::new(Some(ExploitIntelligenceConfig {
            url: "http://localhost:9999".into(),
            ui_url: None,
            max_retries: 3,
            worker_poll_interval: std::time::Duration::from_secs(5),
            concurrency: 1,
            token_provider: None,
        }))?;
        assert!(build_ei_worker_task(&enabled, &graph, &init, true).is_none());
        assert!(build_ei_worker_task(&enabled, &graph, &init, false).is_some());

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(tokio::test)]
    async fn well_known_exploit_intelligence_enabled(
        ctx: &TrustifyContext,
    ) -> Result<(), anyhow::Error> {
        let analysis =
            AnalysisService::new(AnalysisConfig::default(), db::ReadOnly::new(ctx.db.clone()));
        let ei_service = ExploitIntelligenceService::new(Some(ExploitIntelligenceConfig {
            url: "http://localhost:9999".into(),
            ui_url: None,
            max_retries: 3,
            worker_poll_interval: std::time::Duration::from_secs(5),
            concurrency: 1,
            token_provider: None,
        }))
        .expect("enabled EI service");
        let graph = Graph::new();
        let broadcaster = ChangeBroadcaster::new(
            &db::ReadWrite::new(ctx.db.clone()),
            Duration::from_secs(86400),
            Duration::from_secs(30),
            Duration::from_secs(300),
        )
        .expect("failed to create change broadcaster");
        let app = call::caller_app(move |svc| {
            configure(
                svc,
                Config {
                    config: ModuleConfig::default(),
                    db_rw: db::ReadWrite::new(ctx.db.clone()),
                    db_ro: db::ReadOnly::new(ctx.db.clone()),
                    storage: ctx.storage.clone().into(),
                    cache: PaginationCache::for_test(),
                    auth: None,
                    analysis,
                    read_only: false,
                    ei_service,
                    graph,
                    broadcaster,
                    capabilities: [Capability::ExploitIntelligence].into_iter().collect(),
                    variants: Variants::default(),
                    validators: Vec::new(),
                    format_filter: VariantFilter::default(),
                    importer_filter: VariantFilter::default(),
                    frontend: FrontendInfo { oidc: None },
                },
            );
        })
        .await
        .expect("failed to build test app");

        let req = TestRequest::get().uri("/.well-known/trustify").to_request();
        let resp: serde_json::Value = app.call_and_read_body_json(req).await;
        assert_eq!(resp["exploitIntelligence"], serde_json::json!(true));
        assert!(
            resp["capabilities"]
                .as_array()
                .expect("capabilities should be array")
                .iter()
                .any(|v| v == "exploitIntelligence")
        );

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(tokio::test)]
    async fn analyze_returns_422_when_ei_disabled(
        ctx: &TrustifyContext,
    ) -> Result<(), anyhow::Error> {
        let app = caller(ctx, false).await;

        let req = TestRequest::post()
            .uri("/api/v3/exploit-intelligence/analyze")
            .set_json(serde_json::json!({
                "sbom_id": "00000000-0000-0000-0000-000000000000",
                "vulnerability_id": "CVE-2024-0001"
            }))
            .to_request();

        let resp = app.call_service(req).await;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        Ok(())
    }
}
