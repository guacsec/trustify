pub mod context;
pub(crate) mod progress;

use crate::{
    model::{Importer, State, auth::CredentialConfig},
    runner::{
        ImportRunner,
        common::heartbeat::Heart,
        report::{Report, ScannerError},
    },
    server::context::ServiceRunContext,
    service::{Error, ImporterService},
};
use opentelemetry::global;
use std::{path::PathBuf, time::Duration};
use tokio::{task::LocalSet, time::MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::instrument;
use trustify_common::{
    capability::VariantFilter,
    db::{ReadWrite, pagination_cache::PaginationCache},
};
use trustify_module_analysis::service::AnalysisService;
use trustify_module_storage::service::dispatch::DispatchBackend;

/// Run the importer loop.
///
/// When `read_only` is true, the loop stays alive but no imports are started.
#[allow(clippy::too_many_arguments)]
pub async fn importer(
    db: ReadWrite,
    cache: PaginationCache,
    storage: DispatchBackend,
    working_dir: Option<PathBuf>,
    analysis: Option<AnalysisService>,
    concurrency: usize,
    read_only: bool,
    credential_config: CredentialConfig,
    importer_filter: VariantFilter,
) -> anyhow::Result<()> {
    Server {
        db,
        cache,
        storage,
        working_dir,
        analysis,
        concurrency,
        read_only,
        credential_config,
        importer_filter,
    }
    .run()
    .await
}

#[derive(Clone, Debug)]
pub struct RunOutput {
    pub report: Report,
    pub continuation: Option<serde_json::Value>,
}

impl From<Report> for RunOutput {
    fn from(report: Report) -> Self {
        Self {
            report,
            continuation: None,
        }
    }
}

/// Single node, single process importer processor.
struct Server {
    db: ReadWrite,
    cache: PaginationCache,
    storage: DispatchBackend,
    working_dir: Option<PathBuf>,
    analysis: Option<AnalysisService>,
    concurrency: usize,
    read_only: bool,
    credential_config: CredentialConfig,
    importer_filter: VariantFilter,
}

impl Server {
    #[instrument(skip_all, err(level=tracing::Level::INFO))]
    async fn run(self) -> anyhow::Result<()> {
        // The Heart struct spawns locally because the import fn isn't
        // Send, so we need a LocalSet
        LocalSet::new().run_until(self.run_local()).await
    }

    /// Record an error on enabled importers whose type is disabled, as they will never run.
    ///
    /// The warning is only logged when the error is newly recorded, not on every startup.
    async fn mark_variant_disabled(&self, service: &ImporterService) {
        let importers = match service.list().await {
            Ok(importers) => importers,
            Err(err) => {
                tracing::warn!("Failed to check importers for disabled variants: {err}");
                return;
            }
        };

        for importer in importers {
            if importer.data.configuration.disabled {
                continue;
            }
            let Err(err) = self
                .importer_filter
                .try_enabled((&importer.data.configuration).into())
            else {
                continue;
            };

            match service.mark_variant_disabled(&importer.name, &err).await {
                Ok(true) => {
                    tracing::warn!(importer = importer.name, "{err}; importer will not run")
                }
                Ok(false) => {}
                Err(err) => tracing::warn!(
                    importer = importer.name,
                    "Failed to record disabled variant: {err}"
                ),
            }
        }
    }

    async fn run_local(self) -> anyhow::Result<()> {
        let meter = global::meter("importer::Server");
        let running_importers = meter.u64_gauge("running_importers").build();

        let service = ImporterService::new(
            self.db.clone(),
            self.cache.clone(),
            self.importer_filter.clone(),
        );
        let runner = ImportRunner {
            db: self.db.clone(),
            storage: self.storage.clone(),
            working_dir: self.working_dir.clone(),
            analysis: self.analysis.clone(),
            credential_config: self.credential_config.clone(),
        };
        if !self.read_only {
            self.mark_variant_disabled(&service).await;
        }

        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // Maintain a list of currently running jobs
        let mut runs: Vec<Heart> = Vec::new();

        loop {
            interval.tick().await;

            // Remove jobs that are finished; they're heartless ;)
            runs.retain(|heart| heart.is_beating());
            let count = runs.len();

            // Update metrics
            running_importers.record(count as _, &[]);

            let importers = service.list().await?;

            // Update any importers that we assume have crashed
            reap(&importers, &service).await?;

            // In read-only mode the loop stays alive for health probes but no imports are started
            if self.read_only {
                continue;
            }

            // Asynchronously fire off new jobs subject to max concurrency
            runs.extend(
                importers
                    .into_iter()
                    .filter(|i| {
                        self.importer_filter
                            .try_enabled((&i.data.configuration).into())
                            .is_ok()
                    })
                    .filter(|i| i.is_enabled() && i.is_due() && !i.is_running())
                    .take(self.concurrency - count)
                    .map(|importer| {
                        let token = CancellationToken::new();
                        let run = import(
                            runner.clone(),
                            importer.name.clone(),
                            service.clone(),
                            token.clone(),
                        );
                        Heart::new(importer, runner.db.clone(), run, token)
                    }),
            );
        }
    }
}

async fn import(
    runner: ImportRunner,
    name: String,
    service: ImporterService,
    cancel: CancellationToken,
) -> Result<(), Error> {
    let importer = service.update_start(&name).await?;
    let started = importer.data.last_change;
    tracing::debug!("  {}: {:?}", importer.name, importer.data.configuration);

    tracing::info!("Starting run: {}", importer.name);

    let context = ServiceRunContext::new(service.clone(), importer.name.clone(), cancel);

    let (last_error, report, continuation) = match runner
        .run_once(
            context,
            importer.data.configuration,
            importer.data.last_success,
            importer.data.continuation,
        )
        .await
    {
        Ok(RunOutput {
            report,
            continuation,
        }) => (None, Some(report), continuation),
        Err(ScannerError::Normal { err, output }) => {
            let RunOutput {
                report,
                continuation,
            } = *output;
            (Some(err.to_string()), Some(report), continuation)
        }
        Err(ScannerError::Critical(err)) => (Some(err.to_string()), None, None),
    };

    tracing::info!("Import run complete: {last_error:?}");

    service
        .update_finish(
            &importer.name,
            started,
            last_error,
            continuation,
            report.and_then(|report| serde_json::to_value(report).ok()),
        )
        .await?;

    Ok(())
}

async fn reap(importers: &[Importer], service: &ImporterService) -> anyhow::Result<()> {
    for importer in importers
        .iter()
        .filter(|i| i.data.state == State::Running && !i.is_running())
    {
        if service.reap_stale_run(importer).await? {
            tracing::info!(
                "Reaped stale importer job: {} (since: {})",
                importer.name,
                importer.data.last_change
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, prelude::Decimal, sea_query::Expr};
    use serde_json::json;
    use test_context::test_context;
    use time::OffsetDateTime;
    use trustify_entity::importer;
    use trustify_test_context::TrustifyContext;
    use uuid::Uuid;

    #[test_context(TrustifyContext)]
    #[test_log::test(tokio::test)]
    async fn reap_preserves_checkpoint_and_makes_importer_due(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        let service = ImporterService::new(
            ReadWrite::new(ctx.db.clone()),
            PaginationCache::for_test(),
            VariantFilter::default(),
        );
        let name = format!("reap-{}", Uuid::new_v4());
        let config = serde_json::from_value(json!({
            "trustify": { "source": "https://example.com", "type": "sbom", "period": "1h" }
        }))?;
        service.create(name.clone(), config).await?;
        let first = service.update_start(&name).await?;
        let checkpoint = json!({ "cursor": 1 });
        service
            .update_finish(
                &name,
                first.data.last_change,
                None,
                Some(checkpoint.clone()),
                None,
            )
            .await?;

        let running = service.update_start(&name).await?;
        let reaped_start = running.data.last_change;
        assert!(!running.is_due());
        service.update_progress(&name, None, 1, 2).await?;
        let set_heartbeat = |timestamp: OffsetDateTime| {
            importer::Entity::update_many()
                .filter(importer::Column::Name.eq(name.as_str()))
                .col_expr(
                    importer::Column::Heartbeat,
                    Expr::value(Decimal::from_i128_with_scale(
                        timestamp.unix_timestamp_nanos(),
                        0,
                    )),
                )
        };
        set_heartbeat(OffsetDateTime::now_utc())
            .exec(&ctx.db)
            .await?;
        reap(&[running], &service).await?;
        let fresh = service.read(&name).await?.unwrap().value;
        assert_eq!(fresh.data.state, State::Running);

        set_heartbeat(OffsetDateTime::now_utc() - 3 * Heart::RATE)
            .exec(&ctx.db)
            .await?;
        let stale = service.read(&name).await?.unwrap().value;
        reap(&[stale], &service).await?;
        let reaped = service.read(&name).await?.unwrap().value;
        assert_eq!(reaped.data.state, State::Waiting);
        assert!(reaped.is_due());
        assert_eq!(reaped.data.continuation, checkpoint);
        assert_eq!(reaped.data.last_success, first.data.last_run);
        assert_eq!(reaped.data.last_error.as_deref(), Some("Import aborted"));
        assert_eq!(reaped.data.progress, Default::default());

        let next = service.update_start(&name).await?;
        assert_eq!(next.data.continuation, checkpoint);
        service
            .update_finish(
                &name,
                reaped_start,
                None,
                Some(json!({ "cursor": 2 })),
                None,
            )
            .await?;
        let current = service.read(&name).await?.unwrap().value;
        assert_eq!(current.data.state, State::Running);
        assert_eq!(current.data.continuation, checkpoint);
        Ok(())
    }
}
