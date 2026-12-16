use crate::profile::spawn_db_check;
use bytesize::ByteSize;
use futures::{FutureExt, future::LocalBoxFuture};
use std::{num::NonZeroUsize, process::ExitCode};
use trustify_common::{
    config::{Database, DatabaseReadOnly, parse_concurrency},
    db::{self, change::ChangeBroadcaster},
};
use trustify_infrastructure::{Infrastructure, InfrastructureConfig, InitContext};
use trustify_module_correlation::{
    extractor::worker::run_extraction_workers,
    service::tuning::{
        AdvisoryMatchConfig, AdvisoryWriteConfig, DEFAULT_MATCH_BATCH, WorkerConfig, parse_work_mem,
    },
};
use trustify_module_notification::config::NotificationConfig;

/// Settings of the correlation worker, shared by the API server and the worker.
#[derive(clap::Args, Debug, Clone)]
pub struct CorrelationWorkerArgs {
    /// The `work_mem` of the correlation worker's transactions (e.g. `256MiB`).
    ///
    /// When unset (the default), the database's setting applies.
    #[arg(long, env = "TRUSTD_CORRELATION_WORK_MEM", value_parser = parse_work_mem)]
    pub correlation_work_mem: Option<ByteSize>,

    /// The number of correlation workers of this instance, `0` for one per available CPU.
    ///
    /// Workers of all instances process different advisories, SBOMs and verdicts in parallel.
    #[arg(long, env = "TRUSTD_CORRELATION_WORKERS", default_value = "1", value_parser = parse_concurrency)]
    pub correlation_workers: NonZeroUsize,

    /// The number of advisory or SBOM matches held before writing evidence.
    ///
    /// A single node can exceed this target.
    #[arg(
        long,
        env = "TRUSTD_CORRELATION_MATCH_BATCH",
        default_value_t = DEFAULT_MATCH_BATCH,
        value_parser = parse_match_batch
    )]
    pub correlation_match_batch: usize,

    #[command(flatten)]
    advisory_matching: AdvisoryMatchingArgs,

    #[command(flatten)]
    advisory_writing: AdvisoryWritingArgs,
}

/// Resource settings for matching an advisory.
#[derive(clap::Args, Debug, Clone)]
struct AdvisoryMatchingArgs {
    /// Rows fetched per advisory cursor page.
    #[arg(long = "correlation-advisory-fetch-rows", env = "TRUSTD_CORRELATION_ADVISORY_FETCH_ROWS", default_value = "1000", value_parser = parse_advisory_fetch_rows)]
    fetch_rows: NonZeroUsize,

    /// Budget for cached version matches per advisory. Zero disables the cache.
    #[arg(long = "correlation-advisory-version-cache", env = "TRUSTD_CORRELATION_ADVISORY_VERSION_CACHE", default_value = "12MiB", value_parser = parse_advisory_bytes)]
    version_cache: usize,

    /// Budget for cached claims per advisory. Zero disables the cache.
    #[arg(long = "correlation-advisory-claim-cache", env = "TRUSTD_CORRELATION_ADVISORY_CLAIM_CACHE", default_value = "4MiB", value_parser = parse_advisory_bytes)]
    claim_cache: usize,

    /// Estimated per-node budget before resolving matches one vulnerability at a time.
    #[arg(long = "correlation-advisory-node-budget", env = "TRUSTD_CORRELATION_ADVISORY_NODE_BUDGET", default_value = "24MiB", value_parser = parse_advisory_nonzero_bytes)]
    node_budget: NonZeroUsize,

    /// Budget for the in-memory claim spool index. Zero uses the disk index.
    #[arg(long = "correlation-advisory-claim-spool-index", env = "TRUSTD_CORRELATION_ADVISORY_CLAIM_SPOOL_INDEX", default_value = "6MiB", value_parser = parse_advisory_bytes)]
    claim_spool_index: usize,

    /// Budget for the in-memory range spool index. Zero uses the disk index.
    #[arg(long = "correlation-advisory-range-spool-index", env = "TRUSTD_CORRELATION_ADVISORY_RANGE_SPOOL_INDEX", default_value = "1MiB", value_parser = parse_advisory_bytes)]
    range_spool_index: usize,

    /// Budget for the in-memory package spool index. Zero uses the disk index.
    #[arg(long = "correlation-advisory-package-spool-index", env = "TRUSTD_CORRELATION_ADVISORY_PACKAGE_SPOOL_INDEX", default_value = "1MiB", value_parser = parse_advisory_bytes)]
    package_spool_index: usize,
}

/// Resource settings for writing advisory evidence.
#[derive(clap::Args, Debug, Clone)]
struct AdvisoryWritingArgs {
    /// Estimated buffered evidence before flushing an advisory write batch.
    #[arg(long = "correlation-advisory-write-batch", env = "TRUSTD_CORRELATION_ADVISORY_WRITE_BATCH", default_value = "16MiB", value_parser = parse_advisory_nonzero_bytes)]
    batch_bytes: NonZeroUsize,

    /// Let different advisories write the same SBOM concurrently.
    #[arg(
        long = "correlation-advisory-pair-locks",
        env = "TRUSTD_CORRELATION_ADVISORY_PAIR_LOCKS"
    )]
    pair_locks: bool,
}

fn parse_advisory_bytes(value: &str) -> Result<usize, String> {
    let bytes = value.parse::<ByteSize>()?.as_u64();
    if bytes > isize::MAX as u64 {
        return Err("byte budget exceeds the addressable allocation size".into());
    }
    Ok(bytes as usize)
}

fn parse_advisory_nonzero_bytes(value: &str) -> Result<NonZeroUsize, String> {
    NonZeroUsize::new(parse_advisory_bytes(value)?)
        .ok_or_else(|| "must be at least one byte".into())
}

fn parse_advisory_fetch_rows(value: &str) -> Result<NonZeroUsize, String> {
    let rows = value
        .parse::<NonZeroUsize>()
        .map_err(|error| error.to_string())?;
    i64::try_from(rows.get()).map_err(|error| error.to_string())?;
    Ok(rows)
}

/// Parse the matches held before writing, at least one.
fn parse_match_batch(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(0) => Err("must be at least 1".to_string()),
        Ok(value) => Ok(value),
        Err(err) => Err(err.to_string()),
    }
}

impl From<CorrelationWorkerArgs> for WorkerConfig {
    fn from(args: CorrelationWorkerArgs) -> Self {
        Self {
            workers: args.correlation_workers,
            work_mem: args.correlation_work_mem,
            match_batch: args.correlation_match_batch,
            advisory_match: AdvisoryMatchConfig {
                fetch_rows: args.advisory_matching.fetch_rows,
                version_cache_bytes: args.advisory_matching.version_cache,
                claim_cache_bytes: args.advisory_matching.claim_cache,
                node_bytes: args.advisory_matching.node_budget.get(),
                claim_index_bytes: args.advisory_matching.claim_spool_index,
                range_index_bytes: args.advisory_matching.range_spool_index,
                package_index_bytes: args.advisory_matching.package_spool_index,
            },
            advisory_write: AdvisoryWriteConfig {
                batch_bytes: args.advisory_writing.batch_bytes,
                pair_locks: args.advisory_writing.pair_locks,
            },
        }
    }
}

/// A background job the worker can run.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Job {
    /// Extract correlation evidence, refresh outdated documents and compute verdicts
    Correlation,
}

/// Run background jobs, without serving the API
#[derive(clap::Args, Debug)]
pub struct Run {
    /// The jobs to run (comma-separated). Defaults to all jobs.
    #[arg(
        long = "job",
        env = "TRUSTD_WORKER_JOBS",
        value_delimiter = ',',
        default_value = "correlation"
    )]
    pub jobs: Vec<Job>,

    /// Correlation worker settings
    #[command(flatten)]
    pub correlation: CorrelationWorkerArgs,

    // flattened commands must go last
    //
    /// Notification configuration, for the change events that wake up the jobs
    #[command(flatten)]
    pub notification: NotificationConfig,

    /// Database configuration
    #[command(flatten)]
    pub database: Database,

    /// Read-only database configuration (optional, falls back to primary database)
    #[command(flatten)]
    pub database_ro: DatabaseReadOnly,

    #[command(flatten)]
    pub infra: InfrastructureConfig,
}

const SERVICE_ID: &str = "trustify-worker";

/// What a job can access.
#[derive(Clone)]
pub struct JobContext {
    /// The primary database.
    pub db_rw: db::ReadWrite,
    /// The read-only database, which may be a replica lagging behind the primary.
    pub db_ro: db::ReadOnly,
    /// Change events of the primary database.
    pub broadcaster: ChangeBroadcaster,
}

type Task = LocalBoxFuture<'static, anyhow::Result<()>>;

struct InitData {
    context: JobContext,
    jobs: Vec<Job>,
    correlation: WorkerConfig,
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
        let db = db::Database::new(&run.database).await?;
        let ro_config = run.database_ro.to_database_config(&run.database)?;
        let db_ro = db::Database::new(&ro_config).await?;

        context
            .health
            .readiness
            .register("database", spawn_db_check(db.clone())?)
            .await;
        context
            .health
            .readiness
            .register("database-ro", spawn_db_check(db_ro.clone())?)
            .await;

        let db_rw = db::ReadWrite::new(db);
        let broadcaster = ChangeBroadcaster::new(
            &db_rw,
            *run.notification.change_log_retention,
            *run.notification.change_log_poll_interval,
            *run.notification.change_log_cleanup_interval,
        )?;

        let mut jobs = run.jobs;
        jobs.sort_by_key(|job| *job as u8);
        jobs.dedup();

        Ok(Self {
            context: JobContext {
                db_rw,
                db_ro: db::ReadOnly::new(db_ro),
                broadcaster,
            },
            jobs,
            correlation: run.correlation.into(),
        })
    }

    fn tasks(&self) -> Vec<Task> {
        self.jobs
            .iter()
            .map(|job| match job {
                Job::Correlation => {
                    correlation_task(self.context.clone(), self.correlation.clone())
                }
            })
            .collect()
    }

    async fn run(self) -> anyhow::Result<()> {
        let tasks = self.tasks();
        if tasks.is_empty() {
            anyhow::bail!("no jobs to run");
        }

        let (result, _, _) = futures::future::select_all(tasks).await;

        tracing::info!("one of the jobs returned, exiting: {result:?}");

        result
    }
}

/// The correlation worker task.
pub fn correlation_task(context: JobContext, config: WorkerConfig) -> Task {
    async move { run_extraction_workers(context.broadcaster, context.db_rw, config).await }
        .boxed_local()
}

#[cfg(test)]
mod test {
    use super::*;
    use clap::{Args, Command, FromArgMatches};
    use std::thread::available_parallelism;
    use test_context::test_context;
    use trustify_test_context::TrustifyContext;

    #[test]
    fn advisory_worker_settings() -> anyhow::Result<()> {
        let command = || CorrelationWorkerArgs::augment_args(Command::new("cmd"));
        let defaults: WorkerConfig =
            CorrelationWorkerArgs::from_arg_matches(&command().try_get_matches_from(["cmd"])?)?
                .into();
        assert_eq!(defaults.advisory_match, AdvisoryMatchConfig::default());
        assert_eq!(defaults.advisory_write, AdvisoryWriteConfig::default());

        let options = [
            ("fetch-rows", "FETCH_ROWS", "7"),
            ("version-cache", "VERSION_CACHE", "0"),
            ("claim-cache", "CLAIM_CACHE", "2MiB"),
            ("node-budget", "NODE_BUDGET", "3MiB"),
            ("claim-spool-index", "CLAIM_SPOOL_INDEX", "4MiB"),
            ("range-spool-index", "RANGE_SPOOL_INDEX", "0"),
            ("package-spool-index", "PACKAGE_SPOOL_INDEX", "5MiB"),
            ("write-batch", "WRITE_BATCH", "6MiB"),
        ];
        let schema = command();
        let mut args = vec!["cmd".to_string()];
        for (flag, env, value) in options {
            let flag = format!("correlation-advisory-{flag}");
            let argument = schema
                .get_arguments()
                .find(|arg| arg.get_long() == Some(&flag))
                .unwrap();
            assert_eq!(
                argument.get_env().unwrap(),
                format!("TRUSTD_CORRELATION_ADVISORY_{env}").as_str()
            );
            args.extend([format!("--{flag}"), value.to_string()]);
        }
        let config: WorkerConfig =
            CorrelationWorkerArgs::from_arg_matches(&command().try_get_matches_from(args)?)?.into();
        assert_eq!(
            config.advisory_match,
            AdvisoryMatchConfig {
                fetch_rows: NonZeroUsize::new(7).unwrap(),
                version_cache_bytes: 0,
                claim_cache_bytes: 2 * 1024 * 1024,
                node_bytes: 3 * 1024 * 1024,
                claim_index_bytes: 4 * 1024 * 1024,
                range_index_bytes: 0,
                package_index_bytes: 5 * 1024 * 1024,
            }
        );
        assert_eq!(config.advisory_write.batch_bytes.get(), 6 * 1024 * 1024);
        assert!(!config.advisory_write.pair_locks);
        let pair_locks = schema
            .get_arguments()
            .find(|arg| arg.get_long() == Some("correlation-advisory-pair-locks"))
            .unwrap();
        assert_eq!(
            pair_locks.get_env().unwrap(),
            "TRUSTD_CORRELATION_ADVISORY_PAIR_LOCKS"
        );
        let config: WorkerConfig = CorrelationWorkerArgs::from_arg_matches(
            &command().try_get_matches_from(["cmd", "--correlation-advisory-pair-locks"])?,
        )?
        .into();
        assert!(config.advisory_write.pair_locks);
        for flag in ["fetch-rows", "node-budget", "write-batch"] {
            assert!(
                command()
                    .try_get_matches_from(["cmd", &format!("--correlation-advisory-{flag}"), "0"])
                    .is_err()
            );
        }
        Ok(())
    }

    /// Zero workers mean one per available CPU.
    #[test]
    fn workers_per_cpu() -> anyhow::Result<()> {
        let args = CorrelationWorkerArgs::from_arg_matches(
            &CorrelationWorkerArgs::augment_args(Command::new("cmd")).get_matches_from([
                "cmd",
                "--correlation-workers",
                "0",
            ]),
        )?;

        assert_eq!(args.correlation_workers, available_parallelism()?);
        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test_log::test(tokio::test)]
    async fn runs_the_selected_jobs(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let port = ctx.port.to_string();
        let run =
            Run::from_arg_matches(&Run::augment_args(Command::new("cmd")).get_matches_from([
                "cmd",
                "--db-name",
                "test",
                "--db-port",
                &port,
                "--job",
                "correlation,correlation",
                "--correlation-workers",
                "3",
            ]))?;
        let init = InitData::new(InitContext::default(), run).await?;

        assert_eq!(init.jobs, vec![Job::Correlation]);
        assert_eq!(
            init.correlation,
            WorkerConfig {
                workers: NonZeroUsize::new(3).ok_or_else(|| anyhow::anyhow!("zero"))?,
                work_mem: None,
                match_batch: DEFAULT_MATCH_BATCH,
                ..Default::default()
            }
        );
        assert_eq!(init.tasks().len(), 1);
        Ok(())
    }
}
