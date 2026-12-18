use anyhow::{Context as _, anyhow};
use bytes::Bytes;
use clap::Parser;
use postgresql_commands::{CommandBuilder, CommandExecutor, pg_dump::PgDumpBuilder};
use postgresql_embedded::PostgreSQL;
use serde_json::Value;
use std::{
    borrow::Cow,
    env,
    fs::{File, create_dir_all},
    io::BufReader,
    mem,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tar::Builder;
use tempfile::TempDir;
use tokio::{fs, task::JoinSet};
use trustify_common::{
    db::{Database, ReadWrite},
    model::BinaryByteSize,
};
use trustify_db::embedded;
use trustify_module_correlation::{
    error::Error as CorrelationServiceError,
    extractor::Extractors,
    service::{extraction, freshness, processing, projection, tuning::WorkerConfig},
};
use trustify_module_importer::{
    model::{
        CommonImporter, CsafImporter, CveImporter, ImporterConfiguration, SbomImporter,
        auth::CredentialConfig,
    },
    runner::{
        ImportRunner,
        context::RunContext,
        progress::{Progress, TracingProgress},
        report::{Report, ScannerError, Severity},
    },
    server::RunOutput,
};
use trustify_module_ingestor::{
    graph::Graph,
    service::{Cache, Format, IngestorService},
};
use trustify_module_storage::service::{Compression, fs::FileSystemBackend};
use trustify_server::profile::worker::CorrelationWorkerArgs;
use walker_common::compression::Detector;

#[derive(Debug, Parser)]
pub struct GenerateDump {
    /// The name of the output dump file
    #[arg(short, long, default_value = "dump.sql")]
    output: PathBuf,

    /// The name of the output storage dump file
    #[arg(short, long)]
    storage_output: Option<PathBuf>,

    /// The name of the input configuration. Uses a default configuration if missing.
    #[arg(short, long)]
    input: Option<PathBuf>,

    /// An optional specified working directory, which is kept after the run.
    ///
    /// Defaults to a temporary directory in Cargo's target directory, or the system's
    /// temporary directory when not running through Cargo.
    #[arg(short, long, env = "GENERATE_DUMP_WORKING_DIR")]
    working_dir: Option<PathBuf>,

    /// Files greater than this limit will be ignored.
    #[arg(long)]
    size_limit: Option<BinaryByteSize>,

    /// Number of times to retry fetching a document.
    #[arg(long, conflicts_with = "input")]
    fetch_retries: Option<usize>,

    /// Skip correlation extraction and verdict computation before writing the dump.
    #[arg(long)]
    no_correlation: bool,

    /// Retry rounds per correlation stage after the initial round.
    #[arg(long, env = "TRUSTD_DUMP_CORRELATION_RETRIES", default_value_t = 10)]
    correlation_retries: usize,

    /// Log ingestion errors as warnings and continue, allowing an incomplete dump.
    #[arg(long)]
    keep_going: bool,

    #[command(flatten)]
    correlation: CorrelationWorkerArgs,

    #[command(flatten)]
    postgres: embedded::PostgresArgs,
}

// The correlation queues defer failed work for 30 seconds before it can be claimed again.
const CORRELATION_RETRY_DELAY: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
enum IncompleteCorrelation {
    #[error(
        "Correlation extraction is incomplete: {pending_advisories} advisory changes ({failed_advisories} failed) and {pending_sboms} SBOMs pending"
    )]
    Extraction {
        pending_advisories: u64,
        failed_advisories: u64,
        pending_sboms: u64,
    },
    #[error(
        "Correlation verdict computation is incomplete: {pending_sboms} SBOMs pending ({failed_sboms} failed), {in_progress} in progress"
    )]
    Verdicts {
        pending_sboms: u64,
        failed_sboms: u64,
        in_progress: usize,
    },
}

#[derive(Debug, thiserror::Error)]
enum CorrelationError {
    #[error(transparent)]
    Incomplete(#[from] IncompleteCorrelation),
    #[error(transparent)]
    RoundFailed(#[from] CorrelationServiceError),
}

struct CorrelationRound {
    processed: u64,
    pending: Option<IncompleteCorrelation>,
}

async fn retry_correlation(
    retries: usize,
    delay: Duration,
    mut run_round: impl AsyncFnMut() -> Result<CorrelationRound, CorrelationServiceError>,
) -> Result<u64, CorrelationError> {
    let mut processed = 0;
    for retry in 0..retries {
        let round = run_round().await?;
        processed += round.processed;
        let Some(pending) = round.pending else {
            return Ok(processed);
        };
        tracing::warn!(
            retry = retry + 1,
            retries,
            ?delay,
            %pending,
            "Retrying incomplete dump correlation"
        );
        tokio::time::sleep(delay).await;
    }

    let round = run_round().await?;
    if let Some(pending) = round.pending {
        return Err(pending.into());
    }
    Ok(processed + round.processed)
}

/// Drain the fixed input set. An idle worker may exit while others hold claims; those
/// workers keep draining any follow-up work before they exit too. Dropping the JoinSet
/// on an error cancels the remaining tasks, so no export can race unfinished work.
async fn drain_extraction(
    db: &ReadWrite,
    config: &WorkerConfig,
) -> Result<CorrelationRound, CorrelationServiceError> {
    let database: &Database = db;
    let connection = &**database;
    let pool_size = connection
        .get_postgres_connection_pool()
        .options()
        .get_max_connections() as usize;
    // Leave a pool connection for detail writes and progress updates while workers
    // hold extraction transactions.
    let concurrency = config.workers.get().min(pool_size - 1);
    let mut workers = JoinSet::new();
    for _ in 0..concurrency {
        let db = db.clone();
        let connection = connection.clone();
        let config = config.clone();
        workers.spawn(async move {
            let extractors = Extractors::default()
                .with_match_batch(config.match_batch)
                .with_detail_connection(connection);
            let mut events = 0u64;
            loop {
                // Advisories are extracted from the ingestion queue, SBOMs by refresh jobs.
                let advisory = extraction::run_step(&db, &extractors, &config).await?;
                let sbom = freshness::run_step(&db, &extractors, &config).await?;
                if !advisory && !sbom {
                    return Ok::<_, CorrelationServiceError>(events);
                }
                events += 1;
            }
        });
    }
    let mut events = 0;
    while let Some(result) = workers.join_next().await {
        events += result??;
    }
    let overview = db
        .transaction(async |tx| freshness::overview(tx).await)
        .await?;
    let lag = overview.extraction_lag.unwrap_or_default();
    // The dump owns the database and all workers have joined. Progress rows can
    // survive a failed cleanup, but unfinished advisory work stays in the queue.
    if !lag.current.is_empty() {
        tracing::warn!(
            stale_advisories = lag.current.len(),
            "Ignoring stale advisory extraction progress after workers finished"
        );
    }
    let pending = (lag.pending_advisories != 0 || overview.needs_refresh != 0).then_some(
        IncompleteCorrelation::Extraction {
            pending_advisories: lag.pending_advisories,
            failed_advisories: lag.failed,
            pending_sboms: overview.needs_refresh,
        },
    );
    Ok(CorrelationRound {
        processed: events,
        pending,
    })
}

fn verdict_worker_count(pool_size: u32, requested: usize) -> anyhow::Result<usize> {
    // Each computation holds a claim and a read snapshot while publishing progress
    // on a separate connection. Leave room for progress even at full concurrency.
    anyhow::ensure!(
        pool_size >= 3,
        "Correlation verdict computation requires at least 3 database pool connections (configured {pool_size}). Set TRUSTD_DB_MAX_CONN to at least 3."
    );
    Ok(requested.min((pool_size as usize - 1) / 2))
}

async fn drain_verdicts(
    db: &ReadWrite,
    config: &WorkerConfig,
    concurrency: usize,
) -> Result<CorrelationRound, CorrelationServiceError> {
    let mut workers = JoinSet::new();
    for _ in 0..concurrency {
        let db = db.clone();
        let config = config.clone();
        workers.spawn(async move {
            let mut computed = 0u64;
            while projection::run_step(&db, &config).await? {
                computed += 1;
            }
            Ok::<_, CorrelationServiceError>(computed)
        });
    }

    let mut computed = 0;
    while let Some(result) = workers.join_next().await {
        computed += result??;
    }
    let lag = db.transaction(async |tx| projection::lag(tx).await).await?;
    let pending = (lag.pending != 0 || lag.failed != 0 || !lag.current.is_empty()).then_some(
        IncompleteCorrelation::Verdicts {
            pending_sboms: lag.pending,
            failed_sboms: lag.failed,
            in_progress: lag.current.len(),
        },
    );
    Ok(CorrelationRound {
        processed: computed,
        pending,
    })
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
pub struct Instructions {
    /// importer configurations to run
    #[serde(default)]
    import: Vec<ImporterConfiguration>,

    /// Files or directories to scan and import
    #[serde(default)]
    paths: Vec<PathBuf>,
}

impl GenerateDump {
    fn database_builder(&mut self, wd: &Path) -> anyhow::Result<embedded::Builder> {
        let builder = embedded::Builder::new()?;
        let builder = if self.working_dir.is_some() {
            builder.dir(wd.join("db"))
        } else {
            // Keep using the shared PostgreSQL installation, only move the data.
            builder.data_dir(wd.join("db"))
        };
        Ok(builder.args(mem::take(&mut self.postgres)))
    }

    fn load_config(&self) -> anyhow::Result<(PathBuf, Instructions)> {
        match &self.input {
            Some(input) => {
                let mut path = input.clone();
                path.pop();
                Ok((
                    path,
                    serde_saphyr::from_reader(BufReader::new(File::open(input)?))?,
                ))
            }
            None => {
                let import = vec![
                    ImporterConfiguration::Cve(CveImporter {
                        common: default_common("CVEs starting 2024"),
                        source: "https://github.com/CVEProject/cvelistV5".to_string(),
                        years: Default::default(),
                        start_year: Some(2024),
                    }),
                    ImporterConfiguration::Sbom(SbomImporter {
                        common: default_common("All Red Hat SBOMs"),
                        source: "https://security.access.redhat.com/data/sbom/v1/".to_string(),
                        keys: vec!["https://security.access.redhat.com/data/97f5eac4.txt#77E79ABE93673533ED09EBE2DCE3823597F5EAC4".parse()?],
                        v3_signatures: true,
                        only_patterns: vec![],
                        size_limit: self.size_limit,
                        fetch_retries: self.fetch_retries,
                        ignore_missing: false,
                    }),
                    ImporterConfiguration::Csaf(CsafImporter {
                        common: default_common("Red Hat VEX documents from 2024"),
                        source: "redhat.com".to_string(),
                        v3_signatures: true,
                        only_patterns: vec!["^cve-2024-".into()],
                        fetch_retries: self.fetch_retries,
                        ignore_missing: false,
                    })
                ];

                let path = env::current_dir()?;

                Ok((
                    path,
                    Instructions {
                        import,
                        paths: vec![],
                    },
                ))
            }
        }
    }

    pub async fn run(mut self) -> anyhow::Result<()> {
        // Without a working directory, prefer a temporary one below the target directory
        // over /tmp, which may be a size-limited tmpfs.
        let (wd, _tmp) = match &self.working_dir {
            Some(wd) => (wd.clone(), None),
            None => {
                let tmp = temp_working_dir()?;
                tracing::info!(
                    "Using temporary working directory: {}",
                    tmp.path().display()
                );
                (tmp.path().to_owned(), Some(tmp))
            }
        };

        let storage = FileSystemBackend::new(wd.join("storage"), Compression::Zstd).await?;

        let migrator = trustify_db::Migrator::new(storage.clone(), ());

        let (db, postgres) = self.database_builder(&wd)?.create(&migrator).await?;
        self.run_with_database(&wd, db, &postgres, storage).await
    }

    async fn run_with_database(
        self,
        wd: &Path,
        db: Database,
        postgres: &PostgreSQL,
        storage: FileSystemBackend,
    ) -> anyhow::Result<()> {
        let config = WorkerConfig::from(self.correlation.clone());
        let verdict_workers = if self.no_correlation {
            None
        } else {
            let pool_size = db
                .get_postgres_connection_pool()
                .options()
                .get_max_connections();
            Some(verdict_worker_count(pool_size, config.workers.get())?)
        };
        let db_rw = ReadWrite::new(db.clone());
        if verdict_workers.is_some() {
            processing::set_enabled(&db_rw, false).await?;
        }

        let importer = ImportRunner {
            db: db_rw.clone(),
            storage: storage.into(),
            working_dir: Some(wd.join("wd")),
            // The xtask doesn't need the analysis graph
            analysis: None,
            credential_config: CredentialConfig::default(),
        };

        // ingest documents

        let start = Instant::now();
        self.ingest(importer).await?;
        let ingestion = start.elapsed();

        let correlation = if let Some(verdict_workers) = verdict_workers {
            tracing::info!("Extracting correlation evidence before dumping");
            let start = Instant::now();
            let covered = processing::set_enabled(&db_rw, true).await?;
            tracing::info!(
                covered,
                "Advisory queue entries covered by the SBOM refresh"
            );
            let events = retry_correlation(
                self.correlation_retries,
                CORRELATION_RETRY_DELAY,
                async || drain_extraction(&db_rw, &config).await,
            )
            .await?;
            let elapsed = start.elapsed();

            let rate = match elapsed.as_secs_f64() {
                secs if secs > 0.0 => events as f64 / secs,
                _ => 0.0,
            };
            tracing::info!(
                "Correlation extraction complete: {events} events in {elapsed:?} ({rate:.1} events/s)"
            );
            tracing::info!("Computing correlation verdicts before dumping");
            let verdict_start = Instant::now();
            let attempts = retry_correlation(
                self.correlation_retries,
                CORRELATION_RETRY_DELAY,
                async || drain_verdicts(&db_rw, &config, verdict_workers).await,
            )
            .await?;
            tracing::info!(
                "Correlation verdict computation complete: {attempts} SBOM attempts in {:?}",
                verdict_start.elapsed()
            );
            Some(start.elapsed())
        } else {
            None
        };

        // create DB dump

        let start = Instant::now();

        let settings = postgres.settings();
        let mut pg_dump = PgDumpBuilder::from(settings)
            .dbname(db.name())
            .file(&self.output)
            .build();
        let (stdout, stderr) = pg_dump.execute()?;

        tracing::debug!("stdout: {stdout}");
        tracing::debug!("stderr: {stderr}");
        tracing::info!("Dumped to: {}", self.output.display());

        // create storage dump

        if let Some(file) = self.storage_output {
            let tar = File::create(&file)?;
            let mut tar = Builder::new(tar);
            tar.append_dir_all(".", wd.join("storage"))?;
            drop(tar);

            tracing::info!("Dumped storage to: {}", file.display());
        }

        let dump = start.elapsed();

        // done

        let correlation = correlation
            .map(|elapsed| format!("{elapsed:?}"))
            .unwrap_or_else(|| "skipped".into());
        tracing::info!(
            "Timings: ingestion {ingestion:?}, correlation {correlation}, dump {dump:?}"
        );

        Ok(())
    }

    async fn ingest(&self, runner: ImportRunner) -> anyhow::Result<()> {
        let (wd, config) = self.load_config()?;

        // run importers

        for (index, run) in config.import.into_iter().enumerate() {
            let source = format!("importer-{}", index + 1);
            let description = run
                .description
                .clone()
                .unwrap_or_else(|| "<unnamed>".into());
            tracing::info!(source, "Ingesting: {description}");

            let start = Instant::now();
            self.ingest_one(&runner, run, &source).await?;
            tracing::info!(
                source,
                "Finished importing {description} in {:?}",
                start.elapsed()
            );
        }

        // ingest files

        let service = IngestorService::new(Graph::new(), runner.storage.clone(), None);
        for path in config.paths {
            let name = path.display().to_string();
            tracing::info!("Ingesting: {name}");
            let start = Instant::now();
            self.ingest_path(&runner, &service, &wd, &path).await?;

            tracing::info!("Finished importing {name} in {:?}", start.elapsed());
        }

        // done

        tracing::info!("Done ingesting");

        Ok(())
    }

    async fn ingest_path(
        &self,
        runner: &ImportRunner,
        service: &IngestorService,
        wd: &Path,
        path: &Path,
    ) -> anyhow::Result<()> {
        let path = wd.join(path);
        let path = match path
            .canonicalize()
            .with_context(|| format!("failed to canonicalize '{}'", path.display()))
        {
            Ok(path) => path,
            Err(err) => return self.ingestion_error(&path.display().to_string(), err),
        };
        tracing::info!(" Resolved: {}", path.display());

        let mut files = vec![];

        if path.is_dir() {
            for entry in walkdir::WalkDir::new(&path).follow_links(true) {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(err) => {
                        self.ingestion_error(&path.display().to_string(), err.into())?;
                        continue;
                    }
                };
                if !entry.file_type().is_file() {
                    continue;
                }
                if entry.file_name().to_string_lossy().starts_with(".") {
                    continue;
                }
                files.push(entry.into_path());
            }
        } else {
            files.push(path);
        }

        for file in files {
            if let Err(err) = self.ingest_file(runner, service, &file).await {
                self.ingestion_error(&file.display().to_string(), err)?;
            }
        }
        Ok(())
    }

    async fn ingest_file(
        &self,
        runner: &ImportRunner,
        service: &IngestorService,
        file: &Path,
    ) -> anyhow::Result<()> {
        let name = file.as_os_str().to_string_lossy().to_string();

        tracing::info!("Loading: {name}");
        let data: Bytes = fs::read(file).await?.into();

        let detector = Detector {
            file_name: Some(name.as_str()),
            ..Default::default()
        };
        let data = detector
            .decompress(data)
            .map_err(|err| anyhow!("{err}"))
            .with_context(|| format!("failed to decompress: '{name}'"))?;

        let result = runner
            .db
            .transaction(async |tx| {
                service
                    .ingest(&data, Format::Unknown, (), None, Cache::Skip, tx)
                    .await
            })
            .await?;
        tracing::info!("  id: {}", result.id);
        if !result.warnings.is_empty() {
            tracing::warn!("  warnings:");
            for warning in result.warnings {
                tracing::warn!("    - {}", warning);
            }
        }
        Ok(())
    }

    /// Log before returning so errors are visible even when a caller discards the result.
    fn ingestion_error(&self, source: &str, err: anyhow::Error) -> anyhow::Result<()> {
        if self.keep_going {
            tracing::warn!(source, error = %format!("{err:#}"), "Ingestion failed; continuing");
            Ok(())
        } else {
            tracing::error!(source, error = %format!("{err:#}"), "Ingestion failed");
            Err(err.context(format!("Ingestion failed for {source}")))
        }
    }

    fn log_report(&self, source: &str, report: &Report) -> usize {
        let mut errors = 0;
        for (phase, files) in &report.messages {
            for (file, messages) in files {
                let redacted_file = redact_report_file(file);
                for message in messages {
                    let text = message.message.replace(file, &redacted_file);
                    let file = redacted_file.as_ref();
                    match message.severity {
                        Severity::Error => {
                            errors += 1;
                            if self.keep_going {
                                tracing::warn!(source, file, ?phase, error = %text, "Import error");
                            } else {
                                tracing::error!(source, file, ?phase, error = %text, "Import error");
                            }
                        }
                        Severity::Warning => {
                            tracing::warn!(source, file, ?phase, warning = %text, "Import warning");
                        }
                    }
                }
            }
        }
        errors
    }

    fn check_import_result(
        &self,
        source: &str,
        result: Result<RunOutput, ScannerError>,
    ) -> anyhow::Result<()> {
        let (output, failure) = match result {
            Ok(output) => (Some(output), None),
            Err(ScannerError::Normal { err, output }) => (Some(*output), Some(err)),
            Err(ScannerError::Critical(err)) => (None, Some(err)),
        };
        // Inspect the entire report before aborting, including reports returned with an error.
        let errors = output
            .map(|output| self.log_report(source, &output.report))
            .unwrap_or_default();
        if let Some(err) = failure {
            self.ingestion_error(source, err)?;
        } else if errors > 0 {
            self.ingestion_error(source, anyhow!("Importer reported {errors} error(s)"))?;
        }
        Ok(())
    }

    async fn ingest_one(
        &self,
        runner: &ImportRunner,
        configuration: ImporterConfiguration,
        source: &str,
    ) -> anyhow::Result<()> {
        let result = runner
            .run_once(
                Context {
                    name: source.to_owned(),
                },
                configuration,
                None,
                Value::Null,
            )
            .await;

        self.check_import_result(source, result)
    }
}

/// Keep report URLs useful for diagnosis without exposing authentication data.
fn redact_report_file(file: &str) -> Cow<'_, str> {
    // Avoid treating local paths (including Windows drive letters) as URLs.
    if !file.contains("://") {
        return file.into();
    }
    let Ok(mut url) = url::Url::parse(file) else {
        return "<invalid URL>".into();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string().into()
}

/// Create a temporary working directory in Cargo's target directory, or the system's
/// temporary directory when not running through Cargo.
fn temp_working_dir() -> anyhow::Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("generate-dump-");

    Ok(match target_dir() {
        Some(target) => {
            create_dir_all(&target)?;
            builder.tempdir_in(target)?
        }
        None => builder.tempdir()?,
    })
}

/// Cargo's target directory, if running through Cargo.
///
/// Cargo doesn't pass the target directory to the binaries it runs, so this uses an
/// explicit `CARGO_TARGET_DIR`, or the default one in the workspace root, which
/// `.cargo/config.toml` provides as `CARGO_WORKSPACE_ROOT`.
fn target_dir() -> Option<PathBuf> {
    env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("CARGO_WORKSPACE_ROOT").map(|root| PathBuf::from(root).join("target"))
        })
}

fn default_common(description: impl Into<String>) -> CommonImporter {
    CommonImporter {
        disabled: false,
        period: Default::default(),
        description: Some(description.into()),
        labels: Default::default(),
    }
}

#[derive(Debug)]
struct Context {
    name: String,
}

impl RunContext for Context {
    fn name(&self) -> &str {
        &self.name
    }

    async fn is_canceled(&self) -> bool {
        // for generating the dump, we don't cancel
        false
    }

    fn progress(&self, message: String) -> impl Progress + 'static {
        TracingProgress {
            name: format!("{}: {message}", self.name),
            period: Duration::from_secs(15),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use postgresql_embedded::PostgreSQL;
    use std::{
        fs::{create_dir, metadata, read_to_string, write},
        future::Future,
        io::{self, Write},
        num::NonZeroUsize,
        process::Command,
        sync::{Arc, Mutex},
        thread::{Builder as ThreadBuilder, available_parallelism},
    };
    use tokio::runtime::Builder as RuntimeBuilder;
    use trustify_module_importer::runner::report::{Phase, ReportBuilder};

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn capture_logs(f: impl FnOnce() -> anyhow::Result<()>) -> (anyhow::Result<()>, String) {
        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, f);
        let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        (result, logs)
    }

    fn command(keep_going: bool) -> GenerateDump {
        let mut args = vec!["generate-dump"];
        if keep_going {
            args.push("--keep-going");
        }
        GenerateDump::try_parse_from(args).unwrap()
    }

    #[test]
    fn tuning_cli() {
        let mut command = GenerateDump::try_parse_from([
            "generate-dump",
            "--correlation-work-mem",
            "256MiB",
            "--correlation-workers",
            "3",
            "--correlation-match-batch",
            "42",
            "--pg-setting",
            "max_wal_size=2GB",
            "--pg-setting",
            "max_wal_size=4GB",
            "--pg-setting",
            "application_name=a=b",
        ])
        .unwrap();
        let config: WorkerConfig = command.correlation.clone().into();
        assert_eq!(config.workers.get(), 3);
        assert_eq!(config.work_mem.unwrap().as_u64(), 256 * 1024 * 1024);
        assert_eq!(config.match_batch, 42);
        let builder = command.database_builder(Path::new("/work")).unwrap();
        let settings = builder.settings();
        assert_eq!(settings.configuration["max_wal_size"], "4GB");
        assert_eq!(settings.configuration["application_name"], "a=b");

        let command =
            GenerateDump::try_parse_from(["generate-dump", "--correlation-workers", "0"]).unwrap();
        assert_eq!(
            command.correlation.correlation_workers,
            available_parallelism().unwrap()
        );
        for args in [
            ["--correlation-work-mem", "1KiB"],
            ["--correlation-match-batch", "0"],
            ["--pg-setting", "missing-equals"],
            ["--pg-setting", "=4GB"],
            ["--pg-setting", "max_wal_size="],
        ] {
            assert!(GenerateDump::try_parse_from(["generate-dump", args[0], args[1]]).is_err());
        }
    }

    // Use a subprocess so environment changes cannot race other tests.
    #[test]
    fn tuning_environment() {
        if let Ok(mode) = env::var("XTASK_TEST_TUNING_ENV") {
            let mut command = command(false);
            let config: WorkerConfig = command.correlation.clone().into();
            if mode == "defaults" {
                assert_eq!(config, WorkerConfig::default());
                assert_eq!(command.correlation_retries, 10);
                assert!(command.postgres.settings.is_empty());
                return;
            }
            assert_eq!(config.workers.get(), 2);
            assert_eq!(config.work_mem.unwrap().as_u64(), 128 * 1024 * 1024);
            assert_eq!(config.match_batch, 17);
            assert_eq!(command.correlation_retries, 4);
            let builder = command.database_builder(Path::new("/work")).unwrap();
            let settings = builder.settings();
            assert_eq!(settings.configuration["max_wal_size"], "2GB");
            assert_eq!(settings.configuration["shared_buffers"], "64MB");

            let mut command = GenerateDump::try_parse_from([
                "generate-dump",
                "--correlation-workers",
                "3",
                "--correlation-work-mem",
                "256MiB",
                "--correlation-match-batch",
                "23",
                "--correlation-retries",
                "0",
                "--pg-setting",
                "max_wal_size=4GB",
            ])
            .unwrap();
            let config: WorkerConfig = command.correlation.clone().into();
            assert_eq!(config.workers.get(), 3);
            assert_eq!(config.work_mem.unwrap().as_u64(), 256 * 1024 * 1024);
            assert_eq!(config.match_batch, 23);
            assert_eq!(command.correlation_retries, 0);
            let builder = command.database_builder(Path::new("/work")).unwrap();
            let settings = builder.settings();
            assert_eq!(settings.configuration["max_wal_size"], "4GB");
            assert!(!settings.configuration.contains_key("shared_buffers"));
            return;
        }
        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "dataset::tests::tuning_environment",
                "--nocapture",
            ])
            .env("XTASK_TEST_TUNING_ENV", "1")
            .env("TRUSTD_CORRELATION_WORKERS", "2")
            .env("TRUSTD_CORRELATION_WORK_MEM", "128MiB")
            .env("TRUSTD_CORRELATION_MATCH_BATCH", "17")
            .env("TRUSTD_DUMP_CORRELATION_RETRIES", "4")
            .env(
                "TRUSTD_EMBEDDED_PG_SETTINGS",
                "max_wal_size=2GB,shared_buffers=64MB",
            )
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "dataset::tests::tuning_environment",
                "--nocapture",
            ])
            .env("XTASK_TEST_TUNING_ENV", "defaults")
            .env_remove("TRUSTD_CORRELATION_WORKERS")
            .env_remove("TRUSTD_CORRELATION_WORK_MEM")
            .env_remove("TRUSTD_CORRELATION_MATCH_BATCH")
            .env_remove("TRUSTD_DUMP_CORRELATION_RETRIES")
            .env_remove("TRUSTD_EMBEDDED_PG_SETTINGS")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[tokio::test]
    async fn correlation_retries_count_rounds_and_accumulate_progress() {
        let mut rounds = 0;
        let extraction = retry_correlation(1, Duration::ZERO, async || {
            rounds += 1;
            Ok(CorrelationRound {
                processed: if rounds == 1 { 5 } else { 3 },
                pending: (rounds == 1).then_some(IncompleteCorrelation::Extraction {
                    pending_advisories: 0,
                    failed_advisories: 0,
                    pending_sboms: 3,
                }),
            })
        })
        .await
        .unwrap();
        assert_eq!(rounds, 2);
        assert_eq!(extraction, 8);

        let mut rounds = 0;
        let verdicts = retry_correlation(1, Duration::ZERO, async || {
            rounds += 1;
            Ok(CorrelationRound {
                processed: 2,
                pending: (rounds == 1).then_some(IncompleteCorrelation::Verdicts {
                    pending_sboms: 2,
                    failed_sboms: 2,
                    in_progress: 0,
                }),
            })
        })
        .await
        .unwrap();
        assert_eq!(rounds, 2);
        assert_eq!(verdicts, 4);
    }

    #[tokio::test]
    async fn correlation_retries_stop_when_complete_or_on_fatal_error() {
        let mut rounds = 0;
        let result = retry_correlation(10, Duration::ZERO, async || {
            rounds += 1;
            Ok(CorrelationRound {
                processed: 3,
                pending: None,
            })
        })
        .await
        .unwrap();
        assert_eq!(rounds, 1);
        assert_eq!(result, 3);

        let mut rounds = 0;
        let error = retry_correlation(10, Duration::ZERO, async || {
            rounds += 1;
            Err(CorrelationServiceError::Unavailable)
        })
        .await
        .unwrap_err();
        assert_eq!(rounds, 1);
        assert!(matches!(
            error,
            CorrelationError::RoundFailed(CorrelationServiceError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn correlation_retries_report_the_final_pending_counts() {
        for retries in [0, 2] {
            let mut rounds = 0;
            let error = retry_correlation(retries, Duration::ZERO, async || {
                rounds += 1;
                Ok(CorrelationRound {
                    processed: 0,
                    pending: Some(IncompleteCorrelation::Verdicts {
                        pending_sboms: 5 - rounds as u64,
                        failed_sboms: 1,
                        in_progress: 0,
                    }),
                })
            })
            .await
            .unwrap_err();
            assert_eq!(rounds, retries + 1);
            assert!(matches!(
                error,
                CorrelationError::Incomplete(IncompleteCorrelation::Verdicts {
                    pending_sboms,
                    failed_sboms: 1,
                    in_progress: 0,
                }) if pending_sboms == 5 - rounds as u64
            ));
        }
    }

    #[tokio::test]
    async fn postgres_settings_apply_in_both_directory_modes() {
        use postgresql_commands::psql::PsqlBuilder;
        for explicit in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut command = GenerateDump::try_parse_from([
                "generate-dump",
                "--pg-setting",
                "max_wal_size=2GB",
                "--pg-setting",
                "shared_buffers=32MB",
            ])
            .unwrap();
            if explicit {
                command.working_dir = Some(dir.path().to_owned());
            }
            let builder = command.database_builder(dir.path()).unwrap();
            let settings = builder.settings();
            assert_eq!(
                settings.data_dir,
                dir.path().join(if explicit { "db/data" } else { "db" })
            );
            if explicit {
                assert_eq!(settings.installation_dir, dir.path().join("db/instance"));
            } else {
                assert_eq!(
                    settings.installation_dir,
                    embedded::default_settings().unwrap().installation_dir
                );
            }
            let mut postgres = PostgreSQL::new(settings.clone());
            postgres.setup().await.unwrap();
            postgres.start().await.unwrap();
            let (stdout, _) = PsqlBuilder::from(postgres.settings())
                .dbname("postgres")
                .command("SHOW max_wal_size; SHOW shared_buffers;")
                .build()
                .execute()
                .unwrap();
            assert!(stdout.contains("2GB"), "{stdout}");
            assert!(stdout.contains("32MB"), "{stdout}");
            postgres.stop().await.unwrap();
        }
    }

    fn failed_report() -> RunOutput {
        let mut report = ReportBuilder::new();
        report.add_error(Phase::Validation, "first.yaml", "missing field id");
        report.add_error(Phase::Upload, "second.json", "database failure");
        report.add_message(
            Phase::Validation,
            "third.yaml",
            Severity::Warning,
            "advisory warning",
        );
        report.build().into()
    }

    #[test]
    fn report_errors_are_all_logged_before_aborting() {
        let command = command(false);
        assert!(!command.keep_going);
        let (result, logs) =
            capture_logs(|| command.check_import_result("R advisories", Ok(failed_report())));
        assert!(result.unwrap_err().to_string().contains("R advisories"));
        for (file, message, phase) in [
            ("first.yaml", "missing field id", "Validation"),
            ("second.json", "database failure", "Upload"),
        ] {
            let line = logs.lines().find(|line| line.contains(message)).unwrap();
            assert!(line.contains("ERROR"), "{logs}");
            assert!(line.contains(file), "{logs}");
            assert!(line.contains(phase), "{logs}");
            assert!(line.contains("R advisories"), "{logs}");
        }
        let warning = logs
            .lines()
            .find(|line| line.contains("advisory warning"))
            .unwrap();
        assert!(warning.contains("WARN"), "{logs}");
    }

    #[test]
    fn keep_going_downgrades_every_report_error_and_succeeds() {
        let command = command(true);
        assert!(command.keep_going);
        let (result, logs) = capture_logs(|| {
            command.check_import_result("R advisories", Ok(failed_report()))?;
            command.check_import_result("next importer", Ok(ReportBuilder::new().build().into()))
        });
        result.unwrap();
        assert!(!logs.contains("ERROR"), "{logs}");
        for message in ["missing field id", "database failure", "advisory warning"] {
            let line = logs.lines().find(|line| line.contains(message)).unwrap();
            assert!(line.contains("WARN"), "{logs}");
        }
    }

    #[test]
    fn empty_and_warning_only_reports_succeed_without_keep_going() {
        for warning in [false, true] {
            let mut report = ReportBuilder::new();
            if warning {
                report.add_message(
                    Phase::Validation,
                    "advisory.json",
                    Severity::Warning,
                    "warning only",
                );
            }
            let (result, logs) = capture_logs(|| {
                command(false).check_import_result("advisories", Ok(report.build().into()))
            });
            result.unwrap();
            assert!(!logs.contains("ERROR"), "{logs}");
            assert_eq!(logs.contains("WARN"), warning, "{logs}");
        }
    }

    #[test]
    fn scanner_failure_includes_its_report_in_both_modes() {
        for keep_going in [false, true] {
            let (result, logs) = capture_logs(|| {
                command(keep_going).check_import_result(
                    "advisories",
                    Err(ScannerError::Normal {
                        err: anyhow!("scanner stopped"),
                        output: Box::new(failed_report()),
                    }),
                )
            });
            assert_eq!(result.is_ok(), keep_going);
            for message in ["scanner stopped", "missing field id", "database failure"] {
                let line = logs.lines().find(|line| line.contains(message)).unwrap();
                assert!(
                    line.contains(if keep_going { "WARN" } else { "ERROR" }),
                    "{logs}"
                );
            }
            if keep_going {
                assert!(!logs.contains("ERROR"), "{logs}");
            }
        }
    }

    #[test]
    fn critical_importer_failure_respects_keep_going() {
        for keep_going in [false, true] {
            let (result, logs) = capture_logs(|| {
                command(keep_going).check_import_result(
                    "advisories",
                    Err(ScannerError::Critical(anyhow!("clone failed"))),
                )
            });
            assert_eq!(result.is_ok(), keep_going);
            assert!(logs.contains("clone failed"), "{logs}");
            assert!(
                logs.contains(if keep_going { "WARN" } else { "ERROR" }),
                "{logs}"
            );
        }
    }

    #[test]
    fn local_file_errors_include_the_cause_and_respect_keep_going() {
        for keep_going in [false, true] {
            let (result, logs) = capture_logs(|| {
                command(keep_going).ingestion_error(
                    "broken.json.zst",
                    anyhow!("invalid compressed data").context("failed to decompress"),
                )
            });
            assert_eq!(result.is_ok(), keep_going);
            assert!(logs.contains("broken.json.zst"), "{logs}");
            assert!(
                logs.contains("failed to decompress: invalid compressed data"),
                "{logs}"
            );
            assert!(
                logs.contains(if keep_going { "WARN" } else { "ERROR" }),
                "{logs}"
            );
        }
    }

    const ADVISORY: &str = include_str!("../../etc/test-data/osv/GHSA-2ccf-ffrj-m4qw.json");
    const ADVISORY_ID: &str = "GHSA-2ccf-ffrj-m4qw";

    struct DumpTest {
        dir: TempDir,
    }

    impl DumpTest {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn command(&self, keep_going: bool, instructions: Value) -> GenerateDump {
            let input = self.dir.path().join("instructions.json");
            write(&input, instructions.to_string()).unwrap();
            let mut command = command(keep_going);
            command.input = Some(input);
            // Share the cached PostgreSQL installation, while keeping each database isolated.
            command.working_dir = None;
            command.output = self.dir.path().join("dump.sql");
            command.storage_output = Some(self.dir.path().join("storage.tar"));
            command.no_correlation = true;
            command
        }

        fn assert_no_output(&self) {
            assert!(!self.dir.path().join("dump.sql").exists());
            assert!(!self.dir.path().join("storage.tar").exists());
        }

        fn assert_advisory_dumped(&self) {
            let sql = read_to_string(self.dir.path().join("dump.sql")).unwrap();
            assert!(sql.contains(ADVISORY_ID));
            assert!(metadata(self.dir.path().join("storage.tar")).unwrap().len() > 0);
        }
    }

    async fn capture_run(command: GenerateDump) -> (anyhow::Result<()>, String) {
        use tracing::instrument::WithSubscriber;

        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .with_env_filter("warn,xtask::dataset=info")
            .finish();
        let result = command.run().with_subscriber(subscriber).await;
        let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        (result, logs)
    }

    async fn mock_importer(
        server: &wiremock::MockServer,
        prefix: &str,
        valid: bool,
        expected_runs: u64,
    ) -> Value {
        use trustify_module_importer::runner::http::sha256_hex;
        use wiremock::{
            Mock, ResponseTemplate,
            matchers::{method, path},
        };

        let digest = if valid {
            sha256_hex(ADVISORY.as_bytes())
        } else {
            "0".repeat(64)
        };
        let manifest = format!("advisory.json,{digest},{}\n", ADVISORY.len());
        Mock::given(method("GET"))
            .and(path(format!("/{prefix}/PULP_MANIFEST")))
            .respond_with(ResponseTemplate::new(200).set_body_string(manifest))
            .expect(expected_runs)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{prefix}/advisory.json")))
            .respond_with(ResponseTemplate::new(200).set_body_string(ADVISORY))
            .expect(expected_runs)
            .mount(server)
            .await;
        serde_json::json!({
            "http": {
                "period": "1s",
                "source": format!("{}/{prefix}/", server.uri()),
                "discovery": {"type": "pulp"},
                "fetchRetries": 0
            }
        })
    }

    #[test]
    fn verdict_workers_require_connections_for_progress() {
        for pool_size in [1, 2] {
            let error = verdict_worker_count(pool_size, 1).unwrap_err();
            assert!(error.to_string().contains("at least 3"), "{error}");
        }
        assert_eq!(verdict_worker_count(3, 10).unwrap(), 1);
        assert_eq!(verdict_worker_count(4, 10).unwrap(), 1);
        assert_eq!(verdict_worker_count(5, 10).unwrap(), 2);
        assert_eq!(verdict_worker_count(5, 1).unwrap(), 1);
    }

    #[tokio::test]
    async fn parallel_correlation_finishes_before_dump() {
        let test = DumpTest::new();
        write(test.dir.path().join("advisory.json"), ADVISORY).unwrap();
        write(
            test.dir.path().join("hyper-advisory.json"),
            include_str!("../../etc/test-data/osv/RUSTSEC-2021-0079.json"),
        )
        .unwrap();
        write(
            test.dir.path().join("first.json"),
            include_str!("../../etc/test-data/correlation/osv/hyper-0.14.1.cdx.json"),
        )
        .unwrap();
        write(
            test.dir.path().join("second.json"),
            include_str!("../../etc/test-data/correlation/openssl_el8_newer.cdx.json"),
        )
        .unwrap();
        let mut command = test.command(
            false,
            serde_json::json!({
                "paths": ["advisory.json", "first.json", "second.json", "hyper-advisory.json"]
            }),
        );
        command.no_correlation = false;
        command.correlation.correlation_workers = NonZeroUsize::new(3).unwrap();
        command.correlation.correlation_work_mem = Some("64MiB".parse().unwrap());
        command.correlation.correlation_match_batch = 1;
        let (result, logs) = capture_run(command).await;
        result.unwrap();
        test.assert_advisory_dumped();
        let dump = read_to_string(test.dir.path().join("dump.sql")).unwrap();
        let rows = |table: &str| {
            let header = format!("COPY public.{table} (");
            let section = dump.split_once(&header).unwrap().1;
            section
                .split_once('\n')
                .unwrap()
                .1
                .split_once("\\.\n")
                .unwrap()
                .0
        };
        assert!(rows("correlation_extraction_queue").is_empty());
        assert!(rows("correlation_extraction_current").is_empty());
        assert!(rows("correlation_refresh_current").is_empty());
        assert!(rows("correlation_verdict_current").is_empty());
        assert!(!rows("correlation_verdict").is_empty());
        assert_eq!(rows("correlation_verdict_count").lines().count(), 2);
        assert_eq!(rows("correlation_processing"), "t\tt\n");
        assert!(!rows("correlation_evidence").is_empty());
        assert!(
            logs.lines().any(|line| line
                .contains("Advisory queue entries covered by the SBOM refresh")
                && line.contains("covered=2")),
            "{logs}"
        );
        assert!(!logs.contains("extraction for advisory complete"), "{logs}");
        let states = rows("correlation_extraction_state");
        assert_eq!(states.lines().count(), 2, "{states}");
        // The second COPY column is completed_revision; zero means uncomputed.
        for state in states.lines() {
            assert!(
                state.split('\t').nth(1).unwrap().parse::<i64>().unwrap() > 0,
                "{state}"
            );
        }
        let extraction = logs.find("Correlation extraction complete").unwrap();
        let verdicts = logs
            .find("Correlation verdict computation complete: 2 SBOM attempts")
            .unwrap();
        let dump = logs.find("Dumped to:").unwrap();
        assert!(extraction < verdicts && verdicts < dump, "{logs}");
    }

    #[tokio::test]
    async fn stale_advisory_extraction_progress_does_not_block_dump() {
        use postgresql_commands::psql::PsqlBuilder;

        let test = DumpTest::new();
        write(test.dir.path().join("advisory.json"), ADVISORY).unwrap();
        let mut command = test.command(false, serde_json::json!({"paths": ["advisory.json"]}));
        command.no_correlation = false;
        command.correlation_retries = 0;
        let storage = FileSystemBackend::new(test.dir.path().join("storage"), Compression::Zstd)
            .await
            .unwrap();
        let migrator = trustify_db::Migrator::new(storage.clone(), ());
        let (db, postgres) = command
            .database_builder(test.dir.path())
            .unwrap()
            .create(&migrator)
            .await
            .unwrap();
        // Leave a recent progress row for the advisory even though resuming
        // correlation covers its queue entry without running an advisory worker.
        PsqlBuilder::from(postgres.settings())
            .dbname(db.name())
            .command(
                "CREATE FUNCTION record_stale_progress() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        INSERT INTO correlation_extraction_current(advisory_id, started_at)
                        VALUES (NEW.id, clock_timestamp());
                        RETURN NEW;
                    END; $$;
                    CREATE TRIGGER record_stale_progress AFTER INSERT ON advisory
                    FOR EACH ROW EXECUTE FUNCTION record_stale_progress();",
            )
            .build()
            .execute()
            .unwrap();

        command
            .run_with_database(test.dir.path(), db, &postgres, storage)
            .await
            .unwrap();
        test.assert_advisory_dumped();
        let dump = read_to_string(test.dir.path().join("dump.sql")).unwrap();
        let (_, rows) = dump
            .split_once("COPY public.correlation_extraction_current (advisory_id, started_at) FROM stdin;\n")
            .unwrap();
        assert!(!rows.starts_with("\\.\n"), "expected a stale progress row");
    }

    #[tokio::test]
    async fn parallel_correlation_rejects_pending_failures() {
        use super::IncompleteCorrelation::Extraction;
        use postgresql_commands::psql::PsqlBuilder;
        let test = DumpTest::new();
        let mut command = test.command(false, serde_json::json!({}));
        command.no_correlation = false;
        command.correlation_retries = 0;
        command.correlation.correlation_workers = NonZeroUsize::new(3).unwrap();
        let storage = FileSystemBackend::new(test.dir.path().join("storage"), Compression::Zstd)
            .await
            .unwrap();
        let migrator = trustify_db::Migrator::new(storage.clone(), ());
        let (db, postgres) = command
            .database_builder(test.dir.path())
            .unwrap()
            .create(&migrator)
            .await
            .unwrap();
        // Legacy SBOM entries fail in the advisory queue. Both failures should be
        // recorded before the workers finish the round and the dump checks the queue.
        PsqlBuilder::from(postgres.settings())
            .dbname(db.name())
            .command("INSERT INTO correlation_extraction_queue(id, entity_type, entity_id) SELECT gen_random_uuid(), 'sbom', gen_random_uuid() FROM generate_series(1, 2)")
            .build().execute().unwrap();
        let error = command
            .run_with_database(test.dir.path(), db, &postgres, storage)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<CorrelationError>(),
                Some(CorrelationError::Incomplete(Extraction {
                    pending_advisories: 2,
                    failed_advisories: 2,
                    pending_sboms: 0,
                }))
            ),
            "{error:#}"
        );
        test.assert_no_output();
    }

    #[tokio::test]
    async fn parallel_correlation_rejects_failed_sbom_refresh() {
        use super::IncompleteCorrelation::Extraction;
        use postgresql_commands::psql::PsqlBuilder;

        let test = DumpTest::new();
        let mut command = test.command(false, serde_json::json!({}));
        command.no_correlation = false;
        command.correlation_retries = 0;
        let storage = FileSystemBackend::new(test.dir.path().join("storage"), Compression::Zstd)
            .await
            .unwrap();
        let migrator = trustify_db::Migrator::new(storage.clone(), ());
        let (db, postgres) = command
            .database_builder(test.dir.path())
            .unwrap()
            .create(&migrator)
            .await
            .unwrap();
        let database = db.name().to_owned();
        let db_rw = ReadWrite::new(db.clone());
        processing::set_enabled(&db_rw, false).await.unwrap();
        let ingestor = IngestorService::new(Graph::new(), storage.clone(), None);
        db_rw
            .transaction(async |tx| {
                ingestor
                    .ingest(
                        include_bytes!("../../etc/test-data/correlation/osv/hyper-0.14.1.cdx.json"),
                        Format::Unknown,
                        ("source", "test"),
                        None,
                        Cache::Skip,
                        tx,
                    )
                    .await
            })
            .await
            .unwrap();
        PsqlBuilder::from(postgres.settings())
            .dbname(&database)
            .command(
                "CREATE FUNCTION reject_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
                      BEGIN RAISE EXCEPTION 'injected refresh failure'; END; $$;
                      CREATE TRIGGER reject_refresh BEFORE UPDATE ON correlation_extraction_state
                      FOR EACH ROW EXECUTE FUNCTION reject_refresh();",
            )
            .build()
            .execute()
            .unwrap();
        let error = command
            .run_with_database(test.dir.path(), db, &postgres, storage)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<CorrelationError>(),
                Some(CorrelationError::Incomplete(Extraction {
                    pending_advisories: 0,
                    failed_advisories: 0,
                    pending_sboms: 1,
                }))
            ),
            "{error:#}"
        );
        test.assert_no_output();
    }

    // The importer dispatcher has large futures in debug builds. Give these
    // full-flow tests more stack than libtest's default worker stack.
    fn run_importer_test<F, Fut>(test: F)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()>,
    {
        ThreadBuilder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                RuntimeBuilder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(test());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn importer_report_errors_prevent_dump_output() {
        run_importer_test(|| async {
            let server = wiremock::MockServer::start().await;
            let failed = mock_importer(&server, "failed", false, 1).await;
            let next = mock_importer(&server, "next", true, 0).await;
            let test = DumpTest::new();
            let command = test.command(false, serde_json::json!({"import": [failed, next]}));
            let (result, logs) = capture_run(command).await;
            let error = format!("{:#}", result.unwrap_err());
            assert!(
                error.contains("Importer reported 1 error(s)"),
                "{error}\n{logs}"
            );
            assert!(error.contains("importer-1"), "{error}");
            test.assert_no_output();
            server.verify().await;
        });
    }

    #[test]
    fn keep_going_imports_after_report_errors_and_identifies_unnamed_importers() {
        run_importer_test(|| async {
            let server = wiremock::MockServer::start().await;
            let first = mock_importer(&server, "first", false, 1).await;
            let second = mock_importer(&server, "second", false, 1).await;
            let valid = mock_importer(&server, "valid", true, 1).await;
            let test = DumpTest::new();
            let command = test.command(true, serde_json::json!({"import": [first, second, valid]}));
            let (result, logs) = capture_run(command).await;
            result.unwrap();
            for (prefix, source) in [("first", "importer-1"), ("second", "importer-2")] {
                let line = logs
                    .lines()
                    .find(|line| line.contains("Import error") && line.contains(prefix))
                    .unwrap();
                assert!(line.contains(source), "{logs}");
                assert!(line.contains("WARN"), "{logs}");
            }
            test.assert_advisory_dumped();
            server.verify().await;
        });
    }

    fn local_inputs(test: &DumpTest) -> Vec<&'static str> {
        let dir = test.dir.path();
        write(dir.join("broken.json.zst"), b"invalid compressed data").unwrap();
        write(dir.join("invalid.json"), b"not a document").unwrap();
        write(dir.join("valid.json"), ADVISORY).unwrap();
        vec![
            "missing.json",
            "broken.json.zst",
            "invalid.json",
            "valid.json",
        ]
    }

    #[tokio::test]
    async fn local_input_errors_prevent_dump_output() {
        for failing_path in ["missing.json", "broken.json.zst", "invalid.json"] {
            let test = DumpTest::new();
            local_inputs(&test);
            let command = test.command(
                false,
                serde_json::json!({"paths": [failing_path, "valid.json"]}),
            );
            let (result, logs) = capture_run(command).await;
            let error = format!("{:#}", result.unwrap_err());
            assert!(error.contains(failing_path), "{error}\n{logs}");
            assert!(
                logs.lines()
                    .any(|line| line.contains("ERROR") && line.contains(failing_path)),
                "{logs}"
            );
            assert!(
                !logs.lines().any(|line| line.contains("Loading: ")
                    && (line.ends_with("/valid.json") || line.ends_with(r"\valid.json"))),
                "{logs}"
            );
            test.assert_no_output();
        }
    }

    #[tokio::test]
    async fn keep_going_processes_local_inputs_after_failures() {
        let test = DumpTest::new();
        let paths = local_inputs(&test);
        let command = test.command(true, serde_json::json!({"paths": paths}));
        let (result, logs) = capture_run(command).await;
        result.unwrap();
        for failed in &paths[..3] {
            assert!(
                logs.lines()
                    .any(|line| line.contains("WARN") && line.contains(failed)),
                "{logs}"
            );
        }
        test.assert_advisory_dumped();
        let dump = read_to_string(test.dir.path().join("dump.sql")).unwrap();
        let backlog = dump
            .split_once("COPY public.correlation_extraction_queue (")
            .unwrap()
            .1;
        assert!(backlog.lines().nth(1).unwrap().contains("\tadvisory\t"));
    }

    #[tokio::test]
    async fn keep_going_processes_valid_files_in_a_directory_with_invalid_files() {
        let test = DumpTest::new();
        let documents = test.dir.path().join("documents");
        create_dir(&documents).unwrap();
        write(documents.join("invalid.json"), b"not a document").unwrap();
        write(documents.join("valid.json"), ADVISORY).unwrap();
        let command = test.command(true, serde_json::json!({"paths": ["documents"]}));
        let (result, logs) = capture_run(command).await;
        result.unwrap();
        assert!(
            logs.lines()
                .any(|line| line.contains("WARN") && line.contains("invalid.json")),
            "{logs}"
        );
        test.assert_advisory_dumped();
    }

    #[test]
    fn report_urls_are_redacted_in_file_fields_and_repeated_messages() {
        let file = "https://alice:password@example.com/advisory.json?X-Amz-Signature=signature&access_token=token&ordinary=value#fragment";
        for keep_going in [false, true] {
            let mut report = ReportBuilder::new();
            for severity in [Severity::Error, Severity::Warning] {
                report.add_message(
                    Phase::Retrieval,
                    file,
                    severity,
                    format!("Failed to fetch {file}"),
                );
            }
            let report = report.build();
            let original = report.clone();
            let (result, logs) = capture_logs(|| {
                assert_eq!(command(keep_going).log_report("importer-1", &report), 1);
                Ok(())
            });
            result.unwrap();
            assert_eq!(report, original);
            assert!(logs.contains("https://example.com/advisory.json"), "{logs}");
            for secret in [
                "alice",
                "password",
                "X-Amz-Signature",
                "signature",
                "access_token",
                "token",
                "ordinary",
                "value",
                "fragment",
            ] {
                assert!(!logs.contains(secret), "{logs}");
            }
            let error = logs
                .lines()
                .find(|line| line.contains("Import error"))
                .unwrap();
            assert!(
                error.contains(if keep_going { "WARN" } else { "ERROR" }),
                "{logs}"
            );
            let warning = logs
                .lines()
                .find(|line| line.contains("Import warning"))
                .unwrap();
            assert!(warning.contains("WARN"), "{logs}");
        }
    }

    #[test]
    fn report_file_redaction_preserves_paths_and_handles_invalid_urls() {
        for file in [
            "advisory.json",
            "/tmp/advisories/a?b.json",
            r"C:\advisories\a.json",
            "https://example.com/advisory.json",
        ] {
            assert_eq!(redact_report_file(file), file);
        }
        assert_eq!(
            redact_report_file("https://alice:password@[invalid/?token=secret"),
            "<invalid URL>"
        );
    }
}
