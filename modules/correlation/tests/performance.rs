//! Explicit, fixed-workload measurements of the production ingestion/extraction/verdict pipeline.
//! See `docs/correlation-performance.md` for running and comparing measurements.

#![recursion_limit = "512"]

use anyhow::{Context, ensure};
use rstest::rstest;
use sea_orm::{ConnectionTrait, DatabaseConnection, FromQueryResult, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env::{
        self,
        consts::{ARCH, OS},
    },
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    process::Command,
    time::Instant,
};
use test_context::{AsyncTestContext, test_context};
use trustify_common::{
    config,
    db::{self, sql},
};
use trustify_module_correlation::{
    extractor::Extractors,
    service::{extraction, freshness, projection, tuning::WorkerConfig},
};
use trustify_test_context::{TrustifyContext, document_bytes};
use uuid::Uuid;

/// Change the version whenever generated documents or measurement boundaries change.
const WORKLOAD_VERSION: u32 = 1;

#[derive(Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Workload {
    sboms: usize,
    packages: usize,
    advisory_pairs: usize,
    targets_per_advisory: usize,
}

impl Default for Workload {
    fn default() -> Self {
        Self {
            sboms: 60,
            packages: 1000,
            advisory_pairs: 500,
            targets_per_advisory: 20,
        }
    }
}

impl Workload {
    fn from_env() -> anyhow::Result<Self> {
        let workload: Self = match env::var("CORRELATION_BENCH_CONFIG") {
            Ok(value) => serde_json::from_str(&value).context("CORRELATION_BENCH_CONFIG")?,
            Err(env::VarError::NotPresent) => Self::default(),
            Err(err) => return Err(err.into()),
        };
        ensure!(
            workload.sboms > 0 && workload.packages > 0 && workload.advisory_pairs > 0,
            "SBOM, package and advisory pair counts must be positive"
        );
        ensure!(
            (1..=workload.packages).contains(&workload.targets_per_advisory),
            "targets_per_advisory must be between 1 and packages"
        );
        Ok(workload)
    }

    fn verdicts(&self) -> usize {
        self.sboms * self.advisory_pairs * self.targets_per_advisory
    }
}

struct Documents {
    sboms: Vec<Vec<u8>>,
    advisories: Vec<Vec<u8>>,
}

impl Documents {
    async fn generate(workload: &Workload) -> anyhow::Result<Self> {
        let template: Value = serde_json::from_slice(
            &document_bytes("csaf/issues/2740/variant-full_product_names.json").await?,
        )?;
        let components = (0..workload.packages)
            .map(|package| {
                json!({
                    "type": "library", "name": format!("bench-{package}"),
                    "version": "1.0.0", "bom-ref": format!("package-{package}"),
                    "purl": format!("pkg:cargo/bench-{package}@1.0.0")
                })
            })
            .collect::<Vec<_>>();
        let dependencies = (0..workload.packages)
            .map(|package| format!("package-{package}"))
            .collect::<Vec<_>>();
        let mut sboms = Vec::new();
        for index in 0..workload.sboms {
            let serial = Uuid::new_v5(
                &Uuid::NAMESPACE_OID,
                format!("correlation-bench-{index}").as_bytes(),
            );
            sboms.push(serde_json::to_vec(&json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "serialNumber": format!("urn:uuid:{serial}"),
                "metadata": {
                    "timestamp": "2026-01-01T00:00:00Z",
                    "component": {"type": "application", "name": format!("app-{index}"),
                                  "version": "1.0.0", "bom-ref": "root"}
                },
                "components": components,
                "dependencies": [{"ref": "root", "dependsOn": dependencies}]
            }))?);
        }
        let mut advisories = Vec::new();
        for index in 0..workload.advisory_pairs {
            let cve = format!("CVE-2099-{:05}", index + 10000);
            let packages = (0..workload.targets_per_advisory)
                .map(|offset| (index * workload.targets_per_advisory + offset) % workload.packages)
                .collect::<Vec<_>>();
            let products = packages
                .iter()
                .map(|package| format!("package-{package}"))
                .collect::<Vec<_>>();
            let mut csaf = template.clone();
            csaf["document"]["tracking"]["id"] = json!(format!("BENCH-CSAF-{index:05}"));
            csaf["product_tree"] = json!({"full_product_names": packages.iter().map(|package| json!({
                "name": format!("bench-{package} 1.0.0"), "product_id": format!("package-{package}"),
                "product_identification_helper": {"purl": format!("pkg:cargo/bench-{package}@1.0.0")}
            })).collect::<Vec<_>>()});
            csaf["vulnerabilities"] = json!([{
                "cve": cve,
                "notes": [{"category": "description", "text": "Benchmark vulnerability"}],
                "product_status": {"known_affected": products},
                "remediations": [{"category": "mitigation", "details": "Benchmark mitigation",
                                  "product_ids": products}]
            }]);
            advisories.push(serde_json::to_vec(&csaf)?);
            advisories.push(serde_json::to_vec(&json!({
                "id": format!("BENCH-OSV-{index:05}"), "aliases": [cve],
                "modified": "2026-01-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
                "summary": "Benchmark vulnerability",
                "affected": packages.iter().map(|package| json!({
                    "package": {"ecosystem": "crates.io", "name": format!("bench-{package}"),
                                "purl": format!("pkg:cargo/bench-{package}")},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]
                })).collect::<Vec<_>>()
            }))?);
        }
        Ok(Self { sboms, advisories })
    }
}

#[derive(Serialize)]
struct Measurement {
    stage: &'static str,
    seconds: f64,
    units: usize,
    unit: &'static str,
    units_per_second: f64,
}

fn measure(stage: &'static str, start: Instant, units: usize, unit: &'static str) -> Measurement {
    let seconds = start.elapsed().as_secs_f64();
    eprintln!("{stage}: {seconds:.3}s ({units} units)");
    Measurement {
        stage,
        seconds,
        units,
        unit,
        units_per_second: units as f64 / seconds,
    }
}

async fn ingest(ctx: &TrustifyContext, documents: &[Vec<u8>]) -> anyhow::Result<()> {
    for document in documents {
        ctx.ingest_read(document.as_slice()).await?;
    }
    Ok(())
}

async fn extract(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let db = db::ReadWrite::new(ctx.db.clone());
    let config = WorkerConfig::default();
    let connection: &DatabaseConnection = &ctx.db;
    let extractors = Extractors::default()
        .with_match_batch(config.match_batch)
        .with_detail_connection(connection.clone());
    while extraction::run_step(&db, &extractors, &config).await? {}
    while freshness::run_step(&db, &extractors, &config).await? {}
    let tx = ctx.db.begin().await?;
    let state = freshness::overview(&tx).await?;
    ensure!(
        state.needs_refresh == 0,
        "incomplete SBOM extraction: {state:?}"
    );
    let lag = extraction::lag(&tx).await?;
    ensure!(
        lag.pending_advisories == 0 && lag.failed == 0,
        "incomplete advisory extraction: {lag:?}"
    );
    ensure!(
        state.latest_job.is_none_or(|job| job.failed == 0),
        "refresh job failed"
    );
    Ok(())
}

async fn count(ctx: &TrustifyContext, statement: &str) -> anyhow::Result<i64> {
    Ok(ctx
        .db
        .query_one_raw(sql(statement, []))
        .await?
        .context("missing count")?
        .try_get_by_index(0)?)
}

#[derive(Serialize, FromQueryResult)]
struct TableStorage {
    table_name: String,
    rows: i64,
    /// Includes TOAST data/indexes and the table's auxiliary forks.
    table_bytes: i64,
    index_bytes: i64,
    total_bytes: i64,
}

// Only measure tables present on the revision being benchmarked.
const EVIDENCE_TABLES: [(&str, &str, &str); 6] = [
    (
        "correlation_evidence_row",
        "SELECT count(*) FROM correlation_evidence_row",
        "VACUUM (FULL, ANALYZE) correlation_evidence_row",
    ),
    (
        "correlation_node",
        "SELECT count(*) FROM correlation_node",
        "VACUUM (FULL, ANALYZE) correlation_node",
    ),
    (
        "correlation_evidence_context",
        "SELECT count(*) FROM correlation_evidence_context",
        "VACUUM (FULL, ANALYZE) correlation_evidence_context",
    ),
    (
        "correlation_evidence_context_set_link",
        "SELECT count(*) FROM correlation_evidence_context_set_link",
        "VACUUM (FULL, ANALYZE) correlation_evidence_context_set_link",
    ),
    (
        "correlation_matched_value",
        "SELECT count(*) FROM correlation_matched_value",
        "VACUUM (FULL, ANALYZE) correlation_matched_value",
    ),
    (
        "correlation_confidence_factors",
        "SELECT count(*) FROM correlation_confidence_factors",
        "VACUUM (FULL, ANALYZE) correlation_confidence_factors",
    ),
];

async fn table_storage(ctx: &TrustifyContext) -> anyhow::Result<Vec<TableStorage>> {
    let mut tables = ctx
        .db
        .query_all_raw(sql(
            "SELECT c.relname::text AS table_name, 0::bigint AS rows, \
             pg_table_size(c.oid) AS table_bytes, pg_indexes_size(c.oid) AS index_bytes, \
             pg_total_relation_size(c.oid) AS total_bytes \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() AND c.relkind = 'r' \
             AND c.relname = ANY($1::text[]) ORDER BY c.relname",
            [EVIDENCE_TABLES
                .iter()
                .map(|(name, _, _)| name.to_string())
                .collect::<Vec<_>>()
                .into()],
        ))
        .await?
        .iter()
        .map(|row| TableStorage::from_query_result(row, ""))
        .collect::<Result<Vec<_>, _>>()?;
    for (name, statement, _) in EVIDENCE_TABLES {
        if let Some(table) = tables.iter_mut().find(|table| table.table_name == name) {
            table.rows = count(ctx, statement).await?;
        }
    }
    ensure!(
        tables
            .iter()
            .any(|table| table.table_name == "correlation_evidence_row"),
        "missing evidence table"
    );
    Ok(tables)
}

async fn evidence_storage(ctx: &TrustifyContext) -> anyhow::Result<Value> {
    let as_loaded = table_storage(ctx).await?;
    let compact = match env::var("CORRELATION_BENCH_COMPACT_STORAGE") {
        Ok(value) => value
            .parse::<bool>()
            .context("CORRELATION_BENCH_COMPACT_STORAGE must be true or false")?,
        Err(env::VarError::NotPresent) => false,
        Err(err) => return Err(err.into()),
    };
    let compacted = if compact {
        // Only this test's disposable embedded database is affected, after all timed work.
        for (name, _, statement) in EVIDENCE_TABLES {
            if as_loaded.iter().any(|table| table.table_name == name) {
                ctx.db.execute_unprepared(statement).await?;
            }
        }
        Some(table_storage(ctx).await?)
    } else {
        None
    };
    let total = |tables: &[TableStorage]| tables.iter().map(|table| table.total_bytes).sum::<i64>();
    Ok(json!({
        "as_loaded_total_bytes": total(&as_loaded),
        "compacted_total_bytes": compacted.as_deref().map(total),
        "as_loaded": as_loaded,
        "compacted": compacted,
    }))
}

fn command_output(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new(program).args(args).output()?;
    ensure!(output.status.success(), "{program} {args:?} failed");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

/// Each case gets a fresh database, fixed document bytes, and a single production worker.
#[test_context(TrustifyContext)]
#[rstest]
#[case::sboms_first(true)]
#[case::advisories_first(false)]
#[test_log::test(tokio::test)]
#[ignore = "explicit multi-minute correlation pipeline benchmark"]
async fn correlation_pipeline(
    ctx: &TrustifyContext,
    #[case] sboms_first: bool,
) -> anyhow::Result<()> {
    ensure!(!cfg!(debug_assertions), "run this benchmark with --release");
    ensure!(
        env::var_os("EXTERNAL_TEST_DB").is_none(),
        "benchmark requires isolated embedded PostgreSQL"
    );
    let workload = Workload::from_env()?;
    let documents = Documents::generate(&workload).await?;
    let scenario = if sboms_first {
        "sboms_first"
    } else {
        "advisories_first"
    };
    let db_version: String = ctx
        .db
        .query_one_raw(sql("SELECT version()", []))
        .await?
        .context("missing PostgreSQL version")?
        .try_get_by_index(0)?;
    let db_settings: Value = ctx.db.query_one_raw(sql(
        "SELECT jsonb_object_agg(name, jsonb_build_object('value', setting, 'unit', unit)) FROM pg_settings WHERE name IN ('work_mem', 'shared_buffers', 'max_wal_size', 'checkpoint_timeout', 'jit', 'synchronous_commit', 'max_parallel_workers_per_gather')",
        [],
    )).await?.context("missing PostgreSQL settings")?.try_get_by_index(0)?;
    let (first, second) = if sboms_first {
        (&documents.sboms, &documents.advisories)
    } else {
        (&documents.advisories, &documents.sboms)
    };
    let start = Instant::now();
    let mut measurements = Vec::new();
    eprintln!("Starting {scenario}: {}", serde_json::to_string(&workload)?);
    let stage = Instant::now();
    ingest(ctx, first).await?;
    measurements.push(measure("ingest_initial", stage, first.len(), "documents"));
    let stage = Instant::now();
    extract(ctx).await?;
    measurements.push(measure("extract_initial", stage, first.len(), "documents"));
    let stage = Instant::now();
    ingest(ctx, second).await?;
    measurements.push(measure(
        "ingest_incremental",
        stage,
        second.len(),
        "documents",
    ));
    let stage = Instant::now();
    extract(ctx).await?;
    measurements.push(measure(
        "extract_incremental",
        stage,
        workload.verdicts() * 2,
        "evidence",
    ));
    let stage = Instant::now();
    let db = db::ReadWrite::new(ctx.db.clone());
    let config = WorkerConfig::default();
    while projection::run_step(&db, &config).await? {}
    measurements.push(measure("verdict", stage, workload.verdicts(), "verdicts"));
    let elapsed = start.elapsed();

    // Fewer outputs or failed/deferred work must never look like an improvement.
    let evidence = count(ctx, "SELECT count(*) FROM correlation_evidence").await?;
    let verdicts = count(ctx, "SELECT count(*) FROM correlation_verdict").await?;
    ensure!(
        evidence == i64::try_from(workload.verdicts() * 2)?,
        "unexpected evidence count: {evidence}"
    );
    ensure!(
        verdicts == i64::try_from(workload.verdicts())?,
        "unexpected verdict count: {verdicts}"
    );
    let tx = ctx.db.begin().await?;
    let lag = projection::lag(&tx).await?;
    ensure!(
        lag.pending == 0 && lag.failed == 0,
        "incomplete verdict publication: {lag:?}"
    );
    tx.rollback().await?;
    let storage = evidence_storage(ctx).await?;
    eprintln!(
        "Evidence storage: {} bytes including indexes and shared detail tables",
        storage["as_loaded_total_bytes"]
    );
    let report = json!({
        "workload_version": WORKLOAD_VERSION, "scenario": scenario, "workload": workload,
        "git_commit": command_output("git", &["rev-parse", "HEAD"] )?,
        "git_dirty": !command_output("git", &["status", "--porcelain"])?.is_empty(),
        "rustc": command_output("rustc", &["--version"] )?, "os": OS, "arch": ARCH,
        "machine": env::var("CORRELATION_BENCH_MACHINE").ok(),
        "postgres": db_version, "postgres_settings": db_settings,
        "profile": "release", "workers": config.workers.get(),
        "match_batch": config.match_batch,
        "ingestion_seconds": measurements.iter().filter(|m| m.stage.starts_with("ingest_")).map(|m| m.seconds).sum::<f64>(),
        "extraction_seconds": measurements.iter().filter(|m| m.stage.starts_with("extract_")).map(|m| m.seconds).sum::<f64>(),
        "total_seconds": elapsed.as_secs_f64(), "measurements": measurements,
        "evidence": evidence, "verdicts": verdicts,
        "evidence_storage": storage,
        "timestamp": time::OffsetDateTime::now_utc().unix_timestamp(),
    });
    write_result(&report)
}

/// Print a result, and append it to `CORRELATION_BENCH_OUTPUT` if set.
fn write_result(report: &Value) -> anyhow::Result<()> {
    let report = serde_json::to_string(report)?;
    println!("\nCORRELATION_BENCH_RESULT {report}");
    if let Some(path) = env::var_os("CORRELATION_BENCH_OUTPUT") {
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(file, "{report}")?;
    }
    Ok(())
}

/// Number of batches advisories arrive in, in [`correlation_continuous_import`].
const IMPORT_BATCHES: usize = 10;

/// Advisories arriving in batches while SBOMs already have verdicts, as in a continuous import.
///
/// After each batch, one worker drains all work like `run_extraction_worker`: one step of advisory
/// extraction, SBOM refresh and verdict computation in turn. Besides the time, it reports how
/// often verdicts were computed, the WAL written, and how often all verdicts were invalidated.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
#[ignore = "explicit multi-minute correlation import benchmark"]
async fn correlation_continuous_import(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ensure!(!cfg!(debug_assertions), "run this benchmark with --release");
    ensure!(
        env::var_os("EXTERNAL_TEST_DB").is_none(),
        "benchmark requires isolated embedded PostgreSQL"
    );
    let workload = Workload::from_env()?;
    let documents = Documents::generate(&workload).await?;
    eprintln!(
        "Starting continuous_import: {}",
        serde_json::to_string(&workload)?
    );
    ingest(ctx, &documents.sboms).await?;
    extract(ctx).await?;

    let db = db::ReadWrite::new(ctx.db.clone());
    let config = WorkerConfig::default();
    let connection: &DatabaseConnection = &ctx.db;
    let extractors = Extractors::default()
        .with_match_batch(config.match_batch)
        .with_advisory_config(config.advisory_match, config.advisory_write)
        .with_detail_connection(connection.clone());
    let wal = "SELECT (pg_current_wal_lsn() - '0/0'::pg_lsn)::bigint";
    let revision = "SELECT revision FROM correlation_verdict_revision";
    let (wal_start, revision_start) = (count(ctx, wal).await?, count(ctx, revision).await?);
    let (mut extractions, mut computations) = (0, 0);
    // advisories come in CSAF/OSV pairs, keep them together
    let batch = documents
        .advisories
        .len()
        .div_ceil(2 * IMPORT_BATCHES)
        .max(1)
        * 2;
    let start = Instant::now();
    for advisories in documents.advisories.chunks(batch) {
        ingest(ctx, advisories).await?;
        loop {
            let extracted = extraction::run_step(&db, &extractors, &config).await?;
            let refreshed = freshness::run_step(&db, &extractors, &config).await?;
            let computed = projection::run_step(&db, &config).await?;
            extractions += usize::from(extracted);
            computations += usize::from(computed);
            if !(extracted || refreshed || computed) {
                break;
            }
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    let wal_bytes = count(ctx, wal).await? - wal_start;
    let invalidations = count(ctx, revision).await? - revision_start;

    // Fewer outputs or deferred work must never look like an improvement.
    let verdicts = count(ctx, "SELECT count(*) FROM correlation_verdict").await?;
    ensure!(
        verdicts == i64::try_from(workload.verdicts())?,
        "unexpected verdict count: {verdicts}"
    );
    let tx = ctx.db.begin().await?;
    let lag = projection::lag(&tx).await?;
    ensure!(
        lag.pending == 0 && lag.failed == 0,
        "incomplete verdict publication: {lag:?}"
    );
    // the latest migration tells the schema, and with it the revision, which was measured
    let migration: String = tx
        .query_one_raw(sql("SELECT max(version) FROM seaql_migrations", []))
        .await?
        .context("missing migrations")?
        .try_get_by_index(0)?;
    tx.rollback().await?;
    eprintln!("migration: {migration}");
    eprintln!(
        "continuous_import: {seconds:.3}s, {computations} verdict computations, {extractions} advisory extractions, {wal_bytes} WAL bytes, {invalidations} invalidations of all verdicts"
    );
    write_result(&json!({
        "workload_version": WORKLOAD_VERSION, "scenario": "continuous_import", "workload": workload,
        "batches": IMPORT_BATCHES, "migration": migration,
        "git_commit": command_output("git", &["rev-parse", "HEAD"])?,
        "git_dirty": !command_output("git", &["status", "--porcelain"])?.is_empty(),
        "machine": env::var("CORRELATION_BENCH_MACHINE").ok(),
        "seconds": seconds, "verdict_computations": computations,
        "advisory_extractions": extractions, "wal_bytes": wal_bytes,
        "verdict_invalidations": invalidations, "verdicts": verdicts,
        "timestamp": time::OffsetDateTime::now_utc().unix_timestamp(),
    }))
}

/// Workers divide the advisory queue across overlapping SBOMs.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
#[ignore = "measures committed advisory throughput with overlapping SBOMs"]
async fn advisory_pair_lock_throughput(ctx: &TrustifyContext) -> anyhow::Result<()> {
    measure_advisory_throughput(ctx, 2).await
}

#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
#[ignore = "measures committed advisory throughput with four workers"]
async fn advisory_four_worker_throughput(ctx: &TrustifyContext) -> anyhow::Result<()> {
    measure_advisory_throughput(ctx, 4).await
}

async fn measure_advisory_throughput(ctx: &TrustifyContext, workers: usize) -> anyhow::Result<()> {
    ensure!(!cfg!(debug_assertions), "run this benchmark with --release");
    ensure!(
        env::var_os("EXTERNAL_TEST_DB").is_none(),
        "benchmark requires isolated embedded PostgreSQL"
    );
    let workload = Workload::from_env()?;
    let documents = Documents::generate(&workload).await?;
    ingest(ctx, &documents.sboms).await?;
    // Publication requires current SBOM extraction revisions. Finish the initial
    // refresh before importing advisories so it cannot overwrite their evidence.
    extract(ctx).await?;
    ingest(ctx, &documents.advisories).await?;
    let pending = "SELECT count(*) FROM correlation_extraction_queue";
    let advisories = count(ctx, pending).await?;
    ensure!(
        advisories >= 2,
        "benchmark requires at least two queued advisories"
    );

    let db = db::ReadWrite::new(ctx.db.clone());
    let config = WorkerConfig {
        work_mem: Some(bytesize::ByteSize::mib(256)),
        match_batch: 10_000,
        ..Default::default()
    };
    let connection: &DatabaseConnection = &ctx.db;
    let extractors = Extractors::default()
        .with_match_batch(config.match_batch)
        .with_advisory_config(config.advisory_match, config.advisory_write)
        .with_detail_connection(connection.clone());
    let drain = || async {
        while count(ctx, pending).await? != 0 {
            if !extraction::run_step(&db, &extractors, &config).await? {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        anyhow::Ok(())
    };
    let deadlock_count =
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()";
    let initial_deadlocks = count(ctx, deadlock_count).await?;
    let wal = "SELECT (pg_current_wal_insert_lsn() - '0/0'::pg_lsn)::bigint";
    let reads = "SELECT blks_read FROM pg_stat_database WHERE datname=current_database()";
    let wal_start = count(ctx, wal).await?;
    let read_start = count(ctx, reads).await?;
    let start = Instant::now();
    let drain = tokio::time::timeout(std::time::Duration::from_secs(300), async {
        futures_util::future::try_join_all((0..workers).map(|_| drain())).await
    });
    tokio::pin!(drain);
    let mut timer = tokio::time::interval(std::time::Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (mut lock_wait_samples, mut sbom_guard_wait_samples) = (0_i64, 0_i64);
    loop {
        tokio::select! {
            done = &mut drain => {
                done??;
                break;
            }
            _ = timer.tick() => {
                let waits = ctx.db.query_one_raw(sql(
                    "SELECT count(*) AS waiting, count(*) FILTER (
                        WHERE query LIKE 'SELECT sbom_id FROM correlation_extraction_state%FOR %'
                     ) AS sbom_guard
                     FROM pg_stat_activity
                     WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'",
                    [],
                )).await?.context("missing lock-wait sample")?;
                lock_wait_samples += waits.try_get::<i64>("", "waiting")?;
                sbom_guard_wait_samples += waits.try_get::<i64>("", "sbom_guard")?;
            }
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    let wal_bytes = count(ctx, wal).await? - wal_start;
    let blocks_read = count(ctx, reads).await? - read_start;
    let deadlocks = count(ctx, deadlock_count).await? - initial_deadlocks;
    let evidence = count(ctx, "SELECT count(*) FROM correlation_evidence").await?;
    ensure!(
        evidence == i64::try_from(workload.verdicts() * 2)?,
        "unexpected evidence count: {evidence}"
    );
    ensure!(deadlocks == 0, "observed {deadlocks} deadlocks");
    // Check publication outside the measured queue drain. Each pair of advisories
    // describes the same vulnerability, so each group must produce one verdict.
    let groups = count(ctx, "SELECT count(*) FROM correlation_verdict_dirty_group").await?;
    ensure!(
        groups == i64::try_from(workload.verdicts())?,
        "unexpected dirty group count: {groups}"
    );
    while projection::run_step(&db, &config).await? {}
    let verdicts = count(ctx, "SELECT count(*) FROM correlation_verdict").await?;
    ensure!(verdicts == groups, "unexpected verdict count: {verdicts}");
    write_result(&json!({
        "scenario": "advisory_pair_lock_throughput",
        "workload_version": WORKLOAD_VERSION,
        "workload": workload,
        "workers": workers,
        "advisories": advisories,
        "seconds": seconds,
        "advisories_per_minute": advisories as f64 * 60.0 / seconds,
        "lock_wait_samples": lock_wait_samples,
        "sbom_guard_wait_samples": sbom_guard_wait_samples,
        "deadlocks": deadlocks,
        "wal_bytes": wal_bytes,
        "blocks_read": blocks_read,
        "evidence": evidence,
    }))
}

/// Seed embedded PostgreSQL and save the exact fixture IDs for both builds.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
#[ignore = "seeds the disposable advisory fan-out benchmark database"]
async fn seed_advisory_fanout(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ensure!(
        env::var_os("EXTERNAL_TEST_DB").is_none(),
        "seed the benchmark in an embedded database"
    );
    let snapshot = advisory_fanout_snapshot()?;
    let workload = Workload::from_env()?;
    ensure!(workload.advisory_pairs == 1, "fan-out uses one advisory");
    let documents = Documents::generate(&workload).await?;
    ingest(ctx, &documents.sboms).await?;
    ctx.ingest_read(documents.advisories[1].as_slice()).await?;
    let database = config::Database::from_port(ctx.port)?;
    let status = Command::new("pg_dump")
        .args(["--no-owner", "--host", &database.host])
        .arg("--port")
        .arg(database.port.to_string())
        .args(["--username", &database.username, "--dbname", ctx.db.name()])
        .arg("--file")
        .arg(&snapshot)
        .env("PGPASSWORD", &database.password.0)
        .status()
        .context("run pg_dump for the advisory fan-out fixture")?;
    ensure!(
        status.success(),
        "pg_dump failed for {}",
        snapshot.display()
    );
    Ok(())
}

/// Record the checksum on the unchanged revision using the seeded fixture.
#[test_log::test(tokio::test)]
#[ignore = "records the advisory fan-out checksum from a trusted baseline build"]
async fn record_advisory_fanout_baseline() -> anyhow::Result<()> {
    replay_advisory_snapshot(None).await
}

/// Replay the same advisory and check evidence IDs against the baseline. Run
/// the test binary under an OS RSS measurement so fixture ingestion is excluded.
#[test_log::test(tokio::test)]
#[ignore = "measures high fan-out advisory extraction in embedded PostgreSQL"]
async fn replay_advisory_fanout() -> anyhow::Result<()> {
    let expected = env::var("CORRELATION_BENCH_EXPECTED_EVIDENCE_IDS").context(
        "set CORRELATION_BENCH_EXPECTED_EVIDENCE_IDS to the baseline evidence_ids checksum",
    )?;
    replay_advisory_snapshot(Some(&expected)).await
}

fn advisory_fanout_snapshot() -> anyhow::Result<PathBuf> {
    env::var_os("CORRELATION_BENCH_SNAPSHOT")
        .map(PathBuf::from)
        .context("set CORRELATION_BENCH_SNAPSHOT to the fixture SQL dump path")
}

async fn replay_advisory_snapshot(expected_evidence_ids: Option<&str>) -> anyhow::Result<()> {
    let ctx = TrustifyContext::from_database_dump(advisory_fanout_snapshot()?).await?;
    let result = measure_advisory_fanout(&ctx, expected_evidence_ids).await;
    ctx.teardown().await;
    result
}

async fn measure_advisory_fanout(
    ctx: &TrustifyContext,
    expected_evidence_ids: Option<&str>,
) -> anyhow::Result<()> {
    let workload = Workload::from_env()?;
    let tx = ctx.db.begin().await?;
    let advisory_id: Uuid = tx
        .query_one_raw(sql(
            "SELECT id FROM advisory WHERE identifier = 'BENCH-OSV-00000'",
            [],
        ))
        .await?
        .context("missing benchmark advisory")?
        .try_get_by_index(0)?;
    let config = WorkerConfig {
        work_mem: Some(bytesize::ByteSize::mib(256)),
        match_batch: 10_000,
        ..Default::default()
    };
    config.apply(&tx).await?;
    let start = Instant::now();
    let evidence = Extractors::default()
        .with_match_batch(config.match_batch)
        .extract_for_advisory(advisory_id, &tx)
        .await?;
    let elapsed = start.elapsed();
    let evidence_ids: String = tx
        .query_one_raw(sql(
            "SELECT sum(hashtextextended(id::text, 0)::numeric)::text \
             FROM correlation_evidence WHERE advisory_id = $1",
            [advisory_id.into()],
        ))
        .await?
        .context("missing benchmark evidence")?
        .try_get_by_index(0)?;
    tx.rollback().await?;
    ensure!(
        evidence == workload.verdicts(),
        "expected {} evidence rows, got {evidence}",
        workload.verdicts()
    );
    if let Some(expected) = expected_evidence_ids {
        ensure!(
            evidence_ids == expected,
            "evidence ID checksum differs from baseline: expected {expected}, got {evidence_ids}"
        );
    }
    write_result(&json!({
        "scenario": "advisory_fanout",
        "workload": workload,
        "workers": config.workers.get(),
        "match_batch": config.match_batch,
        "seconds": elapsed.as_secs_f64(),
        "evidence": evidence,
        "evidence_ids": evidence_ids,
    }))
}
