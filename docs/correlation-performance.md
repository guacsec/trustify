# Correlation performance measurements

`modules/correlation/tests/performance.rs` is an ignored integration benchmark of
the production ingestion, durable extraction, and verdict publication services.
It uses a fresh embedded PostgreSQL database for each scenario. It needs no server,
downloaded advisory dataset, or existing database. The first build and PostgreSQL
installation may need network access.

## Run

Build first so compilation is separate from the measurement:

```sh
cargo test --release -p trustify-module-correlation --test performance --no-run
```

Run both scenarios sequentially and append their results to a JSON Lines file:

```sh
RUST_LOG=error CORRELATION_BENCH_OUTPUT=/tmp/correlation-results.jsonl \
  cargo test --release -p trustify-module-correlation --test performance \
  -- --ignored --nocapture --test-threads=1
```

The default workload targets a combined 5–10 minute run; actual duration depends on
the machine and database configuration. It performs fixed work, without sleeps or
time-based repetition. A faster implementation therefore finishes sooner.
Calibrate the dimensions once for your machine, then keep them unchanged when
comparing revisions.

Each scenario contains:

- 60 CycloneDX SBOMs, each with 1,000 distinct versioned Cargo packages.
- 500 CSAF/OSV advisory pairs: two sources reporting the same CVE and targeting
  the same 20 packages. OSV uses version ranges; CSAF uses exact versions and
  includes remediation records.
- Exactly 1,200,000 persisted evidence rows and 600,000 published verdicts.

`sboms_first` classifies the SBOMs, then measures extraction of new advisories
against those SBOMs. `advisories_first` drains the initial advisory queue, then
measures extraction of new SBOMs against those advisories. Both end by computing
and publishing all verdicts, including their counts and remediation snapshots.

Filter to one direction when investigating that path:

```sh
RUST_LOG=error cargo test --release -p trustify-module-correlation \
  --test performance sboms_first -- --ignored --nocapture --test-threads=1
```

For a quick correctness check of both scenarios:

```sh
RUST_LOG=error \
CORRELATION_BENCH_CONFIG='{"sboms":2,"packages":20,"advisory_pairs":4,"targets_per_advisory":5}' \
  cargo test --release -p trustify-module-correlation --test performance \
  -- --ignored --nocapture --test-threads=1
```

`CORRELATION_BENCH_CONFIG` accepts any subset of those four fields, with defaults
for the rest. All counts must be positive and `targets_per_advisory` cannot exceed
`packages`. Scaling `sboms` changes the evidence and verdict counts linearly;
changing `packages` changes identifier cardinality and match density too.

## Timings and comparison

Each scenario prints a `CORRELATION_BENCH_RESULT` JSON record and optionally
appends the same record to `CORRELATION_BENCH_OUTPUT`. Records include the Git
commit, dirty state, compiler/OS/architecture, workload version and dimensions,
PostgreSQL version and settings, worker settings, verified output counts,
ingestion/extraction totals, total seconds, and stage timings:

| Stage | Work measured |
|---|---|
| `ingest_initial` | Ingest and commit the first set of documents |
| `extract_initial` | Drain its advisory extraction queue and SBOM refresh jobs |
| `ingest_incremental` | Ingest and commit the second set of documents |
| `extract_incremental` | Match, scope, deduplicate, and persist all evidence |
| `verdict` | Resolve evidence, serialize snapshots, and publish verdicts/counts |

Database setup/migrations and document generation happen before the timer. Output
count verification and writing the result happen after it. Service transaction
commits and extraction completion checks are included. No background worker runs
during ingestion; stage boundaries isolate the work that changed.

The benchmark checks exact evidence/verdict counts, empty queues, no failed refresh
jobs, and current verdicts. Failed or deferred work fails the benchmark instead of
producing a misleading successful timing. The separate manual performance
benchmarks remain ignored.

Extract a CSV for a spreadsheet or trend chart:

```sh
jq -r '[.git_commit, .scenario, .total_seconds,
        (.measurements[] | select(.stage == "ingest_initial") | .seconds),
        (.measurements[] | select(.stage == "extract_initial") | .seconds),
        (.measurements[] | select(.stage == "ingest_incremental") | .seconds),
        (.measurements[] | select(.stage == "extract_incremental") | .seconds),
        (.measurements[] | select(.stage == "verdict") | .seconds)] | @csv' \
  /tmp/correlation-results.jsonl
```

Columns are commit, scenario, total seconds, and the five stages in table order.
Compare the same scenario, workload version, dimensions, release profile,
PostgreSQL version, machine, and settings. Keep the machine otherwise idle and run
several repetitions; compare medians rather than treating a single timing as a
regression threshold. A fresh database is used each time, but OS filesystem caches
are not flushed. Keep results outside the repository to avoid marking it dirty.
Set `CORRELATION_BENCH_MACHINE` to a stable machine label when collecting results
from several machines; that label is included in every record.

This workload covers PURL matching, cross-source CVE grouping, shared evidence
details, and remediation snapshots. It does not measure CPE/digest matching, HTTP,
remote downloads, or contention between concurrent importers and workers. It uses
one worker and PostgreSQL's embedded-test settings, independently of Compose.
`EXTERNAL_TEST_DB` is rejected to keep the workload isolated.

## Continuous import

`correlation_pipeline` computes verdicts once, after all extraction. In production,
advisories keep arriving while verdicts already exist, and the worker interleaves
extraction with verdict computation. `correlation_continuous_import` measures that:

1. It ingests and extracts the SBOMs.
2. It ingests the advisories in 10 batches.
3. After each batch, one worker drains all work like `run_extraction_worker`: one
   step each of advisory extraction, SBOM refresh and verdict computation, until
   none is left.

The timing excludes the SBOMs' ingestion and extraction (step 1). It uses the same
`CORRELATION_BENCH_CONFIG`, and its result records report:

- `seconds`: the time from the first batch until all verdicts are current.
- `verdict_computations`: how often an SBOM's verdicts were computed.
- `wal_bytes`: the WAL written.
- `verdict_invalidations`: how often the verdicts of all SBOMs were invalidated.

```sh
RUST_LOG=error \
CORRELATION_BENCH_CONFIG='{"sboms":10,"packages":1000,"advisory_pairs":200,"targets_per_advisory":20}' \
  cargo test --release -p trustify-module-correlation --test performance \
  correlation_continuous_import -- --ignored --nocapture
```

To compare with another revision, copy `tests/performance.rs` into a worktree of
it and run the same command there.

## Evidence storage

Every result includes `evidence_storage`: per-table row counts and PostgreSQL
allocated sizes, plus their combined total. This includes `correlation_evidence`,
`correlation_evidence_context`, and, where present, `correlation_evidence_context_set_link`,
`correlation_matched_value` and `correlation_confidence_factors`. `table_bytes` includes TOAST storage and its
indexes; `index_bytes` counts the table's own indexes. `total_bytes` includes both.
Verdict snapshots and unrelated database tables are excluded.

For a before/after comparison, enable a second measurement after `VACUUM FULL`
rebuilds those tables and indexes:

```sh
RUST_LOG=error CORRELATION_BENCH_COMPACT_STORAGE=true \
CORRELATION_BENCH_OUTPUT=/tmp/correlation-storage.jsonl \
  cargo test --release -p trustify-module-correlation --test performance \
  advisories_first -- --ignored --nocapture --test-threads=1
```

This reports both as-loaded and compacted sizes for the same 1.2 million evidence
rows. Measurement and compaction run after the timed pipeline and validation, only
in the disposable embedded database. The generated workload and existing timing
boundaries are unchanged. Compare totals including all evidence tables; comparing only
`correlation_evidence` would omit the shared details and context links. The synthetic workload's
repetition determines the savings, so these figures are not a prediction for every
production dataset.

### Measured migration result

With the default workload's 1,200,000 evidence rows, PostgreSQL 17.2 on macOS
ARM64, applying `m0002760_correlation_evidence_details/up.sql` to the base
revision (`fae850832`) gave these sizes after compacting both layouts:

| Evidence storage | Before | After |
|---|---:|---:|
| Tables, including TOAST | 559.4 MiB | 276.3 MiB |
| Indexes | 93.4 MiB | 93.4 MiB |
| **Combined** | **652.8 MiB** | **369.7 MiB** |

The combined reduction was **43.4% (283.1 MiB)**, including the two new tables:
2,000 distinct matched values and one distinct set of confidence factors.
As-loaded sizes were 678.8 MiB before and 369.8 MiB after the migration.
The migration took 10.0 seconds in this run.

This comparison used the same database and evidence rows, not separately generated
datasets. The row count and sum of hashes of each row's canonical JSONB
representation matched before migration and through `correlation_evidence_detail`
after migration. Compaction and this integrity check ran outside pipeline timings.
These figures measure evidence storage, excluding verdict snapshots, WAL, and
temporary disk space needed while migrating.

When changing document generation or measurement boundaries, bump
`WORKLOAD_VERSION` and establish a new baseline. To measure an older revision,
carry the identical benchmark onto that revision; do not compare different
workload versions as an implementation speedup.

## Peak memory during advisory extraction

The benchmark uses a fresh embedded PostgreSQL instance for each run. Make
`pg_dump` and `psql` available on PATH and leave `EXTERNAL_TEST_DB` unset. Seed a
snapshot once so the baseline and candidate see the same generated IDs.

```sh
export CORRELATION_BENCH_SNAPSHOT=/tmp/advisory-fanout.sql
export CORRELATION_BENCH_CONFIG='{"sboms":160,"packages":1000,"advisory_pairs":1,"targets_per_advisory":1000}'
cargo test --release -p trustify-module-correlation \
  --test performance -- seed_advisory_fanout --ignored --exact
cargo test --release -p trustify-module-correlation --test performance --no-run
```

Build the unchanged baseline and the candidate with the same benchmark code.
Run each test executable under `/usr/bin/time -v` on Linux or
`/usr/bin/time -l` on macOS, with the same snapshot and workload configuration.

1. Run the baseline with `--ignored --exact record_advisory_fanout_baseline --nocapture`.
2. Set `CORRELATION_BENCH_EXPECTED_EVIDENCE_IDS` to the baseline's `evidence_ids` checksum.
   Run the candidate with `--ignored --exact replay_advisory_fanout --nocapture`.

Each run uses one worker and a 10,000-match batch target, checks the evidence
count, and rolls back its writes so the next run sees the same data. The candidate
also fails if the evidence IDs differ from the baseline. The reported extraction
time starts after snapshot restoration. Compare process RSS with the same setup
for both builds.

### Advisory concurrency

Each advisory runs in one transaction. Writers take a shared SBOM extraction-state
lock and an exclusive transaction lock per SBOM and advisory pair. Full SBOM
refreshes take the exclusive extraction-state lock.

After acquiring each new set of pair locks, the writer copies the existing
evidence IDs, source assertions and context set references for those pairs
into a PostgreSQL temporary table. All later batches for those pairs reuse
the table. The `(advisory_id, sbom_id)` index keeps each load scoped to those
pairs. The writer drops the table before publishing verdict groups. Rollback
discards it together with the evidence changes.

Budget PostgreSQL temporary storage for each active advisory. The table and
its primary key grow with the number of existing matches and the size of their
source assertions. PostgreSQL uses its session's `temp_buffers` for temporary
relations. During a replay, measure `pg_total_relation_size('pg_temp.advisory_existing_evidence')`
in the extraction session before the table is dropped. A concurrent index build
during migration also needs disk space for both the new and old indexes until
the replacement is valid.

The evidence and context triggers collect changed verdict groups in a temporary
table. At the end of extraction the writer updates each affected SBOM revision
once and publishes its dirty groups. Rollback discards both evidence and pending
groups. The write budget defaults to 6 MiB per worker.

Compare alternating runs of the baseline and candidate binaries on disposable
PostgreSQL. Both workers process advisories that match the same set of SBOMs.
Use `correlation_continuous_import` to check routine ingestion with one worker.

```sh
CORRELATION_BENCH_CONFIG='{"sboms":8,"packages":120,"advisory_pairs":12,"targets_per_advisory":80}' \
  cargo test --release -p trustify-module-correlation --test performance \
    -- --ignored --exact advisory_pair_lock_throughput --nocapture
```

### Replay against a populated local database

The ignored `advisory_replay` test runs the advisory extractor against real
advisory IDs in an existing database. Set `CORRELATION_PROFILE_DATABASE` to the
local database URL and `CORRELATION_PROFILE_IDS` to a comma-separated list of
advisory UUIDs. The test sets `work_mem` to 4 MB, uses one transaction per advisory
for all writes, and rolls each transaction back. It reports the extraction time,
produced evidence count, and a digest over the stored evidence rows excluding
creation timestamps. It does not start the queue worker or publish verdicts.

```sh
cargo test --release -p trustify-module-correlation --test advisory_replay \
  -- --ignored --exact replay_advisories --nocapture
```

Copy the replay test into the upstream comparison checkout and build both
executables with identical release settings. Alternate the executable order
across five repetitions. Run with `CORRELATION_PROFILE_WORKERS=1` and `4` using
the same advisory sequence and PostgreSQL instance. Sample process resident
memory and PostgreSQL aggregate resident memory simultaneously. Count shared
memory once and compare the peak of the combined samples as well as each
process's peak. A run above 120% of the respective upstream peak fails the
memory gate. Check PostgreSQL sort spill and temporary relation sizes separately
from the RAM measurements.

The ignored `sbom_replay` test does the same for refreshing SBOMs, with SBOM UUIDs in
`CORRELATION_PROFILE_IDS`. Its digest only covers the evidence of current advisories, which is
what verdicts are computed from. Equal digests of two revisions mean equal verdict inputs. To
measure on a database larger than memory, limit the memory and IOPS of its container.

Use different advisory IDs that touch overlapping SBOMs. This checks
evidence equality and resource use. Use the committed-throughput probe for
queue drain timing and retries.

Advisory PURL extraction stages matched ranges and claim details in PostgreSQL
temporary tables, then streams SBOM targets separately. Each staged claim and
range is transferred once into anonymous files in the server's temporary
directory. Cache misses reread these files locally. The Rust cache, spool index,
node-resolution, and write-batch thresholds together account for 54 MiB of
estimated payload per worker. Measure process RSS separately to capture allocator
overhead, database driver buffers, scoping, serialization, and individual
vulnerability groups. When the server's temporary directory is backed by RAM,
include the spool files in its memory measurement.
