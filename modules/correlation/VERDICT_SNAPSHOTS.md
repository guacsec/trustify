# Published verdict storage

Each published row holds the entire resolved verdict, including explanations.
Pages read the published generation even if evidence changes or refresh fails.
Filtering, ordering, counts and pagination still use relational columns. Only
selected rows are decoded. The API and the eligibility rules stay the same.

## Coordinated upgrade and rollback

Migration `m0003010_compress_verdicts` **discards all published verdicts** on
both upgrade and downgrade. It also clears counts, incremental group work
and progress, resets completion and retry state, and advances the publication
revision. It preserves documents, evidence, node mappings and extraction work.
The migration switches the empty snapshot column between JSONB and bytea.
There is no conversion job.

1. Drain API instances and workers for a maintenance window. The migration
   needs exclusive locks. Old and new binaries require different schemas.
2. Run `trustd db migrate` with the new binary. For rollback, run the SeaORM
   down migration for m0003010 before starting the previous version.
3. Restart matching API instances and verdict workers. SBOMs show unknown
   freshness until workers publish new generations from the available evidence.
   A missing generation must never be treated as a clean security report.
   Pending extraction still takes precedence.
4. Monitor the verdict backlog, failures, free space and combined application
   and database memory during the rebuild. Keep peak memory within 120% of
   the comparable baseline. Check a previously populated SBOM and one with
   zero findings after they become current.

```sql
SELECT status, count(*) FROM correlation_verdict_freshness GROUP BY status;
```

## Format and dictionary

V1 starts with ASCII TV, a format byte (1), a dictionary byte (1), and the
uncompressed size as a big-endian u32. One checksummed Zstandard level 3
frame follows. The maximum uncompressed size per verdict is 64 MiB. Unknown
versions, invalid sizes and corrupt frames fail the operation. The change
detector hashes the typed JSON before compression with SHA-256.

The 64 KiB v1 dictionary comes from public repository scenarios with synthetic
identifiers. Treat released dictionaries as immutable. To train a future
version, use only public fixtures and Python 3.14 or newer. From the workspace
root run the following commands.

```sh
RUST_LOG=error TRUSTIFY_PUBLIC_VERDICT_SAMPLES=1 cargo test --locked \
  -p trustify-module-correlation --lib service::test::scenario:: \
  -- --nocapture --test-threads=1 > /tmp/fixtures.log 2>&1
python3 modules/correlation/src/snapshot/train.py /tmp/new.zdict < /tmp/fixtures.log
```

Assign a new dictionary version and retain decoders for all published versions.
Never train a distributed dictionary on deployment data.
