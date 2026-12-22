# Correlation

Links SBOM components to advisory vulnerability assertions through evidence,
then resolves the evidence into verdicts.

See [ADR 00023](../../docs/adrs/00023-correlation-engine.md) for the design.

## Runtime capability

Correlation is compiled in and enabled by default. Start the API server with
`--disable-correlation` or set `TRUSTD_DISABLE_CORRELATION=true` to disable it.
Configuration is resolved at startup; restart the process to change it and configure
API replicas consistently.

When enabled, `/.well-known/trustify` includes `correlation` in its `capabilities`
array. When disabled, it omits that entry, correlation handlers reject requests
with HTTP 422 and `CapabilityDisabled`, and the extraction and refresh worker
does not run. The correlation UI hides the corresponding controls and requests.
A read-only instance can still advertise correlation and serve stored results;
it never starts the worker.

Disabling correlation preserves evidence, settings, queued ingestion work, and refresh jobs.
Ingestion continues to enqueue extraction work while correlation is disabled.
Re-enabling resumes processing both ingestion work and existing refresh jobs.
SBOM and advisory ingestion, browsing, and the existing fundamental APIs remain
available independently of this capability.

### Worker tuning

`--correlation-workers` (`TRUSTD_CORRELATION_WORKERS`, default `1`) sets the number of workers
of an instance, with `0` meaning one per CPU available to the process. Workers of all instances
claim different work: advisories of the extraction queue, documents of the refresh job, and SBOMs
to compute verdicts for. Each worker uses a database connection for as long as it processes a
document, plus short ones to publish its progress. Computing verdicts uses two: one reads the
SBOM's evidence from a snapshot, the other writes the verdicts.

Evidence writes don't wait for a verdict computation. The computation publishes what its snapshot
saw, and the SBOM stays pending, so a change during a computation leads to another one.

One worker per CPU is primarily meant for a [dedicated worker](#dedicated-worker), in a container
with CPU and memory limits. Most of the work happens in the database, so the CPUs of the host
don't limit it. Each worker needs memory for the document it processes, `work_mem` applies per
worker, and in the API server the workers share the connection pool with the API requests.

`--correlation-work-mem` (`TRUSTD_CORRELATION_WORK_MEM`, e.g. `256MiB`) sets PostgreSQL's
`work_mem` for the worker's transactions only (`SET LOCAL`). Matching packages with many
statements, such as the kernel of a RHEL SBOM, aggregates millions of rows, which spill to disk
with PostgreSQL's default of 4 MB. When unset, the database's setting applies.

### Dedicated worker

By default, the API server runs the correlation worker in-process. To scale the worker apart
from the API, run it as its own process and disable it in the API servers:

```shell
trustd api --disable-correlation-worker
trustd worker --job correlation --correlation-workers 4
```

`trustd worker` takes the same database (`--db-*`), read-only database (`--db-ro-*`),
notification and worker tuning options as the API server. Any number of worker processes can
run side by side.

## API

### Get correlation verdicts for an SBOM

```shell
http GET localhost:8080/api/v3/correlation/sbom/{sbom_id}
```

Example:

```shell
http GET localhost:8080/api/v3/correlation/sbom/550e8400-e29b-41d4-a716-446655440000
```

The verdict response is a page, ordered ascending by component node ID and vulnerability ID.
Every item contains the complete evidence for one verdict. All SBOM correlation lists accept
`offset` (default `0`), `limit` (default `25`), and `total` (default `false`). A zero limit returns
no items; use `limit=0&total=true` for a count-only request. Without `total=true`, `total` is
JSON `null` and the server skips computing the count. The configured pagination maximum
applies; excessive limits return HTTP 400 with `X-Pagination-Max-Limit`.

```shell
http GET localhost:8080/api/v3/correlation/sbom/{sbom_id} offset==25 limit==25 total==true
http GET localhost:8080/api/v3/correlation/sbom/{sbom_id} limit==0 total==true
```

Response shape (each item is a complete verdict):

```json
{
  "items": [],
  "total": null,
  "freshness": {
    "status": "unknown",
    "generation": null,
    "completed_at": null,
    "required_revision": 1,
    "completed_revision": null
  }
}
```

The verdict envelope also includes `freshness`: `status` (`current`, `stale`, or `unknown`),
`generation`, `completed_at`, `required_revision`, and `completed_revision`. Unknown means no
completed computation exists; an empty page is not evidence of no findings in that state.
SBOM metadata remains available from `GET /api/v3/sbom/{id}`.

### Verdicts, remediations, and unmatched components

Default verdicts are materialized asynchronously, one row per component and vulnerability.
A worker walks complete evidence groups in bounded batches and atomically publishes each
SBOM's verdicts, evidence, remediation details, explanations, and completion metadata. Reads
and counts use the last completed generation without rerunning the resolver. Temporary
resolution previews and identifier queries remain computed on demand.

Verdict pages accept `node_id`, `vulnerability_id`, `status`, and `include_explanation=true`.
Ordering is ascending by node ID and vulnerability ID with PostgreSQL C collation. Totals are
optional and cached by generation and filters. Offset pagination is stable within an unchanged
generation; compare `freshness.generation` to detect replacement between requests. Unknown query
parameters are ignored. Invalid UUID syntax returns 404; unknown UUIDs return empty pages with
unknown freshness.

Remediations remain attached to their source advisory evidence. There is no separate SBOM
`/remediations` endpoint. The UI shows one remediation directly in the verdict row and several
as an expandable list, deduplicated within each advisory. Zero remediations means none reported,
which is distinct from an explicit no-fix-planned statement.

`GET /api/v3/correlation/sbom/{id}/unmatched` retains independent pagination and optional cached
totals. It lists nodes without evidence, excluding the root, in node ID order, with optional
`node_id`. This collection reflects extraction rather than the published verdict generation.

`GET /api/v3/sbom?verdict_status=affected&verdict_vulnerability_id=CVE-2024-1234` finds SBOMs
with a matching published verdict. Both optional filters apply to the same verdict, combine
with existing SBOM filters, and run before pagination. Each SBOM appears once. Filtered items
include `correlation` freshness; this operation requires correlation enabled and both SBOM and
advisory read permissions. Searches include stale completed results. During a backlog, no
matches means no matches in completed results, not an assurance of no affected SBOMs.

The freshness overview includes `verdict_lag` with `pending`, `failed`, and `oldest_pending_at`.
Pending includes in-flight computation and global invalidations even before workers process
them. Failed work is a subset of pending work and retries automatically. Input changes invalidate
snapshots transactionally. Alias and other shared metadata changes invalidate a global revision;
workers discover this backlog without synchronously queuing every SBOM. Resolver upgrades must
bump the database resolver version and revision together; older workers cannot acknowledge it.

A verdict is current only when its inputs and extraction are current. Pending advisory extraction
conservatively marks verdicts stale because affected SBOMs are not yet known. Recomputing from
stale evidence cannot make a verdict current. Failed computation keeps the previous generation.
The UI polls freshness and backlog, reports failures, and offers to load a newer generation
without automatically replacing expanded rows.

Migration `m0002610` installs snapshot tables and invalidation metadata. It backfills only work
metadata; existing SBOMs start uncomputed and the worker processes them asynchronously. It does
not resolve verdicts inside the migration. Deploy matching backend and UI versions together.

See [published verdict storage](VERDICT_SNAPSHOTS.md) for the m0003010 upgrade, verdict rebuild and rollback.

### Query advisories by identifier

```shell
http GET localhost:8080/api/v3/correlation/query kind==cpe q=='cpe:2.3:o:wago:wago_os_linux:4.8.9:*:*:*:*:*:*:*'
```

CPEs are matched against the CPE patterns (and version ranges) of advisories.
CPE 2.2 URIs (`cpe:/o:wago:wago_os_linux:4.8.9`) are accepted as well.

## Freshness and background refresh

SBOMs and advisories are extracted on different paths. Advisory extraction is incremental:
each ingested advisory is matched against the existing SBOMs through a durable queue. SBOM
extraction is a full replacement against all advisories. It is handled by refresh jobs,
for newly ingested SBOMs and for SBOMs outdated by a settings change alike.

The **Background extraction** section of the **Correlation status** page shows pending
advisory ingestion changes, the oldest pending enqueue time, and changes waiting
for retry. For example, ingesting 2000 advisories queues 2000 changes; the advisory count
reaches zero only after every extraction has committed, including those with no matches.
Counts include work currently running and failures. They count ingestion events, so
re-ingesting a document can queue another change. Deleted documents are acknowledged
without extraction because they no longer need results.

Ingestion and queue insertion commit together. Workers claim events with PostgreSQL row
locks and acknowledge them in the same transaction as evidence updates. Restarting,
missed notifications, and change-log retention cannot discard work. Multiple API instances
can process different events; failures roll back evidence and retry after 30 seconds
without blocking other events. Notifications wake the worker, with a one-second polling
fallback. Refresh jobs also get a turn during continuous ingestion.

Only current advisories have evidence. Ingesting a later revision of an advisory deprecates
the earlier ones, whose statements never take part in a verdict. Whenever the deprecation of
an advisory changes, it is queued: the worker removes the evidence of a deprecated one, and
extracts one which is current again because its later revision was deleted. Until then, that
advisory is missing from the verdicts, as with any queued advisory. The removal is retried
later while another transaction, e.g. an SBOM refresh, still writes evidence of the advisory.

Zero ingestion lag means all committed ingestion work visible at `checked_at` has been
handled. It does not mean matching settings are current or that external advisory feeds
are up to date. Both ingestion lag and the matching-settings status below must be checked.

The **Correlation status** page counts SBOMs as current, outdated, or not yet checked,
and lists the documents needing refresh. Each SBOM counts once, including those with
zero matching evidence. The overview reads revision counters rather than scanning evidence.
Counters are spread across 64 buckets per revision to reduce contention during concurrent ingestion.

Creating/deleting a matching option, or changing its key, publisher, or value, increments
a global extraction revision. This conservatively makes all previously extracted SBOMs
outdated, even for a publisher-specific change. Changing only the reason does not invalidate
results. Provider aliases still take effect during verdict resolution without extraction.

Whenever an SBOM is unchecked or outdated, the worker schedules a refresh job automatically;
there is no manual action. At most one job is active, but workers of all instances extract its
documents in parallel, each claiming a different document. It uses the stored document data; it
does not download or ingest documents again. Each document's evidence and context links are
replaced atomically, including when there are no remaining matches. A job processes unchecked
documents first, so SBOMs ingested during a long refresh are picked up by the running job.
Failures retain previous results and stay in the backlog; a new job retries them 30 seconds
after a job with failures finished. Jobs resume after restart. If matching settings change
during a job, it finishes the documents in flight, becomes superseded, and a job for the new
settings is scheduled.

Active jobs report their `remaining` documents and an `estimated_completion_at`,
extrapolated from the job's average rate so far. Document sizes vary, so this is a rough
estimate; it is absent until the first document has been processed. While documents are extracted, the job
also reports them as `current`, with their start times. A worker's progress commits only with
its document, so workers publish their current document from a separate, short transaction.

Freshness describes matching settings, not completion of newly ingested advisory events.
Partial advisory extraction does not mark an outdated SBOM current. A read of an SBOM result
uses one database snapshot for evidence and freshness. Stored results remain visible with
an outdated/unchecked indicator until a full extraction succeeds.

The API exposes:

- `GET /api/v3/correlation/freshness`: exact counts, settings revision, observation time,
  active/latest job summaries, and `extraction_lag` with `pending_advisories`,
  `failed`, `oldest_pending_at`, and the advisories being extracted as `current`. `failed` is a
  subset of pending changes. A missing
  `extraction_lag` from an older server means unavailable, rather than caught up.
- `GET /api/v3/correlation/freshness/sbom`: paginated SBOMs; optional `status=current|stale|unknown`,
  defaulting to outdated and unchecked documents together.
- `GET /api/v3/correlation/refresh/{id}`: job progress, remaining documents, estimated
  completion, and failures, paginated with `offset`/`limit`.

These endpoints require `read.advisory`.
Document lists use the usual `offset`, `limit`, and `total` parameters, with a maximum page size
of 1000 for refresh-job failures. The freshness SBOM list uses the configured pagination
maximum; excessive limits return HTTP 400 with `X-Pagination-Max-Limit`. Its optional total
comes from maintained revision counters and is not cached. Resolution previews and batched
verdict counts include `freshness` with `status`,
`required_revision`, `completed_revision`, and `completed_at`. Absent completion is unknown.
The UI polls every five seconds while visible and preserves previously loaded data on errors.

Migration `m0002570` preserves evidence and initializes existing SBOMs as unchecked. Settings
changes schedule background refreshes automatically. Downgrading removes freshness metadata and jobs while retaining
the evidence, including any changes made by completed refreshes. Deploy backend and UI together.

Migration `m0002590` installs durable ingestion tracking and queues all existing SBOMs and
advisories once, because earlier processing had no durable acknowledgement. Expect an initial
backlog after upgrading. Downgrading removes the ingestion queue while preserving evidence.

Migration `m0002620` stops queuing SBOMs for ingestion extraction and removes their queued
events: their unchecked or outdated state already schedules a refresh job. Downgrading
requeues never-extracted SBOMs.

Migration `m0003000` queues advisories whose deprecation changes. It does not remove the evidence
already stored for deprecated advisories: verdicts ignore it, and it goes away with the next
refresh of each SBOM. Refreshing all SBOMs, by pausing and resuming processing, removes all of it.
PostgreSQL reuses the space, but doesn't return it to the file system. After a downgrade, do the
same: the previous version doesn't extract an advisory which becomes current again.

### Compact node keys and upgrades

Migration `m0002980` assigns a UUIDv7 to each distinct SBOM and node name in the
derived data. Evidence, published verdicts and dirty groups share that key. The
`correlation_evidence` and `correlation_verdict` views expose the original node names.
Evidence IDs still derive from those names. For storage measurements include the
`correlation_node` dictionary, `correlation_evidence_row`, `correlation_verdict_row`
and their indexes. Deleting the SBOM removes its dictionary entries.

Schedule a maintenance window for upgrade or downgrade. Stop ingestion and all
server and worker replicas, take a backup, and check free space for rewriting both
tables, their indexes, temporary sort files and WAL. Run the normal SeaORM migration
once. It takes exclusive locks and preserves evidence, context links, published
snapshots, queue entries and pending verdict revisions. Check the row counts and
run `ANALYZE` on the rewritten tables before starting the matching server version.
For rollback, stop replicas again and run the down migration before starting the old
version. It restores textual node keys from the dictionary. No document reimport
is required in either direction.

Advisory workers register distinct node names in bounded batches. When workers use
a separate connection for shared details, a failed extraction may leave unused
dictionary entries for that SBOM. Retries reuse them. Evidence and pending verdict
changes still roll back together.

To replay a pre-upgrade database locally, set `CORRELATION_PROFILE_COMPACT_SAMPLE=1`
along with `CORRELATION_PROFILE_DATABASE`, `CORRELATION_PROFILE_IDS` (comma-separated
advisory UUIDs) and `CORRELATION_PROFILE_WORKERS`. Run
`cargo test --release -p trustify-module-correlation --test advisory_replay -- --ignored --nocapture`.
Each replay builds transaction-local copies of the selected evidence and node keys,
times extraction, reports a digest over the logical rows, and rolls back. Leave the
sample variable unset for migrated databases. Compare equivalent samples and use
the committed performance tests separately to measure new writes and lock waits.

`cargo xtask generate-dump` drains the advisory queue and SBOM refresh jobs after ingestion
and before writing the database dump. The dump includes correlation evidence and completion metadata. If any
extraction remains pending or has failed, generation fails before exporting the dump.
Use `cargo xtask generate-dump --no-correlation` to skip extraction and retain queued work
for processing after the dump is restored.

## Verdict resolution

All applicable evidence remains visible. Eligible statements are compared in this fixed order:

1. **Provider relationship:** same resolved provider, same unverified provider name,
   providerless, then other or unresolved provider.
2. **Assertion origin:** stated or explicit default, then inferred, publisher interpretation,
   or unknown origin.
3. **Original match confidence:** higher first.
4. **Status:** affected, fixed, not_affected, then under_investigation.
5. **Stable evidence reference:** selects deterministically between equivalent statements.

Each criterion takes precedence over every later criterion. For example, low-confidence inference
from the component's provider takes precedence over a high-confidence direct statement from another
provider. Within one provider tier, a direct regression takes precedence over an inferred earlier fix.
There are no configurable weights or rankings. Duplicates cannot accumulate influence.

Recommended and zero-confidence statements remain visible but do not select a verdict. Match
confidence must be finite and within [0, 1]. Without eligible evidence, the verdict is `none`,
confidence is zero, and there is no selected statement.

Verdicts retain `confidence`, the selected statement's original match confidence, and `has_conflict`.
Any eligible statement giving a different status sets the conflict flag, even in a lower provider
tier. Conflict does not reduce match confidence; confidence measures the match rather than agreement
between sources.

The UI explains the product-match multiplier using its source confidence and CPE wildcard
multiplier, including intermediate rounding. A confirmed product can still reduce confidence:
confirmation establishes compatibility, while the source and matching method determine the
multiplier. These values are matching heuristics, not vulnerability probabilities. Older stored
evidence lacks this breakdown; re-extract correlation evidence to record it. Scores are unchanged.

### Provider identity

The provider is who supplied the SBOM component; document authors are not providers. An explicit
component supplier wins over upstream identity, so a distribution's patched build of another
vendor's software prefers that distribution's assertions. Missing component suppliers can inherit the product
supplier. Distribution/build and package namespace mappings precede this fallback; a configured
upstream CPE mapping is only used afterward. Unresolved explicit suppliers remain unidentified.

Names require exact configured aliases after case/whitespace normalization and removal of the
SPDX `Organization:` prefix to resolve to a provider. Without an alias, an assertion stating the
same name as the component still counts as an unverified match, unless both
sides resolve to different providers. Namespace identities trim trailing slashes. CVE organization IDs
and CNA/ADP container identities are preserved per assertion. Explicit alias mappings can join
names, namespaces, organization IDs, PURL namespaces, distributions, and CPE vendors. Conflicting
identities are diagnosed rather than guessed. Red Hat and SUSE mappings are seeded.

### Provider aliases, explanations, and temporary context

`/api/v3/correlation/provider-alias` supports GET/POST; `/{id}` supports PUT/DELETE,
using the correlation-option permissions. Alias changes immediately re-resolve current evidence.
Extraction interpretation options still require re-extraction.

Ordinary SBOM and identifier GETs accept `include_explanation=true`. SBOM GETs also accept
`node_id` and `vulnerability_id`; identifier GETs accept `provider` and `vulnerability_id`.
Explanations include the component and source providers, attribution diagnostics, every evidence
item in precedence order, the winning and strongest opposing evidence, and the first deciding
criterion. Each item reports its provider relationship, origin, original confidence, outcome
(selected, supporting, conflicting, or non-voting), and selection reason.

POST `/api/v3/correlation/preview` recalculates using temporary context without saving changes:

```json
{
  "target": {"kind": "identifier", "identifier": {"kind": "purl", "value": "pkg:generic/library@1.0"}},
  "resolution": {
    "include_explanation": true,
    "component_provider": "https://supplier.example"
  }
}
```

The target may instead be `{"kind":"sbom","sbom_id":"…"}`. Resolution accepts optional
`node_id` (SBOM only), `vulnerability_id`, and `product_context` (CPEs or RPM PURLs for identifier
queries only). An explicit component provider overrides automatic supplier resolution for that
request only. Contextual queries retain the extraction product-compatibility rules.

Counts use the same resolver with batched provider inputs. The UI retains **Why this verdict?**,
provider alias editing, and temporary context previews. It labels the selected match confidence as
**Confidence** and displays conflicts separately. Explanations describe the current calculation;
`resolution_revision` fingerprints the resolver version, aliases, and resolution context.

### Removal of weighting: breaking changes

The weight-policy endpoints, policy scopes and inheritance, and all multiplier controls are removed.
`ResolutionRequest.overrides` is replaced by the standalone `component_provider` field; policy
`group_id` is removed. Obsolete request fields return HTTP 400. Weight-policy routes return HTTP 404.

Responses no longer contain `decision_weight`, factors, weighted status totals, effective settings,
policy origins, opposing weights, or confidence penalties. `policy_revision` is replaced by
`resolution_revision`. Explanations report `status`, `deciding_criterion`, and readable `reason`;
evidence items use `provider_relationship`, `outcome`, and `selection_reason`.

Deploy the matching backend and UI together. Existing evidence is resolved with the new rules on
its next read; this change requires no re-ingestion or re-extraction.

### Existing data

`m0002530` adds supplier/source metadata and provider aliases. Existing component suppliers
cannot be reconstructed safely from document authors. Re-ingest the original documents through
a path that actually replaces their stored assertions and packages, then re-extract evidence
to recover metadata; a duplicate-upload response or re-extraction alone does not restore
information ingestion discarded. Rolling back `m0002530` removes its metadata and bridge views,
while preserving evidence and its distinct source providers.
