# Lightwell endpoint tests

## Start with one test

Open `mod.rs`, pick the Httpclient5 case of `lightwell_sbom_advisories_active`, and follow:

```text
sbom_advisories::run
  → load validated fixtures, read configuration, ingest manifest documents
  → build expectations from fixtures
  → call the advisory endpoint for each scenario SBOM
  → decode_response: save bytes, check HTTP status, deserialize
  → check_response:
       match finding identities (including duplicates and unexpected entries)
       check statuses and source/selected scores
       check missing findings, Applied evidence, and fix versions
       check advisory providers
  → save evidence and fail once if any checks failed
```

A test is **one endpoint/request profile × one scenario**, not one SBOM workflow.
`rstest` registers each named case separately; `test_context` creates a fresh database,
storage, caller and cache for each. Active and `include_resolved=true` requests are
separate tests. Neither consumes the other test's results.

## File map

| File | Responsibility |
|---|---|
| `mod.rs` | Named endpoint cases; fixture inventory and actual test-discovery guards |
| `setup.rs` | Isolated context, required configuration, manifest-only ingestion |
| `fixture.rs` | Load and validate both expected JSON files |
| `fixture/schema.rs` | JSON data types, including the closed set of assertion kinds |
| `fixture/report.rs` | Cross-check report rows, case assertions and counts against component fixes |
| `fixture/applied.rs` | Check installed fixes against published builds, advisory documents and related SBOMs |
| `expected.rs` | Translate fixture verdicts/statuses and selected-score references |
| `endpoints/sbom_advisories.rs` | Request runner and explicit endpoint checks |
| `endpoints/sbom_advisories/response.rs` | Returned API fields and HTTP/JSON decoding |
| `compare.rs` | Score tolerance and strict, order-insensitive report-row comparison |
| `evidence.rs` | Mismatch formatting, raw responses, captured logging and optional artifacts |
| `cases.rs` | Small coverage inventory; does not execute README assertions |

Expected values come from the two scenario JSON files and advisory input documents.
Scenario READMEs explain the rules but are not parsed or required by the tests.
The fixture loader checks input validity and matching manifests; it does not prove
full semantic equivalence of the two JSON files.

## Run

From the repository root, run one independently registered endpoint/scenario case:

```bash
env -u EXTERNAL_TEST_DB -u EXTERNAL_TEST_DB_BOOTSTRAP \
  TRUSTD_RECOMMEND_PATTERNS='^(.+)[.+-]rhlw[.-][0-9]+$' \
  cargo test --lib -p trustify-module-fundamental --all-features \
  test::lightwell::lightwell_sbom_advisories_active::case_12_lightwell_triple_build_httpclient5 \
  -- --exact --nocapture
```

Use `cargo test --lib -p trustify-module-fundamental --all-features test::lightwell:: -- --list`
to discover names if cases are reordered. In CI, where `cargo-nextest` is installed,
`-E 'test(lightwell_sbom_advisories_active) & test(lightwell_triple_build_httpclient5)'`
selects this case without its numeric index.

Run all Lightwell tests, including diagnostic endpoint failures:

```bash
env -u EXTERNAL_TEST_DB -u EXTERNAL_TEST_DB_BOOTSTRAP \
  TRUSTD_RECOMMEND_PATTERNS='^(.+)[.+-]rhlw[.-][0-9]+$' \
  cargo test --lib -p trustify-module-fundamental --all-features \
  test::lightwell:: -- --test-threads=1
```

Run only the database-free harness checks:

```bash
cargo nextest run --all-features --profile ci \
  -E 'test(/test::lightwell::/) and not test(/test::lightwell::lightwell_[^:]+::case_/) and not test(lightwell_isolation_contexts_do_not_share_data)'
```

`TRUSTD_RECOMMEND_PATTERNS` is mandatory for endpoint runs and is injected into
`Config`; there is no fallback. Unit tests pass parser inputs directly, without
mutating environment variables. Report limits stay at 10,000 packages / 20,000 candidates.

## Read a failure

Captured test output shows concise mismatch lines (SBOM/component/CVE/check +
expected/actual) only on failure; success is silent. Full evidence JSON and raw
responses are printed only with `RUST_LOG=trustify_module_fundamental::test::lightwell=debug`
or via `LIGHTWELL_EVIDENCE_DIR` artifact (unique run directory with
`findings.json` + `response-*.bin`). CI preserves triage via artifact download
rather than scrollable log.

- `FIXTURE_ERROR`, `CONFIG_ERROR`, `SETUP_ERROR`: inputs/setup failed.
- `HTTP_ERROR`, `RESPONSE_SCHEMA_ERROR`: this response could not be evaluated;
  later requests are still checked.
- `VALUE_MISMATCH`: the returned data disagrees with a fixture expectation.

A mismatch is not automatically a confirmed product bug. Inspect the raw response
and fixture rule before deciding whether the product, contract interpretation, or
harness needs correction. Never rewrite actual values to make a test pass.

## Coverage boundary

CI runs all **145 endpoint cases** with `TRUSTD_RECOMMEND_PATTERNS='^(.+)[.+-]rhlw[.-][0-9]+$'`: nine profiles across 16 scenarios plus one encoded-PURL case. The profiles cover active and resolved advisories, SBOM lists and packages, PURL lists and details, vulnerability details, recommendations and remediation reports. The independent checks include a database isolation test, which the database-free command above also excludes.

The ordinary recommendation selects the highest eligible cumulative build. The report assigns each outstanding CVE to its lowest eligible fixing build. An installed fix displays as Applied in vulnerability views and contributes no report row. For example, Jackson `00005` only has a report row for the remaining CVE fixed by `00006`.

In `expected-remediation.json`, each installed component's `applied_fixes` maps CVEs to the advisory that first fixed them on the same base and flavor. An omitted map is empty. Jackson `00006` inherits four fixes from `00005` and adds one of its own. The fixture check reconstructs this mapping from the detailed advisory inputs and version order, and checks the Applied verdicts and related SBOMs. A separate test verifies the inputs against the advisory files.

In each compact component's `remediation_report`, `status` is `recommended` when rows exist and `none` otherwise. `fixed_version` is the highest target **among the report rows**. It can differ from the ordinary recommendation when a later rebuild adds no fixes. `fixes` lists the CVEs assigned to that row; `carries` includes earlier fixes carried by the build. `remediated_cves` is the union of row CVEs. `unremediated_cves` contains the remaining affected CVEs.

The report comparator checks both impact counts, each selected SBOM's distinct package and CVE counts (including zeros), and exact package rows. `found_in` uses manifest filenames in both fixtures; ingestion maps these to the API's UUIDs. `cases.rs` lists endpoint coverage. Case descriptions and assertions do not each register a separate endpoint test.

These are API/source-data tests, not browser or UI aggregation tests. Passing input-data tests does not prove the UI selects, deduplicates, counts, or renders those inputs correctly — that limitation is recorded explicitly per plan §1.
