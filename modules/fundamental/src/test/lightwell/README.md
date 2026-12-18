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
  test::lightwell:: -- --test-threads=2
```

Run only the database-free harness checks:

```bash
cargo test --lib -p trustify-module-fundamental --all-features \
  test::lightwell:: -- \
  --skip lightwell_sbom_advisories_ \
  --skip lightwell_isolation_contexts_do_not_share_data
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

Implemented: **136 endpoint cases** — 9 request profiles ×15 scenarios (135) + encoded-PURL focused case (1). Active/resolved advisory (30), SBOM list (15), PURL details (15), PURL encoded (1), vulnerability details (15), SBOM packages (15), PURL list (15), recommend (15), recommend report (15). See `cases.rs` coverage registry for per-field ownership and `LIGHTWELL_ENDPOINT_TEST_PLAN.md` §3 for request definitions.

All 19 assertion kinds from the fixture schema are now mapped to endpoint owners; no silent skipped assertions remain. The strict report-row comparator is exercised by `recommend_report` against actual API responses, not just harness unit tests.

These are API/source-data tests, not browser or UI aggregation tests. Passing input-data tests does not prove the UI selects, deduplicates, counts, or renders those inputs correctly — that limitation is recorded explicitly per plan §1.
