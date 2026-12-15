# Correlation scenarios

The correlation service harness reads `expected*.json` manifests containing advisory paths and
SBOM filename → component node ID → vulnerability → verdict maps. It runs extraction after each
ingestion, in both document orders, then checks the complete verdict map and summary counts.
Empty maps mean no applicable evidence. Explicit `not_affected` and `fixed` remain distinct.
Publisher conventions such as Red Hat `fixed_is_first_fixed` and `versionless_purl` must be named
in a scenario's review; they are not general CSAF rules.

## Scenario status

This table was refreshed against `0f5374a1d` on 2026-10-20, retaining the comparison with local
`main` at `eddf6345c`. The correlation module test run passed 274 tests with no failures or ignored
tests, including all 78 common-harness tests. “Passing” refers to this run and the checked-in
expectations; it does not settle the applicability questions listed below.
Missing RPM epoch means zero; S8's remaining follow-up is additional regression coverage.

These results describe the new correlation engine. Most legacy fundamental-API scenario tests
remain ignored; `main` was compared through source and expectations, not executed separately.

| Scenario | State | Remaining gap or notable change |
|---|---|---|
| [S1 — bind-libs streams](S1_crossstream_bind-libs/README.md) | Passing | Distinguishes fixed, explicit negative, and no verdict |
| [S2 — golang product/scheme](S2_wrongscheme_golang_oci/README.md) | Passing | Official PURL-bearing VEX replaces synthetic bare-name input |
| [S3 — curl wrong product](S3_wrongproduct_hummingbird_curl/README.md) | Passing | Product isolation and explicit statuses |
| [S4 — Satellite/chardet](S4_wrongproduct_satellite_chardet/README.md) | Passing | Unrelated statements produce no verdict |
| [S5 — OpenSSL baseline](S5_positive_baseline_openssl_el8/README.md) | Passing | At-fix correctly yields fixed; focused RPM architecture controls also use these fixtures |
| [S6 — urllib3 OSV](S6_positive_baseline_osv_urllib3/README.md) | Passing | Multiple affected intervals; outside ranges yields no verdict |
| [S7 — Hummingbird package/CPE](S7_cpeonly_node_hummingbird/README.md) | Unresolved | Package identity versus product-context interpretation |
| [S8 — OpenJDK epoch](S8_epoch_mismatch_openjdk/README.md) | Passing | Missing epoch means zero; additional boundary tests would strengthen coverage |
| [S9 — OpenSSL substream](S9_substream_openssl_el8/README.md) | Passing | Own-stream fix selection |
| [S10 — combined SBOM](S10_combined_describing_cpe/README.md) | Passing | Component-level expectations and isolated advisory formats |
| [S11 — Firefox](S11_bareaffected_substream_firefox/README.md) | Passing | Module qualifiers prevent Flatpak negatives leaking to base packages |
| [S12 — Thunderbird](S12_notaffected_ignored_thunderbird/README.md) | Passing | Negative-removal control also confirms no unrelated evidence |
| [S13 — aliasless OSV](S13_aliasless_osv_drop/README.md) | Passing | Native GHSA ID preserved |
| [S14 — Netty](S14_productstatus_versionfilter_netty/README.md) | Passing | Official VEX changes positive component to `netty-codec` |
| [S15 — OpenSSH](S15_versioncmp_rpm_openssh/README.md) | Passing | Mainline-minor fallback changes below-fix `el8_10` to affected; related policy question recorded in S24 |
| [S16 — cross-scheme query](S16_crossscheme_purlquery_golang/README.md) | Passing | Official PURL-bearing VEX; no OCI/Maven leakage |
| [S17 — OCP/kernel/Go](S17_crossproduct_ocp_kernel_go/README.md) | Passing | Unrelated kernel excluded; patched Go fixed |
| [S18 — digests](S18_digest_correlation/README.md) | Focused tests passing | No common verdict manifest; Debian PURL architecture and Debian/BSD range limitations remain |
| [S19 — hardware identifiers](S19_sku_correlation/README.md) | Focused tests passing | No common verdict manifest; wildcard advisory is synthetic |
| [S20 — WAGO CPE ranges](S20_cpe_range_wago/README.md) | Passing | CycloneDX only |
| [S21 — CPE extended attributes](S21_cpe_extended_attributes_beckhoff/README.md) | Passing fixtures | Missing CPE boundary-status handling; CycloneDX only |
| [S22 — third-party OpenSSL CPE](S22_cpe_third_party_openssl_phoenix/README.md) | Passing fixtures | Generic-version range limitation; CycloneDX only |
| [S23 — SUSE codestreams](S23_suse_codestream_openssl/README.md) | Passing with conflict | Broad GA/SP6 context overlap remains |
| [S24 — RHEL 10 minors](S24_rhel10_minor_streams_ubi10/README.md) | Expectations under review | Current fixtures expect fixed evidence from older minors; scenario TODO questions that applicability. CycloneDX only |
| [S25 — CVE packageURL](S25_cve_package_url/README.md) | Passing | CycloneDX only |
| [S26 — CVE cpeApplicability](S26_cve_cpe_applicability_kernel/README.md) | Passing | CycloneDX only |
| [S27 — identifier synonyms](S27_cve_identifier_synonyms_log4j/README.md) | Passing | CycloneDX only; relevant to resolving S7 |
| [S28 — fixed then regression](S28_fixed_then_regression/README.md) | Passing | Explicit regression overrides inferred fix |
| [S29 — provider precedence](S29_provider_weighting/README.md) | Passing | Provider aliases and temporary context covered |
| [S30 — curl cross-product](S30_crossproduct_curl_notaffected/README.md) | Passing | Renamed from `main`'s original S18 |

## Lightwell OSV scenarios

Spec-first scenarios for Red Hat Lightwell remediated builds ([TC-7587], [TC-7616]).
See [lightwell_CLARIFICATION.md](lightwell_CLARIFICATION.md) for how the checked-in fixtures
map to TC-7616 Suites A – E and for the open clarifications (CLAR-1 – CLAR-4).

**Current expectations (2026-12-15).** All sixteen scenarios are regenerated by
`tools/pipeline/generate.mjs` under the agreed decisions (`tools/lightwell-decisions.json`, export of
2026-12-14): Lightwell is remediation-only (R1), builds are offered only to their exact base (D1),
cumulative per base, lowest sufficient build per CVE (D3), withdrawn advisories absent (D5). Each
`expected-remediation.json` now also carries `scores` (CVSS per advisory and the CVE record `base_score`) and
`pages` (SBOM list, SBOM Packages and Vulnerabilities tabs, Package list and details, Vulnerability details,
`/purl/recommend` and the remediation report), with each page's severity picked the way trustify-ui does
today. The Debezium scenario is a negative test: Lightwell shares nothing about a Red Hat
package.

Unlike the numbered
scenarios, these are named `lightwell_<behaviour>_<subject>` — behaviour first, subject last and
dropped when the scenario covers the whole dataset. They carry no catalog index.

Every expectation is generated from the OSV schema and `lightwell-osv/docs/README.md` using that
repo's own `tools/check_ranges.py` (`in_range` + `comparator`), independently of Trustify, and is
then measured against Trustify. Each README pins snapshot `ae0cbae` (2026-11-13, 288 advisories)
and `--rule scoped`. Advisories are vendored verbatim from that snapshot, or reused from
`etc/test-data/osv/`; `versions[]` is never stripped on disk.

| Scenario | State | What it encodes |
|---|---|---|
| [woodstox](lightwell_woodstox/README.md) | Passing | Three remediated branches: disjoint intervals, coverage gaps, `introduced: "0"` sentinel, scoped ecosystem (consolidates 4 prior scenarios) |
| [cross-branch per CVE](lightwell_crossbranch_per_cve_logback/README.md) | Passing | **Defect:** suppression is per upstream CVE, not per advisory |
| [bundled upstream](lightwell_bundled_upstream_spring-expression/README.md) | Passing | 6 upstream IDs collapse to one verdict, losslessly |
| [PEP 440 local version](lightwell_pep440_local_version_pypdf2/README.md) | Passing | `+rhlw.N` sorts above its base |
| [build collision — disjoint CVEs](lightwell_build_collision_jackson_core/README.md) | Passing | One base, two successive builds, disjoint CVE sets (TC-7616 C-1 – C-3) |
| [superseded rebuild — same CVE](lightwell_superseded_rebuild_assertj/README.md) | Passing | One base re-fixing the same CVE with no `withdrawn`/`related` (TC-7616 C-4 – C-5) |
| [withdrawn lifecycle](lightwell_withdrawn_logback/README.md) | Passing | Negative: withdrawn advisory ignored, and nothing upstream names `logback-classic`, so no version is affected; `1.5.16.rhlw-00003` carries its CVEs (rule 6) |
| [triple build — overlapping CVEs](lightwell_triple_build_httpclient5/README.md) | Passing | One base, three successive builds, mixed `introduced`, overlapping CVEs |
| [cross-branch — PyPI awscli](lightwell_crossbranch_awscli/README.md) | Passing | 26 remediated bases on PyPI (`+rhlw.1` local version), multi-SBOM cross-branch |
| [flavour qualifier — guava](lightwell_flavor_qualifier_guava/README.md) | Fixture only | `-jre` / `-android` builds never cross flavours (exact base); `X.Y.Z.jre-rhlw-N` sorts **below** its base, so builds are matched by string; padded bases |
| [padded base — commons-net](lightwell_padded_base_commons-net/README.md) | Fixture only | Two-component bases with padded builds (`3.6` → `3.6.0.rhlw-00001`) |
| [`.Final-rhlw` suffix — netty-all](lightwell_suffix_final_netty-all/README.md) | Fixture only | `.Final-rhlw-N` builds on seven bases; only exact bases get a build |
| [withdrawn, no replacement — zookeeper](lightwell_withdrawn_no_replacement_zookeeper/README.md) | Fixture only | Withdrawn `3.4.14` advisory with nothing on its base; two builds on `3.8.3` give two report rows; `introduced: "0"` ranges no longer make older versions affected (R1) |
| [negative: Red Hat rebuild — Debezium 3.6](lightwell_rh_csaf_agree_debezium_3_6/README.md) | Fixture only | Real Red Hat SPDX SBOM: `mariadb-java-client@3.5.3.redhat-00001` lies inside two LW ranges by version but Lightwell shares nothing (D8, R1); affected only through upstream and Red Hat CSAF (`debezium:3`) |

The *Fixture only* scenarios (vendored from `lightwell-osv` `5ed9e38`, 2026-12-10) carry
`expected-remediation.json` + CDX SBOMs for `tools/check-lightwell-core.mjs` and `tools/lightwell-explorer.html`,
but are not yet registered in the Rust tests. The guava, netty-all and zookeeper ones also vendor upstream CVEs that
no RHLW advisory fixes (`CVE-2020-8908`, `CVE-2014-0193`, `CVE-2019-0201`, `CVE-2024-51504`, `CVE-2025-58457`), which must
always come back with `lw_fixed: []` and stay in `unremediated_cves`. The `bundled upstream` spring-expression scenario
carries two more (`CVE-2026-41852`, affected even on `5.3.18.rhlw-00010`, and `CVE-2022-22950`, fixed upstream).
The other ten run in the service harness in both ingestion orders and both SBOM formats, and again
through the deprecated purl API in
[`modules/fundamental/src/correlation/test.rs`](../../../modules/fundamental/src/correlation/test.rs),
which derives its expectations from the same `expected.json` rather than restating them.

Three defects these scenarios record are to be filed upstream against `lightwell-osv`; see the
`woodstox` README (coverage-gap and scoped-ecosystem sections), `crossbranch_per_cve` and
`suffix_detection` READMEs. Two more are recorded by the build-collision fixtures
(`lightwell_build_collision_jackson_core` CLAR-1 caveat, `lightwell_superseded_rebuild_assertj`
missing `withdrawn`); see [lightwell_CLARIFICATION.md](lightwell_CLARIFICATION.md) §5. The
withdrawn lifecycle (`lightwell_withdrawn_logback`, rule 6) and the `awscli`/`httpclient5` cross-branch patterns are additional coverage, not upstream defects. The
related Maven ordering guard lives in
[`modules/ingestor/tests/version/mavenver.rs`](../../../modules/ingestor/tests/version/mavenver.rs).

## Current coverage

The [service harness](../../../modules/correlation/src/service/test.rs) covers 27 scenarios through
39 manifests (78 ingestion-order tests). S7 is the only numbered scenario without accepted
new-engine coverage. S18 (digests) and S19 (hardware identifiers) have separate extractor and
service tests, but no full-verdict manifests in the common harness.

The eleven `lightwell_*` scenarios above add eleven further manifests, all in both formats and both
ingestion orders.

All migrated original scenarios cover both CycloneDX and SPDX. S20–S22 and S24–S27 currently
cover CycloneDX only. S23, S28, and S29 cover both formats. The original S18 curl cross-product
scenario is now S30; S18 now identifies the digest scenario.

Historical legacy-engine result tables have been replaced by reviews. S7 and S11 retain their
legacy `expected.json` files as historical artifacts, not accepted new-engine expectations.
The harness registers these reviewed manifests in both ingestion orders and both SBOM formats:

- S11 `expected-reviewed.json`: mainline Firefox affected, EUS exact-fix Firefox fixed.
- S12 `expected-control.json`: no verdict after removing all negative assertions from the synthetic control.

S11 also has evidence-level controls for base, matching-module, and different-module packages,
including identifier queries and both extraction directions. S12 has an additional extractor
test requiring the control to produce no PURL evidence.
Keep the S12 original and control in separate cases/databases because their document IDs match.

## Changes from the original scenarios

Legacy expectations used `not_affected` for "not reported", including fixed builds and unrelated
statements. The new manifests distinguish `fixed`, explicit `not_affected`, and no verdict, and
identify the component receiving each verdict.

S2, S14, and S16 use official PURL-bearing VEX documents in place of the synthetic bare-name
advisories used by the legacy tests. S14's positive component consequently changes from
`netty-codec-http` to `netty-codec`. These cases do not establish support for the original bare-name
matching path. S15 also changes the below-fix `el8_10` expectation to `affected` under the configured
mainline-minor fallback policy. S24's current expectations also accept fixed evidence from older
mainline minors, but its review now questions that applicability. Passing those expectations does
not settle the policy.

RPM architecture matching now rejects mismatched binary architectures while allowing source-package
assertions and unspecified architectures. A focused test using S5 fixtures checks both extraction
directions and identifier queries. This rule applies to RPM PURLs; it does not resolve the Debian
PURL architecture limitation in S18.

Most scenario tests of the deprecated fundamental APIs remain ignored. Passing the new service
harness does not establish that those legacy endpoints satisfy the migrated expectations.

## Remaining gaps

- S7 needs an accepted interpretation of package-associated product CPEs, consistent with S27's
  identifier-synonym handling.
- S8 has a regression-coverage follow-up: add at/above-fix controls with omitted, explicit zero,
  and nonzero epochs. RPM already defines missing epoch as zero; there is no unresolved policy.
- S18 still exposes architecture-insensitive Debian PURL matching and unsupported Debian/BSD range
  comparison; the RPM architecture rule does not cover these packages.
- S21 lacks CPE `first_*`/`last_*` status handling; S22 retains a generic-version range limitation.
- S23 accepts an affected verdict with a conflict for `openssl` / CVE-2025-9230 because broad GA and
  SP6 product contexts both match. More precise applicability remains a separate concern.
- S24 needs a decision on statements from other mainline minors. Its current manifest accepts fixed
  evidence for glibc / CVE-2026-0915 from 10.1 and krb5-libs / CVE-2025-3576 from 10.0 on a 10.2
  system, while its TODO calls for no evidence in those cases. Reconcile the policy and expectations,
  and review the related mainline-minor fallback in S15.
- S18/S19 need common full-verdict manifests, and the CycloneDX-only cases lack SPDX counterparts.
- No registered scenario manifest expects `under_investigation`. The harness invokes extraction
  directly, so it does not verify worker scheduling, retries, or update/deprecation lifecycle behavior.

## Validation

```sh
cargo test -p trustify-module-correlation --locked -- --test-threads=4
cargo fmt --all -- --check
```

A passing verdict does not alone prove every contributing evidence row is correctly scoped;
the S12 control guards against that limitation. Existing focused PURL extractor tests retain
assertions on chosen streams, ranges, statuses, and contexts. Product-scoping and qualifier fixes
should retain evidence-level regressions alongside the verdict checks.
