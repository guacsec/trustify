# lightwell_negative_test_build — rhlw-looking version with no advisory

`ch.qos.logback:logback-core` has three Lightwell advisories on three bases: `1.5.9.rhlw-00031` (CVE-2024-12798, CVE-2024-12801, CVE-2026-10532), `1.5.16.rhlw-00002` (CVE-2026-10532) and `1.5.18.rhlw-00003` (CVE-2026-1225). `1.5.16.rhlw-00022` looks like a Lightwell build but no advisory names it, so Lightwell shares nothing about it. This scenario isolates that negative case as a standalone test.

## Rules applied

Expected results follow the decisions export of 2026-12-14 (`tools/lightwell-decisions.json`), computed by `tools/lightwell-core.js` with `policy: "remediation-only"` and hand-checked:

- **Lightwell never marks a package affected.** RHLW advisories only offer remediations. Affected / not affected comes from upstream records, matched the way Trustify's loaders do: OSV/GHSA by purl; a CVE record by `packageURL`, or by a Maven `collectionURL` with a `group:artifact` `packageName`. A CVE record that names only a product affects no package.
- **Lightwell matches on the base only:** an installed version is on a base when it equals the advisory's `backport_base_version` string, or when it is a build an advisory publishes for that base (mapped back to its base, never matched by range). Every other version, including `X.redhat-N` rebuilds, gets nothing from Lightwell.
- **What an installed build carries:** if a live advisory publishes it as `remediated_version`, the CVEs of every live advisory on its base whose build is at or below it, ordered by rhlw number; those CVEs are `fixed` (Applied). A build number no live advisory publishes (withdrawn or skipped) carries nothing and is treated as a plain version.
- **What is offered:** for each affected CVE, every active build on the same base (and flavour) above the installed version that carries it (`lw_fixed`, lowest first). Any one of them resolves the finding, so a package with several fixing builds still counts as one package with a remediation. This applies to the base and to an installed build alike: an installed build is offered the higher builds for the CVEs it does not carry.
- **Remediation report:** each CVE sits under the lowest build that fixes it (the first `lw_fixed` entry), so the report lists each such build with the CVEs it is the lowest fix for.
- **Withdrawn advisories remain visible** under Related Advisories for the CVEs they explicitly name, just like withdrawn GHSA records. They establish no base or build and provide no fix credit or recommendation.
- **One severity per CVE in every view:** across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it; a CVE with no score anywhere is `unknown`. Scores are computed from the vectors in the upstream OSV/GHSA `severity`, CVE record `metrics` and CSAF `scores` using `cvss-rs` (CVSS 4.0 includes Exploit Maturity per [TC-5626](https://github.com/guacsec/trustify/pull/2569); excluding CSAF `cvss_v4`). Lightwell never supplies a severity.

## Data

Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`).

Lightwell advisories (remediation only):

| Advisory | base | remediated_version | CVEs | withdrawn |
|---|---|---|---|---|
| `RHLW-2026-07e5370d09e5a6f8` | `1.5.9` | `1.5.9.rhlw-00031` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 | — |
| `RHLW-2026-666a4e7d1066f856` | `1.5.16` | `1.5.16.rhlw-00002` | CVE-2026-10532 | — |
| `RHLW-2026-730f8211b080b586` | `1.5.18` | `1.5.18.rhlw-00003` | CVE-2026-1225 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2024-12798 | `maven/ch.qos.logback/logback-core` | `[1.4.0, 1.5.13)`, `[0, 1.3.15)` | `1.3.15`, `1.5.13` | `advisories/CVE-2024-12798.cve.json`, `advisories/GHSA-pr98-23f8-jwxv.json` |
| CVE-2024-12801 | `maven/ch.qos.logback/logback-core` | `[1.4.0, 1.5.13)`, `[0, 1.3.15)` | `1.3.15`, `1.5.13` | `advisories/CVE-2024-12801.cve.json`, `advisories/GHSA-6v67-2wr5-gvf4.json` |
| CVE-2026-10532 | `maven/ch.qos.logback/logback-core` | `[0, 1.5.34)` | `1.5.34` | `advisories/CVE-2026-10532.cve.json`, `advisories/GHSA-jhq6-gfmj-v8fx.json` |
| CVE-2026-1225 | `maven/ch.qos.logback/logback-core` | `[0, 1.5.25)` | `1.5.25` | `advisories/CVE-2026-1225.cve.json`, `advisories/GHSA-qqpg-mvqg-649v.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2024-12798 | 5.9 medium (4.0) | CVE-2024-12798: 5.9 medium (4.0)<br>GHSA-pr98-23f8-jwxv: 5.9 medium (4.0) |
| CVE-2024-12801 | 2.4 low (4.0) | CVE-2024-12801: 2.4 low (4.0)<br>GHSA-6v67-2wr5-gvf4: 2.4 low (4.0) |
| CVE-2026-10532 | 2.9 low (4.0) | CVE-2026-10532: 2.9 low (4.0)<br>GHSA-jhq6-gfmj-v8fx: 2.9 low (4.0) |
| CVE-2026-1225 | 1.8 low (4.0) | CVE-2026-1225: 1.8 low (4.0)<br>GHSA-qqpg-mvqg-649v: 1.8 low (4.0) |

Version ordering for `maven/ch.qos.logback/logback-core` (Maven): `1.5.16` < `1.5.16.rhlw-00002` < `1.5.16.rhlw-00022`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_1_5_16_rhlw_00022.cdx.json` | `logback-core-1_5_16_rhlw_00022` | `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022` | Negative: rhlw-looking version that no advisory names. Nothing from Lightwell; status from upstream only |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `1.5.16.rhlw-00022` | — | `none` | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_1_5_16_rhlw_00022.cdx.json` | 2 (2 low) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_1_5_16_rhlw_00022.cdx.json` | `1.5.16.rhlw-00022` | 2 (2 low) | 2 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_1_5_16_rhlw_00022.cdx.json` | 2 (2 low) | CVE-2026-10532 | 2.9 low (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | — | 1 | 1 | `1.5.16.rhlw-00022`: vendor —, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.16.rhlw-00022`: vendor —, upstream `1.5.25` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022` | 2 (2 low) | 2 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022` | CVE-2026-10532 | 2.9 low | — | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | — | `1.5.25` |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2024-12798 | 5.9 medium (4.0, CVE-2024-12798) | CVE-2024-12798 (CVE record), GHSA-pr98-23f8-jwxv (OSV) | RHLW-2026-07e5370d09e5a6f8 |  |
| CVE-2024-12801 | 2.4 low (4.0, CVE-2024-12801) | CVE-2024-12801 (CVE record), GHSA-6v67-2wr5-gvf4 (OSV) | RHLW-2026-07e5370d09e5a6f8 |  |
| CVE-2026-10532 | 2.9 low (4.0, CVE-2026-10532) | CVE-2026-10532 (CVE record), GHSA-jhq6-gfmj-v8fx (OSV) | RHLW-2026-07e5370d09e5a6f8, RHLW-2026-666a4e7d1066f856 | `sbom_1_5_16_rhlw_00022.cdx.json` affected |
| CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | CVE-2026-1225 (CVE record), GHSA-qqpg-mvqg-649v (OSV) | RHLW-2026-730f8211b080b586 | `sbom_1_5_16_rhlw_00022.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **0** SBOMs with recommendations, **0** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_1_5_16_rhlw_00022.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| (none) |  |  |  |  |

## Cases

- **C-1 — Negative build without an advisory:** `1.5.16.rhlw-00022` gets nothing from Lightwell. CVE-2026-10532 is not Applied (although `1.5.16.rhlw-00002` fixes it), there is no Lightwell build to suggest, and the report is `none`. CVE-2026-10532 and CVE-2026-1225 are `affected` through the upstream ranges only, and no Lightwell advisory appears as a source or remediation for this component.

## Notes and open questions

- Build numbers between named builds are treated as skipped, not as published builds (decided 2026-12-15). `1.5.16.rhlw-00022` is a synthetic version kept on purpose as a negative case: no advisory names it, so Lightwell must say nothing about it.
- `GHSA-qqpg-mvqg-649v` (CVE-2026-1225, `logback-core` `[0, 1.5.25)`) was vendored on 2026-12-15 with `vendor.py --only`. Before that, CVE-2026-1225 was affected only through its CVE record's `packageName: "logback-core"`, which Trustify does not turn into a package (no Maven `collectionURL`).

## References
- LW advisories: `advisories/RHLW-2026-07e5370d09e5a6f8.json`, `advisories/RHLW-2026-666a4e7d1066f856.json`, `advisories/RHLW-2026-730f8211b080b586.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2024-12798.cve.json`, `advisories/CVE-2024-12801.cve.json`, `advisories/CVE-2026-10532.cve.json`, `advisories/CVE-2026-1225.cve.json`, `advisories/GHSA-6v67-2wr5-gvf4.json`, `advisories/GHSA-jhq6-gfmj-v8fx.json`, `advisories/GHSA-pr98-23f8-jwxv.json`, `advisories/GHSA-qqpg-mvqg-649v.json`
- SBOMs: `sbom_1_5_16_rhlw_00022.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)

