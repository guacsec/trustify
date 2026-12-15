# lightwell_superseded_rebuild_assertj — a rebuild advisory for the same CVE on the same base

`org.assertj:assertj-core` has two Lightwell advisories on base `3.24.2` for the same CVE-2026-24400: `3.24.2.rhlw-00001` and its rebuild `3.24.2.rhlw-00002`. The lowest build that fixes the CVE is the recommendation, so `3.24.2` is offered `00001`, and both builds count as Applied.

## Rules applied

Expected results follow the decisions export of 2026-12-14 (`tools/lightwell-decisions.json`), computed by `tools/lightwell-core.js` with `policy: "remediation-only"` and hand-checked:

- **Lightwell never marks a package affected.** RHLW advisories only offer remediations. Affected / not affected comes from upstream records, matched the way Trustify's loaders do: OSV/GHSA by purl; a CVE record by `packageURL`, or by a Maven `collectionURL` with a `group:artifact` `packageName`. A CVE record that names only a product affects no package.
- **Lightwell matches on the base only:** an installed version is on a base when it equals the advisory's `backport_base_version` string, or when it is a build an advisory publishes for that base (mapped back to its base, never matched by range). Every other version, including `X.redhat-N` rebuilds, gets nothing from Lightwell.
- **What an installed build carries:** if a live advisory publishes it as `remediated_version`, the CVEs of every live advisory on its base whose build is at or below it, ordered by rhlw number; those CVEs are `fixed` (Applied). A build number no live advisory publishes (withdrawn or skipped) carries nothing and is treated as a plain version.
- **What is recommended:** for each affected CVE, the lowest build on the base above the installed version that carries it (`lw_fixed`). This applies to the base and to an installed build alike: an installed build is offered the lowest higher build for the CVEs it does not carry. The remediation report lists each such build with the CVEs it is the lowest fix for.
- **Withdrawn advisories are ignored:** no base, no build, no CVE credit, and not listed under Related Advisories.
- **CVSS scores** come from the upstream OSV/GHSA `severity`, CVE record `metrics` and CSAF `scores`, computed from the vector as Trustify does (`cvss-rs`, CVSS 4.0 base metrics only). Each page picks the severity the way trustify-ui and the backend do today (see "Expected — UI pages"). RHLW advisories never contribute.

## Data

Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`).

Lightwell advisories (remediation only):

| Advisory | base | remediated_version | CVEs | withdrawn |
|---|---|---|---|---|
| `RHLW-2026-e6ec7dddaa32b002` | `3.24.2` | `3.24.2.rhlw-00001` | CVE-2026-24400 | — |
| `RHLW-2026-6c476562c22a0e5c` | `3.24.2` | `3.24.2.rhlw-00002` | CVE-2026-24400 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2026-24400 | `maven/org.assertj/assertj-core` | `[1.4.0, 3.27.7)` | `3.27.7` | `advisories/CVE-2026-24400.cve.json`, `advisories/GHSA-rqfh-9r24-8c9r.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-24400 | 8.2 high (4.0) | CVE-2026-24400: 8.2 high (4.0)<br>GHSA-rqfh-9r24-8c9r: 8.2 high (4.0) |

Version ordering for `maven/org.assertj/assertj-core` (Maven): `3.24.1` < `3.24.2` < `3.24.2.rhlw-00001` < `3.24.2.rhlw-00002` < `3.25.0`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_3_24_1.cdx.json` | `assertj-core-3_24_1` | `pkg:maven/org.assertj/assertj-core@3.24.1` | Below the base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_3_24_2.cdx.json` | `assertj-core-3_24_2` | `pkg:maven/org.assertj/assertj-core@3.24.2` | Base: recommended `3.24.2.rhlw-00001` (lowest build that fixes the CVE) |
| `sbom_3_24_2_rhlw_00001.cdx.json` | `assertj-core-3_24_2_rhlw_00001` | `pkg:maven/org.assertj/assertj-core@3.24.2.rhlw-00001` | First build: Applied, no further recommendation |
| `sbom_3_24_2_rhlw_00002.cdx.json` | `assertj-core-3_24_2_rhlw_00002` | `pkg:maven/org.assertj/assertj-core@3.24.2.rhlw-00002` | Rebuild: Applied |
| `sbom_3_25_0.cdx.json` | `assertj-core-3_25_0` | `pkg:maven/org.assertj/assertj-core@3.25.0` | Above the base, below the upstream fix `3.27.7`: Not a base: status and fixes from upstream only, no Lightwell build |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `3.24.1` | — | `none` | <ul><li>`CVE-2026-24400` `affected` → `lw_fixed: []` + `upstream_fixed: [3.27.7]`</li></ul> |
| `3.24.2` | `3.24.2` | `3.24.2.rhlw-00001` fixes CVE-2026-24400 (`recommended`) | <ul><li>`CVE-2026-24400` `affected` → `lw_fixed: [3.24.2.rhlw-00001]` + `upstream_fixed: [3.27.7]`</li></ul> |
| `3.24.2.rhlw-00001` | `3.24.2` | `Applied` (`applied`) | <ul><li>`CVE-2026-24400` `fixed` (Applied)</li></ul> |
| `3.24.2.rhlw-00002` | `3.24.2` | `Applied` (`applied`) | <ul><li>`CVE-2026-24400` `fixed` (Applied)</li></ul> |
| `3.25.0` | — | `none` | <ul><li>`CVE-2026-24400` `affected` → `lw_fixed: []` + `upstream_fixed: [3.27.7]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Severity follows what each page does today (trustify-ui `3a51ba1`):

- SBOM list: the highest severity of any score of the advisories stating affected (server-side).
- SBOM Vulnerabilities tab and donut: per advisory the score of the first type in the order 3.1 > 3.0 > 4.0 (2.0 first if present); across advisories the earlier type in that order wins, equal types keep the higher score; an advisory without any score makes the CVE `unknown`.
- Packages tab, Package list, package details, vulnerability details header: `base_score` (CVE record only).

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_3_24_1.cdx.json` | 1 (1 high) |
| `sbom_3_24_2.cdx.json` | 1 (1 high) |
| `sbom_3_24_2_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_3_24_2_rhlw_00002.cdx.json` | 0 (0) |
| `sbom_3_25_0.cdx.json` | 1 (1 high) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_3_24_1.cdx.json` | `3.24.1` | 1 (1 high) | 1 |
| `sbom_3_24_2.cdx.json` | `3.24.2` | 1 (1 high) | 1 |
| `sbom_3_24_2_rhlw_00001.cdx.json` | `3.24.2.rhlw-00001` | 0 (0) | 0 |
| `sbom_3_24_2_rhlw_00002.cdx.json` | `3.24.2.rhlw-00002` | 0 (0) | 0 |
| `sbom_3_25_0.cdx.json` | `3.25.0` | 1 (1 high) | 1 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_3_24_1.cdx.json` | 1 (1 high) | CVE-2026-24400 | 8.2 high (4.0, GHSA-rqfh-9r24-8c9r) | GHSA-rqfh-9r24-8c9r | — | 1 | 1 | `3.24.1`: vendor —, upstream `3.27.7` |
| `sbom_3_24_2.cdx.json` | 1 (1 high) | CVE-2026-24400 | 8.2 high (4.0, GHSA-rqfh-9r24-8c9r) | GHSA-rqfh-9r24-8c9r | RHLW-2026-6c476562c22a0e5c, RHLW-2026-e6ec7dddaa32b002 | 1 | 1 | `3.24.2`: vendor `3.24.2.rhlw-00001`, upstream `3.27.7` |
| `sbom_3_24_2_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_3_24_2_rhlw_00002.cdx.json` | 0 | — | | | | | | |
| `sbom_3_25_0.cdx.json` | 1 (1 high) | CVE-2026-24400 | 8.2 high (4.0, GHSA-rqfh-9r24-8c9r) | GHSA-rqfh-9r24-8c9r | — | 1 | 1 | `3.25.0`: vendor —, upstream `3.27.7` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/org.assertj/assertj-core@3.24.1` | 1 (1 high) | 1 |
| `pkg:maven/org.assertj/assertj-core@3.24.2` | 1 (1 high) | 1 |
| `pkg:maven/org.assertj/assertj-core@3.24.2.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/org.assertj/assertj-core@3.24.2.rhlw-00002` | 0 (0) | 0 |
| `pkg:maven/org.assertj/assertj-core@3.25.0` | 1 (1 high) | 1 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS (base_score) | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/org.assertj/assertj-core@3.24.1` | CVE-2026-24400 | 8.2 high | — | `3.27.7` |
| `pkg:maven/org.assertj/assertj-core@3.24.2` | CVE-2026-24400 | 8.2 high | `3.24.2.rhlw-00001` | `3.27.7` |
| `pkg:maven/org.assertj/assertj-core@3.24.2.rhlw-00001` | none affected | | | |
| `pkg:maven/org.assertj/assertj-core@3.24.2.rhlw-00002` | none affected | | | |
| `pkg:maven/org.assertj/assertj-core@3.25.0` | CVE-2026-24400 | 8.2 high | — | `3.27.7` |

### Vulnerability details

| CVE | base_score | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-24400 | 8.2 high | CVE-2026-24400 (CVE record), GHSA-rqfh-9r24-8c9r (OSV) | RHLW-2026-6c476562c22a0e5c, RHLW-2026-e6ec7dddaa32b002 | `sbom_3_24_1.cdx.json` affected<br>`sbom_3_24_2.cdx.json` affected<br>`sbom_3_24_2_rhlw_00001.cdx.json` fixed<br>`sbom_3_24_2_rhlw_00002.cdx.json` fixed<br>`sbom_3_25_0.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **3** SBOMs with recommendations, **3** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_3_24_1.cdx.json` | 0 | 0 |
| `sbom_3_24_2.cdx.json` | 1 | 1 |
| `sbom_3_24_2_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_3_24_2_rhlw_00002.cdx.json` | 1 | 1 |
| `sbom_3_25_0.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `3.24.2` | `3.24.2.rhlw-00001` | `RHLW-2026-e6ec7dddaa32b002` | CVE-2026-24400 | `sbom_3_24_2.cdx.json` |
| `3.24.2.rhlw-00001` | Applied | `RHLW-2026-e6ec7dddaa32b002` | CVE-2026-24400 | `sbom_3_24_2_rhlw_00001.cdx.json` |
| `3.24.2.rhlw-00002` | Applied | `RHLW-2026-e6ec7dddaa32b002` | CVE-2026-24400 | `sbom_3_24_2_rhlw_00002.cdx.json` |

## Cases

- **C-1 — Lowest sufficient build:** `3.24.2` → report row `3.24.2.rhlw-00001` for CVE-2026-24400, advisory `RHLW-2026-e6ec7dddaa32b002`, not `00002`.
- **C-2 — No upgrade between rebuilds:** `3.24.2.rhlw-00001` already carries the CVE, so the report is `applied` and `00002` is not suggested.
- **C-3 — Not a base:** `3.24.1` and `3.25.0` are affected with only the upstream fix `3.27.7`.

## Notes and open questions

- Decisions export note: the base `3.24.2` is used for the advisory, and the `00001` advisory is expected to list the fixed CVEs. Here both advisories already name CVE-2026-24400.

## References
- LW advisories: `advisories/RHLW-2026-6c476562c22a0e5c.json`, `advisories/RHLW-2026-e6ec7dddaa32b002.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-24400.cve.json`, `advisories/GHSA-rqfh-9r24-8c9r.json`
- SBOMs: `sbom_3_24_1.cdx.json`, `sbom_3_24_2.cdx.json`, `sbom_3_24_2_rhlw_00001.cdx.json`, `sbom_3_24_2_rhlw_00002.cdx.json`, `sbom_3_25_0.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
