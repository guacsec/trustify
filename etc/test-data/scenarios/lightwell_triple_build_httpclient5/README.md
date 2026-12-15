# lightwell_triple_build_httpclient5 — three successive builds on one base, the report splits across two of them

`org.apache.httpcomponents.client5:httpclient5` has three Lightwell advisories on base `5.6.1`: `5.6.1.rhlw-00012` (CVE-2026-64607), `5.6.1.rhlw-00026` (CVE-2026-64607, CVE-2026-71290) and `5.6.1.rhlw-00027` (the same two). The lowest build that fixes each CVE is the recommendation, so `5.6.1` gets two report rows, `00012` and `00026`, and `00027` is never needed.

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
| `RHLW-2026-8118b2499151de91` | `5.6.1` | `5.6.1.rhlw-00012` | CVE-2026-64607 | — |
| `RHLW-2026-639f255bd180ae78` | `5.6.1` | `5.6.1.rhlw-00026` | CVE-2026-64607, CVE-2026-71290 | — |
| `RHLW-2026-90d30522143f301a` | `5.6.1` | `5.6.1.rhlw-00027` | CVE-2026-64607, CVE-2026-71290 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2026-64607 | `maven/org.apache.httpcomponents.client5/httpclient5` | `[5.0-alpha1, 5.6.3)`, `[5.0-alpha, 5.6.2]` | `5.6.3` | `advisories/CVE-2026-64607.cve.json`, `advisories/GHSA-hjcp-jmpx-g3qm.json` |
| CVE-2026-71290 | `maven/org.apache.httpcomponents.client5/httpclient5` | `[5.4-alpha, 5.6.3]` | `5.6.4` | `advisories/CVE-2026-71290.cve.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-64607 | 5.3 medium (3.1) | CVE-2026-64607: 5.3 medium (3.1)<br>GHSA-hjcp-jmpx-g3qm: 5.3 medium (3.1) |
| CVE-2026-71290 | 9.1 critical (3.1) | CVE-2026-71290: 9.1 critical (3.1) |

Version ordering for `maven/org.apache.httpcomponents.client5/httpclient5` (Maven): `5.6.0` < `5.6.1` < `5.6.1.rhlw-00012` < `5.6.1.rhlw-00026` < `5.6.1.rhlw-00027` < `5.6.2`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_5_6_0.cdx.json` | `httpclient5-5_6_0` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.0` | Below the base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_5_6_1.cdx.json` | `httpclient5-5_6_1` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1` | Base: report rows `00012` (CVE-2026-64607) and `00026` (CVE-2026-71290) |
| `sbom_5_6_1_rhlw_00012.cdx.json` | `httpclient5-5_6_1_rhlw_00012` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00012` | Installed build: CVE-2026-64607 Applied; CVE-2026-71290 recommended `00026` |
| `sbom_5_6_1_rhlw_00026.cdx.json` | `httpclient5-5_6_1_rhlw_00026` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00026` | Second build: both CVEs Applied |
| `sbom_5_6_1_rhlw_00027.cdx.json` | `httpclient5-5_6_1_rhlw_00027` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00027` | Third build (same CVEs): both Applied |
| `sbom_5_6_2.cdx.json` | `httpclient5-5_6_2` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.2` | Above the base, below the upstream fixes: Not a base: status and fixes from upstream only, no Lightwell build |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `5.6.0` | — | `none` | <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.4]`</li></ul> |
| `5.6.1` | `5.6.1` | `5.6.1.rhlw-00012` fixes CVE-2026-64607<br>`5.6.1.rhlw-00026` fixes CVE-2026-71290 (`recommended`) | <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: [5.6.1.rhlw-00012]` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026]` + `upstream_fixed: [5.6.4]`</li></ul> |
| `5.6.1.rhlw-00012` | `5.6.1` | `5.6.1.rhlw-00026` fixes CVE-2026-71290 (`recommended`) | <ul><li>`CVE-2026-64607` `fixed` (Applied)</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026]` + `upstream_fixed: [5.6.4]`</li></ul> |
| `5.6.1.rhlw-00026` | `5.6.1` | `Applied` (`applied`) | <ul><li>`CVE-2026-64607` `fixed` (Applied)</li><li>`CVE-2026-71290` `fixed` (Applied)</li></ul> |
| `5.6.1.rhlw-00027` | `5.6.1` | `Applied` (`applied`) | <ul><li>`CVE-2026-64607` `fixed` (Applied)</li><li>`CVE-2026-71290` `fixed` (Applied)</li></ul> |
| `5.6.2` | — | `none` | <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.4]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Severity follows what each page does today (trustify-ui `3a51ba1`):

- SBOM list: the highest severity of any score of the advisories stating affected (server-side).
- SBOM Vulnerabilities tab and donut: per advisory the score of the first type in the order 3.1 > 3.0 > 4.0 (2.0 first if present); across advisories the earlier type in that order wins, equal types keep the higher score; an advisory without any score makes the CVE `unknown`.
- Packages tab, Package list, package details, vulnerability details header: `base_score` (CVE record only).

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_5_6_0.cdx.json` | 2 (1 critical, 1 medium) |
| `sbom_5_6_1.cdx.json` | 2 (1 critical, 1 medium) |
| `sbom_5_6_1_rhlw_00012.cdx.json` | 1 (1 critical) |
| `sbom_5_6_1_rhlw_00026.cdx.json` | 0 (0) |
| `sbom_5_6_1_rhlw_00027.cdx.json` | 0 (0) |
| `sbom_5_6_2.cdx.json` | 2 (1 critical, 1 medium) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_5_6_0.cdx.json` | `5.6.0` | 2 (1 critical, 1 medium) | 2 |
| `sbom_5_6_1.cdx.json` | `5.6.1` | 2 (1 critical, 1 medium) | 2 |
| `sbom_5_6_1_rhlw_00012.cdx.json` | `5.6.1.rhlw-00012` | 1 (1 critical) | 1 |
| `sbom_5_6_1_rhlw_00026.cdx.json` | `5.6.1.rhlw-00026` | 0 (0) | 0 |
| `sbom_5_6_1_rhlw_00027.cdx.json` | `5.6.1.rhlw-00027` | 0 (0) | 0 |
| `sbom_5_6_2.cdx.json` | `5.6.2` | 2 (1 critical, 1 medium) | 2 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_5_6_0.cdx.json` | 2 (1 critical, 1 medium) | CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm | — | 1 | 1 | `5.6.0`: vendor —, upstream `5.6.3` |
|  |  | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | — | 1 | 1 | `5.6.0`: vendor —, upstream `5.6.4` |
| `sbom_5_6_1.cdx.json` | 2 (1 critical, 1 medium) | CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm | RHLW-2026-639f255bd180ae78, RHLW-2026-8118b2499151de91, RHLW-2026-90d30522143f301a | 1 | 1 | `5.6.1`: vendor `5.6.1.rhlw-00012`, upstream `5.6.3` |
|  |  | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | RHLW-2026-639f255bd180ae78, RHLW-2026-90d30522143f301a | 1 | 1 | `5.6.1`: vendor `5.6.1.rhlw-00026`, upstream `5.6.4` |
| `sbom_5_6_1_rhlw_00012.cdx.json` | 1 (1 critical) | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | RHLW-2026-639f255bd180ae78, RHLW-2026-90d30522143f301a | 1 | 1 | `5.6.1.rhlw-00012`: vendor `5.6.1.rhlw-00026`, upstream `5.6.4` |
| `sbom_5_6_1_rhlw_00026.cdx.json` | 0 | — | | | | | | |
| `sbom_5_6_1_rhlw_00027.cdx.json` | 0 | — | | | | | | |
| `sbom_5_6_2.cdx.json` | 2 (1 critical, 1 medium) | CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm | — | 1 | 1 | `5.6.2`: vendor —, upstream `5.6.3` |
|  |  | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | — | 1 | 1 | `5.6.2`: vendor —, upstream `5.6.4` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.0` | 2 (1 critical, 1 medium) | 2 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1` | 2 (1 critical, 1 medium) | 2 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00012` | 1 (1 critical) | 1 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00026` | 0 (0) | 0 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00027` | 0 (0) | 0 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.2` | 2 (1 critical, 1 medium) | 2 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS (base_score) | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.0` | CVE-2026-64607 | 5.3 medium | — | `5.6.3` |
|  | CVE-2026-71290 | 9.1 critical | — | `5.6.4` |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1` | CVE-2026-64607 | 5.3 medium | `5.6.1.rhlw-00012` | `5.6.3` |
|  | CVE-2026-71290 | 9.1 critical | `5.6.1.rhlw-00026` | `5.6.4` |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00012` | CVE-2026-71290 | 9.1 critical | `5.6.1.rhlw-00026` | `5.6.4` |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00026` | none affected | | | |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00027` | none affected | | | |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.2` | CVE-2026-64607 | 5.3 medium | — | `5.6.3` |
|  | CVE-2026-71290 | 9.1 critical | — | `5.6.4` |

### Vulnerability details

| CVE | base_score | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-64607 | 5.3 medium | CVE-2026-64607 (CVE record), GHSA-hjcp-jmpx-g3qm (OSV) | RHLW-2026-639f255bd180ae78, RHLW-2026-8118b2499151de91, RHLW-2026-90d30522143f301a | `sbom_5_6_0.cdx.json` affected<br>`sbom_5_6_1.cdx.json` affected<br>`sbom_5_6_1_rhlw_00012.cdx.json` fixed<br>`sbom_5_6_1_rhlw_00026.cdx.json` fixed<br>`sbom_5_6_1_rhlw_00027.cdx.json` fixed<br>`sbom_5_6_2.cdx.json` affected |
| CVE-2026-71290 | 9.1 critical | CVE-2026-71290 (CVE record) | RHLW-2026-639f255bd180ae78, RHLW-2026-90d30522143f301a | `sbom_5_6_0.cdx.json` affected<br>`sbom_5_6_1.cdx.json` affected<br>`sbom_5_6_1_rhlw_00012.cdx.json` affected<br>`sbom_5_6_1_rhlw_00026.cdx.json` fixed<br>`sbom_5_6_1_rhlw_00027.cdx.json` fixed<br>`sbom_5_6_2.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **4** SBOMs with recommendations, **4** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_5_6_0.cdx.json` | 0 | 0 |
| `sbom_5_6_1.cdx.json` | 1 | 2 |
| `sbom_5_6_1_rhlw_00012.cdx.json` | 1 | 2 |
| `sbom_5_6_1_rhlw_00026.cdx.json` | 1 | 2 |
| `sbom_5_6_1_rhlw_00027.cdx.json` | 1 | 2 |
| `sbom_5_6_2.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `5.6.1` | `5.6.1.rhlw-00012` | `RHLW-2026-8118b2499151de91` | CVE-2026-64607 | `sbom_5_6_1.cdx.json` |
| `5.6.1` | `5.6.1.rhlw-00026` | `RHLW-2026-639f255bd180ae78` | CVE-2026-71290 | `sbom_5_6_1.cdx.json` |
| `5.6.1.rhlw-00012` | Applied | `RHLW-2026-8118b2499151de91` | CVE-2026-64607 | `sbom_5_6_1_rhlw_00012.cdx.json` |
| `5.6.1.rhlw-00012` | `5.6.1.rhlw-00026` | `RHLW-2026-639f255bd180ae78` | CVE-2026-71290 | `sbom_5_6_1_rhlw_00012.cdx.json` |
| `5.6.1.rhlw-00026` | Applied | `RHLW-2026-8118b2499151de91` | CVE-2026-64607 | `sbom_5_6_1_rhlw_00026.cdx.json` |
| `5.6.1.rhlw-00026` | Applied | `RHLW-2026-639f255bd180ae78` | CVE-2026-71290 | `sbom_5_6_1_rhlw_00026.cdx.json` |
| `5.6.1.rhlw-00027` | Applied | `RHLW-2026-8118b2499151de91` | CVE-2026-64607 | `sbom_5_6_1_rhlw_00027.cdx.json` |
| `5.6.1.rhlw-00027` | Applied | `RHLW-2026-639f255bd180ae78` | CVE-2026-71290 | `sbom_5_6_1_rhlw_00027.cdx.json` |

## Cases

- **C-1 — Cross-build report:** `5.6.1` → `5.6.1.rhlw-00012` for CVE-2026-64607 and `5.6.1.rhlw-00026` for CVE-2026-71290 (critical). Showing only the latest build `00027` is wrong.
- **C-2 — Lowest sufficient:** `00027` fixes nothing `00026` does not, so it never appears as a recommendation.
- **C-3 — Installed build is offered the next fix:** `5.6.1.rhlw-00012` → CVE-2026-64607 Applied, CVE-2026-71290 `affected` with `lw_fixed: [5.6.1.rhlw-00026]` (the lowest build that carries it, not `00027`); report `recommended` `00026`.
- **C-4 — Not a base:** `5.6.0` and `5.6.2` have upstream fixes only (`5.6.3`, `5.6.4`).

## Notes and open questions

- `expected-remediation.json` now lists all six files in `advisories/` (it listed three before), so the Rust harness ingests every advisory.

## References
- LW advisories: `advisories/RHLW-2026-639f255bd180ae78.json`, `advisories/RHLW-2026-8118b2499151de91.json`, `advisories/RHLW-2026-90d30522143f301a.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-64607.cve.json`, `advisories/CVE-2026-71290.cve.json`, `advisories/GHSA-hjcp-jmpx-g3qm.json`
- SBOMs: `sbom_5_6_0.cdx.json`, `sbom_5_6_1.cdx.json`, `sbom_5_6_1_rhlw_00012.cdx.json`, `sbom_5_6_1_rhlw_00026.cdx.json`, `sbom_5_6_1_rhlw_00027.cdx.json`, `sbom_5_6_2.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
