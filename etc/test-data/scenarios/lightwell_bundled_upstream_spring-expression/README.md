# lightwell_bundled_upstream_spring-expression — one advisory bundling three upstream CVEs, plus upstream CVEs Lightwell does not fix

One `org.springframework:spring-expression` Lightwell advisory on base `5.3.18` fixes three CVEs at once (CVE-2023-20861, CVE-2023-20863, CVE-2024-38808) in `5.3.18.rhlw-00010`. Two more upstream CVEs are named by no RHLW advisory: CVE-2022-22950 (fixed upstream before `5.3.17`) and CVE-2026-41852 (affects every version here). They must follow upstream on every page, even on the Lightwell build.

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
| `RHLW-2026-25544e781d50b856` | `5.3.18` | `5.3.18.rhlw-00010` | CVE-2024-38808, CVE-2023-20863, CVE-2023-20861 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2022-22950 | `maven/org.springframework/spring-expression` | `[5.3.0, 5.3.17)`, `[0, 5.2.20.RELEASE)` | `5.2.20.RELEASE`, `5.3.17` | `advisories/CVE-2022-22950.cve.json`, `advisories/GHSA-558x-2xjg-6232.json` |
| CVE-2023-20861 | `maven/org.springframework/spring-expression` | `[6.0.0, 6.0.7)`, `[5.3.0, 5.3.26)`, `[0, 5.2.23.RELEASE)` | `5.2.23.RELEASE`, `5.3.26`, `6.0.7` | `advisories/CVE-2023-20861.cve.json`, `advisories/GHSA-564r-hj7v-mcr5.json` |
| CVE-2023-20863 | `maven/org.springframework/spring-expression` | `[6.0.0, 6.0.8)`, `[5.3.0, 5.3.27)`, `[0, 5.2.24.RELEASE)` | `5.2.24.RELEASE`, `5.3.27`, `6.0.8` | `advisories/CVE-2023-20863.cve.json`, `advisories/GHSA-wxqc-pxw9-g2p8.json` |
| CVE-2024-38808 | `maven/org.springframework/spring-expression` | `[0, 5.3.39)` | `5.3.39` | `advisories/CVE-2024-38808.cve.json`, `advisories/GHSA-9cmq-m9j5-mvww.json` |
| CVE-2026-41852 | `maven/org.springframework/spring-expression` | `[7.0.0, 7.0.8)`, `[6.2.0, 6.2.19)`, `[6.1.0, 6.1.21]`, `[0, 5.3.39]` | `6.2.19`, `7.0.8` | `advisories/CVE-2026-41852.cve.json`, `advisories/GHSA-9f52-rjqv-25qv.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2022-22950 | none → unknown | GHSA-558x-2xjg-6232: 6.5 medium (3.1) |
| CVE-2023-20861 | none → unknown | GHSA-564r-hj7v-mcr5: 6.5 medium (3.1) |
| CVE-2023-20863 | 6.5 medium (3.1) | CVE-2023-20863: 6.5 medium (3.1)<br>GHSA-wxqc-pxw9-g2p8: 7.5 high (3.1) |
| CVE-2024-38808 | 4.3 medium (3.1) | CVE-2024-38808: 4.3 medium (3.1)<br>GHSA-9cmq-m9j5-mvww: 4.3 medium (3.1), 5.1 medium (4.0) |
| CVE-2026-41852 | 3.7 low (3.1) | CVE-2026-41852: 3.7 low (3.1)<br>GHSA-9f52-rjqv-25qv: 3.7 low (3.1) |

Version ordering for `maven/org.springframework/spring-expression` (Maven): `5.3.17` < `5.3.18` < `5.3.18.rhlw-00010` < `5.3.19`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_5_3_17.cdx.json` | `spring-expression-5_3_17` | `pkg:maven/org.springframework/spring-expression@5.3.17` | Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_5_3_18.cdx.json` | `spring-expression-5_3_18` | `pkg:maven/org.springframework/spring-expression@5.3.18` | The base: one report row, `5.3.18.rhlw-00010` for the 3 bundled CVEs; CVE-2026-41852 stays unremediated |
| `sbom_5_3_18_rhlw_00010.cdx.json` | `spring-expression-5_3_18_rhlw_00010` | `pkg:maven/org.springframework/spring-expression@5.3.18.rhlw-00010` | The build: 3 CVEs Applied; CVE-2026-41852 still affected by upstream |
| `sbom_5_3_19.cdx.json` | `spring-expression-5_3_19` | `pkg:maven/org.springframework/spring-expression@5.3.19` | Above the base, not a base: 4 CVEs affected by upstream, no Lightwell build |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `5.3.17` | — | `none` | <ul><li>`CVE-2022-22950` `fixed` (Fixed (upstream))</li><li>`CVE-2023-20861` `affected` → `lw_fixed: []` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: []` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: []` + `upstream_fixed: [5.3.39]`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]`</li></ul> |
| `5.3.18` | `5.3.18` | `5.3.18.rhlw-00010` fixes CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 (`recommended`) | <ul><li>`CVE-2022-22950` `fixed` (Fixed (upstream))</li><li>`CVE-2023-20861` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.3.39]`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]`</li></ul> |
| `5.3.18.rhlw-00010` | `5.3.18` | `none` | <ul><li>`CVE-2022-22950` `fixed` (Fixed (upstream))</li><li>`CVE-2023-20861` `fixed` (Applied)</li><li>`CVE-2023-20863` `fixed` (Applied)</li><li>`CVE-2024-38808` `fixed` (Applied)</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]`</li></ul> |
| `5.3.19` | — | `none` | <ul><li>`CVE-2022-22950` `fixed` (Fixed (upstream))</li><li>`CVE-2023-20861` `affected` → `lw_fixed: []` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: []` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: []` + `upstream_fixed: [5.3.39]`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_5_3_17.cdx.json` | 4 (1 high, 2 medium, 1 low) |
| `sbom_5_3_18.cdx.json` | 4 (1 high, 2 medium, 1 low) |
| `sbom_5_3_18_rhlw_00010.cdx.json` | 1 (1 low) |
| `sbom_5_3_19.cdx.json` | 4 (1 high, 2 medium, 1 low) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_5_3_17.cdx.json` | `5.3.17` | 4 (1 high, 2 medium, 1 low) | 4 |
| `sbom_5_3_18.cdx.json` | `5.3.18` | 4 (1 high, 2 medium, 1 low) | 4 |
| `sbom_5_3_18_rhlw_00010.cdx.json` | `5.3.18.rhlw-00010` | 1 (1 low) | 1 |
| `sbom_5_3_19.cdx.json` | `5.3.19` | 4 (1 high, 2 medium, 1 low) | 4 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_5_3_17.cdx.json` | 4 (1 high, 2 medium, 1 low) | CVE-2023-20861 | 6.5 medium (3.1, GHSA-564r-hj7v-mcr5) | GHSA-564r-hj7v-mcr5 | — | 1 | 1 | `5.3.17`: vendor —, upstream `5.2.23.RELEASE`, `5.3.26`, `6.0.7` |
|  |  | CVE-2023-20863 | 7.5 high (3.1, GHSA-wxqc-pxw9-g2p8) | GHSA-wxqc-pxw9-g2p8 | — | 1 | 1 | `5.3.17`: vendor —, upstream `5.2.24.RELEASE`, `5.3.27`, `6.0.8` |
|  |  | CVE-2024-38808 | 5.1 medium (4.0, GHSA-9cmq-m9j5-mvww) | GHSA-9cmq-m9j5-mvww | — | 1 | 1 | `5.3.17`: vendor —, upstream `5.3.39` |
|  |  | CVE-2026-41852 | 3.7 low (3.1, CVE-2026-41852) | GHSA-9f52-rjqv-25qv | — | 1 | 1 | `5.3.17`: vendor —, upstream `6.2.19`, `7.0.8` |
| `sbom_5_3_18.cdx.json` | 4 (1 high, 2 medium, 1 low) | CVE-2023-20861 | 6.5 medium (3.1, GHSA-564r-hj7v-mcr5) | GHSA-564r-hj7v-mcr5 | RHLW-2026-25544e781d50b856 | 1 | 1 | `5.3.18`: vendor `5.3.18.rhlw-00010`, upstream `5.2.23.RELEASE`, `5.3.26`, `6.0.7` |
|  |  | CVE-2023-20863 | 7.5 high (3.1, GHSA-wxqc-pxw9-g2p8) | GHSA-wxqc-pxw9-g2p8 | RHLW-2026-25544e781d50b856 | 1 | 1 | `5.3.18`: vendor `5.3.18.rhlw-00010`, upstream `5.2.24.RELEASE`, `5.3.27`, `6.0.8` |
|  |  | CVE-2024-38808 | 5.1 medium (4.0, GHSA-9cmq-m9j5-mvww) | GHSA-9cmq-m9j5-mvww | RHLW-2026-25544e781d50b856 | 1 | 1 | `5.3.18`: vendor `5.3.18.rhlw-00010`, upstream `5.3.39` |
|  |  | CVE-2026-41852 | 3.7 low (3.1, CVE-2026-41852) | GHSA-9f52-rjqv-25qv | — | 1 | 1 | `5.3.18`: vendor —, upstream `6.2.19`, `7.0.8` |
| `sbom_5_3_18_rhlw_00010.cdx.json` | 1 (1 low) | CVE-2026-41852 | 3.7 low (3.1, CVE-2026-41852) | GHSA-9f52-rjqv-25qv | — | 1 | 1 | `5.3.18.rhlw-00010`: vendor —, upstream `6.2.19`, `7.0.8` |
| `sbom_5_3_19.cdx.json` | 4 (1 high, 2 medium, 1 low) | CVE-2023-20861 | 6.5 medium (3.1, GHSA-564r-hj7v-mcr5) | GHSA-564r-hj7v-mcr5 | — | 1 | 1 | `5.3.19`: vendor —, upstream `5.2.23.RELEASE`, `5.3.26`, `6.0.7` |
|  |  | CVE-2023-20863 | 7.5 high (3.1, GHSA-wxqc-pxw9-g2p8) | GHSA-wxqc-pxw9-g2p8 | — | 1 | 1 | `5.3.19`: vendor —, upstream `5.2.24.RELEASE`, `5.3.27`, `6.0.8` |
|  |  | CVE-2024-38808 | 5.1 medium (4.0, GHSA-9cmq-m9j5-mvww) | GHSA-9cmq-m9j5-mvww | — | 1 | 1 | `5.3.19`: vendor —, upstream `5.3.39` |
|  |  | CVE-2026-41852 | 3.7 low (3.1, CVE-2026-41852) | GHSA-9f52-rjqv-25qv | — | 1 | 1 | `5.3.19`: vendor —, upstream `6.2.19`, `7.0.8` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/org.springframework/spring-expression@5.3.17` | 4 (1 high, 2 medium, 1 low) | 4 |
| `pkg:maven/org.springframework/spring-expression@5.3.18` | 4 (1 high, 2 medium, 1 low) | 4 |
| `pkg:maven/org.springframework/spring-expression@5.3.18.rhlw-00010` | 1 (1 low) | 1 |
| `pkg:maven/org.springframework/spring-expression@5.3.19` | 4 (1 high, 2 medium, 1 low) | 4 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/org.springframework/spring-expression@5.3.17` | CVE-2023-20861 | 6.5 medium | — | `5.2.23.RELEASE`, `5.3.26`, `6.0.7` |
|  | CVE-2023-20863 | 7.5 high | — | `5.2.24.RELEASE`, `5.3.27`, `6.0.8` |
|  | CVE-2024-38808 | 5.1 medium | — | `5.3.39` |
|  | CVE-2026-41852 | 3.7 low | — | `6.2.19`, `7.0.8` |
| `pkg:maven/org.springframework/spring-expression@5.3.18` | CVE-2023-20861 | 6.5 medium | `5.3.18.rhlw-00010` | `5.2.23.RELEASE`, `5.3.26`, `6.0.7` |
|  | CVE-2023-20863 | 7.5 high | `5.3.18.rhlw-00010` | `5.2.24.RELEASE`, `5.3.27`, `6.0.8` |
|  | CVE-2024-38808 | 5.1 medium | `5.3.18.rhlw-00010` | `5.3.39` |
|  | CVE-2026-41852 | 3.7 low | — | `6.2.19`, `7.0.8` |
| `pkg:maven/org.springframework/spring-expression@5.3.18.rhlw-00010` | CVE-2026-41852 | 3.7 low | — | `6.2.19`, `7.0.8` |
| `pkg:maven/org.springframework/spring-expression@5.3.19` | CVE-2023-20861 | 6.5 medium | — | `5.2.23.RELEASE`, `5.3.26`, `6.0.7` |
|  | CVE-2023-20863 | 7.5 high | — | `5.2.24.RELEASE`, `5.3.27`, `6.0.8` |
|  | CVE-2024-38808 | 5.1 medium | — | `5.3.39` |
|  | CVE-2026-41852 | 3.7 low | — | `6.2.19`, `7.0.8` |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2022-22950 | 6.5 medium (3.1, GHSA-558x-2xjg-6232) | CVE-2022-22950 (CVE record), GHSA-558x-2xjg-6232 (OSV) | — | — |
| CVE-2023-20861 | 6.5 medium (3.1, GHSA-564r-hj7v-mcr5) | CVE-2023-20861 (CVE record), GHSA-564r-hj7v-mcr5 (OSV) | RHLW-2026-25544e781d50b856 | `sbom_5_3_17.cdx.json` affected<br>`sbom_5_3_18.cdx.json` affected<br>`sbom_5_3_18_rhlw_00010.cdx.json` fixed<br>`sbom_5_3_19.cdx.json` affected |
| CVE-2023-20863 | 7.5 high (3.1, GHSA-wxqc-pxw9-g2p8) | CVE-2023-20863 (CVE record), GHSA-wxqc-pxw9-g2p8 (OSV) | RHLW-2026-25544e781d50b856 | `sbom_5_3_17.cdx.json` affected<br>`sbom_5_3_18.cdx.json` affected<br>`sbom_5_3_18_rhlw_00010.cdx.json` fixed<br>`sbom_5_3_19.cdx.json` affected |
| CVE-2024-38808 | 5.1 medium (4.0, GHSA-9cmq-m9j5-mvww) | CVE-2024-38808 (CVE record), GHSA-9cmq-m9j5-mvww (OSV) | RHLW-2026-25544e781d50b856 | `sbom_5_3_17.cdx.json` affected<br>`sbom_5_3_18.cdx.json` affected<br>`sbom_5_3_18_rhlw_00010.cdx.json` fixed<br>`sbom_5_3_19.cdx.json` affected |
| CVE-2026-41852 | 3.7 low (3.1, CVE-2026-41852) | CVE-2026-41852 (CVE record), GHSA-9f52-rjqv-25qv (OSV) | — | `sbom_5_3_17.cdx.json` affected<br>`sbom_5_3_18.cdx.json` affected<br>`sbom_5_3_18_rhlw_00010.cdx.json` affected<br>`sbom_5_3_19.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **1** SBOMs with recommendations, **1** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_5_3_17.cdx.json` | 0 | 0 |
| `sbom_5_3_18.cdx.json` | 1 | 3 |
| `sbom_5_3_18_rhlw_00010.cdx.json` | 0 | 0 |
| `sbom_5_3_19.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `5.3.18` | `5.3.18.rhlw-00010` | `RHLW-2026-25544e781d50b856` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `sbom_5_3_18.cdx.json` |

## Cases

- **C-1 — Bundled advisory:** `5.3.18` → one report row, `5.3.18.rhlw-00010` with CVE-2023-20861, CVE-2023-20863, CVE-2024-38808, all under advisory `RHLW-2026-25544e781d50b856`.
- **C-2 — Suppress only what the build carries:** on `5.3.18.rhlw-00010` the three bundled CVEs are `fixed` (Applied), but CVE-2026-41852 stays `affected` with `upstream_fixed: [6.2.19, 7.0.8]`. The SBOM still counts 1 vulnerability (low).
- **C-3 — Upstream-only CVEs:** CVE-2022-22950 is `fixed` (Fixed (upstream)) for every version; CVE-2026-41852 is `affected` everywhere with `lw_fixed: []`.
- **C-4 — Not a base:** `5.3.17` and `5.3.19` get no Lightwell build, so their report is `none` and package details show only upstream fixes.

## Notes and open questions

- `modules/correlation/src/service/test.rs::lightwell_bundled_upstream_spring_expression` still asserts that the RHLW advisory gives `5.3.18` an **Affected** verdict under its own id. Lightwell never states affected, so that test encodes the old behaviour. It reads only this scenario's advisory and `sbom_5_3_18.cdx.json`, which are unchanged; see `tools/WORKFLOW.md` §6 item 9.
- Upstream fix lists span several branches (`5.2.x`, `5.3.x`, `6.0.x`), and `upstream_fixed` lists them all.

## References
- LW advisories: `advisories/RHLW-2026-25544e781d50b856.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2022-22950.cve.json`, `advisories/CVE-2023-20861.cve.json`, `advisories/CVE-2023-20863.cve.json`, `advisories/CVE-2024-38808.cve.json`, `advisories/CVE-2026-41852.cve.json`, `advisories/GHSA-558x-2xjg-6232.json`, `advisories/GHSA-564r-hj7v-mcr5.json`, `advisories/GHSA-9cmq-m9j5-mvww.json`, `advisories/GHSA-9f52-rjqv-25qv.json`, `advisories/GHSA-wxqc-pxw9-g2p8.json`
- SBOMs: `sbom_5_3_17.cdx.json`, `sbom_5_3_18.cdx.json`, `sbom_5_3_18_rhlw_00010.cdx.json`, `sbom_5_3_19.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
