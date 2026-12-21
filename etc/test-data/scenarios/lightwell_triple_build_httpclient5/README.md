# lightwell_triple_build_httpclient5 — three successive builds on one base, the report splits across two of them

`org.apache.httpcomponents.client5:httpclient5` has three Lightwell advisories on base `5.6.1`: `5.6.1.rhlw-00012` (CVE-2026-64607), `5.6.1.rhlw-00026` (CVE-2026-64607, CVE-2026-71290) and `5.6.1.rhlw-00027` (the same two). The ordinary recommendation for `5.6.1` is `00027`. The per-CVE lists include every eligible fix: `00012`, `00026`, `00027` for CVE-2026-64607 and `00026`, `00027` for CVE-2026-71290. The report groups each CVE under its lowest fixing build, yielding two rows: `00012` and `00026`.

## Rules applied

Expected results follow the decisions export of 2026-12-14 (`tools/lightwell-decisions.json`), computed by `tools/lightwell-core.js` with `policy: "remediation-only"` and hand-checked:

- **Lightwell never marks a package affected.** RHLW advisories only offer remediations. Affected / not affected comes from upstream records, matched the way Trustify's loaders do: OSV/GHSA by purl; a CVE record by `packageURL`, or by a Maven `collectionURL` with a `group:artifact` `packageName`. A CVE record that names only a product affects no package.
- **Lightwell matches on the base only:** an installed version is on a base when it equals the advisory's `backport_base_version` string, or when it is a build an advisory publishes for that base (mapped back to its base, never matched by range). Every other version, including `X.redhat-N` rebuilds, gets nothing from Lightwell.
- **What an installed build carries:** if a live advisory publishes it as `remediated_version`, the CVEs of every live advisory on its base whose build is at or below it, ordered by rhlw number; those CVEs are `fixed` (Applied). A build number no live advisory publishes (withdrawn or skipped) carries nothing and is treated as a plain version.
- **Upstream fixes** require structured evidence for the package and CVE. Never infer a next patch from `lessThanOrEqual` or extract versions from prose. A finding with a vendor fix still counts as remediable.
- **What is offered:** for each affected CVE, every active build on the same base (and flavour) above the installed version that carries it (`lw_fixed`, lowest first). Any one of them resolves the finding, so a package with several fixing builds still counts as one package with a remediation. This applies to the base and to an installed build alike: an installed build is offered the higher builds for the CVEs it does not carry.
- **Ordinary recommendation** (`POST /api/v3/purl/recommend`): the light blue chip shows the highest eligible build carrying all applicable fixes. `5.6.1` → `5.6.1.rhlw-00027` (2 Fixed CVEs); `5.6.1.rhlw-00012` → `5.6.1.rhlw-00027` (2 Fixed CVEs). Already applied fixes remain applied.
- **Remediation report:** each CVE sits under the lowest build that fixes it (the first `lw_fixed` entry), so the report lists each such build with the CVEs it is the lowest fix for.
- **Withdrawn advisories remain visible** under Related Advisories for the CVEs they explicitly name, just like withdrawn GHSA records. They establish no base or build and provide no fix credit or recommendation.
- **One severity per CVE in every view:** across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it; a CVE with no score anywhere is `unknown`. Scores are computed from the vectors in the upstream OSV/GHSA `severity`, CVE record `metrics` and CSAF `scores` using `cvss-rs` (CVSS 4.0 includes Exploit Maturity per [TC-5626](https://github.com/guacsec/trustify/pull/2569); excluding CSAF `cvss_v4`). Lightwell never supplies a severity.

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
| CVE-2026-71290 | `maven/org.apache.httpcomponents.client5/httpclient5` | `[5.4-alpha, 5.6.3]` | — | `advisories/CVE-2026-71290.cve.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-64607 | 5.3 medium (3.1) | CVE-2026-64607: 5.3 medium (3.1)<br>GHSA-hjcp-jmpx-g3qm: 5.3 medium (3.1) |
| CVE-2026-71290 | 9.1 critical (3.1) | CVE-2026-71290: 9.1 critical (3.1) |

Version ordering for `maven/org.apache.httpcomponents.client5/httpclient5` (Maven): `5.6.0` < `5.6.1` < `5.6.1.rhlw-00012` < `5.6.1.rhlw-00026` < `5.6.1.rhlw-00027` < `5.6.2`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_5_6_0.cdx.json` | `httpclient5-5_6_0` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.0` | Below the base: Not a base: one upstream fix for two affected CVEs, no Lightwell build |
| `sbom_5_6_1.cdx.json` | `httpclient5-5_6_1` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1` | Base: offered `00012`/`00026`/`00027` for CVE-2026-64607 and `00026`/`00027` for CVE-2026-71290; report rows `00012` (CVE-2026-64607) and `00026` (CVE-2026-71290) |
| `sbom_5_6_1_rhlw_00012.cdx.json` | `httpclient5-5_6_1_rhlw_00012` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00012` | Installed build: CVE-2026-64607 Applied; CVE-2026-71290 offered `00026` and `00027`, report row `00026` |
| `sbom_5_6_1_rhlw_00026.cdx.json` | `httpclient5-5_6_1_rhlw_00026` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00026` | Second build: both CVEs Applied |
| `sbom_5_6_1_rhlw_00027.cdx.json` | `httpclient5-5_6_1_rhlw_00027` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00027` | Third build (same CVEs): both Applied |
| `sbom_5_6_2.cdx.json` | `httpclient5-5_6_2` | `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.2` | Above the base, below 5.6.3: Not a base: one upstream fix for two affected CVEs, no Lightwell build |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `5.6.0` | — | `none` | <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: []` + `upstream_fixed: []`</li></ul> |
| `5.6.1` | `5.6.1` | `5.6.1.rhlw-00012` fixes CVE-2026-64607<br>`5.6.1.rhlw-00026` fixes CVE-2026-71290 (`recommended`) | <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: [5.6.1.rhlw-00012, 5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: []`</li></ul> |
| `5.6.1.rhlw-00012` | `5.6.1` | `5.6.1.rhlw-00026` fixes CVE-2026-71290 (`recommended`) | <ul><li>`CVE-2026-64607` `fixed` (Applied)</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: []`</li></ul> |
| `5.6.1.rhlw-00026` | `5.6.1` | `none` | <ul><li>`CVE-2026-64607` `fixed` (Applied)</li><li>`CVE-2026-71290` `fixed` (Applied)</li></ul> |
| `5.6.1.rhlw-00027` | `5.6.1` | `none` | <ul><li>`CVE-2026-64607` `fixed` (Applied)</li><li>`CVE-2026-71290` `fixed` (Applied)</li></ul> |
| `5.6.2` | — | `none` | <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: []` + `upstream_fixed: []`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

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
| `sbom_5_6_0.cdx.json` | `5.6.0` | 2 (1 critical, 1 medium) | 1 |
| `sbom_5_6_1.cdx.json` | `5.6.1` | 2 (1 critical, 1 medium) | 2 |
| `sbom_5_6_1_rhlw_00012.cdx.json` | `5.6.1.rhlw-00012` | 1 (1 critical) | 1 |
| `sbom_5_6_1_rhlw_00026.cdx.json` | `5.6.1.rhlw-00026` | 0 (0) | 0 |
| `sbom_5_6_1_rhlw_00027.cdx.json` | `5.6.1.rhlw-00027` | 0 (0) | 0 |
| `sbom_5_6_2.cdx.json` | `5.6.2` | 2 (1 critical, 1 medium) | 1 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_5_6_0.cdx.json` | 2 (1 critical, 1 medium) | CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm | — | 1 | 1 | `5.6.0`: vendor —, upstream `5.6.3` |
|  |  | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | — | 1 | 0 | `5.6.0`: vendor —, upstream — |
| `sbom_5_6_1.cdx.json` | 2 (1 critical, 1 medium) | CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm | RHLW-2026-639f255bd180ae78, RHLW-2026-8118b2499151de91, RHLW-2026-90d30522143f301a | 1 | 1 | `5.6.1`: vendor `5.6.1.rhlw-00012`, `5.6.1.rhlw-00026`, `5.6.1.rhlw-00027`, upstream `5.6.3` |
|  |  | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | RHLW-2026-639f255bd180ae78, RHLW-2026-90d30522143f301a | 1 | 1 | `5.6.1`: vendor `5.6.1.rhlw-00026`, `5.6.1.rhlw-00027`, upstream — |
| `sbom_5_6_1_rhlw_00012.cdx.json` | 1 (1 critical) | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | RHLW-2026-639f255bd180ae78, RHLW-2026-90d30522143f301a | 1 | 1 | `5.6.1.rhlw-00012`: vendor `5.6.1.rhlw-00026`, `5.6.1.rhlw-00027`, upstream — |
| `sbom_5_6_1_rhlw_00026.cdx.json` | 0 | — | | | | | | |
| `sbom_5_6_1_rhlw_00027.cdx.json` | 0 | — | | | | | | |
| `sbom_5_6_2.cdx.json` | 2 (1 critical, 1 medium) | CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm | — | 1 | 1 | `5.6.2`: vendor —, upstream `5.6.3` |
|  |  | CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 | — | 1 | 0 | `5.6.2`: vendor —, upstream — |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.0` | 2 (1 critical, 1 medium) | 1 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1` | 2 (1 critical, 1 medium) | 2 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00012` | 1 (1 critical) | 1 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00026` | 0 (0) | 0 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00027` | 0 (0) | 0 |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.2` | 2 (1 critical, 1 medium) | 1 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.0` | CVE-2026-64607 | 5.3 medium | — | `5.6.3` |
|  | CVE-2026-71290 | 9.1 critical | — | — |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1` | CVE-2026-64607 | 5.3 medium | `5.6.1.rhlw-00012`, `5.6.1.rhlw-00026`, `5.6.1.rhlw-00027` | `5.6.3` |
|  | CVE-2026-71290 | 9.1 critical | `5.6.1.rhlw-00026`, `5.6.1.rhlw-00027` | — |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00012` | CVE-2026-71290 | 9.1 critical | `5.6.1.rhlw-00026`, `5.6.1.rhlw-00027` | — |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00026` | none affected | | | |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1.rhlw-00027` | none affected | | | |
| `pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.2` | CVE-2026-64607 | 5.3 medium | — | `5.6.3` |
|  | CVE-2026-71290 | 9.1 critical | — | — |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-64607 | 5.3 medium (3.1, CVE-2026-64607) | CVE-2026-64607 (CVE record), GHSA-hjcp-jmpx-g3qm (OSV) | RHLW-2026-639f255bd180ae78, RHLW-2026-8118b2499151de91, RHLW-2026-90d30522143f301a | `sbom_5_6_0.cdx.json` affected<br>`sbom_5_6_1.cdx.json` affected<br>`sbom_5_6_1_rhlw_00012.cdx.json` fixed<br>`sbom_5_6_1_rhlw_00026.cdx.json` fixed<br>`sbom_5_6_1_rhlw_00027.cdx.json` fixed<br>`sbom_5_6_2.cdx.json` affected |
| CVE-2026-71290 | 9.1 critical (3.1, CVE-2026-71290) | CVE-2026-71290 (CVE record) | RHLW-2026-639f255bd180ae78, RHLW-2026-90d30522143f301a | `sbom_5_6_0.cdx.json` affected<br>`sbom_5_6_1.cdx.json` affected<br>`sbom_5_6_1_rhlw_00012.cdx.json` affected<br>`sbom_5_6_1_rhlw_00026.cdx.json` fixed<br>`sbom_5_6_1_rhlw_00027.cdx.json` fixed<br>`sbom_5_6_2.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **2** SBOMs with recommendations, **2** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_5_6_0.cdx.json` | 0 | 0 |
| `sbom_5_6_1.cdx.json` | 1 | 2 |
| `sbom_5_6_1_rhlw_00012.cdx.json` | 1 | 1 |
| `sbom_5_6_1_rhlw_00026.cdx.json` | 0 | 0 |
| `sbom_5_6_1_rhlw_00027.cdx.json` | 0 | 0 |
| `sbom_5_6_2.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `5.6.1` | `5.6.1.rhlw-00012` | `RHLW-2026-8118b2499151de91` | CVE-2026-64607 | `sbom_5_6_1.cdx.json` |
| `5.6.1` | `5.6.1.rhlw-00026` | `RHLW-2026-639f255bd180ae78` | CVE-2026-71290 | `sbom_5_6_1.cdx.json` |
| `5.6.1.rhlw-00012` | `5.6.1.rhlw-00026` | `RHLW-2026-639f255bd180ae78` | CVE-2026-71290 | `sbom_5_6_1_rhlw_00012.cdx.json` |

## Cases

- **C-1 — Cross-build report:** `5.6.1` → `5.6.1.rhlw-00012` for CVE-2026-64607 and `5.6.1.rhlw-00026` for CVE-2026-71290 (critical). The report requires both rows even though the ordinary recommendation is `00027`.
- **C-2 — Report under the lowest build:** `00027` fixes nothing `00026` does not. It is still offered in `lw_fixed` (any carrying build resolves the finding), but no other version gets it as a recommended report row.
- **C-3 — Installed build is offered the next fixes:** `5.6.1.rhlw-00012` → CVE-2026-64607 Applied, CVE-2026-71290 `affected` with `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]`; report `recommended` `00026` (the lowest).
- **C-4 — Not a base:** `5.6.0` and `5.6.2` have one upstream fix: `5.6.3` for CVE-2026-64607. CVE-2026-71290 remains affected without a structured fix.

## Notes and open questions

- GHSA-hjcp-jmpx-g3qm explicitly fixes CVE-2026-64607 in `5.6.3`. CVE-2026-71290 mentions `5.6.4` only in prose; its structured range ends at `5.6.3` inclusive.
- `expected-remediation.json` now lists all six files in `advisories/` (it listed three before), so the Rust harness ingests every advisory.

## References
- LW advisories: `advisories/RHLW-2026-639f255bd180ae78.json`, `advisories/RHLW-2026-8118b2499151de91.json`, `advisories/RHLW-2026-90d30522143f301a.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-64607.cve.json`, `advisories/CVE-2026-71290.cve.json`, `advisories/GHSA-hjcp-jmpx-g3qm.json`
- SBOMs: `sbom_5_6_0.cdx.json`, `sbom_5_6_1.cdx.json`, `sbom_5_6_1_rhlw_00012.cdx.json`, `sbom_5_6_1_rhlw_00026.cdx.json`, `sbom_5_6_1_rhlw_00027.cdx.json`, `sbom_5_6_2.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
