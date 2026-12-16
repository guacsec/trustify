# lightwell_build_collision_jackson_core — two advisories on one base, successive builds with disjoint CVEs

Two `com.fasterxml.jackson.core:jackson-core` Lightwell advisories share base `2.17.3`. `2.17.3.rhlw-00005` fixes four CVEs and `2.17.3.rhlw-00006` fixes a fifth, CVE-2026-68498. Because builds are cumulative, `00006` carries all five. This is the cross-build case: the remediation report must list **both** builds for `2.17.3`, `00005` for the four CVEs it is the lowest fix for and `00006` for CVE-2026-68498, not only the latest build.

## Rules applied

Expected results follow the decisions export of 2026-12-14 (`tools/lightwell-decisions.json`), computed by `tools/lightwell-core.js` with `policy: "remediation-only"` and hand-checked:

- **Lightwell never marks a package affected.** RHLW advisories only offer remediations. Affected / not affected comes from upstream records, matched the way Trustify's loaders do: OSV/GHSA by purl; a CVE record by `packageURL`, or by a Maven `collectionURL` with a `group:artifact` `packageName`. A CVE record that names only a product affects no package.
- **Lightwell matches on the base only:** an installed version is on a base when it equals the advisory's `backport_base_version` string, or when it is a build an advisory publishes for that base (mapped back to its base, never matched by range). Every other version, including `X.redhat-N` rebuilds, gets nothing from Lightwell.
- **What an installed build carries:** if a live advisory publishes it as `remediated_version`, the CVEs of every live advisory on its base whose build is at or below it, ordered by rhlw number; those CVEs are `fixed` (Applied). A build number no live advisory publishes (withdrawn or skipped) carries nothing and is treated as a plain version.
- **What is offered:** for each affected CVE, every active build on the same base (and flavour) above the installed version that carries it (`lw_fixed`, lowest first). Any one of them resolves the finding, so a package with several fixing builds still counts as one package with a remediation. This applies to the base and to an installed build alike: an installed build is offered the higher builds for the CVEs it does not carry.
- **Remediation report:** each CVE sits under the lowest build that fixes it (the first `lw_fixed` entry), so the report lists each such build with the CVEs it is the lowest fix for.
- **Withdrawn advisories are ignored:** no base, no build, no CVE credit, and not listed under Related Advisories.
- **One severity per CVE in every view:** across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it; a CVE with no score anywhere is `unknown`. Scores are computed from the vectors in the upstream OSV/GHSA `severity`, CVE record `metrics` and CSAF `scores` as Trustify does (`cvss-rs`, CVSS 4.0 base metrics only; Trustify ignores CSAF `cvss_v4`). Lightwell never supplies a severity.

## Data

Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`).

Lightwell advisories (remediation only):

| Advisory | base | remediated_version | CVEs | withdrawn |
|---|---|---|---|---|
| `RHLW-2026-7dcb1a44e2edeb0e` | `2.17.3` | `2.17.3.rhlw-00005` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425 | — |
| `RHLW-2026-18cc190ee66fb1ed` | `2.17.3` | `2.17.3.rhlw-00006` | CVE-2026-68498 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2026-18401 | `maven/com.fasterxml.jackson.core/jackson-core` | `[2.19.0, 2.21.1)`, `[2.15.0, 2.18.6)`, `[2.15.0, 2.18.5]` | `2.18.6`, `2.21.1` | `advisories/CVE-2026-18401.cve.json`, `advisories/GHSA-72hv-8253-57qq.json` |
| CVE-2026-68494 | `maven/com.fasterxml.jackson.core/jackson-core` | `[0, 2.18.8)`, `[2.19.0, 2.21.4)`, `[2.15.0, 2.18.8)` | `2.18.8`, `2.21.4` | `advisories/CVE-2026-68494.cve.json`, `advisories/GHSA-r7wm-3cxj-wff9.json` |
| CVE-2026-68498 | `maven/com.fasterxml.jackson.core/jackson-core` | `[2.16.0, 2.18.10)`, `[2.19.0, 2.21.6)`, `[2.22.0, 2.22.2)` | `2.18.10`, `2.21.6`, `2.22.2` | `advisories/CVE-2026-68498.cve.json` |
| CVE-2026-89407 | `maven/com.fasterxml.jackson.core/jackson-core` | `[2.17.0, 2.18.11)`, `[2.19.0, 2.21.7)`, `[2.22.0, 2.22.3)` | `2.18.11`, `2.21.7`, `2.22.3` | `advisories/CVE-2026-89407.cve.json`, `advisories/GHSA-p6pp-m3f8-5c89.json` |
| CVE-2026-89425 | `maven/com.fasterxml.jackson.core/jackson-core` | `[2.19.0, 2.21.7)`, `[2.22.0, 2.22.3)`, `[2.8.0, 2.18.11)` | `2.18.11`, `2.21.7`, `2.22.3` | `advisories/CVE-2026-89425.cve.json`, `advisories/GHSA-7hhh-6rmp-j9qf.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-18401 | 6.9 medium (4.0) | CVE-2026-18401: 6.9 medium (4.0)<br>GHSA-72hv-8253-57qq: 6.9 medium (4.0) |
| CVE-2026-68494 | 8.7 high (4.0) | CVE-2026-68494: 8.7 high (4.0)<br>GHSA-r7wm-3cxj-wff9: 8.7 high (4.0) |
| CVE-2026-68498 | 7.5 high (3.1) | CVE-2026-68498: 7.5 high (3.1) |
| CVE-2026-89407 | 7.5 high (3.1) | CVE-2026-89407: 7.5 high (3.1)<br>GHSA-p6pp-m3f8-5c89: 7.5 high (3.1) |
| CVE-2026-89425 | 7.5 high (3.1) | CVE-2026-89425: 7.5 high (3.1)<br>GHSA-7hhh-6rmp-j9qf: 7.5 high (3.1) |

Version ordering for `maven/com.fasterxml.jackson.core/jackson-core` (Maven): `2.17.2` < `2.17.3` < `2.17.3.rhlw-00005` < `2.17.3.rhlw-00006` < `2.18.0` < `2.18.10` < `2.22.2`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_2_17_2.cdx.json` | `jackson-core-2.17.2` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.2` | Below the base, not a base: every CVE `affected` by upstream, no Lightwell build |
| `sbom_2_17_3.cdx.json` | `jackson-core-2.17.3` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3` | The base: two report rows, `00005` (4 CVEs) and `00006` (CVE-2026-68498) |
| `sbom_2_17_3_rhlw_00005.cdx.json` | `jackson-core-2.17.3-rhlw-00005` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005` | Installed build: its 4 CVEs Applied; CVE-2026-68498 still affected, recommended `00006` |
| `sbom_2_17_3_rhlw_00006.cdx.json` | `jackson-core-2.17.3-rhlw-00006` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006` | Top build: carries all 5 CVEs (cumulative), report `applied` |
| `sbom_2_18_0.cdx.json` | `jackson-core-2.18.0` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.0` | Newer line, not a base: all 5 CVEs affected by upstream, no Lightwell build |
| `sbom_2_18_10.cdx.json` | `jackson-core-2.18.10` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.10` | Upstream-fixed for 3 CVEs; CVE-2026-89407 / CVE-2026-89425 still affected (fixed in 2.18.11) |
| `sbom_2_22_2.cdx.json` | `jackson-core-2.22.2` | `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.22.2` | Upstream-fixed for 3 CVEs; CVE-2026-89407 / CVE-2026-89425 still affected (fixed in 2.22.3) |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `2.17.2` | — | `none` | <ul><li>`CVE-2026-18401` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.6, 2.21.1]`</li><li>`CVE-2026-68494` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-68498` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-89407` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li><li>`CVE-2026-89425` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.17.3` | `2.17.3` | `2.17.3.rhlw-00005` fixes CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425<br>`2.17.3.rhlw-00006` fixes CVE-2026-68498 (`recommended`) | <ul><li>`CVE-2026-18401` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.6, 2.21.1]`</li><li>`CVE-2026-68494` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-68498` `affected` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-89407` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li><li>`CVE-2026-89425` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.17.3.rhlw-00005` | `2.17.3` | `2.17.3.rhlw-00006` fixes CVE-2026-68498 (`recommended`) | <ul><li>`CVE-2026-18401` `fixed` (Applied)</li><li>`CVE-2026-68494` `fixed` (Applied)</li><li>`CVE-2026-68498` `affected` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-89407` `fixed` (Applied)</li><li>`CVE-2026-89425` `fixed` (Applied)</li></ul> |
| `2.17.3.rhlw-00006` | `2.17.3` | `Applied` (`applied`) | <ul><li>`CVE-2026-18401` `fixed` (Applied)</li><li>`CVE-2026-68494` `fixed` (Applied)</li><li>`CVE-2026-68498` `fixed` (Applied)</li><li>`CVE-2026-89407` `fixed` (Applied)</li><li>`CVE-2026-89425` `fixed` (Applied)</li></ul> |
| `2.18.0` | — | `none` | <ul><li>`CVE-2026-18401` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.6, 2.21.1]`</li><li>`CVE-2026-68494` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-68498` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-89407` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li><li>`CVE-2026-89425` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.18.10` | — | `none` | <ul><li>`CVE-2026-18401` `fixed` (Fixed (upstream))</li><li>`CVE-2026-68494` `fixed` (Fixed (upstream))</li><li>`CVE-2026-68498` `fixed` (Fixed (upstream))</li><li>`CVE-2026-89407` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li><li>`CVE-2026-89425` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.22.2` | — | `none` | <ul><li>`CVE-2026-18401` `fixed` (Fixed (upstream))</li><li>`CVE-2026-68494` `fixed` (Fixed (upstream))</li><li>`CVE-2026-68498` `fixed` (Fixed (upstream))</li><li>`CVE-2026-89407` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li><li>`CVE-2026-89425` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_2_17_2.cdx.json` | 5 (4 high, 1 medium) |
| `sbom_2_17_3.cdx.json` | 5 (4 high, 1 medium) |
| `sbom_2_17_3_rhlw_00005.cdx.json` | 1 (1 high) |
| `sbom_2_17_3_rhlw_00006.cdx.json` | 0 (0) |
| `sbom_2_18_0.cdx.json` | 5 (4 high, 1 medium) |
| `sbom_2_18_10.cdx.json` | 2 (2 high) |
| `sbom_2_22_2.cdx.json` | 2 (2 high) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_2_17_2.cdx.json` | `2.17.2` | 5 (4 high, 1 medium) | 5 |
| `sbom_2_17_3.cdx.json` | `2.17.3` | 5 (4 high, 1 medium) | 5 |
| `sbom_2_17_3_rhlw_00005.cdx.json` | `2.17.3.rhlw-00005` | 1 (1 high) | 1 |
| `sbom_2_17_3_rhlw_00006.cdx.json` | `2.17.3.rhlw-00006` | 0 (0) | 0 |
| `sbom_2_18_0.cdx.json` | `2.18.0` | 5 (4 high, 1 medium) | 5 |
| `sbom_2_18_10.cdx.json` | `2.18.10` | 2 (2 high) | 2 |
| `sbom_2_22_2.cdx.json` | `2.22.2` | 2 (2 high) | 2 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_2_17_2.cdx.json` | 5 (4 high, 1 medium) | CVE-2026-18401 | 6.9 medium (4.0, CVE-2026-18401) | CVE-2026-18401, GHSA-72hv-8253-57qq | — | 1 | 1 | `2.17.2`: vendor —, upstream `2.18.6`, `2.21.1` |
|  |  | CVE-2026-68494 | 8.7 high (4.0, CVE-2026-68494) | CVE-2026-68494, GHSA-r7wm-3cxj-wff9 | — | 1 | 1 | `2.17.2`: vendor —, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-68498 | 7.5 high (3.1, CVE-2026-68498) | CVE-2026-68498 | — | 1 | 1 | `2.17.2`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-89407 | 7.5 high (3.1, CVE-2026-89407) | GHSA-p6pp-m3f8-5c89 | — | 1 | 1 | `2.17.2`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
|  |  | CVE-2026-89425 | 7.5 high (3.1, CVE-2026-89425) | GHSA-7hhh-6rmp-j9qf | — | 1 | 1 | `2.17.2`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_17_3.cdx.json` | 5 (4 high, 1 medium) | CVE-2026-18401 | 6.9 medium (4.0, CVE-2026-18401) | CVE-2026-18401, GHSA-72hv-8253-57qq | RHLW-2026-7dcb1a44e2edeb0e | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006`, upstream `2.18.6`, `2.21.1` |
|  |  | CVE-2026-68494 | 8.7 high (4.0, CVE-2026-68494) | CVE-2026-68494, GHSA-r7wm-3cxj-wff9 | RHLW-2026-7dcb1a44e2edeb0e | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-68498 | 7.5 high (3.1, CVE-2026-68498) | CVE-2026-68498 | RHLW-2026-18cc190ee66fb1ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00006`, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-89407 | 7.5 high (3.1, CVE-2026-89407) | GHSA-p6pp-m3f8-5c89 | RHLW-2026-7dcb1a44e2edeb0e | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006`, upstream `2.18.11`, `2.21.7`, `2.22.3` |
|  |  | CVE-2026-89425 | 7.5 high (3.1, CVE-2026-89425) | GHSA-7hhh-6rmp-j9qf | RHLW-2026-7dcb1a44e2edeb0e | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006`, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_17_3_rhlw_00005.cdx.json` | 1 (1 high) | CVE-2026-68498 | 7.5 high (3.1, CVE-2026-68498) | CVE-2026-68498 | RHLW-2026-18cc190ee66fb1ed | 1 | 1 | `2.17.3.rhlw-00005`: vendor `2.17.3.rhlw-00006`, upstream `2.18.10`, `2.21.6`, `2.22.2` |
| `sbom_2_17_3_rhlw_00006.cdx.json` | 0 | — | | | | | | |
| `sbom_2_18_0.cdx.json` | 5 (4 high, 1 medium) | CVE-2026-18401 | 6.9 medium (4.0, CVE-2026-18401) | CVE-2026-18401, GHSA-72hv-8253-57qq | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.6`, `2.21.1` |
|  |  | CVE-2026-68494 | 8.7 high (4.0, CVE-2026-68494) | CVE-2026-68494, GHSA-r7wm-3cxj-wff9 | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-68498 | 7.5 high (3.1, CVE-2026-68498) | CVE-2026-68498 | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-89407 | 7.5 high (3.1, CVE-2026-89407) | GHSA-p6pp-m3f8-5c89 | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
|  |  | CVE-2026-89425 | 7.5 high (3.1, CVE-2026-89425) | GHSA-7hhh-6rmp-j9qf | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_18_10.cdx.json` | 2 (2 high) | CVE-2026-89407 | 7.5 high (3.1, CVE-2026-89407) | GHSA-p6pp-m3f8-5c89 | — | 1 | 1 | `2.18.10`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
|  |  | CVE-2026-89425 | 7.5 high (3.1, CVE-2026-89425) | GHSA-7hhh-6rmp-j9qf | — | 1 | 1 | `2.18.10`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_22_2.cdx.json` | 2 (2 high) | CVE-2026-89407 | 7.5 high (3.1, CVE-2026-89407) | GHSA-p6pp-m3f8-5c89 | — | 1 | 1 | `2.22.2`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
|  |  | CVE-2026-89425 | 7.5 high (3.1, CVE-2026-89425) | GHSA-7hhh-6rmp-j9qf | — | 1 | 1 | `2.22.2`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.2` | 5 (4 high, 1 medium) | 5 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3` | 5 (4 high, 1 medium) | 5 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005` | 1 (1 high) | 1 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006` | 0 (0) | 0 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.0` | 5 (4 high, 1 medium) | 5 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.10` | 2 (2 high) | 2 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.22.2` | 2 (2 high) | 2 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.2` | CVE-2026-18401 | 6.9 medium | — | `2.18.6`, `2.21.1` |
|  | CVE-2026-68494 | 8.7 high | — | `2.18.8`, `2.21.4` |
|  | CVE-2026-68498 | 7.5 high | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-89407 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
|  | CVE-2026-89425 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3` | CVE-2026-18401 | 6.9 medium | `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006` | `2.18.6`, `2.21.1` |
|  | CVE-2026-68494 | 8.7 high | `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006` | `2.18.8`, `2.21.4` |
|  | CVE-2026-68498 | 7.5 high | `2.17.3.rhlw-00006` | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-89407 | 7.5 high | `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006` | `2.18.11`, `2.21.7`, `2.22.3` |
|  | CVE-2026-89425 | 7.5 high | `2.17.3.rhlw-00005`, `2.17.3.rhlw-00006` | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005` | CVE-2026-68498 | 7.5 high | `2.17.3.rhlw-00006` | `2.18.10`, `2.21.6`, `2.22.2` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006` | none affected | | | |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.0` | CVE-2026-18401 | 6.9 medium | — | `2.18.6`, `2.21.1` |
|  | CVE-2026-68494 | 8.7 high | — | `2.18.8`, `2.21.4` |
|  | CVE-2026-68498 | 7.5 high | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-89407 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
|  | CVE-2026-89425 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.10` | CVE-2026-89407 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
|  | CVE-2026-89425 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-core@2.22.2` | CVE-2026-89407 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
|  | CVE-2026-89425 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-18401 | 6.9 medium (4.0, CVE-2026-18401) | CVE-2026-18401 (CVE record), GHSA-72hv-8253-57qq (OSV) | RHLW-2026-7dcb1a44e2edeb0e | `sbom_2_17_2.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_17_3_rhlw_00005.cdx.json` fixed<br>`sbom_2_17_3_rhlw_00006.cdx.json` fixed<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-68494 | 8.7 high (4.0, CVE-2026-68494) | CVE-2026-68494 (CVE record), GHSA-r7wm-3cxj-wff9 (OSV) | RHLW-2026-7dcb1a44e2edeb0e | `sbom_2_17_2.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_17_3_rhlw_00005.cdx.json` fixed<br>`sbom_2_17_3_rhlw_00006.cdx.json` fixed<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-68498 | 7.5 high (3.1, CVE-2026-68498) | CVE-2026-68498 (CVE record) | RHLW-2026-18cc190ee66fb1ed | `sbom_2_17_2.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_17_3_rhlw_00005.cdx.json` affected<br>`sbom_2_17_3_rhlw_00006.cdx.json` fixed<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-89407 | 7.5 high (3.1, CVE-2026-89407) | CVE-2026-89407 (CVE record), GHSA-p6pp-m3f8-5c89 (OSV) | RHLW-2026-7dcb1a44e2edeb0e | `sbom_2_17_2.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_17_3_rhlw_00005.cdx.json` fixed<br>`sbom_2_17_3_rhlw_00006.cdx.json` fixed<br>`sbom_2_18_0.cdx.json` affected<br>`sbom_2_18_10.cdx.json` affected<br>`sbom_2_22_2.cdx.json` affected |
| CVE-2026-89425 | 7.5 high (3.1, CVE-2026-89425) | CVE-2026-89425 (CVE record), GHSA-7hhh-6rmp-j9qf (OSV) | RHLW-2026-7dcb1a44e2edeb0e | `sbom_2_17_2.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_17_3_rhlw_00005.cdx.json` fixed<br>`sbom_2_17_3_rhlw_00006.cdx.json` fixed<br>`sbom_2_18_0.cdx.json` affected<br>`sbom_2_18_10.cdx.json` affected<br>`sbom_2_22_2.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **3** SBOMs with recommendations, **3** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_2_17_2.cdx.json` | 0 | 0 |
| `sbom_2_17_3.cdx.json` | 1 | 5 |
| `sbom_2_17_3_rhlw_00005.cdx.json` | 1 | 5 |
| `sbom_2_17_3_rhlw_00006.cdx.json` | 1 | 5 |
| `sbom_2_18_0.cdx.json` | 0 | 0 |
| `sbom_2_18_10.cdx.json` | 0 | 0 |
| `sbom_2_22_2.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `2.17.3` | `2.17.3.rhlw-00005` | `RHLW-2026-7dcb1a44e2edeb0e` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425 | `sbom_2_17_3.cdx.json` |
| `2.17.3` | `2.17.3.rhlw-00006` | `RHLW-2026-18cc190ee66fb1ed` | CVE-2026-68498 | `sbom_2_17_3.cdx.json` |
| `2.17.3.rhlw-00005` | Applied | `RHLW-2026-7dcb1a44e2edeb0e` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425 | `sbom_2_17_3_rhlw_00005.cdx.json` |
| `2.17.3.rhlw-00005` | `2.17.3.rhlw-00006` | `RHLW-2026-18cc190ee66fb1ed` | CVE-2026-68498 | `sbom_2_17_3_rhlw_00005.cdx.json` |
| `2.17.3.rhlw-00006` | Applied | `RHLW-2026-7dcb1a44e2edeb0e` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425 | `sbom_2_17_3_rhlw_00006.cdx.json` |
| `2.17.3.rhlw-00006` | Applied | `RHLW-2026-18cc190ee66fb1ed` | CVE-2026-68498 | `sbom_2_17_3_rhlw_00006.cdx.json` |

## Cases

- **C-1 — Cross-build report (the reported bug):** `2.17.3` → report rows `2.17.3.rhlw-00005` for CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425 and `2.17.3.rhlw-00006` for CVE-2026-68498. A report that shows only `00006` with one CVE, or only `00006` with all five, is wrong.
- **C-2 — Installed build is offered the next fix:** `2.17.3.rhlw-00005` → the four CVEs it carries are `fixed` (Applied); CVE-2026-68498 is `affected` with `lw_fixed: [2.17.3.rhlw-00006]`; report `recommended` `00006`.
- **C-3 — Cumulative top build:** `2.17.3.rhlw-00006` carries the CVEs of both advisories on `2.17.3`, so all five are Applied and the report is `applied`.
- **C-4 — Not a base:** `2.17.2`, `2.18.0`, `2.18.10`, `2.22.2` get no Lightwell build even though both advisories use `introduced: "0"` ranges. Status and fixes come from upstream only.
- **C-5 — Upstream fixed:** `2.18.10` is past the upstream fix for CVE-2026-18401, CVE-2026-68494 and CVE-2026-68498, so those are `fixed` (Fixed (upstream)) and do not count on any page.

## Notes and open questions

- The RHLW advisory for CVE-2026-68498 also names `GHSA-649p-m576-vr99`, which is not vendored (see `upstream_bug.md`). CVE-2026-68498 is therefore covered by its CVE record alone, which is the only Sources entry on the Vulnerabilities tab. It does not change any verdict.
- Upstream lists several fix branches per CVE (`2.18.x`, `2.21.x`, `2.22.x`). `upstream_fixed` lists every branch, as Trustify returns them per advisory.

## References
- LW advisories: `advisories/RHLW-2026-18cc190ee66fb1ed.json`, `advisories/RHLW-2026-7dcb1a44e2edeb0e.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-18401.cve.json`, `advisories/CVE-2026-68494.cve.json`, `advisories/CVE-2026-68498.cve.json`, `advisories/CVE-2026-89407.cve.json`, `advisories/CVE-2026-89425.cve.json`, `advisories/GHSA-72hv-8253-57qq.json`, `advisories/GHSA-7hhh-6rmp-j9qf.json`, `advisories/GHSA-p6pp-m3f8-5c89.json`, `advisories/GHSA-r7wm-3cxj-wff9.json`
- SBOMs: `sbom_2_17_2.cdx.json`, `sbom_2_17_3.cdx.json`, `sbom_2_17_3_rhlw_00005.cdx.json`, `sbom_2_17_3_rhlw_00006.cdx.json`, `sbom_2_18_0.cdx.json`, `sbom_2_18_10.cdx.json`, `sbom_2_22_2.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
