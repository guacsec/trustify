# lightwell_crossbranch_per_cve_logback — one advisory per base, different CVE sets per base, and a build no advisory names

`ch.qos.logback:logback-core` has three Lightwell advisories on three bases, each fixing a different set of CVEs: `1.5.9.rhlw-00031` (CVE-2024-12798, CVE-2024-12801, CVE-2026-10532), `1.5.16.rhlw-00002` (CVE-2026-10532) and `1.5.18.rhlw-00003` (CVE-2026-1225). Each base is offered only its own build and only for its own CVEs. `1.5.16.rhlw-00022` is a **negative case**: it looks like a Lightwell build, but no advisory names it, so Lightwell shares nothing about it.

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
| CVE-2026-10532 | 6.3 medium (4.0) | CVE-2026-10532: 6.3 medium (4.0)<br>GHSA-jhq6-gfmj-v8fx: 6.3 medium (4.0) |
| CVE-2026-1225 | 1.8 low (4.0) | CVE-2026-1225: 1.8 low (4.0)<br>GHSA-qqpg-mvqg-649v: 1.8 low (4.0) |

Version ordering for `maven/ch.qos.logback/logback-core` (Maven): `1.5.8` < `1.5.9` < `1.5.9.rhlw-00031` < `1.5.16` < `1.5.16.rhlw-00002` < `1.5.16.rhlw-00022` < `1.5.18` < `1.5.18.rhlw-00003` < `1.5.19`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_1_5_8.cdx.json` | `logback-core-1_5_8` | `pkg:maven/ch.qos.logback/logback-core@1.5.8` | Below the first base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_1_5_9.cdx.json` | `logback-core-1_5_9` | `pkg:maven/ch.qos.logback/logback-core@1.5.9` | Base: `1.5.9.rhlw-00031` fixes 3 CVEs; CVE-2026-1225 stays unremediated |
| `sbom_1_5_9_rhlw_00031.cdx.json` | `logback-core-1_5_9_rhlw_00031` | `pkg:maven/ch.qos.logback/logback-core@1.5.9.rhlw-00031` | Build: 3 CVEs Applied, CVE-2026-1225 affected by upstream |
| `sbom_1_5_16.cdx.json` | `logback-core-1_5_16` | `pkg:maven/ch.qos.logback/logback-core@1.5.16` | Base: `1.5.16.rhlw-00002` fixes CVE-2026-10532 only |
| `sbom_1_5_16_rhlw_00002.cdx.json` | `logback-core-1_5_16_rhlw_00002` | `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00002` | Build: CVE-2026-10532 Applied, CVE-2026-1225 affected |
| `sbom_1_5_16_rhlw_00022.cdx.json` | `logback-core-1_5_16_rhlw_00022` | `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022` | Negative: rhlw-looking version that no advisory names. Nothing from Lightwell; status from upstream only |
| `sbom_1_5_18.cdx.json` | `logback-core-1_5_18` | `pkg:maven/ch.qos.logback/logback-core@1.5.18` | Base: `1.5.18.rhlw-00003` fixes CVE-2026-1225 only; CVE-2026-10532 unremediated |
| `sbom_1_5_18_rhlw_00003.cdx.json` | `logback-core-1_5_18_rhlw_00003` | `pkg:maven/ch.qos.logback/logback-core@1.5.18.rhlw-00003` | Build: CVE-2026-1225 Applied, CVE-2026-10532 affected |
| `sbom_1_5_19.cdx.json` | `logback-core-1_5_19` | `pkg:maven/ch.qos.logback/logback-core@1.5.19` | Above the last base: Not a base: status and fixes from upstream only, no Lightwell build |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `1.5.8` | — | `none` | <ul><li>`CVE-2024-12798` `affected` → `lw_fixed: []` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2024-12801` `affected` → `lw_fixed: []` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.9` | `1.5.9` | `1.5.9.rhlw-00031` fixes CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 (`recommended`) | <ul><li>`CVE-2024-12798` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2024-12801` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2026-10532` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.9.rhlw-00031` | `1.5.9` | `Applied` (`applied`) | <ul><li>`CVE-2024-12798` `fixed` (Applied)</li><li>`CVE-2024-12801` `fixed` (Applied)</li><li>`CVE-2026-10532` `fixed` (Applied)</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.16` | `1.5.16` | `1.5.16.rhlw-00002` fixes CVE-2026-10532 (`recommended`) | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `affected` → `lw_fixed: [1.5.16.rhlw-00002]` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.16.rhlw-00002` | `1.5.16` | `Applied` (`applied`) | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `fixed` (Applied)</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.16.rhlw-00022` | `1.5.16` | `none` | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.18` | `1.5.18` | `1.5.18.rhlw-00003` fixes CVE-2026-1225 (`recommended`) | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]`</li></ul> |
| `1.5.18.rhlw-00003` | `1.5.18` | `Applied` (`applied`) | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `fixed` (Applied)</li></ul> |
| `1.5.19` | — | `none` | <ul><li>`CVE-2024-12798` `fixed` (Fixed (upstream))</li><li>`CVE-2024-12801` `fixed` (Fixed (upstream))</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_1_5_8.cdx.json` | 4 (2 medium, 2 low) |
| `sbom_1_5_9.cdx.json` | 4 (2 medium, 2 low) |
| `sbom_1_5_9_rhlw_00031.cdx.json` | 1 (1 low) |
| `sbom_1_5_16.cdx.json` | 2 (1 medium, 1 low) |
| `sbom_1_5_16_rhlw_00002.cdx.json` | 1 (1 low) |
| `sbom_1_5_16_rhlw_00022.cdx.json` | 2 (1 medium, 1 low) |
| `sbom_1_5_18.cdx.json` | 2 (1 medium, 1 low) |
| `sbom_1_5_18_rhlw_00003.cdx.json` | 1 (1 medium) |
| `sbom_1_5_19.cdx.json` | 2 (1 medium, 1 low) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_1_5_8.cdx.json` | `1.5.8` | 4 (2 medium, 2 low) | 4 |
| `sbom_1_5_9.cdx.json` | `1.5.9` | 4 (2 medium, 2 low) | 4 |
| `sbom_1_5_9_rhlw_00031.cdx.json` | `1.5.9.rhlw-00031` | 1 (1 low) | 1 |
| `sbom_1_5_16.cdx.json` | `1.5.16` | 2 (1 medium, 1 low) | 2 |
| `sbom_1_5_16_rhlw_00002.cdx.json` | `1.5.16.rhlw-00002` | 1 (1 low) | 1 |
| `sbom_1_5_16_rhlw_00022.cdx.json` | `1.5.16.rhlw-00022` | 2 (1 medium, 1 low) | 2 |
| `sbom_1_5_18.cdx.json` | `1.5.18` | 2 (1 medium, 1 low) | 2 |
| `sbom_1_5_18_rhlw_00003.cdx.json` | `1.5.18.rhlw-00003` | 1 (1 medium) | 1 |
| `sbom_1_5_19.cdx.json` | `1.5.19` | 2 (1 medium, 1 low) | 2 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_1_5_8.cdx.json` | 4 (2 medium, 2 low) | CVE-2024-12798 | 5.9 medium (4.0, CVE-2024-12798) | GHSA-pr98-23f8-jwxv | — | 1 | 1 | `1.5.8`: vendor —, upstream `1.3.15`, `1.5.13` |
|  |  | CVE-2024-12801 | 2.4 low (4.0, CVE-2024-12801) | GHSA-6v67-2wr5-gvf4 | — | 1 | 1 | `1.5.8`: vendor —, upstream `1.3.15`, `1.5.13` |
|  |  | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | — | 1 | 1 | `1.5.8`: vendor —, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.8`: vendor —, upstream `1.5.25` |
| `sbom_1_5_9.cdx.json` | 4 (2 medium, 2 low) | CVE-2024-12798 | 5.9 medium (4.0, CVE-2024-12798) | GHSA-pr98-23f8-jwxv | RHLW-2026-07e5370d09e5a6f8 | 1 | 1 | `1.5.9`: vendor `1.5.9.rhlw-00031`, upstream `1.3.15`, `1.5.13` |
|  |  | CVE-2024-12801 | 2.4 low (4.0, CVE-2024-12801) | GHSA-6v67-2wr5-gvf4 | RHLW-2026-07e5370d09e5a6f8 | 1 | 1 | `1.5.9`: vendor `1.5.9.rhlw-00031`, upstream `1.3.15`, `1.5.13` |
|  |  | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | RHLW-2026-07e5370d09e5a6f8 | 1 | 1 | `1.5.9`: vendor `1.5.9.rhlw-00031`, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.9`: vendor —, upstream `1.5.25` |
| `sbom_1_5_9_rhlw_00031.cdx.json` | 1 (1 low) | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.9.rhlw-00031`: vendor —, upstream `1.5.25` |
| `sbom_1_5_16.cdx.json` | 2 (1 medium, 1 low) | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | RHLW-2026-666a4e7d1066f856 | 1 | 1 | `1.5.16`: vendor `1.5.16.rhlw-00002`, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.16`: vendor —, upstream `1.5.25` |
| `sbom_1_5_16_rhlw_00002.cdx.json` | 1 (1 low) | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.16.rhlw-00002`: vendor —, upstream `1.5.25` |
| `sbom_1_5_16_rhlw_00022.cdx.json` | 2 (1 medium, 1 low) | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | — | 1 | 1 | `1.5.16.rhlw-00022`: vendor —, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.16.rhlw-00022`: vendor —, upstream `1.5.25` |
| `sbom_1_5_18.cdx.json` | 2 (1 medium, 1 low) | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | — | 1 | 1 | `1.5.18`: vendor —, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | RHLW-2026-730f8211b080b586 | 1 | 1 | `1.5.18`: vendor `1.5.18.rhlw-00003`, upstream `1.5.25` |
| `sbom_1_5_18_rhlw_00003.cdx.json` | 1 (1 medium) | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | — | 1 | 1 | `1.5.18.rhlw-00003`: vendor —, upstream `1.5.34` |
| `sbom_1_5_19.cdx.json` | 2 (1 medium, 1 low) | CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | GHSA-jhq6-gfmj-v8fx | — | 1 | 1 | `1.5.19`: vendor —, upstream `1.5.34` |
|  |  | CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | GHSA-qqpg-mvqg-649v | — | 1 | 1 | `1.5.19`: vendor —, upstream `1.5.25` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/ch.qos.logback/logback-core@1.5.8` | 4 (2 medium, 2 low) | 4 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.9` | 4 (2 medium, 2 low) | 4 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.9.rhlw-00031` | 1 (1 low) | 1 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.16` | 2 (1 medium, 1 low) | 2 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00002` | 1 (1 low) | 1 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022` | 2 (1 medium, 1 low) | 2 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.18` | 2 (1 medium, 1 low) | 2 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.18.rhlw-00003` | 1 (1 medium) | 1 |
| `pkg:maven/ch.qos.logback/logback-core@1.5.19` | 2 (1 medium, 1 low) | 2 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/ch.qos.logback/logback-core@1.5.8` | CVE-2024-12798 | 5.9 medium | — | `1.3.15`, `1.5.13` |
|  | CVE-2024-12801 | 2.4 low | — | `1.3.15`, `1.5.13` |
|  | CVE-2026-10532 | 6.3 medium | — | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | — | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.9` | CVE-2024-12798 | 5.9 medium | `1.5.9.rhlw-00031` | `1.3.15`, `1.5.13` |
|  | CVE-2024-12801 | 2.4 low | `1.5.9.rhlw-00031` | `1.3.15`, `1.5.13` |
|  | CVE-2026-10532 | 6.3 medium | `1.5.9.rhlw-00031` | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | — | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.9.rhlw-00031` | CVE-2026-1225 | 1.8 low | — | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.16` | CVE-2026-10532 | 6.3 medium | `1.5.16.rhlw-00002` | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | — | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00002` | CVE-2026-1225 | 1.8 low | — | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022` | CVE-2026-10532 | 6.3 medium | — | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | — | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.18` | CVE-2026-10532 | 6.3 medium | — | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | `1.5.18.rhlw-00003` | `1.5.25` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.18.rhlw-00003` | CVE-2026-10532 | 6.3 medium | — | `1.5.34` |
| `pkg:maven/ch.qos.logback/logback-core@1.5.19` | CVE-2026-10532 | 6.3 medium | — | `1.5.34` |
|  | CVE-2026-1225 | 1.8 low | — | `1.5.25` |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2024-12798 | 5.9 medium (4.0, CVE-2024-12798) | CVE-2024-12798 (CVE record), GHSA-pr98-23f8-jwxv (OSV) | RHLW-2026-07e5370d09e5a6f8 | `sbom_1_5_8.cdx.json` affected<br>`sbom_1_5_9.cdx.json` affected<br>`sbom_1_5_9_rhlw_00031.cdx.json` fixed |
| CVE-2024-12801 | 2.4 low (4.0, CVE-2024-12801) | CVE-2024-12801 (CVE record), GHSA-6v67-2wr5-gvf4 (OSV) | RHLW-2026-07e5370d09e5a6f8 | `sbom_1_5_8.cdx.json` affected<br>`sbom_1_5_9.cdx.json` affected<br>`sbom_1_5_9_rhlw_00031.cdx.json` fixed |
| CVE-2026-10532 | 6.3 medium (4.0, CVE-2026-10532) | CVE-2026-10532 (CVE record), GHSA-jhq6-gfmj-v8fx (OSV) | RHLW-2026-07e5370d09e5a6f8, RHLW-2026-666a4e7d1066f856 | `sbom_1_5_8.cdx.json` affected<br>`sbom_1_5_9.cdx.json` affected<br>`sbom_1_5_9_rhlw_00031.cdx.json` fixed<br>`sbom_1_5_16.cdx.json` affected<br>`sbom_1_5_16_rhlw_00002.cdx.json` fixed<br>`sbom_1_5_16_rhlw_00022.cdx.json` affected<br>`sbom_1_5_18.cdx.json` affected<br>`sbom_1_5_18_rhlw_00003.cdx.json` affected<br>`sbom_1_5_19.cdx.json` affected |
| CVE-2026-1225 | 1.8 low (4.0, CVE-2026-1225) | CVE-2026-1225 (CVE record), GHSA-qqpg-mvqg-649v (OSV) | RHLW-2026-730f8211b080b586 | `sbom_1_5_8.cdx.json` affected<br>`sbom_1_5_9.cdx.json` affected<br>`sbom_1_5_9_rhlw_00031.cdx.json` affected<br>`sbom_1_5_16.cdx.json` affected<br>`sbom_1_5_16_rhlw_00002.cdx.json` affected<br>`sbom_1_5_16_rhlw_00022.cdx.json` affected<br>`sbom_1_5_18.cdx.json` affected<br>`sbom_1_5_18_rhlw_00003.cdx.json` fixed<br>`sbom_1_5_19.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **6** SBOMs with recommendations, **6** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_1_5_8.cdx.json` | 0 | 0 |
| `sbom_1_5_9.cdx.json` | 1 | 3 |
| `sbom_1_5_9_rhlw_00031.cdx.json` | 1 | 3 |
| `sbom_1_5_16.cdx.json` | 1 | 1 |
| `sbom_1_5_16_rhlw_00002.cdx.json` | 1 | 1 |
| `sbom_1_5_16_rhlw_00022.cdx.json` | 0 | 0 |
| `sbom_1_5_18.cdx.json` | 1 | 1 |
| `sbom_1_5_18_rhlw_00003.cdx.json` | 1 | 1 |
| `sbom_1_5_19.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `1.5.9` | `1.5.9.rhlw-00031` | `RHLW-2026-07e5370d09e5a6f8` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 | `sbom_1_5_9.cdx.json` |
| `1.5.9.rhlw-00031` | Applied | `RHLW-2026-07e5370d09e5a6f8` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 | `sbom_1_5_9_rhlw_00031.cdx.json` |
| `1.5.16` | `1.5.16.rhlw-00002` | `RHLW-2026-666a4e7d1066f856` | CVE-2026-10532 | `sbom_1_5_16.cdx.json` |
| `1.5.16.rhlw-00002` | Applied | `RHLW-2026-666a4e7d1066f856` | CVE-2026-10532 | `sbom_1_5_16_rhlw_00002.cdx.json` |
| `1.5.18` | `1.5.18.rhlw-00003` | `RHLW-2026-730f8211b080b586` | CVE-2026-1225 | `sbom_1_5_18.cdx.json` |
| `1.5.18.rhlw-00003` | Applied | `RHLW-2026-730f8211b080b586` | CVE-2026-1225 | `sbom_1_5_18_rhlw_00003.cdx.json` |

## Cases

- **C-1 — Per-base CVE sets:** `1.5.16` is offered `1.5.16.rhlw-00002` for CVE-2026-10532 only. CVE-2026-1225 has no Lightwell build on that base, so it stays in `unremediated_cves` with upstream fix `1.5.25`.
- **C-2 — No borrowing across bases:** `1.5.18` is not offered `1.5.9.rhlw-00031` or `1.5.16.rhlw-00002` for CVE-2026-10532, although both fix it.
- **C-3 — Upstream fixed:** from `1.5.16` up, CVE-2024-12798 and CVE-2024-12801 are fixed upstream (`1.5.13`) and do not count.
- **C-4 — Negative, build without an advisory:** `1.5.16.rhlw-00022` gets nothing from Lightwell. CVE-2026-10532 is not Applied (although `1.5.16.rhlw-00002` fixes it), there is no Lightwell build to suggest, and the report is `none`. CVE-2026-10532 and CVE-2026-1225 are `affected` through the upstream ranges only, and no Lightwell advisory appears as a source or remediation for this component.

## Notes and open questions

- Build numbers between named builds are treated as skipped, not as published builds (decided 2026-12-15). `1.5.16.rhlw-00022` is a synthetic version kept on purpose as a negative case: no advisory names it, so Lightwell must say nothing about it.
- `GHSA-qqpg-mvqg-649v` (CVE-2026-1225, `logback-core` `[0, 1.5.25)`) was vendored on 2026-12-15 with `vendor.py --only`. Before that, CVE-2026-1225 was affected only through its CVE record's `packageName: "logback-core"`, which Trustify does not turn into a package (no Maven `collectionURL`).

## References
- LW advisories: `advisories/RHLW-2026-07e5370d09e5a6f8.json`, `advisories/RHLW-2026-666a4e7d1066f856.json`, `advisories/RHLW-2026-730f8211b080b586.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2024-12798.cve.json`, `advisories/CVE-2024-12801.cve.json`, `advisories/CVE-2026-10532.cve.json`, `advisories/CVE-2026-1225.cve.json`, `advisories/GHSA-6v67-2wr5-gvf4.json`, `advisories/GHSA-jhq6-gfmj-v8fx.json`, `advisories/GHSA-pr98-23f8-jwxv.json`, `advisories/GHSA-qqpg-mvqg-649v.json`
- SBOMs: `sbom_1_5_8.cdx.json`, `sbom_1_5_9.cdx.json`, `sbom_1_5_9_rhlw_00031.cdx.json`, `sbom_1_5_16.cdx.json`, `sbom_1_5_16_rhlw_00002.cdx.json`, `sbom_1_5_16_rhlw_00022.cdx.json`, `sbom_1_5_18.cdx.json`, `sbom_1_5_18_rhlw_00003.cdx.json`, `sbom_1_5_19.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
