# lightwell_flavor_qualifier_guava — `-jre` / `-android` flavours and builds that sort below their base

`com.google.guava:guava` advisories cover flavourless bases (`19.0`, `20.0`), `-jre` bases and one `-android` base. The builds use a dotted qualifier (`33.2.1.jre-rhlw-00001`), which Maven sorts **below** the hyphenated base `33.2.1-jre`. Bases and builds are therefore matched by string, and builds on a base are ordered by their rhlw number. Strict base also settles the flavour question: a `-jre` build is only ever offered to its exact `-jre` base.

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

Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`).

Lightwell advisories (remediation only):

| Advisory | base | remediated_version | CVEs | withdrawn |
|---|---|---|---|---|
| `RHLW-2026-19a4c1f478f28da2` | `19.0` | `19.0.0.rhlw-00001` | CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 | — |
| `RHLW-2026-2659983f02741e63` | `20.0` | `20.0.0.rhlw-00001` | CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 | — |
| `RHLW-2026-ec31891abee5e153` | `28.2-jre` | `28.2.0.jre-rhlw-00001` | CVE-2023-2976, CVE-2026-102554 | — |
| `RHLW-2026-5c305d26ad407498` | `30.1.1-android` | `30.1.1.android-rhlw-00001` | CVE-2023-2976 | — |
| `RHLW-2026-650b83ecb6900404` | `30.1.1-android` | `30.1.1.android-rhlw-00002` | CVE-2023-2976 | — |
| `RHLW-2026-027c7c2e848a6613` | `32.0.0-jre` | `32.0.0.jre-rhlw-00001` | CVE-2026-102554 | — |
| `RHLW-2026-beae96651cf48d01` | `32.0.1-jre` | `32.0.1.jre-rhlw-00001` | CVE-2026-102554 | — |
| `RHLW-2026-688eb055fb69a082` | `32.1.2-jre` | `32.1.2.jre-rhlw-00001` | CVE-2026-102554 | — |
| `RHLW-2026-a17aafb21bdd3161` | `33.2.1-jre` | `33.2.1.jre-rhlw-00001` | CVE-2026-102554 | — |
| `RHLW-2026-739102fc575f2927` | `33.3.1-jre` | `33.3.1.jre-rhlw-00001` | CVE-2026-102554 | — |
| `RHLW-2026-5a7d550c5b5ddb59` | `33.5.0-jre` | `33.5.0.jre-rhlw-00001` | CVE-2026-102554 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2018-10237 | `maven/com.google.guava/guava` | `[11.0, 24.1.1-android)` | `24.1.1-android` | `advisories/CVE-2018-10237.cve.json`, `advisories/GHSA-mvr2-9pj6-7w5j.json` |
| CVE-2020-8908 | `maven/com.google.guava/guava` | `[0, 32.0.0-android)` | `32.0.0-android` | `advisories/CVE-2020-8908.cve.json`, `advisories/GHSA-5mg8-w23w-74h3.json` |
| CVE-2023-2976 | `maven/com.google.guava/guava` | `[1.0, 32.0.0-android)` | `32.0.0-android` | `advisories/CVE-2023-2976.cve.json`, `advisories/GHSA-7g45-4rm6-3mm3.json` |
| CVE-2026-102554 | `maven/com.google.guava/guava` | `[4.0, 33.7.2-android)` | `33.7.2-android` | `advisories/CVE-2026-102554.cve.json`, `advisories/GHSA-xxph-c9ww-hj94.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2018-10237 | none → unknown | GHSA-mvr2-9pj6-7w5j: 5.9 medium (3.1) |
| CVE-2020-8908 | 3.3 low (3.1) | CVE-2020-8908: 3.3 low (3.1)<br>GHSA-5mg8-w23w-74h3: 3.3 low (3.1) |
| CVE-2023-2976 | 5.5 medium (3.1) | CVE-2023-2976: 5.5 medium (3.1), 5.5 medium (3.1)<br>GHSA-7g45-4rm6-3mm3: 5.5 medium (3.1) |
| CVE-2026-102554 | 8.2 high (4.0) | CVE-2026-102554: 8.2 high (4.0)<br>GHSA-xxph-c9ww-hj94: 5.9 medium (3.1), 8.2 high (4.0) |

Version ordering for `maven/com.google.guava/guava` (Maven): `19.0` < `19.0.0.rhlw-00001` < `20.0` < `20.0.0.rhlw-00001` < `28.2-jre` < `28.2.0.jre-rhlw-00001` < `30.1.1.android-rhlw-00001` < `30.1.1.android-rhlw-00002` < `30.1.1-android` < `30.1.1-jre` < `32.0.0-android` < `32.0.0-jre` < `32.0.0.jre-rhlw-00001` < `32.0.1.jre-rhlw-00001` < `32.0.1-jre` < `32.1.2.jre-rhlw-00001` < `32.1.2-jre` < `33.2.1.jre-rhlw-00001` < `33.2.1-jre` < `33.3.1.jre-rhlw-00001` < `33.3.1-jre` < `33.5.0-jre` < `33.5.0.jre-rhlw-00001` < `33.7.2-jre`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_19_0.cdx.json` | `guava-19_0` | `pkg:maven/com.google.guava/guava@19.0` | Flavourless base: `19.0.0.rhlw-00001` fixes 3 CVEs (padded base); CVE-2020-8908 unremediated |
| `sbom_19_0_0_rhlw_00001.cdx.json` | `guava-19_0_0_rhlw_00001` | `pkg:maven/com.google.guava/guava@19.0.0.rhlw-00001` | Build: 3 CVEs Applied, CVE-2020-8908 affected by upstream |
| `sbom_28_2_jre.cdx.json` | `guava-28_2_jre` | `pkg:maven/com.google.guava/guava@28.2-jre` | `-jre` base: `28.2.0.jre-rhlw-00001` fixes 2 CVEs |
| `sbom_28_2_0_jre_rhlw_00001.cdx.json` | `guava-28_2_0_jre_rhlw_00001` | `pkg:maven/com.google.guava/guava@28.2.0.jre-rhlw-00001` | Build: 2 CVEs Applied |
| `sbom_30_1_1_android.cdx.json` | `guava-30_1_1_android` | `pkg:maven/com.google.guava/guava@30.1.1-android` | `-android` base: offered `30.1.1.android-rhlw-00001` and `00002` for CVE-2023-2976; report row `00001` (the lowest) |
| `sbom_30_1_1_android_rhlw_00001.cdx.json` | `guava-30_1_1_android_rhlw_00001` | `pkg:maven/com.google.guava/guava@30.1.1.android-rhlw-00001` | First android build: CVE-2023-2976 Applied |
| `sbom_30_1_1_android_rhlw_00002.cdx.json` | `guava-30_1_1_android_rhlw_00002` | `pkg:maven/com.google.guava/guava@30.1.1.android-rhlw-00002` | Rebuild: CVE-2023-2976 Applied |
| `sbom_30_1_1_jre.cdx.json` | `guava-30_1_1_jre` | `pkg:maven/com.google.guava/guava@30.1.1-jre` | Same number, other flavour: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_32_0_0_android.cdx.json` | `guava-32_0_0_android` | `pkg:maven/com.google.guava/guava@32.0.0-android` | Not a base (only `32.0.0-jre` is): upstream only |
| `sbom_32_0_0_jre.cdx.json` | `guava-32_0_0_jre` | `pkg:maven/com.google.guava/guava@32.0.0-jre` | `-jre` base: `32.0.0.jre-rhlw-00001` for CVE-2026-102554 |
| `sbom_33_2_1_jre.cdx.json` | `guava-33_2_1_jre` | `pkg:maven/com.google.guava/guava@33.2.1-jre` | `-jre` base whose build sorts below it: `33.2.1.jre-rhlw-00001` for CVE-2026-102554 |
| `sbom_33_2_1_jre_rhlw_00001.cdx.json` | `guava-33_2_1_jre_rhlw_00001` | `pkg:maven/com.google.guava/guava@33.2.1.jre-rhlw-00001` | Build: Applied |
| `sbom_33_7_2_jre.cdx.json` | `guava-33_7_2_jre` | `pkg:maven/com.google.guava/guava@33.7.2-jre` | Upstream fixed for every CVE |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `19.0` | `19.0` | `19.0.0.rhlw-00001` fixes CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 (`recommended`) | <ul><li>`CVE-2018-10237` `affected` → `lw_fixed: [19.0.0.rhlw-00001]` + `upstream_fixed: [24.1.1-android]`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: [19.0.0.rhlw-00001]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [19.0.0.rhlw-00001]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `19.0.0.rhlw-00001` | `19.0` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Applied)</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied)</li><li>`CVE-2026-102554` `fixed` (Applied)</li></ul> |
| `28.2-jre` | `28.2-jre` | `28.2.0.jre-rhlw-00001` fixes CVE-2023-2976, CVE-2026-102554 (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: [28.2.0.jre-rhlw-00001]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [28.2.0.jre-rhlw-00001]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `28.2.0.jre-rhlw-00001` | `28.2-jre` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied)</li><li>`CVE-2026-102554` `fixed` (Applied)</li></ul> |
| `30.1.1-android` | `30.1.1-android` | `30.1.1.android-rhlw-00001` fixes CVE-2023-2976 (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: [30.1.1.android-rhlw-00001, 30.1.1.android-rhlw-00002]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1.android-rhlw-00001` | `30.1.1-android` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied)</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1.android-rhlw-00002` | `30.1.1-android` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied)</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1-jre` | — | `none` | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `32.0.0-android` | — | `none` | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream))</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream))</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `32.0.0-jre` | `32.0.0-jre` | `32.0.0.jre-rhlw-00001` fixes CVE-2026-102554 (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream))</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream))</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [32.0.0.jre-rhlw-00001]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `33.2.1-jre` | `33.2.1-jre` | `33.2.1.jre-rhlw-00001` fixes CVE-2026-102554 (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream))</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream))</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [33.2.1.jre-rhlw-00001]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `33.2.1.jre-rhlw-00001` | `33.2.1-jre` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream))</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream))</li><li>`CVE-2026-102554` `fixed` (Applied)</li></ul> |
| `33.7.2-jre` | — | `none` | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream))</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream))</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream))</li><li>`CVE-2026-102554` `fixed` (Fixed (upstream))</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_19_0.cdx.json` | 4 (1 high, 2 medium, 1 low) |
| `sbom_19_0_0_rhlw_00001.cdx.json` | 1 (1 low) |
| `sbom_28_2_jre.cdx.json` | 3 (1 high, 1 medium, 1 low) |
| `sbom_28_2_0_jre_rhlw_00001.cdx.json` | 1 (1 low) |
| `sbom_30_1_1_android.cdx.json` | 3 (1 high, 1 medium, 1 low) |
| `sbom_30_1_1_android_rhlw_00001.cdx.json` | 2 (1 high, 1 low) |
| `sbom_30_1_1_android_rhlw_00002.cdx.json` | 2 (1 high, 1 low) |
| `sbom_30_1_1_jre.cdx.json` | 3 (1 high, 1 medium, 1 low) |
| `sbom_32_0_0_android.cdx.json` | 1 (1 high) |
| `sbom_32_0_0_jre.cdx.json` | 1 (1 high) |
| `sbom_33_2_1_jre.cdx.json` | 1 (1 high) |
| `sbom_33_2_1_jre_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_33_7_2_jre.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_19_0.cdx.json` | `19.0` | 4 (1 high, 2 medium, 1 low) | 4 |
| `sbom_19_0_0_rhlw_00001.cdx.json` | `19.0.0.rhlw-00001` | 1 (1 low) | 1 |
| `sbom_28_2_jre.cdx.json` | `28.2-jre` | 3 (1 high, 1 medium, 1 low) | 3 |
| `sbom_28_2_0_jre_rhlw_00001.cdx.json` | `28.2.0.jre-rhlw-00001` | 1 (1 low) | 1 |
| `sbom_30_1_1_android.cdx.json` | `30.1.1-android` | 3 (1 high, 1 medium, 1 low) | 3 |
| `sbom_30_1_1_android_rhlw_00001.cdx.json` | `30.1.1.android-rhlw-00001` | 2 (1 high, 1 low) | 2 |
| `sbom_30_1_1_android_rhlw_00002.cdx.json` | `30.1.1.android-rhlw-00002` | 2 (1 high, 1 low) | 2 |
| `sbom_30_1_1_jre.cdx.json` | `30.1.1-jre` | 3 (1 high, 1 medium, 1 low) | 3 |
| `sbom_32_0_0_android.cdx.json` | `32.0.0-android` | 1 (1 high) | 1 |
| `sbom_32_0_0_jre.cdx.json` | `32.0.0-jre` | 1 (1 high) | 1 |
| `sbom_33_2_1_jre.cdx.json` | `33.2.1-jre` | 1 (1 high) | 1 |
| `sbom_33_2_1_jre_rhlw_00001.cdx.json` | `33.2.1.jre-rhlw-00001` | 0 (0) | 0 |
| `sbom_33_7_2_jre.cdx.json` | `33.7.2-jre` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_19_0.cdx.json` | 4 (1 high, 2 medium, 1 low) | CVE-2018-10237 | 5.9 medium (3.1, GHSA-mvr2-9pj6-7w5j) | GHSA-mvr2-9pj6-7w5j | RHLW-2026-19a4c1f478f28da2 | 1 | 1 | `19.0`: vendor `19.0.0.rhlw-00001`, upstream `24.1.1-android` |
|  |  | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `19.0`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2023-2976 | 5.5 medium (3.1, CVE-2023-2976) | GHSA-7g45-4rm6-3mm3 | RHLW-2026-19a4c1f478f28da2 | 1 | 1 | `19.0`: vendor `19.0.0.rhlw-00001`, upstream `32.0.0-android` |
|  |  | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | RHLW-2026-19a4c1f478f28da2 | 1 | 1 | `19.0`: vendor `19.0.0.rhlw-00001`, upstream `33.7.2-android` |
| `sbom_19_0_0_rhlw_00001.cdx.json` | 1 (1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `19.0.0.rhlw-00001`: vendor —, upstream `32.0.0-android` |
| `sbom_28_2_jre.cdx.json` | 3 (1 high, 1 medium, 1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `28.2-jre`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2023-2976 | 5.5 medium (3.1, CVE-2023-2976) | GHSA-7g45-4rm6-3mm3 | RHLW-2026-ec31891abee5e153 | 1 | 1 | `28.2-jre`: vendor `28.2.0.jre-rhlw-00001`, upstream `32.0.0-android` |
|  |  | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | RHLW-2026-ec31891abee5e153 | 1 | 1 | `28.2-jre`: vendor `28.2.0.jre-rhlw-00001`, upstream `33.7.2-android` |
| `sbom_28_2_0_jre_rhlw_00001.cdx.json` | 1 (1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `28.2.0.jre-rhlw-00001`: vendor —, upstream `32.0.0-android` |
| `sbom_30_1_1_android.cdx.json` | 3 (1 high, 1 medium, 1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `30.1.1-android`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2023-2976 | 5.5 medium (3.1, CVE-2023-2976) | GHSA-7g45-4rm6-3mm3 | RHLW-2026-5c305d26ad407498, RHLW-2026-650b83ecb6900404 | 1 | 1 | `30.1.1-android`: vendor `30.1.1.android-rhlw-00001`, `30.1.1.android-rhlw-00002`, upstream `32.0.0-android` |
|  |  | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | — | 1 | 1 | `30.1.1-android`: vendor —, upstream `33.7.2-android` |
| `sbom_30_1_1_android_rhlw_00001.cdx.json` | 2 (1 high, 1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `30.1.1.android-rhlw-00001`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | — | 1 | 1 | `30.1.1.android-rhlw-00001`: vendor —, upstream `33.7.2-android` |
| `sbom_30_1_1_android_rhlw_00002.cdx.json` | 2 (1 high, 1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `30.1.1.android-rhlw-00002`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | — | 1 | 1 | `30.1.1.android-rhlw-00002`: vendor —, upstream `33.7.2-android` |
| `sbom_30_1_1_jre.cdx.json` | 3 (1 high, 1 medium, 1 low) | CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | GHSA-5mg8-w23w-74h3 | — | 1 | 1 | `30.1.1-jre`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2023-2976 | 5.5 medium (3.1, CVE-2023-2976) | GHSA-7g45-4rm6-3mm3 | — | 1 | 1 | `30.1.1-jre`: vendor —, upstream `32.0.0-android` |
|  |  | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | — | 1 | 1 | `30.1.1-jre`: vendor —, upstream `33.7.2-android` |
| `sbom_32_0_0_android.cdx.json` | 1 (1 high) | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | — | 1 | 1 | `32.0.0-android`: vendor —, upstream `33.7.2-android` |
| `sbom_32_0_0_jre.cdx.json` | 1 (1 high) | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | RHLW-2026-027c7c2e848a6613 | 1 | 1 | `32.0.0-jre`: vendor `32.0.0.jre-rhlw-00001`, upstream `33.7.2-android` |
| `sbom_33_2_1_jre.cdx.json` | 1 (1 high) | CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | GHSA-xxph-c9ww-hj94 | RHLW-2026-a17aafb21bdd3161 | 1 | 1 | `33.2.1-jre`: vendor `33.2.1.jre-rhlw-00001`, upstream `33.7.2-android` |
| `sbom_33_2_1_jre_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_33_7_2_jre.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/com.google.guava/guava@19.0` | 4 (1 high, 2 medium, 1 low) | 4 |
| `pkg:maven/com.google.guava/guava@19.0.0.rhlw-00001` | 1 (1 low) | 1 |
| `pkg:maven/com.google.guava/guava@28.2-jre` | 3 (1 high, 1 medium, 1 low) | 3 |
| `pkg:maven/com.google.guava/guava@28.2.0.jre-rhlw-00001` | 1 (1 low) | 1 |
| `pkg:maven/com.google.guava/guava@30.1.1-android` | 3 (1 high, 1 medium, 1 low) | 3 |
| `pkg:maven/com.google.guava/guava@30.1.1.android-rhlw-00001` | 2 (1 high, 1 low) | 2 |
| `pkg:maven/com.google.guava/guava@30.1.1.android-rhlw-00002` | 2 (1 high, 1 low) | 2 |
| `pkg:maven/com.google.guava/guava@30.1.1-jre` | 3 (1 high, 1 medium, 1 low) | 3 |
| `pkg:maven/com.google.guava/guava@32.0.0-android` | 1 (1 high) | 1 |
| `pkg:maven/com.google.guava/guava@32.0.0-jre` | 1 (1 high) | 1 |
| `pkg:maven/com.google.guava/guava@33.2.1-jre` | 1 (1 high) | 1 |
| `pkg:maven/com.google.guava/guava@33.2.1.jre-rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/com.google.guava/guava@33.7.2-jre` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/com.google.guava/guava@19.0` | CVE-2018-10237 | 5.9 medium | `19.0.0.rhlw-00001` | `24.1.1-android` |
|  | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
|  | CVE-2023-2976 | 5.5 medium | `19.0.0.rhlw-00001` | `32.0.0-android` |
|  | CVE-2026-102554 | 8.2 high | `19.0.0.rhlw-00001` | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@19.0.0.rhlw-00001` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
| `pkg:maven/com.google.guava/guava@28.2-jre` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
|  | CVE-2023-2976 | 5.5 medium | `28.2.0.jre-rhlw-00001` | `32.0.0-android` |
|  | CVE-2026-102554 | 8.2 high | `28.2.0.jre-rhlw-00001` | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@28.2.0.jre-rhlw-00001` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
| `pkg:maven/com.google.guava/guava@30.1.1-android` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
|  | CVE-2023-2976 | 5.5 medium | `30.1.1.android-rhlw-00001`, `30.1.1.android-rhlw-00002` | `32.0.0-android` |
|  | CVE-2026-102554 | 8.2 high | — | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@30.1.1.android-rhlw-00001` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
|  | CVE-2026-102554 | 8.2 high | — | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@30.1.1.android-rhlw-00002` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
|  | CVE-2026-102554 | 8.2 high | — | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@30.1.1-jre` | CVE-2020-8908 | 3.3 low | — | `32.0.0-android` |
|  | CVE-2023-2976 | 5.5 medium | — | `32.0.0-android` |
|  | CVE-2026-102554 | 8.2 high | — | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@32.0.0-android` | CVE-2026-102554 | 8.2 high | — | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@32.0.0-jre` | CVE-2026-102554 | 8.2 high | `32.0.0.jre-rhlw-00001` | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@33.2.1-jre` | CVE-2026-102554 | 8.2 high | `33.2.1.jre-rhlw-00001` | `33.7.2-android` |
| `pkg:maven/com.google.guava/guava@33.2.1.jre-rhlw-00001` | none affected | | | |
| `pkg:maven/com.google.guava/guava@33.7.2-jre` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2018-10237 | 5.9 medium (3.1, GHSA-mvr2-9pj6-7w5j) | CVE-2018-10237 (CVE record), GHSA-mvr2-9pj6-7w5j (OSV) | RHLW-2026-19a4c1f478f28da2, RHLW-2026-2659983f02741e63 | `sbom_19_0.cdx.json` affected<br>`sbom_19_0_0_rhlw_00001.cdx.json` fixed |
| CVE-2020-8908 | 3.3 low (3.1, CVE-2020-8908) | CVE-2020-8908 (CVE record), GHSA-5mg8-w23w-74h3 (OSV) | — | `sbom_19_0.cdx.json` affected<br>`sbom_19_0_0_rhlw_00001.cdx.json` affected<br>`sbom_28_2_jre.cdx.json` affected<br>`sbom_28_2_0_jre_rhlw_00001.cdx.json` affected<br>`sbom_30_1_1_android.cdx.json` affected<br>`sbom_30_1_1_android_rhlw_00001.cdx.json` affected<br>`sbom_30_1_1_android_rhlw_00002.cdx.json` affected<br>`sbom_30_1_1_jre.cdx.json` affected |
| CVE-2023-2976 | 5.5 medium (3.1, CVE-2023-2976) | CVE-2023-2976 (CVE record), GHSA-7g45-4rm6-3mm3 (OSV) | RHLW-2026-19a4c1f478f28da2, RHLW-2026-2659983f02741e63, RHLW-2026-5c305d26ad407498, RHLW-2026-650b83ecb6900404, RHLW-2026-ec31891abee5e153 | `sbom_19_0.cdx.json` affected<br>`sbom_19_0_0_rhlw_00001.cdx.json` fixed<br>`sbom_28_2_jre.cdx.json` affected<br>`sbom_28_2_0_jre_rhlw_00001.cdx.json` fixed<br>`sbom_30_1_1_android.cdx.json` affected<br>`sbom_30_1_1_android_rhlw_00001.cdx.json` fixed<br>`sbom_30_1_1_android_rhlw_00002.cdx.json` fixed<br>`sbom_30_1_1_jre.cdx.json` affected |
| CVE-2026-102554 | 8.2 high (4.0, CVE-2026-102554) | CVE-2026-102554 (CVE record), GHSA-xxph-c9ww-hj94 (OSV) | RHLW-2026-027c7c2e848a6613, RHLW-2026-19a4c1f478f28da2, RHLW-2026-2659983f02741e63, RHLW-2026-5a7d550c5b5ddb59, RHLW-2026-688eb055fb69a082, RHLW-2026-739102fc575f2927, RHLW-2026-a17aafb21bdd3161, RHLW-2026-beae96651cf48d01, RHLW-2026-ec31891abee5e153 | `sbom_19_0.cdx.json` affected<br>`sbom_19_0_0_rhlw_00001.cdx.json` fixed<br>`sbom_28_2_jre.cdx.json` affected<br>`sbom_28_2_0_jre_rhlw_00001.cdx.json` fixed<br>`sbom_30_1_1_android.cdx.json` affected<br>`sbom_30_1_1_android_rhlw_00001.cdx.json` affected<br>`sbom_30_1_1_android_rhlw_00002.cdx.json` affected<br>`sbom_30_1_1_jre.cdx.json` affected<br>`sbom_32_0_0_android.cdx.json` affected<br>`sbom_32_0_0_jre.cdx.json` affected<br>`sbom_33_2_1_jre.cdx.json` affected<br>`sbom_33_2_1_jre_rhlw_00001.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **10** SBOMs with recommendations, **10** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_19_0.cdx.json` | 1 | 3 |
| `sbom_19_0_0_rhlw_00001.cdx.json` | 1 | 3 |
| `sbom_28_2_jre.cdx.json` | 1 | 2 |
| `sbom_28_2_0_jre_rhlw_00001.cdx.json` | 1 | 2 |
| `sbom_30_1_1_android.cdx.json` | 1 | 1 |
| `sbom_30_1_1_android_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_30_1_1_android_rhlw_00002.cdx.json` | 1 | 1 |
| `sbom_30_1_1_jre.cdx.json` | 0 | 0 |
| `sbom_32_0_0_android.cdx.json` | 0 | 0 |
| `sbom_32_0_0_jre.cdx.json` | 1 | 1 |
| `sbom_33_2_1_jre.cdx.json` | 1 | 1 |
| `sbom_33_2_1_jre_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_33_7_2_jre.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `19.0` | `19.0.0.rhlw-00001` | `RHLW-2026-19a4c1f478f28da2` | CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 | `sbom_19_0.cdx.json` |
| `19.0.0.rhlw-00001` | Applied | `RHLW-2026-19a4c1f478f28da2` | CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 | `sbom_19_0_0_rhlw_00001.cdx.json` |
| `28.2-jre` | `28.2.0.jre-rhlw-00001` | `RHLW-2026-ec31891abee5e153` | CVE-2023-2976, CVE-2026-102554 | `sbom_28_2_jre.cdx.json` |
| `28.2.0.jre-rhlw-00001` | Applied | `RHLW-2026-ec31891abee5e153` | CVE-2023-2976, CVE-2026-102554 | `sbom_28_2_0_jre_rhlw_00001.cdx.json` |
| `30.1.1-android` | `30.1.1.android-rhlw-00001` | `RHLW-2026-5c305d26ad407498` | CVE-2023-2976 | `sbom_30_1_1_android.cdx.json` |
| `30.1.1.android-rhlw-00001` | Applied | `RHLW-2026-5c305d26ad407498` | CVE-2023-2976 | `sbom_30_1_1_android_rhlw_00001.cdx.json` |
| `30.1.1.android-rhlw-00002` | Applied | `RHLW-2026-5c305d26ad407498` | CVE-2023-2976 | `sbom_30_1_1_android_rhlw_00002.cdx.json` |
| `32.0.0-jre` | `32.0.0.jre-rhlw-00001` | `RHLW-2026-027c7c2e848a6613` | CVE-2026-102554 | `sbom_32_0_0_jre.cdx.json` |
| `33.2.1-jre` | `33.2.1.jre-rhlw-00001` | `RHLW-2026-a17aafb21bdd3161` | CVE-2026-102554 | `sbom_33_2_1_jre.cdx.json` |
| `33.2.1.jre-rhlw-00001` | Applied | `RHLW-2026-a17aafb21bdd3161` | CVE-2026-102554 | `sbom_33_2_1_jre_rhlw_00001.cdx.json` |

## Cases

- **C-1 — Build sorts below its base:** `33.2.1-jre` → `lw_fixed: [33.2.1.jre-rhlw-00001]`, although Maven orders the build below the base. Comparing versions alone would drop it or treat it as a downgrade.
- **C-2 — Flavours never cross:** `30.1.1-jre` gets no `30.1.1.android-*` build, and `32.0.0-android` gets no `32.0.0.jre-*` build. No separate flavour rule is needed.
- **C-3 — Rebuild:** `30.1.1-android` is offered both `30.1.1.android-rhlw-00001` and `00002` for CVE-2023-2976; the report files it under `00001`, the lowest.
- **C-4 — Padded flavourless base:** `19.0` → `19.0.0.rhlw-00001`, matched through `backport_base_version` / `remediated_version`.
- **C-5 — Upstream-only CVE:** CVE-2020-8908 is named by no RHLW advisory. It stays `affected` with `lw_fixed: []` until `32.0.0-android`, even on Lightwell builds.

## Notes and open questions

- The GHSA fix versions are the `-android` strings (`32.0.0-android`, `33.7.2-android`), so `-jre` versions show an `-android` upstream fix. That is the upstream data as published.
- The `20.0`, `32.0.1-jre`, `32.1.2-jre`, `33.3.1-jre` and `33.5.0-jre` advisories have no SBOM here; they are vendored so the whole package is loaded.

## References
- LW advisories: `advisories/RHLW-2026-027c7c2e848a6613.json`, `advisories/RHLW-2026-19a4c1f478f28da2.json`, `advisories/RHLW-2026-2659983f02741e63.json`, `advisories/RHLW-2026-5a7d550c5b5ddb59.json`, `advisories/RHLW-2026-5c305d26ad407498.json`, `advisories/RHLW-2026-650b83ecb6900404.json`, `advisories/RHLW-2026-688eb055fb69a082.json`, `advisories/RHLW-2026-739102fc575f2927.json`, `advisories/RHLW-2026-a17aafb21bdd3161.json`, `advisories/RHLW-2026-beae96651cf48d01.json`, `advisories/RHLW-2026-ec31891abee5e153.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2018-10237.cve.json`, `advisories/CVE-2020-8908.cve.json`, `advisories/CVE-2023-2976.cve.json`, `advisories/CVE-2026-102554.cve.json`, `advisories/GHSA-5mg8-w23w-74h3.json`, `advisories/GHSA-7g45-4rm6-3mm3.json`, `advisories/GHSA-mvr2-9pj6-7w5j.json`, `advisories/GHSA-xxph-c9ww-hj94.json`
- SBOMs: `sbom_19_0.cdx.json`, `sbom_19_0_0_rhlw_00001.cdx.json`, `sbom_28_2_jre.cdx.json`, `sbom_28_2_0_jre_rhlw_00001.cdx.json`, `sbom_30_1_1_android.cdx.json`, `sbom_30_1_1_android_rhlw_00001.cdx.json`, `sbom_30_1_1_android_rhlw_00002.cdx.json`, `sbom_30_1_1_jre.cdx.json`, `sbom_32_0_0_android.cdx.json`, `sbom_32_0_0_jre.cdx.json`, `sbom_33_2_1_jre.cdx.json`, `sbom_33_2_1_jre_rhlw_00001.cdx.json`, `sbom_33_7_2_jre.cdx.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
