# lightwell_padded_base_commons-net — short bases padded in the build version (`3.6` → `3.6.0.rhlw-00001`)

`commons-net:commons-net` advisories for CVE-2021-37533 use short bases such as `2.0` and `3.6`, whose builds pad the version (`2.0.0.rhlw-00001`, `3.6.0.rhlw-00001`). The build is matched to its base through `backport_base_version` and `remediated_version`, not by trimming strings.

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
| `RHLW-2026-93c3daf552b9d6bc` | `2.0` | `2.0.0.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-ce8caf53627ada47` | `3.2` | `3.2.0.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-b6ad3b6e26ec332f` | `3.3` | `3.3.0.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-94b9703160382a25` | `3.4` | `3.4.0.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-20f36034f30c7a24` | `3.5` | `3.5.0.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-e16a7a7e33d1bd95` | `3.6` | `3.6.0.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-71f0bc56442456d3` | `3.7.1` | `3.7.1.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-c7216db110a73995` | `3.7.2` | `3.7.2.rhlw-00001` | CVE-2021-37533 | — |
| `RHLW-2026-d10068b21671906a` | `3.8.0` | `3.8.0.rhlw-00001` | CVE-2021-37533 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2021-37533 | `maven/commons-net/commons-net` | `[0, 3.9.0)` | `3.9.0` | `advisories/CVE-2021-37533.cve.json`, `advisories/GHSA-cgp8-4m63-fhh5.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2021-37533 | 6.5 medium (3.1) | CVE-2021-37533: 6.5 medium (3.1)<br>GHSA-cgp8-4m63-fhh5: 6.5 medium (3.1) |

Version ordering for `maven/commons-net/commons-net` (Maven): `1.4.1` < `2.0` < `2.0.0.rhlw-00001` < `3.2` < `3.2.0.rhlw-00001` < `3.3` < `3.3.0.rhlw-00001` < `3.4` < `3.4.0.rhlw-00001` < `3.5` < `3.5.0.rhlw-00001` < `3.6` < `3.6.0.rhlw-00001` < `3.7` < `3.7.1` < `3.7.1.rhlw-00001` < `3.7.2` < `3.7.2.rhlw-00001` < `3.8.0` < `3.8.0.rhlw-00001` < `3.9.0`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_1_4_1.cdx.json` | `commons-net-1_4_1` | `pkg:maven/commons-net/commons-net@1.4.1` | Not a base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_2_0.cdx.json` | `commons-net-2_0` | `pkg:maven/commons-net/commons-net@2.0` | Short base: `2.0.0.rhlw-00001` |
| `sbom_2_0_0_rhlw_00001.cdx.json` | `commons-net-2_0_0_rhlw_00001` | `pkg:maven/commons-net/commons-net@2.0.0.rhlw-00001` | Padded build: Applied |
| `sbom_3_6.cdx.json` | `commons-net-3_6` | `pkg:maven/commons-net/commons-net@3.6` | Short base: `3.6.0.rhlw-00001` |
| `sbom_3_6_0_rhlw_00001.cdx.json` | `commons-net-3_6_0_rhlw_00001` | `pkg:maven/commons-net/commons-net@3.6.0.rhlw-00001` | Padded build: Applied |
| `sbom_3_7.cdx.json` | `commons-net-3_7` | `pkg:maven/commons-net/commons-net@3.7` | Not a base (`3.7.2` is): upstream only |
| `sbom_3_7_2.cdx.json` | `commons-net-3_7_2` | `pkg:maven/commons-net/commons-net@3.7.2` | Base: `3.7.2.rhlw-00001` |
| `sbom_3_8_0.cdx.json` | `commons-net-3_8_0` | `pkg:maven/commons-net/commons-net@3.8.0` | Base: `3.8.0.rhlw-00001` |
| `sbom_3_8_0_rhlw_00001.cdx.json` | `commons-net-3_8_0_rhlw_00001` | `pkg:maven/commons-net/commons-net@3.8.0.rhlw-00001` | Build: Applied |
| `sbom_3_9_0.cdx.json` | `commons-net-3_9_0` | `pkg:maven/commons-net/commons-net@3.9.0` | Upstream fixed |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `1.4.1` | — | `none` | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: []` + `upstream_fixed: [3.9.0]`</li></ul> |
| `2.0` | `2.0` | `2.0.0.rhlw-00001` fixes CVE-2021-37533 (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [2.0.0.rhlw-00001]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `2.0.0.rhlw-00001` | `2.0` | `Applied` (`applied`) | <ul><li>`CVE-2021-37533` `fixed` (Applied)</li></ul> |
| `3.6` | `3.6` | `3.6.0.rhlw-00001` fixes CVE-2021-37533 (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [3.6.0.rhlw-00001]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.6.0.rhlw-00001` | `3.6` | `Applied` (`applied`) | <ul><li>`CVE-2021-37533` `fixed` (Applied)</li></ul> |
| `3.7` | — | `none` | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: []` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.7.2` | `3.7.2` | `3.7.2.rhlw-00001` fixes CVE-2021-37533 (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [3.7.2.rhlw-00001]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.8.0` | `3.8.0` | `3.8.0.rhlw-00001` fixes CVE-2021-37533 (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [3.8.0.rhlw-00001]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.8.0.rhlw-00001` | `3.8.0` | `Applied` (`applied`) | <ul><li>`CVE-2021-37533` `fixed` (Applied)</li></ul> |
| `3.9.0` | — | `none` | <ul><li>`CVE-2021-37533` `fixed` (Fixed (upstream))</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_1_4_1.cdx.json` | 1 (1 medium) |
| `sbom_2_0.cdx.json` | 1 (1 medium) |
| `sbom_2_0_0_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_3_6.cdx.json` | 1 (1 medium) |
| `sbom_3_6_0_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_3_7.cdx.json` | 1 (1 medium) |
| `sbom_3_7_2.cdx.json` | 1 (1 medium) |
| `sbom_3_8_0.cdx.json` | 1 (1 medium) |
| `sbom_3_8_0_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_3_9_0.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_1_4_1.cdx.json` | `1.4.1` | 1 (1 medium) | 1 |
| `sbom_2_0.cdx.json` | `2.0` | 1 (1 medium) | 1 |
| `sbom_2_0_0_rhlw_00001.cdx.json` | `2.0.0.rhlw-00001` | 0 (0) | 0 |
| `sbom_3_6.cdx.json` | `3.6` | 1 (1 medium) | 1 |
| `sbom_3_6_0_rhlw_00001.cdx.json` | `3.6.0.rhlw-00001` | 0 (0) | 0 |
| `sbom_3_7.cdx.json` | `3.7` | 1 (1 medium) | 1 |
| `sbom_3_7_2.cdx.json` | `3.7.2` | 1 (1 medium) | 1 |
| `sbom_3_8_0.cdx.json` | `3.8.0` | 1 (1 medium) | 1 |
| `sbom_3_8_0_rhlw_00001.cdx.json` | `3.8.0.rhlw-00001` | 0 (0) | 0 |
| `sbom_3_9_0.cdx.json` | `3.9.0` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_1_4_1.cdx.json` | 1 (1 medium) | CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | GHSA-cgp8-4m63-fhh5 | — | 1 | 1 | `1.4.1`: vendor —, upstream `3.9.0` |
| `sbom_2_0.cdx.json` | 1 (1 medium) | CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | GHSA-cgp8-4m63-fhh5 | RHLW-2026-93c3daf552b9d6bc | 1 | 1 | `2.0`: vendor `2.0.0.rhlw-00001`, upstream `3.9.0` |
| `sbom_2_0_0_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_3_6.cdx.json` | 1 (1 medium) | CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | GHSA-cgp8-4m63-fhh5 | RHLW-2026-e16a7a7e33d1bd95 | 1 | 1 | `3.6`: vendor `3.6.0.rhlw-00001`, upstream `3.9.0` |
| `sbom_3_6_0_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_3_7.cdx.json` | 1 (1 medium) | CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | GHSA-cgp8-4m63-fhh5 | — | 1 | 1 | `3.7`: vendor —, upstream `3.9.0` |
| `sbom_3_7_2.cdx.json` | 1 (1 medium) | CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | GHSA-cgp8-4m63-fhh5 | RHLW-2026-c7216db110a73995 | 1 | 1 | `3.7.2`: vendor `3.7.2.rhlw-00001`, upstream `3.9.0` |
| `sbom_3_8_0.cdx.json` | 1 (1 medium) | CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | GHSA-cgp8-4m63-fhh5 | RHLW-2026-d10068b21671906a | 1 | 1 | `3.8.0`: vendor `3.8.0.rhlw-00001`, upstream `3.9.0` |
| `sbom_3_8_0_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_3_9_0.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/commons-net/commons-net@1.4.1` | 1 (1 medium) | 1 |
| `pkg:maven/commons-net/commons-net@2.0` | 1 (1 medium) | 1 |
| `pkg:maven/commons-net/commons-net@2.0.0.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/commons-net/commons-net@3.6` | 1 (1 medium) | 1 |
| `pkg:maven/commons-net/commons-net@3.6.0.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/commons-net/commons-net@3.7` | 1 (1 medium) | 1 |
| `pkg:maven/commons-net/commons-net@3.7.2` | 1 (1 medium) | 1 |
| `pkg:maven/commons-net/commons-net@3.8.0` | 1 (1 medium) | 1 |
| `pkg:maven/commons-net/commons-net@3.8.0.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/commons-net/commons-net@3.9.0` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/commons-net/commons-net@1.4.1` | CVE-2021-37533 | 6.5 medium | — | `3.9.0` |
| `pkg:maven/commons-net/commons-net@2.0` | CVE-2021-37533 | 6.5 medium | `2.0.0.rhlw-00001` | `3.9.0` |
| `pkg:maven/commons-net/commons-net@2.0.0.rhlw-00001` | none affected | | | |
| `pkg:maven/commons-net/commons-net@3.6` | CVE-2021-37533 | 6.5 medium | `3.6.0.rhlw-00001` | `3.9.0` |
| `pkg:maven/commons-net/commons-net@3.6.0.rhlw-00001` | none affected | | | |
| `pkg:maven/commons-net/commons-net@3.7` | CVE-2021-37533 | 6.5 medium | — | `3.9.0` |
| `pkg:maven/commons-net/commons-net@3.7.2` | CVE-2021-37533 | 6.5 medium | `3.7.2.rhlw-00001` | `3.9.0` |
| `pkg:maven/commons-net/commons-net@3.8.0` | CVE-2021-37533 | 6.5 medium | `3.8.0.rhlw-00001` | `3.9.0` |
| `pkg:maven/commons-net/commons-net@3.8.0.rhlw-00001` | none affected | | | |
| `pkg:maven/commons-net/commons-net@3.9.0` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2021-37533 | 6.5 medium (3.1, CVE-2021-37533) | CVE-2021-37533 (CVE record), GHSA-cgp8-4m63-fhh5 (OSV) | RHLW-2026-20f36034f30c7a24, RHLW-2026-71f0bc56442456d3, RHLW-2026-93c3daf552b9d6bc, RHLW-2026-94b9703160382a25, RHLW-2026-b6ad3b6e26ec332f, RHLW-2026-c7216db110a73995, RHLW-2026-ce8caf53627ada47, RHLW-2026-d10068b21671906a, RHLW-2026-e16a7a7e33d1bd95 | `sbom_1_4_1.cdx.json` affected<br>`sbom_2_0.cdx.json` affected<br>`sbom_2_0_0_rhlw_00001.cdx.json` fixed<br>`sbom_3_6.cdx.json` affected<br>`sbom_3_6_0_rhlw_00001.cdx.json` fixed<br>`sbom_3_7.cdx.json` affected<br>`sbom_3_7_2.cdx.json` affected<br>`sbom_3_8_0.cdx.json` affected<br>`sbom_3_8_0_rhlw_00001.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **7** SBOMs with recommendations, **7** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_1_4_1.cdx.json` | 0 | 0 |
| `sbom_2_0.cdx.json` | 1 | 1 |
| `sbom_2_0_0_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_3_6.cdx.json` | 1 | 1 |
| `sbom_3_6_0_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_3_7.cdx.json` | 0 | 0 |
| `sbom_3_7_2.cdx.json` | 1 | 1 |
| `sbom_3_8_0.cdx.json` | 1 | 1 |
| `sbom_3_8_0_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_3_9_0.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `2.0` | `2.0.0.rhlw-00001` | `RHLW-2026-93c3daf552b9d6bc` | CVE-2021-37533 | `sbom_2_0.cdx.json` |
| `2.0.0.rhlw-00001` | Applied | `RHLW-2026-93c3daf552b9d6bc` | CVE-2021-37533 | `sbom_2_0_0_rhlw_00001.cdx.json` |
| `3.6` | `3.6.0.rhlw-00001` | `RHLW-2026-e16a7a7e33d1bd95` | CVE-2021-37533 | `sbom_3_6.cdx.json` |
| `3.6.0.rhlw-00001` | Applied | `RHLW-2026-e16a7a7e33d1bd95` | CVE-2021-37533 | `sbom_3_6_0_rhlw_00001.cdx.json` |
| `3.7.2` | `3.7.2.rhlw-00001` | `RHLW-2026-c7216db110a73995` | CVE-2021-37533 | `sbom_3_7_2.cdx.json` |
| `3.8.0` | `3.8.0.rhlw-00001` | `RHLW-2026-d10068b21671906a` | CVE-2021-37533 | `sbom_3_8_0.cdx.json` |
| `3.8.0.rhlw-00001` | Applied | `RHLW-2026-d10068b21671906a` | CVE-2021-37533 | `sbom_3_8_0_rhlw_00001.cdx.json` |

## Cases

- **C-1 — Padded base:** `3.6` → `lw_fixed: [3.6.0.rhlw-00001]`; installing `3.6.0.rhlw-00001` is Applied on base `3.6`.
- **C-2 — Near miss:** `3.7` is not the base `3.7.2`, so it gets no Lightwell build.
- **C-3 — Upstream fixed:** `3.9.0` → `fixed` (Fixed (upstream)).

## Notes and open questions

- Other `commons-net` advisories in `advisories/` have no SBOM here; they are vendored so the whole package is loaded.

## References
- LW advisories: `advisories/RHLW-2026-20f36034f30c7a24.json`, `advisories/RHLW-2026-71f0bc56442456d3.json`, `advisories/RHLW-2026-93c3daf552b9d6bc.json`, `advisories/RHLW-2026-94b9703160382a25.json`, `advisories/RHLW-2026-b6ad3b6e26ec332f.json`, `advisories/RHLW-2026-c7216db110a73995.json`, `advisories/RHLW-2026-ce8caf53627ada47.json`, `advisories/RHLW-2026-d10068b21671906a.json`, `advisories/RHLW-2026-e16a7a7e33d1bd95.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2021-37533.cve.json`, `advisories/GHSA-cgp8-4m63-fhh5.json`
- SBOMs: `sbom_1_4_1.cdx.json`, `sbom_2_0.cdx.json`, `sbom_2_0_0_rhlw_00001.cdx.json`, `sbom_3_6.cdx.json`, `sbom_3_6_0_rhlw_00001.cdx.json`, `sbom_3_7.cdx.json`, `sbom_3_7_2.cdx.json`, `sbom_3_8_0.cdx.json`, `sbom_3_8_0_rhlw_00001.cdx.json`, `sbom_3_9_0.cdx.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
