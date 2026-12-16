# lightwell_suffix_final_netty-all — `.Final` versions with `.Final-rhlw-N` builds

`io.netty:netty-all` advisories for CVE-2019-16869 use `.Final` bases, and builds take the form `4.1.13.Final-rhlw-00001`. CVE-2014-0193 has no Lightwell advisory and is fixed upstream in `4.0.19.Final`.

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
| `RHLW-2026-c0e5ce9a117d1cee` | `4.1.13.Final` | `4.1.13.Final-rhlw-00001` | CVE-2019-16869 | — |
| `RHLW-2026-0a637e8dd13a87bc` | `4.1.17.Final` | `4.1.17.Final-rhlw-00001` | CVE-2019-16869 | — |
| `RHLW-2026-9d1279bf91f4f273` | `4.1.19.Final` | `4.1.19.Final-rhlw-00001` | CVE-2019-16869 | — |
| `RHLW-2026-ebebc485721c8b42` | `4.1.23.Final` | `4.1.23.Final-rhlw-00001` | CVE-2019-16869 | — |
| `RHLW-2026-8853b50737e596b9` | `4.1.25.Final` | `4.1.25.Final-rhlw-00001` | CVE-2019-16869 | — |
| `RHLW-2026-65acca1347c95073` | `4.1.29.Final` | `4.1.29.Final-rhlw-00001` | CVE-2019-16869 | — |
| `RHLW-2026-59cc77c727f4f36d` | `4.1.31.Final` | `4.1.31.Final-rhlw-00001` | CVE-2019-16869 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2014-0193 | `maven/io.netty/netty-all` | `[4.0.0.Alpha1, 4.0.19.Final)` | `4.0.19.Final` | `advisories/CVE-2014-0193.cve.json`, `advisories/GHSA-7vpq-g998-qpv7.json` |
| CVE-2019-16869 | `maven/io.netty/netty-all` | `[4.0.0.Beta1, 4.1.42.Final)` | `4.1.42.Final` | `advisories/CVE-2019-16869.cve.json`, `advisories/GHSA-p979-4mfw-53vg.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2014-0193 | none → unknown | no scores |
| CVE-2019-16869 | none → unknown | GHSA-p979-4mfw-53vg: 7.5 high (3.1) |

Version ordering for `maven/io.netty/netty-all` (Maven): `4.0.18.Final` < `4.1.12.Final` < `4.1.13.Final` < `4.1.13.Final-rhlw-00001` < `4.1.17.Final` < `4.1.17.Final-rhlw-00001` < `4.1.18.Final` < `4.1.19.Final` < `4.1.19.Final-rhlw-00001` < `4.1.23.Final` < `4.1.23.Final-rhlw-00001` < `4.1.25.Final` < `4.1.25.Final-rhlw-00001` < `4.1.29.Final` < `4.1.29.Final-rhlw-00001` < `4.1.31.Final` < `4.1.31.Final-rhlw-00001` < `4.1.42.Final`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_4_0_18_final.cdx.json` | `netty-all-4_0_18_final` | `pkg:maven/io.netty/netty-all@4.0.18.Final` | Old line: both CVEs affected by upstream, no Lightwell build |
| `sbom_4_1_12_final.cdx.json` | `netty-all-4_1_12_final` | `pkg:maven/io.netty/netty-all@4.1.12.Final` | Not a base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_4_1_13_final.cdx.json` | `netty-all-4_1_13_final` | `pkg:maven/io.netty/netty-all@4.1.13.Final` | Base: `4.1.13.Final-rhlw-00001` |
| `sbom_4_1_13_final_rhlw_00001.cdx.json` | `netty-all-4_1_13_final_rhlw_00001` | `pkg:maven/io.netty/netty-all@4.1.13.Final-rhlw-00001` | Build: Applied |
| `sbom_4_1_17_final.cdx.json` | `netty-all-4_1_17_final` | `pkg:maven/io.netty/netty-all@4.1.17.Final` | Base: `4.1.17.Final-rhlw-00001` |
| `sbom_4_1_18_final.cdx.json` | `netty-all-4_1_18_final` | `pkg:maven/io.netty/netty-all@4.1.18.Final` | Not a base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_4_1_31_final.cdx.json` | `netty-all-4_1_31_final` | `pkg:maven/io.netty/netty-all@4.1.31.Final` | Base: `4.1.31.Final-rhlw-00001` |
| `sbom_4_1_31_final_rhlw_00001.cdx.json` | `netty-all-4_1_31_final_rhlw_00001` | `pkg:maven/io.netty/netty-all@4.1.31.Final-rhlw-00001` | Build: Applied |
| `sbom_4_1_42_final.cdx.json` | `netty-all-4_1_42_final` | `pkg:maven/io.netty/netty-all@4.1.42.Final` | Upstream fixed |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `4.0.18.Final` | — | `none` | <ul><li>`CVE-2014-0193` `affected` → `lw_fixed: []` + `upstream_fixed: [4.0.19.Final]`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: []` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.12.Final` | — | `none` | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `affected` → `lw_fixed: []` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.13.Final` | `4.1.13.Final` | `4.1.13.Final-rhlw-00001` fixes CVE-2019-16869 (`recommended`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.13.Final-rhlw-00001]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.13.Final-rhlw-00001` | `4.1.13.Final` | `Applied` (`applied`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `fixed` (Applied)</li></ul> |
| `4.1.17.Final` | `4.1.17.Final` | `4.1.17.Final-rhlw-00001` fixes CVE-2019-16869 (`recommended`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.17.Final-rhlw-00001]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.18.Final` | — | `none` | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `affected` → `lw_fixed: []` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.31.Final` | `4.1.31.Final` | `4.1.31.Final-rhlw-00001` fixes CVE-2019-16869 (`recommended`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.31.Final-rhlw-00001]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.31.Final-rhlw-00001` | `4.1.31.Final` | `Applied` (`applied`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `fixed` (Applied)</li></ul> |
| `4.1.42.Final` | — | `none` | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream))</li><li>`CVE-2019-16869` `fixed` (Fixed (upstream))</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_4_0_18_final.cdx.json` | 2 (1 high, 1 unknown) |
| `sbom_4_1_12_final.cdx.json` | 1 (1 high) |
| `sbom_4_1_13_final.cdx.json` | 1 (1 high) |
| `sbom_4_1_13_final_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_4_1_17_final.cdx.json` | 1 (1 high) |
| `sbom_4_1_18_final.cdx.json` | 1 (1 high) |
| `sbom_4_1_31_final.cdx.json` | 1 (1 high) |
| `sbom_4_1_31_final_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_4_1_42_final.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_4_0_18_final.cdx.json` | `4.0.18.Final` | 2 (1 high, 1 unknown) | 2 |
| `sbom_4_1_12_final.cdx.json` | `4.1.12.Final` | 1 (1 high) | 1 |
| `sbom_4_1_13_final.cdx.json` | `4.1.13.Final` | 1 (1 high) | 1 |
| `sbom_4_1_13_final_rhlw_00001.cdx.json` | `4.1.13.Final-rhlw-00001` | 0 (0) | 0 |
| `sbom_4_1_17_final.cdx.json` | `4.1.17.Final` | 1 (1 high) | 1 |
| `sbom_4_1_18_final.cdx.json` | `4.1.18.Final` | 1 (1 high) | 1 |
| `sbom_4_1_31_final.cdx.json` | `4.1.31.Final` | 1 (1 high) | 1 |
| `sbom_4_1_31_final_rhlw_00001.cdx.json` | `4.1.31.Final-rhlw-00001` | 0 (0) | 0 |
| `sbom_4_1_42_final.cdx.json` | `4.1.42.Final` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_4_0_18_final.cdx.json` | 2 (1 high, 1 unknown) | CVE-2014-0193 | unknown | GHSA-7vpq-g998-qpv7 | — | 1 | 1 | `4.0.18.Final`: vendor —, upstream `4.0.19.Final` |
|  |  | CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | GHSA-p979-4mfw-53vg | — | 1 | 1 | `4.0.18.Final`: vendor —, upstream `4.1.42.Final` |
| `sbom_4_1_12_final.cdx.json` | 1 (1 high) | CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | GHSA-p979-4mfw-53vg | — | 1 | 1 | `4.1.12.Final`: vendor —, upstream `4.1.42.Final` |
| `sbom_4_1_13_final.cdx.json` | 1 (1 high) | CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | GHSA-p979-4mfw-53vg | RHLW-2026-c0e5ce9a117d1cee | 1 | 1 | `4.1.13.Final`: vendor `4.1.13.Final-rhlw-00001`, upstream `4.1.42.Final` |
| `sbom_4_1_13_final_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_4_1_17_final.cdx.json` | 1 (1 high) | CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | GHSA-p979-4mfw-53vg | RHLW-2026-0a637e8dd13a87bc | 1 | 1 | `4.1.17.Final`: vendor `4.1.17.Final-rhlw-00001`, upstream `4.1.42.Final` |
| `sbom_4_1_18_final.cdx.json` | 1 (1 high) | CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | GHSA-p979-4mfw-53vg | — | 1 | 1 | `4.1.18.Final`: vendor —, upstream `4.1.42.Final` |
| `sbom_4_1_31_final.cdx.json` | 1 (1 high) | CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | GHSA-p979-4mfw-53vg | RHLW-2026-59cc77c727f4f36d | 1 | 1 | `4.1.31.Final`: vendor `4.1.31.Final-rhlw-00001`, upstream `4.1.42.Final` |
| `sbom_4_1_31_final_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_4_1_42_final.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/io.netty/netty-all@4.0.18.Final` | 2 (1 high, 1 unknown) | 2 |
| `pkg:maven/io.netty/netty-all@4.1.12.Final` | 1 (1 high) | 1 |
| `pkg:maven/io.netty/netty-all@4.1.13.Final` | 1 (1 high) | 1 |
| `pkg:maven/io.netty/netty-all@4.1.13.Final-rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/io.netty/netty-all@4.1.17.Final` | 1 (1 high) | 1 |
| `pkg:maven/io.netty/netty-all@4.1.18.Final` | 1 (1 high) | 1 |
| `pkg:maven/io.netty/netty-all@4.1.31.Final` | 1 (1 high) | 1 |
| `pkg:maven/io.netty/netty-all@4.1.31.Final-rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/io.netty/netty-all@4.1.42.Final` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/io.netty/netty-all@4.0.18.Final` | CVE-2014-0193 | unknown | — | `4.0.19.Final` |
|  | CVE-2019-16869 | 7.5 high | — | `4.1.42.Final` |
| `pkg:maven/io.netty/netty-all@4.1.12.Final` | CVE-2019-16869 | 7.5 high | — | `4.1.42.Final` |
| `pkg:maven/io.netty/netty-all@4.1.13.Final` | CVE-2019-16869 | 7.5 high | `4.1.13.Final-rhlw-00001` | `4.1.42.Final` |
| `pkg:maven/io.netty/netty-all@4.1.13.Final-rhlw-00001` | none affected | | | |
| `pkg:maven/io.netty/netty-all@4.1.17.Final` | CVE-2019-16869 | 7.5 high | `4.1.17.Final-rhlw-00001` | `4.1.42.Final` |
| `pkg:maven/io.netty/netty-all@4.1.18.Final` | CVE-2019-16869 | 7.5 high | — | `4.1.42.Final` |
| `pkg:maven/io.netty/netty-all@4.1.31.Final` | CVE-2019-16869 | 7.5 high | `4.1.31.Final-rhlw-00001` | `4.1.42.Final` |
| `pkg:maven/io.netty/netty-all@4.1.31.Final-rhlw-00001` | none affected | | | |
| `pkg:maven/io.netty/netty-all@4.1.42.Final` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2014-0193 | unknown | CVE-2014-0193 (CVE record), GHSA-7vpq-g998-qpv7 (OSV) | — | `sbom_4_0_18_final.cdx.json` affected |
| CVE-2019-16869 | 7.5 high (3.1, GHSA-p979-4mfw-53vg) | CVE-2019-16869 (CVE record), GHSA-p979-4mfw-53vg (OSV) | RHLW-2026-0a637e8dd13a87bc, RHLW-2026-59cc77c727f4f36d, RHLW-2026-65acca1347c95073, RHLW-2026-8853b50737e596b9, RHLW-2026-9d1279bf91f4f273, RHLW-2026-c0e5ce9a117d1cee, RHLW-2026-ebebc485721c8b42 | `sbom_4_0_18_final.cdx.json` affected<br>`sbom_4_1_12_final.cdx.json` affected<br>`sbom_4_1_13_final.cdx.json` affected<br>`sbom_4_1_13_final_rhlw_00001.cdx.json` fixed<br>`sbom_4_1_17_final.cdx.json` affected<br>`sbom_4_1_18_final.cdx.json` affected<br>`sbom_4_1_31_final.cdx.json` affected<br>`sbom_4_1_31_final_rhlw_00001.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **5** SBOMs with recommendations, **5** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_4_0_18_final.cdx.json` | 0 | 0 |
| `sbom_4_1_12_final.cdx.json` | 0 | 0 |
| `sbom_4_1_13_final.cdx.json` | 1 | 1 |
| `sbom_4_1_13_final_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_4_1_17_final.cdx.json` | 1 | 1 |
| `sbom_4_1_18_final.cdx.json` | 0 | 0 |
| `sbom_4_1_31_final.cdx.json` | 1 | 1 |
| `sbom_4_1_31_final_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_4_1_42_final.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `4.1.13.Final` | `4.1.13.Final-rhlw-00001` | `RHLW-2026-c0e5ce9a117d1cee` | CVE-2019-16869 | `sbom_4_1_13_final.cdx.json` |
| `4.1.13.Final-rhlw-00001` | Applied | `RHLW-2026-c0e5ce9a117d1cee` | CVE-2019-16869 | `sbom_4_1_13_final_rhlw_00001.cdx.json` |
| `4.1.17.Final` | `4.1.17.Final-rhlw-00001` | `RHLW-2026-0a637e8dd13a87bc` | CVE-2019-16869 | `sbom_4_1_17_final.cdx.json` |
| `4.1.31.Final` | `4.1.31.Final-rhlw-00001` | `RHLW-2026-59cc77c727f4f36d` | CVE-2019-16869 | `sbom_4_1_31_final.cdx.json` |
| `4.1.31.Final-rhlw-00001` | Applied | `RHLW-2026-59cc77c727f4f36d` | CVE-2019-16869 | `sbom_4_1_31_final_rhlw_00001.cdx.json` |

## Cases

- **C-1 — `.Final` suffix:** `4.1.13.Final` → `lw_fixed: [4.1.13.Final-rhlw-00001]`; the build is matched by its string.
- **C-2 — Not a base:** `4.1.12.Final` and `4.1.18.Final` are next to bases but get no Lightwell build.
- **C-3 — Upstream-only CVE:** CVE-2014-0193 is affected only on `4.0.18.Final`, with no Lightwell fix.

## Notes and open questions

- Other `netty-all` advisories in `advisories/` have no SBOM here; they are vendored so the whole package is loaded.

## References
- LW advisories: `advisories/RHLW-2026-0a637e8dd13a87bc.json`, `advisories/RHLW-2026-59cc77c727f4f36d.json`, `advisories/RHLW-2026-65acca1347c95073.json`, `advisories/RHLW-2026-8853b50737e596b9.json`, `advisories/RHLW-2026-9d1279bf91f4f273.json`, `advisories/RHLW-2026-c0e5ce9a117d1cee.json`, `advisories/RHLW-2026-ebebc485721c8b42.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2014-0193.cve.json`, `advisories/CVE-2019-16869.cve.json`, `advisories/GHSA-7vpq-g998-qpv7.json`, `advisories/GHSA-p979-4mfw-53vg.json`
- SBOMs: `sbom_4_0_18_final.cdx.json`, `sbom_4_1_12_final.cdx.json`, `sbom_4_1_13_final.cdx.json`, `sbom_4_1_13_final_rhlw_00001.cdx.json`, `sbom_4_1_17_final.cdx.json`, `sbom_4_1_18_final.cdx.json`, `sbom_4_1_31_final.cdx.json`, `sbom_4_1_31_final_rhlw_00001.cdx.json`, `sbom_4_1_42_final.cdx.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
