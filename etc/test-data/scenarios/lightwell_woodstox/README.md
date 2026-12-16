# lightwell_woodstox — three bases on two major lines for one CVE

`com.fasterxml.woodstox:woodstox-core` has three Lightwell advisories for CVE-2022-40152, on bases `5.0.3`, `6.0.3` and `6.2.2`. Each base gets only its own build; every other version below the upstream fixes (`5.4.0`, `6.4.0`) gets upstream fixes only.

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
| `RHLW-2026-dd8ed0b211be109b` | `5.0.3` | `5.0.3.rhlw-00001` | CVE-2022-40152 | — |
| `RHLW-2026-403d1e66c95ef9bb` | `6.0.3` | `6.0.3.rhlw-00001` | CVE-2022-40152 | — |
| `RHLW-2026-36d9ed0bb47c794f` | `6.2.2` | `6.2.2.rhlw-00004` | CVE-2022-40152 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2022-40152 | `maven/com.fasterxml.woodstox/woodstox-core` | `[6.0.0, 6.4.0)`, `[0, 5.4.0)` | `5.4.0`, `6.4.0` | `advisories/CVE-2022-40152.cve.json`, `advisories/GHSA-3f7h-mf4q-vrm4.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2022-40152 | 6.5 medium (3.1) | CVE-2022-40152: 6.5 medium (3.1)<br>GHSA-3f7h-mf4q-vrm4: 6.5 medium (3.1) |

Version ordering for `maven/com.fasterxml.woodstox/woodstox-core` (Maven): `5.0.2` < `5.0.3` < `5.0.3.rhlw-00001` < `6.0.2` < `6.0.3` < `6.0.3.rhlw-00001` < `6.1.0` < `6.2.2` < `6.2.2.rhlw-00004` < `6.4.0`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_5_0_2.cdx.json` | `woodstox-core-5_0_2` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.2` | Below the `5.0.3` base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_5_0_3.cdx.json` | `woodstox-core-5_0_3` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3` | Base: `5.0.3.rhlw-00001` |
| `sbom_5_0_3_rhlw_00001.cdx.json` | `woodstox-core-5_0_3_rhlw_00001` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3.rhlw-00001` | Build: Applied |
| `sbom_6_0_2.cdx.json` | `woodstox-core-6_0_2` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.2` | Below the `6.0.3` base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_6_0_3.cdx.json` | `woodstox-core-6_0_3` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.3` | Base: `6.0.3.rhlw-00001` |
| `sbom_6_0_3_rhlw_00001.cdx.json` | `woodstox-core-6_0_3_rhlw_00001` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.3.rhlw-00001` | Build: Applied |
| `sbom_6_1_0.cdx.json` | `woodstox-core-6_1_0` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.1.0` | Between bases: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_6_2_2.cdx.json` | `woodstox-core-6_2_2` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.2.2` | Base: `6.2.2.rhlw-00004` |
| `sbom_6_2_2_rhlw_00004.cdx.json` | `woodstox-core-6_2_2_rhlw_00004` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.2.2.rhlw-00004` | Build: Applied |
| `sbom_6_4_0.cdx.json` | `woodstox-core-6_4_0` | `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.4.0` | Upstream fixed |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `5.0.2` | — | `none` | <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: []` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul> |
| `5.0.3` | `5.0.3` | `5.0.3.rhlw-00001` fixes CVE-2022-40152 (`recommended`) | <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [5.0.3.rhlw-00001]` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul> |
| `5.0.3.rhlw-00001` | `5.0.3` | `Applied` (`applied`) | <ul><li>`CVE-2022-40152` `fixed` (Applied)</li></ul> |
| `6.0.2` | — | `none` | <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: []` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul> |
| `6.0.3` | `6.0.3` | `6.0.3.rhlw-00001` fixes CVE-2022-40152 (`recommended`) | <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [6.0.3.rhlw-00001]` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul> |
| `6.0.3.rhlw-00001` | `6.0.3` | `Applied` (`applied`) | <ul><li>`CVE-2022-40152` `fixed` (Applied)</li></ul> |
| `6.1.0` | — | `none` | <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: []` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul> |
| `6.2.2` | `6.2.2` | `6.2.2.rhlw-00004` fixes CVE-2022-40152 (`recommended`) | <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [6.2.2.rhlw-00004]` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul> |
| `6.2.2.rhlw-00004` | `6.2.2` | `Applied` (`applied`) | <ul><li>`CVE-2022-40152` `fixed` (Applied)</li></ul> |
| `6.4.0` | — | `none` | <ul><li>`CVE-2022-40152` `fixed` (Fixed (upstream))</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_5_0_2.cdx.json` | 1 (1 medium) |
| `sbom_5_0_3.cdx.json` | 1 (1 medium) |
| `sbom_5_0_3_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_6_0_2.cdx.json` | 1 (1 medium) |
| `sbom_6_0_3.cdx.json` | 1 (1 medium) |
| `sbom_6_0_3_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_6_1_0.cdx.json` | 1 (1 medium) |
| `sbom_6_2_2.cdx.json` | 1 (1 medium) |
| `sbom_6_2_2_rhlw_00004.cdx.json` | 0 (0) |
| `sbom_6_4_0.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_5_0_2.cdx.json` | `5.0.2` | 1 (1 medium) | 1 |
| `sbom_5_0_3.cdx.json` | `5.0.3` | 1 (1 medium) | 1 |
| `sbom_5_0_3_rhlw_00001.cdx.json` | `5.0.3.rhlw-00001` | 0 (0) | 0 |
| `sbom_6_0_2.cdx.json` | `6.0.2` | 1 (1 medium) | 1 |
| `sbom_6_0_3.cdx.json` | `6.0.3` | 1 (1 medium) | 1 |
| `sbom_6_0_3_rhlw_00001.cdx.json` | `6.0.3.rhlw-00001` | 0 (0) | 0 |
| `sbom_6_1_0.cdx.json` | `6.1.0` | 1 (1 medium) | 1 |
| `sbom_6_2_2.cdx.json` | `6.2.2` | 1 (1 medium) | 1 |
| `sbom_6_2_2_rhlw_00004.cdx.json` | `6.2.2.rhlw-00004` | 0 (0) | 0 |
| `sbom_6_4_0.cdx.json` | `6.4.0` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_5_0_2.cdx.json` | 1 (1 medium) | CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | GHSA-3f7h-mf4q-vrm4 | — | 1 | 1 | `5.0.2`: vendor —, upstream `5.4.0`, `6.4.0` |
| `sbom_5_0_3.cdx.json` | 1 (1 medium) | CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | GHSA-3f7h-mf4q-vrm4 | RHLW-2026-dd8ed0b211be109b | 1 | 1 | `5.0.3`: vendor `5.0.3.rhlw-00001`, upstream `5.4.0`, `6.4.0` |
| `sbom_5_0_3_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_6_0_2.cdx.json` | 1 (1 medium) | CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | GHSA-3f7h-mf4q-vrm4 | — | 1 | 1 | `6.0.2`: vendor —, upstream `5.4.0`, `6.4.0` |
| `sbom_6_0_3.cdx.json` | 1 (1 medium) | CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | GHSA-3f7h-mf4q-vrm4 | RHLW-2026-403d1e66c95ef9bb | 1 | 1 | `6.0.3`: vendor `6.0.3.rhlw-00001`, upstream `5.4.0`, `6.4.0` |
| `sbom_6_0_3_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_6_1_0.cdx.json` | 1 (1 medium) | CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | GHSA-3f7h-mf4q-vrm4 | — | 1 | 1 | `6.1.0`: vendor —, upstream `5.4.0`, `6.4.0` |
| `sbom_6_2_2.cdx.json` | 1 (1 medium) | CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | GHSA-3f7h-mf4q-vrm4 | RHLW-2026-36d9ed0bb47c794f | 1 | 1 | `6.2.2`: vendor `6.2.2.rhlw-00004`, upstream `5.4.0`, `6.4.0` |
| `sbom_6_2_2_rhlw_00004.cdx.json` | 0 | — | | | | | | |
| `sbom_6_4_0.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.2` | 1 (1 medium) | 1 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3` | 1 (1 medium) | 1 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.2` | 1 (1 medium) | 1 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.3` | 1 (1 medium) | 1 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.3.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.1.0` | 1 (1 medium) | 1 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.2.2` | 1 (1 medium) | 1 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.2.2.rhlw-00004` | 0 (0) | 0 |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.4.0` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.2` | CVE-2022-40152 | 6.5 medium | — | `5.4.0`, `6.4.0` |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3` | CVE-2022-40152 | 6.5 medium | `5.0.3.rhlw-00001` | `5.4.0`, `6.4.0` |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3.rhlw-00001` | none affected | | | |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.2` | CVE-2022-40152 | 6.5 medium | — | `5.4.0`, `6.4.0` |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.3` | CVE-2022-40152 | 6.5 medium | `6.0.3.rhlw-00001` | `5.4.0`, `6.4.0` |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.3.rhlw-00001` | none affected | | | |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.1.0` | CVE-2022-40152 | 6.5 medium | — | `5.4.0`, `6.4.0` |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.2.2` | CVE-2022-40152 | 6.5 medium | `6.2.2.rhlw-00004` | `5.4.0`, `6.4.0` |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.2.2.rhlw-00004` | none affected | | | |
| `pkg:maven/com.fasterxml.woodstox/woodstox-core@6.4.0` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2022-40152 | 6.5 medium (3.1, CVE-2022-40152) | CVE-2022-40152 (CVE record), GHSA-3f7h-mf4q-vrm4 (OSV) | RHLW-2026-36d9ed0bb47c794f, RHLW-2026-403d1e66c95ef9bb, RHLW-2026-dd8ed0b211be109b | `sbom_5_0_2.cdx.json` affected<br>`sbom_5_0_3.cdx.json` affected<br>`sbom_5_0_3_rhlw_00001.cdx.json` fixed<br>`sbom_6_0_2.cdx.json` affected<br>`sbom_6_0_3.cdx.json` affected<br>`sbom_6_0_3_rhlw_00001.cdx.json` fixed<br>`sbom_6_1_0.cdx.json` affected<br>`sbom_6_2_2.cdx.json` affected<br>`sbom_6_2_2_rhlw_00004.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **6** SBOMs with recommendations, **6** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_5_0_2.cdx.json` | 0 | 0 |
| `sbom_5_0_3.cdx.json` | 1 | 1 |
| `sbom_5_0_3_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_6_0_2.cdx.json` | 0 | 0 |
| `sbom_6_0_3.cdx.json` | 1 | 1 |
| `sbom_6_0_3_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_6_1_0.cdx.json` | 0 | 0 |
| `sbom_6_2_2.cdx.json` | 1 | 1 |
| `sbom_6_2_2_rhlw_00004.cdx.json` | 1 | 1 |
| `sbom_6_4_0.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `5.0.3` | `5.0.3.rhlw-00001` | `RHLW-2026-dd8ed0b211be109b` | CVE-2022-40152 | `sbom_5_0_3.cdx.json` |
| `5.0.3.rhlw-00001` | Applied | `RHLW-2026-dd8ed0b211be109b` | CVE-2022-40152 | `sbom_5_0_3_rhlw_00001.cdx.json` |
| `6.0.3` | `6.0.3.rhlw-00001` | `RHLW-2026-403d1e66c95ef9bb` | CVE-2022-40152 | `sbom_6_0_3.cdx.json` |
| `6.0.3.rhlw-00001` | Applied | `RHLW-2026-403d1e66c95ef9bb` | CVE-2022-40152 | `sbom_6_0_3_rhlw_00001.cdx.json` |
| `6.2.2` | `6.2.2.rhlw-00004` | `RHLW-2026-36d9ed0bb47c794f` | CVE-2022-40152 | `sbom_6_2_2.cdx.json` |
| `6.2.2.rhlw-00004` | Applied | `RHLW-2026-36d9ed0bb47c794f` | CVE-2022-40152 | `sbom_6_2_2_rhlw_00004.cdx.json` |

## Cases

- **C-1 — Own base only:** `6.1.0` is not offered `6.2.2.rhlw-00004` (a different base), and `5.0.2` is not offered `5.0.3.rhlw-00001`.
- **C-2 — Every upstream branch:** `upstream_fixed` is `[5.4.0, 6.4.0]` for every affected version, whichever branch it is on.
- **C-3 — Upstream fixed:** `6.4.0` → `fixed` (Fixed (upstream)), nothing on any page.

## Notes and open questions

- This rewrite replaces the old `upstream_fixed` fixture values that disagreed with the GHSA data (every branch is listed; `upstream_bug.md` issue 1).

## References
- LW advisories: `advisories/RHLW-2026-36d9ed0bb47c794f.json`, `advisories/RHLW-2026-403d1e66c95ef9bb.json`, `advisories/RHLW-2026-dd8ed0b211be109b.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2022-40152.cve.json`, `advisories/GHSA-3f7h-mf4q-vrm4.json`
- SBOMs: `sbom_5_0_2.cdx.json`, `sbom_5_0_3.cdx.json`, `sbom_5_0_3_rhlw_00001.cdx.json`, `sbom_6_0_2.cdx.json`, `sbom_6_0_3.cdx.json`, `sbom_6_0_3_rhlw_00001.cdx.json`, `sbom_6_1_0.cdx.json`, `sbom_6_2_2.cdx.json`, `sbom_6_2_2_rhlw_00004.cdx.json`, `sbom_6_4_0.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
