# lightwell_withdrawn_no_replacement_zookeeper — withdrawn advisory with no replacement, and two builds on one base

`RHLW-2026-94bfc0f50bbf8711` (base `3.4.14`, CVE-2023-44981) was **withdrawn on 2026-12-01** and nothing replaced it, so `3.4.14` has no Lightwell remediation. Base `3.8.3` has two builds with different CVEs, `3.8.3.rhlw-00003` (CVE-2026-24281) and `3.8.3.rhlw-00015` (seven more), so `3.8.3` gets two report rows. Lightwell never states affected, so the `introduced: "0"` ranges of the `3.8.3` / `3.9.5` advisories no longer make older versions affected (`lightwell_CLARIFICATION.md` §9).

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
| `RHLW-2026-94bfc0f50bbf8711` | `3.4.14` | `3.4.14.rhlw-00001` | CVE-2023-44981 | **2026-12-01** (ignored) |
| `RHLW-2026-27cc0b801a76f59b` | `3.5.7` | `3.5.7.rhlw-00001` | CVE-2023-44981 | — |
| `RHLW-2026-ee4b4a9ccfe02127` | `3.5.8` | `3.5.8.rhlw-00001` | CVE-2023-44981 | — |
| `RHLW-2026-1716354e811dcc0a` | `3.5.9` | `3.5.9.rhlw-00001` | CVE-2023-44981 | — |
| `RHLW-2026-67695bc80de4b2e2` | `3.8.3` | `3.8.3.rhlw-00003` | CVE-2026-24281 | — |
| `RHLW-2026-19f4511248f79d69` | `3.8.3` | `3.8.3.rhlw-00015` | CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | — |
| `RHLW-2026-29290bdc0b7d8664` | `3.9.5` | `3.9.5.rhlw-00008` | CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2019-0201 | `maven/org.apache.zookeeper/zookeeper` | `[1.0.0, 3.4.14)`, `[3.5.0, 3.5.5)` | `3.4.14`, `3.5.5` | `advisories/CVE-2019-0201.cve.json`, `advisories/GHSA-2hw2-62cp-p9p7.json` |
| CVE-2023-44981 | `maven/org.apache.zookeeper/zookeeper` | `[0, 3.7.2)`, `[3.8.0, 3.8.3)`, `[3.9.0, 3.9.1)`, `[3.8.0, 3.8.2]`, `[3.7.0, 3.7.1]`, `[0, 3.7.0)` | `3.7.2`, `3.8.3`, `3.9.1` | `advisories/CVE-2023-44981.cve.json`, `advisories/GHSA-7286-pgfv-vxvh.json` |
| CVE-2024-23944 | `maven/org.apache.zookeeper/zookeeper` | `[3.8.0, 3.8.4)`, `[3.9.0, 3.9.2)`, `[3.6.0, 3.7.2]`, `[3.9.0, 3.9.1]`, `[3.8.0, 3.8.3]` | `3.8.4`, `3.9.2` | `advisories/CVE-2024-23944.cve.json`, `advisories/GHSA-r978-9m6m-6gm6.json` |
| CVE-2024-51504 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.3)` | `3.9.3` | `advisories/CVE-2024-51504.cve.json`, `advisories/GHSA-g93m-8x6h-g5gv.json` |
| CVE-2025-58457 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.4)` | `3.9.4` | `advisories/CVE-2025-58457.cve.json`, `advisories/GHSA-2hmj-97jw-28jh.json` |
| CVE-2026-24281 | `maven/org.apache.zookeeper/zookeeper` | `[3.8.0, 3.8.6)`, `[3.9.0, 3.9.5)`, `[3.9.0, 3.9.4]`, `[3.8.0, 3.8.5]` | `3.8.6`, `3.9.5` | `advisories/CVE-2026-24281.cve.json`, `advisories/GHSA-7xrh-hqfc-g7qr.json` |
| CVE-2026-24308 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.5)`, `[3.8.0, 3.8.6)`, `[3.9.0, 3.9.4]`, `[3.8.0, 3.8.5]` | `3.8.6`, `3.9.5` | `advisories/CVE-2026-24308.cve.json`, `advisories/GHSA-crhr-qqj8-rpxc.json` |
| CVE-2026-59739 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.5]`, `[3.8.0, 3.8.6]` | `3.8.7`, `3.9.6` | `advisories/CVE-2026-59739.cve.json` |
| CVE-2026-59969 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.5]`, `[3.8.0, 3.8.6]` | `3.8.7`, `3.9.6` | `advisories/CVE-2026-59969.cve.json` |
| CVE-2026-79993 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.5]`, `[3.8.0, 3.8.6]` | `3.8.7`, `3.9.6` | `advisories/CVE-2026-79993.cve.json` |
| CVE-2026-84439 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.5]`, `[3.8.0, 3.8.6]` | `3.8.7`, `3.9.6` | `advisories/CVE-2026-84439.cve.json` |
| CVE-2026-84501 | `maven/org.apache.zookeeper/zookeeper` | `[3.9.0, 3.9.5]`, `[3.8.0, 3.8.6]` | `3.8.7`, `3.9.6` | `advisories/CVE-2026-84501.cve.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2019-0201 | none → unknown | GHSA-2hw2-62cp-p9p7: 5.9 medium (3.0) |
| CVE-2023-44981 | 9.1 critical (3.1) | CVE-2023-44981: 9.1 critical (3.1)<br>GHSA-7286-pgfv-vxvh: 9.1 critical (3.1) |
| CVE-2024-23944 | 5.3 medium (3.1) | CVE-2024-23944: 5.3 medium (3.1)<br>GHSA-r978-9m6m-6gm6: 5.3 medium (3.1) |
| CVE-2024-51504 | 9.1 critical (3.1) | CVE-2024-51504: 9.1 critical (3.1)<br>GHSA-g93m-8x6h-g5gv: 8.8 high (4.0) |
| CVE-2025-58457 | 4.3 medium (3.1) | CVE-2025-58457: 4.3 medium (3.1)<br>GHSA-2hmj-97jw-28jh: 4.3 medium (3.1) |
| CVE-2026-24281 | 7.4 high (3.1) | CVE-2026-24281: 5.9 medium (3.1), 7.4 high (3.1)<br>GHSA-7xrh-hqfc-g7qr: 7.4 high (3.1) |
| CVE-2026-24308 | 6.5 medium (3.1) | CVE-2026-24308: 6.5 medium (3.1), 3.3 low (3.1)<br>GHSA-crhr-qqj8-rpxc: 8.7 high (4.0) |
| CVE-2026-59739 | 7.5 high (3.1) | CVE-2026-59739: 7.5 high (3.1) |
| CVE-2026-59969 | 7.5 high (3.1) | CVE-2026-59969: 7.5 high (3.1) |
| CVE-2026-79993 | 7.5 high (3.1) | CVE-2026-79993: 7.5 high (3.1) |
| CVE-2026-84439 | 5.3 medium (3.1) | CVE-2026-84439: 5.3 medium (3.1) |
| CVE-2026-84501 | 5.3 medium (3.1) | CVE-2026-84501: 5.3 medium (3.1) |

Version ordering for `maven/org.apache.zookeeper/zookeeper` (Maven): `3.4.14` < `3.4.14.rhlw-00001` < `3.5.7` < `3.5.7.rhlw-00001` < `3.5.8` < `3.5.8.rhlw-00001` < `3.5.9` < `3.5.9.rhlw-00001` < `3.7.2` < `3.8.3` < `3.8.3.rhlw-00003` < `3.8.3.rhlw-00015` < `3.9.2` < `3.9.5` < `3.9.5.rhlw-00008`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_3_4_14.cdx.json` | `zookeeper-3_4_14` | `pkg:maven/org.apache.zookeeper/zookeeper@3.4.14` | Base of the **withdrawn** advisory: CVE-2023-44981 affected by upstream, no Lightwell build |
| `sbom_3_4_14_rhlw_00001.cdx.json` | `zookeeper-3_4_14_rhlw_00001` | `pkg:maven/org.apache.zookeeper/zookeeper@3.4.14.rhlw-00001` | Build of the withdrawn advisory: a plain version (no live base), report `none` |
| `sbom_3_5_9.cdx.json` | `zookeeper-3_5_9` | `pkg:maven/org.apache.zookeeper/zookeeper@3.5.9` | Base: `3.5.9.rhlw-00001` for CVE-2023-44981 |
| `sbom_3_5_9_rhlw_00001.cdx.json` | `zookeeper-3_5_9_rhlw_00001` | `pkg:maven/org.apache.zookeeper/zookeeper@3.5.9.rhlw-00001` | Build: Applied |
| `sbom_3_7_2.cdx.json` | `zookeeper-3_7_2` | `pkg:maven/org.apache.zookeeper/zookeeper@3.7.2` | Not a base: CVE-2024-23944 affected by upstream only |
| `sbom_3_8_3.cdx.json` | `zookeeper-3_8_3` | `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3` | Base with two builds: rows `00003` (CVE-2026-24281) and `00015` (7 CVEs) |
| `sbom_3_8_3_rhlw_00003.cdx.json` | `zookeeper-3_8_3_rhlw_00003` | `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3.rhlw-00003` | Installed build: CVE-2026-24281 Applied, 7 CVEs recommended `00015` |
| `sbom_3_8_3_rhlw_00015.cdx.json` | `zookeeper-3_8_3_rhlw_00015` | `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3.rhlw-00015` | Top build: all 8 Applied (cumulative) |
| `sbom_3_9_2.cdx.json` | `zookeeper-3_9_2` | `pkg:maven/org.apache.zookeeper/zookeeper@3.9.2` | 3.9 line below its base: 9 CVEs affected by upstream, no Lightwell build |
| `sbom_3_9_5.cdx.json` | `zookeeper-3_9_5` | `pkg:maven/org.apache.zookeeper/zookeeper@3.9.5` | Base: `3.9.5.rhlw-00008` for 5 CVEs |
| `sbom_3_9_5_rhlw_00008.cdx.json` | `zookeeper-3_9_5_rhlw_00008` | `pkg:maven/org.apache.zookeeper/zookeeper@3.9.5.rhlw-00008` | Build: Applied |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `3.4.14` | — | `none` | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `affected` → `lw_fixed: []` + `upstream_fixed: [3.7.2, 3.8.3, 3.9.1]`</li><li>`CVE-2024-23944` `fixed` (Not affected (upstream))</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24308` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59739` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59969` `fixed` (Not affected (upstream))</li><li>`CVE-2026-79993` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84439` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84501` `fixed` (Not affected (upstream))</li></ul> |
| `3.4.14.rhlw-00001` | — | `none` | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `affected` → `lw_fixed: []` + `upstream_fixed: [3.7.2, 3.8.3, 3.9.1]`</li><li>`CVE-2024-23944` `fixed` (Not affected (upstream))</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24308` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59739` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59969` `fixed` (Not affected (upstream))</li><li>`CVE-2026-79993` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84439` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84501` `fixed` (Not affected (upstream))</li></ul> |
| `3.5.9` | `3.5.9` | `3.5.9.rhlw-00001` fixes CVE-2023-44981 (`recommended`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `affected` → `lw_fixed: [3.5.9.rhlw-00001]` + `upstream_fixed: [3.7.2, 3.8.3, 3.9.1]`</li><li>`CVE-2024-23944` `fixed` (Not affected (upstream))</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24308` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59739` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59969` `fixed` (Not affected (upstream))</li><li>`CVE-2026-79993` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84439` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84501` `fixed` (Not affected (upstream))</li></ul> |
| `3.5.9.rhlw-00001` | `3.5.9` | `Applied` (`applied`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Applied)</li><li>`CVE-2024-23944` `fixed` (Not affected (upstream))</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24308` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59739` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59969` `fixed` (Not affected (upstream))</li><li>`CVE-2026-79993` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84439` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84501` `fixed` (Not affected (upstream))</li></ul> |
| `3.7.2` | — | `none` | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.4, 3.9.2]`</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24308` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59739` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59969` `fixed` (Not affected (upstream))</li><li>`CVE-2026-79993` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84439` `fixed` (Not affected (upstream))</li><li>`CVE-2026-84501` `fixed` (Not affected (upstream))</li></ul> |
| `3.8.3` | `3.8.3` | `3.8.3.rhlw-00003` fixes CVE-2026-24281<br>`3.8.3.rhlw-00015` fixes CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 (`recommended`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.4, 3.9.2]`</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `affected` → `lw_fixed: [3.8.3.rhlw-00003, 3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.6, 3.9.5]`</li><li>`CVE-2026-24308` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.6, 3.9.5]`</li><li>`CVE-2026-59739` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-59969` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-79993` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84439` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84501` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li></ul> |
| `3.8.3.rhlw-00003` | `3.8.3` | `3.8.3.rhlw-00015` fixes CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 (`recommended`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.4, 3.9.2]`</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Applied)</li><li>`CVE-2026-24308` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.6, 3.9.5]`</li><li>`CVE-2026-59739` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-59969` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-79993` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84439` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84501` `affected` → `lw_fixed: [3.8.3.rhlw-00015]` + `upstream_fixed: [3.8.7, 3.9.6]`</li></ul> |
| `3.8.3.rhlw-00015` | `3.8.3` | `Applied` (`applied`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `fixed` (Applied)</li><li>`CVE-2024-51504` `fixed` (Not affected (upstream))</li><li>`CVE-2025-58457` `fixed` (Not affected (upstream))</li><li>`CVE-2026-24281` `fixed` (Applied)</li><li>`CVE-2026-24308` `fixed` (Applied)</li><li>`CVE-2026-59739` `fixed` (Applied)</li><li>`CVE-2026-59969` `fixed` (Applied)</li><li>`CVE-2026-79993` `fixed` (Applied)</li><li>`CVE-2026-84439` `fixed` (Applied)</li><li>`CVE-2026-84501` `fixed` (Applied)</li></ul> |
| `3.9.2` | — | `none` | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `fixed` (Fixed (upstream))</li><li>`CVE-2024-51504` `affected` → `lw_fixed: []` + `upstream_fixed: [3.9.3]`</li><li>`CVE-2025-58457` `affected` → `lw_fixed: []` + `upstream_fixed: [3.9.4]`</li><li>`CVE-2026-24281` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.6, 3.9.5]`</li><li>`CVE-2026-24308` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.6, 3.9.5]`</li><li>`CVE-2026-59739` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-59969` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-79993` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84439` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84501` `affected` → `lw_fixed: []` + `upstream_fixed: [3.8.7, 3.9.6]`</li></ul> |
| `3.9.5` | `3.9.5` | `3.9.5.rhlw-00008` fixes CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 (`recommended`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `fixed` (Fixed (upstream))</li><li>`CVE-2024-51504` `fixed` (Fixed (upstream))</li><li>`CVE-2025-58457` `fixed` (Fixed (upstream))</li><li>`CVE-2026-24281` `fixed` (Fixed (upstream))</li><li>`CVE-2026-24308` `fixed` (Fixed (upstream))</li><li>`CVE-2026-59739` `affected` → `lw_fixed: [3.9.5.rhlw-00008]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-59969` `affected` → `lw_fixed: [3.9.5.rhlw-00008]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-79993` `affected` → `lw_fixed: [3.9.5.rhlw-00008]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84439` `affected` → `lw_fixed: [3.9.5.rhlw-00008]` + `upstream_fixed: [3.8.7, 3.9.6]`</li><li>`CVE-2026-84501` `affected` → `lw_fixed: [3.9.5.rhlw-00008]` + `upstream_fixed: [3.8.7, 3.9.6]`</li></ul> |
| `3.9.5.rhlw-00008` | `3.9.5` | `Applied` (`applied`) | <ul><li>`CVE-2019-0201` `fixed` (Fixed (upstream))</li><li>`CVE-2023-44981` `fixed` (Fixed (upstream))</li><li>`CVE-2024-23944` `fixed` (Fixed (upstream))</li><li>`CVE-2024-51504` `fixed` (Fixed (upstream))</li><li>`CVE-2025-58457` `fixed` (Fixed (upstream))</li><li>`CVE-2026-24281` `fixed` (Fixed (upstream))</li><li>`CVE-2026-24308` `fixed` (Fixed (upstream))</li><li>`CVE-2026-59739` `fixed` (Applied)</li><li>`CVE-2026-59969` `fixed` (Applied)</li><li>`CVE-2026-79993` `fixed` (Applied)</li><li>`CVE-2026-84439` `fixed` (Applied)</li><li>`CVE-2026-84501` `fixed` (Applied)</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_3_4_14.cdx.json` | 1 (1 critical) |
| `sbom_3_4_14_rhlw_00001.cdx.json` | 1 (1 critical) |
| `sbom_3_5_9.cdx.json` | 1 (1 critical) |
| `sbom_3_5_9_rhlw_00001.cdx.json` | 0 (0) |
| `sbom_3_7_2.cdx.json` | 1 (1 medium) |
| `sbom_3_8_3.cdx.json` | 8 (5 high, 3 medium) |
| `sbom_3_8_3_rhlw_00003.cdx.json` | 7 (4 high, 3 medium) |
| `sbom_3_8_3_rhlw_00015.cdx.json` | 0 (0) |
| `sbom_3_9_2.cdx.json` | 9 (6 high, 3 medium) |
| `sbom_3_9_5.cdx.json` | 5 (3 high, 2 medium) |
| `sbom_3_9_5_rhlw_00008.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_3_4_14.cdx.json` | `3.4.14` | 1 (1 critical) | 1 |
| `sbom_3_4_14_rhlw_00001.cdx.json` | `3.4.14.rhlw-00001` | 1 (1 critical) | 1 |
| `sbom_3_5_9.cdx.json` | `3.5.9` | 1 (1 critical) | 1 |
| `sbom_3_5_9_rhlw_00001.cdx.json` | `3.5.9.rhlw-00001` | 0 (0) | 0 |
| `sbom_3_7_2.cdx.json` | `3.7.2` | 1 (1 medium) | 1 |
| `sbom_3_8_3.cdx.json` | `3.8.3` | 8 (5 high, 3 medium) | 8 |
| `sbom_3_8_3_rhlw_00003.cdx.json` | `3.8.3.rhlw-00003` | 7 (4 high, 3 medium) | 7 |
| `sbom_3_8_3_rhlw_00015.cdx.json` | `3.8.3.rhlw-00015` | 0 (0) | 0 |
| `sbom_3_9_2.cdx.json` | `3.9.2` | 9 (6 high, 3 medium) | 9 |
| `sbom_3_9_5.cdx.json` | `3.9.5` | 5 (3 high, 2 medium) | 5 |
| `sbom_3_9_5_rhlw_00008.cdx.json` | `3.9.5.rhlw-00008` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_3_4_14.cdx.json` | 1 (1 critical) | CVE-2023-44981 | 9.1 critical (3.1, CVE-2023-44981) | CVE-2023-44981, GHSA-7286-pgfv-vxvh | — | 1 | 1 | `3.4.14`: vendor —, upstream `3.7.2`, `3.8.3`, `3.9.1` |
| `sbom_3_4_14_rhlw_00001.cdx.json` | 1 (1 critical) | CVE-2023-44981 | 9.1 critical (3.1, CVE-2023-44981) | CVE-2023-44981, GHSA-7286-pgfv-vxvh | — | 1 | 1 | `3.4.14.rhlw-00001`: vendor —, upstream `3.7.2`, `3.8.3`, `3.9.1` |
| `sbom_3_5_9.cdx.json` | 1 (1 critical) | CVE-2023-44981 | 9.1 critical (3.1, CVE-2023-44981) | CVE-2023-44981, GHSA-7286-pgfv-vxvh | RHLW-2026-1716354e811dcc0a | 1 | 1 | `3.5.9`: vendor `3.5.9.rhlw-00001`, upstream `3.7.2`, `3.8.3`, `3.9.1` |
| `sbom_3_5_9_rhlw_00001.cdx.json` | 0 | — | | | | | | |
| `sbom_3_7_2.cdx.json` | 1 (1 medium) | CVE-2024-23944 | 5.3 medium (3.1, CVE-2024-23944) | CVE-2024-23944, GHSA-r978-9m6m-6gm6 | — | 1 | 1 | `3.7.2`: vendor —, upstream `3.8.4`, `3.9.2` |
| `sbom_3_8_3.cdx.json` | 8 (5 high, 3 medium) | CVE-2024-23944 | 5.3 medium (3.1, CVE-2024-23944) | CVE-2024-23944, GHSA-r978-9m6m-6gm6 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.4`, `3.9.2` |
|  |  | CVE-2026-24281 | 7.4 high (3.1, CVE-2026-24281) | CVE-2026-24281, GHSA-7xrh-hqfc-g7qr | RHLW-2026-67695bc80de4b2e2 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00003`, `3.8.3.rhlw-00015`, upstream `3.8.6`, `3.9.5` |
|  |  | CVE-2026-24308 | 8.7 high (4.0, GHSA-crhr-qqj8-rpxc) | CVE-2026-24308, GHSA-crhr-qqj8-rpxc | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.6`, `3.9.5` |
|  |  | CVE-2026-59739 | 7.5 high (3.1, CVE-2026-59739) | CVE-2026-59739 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-59969 | 7.5 high (3.1, CVE-2026-59969) | CVE-2026-59969 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-79993 | 7.5 high (3.1, CVE-2026-79993) | CVE-2026-79993 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84439 | 5.3 medium (3.1, CVE-2026-84439) | CVE-2026-84439 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84501 | 5.3 medium (3.1, CVE-2026-84501) | CVE-2026-84501 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
| `sbom_3_8_3_rhlw_00003.cdx.json` | 7 (4 high, 3 medium) | CVE-2024-23944 | 5.3 medium (3.1, CVE-2024-23944) | GHSA-r978-9m6m-6gm6 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.4`, `3.9.2` |
|  |  | CVE-2026-24308 | 8.7 high (4.0, GHSA-crhr-qqj8-rpxc) | CVE-2026-24308, GHSA-crhr-qqj8-rpxc | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.6`, `3.9.5` |
|  |  | CVE-2026-59739 | 7.5 high (3.1, CVE-2026-59739) | CVE-2026-59739 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-59969 | 7.5 high (3.1, CVE-2026-59969) | CVE-2026-59969 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-79993 | 7.5 high (3.1, CVE-2026-79993) | CVE-2026-79993 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84439 | 5.3 medium (3.1, CVE-2026-84439) | CVE-2026-84439 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84501 | 5.3 medium (3.1, CVE-2026-84501) | CVE-2026-84501 | RHLW-2026-19f4511248f79d69 | 1 | 1 | `3.8.3.rhlw-00003`: vendor `3.8.3.rhlw-00015`, upstream `3.8.7`, `3.9.6` |
| `sbom_3_8_3_rhlw_00015.cdx.json` | 0 | — | | | | | | |
| `sbom_3_9_2.cdx.json` | 9 (6 high, 3 medium) | CVE-2024-51504 | 8.8 high (4.0, GHSA-g93m-8x6h-g5gv) | CVE-2024-51504, GHSA-g93m-8x6h-g5gv | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.9.3` |
|  |  | CVE-2025-58457 | 4.3 medium (3.1, CVE-2025-58457) | CVE-2025-58457, GHSA-2hmj-97jw-28jh | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.9.4` |
|  |  | CVE-2026-24281 | 7.4 high (3.1, CVE-2026-24281) | CVE-2026-24281, GHSA-7xrh-hqfc-g7qr | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.6`, `3.9.5` |
|  |  | CVE-2026-24308 | 8.7 high (4.0, GHSA-crhr-qqj8-rpxc) | CVE-2026-24308, GHSA-crhr-qqj8-rpxc | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.6`, `3.9.5` |
|  |  | CVE-2026-59739 | 7.5 high (3.1, CVE-2026-59739) | CVE-2026-59739 | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-59969 | 7.5 high (3.1, CVE-2026-59969) | CVE-2026-59969 | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-79993 | 7.5 high (3.1, CVE-2026-79993) | CVE-2026-79993 | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84439 | 5.3 medium (3.1, CVE-2026-84439) | CVE-2026-84439 | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84501 | 5.3 medium (3.1, CVE-2026-84501) | CVE-2026-84501 | — | 1 | 1 | `3.9.2`: vendor —, upstream `3.8.7`, `3.9.6` |
| `sbom_3_9_5.cdx.json` | 5 (3 high, 2 medium) | CVE-2026-59739 | 7.5 high (3.1, CVE-2026-59739) | CVE-2026-59739 | RHLW-2026-29290bdc0b7d8664 | 1 | 1 | `3.9.5`: vendor `3.9.5.rhlw-00008`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-59969 | 7.5 high (3.1, CVE-2026-59969) | CVE-2026-59969 | RHLW-2026-29290bdc0b7d8664 | 1 | 1 | `3.9.5`: vendor `3.9.5.rhlw-00008`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-79993 | 7.5 high (3.1, CVE-2026-79993) | CVE-2026-79993 | RHLW-2026-29290bdc0b7d8664 | 1 | 1 | `3.9.5`: vendor `3.9.5.rhlw-00008`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84439 | 5.3 medium (3.1, CVE-2026-84439) | CVE-2026-84439 | RHLW-2026-29290bdc0b7d8664 | 1 | 1 | `3.9.5`: vendor `3.9.5.rhlw-00008`, upstream `3.8.7`, `3.9.6` |
|  |  | CVE-2026-84501 | 5.3 medium (3.1, CVE-2026-84501) | CVE-2026-84501 | RHLW-2026-29290bdc0b7d8664 | 1 | 1 | `3.9.5`: vendor `3.9.5.rhlw-00008`, upstream `3.8.7`, `3.9.6` |
| `sbom_3_9_5_rhlw_00008.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/org.apache.zookeeper/zookeeper@3.4.14` | 1 (1 critical) | 1 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.4.14.rhlw-00001` | 1 (1 critical) | 1 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.5.9` | 1 (1 critical) | 1 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.5.9.rhlw-00001` | 0 (0) | 0 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.7.2` | 1 (1 medium) | 1 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3` | 8 (5 high, 3 medium) | 8 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3.rhlw-00003` | 7 (4 high, 3 medium) | 7 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3.rhlw-00015` | 0 (0) | 0 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.9.2` | 9 (6 high, 3 medium) | 9 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.9.5` | 5 (3 high, 2 medium) | 5 |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.9.5.rhlw-00008` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/org.apache.zookeeper/zookeeper@3.4.14` | CVE-2023-44981 | 9.1 critical | — | `3.7.2`, `3.8.3`, `3.9.1` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.4.14.rhlw-00001` | CVE-2023-44981 | 9.1 critical | — | `3.7.2`, `3.8.3`, `3.9.1` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.5.9` | CVE-2023-44981 | 9.1 critical | `3.5.9.rhlw-00001` | `3.7.2`, `3.8.3`, `3.9.1` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.5.9.rhlw-00001` | none affected | | | |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.7.2` | CVE-2024-23944 | 5.3 medium | — | `3.8.4`, `3.9.2` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3` | CVE-2024-23944 | 5.3 medium | `3.8.3.rhlw-00015` | `3.8.4`, `3.9.2` |
|  | CVE-2026-24281 | 7.4 high | `3.8.3.rhlw-00003`, `3.8.3.rhlw-00015` | `3.8.6`, `3.9.5` |
|  | CVE-2026-24308 | 8.7 high | `3.8.3.rhlw-00015` | `3.8.6`, `3.9.5` |
|  | CVE-2026-59739 | 7.5 high | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-59969 | 7.5 high | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-79993 | 7.5 high | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-84439 | 5.3 medium | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-84501 | 5.3 medium | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3.rhlw-00003` | CVE-2024-23944 | 5.3 medium | `3.8.3.rhlw-00015` | `3.8.4`, `3.9.2` |
|  | CVE-2026-24308 | 8.7 high | `3.8.3.rhlw-00015` | `3.8.6`, `3.9.5` |
|  | CVE-2026-59739 | 7.5 high | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-59969 | 7.5 high | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-79993 | 7.5 high | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-84439 | 5.3 medium | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
|  | CVE-2026-84501 | 5.3 medium | `3.8.3.rhlw-00015` | `3.8.7`, `3.9.6` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.8.3.rhlw-00015` | none affected | | | |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.9.2` | CVE-2024-51504 | 8.8 high | — | `3.9.3` |
|  | CVE-2025-58457 | 4.3 medium | — | `3.9.4` |
|  | CVE-2026-24281 | 7.4 high | — | `3.8.6`, `3.9.5` |
|  | CVE-2026-24308 | 8.7 high | — | `3.8.6`, `3.9.5` |
|  | CVE-2026-59739 | 7.5 high | — | `3.8.7`, `3.9.6` |
|  | CVE-2026-59969 | 7.5 high | — | `3.8.7`, `3.9.6` |
|  | CVE-2026-79993 | 7.5 high | — | `3.8.7`, `3.9.6` |
|  | CVE-2026-84439 | 5.3 medium | — | `3.8.7`, `3.9.6` |
|  | CVE-2026-84501 | 5.3 medium | — | `3.8.7`, `3.9.6` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.9.5` | CVE-2026-59739 | 7.5 high | `3.9.5.rhlw-00008` | `3.8.7`, `3.9.6` |
|  | CVE-2026-59969 | 7.5 high | `3.9.5.rhlw-00008` | `3.8.7`, `3.9.6` |
|  | CVE-2026-79993 | 7.5 high | `3.9.5.rhlw-00008` | `3.8.7`, `3.9.6` |
|  | CVE-2026-84439 | 5.3 medium | `3.9.5.rhlw-00008` | `3.8.7`, `3.9.6` |
|  | CVE-2026-84501 | 5.3 medium | `3.9.5.rhlw-00008` | `3.8.7`, `3.9.6` |
| `pkg:maven/org.apache.zookeeper/zookeeper@3.9.5.rhlw-00008` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2019-0201 | 5.9 medium (3.0, GHSA-2hw2-62cp-p9p7) | CVE-2019-0201 (CVE record), GHSA-2hw2-62cp-p9p7 (OSV) | — | — |
| CVE-2023-44981 | 9.1 critical (3.1, CVE-2023-44981) | CVE-2023-44981 (CVE record), GHSA-7286-pgfv-vxvh (OSV) | RHLW-2026-1716354e811dcc0a, RHLW-2026-27cc0b801a76f59b, RHLW-2026-ee4b4a9ccfe02127 (withdrawn, must not be listed: RHLW-2026-94bfc0f50bbf8711) | `sbom_3_4_14.cdx.json` affected<br>`sbom_3_4_14_rhlw_00001.cdx.json` affected<br>`sbom_3_5_9.cdx.json` affected<br>`sbom_3_5_9_rhlw_00001.cdx.json` fixed |
| CVE-2024-23944 | 5.3 medium (3.1, CVE-2024-23944) | CVE-2024-23944 (CVE record), GHSA-r978-9m6m-6gm6 (OSV) | RHLW-2026-19f4511248f79d69 | `sbom_3_7_2.cdx.json` affected<br>`sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed |
| CVE-2024-51504 | 8.8 high (4.0, GHSA-g93m-8x6h-g5gv) | CVE-2024-51504 (CVE record), GHSA-g93m-8x6h-g5gv (OSV) | — | `sbom_3_9_2.cdx.json` affected |
| CVE-2025-58457 | 4.3 medium (3.1, CVE-2025-58457) | CVE-2025-58457 (CVE record), GHSA-2hmj-97jw-28jh (OSV) | — | `sbom_3_9_2.cdx.json` affected |
| CVE-2026-24281 | 7.4 high (3.1, CVE-2026-24281) | CVE-2026-24281 (CVE record), GHSA-7xrh-hqfc-g7qr (OSV) | RHLW-2026-67695bc80de4b2e2 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` fixed<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected |
| CVE-2026-24308 | 8.7 high (4.0, GHSA-crhr-qqj8-rpxc) | CVE-2026-24308 (CVE record), GHSA-crhr-qqj8-rpxc (OSV) | RHLW-2026-19f4511248f79d69 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected |
| CVE-2026-59739 | 7.5 high (3.1, CVE-2026-59739) | CVE-2026-59739 (CVE record) | RHLW-2026-19f4511248f79d69, RHLW-2026-29290bdc0b7d8664 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected<br>`sbom_3_9_5.cdx.json` affected<br>`sbom_3_9_5_rhlw_00008.cdx.json` fixed |
| CVE-2026-59969 | 7.5 high (3.1, CVE-2026-59969) | CVE-2026-59969 (CVE record) | RHLW-2026-19f4511248f79d69, RHLW-2026-29290bdc0b7d8664 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected<br>`sbom_3_9_5.cdx.json` affected<br>`sbom_3_9_5_rhlw_00008.cdx.json` fixed |
| CVE-2026-79993 | 7.5 high (3.1, CVE-2026-79993) | CVE-2026-79993 (CVE record) | RHLW-2026-19f4511248f79d69, RHLW-2026-29290bdc0b7d8664 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected<br>`sbom_3_9_5.cdx.json` affected<br>`sbom_3_9_5_rhlw_00008.cdx.json` fixed |
| CVE-2026-84439 | 5.3 medium (3.1, CVE-2026-84439) | CVE-2026-84439 (CVE record) | RHLW-2026-19f4511248f79d69, RHLW-2026-29290bdc0b7d8664 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected<br>`sbom_3_9_5.cdx.json` affected<br>`sbom_3_9_5_rhlw_00008.cdx.json` fixed |
| CVE-2026-84501 | 5.3 medium (3.1, CVE-2026-84501) | CVE-2026-84501 (CVE record) | RHLW-2026-19f4511248f79d69, RHLW-2026-29290bdc0b7d8664 | `sbom_3_8_3.cdx.json` affected<br>`sbom_3_8_3_rhlw_00003.cdx.json` affected<br>`sbom_3_8_3_rhlw_00015.cdx.json` fixed<br>`sbom_3_9_2.cdx.json` affected<br>`sbom_3_9_5.cdx.json` affected<br>`sbom_3_9_5_rhlw_00008.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **7** SBOMs with recommendations, **7** addressable packages. Each CVE sits under the lowest build that fixes it, so one installed version can have several rows. "Applied" rows have `purl` = `recommended_purl`.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_3_4_14.cdx.json` | 0 | 0 |
| `sbom_3_4_14_rhlw_00001.cdx.json` | 0 | 0 |
| `sbom_3_5_9.cdx.json` | 1 | 1 |
| `sbom_3_5_9_rhlw_00001.cdx.json` | 1 | 1 |
| `sbom_3_7_2.cdx.json` | 0 | 0 |
| `sbom_3_8_3.cdx.json` | 1 | 8 |
| `sbom_3_8_3_rhlw_00003.cdx.json` | 1 | 8 |
| `sbom_3_8_3_rhlw_00015.cdx.json` | 1 | 8 |
| `sbom_3_9_2.cdx.json` | 0 | 0 |
| `sbom_3_9_5.cdx.json` | 1 | 5 |
| `sbom_3_9_5_rhlw_00008.cdx.json` | 1 | 5 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `3.5.9` | `3.5.9.rhlw-00001` | `RHLW-2026-1716354e811dcc0a` | CVE-2023-44981 | `sbom_3_5_9.cdx.json` |
| `3.5.9.rhlw-00001` | Applied | `RHLW-2026-1716354e811dcc0a` | CVE-2023-44981 | `sbom_3_5_9_rhlw_00001.cdx.json` |
| `3.8.3` | `3.8.3.rhlw-00003` | `RHLW-2026-67695bc80de4b2e2` | CVE-2026-24281 | `sbom_3_8_3.cdx.json` |
| `3.8.3` | `3.8.3.rhlw-00015` | `RHLW-2026-19f4511248f79d69` | CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | `sbom_3_8_3.cdx.json` |
| `3.8.3.rhlw-00003` | Applied | `RHLW-2026-67695bc80de4b2e2` | CVE-2026-24281 | `sbom_3_8_3_rhlw_00003.cdx.json` |
| `3.8.3.rhlw-00003` | `3.8.3.rhlw-00015` | `RHLW-2026-19f4511248f79d69` | CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | `sbom_3_8_3_rhlw_00003.cdx.json` |
| `3.8.3.rhlw-00015` | Applied | `RHLW-2026-19f4511248f79d69` | CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | `sbom_3_8_3_rhlw_00015.cdx.json` |
| `3.8.3.rhlw-00015` | Applied | `RHLW-2026-67695bc80de4b2e2` | CVE-2026-24281 | `sbom_3_8_3_rhlw_00015.cdx.json` |
| `3.9.5` | `3.9.5.rhlw-00008` | `RHLW-2026-29290bdc0b7d8664` | CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | `sbom_3_9_5.cdx.json` |
| `3.9.5.rhlw-00008` | Applied | `RHLW-2026-29290bdc0b7d8664` | CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501 | `sbom_3_9_5_rhlw_00008.cdx.json` |

## Cases

- **C-1 — Withdrawn, no replacement:** `3.4.14` → CVE-2023-44981 `affected`, `lw_fixed: []`, report `none`. `3.4.14.rhlw-00001` never appears as a recommendation.
- **C-2 — Withdrawn build installed:** `3.4.14.rhlw-00001` matches no live base, so it is a plain version. CVE-2023-44981 is `affected` through the upstream range.
- **C-3 — Cross-build report:** `3.8.3` → `3.8.3.rhlw-00003` for CVE-2026-24281 and `3.8.3.rhlw-00015` for CVE-2024-23944, CVE-2026-24308, CVE-2026-59739, CVE-2026-59969, CVE-2026-79993, CVE-2026-84439, CVE-2026-84501.
- **C-4 — Installed build is offered the next fix:** `3.8.3.rhlw-00003` → CVE-2026-24281 `fixed` (Applied); the seven CVEs only `00015` carries are `affected` with `lw_fixed: [3.8.3.rhlw-00015]`; report `recommended` `00015`.
- **C-5 — `introduced: 0` no longer counts:** `3.4.14`, `3.5.9` and `3.7.2` sit inside the `[0, …)` ranges of the `3.8.3` / `3.9.5` advisories, but upstream says not affected, so those CVEs are `fixed` (Not affected (upstream)). This removes the 39 false positives recorded in `lightwell_CLARIFICATION.md` §9.
- **C-6 — Not a base:** `3.9.2` is affected by 9 CVEs, all with upstream fixes only. CVE-2024-51504 and CVE-2025-58457 are named by no RHLW advisory.

## Notes and open questions

- Several CVE records give `lessThanOrEqual: 3.8.6` / `3.9.5`. The core turns these into the next patch (`3.8.7`, `3.9.6`) as fix bounds, so `upstream_fixed` shows versions that are not published (`upstream_bug.md`).
- The `3.5.7` / `3.5.8` advisories have no SBOM here; they are vendored for completeness.
- `RHLW-2026-94bfc0f50bbf8711.json` carries the `withdrawn` field.

## References
- LW advisories: `advisories/RHLW-2026-1716354e811dcc0a.json`, `advisories/RHLW-2026-19f4511248f79d69.json`, `advisories/RHLW-2026-27cc0b801a76f59b.json`, `advisories/RHLW-2026-29290bdc0b7d8664.json`, `advisories/RHLW-2026-67695bc80de4b2e2.json`, `advisories/RHLW-2026-94bfc0f50bbf8711.json`, `advisories/RHLW-2026-ee4b4a9ccfe02127.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2019-0201.cve.json`, `advisories/CVE-2023-44981.cve.json`, `advisories/CVE-2024-23944.cve.json`, `advisories/CVE-2024-51504.cve.json`, `advisories/CVE-2025-58457.cve.json`, `advisories/CVE-2026-24281.cve.json`, `advisories/CVE-2026-24308.cve.json`, `advisories/CVE-2026-59739.cve.json`, `advisories/CVE-2026-59969.cve.json`, `advisories/CVE-2026-79993.cve.json`, `advisories/CVE-2026-84439.cve.json`, `advisories/CVE-2026-84501.cve.json`, `advisories/GHSA-2hmj-97jw-28jh.json`, `advisories/GHSA-2hw2-62cp-p9p7.json`, `advisories/GHSA-7286-pgfv-vxvh.json`, `advisories/GHSA-7xrh-hqfc-g7qr.json`, `advisories/GHSA-crhr-qqj8-rpxc.json`, `advisories/GHSA-g93m-8x6h-g5gv.json`, `advisories/GHSA-r978-9m6m-6gm6.json`
- SBOMs: `sbom_3_4_14.cdx.json`, `sbom_3_4_14_rhlw_00001.cdx.json`, `sbom_3_5_9.cdx.json`, `sbom_3_5_9_rhlw_00001.cdx.json`, `sbom_3_7_2.cdx.json`, `sbom_3_8_3.cdx.json`, `sbom_3_8_3_rhlw_00003.cdx.json`, `sbom_3_8_3_rhlw_00015.cdx.json`, `sbom_3_9_2.cdx.json`, `sbom_3_9_5.cdx.json`, `sbom_3_9_5_rhlw_00008.cdx.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
- Withdrawal: lightwell-osv `d250e3a` (POM-only artifact)
