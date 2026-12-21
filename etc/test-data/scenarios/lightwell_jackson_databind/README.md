# lightwell_jackson_databind — six bases, each with its own CVE set, 14 upstream CVEs

`com.fasterxml.jackson.core:jackson-databind` has six Lightwell advisories, one per base: `2.11.3`, `2.13.4`, `2.13.4.1`, `2.13.4.2`, `2.17.3` and `2.18.0`. Each fixes a different subset of 14 upstream CVEs. Every base gets exactly its own build for exactly its own CVEs; the rest of the CVEs follow upstream. `2.13.4.1-rhlw-00013` and `2.13.4.2-rhlw-00004` use the hyphenated suffix form.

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
| `RHLW-2026-dd1828f1f23f1ae5` | `2.11.3` | `2.11.3.rhlw-00004` | CVE-2020-36518, CVE-2022-42004, CVE-2021-46877 | — |
| `RHLW-2026-f50c19633c98b180` | `2.13.4` | `2.13.4.rhlw-00027` | CVE-2026-54514 | — |
| `RHLW-2026-bad5ca0773255e9e` | `2.13.4.1` | `2.13.4.1-rhlw-00013` | CVE-2026-50193, CVE-2026-54512, CVE-2026-54513, CVE-2026-54514 | — |
| `RHLW-2026-bcaf0a0ae0978229` | `2.13.4.2` | `2.13.4.2-rhlw-00004` | CVE-2026-91776 | — |
| `RHLW-2026-09128b29f89dc8ed` | `2.17.3` | `2.17.3.rhlw-00013` | CVE-2026-83557, CVE-2026-54512, CVE-2026-54515, CVE-2026-19032, CVE-2026-77310, CVE-2026-54514, CVE-2026-59888, CVE-2026-54513 | — |
| `RHLW-2026-804d65df1a73952a` | `2.18.0` | `2.18.0.rhlw-00010` | CVE-2026-19032, CVE-2026-54513, CVE-2026-54514, CVE-2026-54515, CVE-2026-59888, CVE-2026-59889, CVE-2026-83557 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2020-36518 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.13.0, 2.13.2.1)`, `[0, 2.12.6.1)` | `2.12.6.1`, `2.13.2.1` | `advisories/CVE-2020-36518.cve.json`, `advisories/GHSA-57j2-w4cx-62h2.json` |
| CVE-2021-46877 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.10.0, 2.12.6)`, `[2.13.0, 2.13.1)` | `2.12.6`, `2.13.1` | `advisories/CVE-2021-46877.cve.json`, `advisories/GHSA-3x8x-79m2-3w2w.json` |
| CVE-2022-42004 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.4.0-rc1, 2.12.7.1)`, `[2.13.0, 2.13.4)` | `2.12.7.1`, `2.13.4` | `advisories/CVE-2022-42004.cve.json`, `advisories/GHSA-rgv9-q543-rqg4.json` |
| CVE-2026-19032 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.8.0, 2.18.10)`, `[2.19.0, 2.21.6)`, `[2.22.0, 2.22.2)` | `2.18.10`, `2.21.6`, `2.22.2` | `advisories/CVE-2026-19032.cve.json`, `advisories/GHSA-wjgm-6hv5-3cvf.json` |
| CVE-2026-50193 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.10.0, 2.14.0)` | `2.14.0` | `advisories/CVE-2026-50193.cve.json`, `advisories/GHSA-3wrr-7qpf-2prh.json` |
| CVE-2026-54512 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.10.0, 2.18.8)`, `[3.0.0, 3.1.4)`, `[2.19.0, 2.21.4)` | `2.18.8`, `2.21.4`, `3.1.4` | `advisories/CVE-2026-54512.cve.json`, `advisories/GHSA-j3rv-43j4-c7qm.json` |
| CVE-2026-54513 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.10.0, 2.18.8)`, `[2.19.0, 2.21.4)`, `[3.0.0, 3.1.4)` | `2.18.8`, `2.21.4`, `3.1.4` | `advisories/CVE-2026-54513.cve.json`, `advisories/GHSA-rmj7-2vxq-3g9f.json` |
| CVE-2026-54514 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.0.0, 2.18.8)`, `[2.19.0, 2.21.4)` | `2.18.8`, `2.21.4` | `advisories/CVE-2026-54514.cve.json`, `advisories/GHSA-hgj6-7826-r7m5.json` |
| CVE-2026-54515 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[3.1.0, 3.1.4)`, `[2.8.0, 2.18.9)`, `[2.19.0, 2.21.5)`, `[2.22.0, 2.22.1)` | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` | `advisories/CVE-2026-54515.cve.json`, `advisories/GHSA-5jmj-h7xm-6q6v.json` |
| CVE-2026-59888 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.15.0, 2.18.8)`, `[2.19.0, 2.21.4)` | `2.18.8`, `2.21.4` | `advisories/CVE-2026-59888.cve.json`, `advisories/GHSA-3pjw-73gf-8qr5.json` |
| CVE-2026-59889 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.19.0, 2.21.5)`, `[2.0.0-RC1, 2.18.9)`, `[2.22.0, 2.22.1)` | `2.18.9`, `2.21.5`, `2.22.1` | `advisories/CVE-2026-59889.cve.json`, `advisories/GHSA-5gvw-p9qm-jgwh.json` |
| CVE-2026-77310 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.0.0, 2.18.9)`, `[2.19.0, 2.21.5)`, `[2.22.0, 2.22.1)` | `2.18.9`, `2.21.5`, `2.22.1` | `advisories/CVE-2026-77310.cve.json`, `advisories/GHSA-vvgp-rfg2-7rr6.json` |
| CVE-2026-83557 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.11.0, 2.18.10)`, `[2.19.0, 2.21.6)`, `[2.22.0, 2.22.2)` | `2.18.10`, `2.21.6`, `2.22.2` | `advisories/CVE-2026-83557.cve.json`, `advisories/GHSA-gx83-3vf8-gh7j.json` |
| CVE-2026-91776 | `maven/com.fasterxml.jackson.core/jackson-databind` | `[2.0.0, 2.18.11)`, `[2.19.0, 2.21.7)`, `[2.22.0, 2.22.3)` | `2.18.11`, `2.21.7`, `2.22.3` | `advisories/CVE-2026-91776.cve.json`, `advisories/GHSA-wv8q-qhhj-9h54.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2020-36518 | 7.5 high (3.1) | CVE-2020-36518: 7.5 high (3.1)<br>GHSA-57j2-w4cx-62h2: 7.5 high (3.1) |
| CVE-2021-46877 | 7.5 high (3.1) | CVE-2021-46877: 7.5 high (3.1)<br>GHSA-3x8x-79m2-3w2w: 7.5 high (3.1) |
| CVE-2022-42004 | 7.5 high (3.1) | CVE-2022-42004: 7.5 high (3.1)<br>GHSA-rgv9-q543-rqg4: 7.5 high (3.1), 8.2 high (4.0) |
| CVE-2026-19032 | 5.3 medium (3.1) | CVE-2026-19032: 5.3 medium (3.1)<br>GHSA-wjgm-6hv5-3cvf: 5.3 medium (3.1) |
| CVE-2026-50193 | 6.3 medium (4.0) | CVE-2026-50193: 6.3 medium (4.0)<br>GHSA-3wrr-7qpf-2prh: 7.5 high (3.1), 6.3 medium (4.0) |
| CVE-2026-54512 | 8.1 high (3.1) | CVE-2026-54512: 8.1 high (3.1)<br>GHSA-j3rv-43j4-c7qm: 8.1 high (3.1) |
| CVE-2026-54513 | 8.1 high (3.1) | CVE-2026-54513: 8.1 high (3.1), 8.1 high (3.1)<br>GHSA-rmj7-2vxq-3g9f: 8.1 high (3.1) |
| CVE-2026-54514 | 5.3 medium (3.1) | CVE-2026-54514: 5.3 medium (3.1)<br>GHSA-hgj6-7826-r7m5: 5.3 medium (3.1) |
| CVE-2026-54515 | 5.3 medium (3.1) | CVE-2026-54515: 5.3 medium (3.1)<br>GHSA-5jmj-h7xm-6q6v: 5.3 medium (3.1) |
| CVE-2026-59888 | 6.5 medium (3.1) | CVE-2026-59888: 6.5 medium (3.1)<br>GHSA-3pjw-73gf-8qr5: 6.5 medium (3.1) |
| CVE-2026-59889 | 6.5 medium (3.1) | CVE-2026-59889: 6.5 medium (3.1)<br>GHSA-5gvw-p9qm-jgwh: 6.5 medium (3.1) |
| CVE-2026-77310 | 5.3 medium (3.1) | CVE-2026-77310: 5.3 medium (3.1)<br>GHSA-vvgp-rfg2-7rr6: 5.3 medium (3.1) |
| CVE-2026-83557 | 5.6 medium (3.1) | CVE-2026-83557: 5.6 medium (3.1)<br>GHSA-gx83-3vf8-gh7j: 5.6 medium (3.1) |
| CVE-2026-91776 | 7.5 high (3.1) | CVE-2026-91776: 7.5 high (3.1)<br>GHSA-wv8q-qhhj-9h54: 7.5 high (3.1) |

Version ordering for `maven/com.fasterxml.jackson.core/jackson-databind` (Maven): `2.11.2` < `2.11.3` < `2.11.3.rhlw-00004` < `2.13.4` < `2.13.4.rhlw-00027` < `2.13.4.1` < `2.13.4.1-rhlw-00013` < `2.13.4.2` < `2.13.4.2-rhlw-00004` < `2.17.3` < `2.17.3.rhlw-00013` < `2.18.0` < `2.18.0.rhlw-00010`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_2_11_2.cdx.json` | `jackson-databind-2_11_2` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.2` | Below the first base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_2_11_3.cdx.json` | `jackson-databind-2_11_3` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.3` | Base: `2.11.3.rhlw-00004` fixes 3 CVEs; 10 more affected by upstream with no Lightwell fix |
| `sbom_2_13_4.cdx.json` | `jackson-databind-2_13_4` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4` | Base: `2.13.4.rhlw-00027` fixes CVE-2026-54514 only |
| `sbom_2_13_4_1.cdx.json` | `jackson-databind-2_13_4_1` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.1` | Base (four-part version): `2.13.4.1-rhlw-00013` fixes 4 CVEs |
| `sbom_2_13_4_2.cdx.json` | `jackson-databind-2_13_4_2` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.2` | Base: `2.13.4.2-rhlw-00004` fixes CVE-2026-91776 only |
| `sbom_2_13_4_2_rhlw_00004.cdx.json` | `jackson-databind-2_13_4_2_rhlw_00004` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.2-rhlw-00004` | Build: CVE-2026-91776 Applied; 9 other CVEs remain affected upstream, while 4 are fixed or not affected upstream |
| `sbom_2_17_3.cdx.json` | `jackson-databind-2_17_3` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.3` | Base: `2.17.3.rhlw-00013` fixes 8 CVEs |
| `sbom_2_18_0.cdx.json` | `jackson-databind-2_18_0` | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.0` | Base: `2.18.0.rhlw-00010` fixes 7 CVEs |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `2.11.2` | — | `none` | <ul><li>`CVE-2020-36518` `affected` → `lw_fixed: []` + `upstream_fixed: [2.12.6.1, 2.13.2.1]`</li><li>`CVE-2021-46877` `affected` → `lw_fixed: []` + `upstream_fixed: [2.12.6, 2.13.1]`</li><li>`CVE-2022-42004` `affected` → `lw_fixed: []` + `upstream_fixed: [2.12.7.1, 2.13.4]`</li><li>`CVE-2026-19032` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `affected` → `lw_fixed: []` + `upstream_fixed: [2.14.0]`</li><li>`CVE-2026-54512` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.11.3` | `2.11.3` | `2.11.3.rhlw-00004` fixes CVE-2020-36518, CVE-2021-46877, CVE-2022-42004 (`recommended`) | <ul><li>`CVE-2020-36518` `affected` → `lw_fixed: [2.11.3.rhlw-00004]` + `upstream_fixed: [2.12.6.1, 2.13.2.1]`</li><li>`CVE-2021-46877` `affected` → `lw_fixed: [2.11.3.rhlw-00004]` + `upstream_fixed: [2.12.6, 2.13.1]`</li><li>`CVE-2022-42004` `affected` → `lw_fixed: [2.11.3.rhlw-00004]` + `upstream_fixed: [2.12.7.1, 2.13.4]`</li><li>`CVE-2026-19032` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `affected` → `lw_fixed: []` + `upstream_fixed: [2.14.0]`</li><li>`CVE-2026-54512` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.13.4` | `2.13.4` | `2.13.4.rhlw-00027` fixes CVE-2026-54514 (`recommended`) | <ul><li>`CVE-2020-36518` `fixed` (Fixed (upstream))</li><li>`CVE-2021-46877` `fixed` (Fixed (upstream))</li><li>`CVE-2022-42004` `fixed` (Fixed (upstream))</li><li>`CVE-2026-19032` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `affected` → `lw_fixed: []` + `upstream_fixed: [2.14.0]`</li><li>`CVE-2026-54512` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: [2.13.4.rhlw-00027]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.13.4.1` | `2.13.4.1` | `2.13.4.1-rhlw-00013` fixes CVE-2026-50193, CVE-2026-54512, CVE-2026-54513, CVE-2026-54514 (`recommended`) | <ul><li>`CVE-2020-36518` `fixed` (Fixed (upstream))</li><li>`CVE-2021-46877` `fixed` (Fixed (upstream))</li><li>`CVE-2022-42004` `fixed` (Fixed (upstream))</li><li>`CVE-2026-19032` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `affected` → `lw_fixed: [2.13.4.1-rhlw-00013]` + `upstream_fixed: [2.14.0]`</li><li>`CVE-2026-54512` `affected` → `lw_fixed: [2.13.4.1-rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: [2.13.4.1-rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: [2.13.4.1-rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.13.4.2` | `2.13.4.2` | `2.13.4.2-rhlw-00004` fixes CVE-2026-91776 (`recommended`) | <ul><li>`CVE-2020-36518` `fixed` (Fixed (upstream))</li><li>`CVE-2021-46877` `fixed` (Fixed (upstream))</li><li>`CVE-2022-42004` `fixed` (Fixed (upstream))</li><li>`CVE-2026-19032` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `affected` → `lw_fixed: []` + `upstream_fixed: [2.14.0]`</li><li>`CVE-2026-54512` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: [2.13.4.2-rhlw-00004]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.13.4.2-rhlw-00004` | `2.13.4.2` | `none` | <ul><li>`CVE-2020-36518` `fixed` (Fixed (upstream))</li><li>`CVE-2021-46877` `fixed` (Fixed (upstream))</li><li>`CVE-2022-42004` `fixed` (Fixed (upstream))</li><li>`CVE-2026-19032` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `affected` → `lw_fixed: []` + `upstream_fixed: [2.14.0]`</li><li>`CVE-2026-54512` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `fixed` (Not affected (upstream))</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `fixed` (Applied)</li></ul> |
| `2.17.3` | `2.17.3` | `2.17.3.rhlw-00013` fixes CVE-2026-19032, CVE-2026-54512, CVE-2026-54513, CVE-2026-54514, CVE-2026-54515, CVE-2026-59888, CVE-2026-77310, CVE-2026-83557 (`recommended`) | <ul><li>`CVE-2020-36518` `fixed` (Fixed (upstream))</li><li>`CVE-2021-46877` `fixed` (Fixed (upstream))</li><li>`CVE-2022-42004` `fixed` (Fixed (upstream))</li><li>`CVE-2026-19032` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `fixed` (Fixed (upstream))</li><li>`CVE-2026-54512` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-59889` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: [2.17.3.rhlw-00013]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |
| `2.18.0` | `2.18.0` | `2.18.0.rhlw-00010` fixes CVE-2026-19032, CVE-2026-54513, CVE-2026-54514, CVE-2026-54515, CVE-2026-59888, CVE-2026-59889, CVE-2026-83557 (`recommended`) | <ul><li>`CVE-2020-36518` `fixed` (Fixed (upstream))</li><li>`CVE-2021-46877` `fixed` (Fixed (upstream))</li><li>`CVE-2022-42004` `fixed` (Fixed (upstream))</li><li>`CVE-2026-19032` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-50193` `fixed` (Fixed (upstream))</li><li>`CVE-2026-54512` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54513` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-54514` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-54515` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1, 3.1.4]`</li><li>`CVE-2026-59888` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.8, 2.21.4]`</li><li>`CVE-2026-59889` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-77310` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.9, 2.21.5, 2.22.1]`</li><li>`CVE-2026-83557` `affected` → `lw_fixed: [2.18.0.rhlw-00010]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2]`</li><li>`CVE-2026-91776` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3]`</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_2_11_2.cdx.json` | 13 (6 high, 7 medium) |
| `sbom_2_11_3.cdx.json` | 13 (6 high, 7 medium) |
| `sbom_2_13_4.cdx.json` | 10 (3 high, 7 medium) |
| `sbom_2_13_4_1.cdx.json` | 10 (3 high, 7 medium) |
| `sbom_2_13_4_2.cdx.json` | 10 (3 high, 7 medium) |
| `sbom_2_13_4_2_rhlw_00004.cdx.json` | 9 (2 high, 7 medium) |
| `sbom_2_17_3.cdx.json` | 10 (3 high, 7 medium) |
| `sbom_2_18_0.cdx.json` | 10 (3 high, 7 medium) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_2_11_2.cdx.json` | `2.11.2` | 13 (6 high, 7 medium) | 13 |
| `sbom_2_11_3.cdx.json` | `2.11.3` | 13 (6 high, 7 medium) | 13 |
| `sbom_2_13_4.cdx.json` | `2.13.4` | 10 (3 high, 7 medium) | 10 |
| `sbom_2_13_4_1.cdx.json` | `2.13.4.1` | 10 (3 high, 7 medium) | 10 |
| `sbom_2_13_4_2.cdx.json` | `2.13.4.2` | 10 (3 high, 7 medium) | 10 |
| `sbom_2_13_4_2_rhlw_00004.cdx.json` | `2.13.4.2-rhlw-00004` | 9 (2 high, 7 medium) | 9 |
| `sbom_2_17_3.cdx.json` | `2.17.3` | 10 (3 high, 7 medium) | 10 |
| `sbom_2_18_0.cdx.json` | `2.18.0` | 10 (3 high, 7 medium) | 10 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_2_11_2.cdx.json` | 13 (6 high, 7 medium) | CVE-2020-36518 | 7.5 high (3.1, CVE-2020-36518) | GHSA-57j2-w4cx-62h2 | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.12.6.1`, `2.13.2.1` |
|  |  | CVE-2021-46877 | 7.5 high (3.1, CVE-2021-46877) | GHSA-3x8x-79m2-3w2w | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.12.6`, `2.13.1` |
|  |  | CVE-2022-42004 | 8.2 high (4.0, GHSA-rgv9-q543-rqg4) | GHSA-rgv9-q543-rqg4 | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.12.7.1`, `2.13.4` |
|  |  | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | GHSA-3wrr-7qpf-2prh | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.14.0` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | — | 1 | 1 | `2.11.2`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_11_3.cdx.json` | 13 (6 high, 7 medium) | CVE-2020-36518 | 7.5 high (3.1, CVE-2020-36518) | GHSA-57j2-w4cx-62h2 | RHLW-2026-dd1828f1f23f1ae5 | 1 | 1 | `2.11.3`: vendor `2.11.3.rhlw-00004`, upstream `2.12.6.1`, `2.13.2.1` |
|  |  | CVE-2021-46877 | 7.5 high (3.1, CVE-2021-46877) | GHSA-3x8x-79m2-3w2w | RHLW-2026-dd1828f1f23f1ae5 | 1 | 1 | `2.11.3`: vendor `2.11.3.rhlw-00004`, upstream `2.12.6`, `2.13.1` |
|  |  | CVE-2022-42004 | 8.2 high (4.0, GHSA-rgv9-q543-rqg4) | GHSA-rgv9-q543-rqg4 | RHLW-2026-dd1828f1f23f1ae5 | 1 | 1 | `2.11.3`: vendor `2.11.3.rhlw-00004`, upstream `2.12.7.1`, `2.13.4` |
|  |  | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | GHSA-3wrr-7qpf-2prh | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.14.0` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | — | 1 | 1 | `2.11.3`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_13_4.cdx.json` | 10 (3 high, 7 medium) | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | GHSA-3wrr-7qpf-2prh | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.14.0` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | RHLW-2026-f50c19633c98b180 | 1 | 1 | `2.13.4`: vendor `2.13.4.rhlw-00027`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | — | 1 | 1 | `2.13.4`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_13_4_1.cdx.json` | 10 (3 high, 7 medium) | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | — | 1 | 1 | `2.13.4.1`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | GHSA-3wrr-7qpf-2prh | RHLW-2026-bad5ca0773255e9e | 1 | 1 | `2.13.4.1`: vendor `2.13.4.1-rhlw-00013`, upstream `2.14.0` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | RHLW-2026-bad5ca0773255e9e | 1 | 1 | `2.13.4.1`: vendor `2.13.4.1-rhlw-00013`, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | RHLW-2026-bad5ca0773255e9e | 1 | 1 | `2.13.4.1`: vendor `2.13.4.1-rhlw-00013`, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | RHLW-2026-bad5ca0773255e9e | 1 | 1 | `2.13.4.1`: vendor `2.13.4.1-rhlw-00013`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | — | 1 | 1 | `2.13.4.1`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.13.4.1`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.13.4.1`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | — | 1 | 1 | `2.13.4.1`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | — | 1 | 1 | `2.13.4.1`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_13_4_2.cdx.json` | 10 (3 high, 7 medium) | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | GHSA-3wrr-7qpf-2prh | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.14.0` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | — | 1 | 1 | `2.13.4.2`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | RHLW-2026-bcaf0a0ae0978229 | 1 | 1 | `2.13.4.2`: vendor `2.13.4.2-rhlw-00004`, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_13_4_2_rhlw_00004.cdx.json` | 9 (2 high, 7 medium) | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | GHSA-3wrr-7qpf-2prh | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.14.0` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | — | 1 | 1 | `2.13.4.2-rhlw-00004`: vendor —, upstream `2.18.10`, `2.21.6`, `2.22.2` |
| `sbom_2_17_3.cdx.json` | 10 (3 high, 7 medium) | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59888 | 6.5 medium (3.1, CVE-2026-59888) | GHSA-3pjw-73gf-8qr5 | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | — | 1 | 1 | `2.17.3`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | RHLW-2026-09128b29f89dc8ed | 1 | 1 | `2.17.3`: vendor `2.17.3.rhlw-00013`, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | — | 1 | 1 | `2.17.3`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |
| `sbom_2_18_0.cdx.json` | 10 (3 high, 7 medium) | CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032, GHSA-wjgm-6hv5-3cvf | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | GHSA-j3rv-43j4-c7qm | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | GHSA-rmj7-2vxq-3g9f | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.8`, `2.21.4`, `3.1.4` |
|  |  | CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | GHSA-hgj6-7826-r7m5 | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | GHSA-5jmj-h7xm-6q6v | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  |  | CVE-2026-59888 | 6.5 medium (3.1, CVE-2026-59888) | GHSA-3pjw-73gf-8qr5 | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.8`, `2.21.4` |
|  |  | CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | GHSA-5gvw-p9qm-jgwh | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | GHSA-vvgp-rfg2-7rr6 | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.9`, `2.21.5`, `2.22.1` |
|  |  | CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557, GHSA-gx83-3vf8-gh7j | RHLW-2026-804d65df1a73952a | 1 | 1 | `2.18.0`: vendor `2.18.0.rhlw-00010`, upstream `2.18.10`, `2.21.6`, `2.22.2` |
|  |  | CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | GHSA-wv8q-qhhj-9h54 | — | 1 | 1 | `2.18.0`: vendor —, upstream `2.18.11`, `2.21.7`, `2.22.3` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.2` | 13 (6 high, 7 medium) | 13 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.3` | 13 (6 high, 7 medium) | 13 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4` | 10 (3 high, 7 medium) | 10 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.1` | 10 (3 high, 7 medium) | 10 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.2` | 10 (3 high, 7 medium) | 10 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.2-rhlw-00004` | 9 (2 high, 7 medium) | 9 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.3` | 10 (3 high, 7 medium) | 10 |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.0` | 10 (3 high, 7 medium) | 10 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.2` | CVE-2020-36518 | 7.5 high | — | `2.12.6.1`, `2.13.2.1` |
|  | CVE-2021-46877 | 7.5 high | — | `2.12.6`, `2.13.1` |
|  | CVE-2022-42004 | 8.2 high | — | `2.12.7.1`, `2.13.4` |
|  | CVE-2026-19032 | 5.3 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-50193 | 6.3 medium | — | `2.14.0` |
|  | CVE-2026-54512 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | — | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.11.3` | CVE-2020-36518 | 7.5 high | `2.11.3.rhlw-00004` | `2.12.6.1`, `2.13.2.1` |
|  | CVE-2021-46877 | 7.5 high | `2.11.3.rhlw-00004` | `2.12.6`, `2.13.1` |
|  | CVE-2022-42004 | 8.2 high | `2.11.3.rhlw-00004` | `2.12.7.1`, `2.13.4` |
|  | CVE-2026-19032 | 5.3 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-50193 | 6.3 medium | — | `2.14.0` |
|  | CVE-2026-54512 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | — | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4` | CVE-2026-19032 | 5.3 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-50193 | 6.3 medium | — | `2.14.0` |
|  | CVE-2026-54512 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | `2.13.4.rhlw-00027` | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.1` | CVE-2026-19032 | 5.3 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-50193 | 6.3 medium | `2.13.4.1-rhlw-00013` | `2.14.0` |
|  | CVE-2026-54512 | 8.1 high | `2.13.4.1-rhlw-00013` | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | `2.13.4.1-rhlw-00013` | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | `2.13.4.1-rhlw-00013` | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.2` | CVE-2026-19032 | 5.3 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-50193 | 6.3 medium | — | `2.14.0` |
|  | CVE-2026-54512 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | — | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | `2.13.4.2-rhlw-00004` | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.4.2-rhlw-00004` | CVE-2026-19032 | 5.3 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-50193 | 6.3 medium | — | `2.14.0` |
|  | CVE-2026-54512 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | — | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | — | `2.18.10`, `2.21.6`, `2.22.2` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.3` | CVE-2026-19032 | 5.3 medium | `2.17.3.rhlw-00013` | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-54512 | 8.1 high | `2.17.3.rhlw-00013` | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | `2.17.3.rhlw-00013` | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | `2.17.3.rhlw-00013` | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | `2.17.3.rhlw-00013` | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59888 | 6.5 medium | `2.17.3.rhlw-00013` | `2.18.8`, `2.21.4` |
|  | CVE-2026-59889 | 6.5 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | `2.17.3.rhlw-00013` | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | `2.17.3.rhlw-00013` | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.0` | CVE-2026-19032 | 5.3 medium | `2.18.0.rhlw-00010` | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-54512 | 8.1 high | — | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54513 | 8.1 high | `2.18.0.rhlw-00010` | `2.18.8`, `2.21.4`, `3.1.4` |
|  | CVE-2026-54514 | 5.3 medium | `2.18.0.rhlw-00010` | `2.18.8`, `2.21.4` |
|  | CVE-2026-54515 | 5.3 medium | `2.18.0.rhlw-00010` | `2.18.9`, `2.21.5`, `2.22.1`, `3.1.4` |
|  | CVE-2026-59888 | 6.5 medium | `2.18.0.rhlw-00010` | `2.18.8`, `2.21.4` |
|  | CVE-2026-59889 | 6.5 medium | `2.18.0.rhlw-00010` | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-77310 | 5.3 medium | — | `2.18.9`, `2.21.5`, `2.22.1` |
|  | CVE-2026-83557 | 5.6 medium | `2.18.0.rhlw-00010` | `2.18.10`, `2.21.6`, `2.22.2` |
|  | CVE-2026-91776 | 7.5 high | — | `2.18.11`, `2.21.7`, `2.22.3` |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2020-36518 | 7.5 high (3.1, CVE-2020-36518) | CVE-2020-36518 (CVE record), GHSA-57j2-w4cx-62h2 (OSV) | RHLW-2026-dd1828f1f23f1ae5 | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected |
| CVE-2021-46877 | 7.5 high (3.1, CVE-2021-46877) | CVE-2021-46877 (CVE record), GHSA-3x8x-79m2-3w2w (OSV) | RHLW-2026-dd1828f1f23f1ae5 | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected |
| CVE-2022-42004 | 8.2 high (4.0, GHSA-rgv9-q543-rqg4) | CVE-2022-42004 (CVE record), GHSA-rgv9-q543-rqg4 (OSV) | RHLW-2026-dd1828f1f23f1ae5 | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected |
| CVE-2026-19032 | 5.3 medium (3.1, CVE-2026-19032) | CVE-2026-19032 (CVE record), GHSA-wjgm-6hv5-3cvf (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-804d65df1a73952a | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-50193 | 6.3 medium (4.0, CVE-2026-50193) | CVE-2026-50193 (CVE record), GHSA-3wrr-7qpf-2prh (OSV) | RHLW-2026-bad5ca0773255e9e | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected |
| CVE-2026-54512 | 8.1 high (3.1, CVE-2026-54512) | CVE-2026-54512 (CVE record), GHSA-j3rv-43j4-c7qm (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-bad5ca0773255e9e | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-54513 | 8.1 high (3.1, CVE-2026-54513) | CVE-2026-54513 (CVE record), GHSA-rmj7-2vxq-3g9f (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-804d65df1a73952a, RHLW-2026-bad5ca0773255e9e | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-54514 | 5.3 medium (3.1, CVE-2026-54514) | CVE-2026-54514 (CVE record), GHSA-hgj6-7826-r7m5 (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-804d65df1a73952a, RHLW-2026-bad5ca0773255e9e, RHLW-2026-f50c19633c98b180 | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-54515 | 5.3 medium (3.1, CVE-2026-54515) | CVE-2026-54515 (CVE record), GHSA-5jmj-h7xm-6q6v (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-804d65df1a73952a | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-59888 | 6.5 medium (3.1, CVE-2026-59888) | CVE-2026-59888 (CVE record), GHSA-3pjw-73gf-8qr5 (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-804d65df1a73952a | `sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-59889 | 6.5 medium (3.1, CVE-2026-59889) | CVE-2026-59889 (CVE record), GHSA-5gvw-p9qm-jgwh (OSV) | RHLW-2026-804d65df1a73952a | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-77310 | 5.3 medium (3.1, CVE-2026-77310) | CVE-2026-77310 (CVE record), GHSA-vvgp-rfg2-7rr6 (OSV) | RHLW-2026-09128b29f89dc8ed | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-83557 | 5.6 medium (3.1, CVE-2026-83557) | CVE-2026-83557 (CVE record), GHSA-gx83-3vf8-gh7j (OSV) | RHLW-2026-09128b29f89dc8ed, RHLW-2026-804d65df1a73952a | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` affected<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |
| CVE-2026-91776 | 7.5 high (3.1, CVE-2026-91776) | CVE-2026-91776 (CVE record), GHSA-wv8q-qhhj-9h54 (OSV) | RHLW-2026-bcaf0a0ae0978229 | `sbom_2_11_2.cdx.json` affected<br>`sbom_2_11_3.cdx.json` affected<br>`sbom_2_13_4.cdx.json` affected<br>`sbom_2_13_4_1.cdx.json` affected<br>`sbom_2_13_4_2.cdx.json` affected<br>`sbom_2_13_4_2_rhlw_00004.cdx.json` fixed<br>`sbom_2_17_3.cdx.json` affected<br>`sbom_2_18_0.cdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **6** SBOMs with recommendations, **6** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_2_11_2.cdx.json` | 0 | 0 |
| `sbom_2_11_3.cdx.json` | 1 | 3 |
| `sbom_2_13_4.cdx.json` | 1 | 1 |
| `sbom_2_13_4_1.cdx.json` | 1 | 4 |
| `sbom_2_13_4_2.cdx.json` | 1 | 1 |
| `sbom_2_13_4_2_rhlw_00004.cdx.json` | 0 | 0 |
| `sbom_2_17_3.cdx.json` | 1 | 8 |
| `sbom_2_18_0.cdx.json` | 1 | 7 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `2.11.3` | `2.11.3.rhlw-00004` | `RHLW-2026-dd1828f1f23f1ae5` | CVE-2020-36518, CVE-2021-46877, CVE-2022-42004 | `sbom_2_11_3.cdx.json` |
| `2.13.4` | `2.13.4.rhlw-00027` | `RHLW-2026-f50c19633c98b180` | CVE-2026-54514 | `sbom_2_13_4.cdx.json` |
| `2.13.4.1` | `2.13.4.1-rhlw-00013` | `RHLW-2026-bad5ca0773255e9e` | CVE-2026-50193, CVE-2026-54512, CVE-2026-54513, CVE-2026-54514 | `sbom_2_13_4_1.cdx.json` |
| `2.13.4.2` | `2.13.4.2-rhlw-00004` | `RHLW-2026-bcaf0a0ae0978229` | CVE-2026-91776 | `sbom_2_13_4_2.cdx.json` |
| `2.17.3` | `2.17.3.rhlw-00013` | `RHLW-2026-09128b29f89dc8ed` | CVE-2026-19032, CVE-2026-54512, CVE-2026-54513, CVE-2026-54514, CVE-2026-54515, CVE-2026-59888, CVE-2026-77310, CVE-2026-83557 | `sbom_2_17_3.cdx.json` |
| `2.18.0` | `2.18.0.rhlw-00010` | `RHLW-2026-804d65df1a73952a` | CVE-2026-19032, CVE-2026-54513, CVE-2026-54514, CVE-2026-54515, CVE-2026-59888, CVE-2026-59889, CVE-2026-83557 | `sbom_2_18_0.cdx.json` |

## Cases

- **C-1 — One build per base:** `2.13.4`, `2.13.4.1` and `2.13.4.2` are three different bases with three different builds. Each is offered only its own build, matched by string, never a neighbour's.
- **C-2 — Partial coverage:** on every base, upstream-affected CVEs its Lightwell advisory does not name keep `lw_fixed: []` and remain in `unremediated_cves`, for example CVE-2026-59889 on `2.17.3` and CVE-2026-54512 on `2.18.0`.
- **C-3 — Applied build keeps upstream CVEs:** `2.13.4.2-rhlw-00004` → CVE-2026-91776 `fixed` (Applied); the other 9 upstream-affected CVEs stay `affected`.
- **C-4 — Upstream not affected:** CVE-2026-59888 does not reach `2.11.x` / `2.13.x` upstream, so it is `fixed` (Not affected (upstream)) there even though `2.17.3` / `2.18.0` advisories name it.

## Notes and open questions

- The upstream records also cover `tools.jackson.core:jackson-databind` 3.x. Only the `com.fasterxml.jackson.core` ranges apply to these SBOMs, but 3.x fix versions such as `3.1.4` appear in `upstream_fixed` where the GHSA lists them for the same CVE.
- `verify_fix_versions.py` in this folder is a standalone helper; it is not an SBOM or advisory and is not read by the pipeline.

## References
- LW advisories: `advisories/RHLW-2026-09128b29f89dc8ed.json`, `advisories/RHLW-2026-804d65df1a73952a.json`, `advisories/RHLW-2026-bad5ca0773255e9e.json`, `advisories/RHLW-2026-bcaf0a0ae0978229.json`, `advisories/RHLW-2026-dd1828f1f23f1ae5.json`, `advisories/RHLW-2026-f50c19633c98b180.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2020-36518.cve.json`, `advisories/CVE-2021-46877.cve.json`, `advisories/CVE-2022-42004.cve.json`, `advisories/CVE-2026-19032.cve.json`, `advisories/CVE-2026-50193.cve.json`, `advisories/CVE-2026-54512.cve.json`, `advisories/CVE-2026-54513.cve.json`, `advisories/CVE-2026-54514.cve.json`, `advisories/CVE-2026-54515.cve.json`, `advisories/CVE-2026-59888.cve.json`, `advisories/CVE-2026-59889.cve.json`, `advisories/CVE-2026-77310.cve.json`, `advisories/CVE-2026-83557.cve.json`, `advisories/CVE-2026-91776.cve.json`, `advisories/GHSA-3pjw-73gf-8qr5.json`, `advisories/GHSA-3wrr-7qpf-2prh.json`, `advisories/GHSA-3x8x-79m2-3w2w.json`, `advisories/GHSA-57j2-w4cx-62h2.json`, `advisories/GHSA-5gvw-p9qm-jgwh.json`, `advisories/GHSA-5jmj-h7xm-6q6v.json`, `advisories/GHSA-gx83-3vf8-gh7j.json`, `advisories/GHSA-hgj6-7826-r7m5.json`, `advisories/GHSA-j3rv-43j4-c7qm.json`, `advisories/GHSA-rgv9-q543-rqg4.json`, `advisories/GHSA-rmj7-2vxq-3g9f.json`, `advisories/GHSA-vvgp-rfg2-7rr6.json`, `advisories/GHSA-wjgm-6hv5-3cvf.json`, `advisories/GHSA-wv8q-qhhj-9h54.json`
- SBOMs: `sbom_2_11_2.cdx.json`, `sbom_2_11_3.cdx.json`, `sbom_2_13_4.cdx.json`, `sbom_2_13_4_1.cdx.json`, `sbom_2_13_4_2.cdx.json`, `sbom_2_13_4_2_rhlw_00004.cdx.json`, `sbom_2_17_3.cdx.json`, `sbom_2_18_0.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
