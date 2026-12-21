# lightwell_rh_csaf_agree_debezium_3_6 — negative: Lightwell says nothing about a Red Hat rebuild (real product SBOM)

A real Red Hat product SBOM (`rhint-debezium-3.6`, *Red Hat build of Debezium 3.6*, unchanged) ships Red Hat's rebuilds `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001` (jar and pom) and `@3.5.9.redhat-00001`. Two Lightwell advisories exist for the same Maven artifact on base `3.5.8`, and their `[0, 3.5.8.rhlw-0000N)` ranges contain `3.5.3.redhat-00001` by version. This is a **negative test**: Lightwell must share nothing about a Red Hat package. A `.redhat-N` version is never a Lightwell base or build, and Lightwell ranges never make anything affected. Status and fixes come only from upstream and Red Hat CSAF, which agree that `3.5.3.redhat-00001` is affected.

## Rules applied

Expected results follow the decisions export of 2026-12-14 (`tools/lightwell-decisions.json`), computed by `tools/lightwell-core.js` with `policy: "remediation-only"` and hand-checked:

- **Lightwell never marks a package affected.** RHLW advisories only offer remediations. Affected / not affected comes from upstream records and Red Hat CSAF, matched the way Trustify's loaders do: OSV/GHSA by purl; a CVE record by `packageURL`, or by a Maven `collectionURL` with a `group:artifact` `packageName`. A CVE record that names only a product affects no package.
- **Lightwell matches on the base only:** an installed version is on a base when it equals the advisory's `backport_base_version` string, or when it is a build an advisory publishes for that base (mapped back to its base, never matched by range). Every other version, including `X.redhat-N` rebuilds, gets nothing from Lightwell.
- **What an installed build carries:** if a live advisory publishes it as `remediated_version`, the CVEs of every live advisory on its base whose build is at or below it, ordered by rhlw number; those CVEs are `fixed` (Applied). A build number no live advisory publishes (withdrawn or skipped) carries nothing and is treated as a plain version.
- **What is offered:** for each affected CVE, every active build on the same base (and flavour) above the installed version that carries it (`lw_fixed`, lowest first). Any one of them resolves the finding, so a package with several fixing builds still counts as one package with a remediation. This applies to the base and to an installed build alike: an installed build is offered the higher builds for the CVEs it does not carry.
- **Remediation report:** each CVE sits under the lowest build that fixes it (the first `lw_fixed` entry), so the report lists each such build with the CVEs it is the lowest fix for.
- **Withdrawn advisories remain visible** under Related Advisories for the CVEs they explicitly name, just like withdrawn GHSA records. They establish no base or build and provide no fix credit or recommendation.
- **One severity per CVE in every view:** across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it; a CVE with no score anywhere is `unknown`. Scores are computed from the vectors in the upstream OSV/GHSA `severity`, CVE record `metrics` and CSAF `scores` using `cvss-rs` (CVSS 4.0 includes Exploit Maturity per [TC-5626](https://github.com/guacsec/trustify/pull/2569); excluding CSAF `cvss_v4`). Lightwell never supplies a severity.

## Data

Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`); Red Hat CSAF VEX `rhsa-cve-*.json` and the SBOM as listed in `SOURCES.json`.

Lightwell advisories (remediation only):

| Advisory | base | remediated_version | CVEs | withdrawn |
|---|---|---|---|---|
| `RHLW-2026-7e41b237dd570c9f` | `3.5.8` | `3.5.8.rhlw-00003` | CVE-2026-55856, CVE-2026-55857, CVE-2026-55858 | — |
| `RHLW-2026-960f6729dc0b7204` | `3.5.8` | `3.5.8.rhlw-00005` | CVE-2026-55856, CVE-2026-55857, CVE-2026-55858 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2026-55856 | `maven/org.mariadb.jdbc/mariadb-java-client` | `[0, 2.7.14)`, `[3.0.0, 3.3.5)`, `[3.4.0, 3.4.3)`, `[3.5.0, 3.5.9)` | `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` | `advisories/CVE-2026-55856.cve.json`, `advisories/GHSA-g9jj-cgmh-9f38.json`, `advisories/rhsa-cve-2026-55856.json` |
| CVE-2026-55857 | `maven/org.mariadb.jdbc/mariadb-java-client` | `[0, 2.7.14)`, `[3.0.0, 3.3.5)`, `[3.4.0, 3.4.3)`, `[3.5.0, 3.5.9)` | `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` | `advisories/CVE-2026-55857.cve.json`, `advisories/GHSA-qxvw-fvwx-5cp7.json`, `advisories/rhsa-cve-2026-55857.json` |
| CVE-2026-55858 | `maven/org.mariadb.jdbc/mariadb-java-client` | `[0, 2.7.14)`, `[3.0.0, 3.3.5)`, `[3.4.0, 3.4.3)`, `[3.5.0, 3.5.9)` | `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` | `advisories/CVE-2026-55858.cve.json`, `advisories/GHSA-xvr9-35cr-46v9.json`, `advisories/rhsa-cve-2026-55858.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-55856 | 5.9 medium (3.1) | CVE-2026-55856: 5.9 medium (3.1), 5.9 medium (3.1)<br>GHSA-g9jj-cgmh-9f38: 5.9 medium (3.1) |
| CVE-2026-55857 | 5.9 medium (3.1) | CVE-2026-55857: 5.9 medium (3.1), 5.9 medium (3.1)<br>GHSA-qxvw-fvwx-5cp7: 5.9 medium (3.1) |
| CVE-2026-55858 | 5.9 medium (3.1) | CVE-2026-55858: 5.9 medium (3.1), 5.9 medium (3.1)<br>GHSA-xvr9-35cr-46v9: 5.9 medium (3.1) |

Version ordering for `maven/org.mariadb.jdbc/mariadb-java-client` (Maven): `3.5.3.redhat-00001` < `3.5.8` < `3.5.8.rhlw-00003` < `3.5.8.rhlw-00005` < `3.5.9.redhat-00001`.

All files are real and unmodified; `SOURCES.json` lists their URLs and SHA-256 (retrieved 2026-12-11). The SBOM's product CPE `cpe:/a:redhat:debezium:3.6` reaches the CSAF product `cpe:/a:redhat:debezium:3` through Trustify's major-version generalisation, so the `known_affected` statements apply. The CSAF `fixed` statement for `3.5.9.redhat-00001` is scoped to Red Hat build of Quarkus (`cpe:/a:redhat:quarkus:3.27::el8`) and does not reach this SBOM.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `rhint-debezium-3.6.spdx.json` | `SPDXRef-8ac66ccc12d2….3.redhat-00001-type-jar` | `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001` | Red Hat rebuild (jar) inside the Lightwell ranges by version: no Lightwell build, no Lightwell row; affected by upstream + CSAF |
| `rhint-debezium-3.6.spdx.json` | `SPDXRef-b4c890a47f24….3.redhat-00001-type-pom` | `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001` | Same purl as a pom: same expectations |
| `rhint-debezium-3.6.spdx.json` | `SPDXRef-b810703c059e….9.redhat-00001-type-jar` | `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001` | Red Hat rebuild past the upstream fix `3.5.9`: fixed upstream, nothing from Lightwell |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `3.5.3.redhat-00001` (rhint-debezium-3.6.spdx.json) | — | `none` | <ul><li>`CVE-2026-55856` `affected` → `lw_fixed: []` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]`</li><li>`CVE-2026-55857` `affected` → `lw_fixed: []` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]`</li><li>`CVE-2026-55858` `affected` → `lw_fixed: []` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]`</li></ul> |
| `3.5.3.redhat-00001` (rhint-debezium-3.6.spdx.json) | — | `none` | <ul><li>`CVE-2026-55856` `affected` → `lw_fixed: []` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]`</li><li>`CVE-2026-55857` `affected` → `lw_fixed: []` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]`</li><li>`CVE-2026-55858` `affected` → `lw_fixed: []` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]`</li></ul> |
| `3.5.9.redhat-00001` | — | `none` | <ul><li>`CVE-2026-55856` `fixed` (Fixed (upstream))</li><li>`CVE-2026-55857` `fixed` (Fixed (upstream))</li><li>`CVE-2026-55858` `fixed` (Fixed (upstream))</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `rhint-debezium-3.6.spdx.json` | 3 (3 medium) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `rhint-debezium-3.6.spdx.json` | `3.5.3.redhat-00001` | 3 (3 medium) | 3 |
| `rhint-debezium-3.6.spdx.json` | `3.5.3.redhat-00001` | 3 (3 medium) | 3 |
| `rhint-debezium-3.6.spdx.json` | `3.5.9.redhat-00001` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `rhint-debezium-3.6.spdx.json` | 3 (3 medium) | CVE-2026-55856 | 5.9 medium (3.1, CVE-2026-55856) | CVE-2026-55856, GHSA-g9jj-cgmh-9f38 | — | 2 | 2 | `3.5.3.redhat-00001`: vendor —, upstream `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9`<br>`3.5.3.redhat-00001`: vendor —, upstream `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` |
|  |  | CVE-2026-55857 | 5.9 medium (3.1, CVE-2026-55857) | CVE-2026-55857, GHSA-qxvw-fvwx-5cp7 | — | 2 | 2 | `3.5.3.redhat-00001`: vendor —, upstream `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9`<br>`3.5.3.redhat-00001`: vendor —, upstream `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` |
|  |  | CVE-2026-55858 | 5.9 medium (3.1, CVE-2026-55858) | CVE-2026-55858, GHSA-xvr9-35cr-46v9 | — | 2 | 2 | `3.5.3.redhat-00001`: vendor —, upstream `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9`<br>`3.5.3.redhat-00001`: vendor —, upstream `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001` | 3 (3 medium) | 3 |
| `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001` | CVE-2026-55856 | 5.9 medium | — | `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` |
|  | CVE-2026-55857 | 5.9 medium | — | `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` |
|  | CVE-2026-55858 | 5.9 medium | — | `2.7.14`, `3.3.5`, `3.4.3`, `3.5.9` |
| `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-55856 | 5.9 medium (3.1, CVE-2026-55856) | CVE-2026-55856 (Red Hat CSAF), CVE-2026-55856 (CVE record), GHSA-g9jj-cgmh-9f38 (OSV) | RHLW-2026-7e41b237dd570c9f, RHLW-2026-960f6729dc0b7204 | `rhint-debezium-3.6.spdx.json` affected |
| CVE-2026-55857 | 5.9 medium (3.1, CVE-2026-55857) | CVE-2026-55857 (Red Hat CSAF), CVE-2026-55857 (CVE record), GHSA-qxvw-fvwx-5cp7 (OSV) | RHLW-2026-7e41b237dd570c9f, RHLW-2026-960f6729dc0b7204 | `rhint-debezium-3.6.spdx.json` affected |
| CVE-2026-55858 | 5.9 medium (3.1, CVE-2026-55858) | CVE-2026-55858 (Red Hat CSAF), CVE-2026-55858 (CVE record), GHSA-xvr9-35cr-46v9 (OSV) | RHLW-2026-7e41b237dd570c9f, RHLW-2026-960f6729dc0b7204 | `rhint-debezium-3.6.spdx.json` affected |

### Remediation report (all SBOMs selected)

Impact summary: **0** SBOMs with recommendations, **0** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `rhint-debezium-3.6.spdx.json` | 0 | 0 |

No package rows.

## Cases

- **C-1 — Nothing from Lightwell:** for `3.5.3.redhat-00001`, `lw_fixed` is empty for all three CVEs, the remediation report is `none`, `/purl/recommend` returns nothing, and no Lightwell advisory appears as a source or remediation on this SBOM's or its packages' pages. `3.5.8.rhlw-00003` / `3.5.8.rhlw-00005` must never be suggested.
- **C-2 — Ranges do not make it affected:** the component is affected only because the upstream GHSA ranges (`[3.5.0, 3.5.9)`) and the applicable Red Hat CSAF `known_affected` statements say so. The Vulnerabilities tab lists them as Sources (2 per row; see the notes).
- **C-3 — Upstream fix only:** `upstream_fixed` is `[2.7.14, 3.3.5, 3.4.3, 3.5.9]`; Remediations count 1 per CVE through these upstream fixes, never through Lightwell.
- **C-4 — Fixed rebuild:** `3.5.9.redhat-00001` is past the upstream fix, so all three CVEs are `fixed` (Fixed (upstream)) and the component counts 0.

## Notes and open questions

- The scenario name still says *csaf_agree*: Red Hat CSAF agrees with upstream. Lightwell is deliberately silent.
- The jar and the pom are two SBOM components with the same purl apart from `type`, so pages keyed by purl (Package list, package details, recommend) show one entry.
- Each vulnerability row has **2 Sources**: the GHSA and the applicable Red Hat CSAF. The CSAF documents use the CVE id as their tracking id (`CVE-2026-55856` …), so the Source with that identifier is the CSAF, not the CVE record. The vendored CVE records name only a product and lack the package identifiers required by the matching rule; they supply CVSS scores and appear separately from the CSAF in global Related Advisories, but do not establish this package's affected status.
- The two RHLW advisories still appear under *Related Advisories (Lightwell remediation)* on the vulnerability details page, because that page is per CVE, not per package. No page that is about this SBOM or its packages cites them.

## References
- LW advisories: `advisories/RHLW-2026-7e41b237dd570c9f.json`, `advisories/RHLW-2026-960f6729dc0b7204.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-55856.cve.json`, `advisories/CVE-2026-55857.cve.json`, `advisories/CVE-2026-55858.cve.json`, `advisories/GHSA-g9jj-cgmh-9f38.json`, `advisories/GHSA-qxvw-fvwx-5cp7.json`, `advisories/GHSA-xvr9-35cr-46v9.json`, `advisories/rhsa-cve-2026-55856.json`, `advisories/rhsa-cve-2026-55857.json`, `advisories/rhsa-cve-2026-55858.json`
- SBOMs: `rhint-debezium-3.6.spdx.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10); upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`); Red Hat CSAF VEX `rhsa-cve-*.json` and the SBOM as listed in `SOURCES.json`
