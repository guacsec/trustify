# lightwell_withdrawn_logback — withdrawn advisory replaced by a newer build on the same base; no upstream statement for the package

Two `ch.qos.logback:logback-classic` Lightwell advisories share base `1.5.16`. `RHLW-2026-96d3ee80fb77c7d0` (`1.5.16.rhlw-00002`, CVE-2026-10532) is **withdrawn**; `RHLW-2026-4f8afe0cda7c5f03` (`1.5.16.rhlw-00003`, CVE-2026-104721 and CVE-2026-19880) is live. No upstream record states `logback-classic` affected: the CVE records for CVE-2026-104721 / CVE-2026-19880 name only `product: "Logback-classic"` (no `packageURL`, no Maven `collectionURL` + `packageName`), which Trustify cannot turn into a package, and osv.dev has no GHSA for `logback-classic`. Lightwell is remediation-only, so **no version is affected** and every SBOM counts 0. What Lightwell still contributes: `1.5.16.rhlw-00003` carries its two CVEs (Applied), and the withdrawn advisory remains a reference only.

> [!IMPORTANT]
> **Trustify today correlates `logback-classic` to these CVEs through the Lightwell advisories. It must not: the package should not be correlated at all.**
>
> **Expected (this fixture, agreed 2026-12-15):** CVE-2026-104721 and CVE-2026-19880 are Not affected on `1.5.15`, `1.5.16`, `1.5.16.rhlw-00002` and `1.5.17`, and CVE-2026-10532 is absent. Every SBOM shows 0 vulnerabilities. Only `1.5.16.rhlw-00003` shows the two CVEs, as Applied.
>
> **Why:** nothing upstream ties these CVEs to a package. The CVE records name only `product: "Logback-classic"` / `modules: ["logback-classic"]` (no `packageURL`, no `collectionURL` + `packageName`, no CPE), and the only GHSAs (`GHSA-9mh8-hq67-v26g`, `GHSA-5f86-rhcp-cxm6`) are GitHub *unreviewed* advisories with no package.
>
> **Trustify today (checked on a local instance):** the OSV loader reads `RHLW-2026-4f8afe0cda7c5f03` like any OSV record. Its range `[0, 1.5.16.rhlw-00003)` on `pkg:maven/ch.qos.logback/logback-classic` marks `1.5.15`, `1.5.16` and `1.5.16.rhlw-00002` **affected**, linked to the CVEs through `upstream`. The **withdrawn** `RHLW-2026-96d3ee80fb77c7d0` still marks `1.5.16` affected by CVE-2026-10532.
>
> **Fix needed in Trustify:** RHLW advisories must not create affected statuses or correlations (remediation only), and withdrawn RHLW advisories must be excluded from remediation. Until then this scenario fails against live Trustify on the SBOM list, Vulnerabilities tab, Package list and package details. See `lightwell_CLARIFICATION.md` §10.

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
| `RHLW-2026-96d3ee80fb77c7d0` | `1.5.16` | `1.5.16.rhlw-00002` | CVE-2026-10532 | **2026-11-25** (reference only) |
| `RHLW-2026-4f8afe0cda7c5f03` | `1.5.16` | `1.5.16.rhlw-00003` | CVE-2026-104721, CVE-2026-19880 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2026-104721 | — | — | — | `advisories/CVE-2026-104721.cve.json` |
| CVE-2026-10532 | — | — | — | `advisories/CVE-2026-10532.cve.json`, `advisories/GHSA-jhq6-gfmj-v8fx.json` |
| CVE-2026-19880 | — | — | — | `advisories/CVE-2026-19880.cve.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-104721 | 6.3 medium (4.0) | CVE-2026-104721: 6.3 medium (4.0) |
| CVE-2026-10532 | 2.9 low (4.0) | CVE-2026-10532: 2.9 low (4.0)<br>GHSA-jhq6-gfmj-v8fx: 2.9 low (4.0) |
| CVE-2026-19880 | 6.3 medium (4.0) | CVE-2026-19880: 6.3 medium (4.0) |

Version ordering for `maven/ch.qos.logback/logback-classic` (Maven): `1.5.15` < `1.5.16` < `1.5.16.rhlw-00002` < `1.5.16.rhlw-00003` < `1.5.17`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_1_5_15.cdx.json` | `logback-classic-1_5_15` | `pkg:maven/ch.qos.logback/logback-classic@1.5.15` | No upstream statement: not affected, nothing to remediate |
| `sbom_1_5_16.cdx.json` | `logback-classic-1_5_16` | `pkg:maven/ch.qos.logback/logback-classic@1.5.16` | Base, but nothing is affected: report `none`, no Lightwell build offered |
| `sbom_1_5_16_rhlw_00002.cdx.json` | `logback-classic-1_5_16_rhlw_00002` | `pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00002` | Build of the withdrawn advisory: no credit, never offered as a fix; not affected (no upstream statement) |
| `sbom_1_5_16_rhlw_00003.cdx.json` | `logback-classic-1_5_16_rhlw_00003` | `pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00003` | Live build: CVE-2026-104721 and CVE-2026-19880 Applied; report `none` |
| `sbom_1_5_17.cdx.json` | `logback-classic-1_5_17` | `pkg:maven/ch.qos.logback/logback-classic@1.5.17` | No upstream statement: not affected |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `1.5.15` | — | `none` | <ul><li>`CVE-2026-104721` `fixed` (Not affected)</li><li>`CVE-2026-19880` `fixed` (Not affected)</li></ul> absent: CVE-2026-10532 |
| `1.5.16` | `1.5.16` | `none` | <ul><li>`CVE-2026-104721` `fixed` (Not affected)</li><li>`CVE-2026-19880` `fixed` (Not affected)</li></ul> absent: CVE-2026-10532 |
| `1.5.16.rhlw-00002` | — | `none` | <ul><li>`CVE-2026-104721` `fixed` (Not affected)</li><li>`CVE-2026-19880` `fixed` (Not affected)</li></ul> absent: CVE-2026-10532 |
| `1.5.16.rhlw-00003` | `1.5.16` | `none` | <ul><li>`CVE-2026-104721` `fixed` (Applied)</li><li>`CVE-2026-19880` `fixed` (Applied)</li></ul> absent: CVE-2026-10532 |
| `1.5.17` | — | `none` | <ul><li>`CVE-2026-104721` `fixed` (Not affected)</li><li>`CVE-2026-19880` `fixed` (Not affected)</li></ul> absent: CVE-2026-10532 |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_1_5_15.cdx.json` | 0 (0) |
| `sbom_1_5_16.cdx.json` | 0 (0) |
| `sbom_1_5_16_rhlw_00002.cdx.json` | 0 (0) |
| `sbom_1_5_16_rhlw_00003.cdx.json` | 0 (0) |
| `sbom_1_5_17.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_1_5_15.cdx.json` | `1.5.15` | 0 (0) | 0 |
| `sbom_1_5_16.cdx.json` | `1.5.16` | 0 (0) | 0 |
| `sbom_1_5_16_rhlw_00002.cdx.json` | `1.5.16.rhlw-00002` | 0 (0) | 0 |
| `sbom_1_5_16_rhlw_00003.cdx.json` | `1.5.16.rhlw-00003` | 0 (0) | 0 |
| `sbom_1_5_17.cdx.json` | `1.5.17` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_1_5_15.cdx.json` | 0 | — | | | | | | |
| `sbom_1_5_16.cdx.json` | 0 | — | | | | | | |
| `sbom_1_5_16_rhlw_00002.cdx.json` | 0 | — | | | | | | |
| `sbom_1_5_16_rhlw_00003.cdx.json` | 0 | — | | | | | | |
| `sbom_1_5_17.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:maven/ch.qos.logback/logback-classic@1.5.15` | 0 (0) | 0 |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.16` | 0 (0) | 0 |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00002` | 0 (0) | 0 |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00003` | 0 (0) | 0 |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.17` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:maven/ch.qos.logback/logback-classic@1.5.15` | none affected | | | |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.16` | none affected | | | |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00002` | none affected | | | |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00003` | none affected | | | |
| `pkg:maven/ch.qos.logback/logback-classic@1.5.17` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-104721 | 6.3 medium (4.0, CVE-2026-104721) | CVE-2026-104721 (CVE record) | RHLW-2026-4f8afe0cda7c5f03 | `sbom_1_5_16_rhlw_00003.cdx.json` fixed |
| CVE-2026-10532 | 2.9 low (4.0, CVE-2026-10532) | CVE-2026-10532 (CVE record), GHSA-jhq6-gfmj-v8fx (OSV) | RHLW-2026-96d3ee80fb77c7d0 (withdrawn) | — |
| CVE-2026-19880 | 6.3 medium (4.0, CVE-2026-19880) | CVE-2026-19880 (CVE record) | RHLW-2026-4f8afe0cda7c5f03 | `sbom_1_5_16_rhlw_00003.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **0** SBOMs with recommendations, **0** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_1_5_15.cdx.json` | 0 | 0 |
| `sbom_1_5_16.cdx.json` | 0 | 0 |
| `sbom_1_5_16_rhlw_00002.cdx.json` | 0 | 0 |
| `sbom_1_5_16_rhlw_00003.cdx.json` | 0 | 0 |
| `sbom_1_5_17.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|

## Cases

- **C-1 — Lightwell never makes a package affected:** the RHLW advisories are the only documents naming `logback-classic`, so CVE-2026-104721 and CVE-2026-19880 are `fixed` (Not affected) on `1.5.15`, `1.5.16`, `1.5.16.rhlw-00002` and `1.5.17`. The SBOM list, Packages tab, Vulnerabilities tab and Package list all count 0. Trustify today marks them affected through the RHLW statements; that is the defect this scenario catches.
- **C-2 — Nothing to recommend:** with nothing affected, `1.5.16` gets report `none`, `/purl/recommend` returns nothing and the remediation report has no recommended row.
- **C-3 — Live build carries its own CVEs only:** `1.5.16.rhlw-00003` → CVE-2026-104721 and CVE-2026-19880 `fixed` (Applied); report `none`. CVE-2026-10532 from the withdrawn `00002` is not credited to `00003` (cumulative credit counts active advisories only).
- **C-4 — Withdrawn advisory remains a reference:** `1.5.16.rhlw-00002` must never appear as a `fixed_version`, in `lw_fixed` or as a `recommended_purl`; `RHLW-2026-96d3ee80fb77c7d0` is listed under Related Advisories only for CVE-2026-10532. CVE-2026-10532 is in `absent_cves` everywhere (its upstream records cover `logback-core` only).

## Notes and open questions

- `GHSA-jhq6-gfmj-v8fx` and the CVE record for CVE-2026-10532 cover `logback-core` (`packageName: "logback-core"` without a `collectionURL`, so Trustify does not match it either).
- Withdrawn advisories must carry the `withdrawn` field in their JSON. `RHLW-2026-96d3ee80fb77c7d0.json` does.
- The CVE records' CVSS scores are still ingested (the CVE id is the vulnerability), so the vulnerability details pages show 2.9 low for CVE-2026-10532 and 6.3 medium for CVE-2026-104721 and CVE-2026-19880 even though no SBOM is related as affected.

## References
- LW advisories: `advisories/RHLW-2026-4f8afe0cda7c5f03.json`, `advisories/RHLW-2026-96d3ee80fb77c7d0.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-104721.cve.json`, `advisories/CVE-2026-10532.cve.json`, `advisories/CVE-2026-19880.cve.json`, `advisories/GHSA-jhq6-gfmj-v8fx.json`
- SBOMs: `sbom_1_5_15.cdx.json`, `sbom_1_5_16.cdx.json`, `sbom_1_5_16_rhlw_00002.cdx.json`, `sbom_1_5_16_rhlw_00003.cdx.json`, `sbom_1_5_17.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
