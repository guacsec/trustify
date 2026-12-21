# lightwell_pep440_local_version_pypdf2 — PyPI local version `+rhlw.1` and an upstream record with no fix

One `pypdf2` Lightwell advisory on base `3.0.1` fixes CVE-2023-36464 in `3.0.1+rhlw.1`. PEP 440 orders a local version above its base. Upstream gives no fixed version for `PyPDF2` (the GHSA range is `[2.2.0, 3.0.1]` with `last_affected`; the fix shipped in the renamed `pypdf` package), so `upstream_fixed` is empty and the Lightwell build is the only remediation.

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
| `RHLW-2026-821eaab8409c2a61` | `3.0.1` | `3.0.1+rhlw.1` | CVE-2023-36464 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2023-36464 | `pypi/pypdf2` | `[2.2.0, 3.0.1]` | — | `advisories/CVE-2023-36464.cve.json`, `advisories/GHSA-4vvm-4w3v-6mr8.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2023-36464 | 6.2 medium (3.1) | CVE-2023-36464: 6.2 medium (3.1)<br>GHSA-4vvm-4w3v-6mr8: 6.2 medium (3.1) |

Version ordering for `pypi/pypdf2` (PEP 440): `2.0.0` < `3.0.0` < `3.0.1` < `3.0.1+rhlw.1` < `3.0.2`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_2_0_0.cdx.json` | `pypdf2-2_0_0` | `pkg:pypi/pypdf2@2.0.0` | Below the upstream range `[2.2.0, 3.0.1]`: not affected |
| `sbom_3_0_0.cdx.json` | `pypdf2-3_0_0` | `pkg:pypi/pypdf2@3.0.0` | Affected by upstream, not a base: no remediation at all |
| `sbom_3_0_1.cdx.json` | `pypdf2-3_0_1` | `pkg:pypi/pypdf2@3.0.1` | Base: `3.0.1+rhlw.1` is the only fix |
| `sbom_3_0_1_rhlw_1.cdx.json` | `pypdf2-3_0_1_rhlw_1` | `pkg:pypi/pypdf2@3.0.1+rhlw.1` | Build: Applied |
| `sbom_3_0_2.cdx.json` | `pypdf2-3_0_2` | `pkg:pypi/pypdf2@3.0.2` | Above `last_affected` `3.0.1`: not affected |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `2.0.0` | — | `none` | <ul><li>`CVE-2023-36464` `fixed` (Not affected (upstream))</li></ul> |
| `3.0.0` | — | `none` | <ul><li>`CVE-2023-36464` `affected` → `lw_fixed: []` + `upstream_fixed: []`</li></ul> |
| `3.0.1` | `3.0.1` | `3.0.1+rhlw.1` fixes CVE-2023-36464 (`recommended`) | <ul><li>`CVE-2023-36464` `affected` → `lw_fixed: [3.0.1+rhlw.1]` + `upstream_fixed: []`</li></ul> |
| `3.0.1+rhlw.1` | `3.0.1` | `none` | <ul><li>`CVE-2023-36464` `fixed` (Applied)</li></ul> |
| `3.0.2` | — | `none` | <ul><li>`CVE-2023-36464` `fixed` (Not affected (upstream))</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_2_0_0.cdx.json` | 0 (0) |
| `sbom_3_0_0.cdx.json` | 1 (1 medium) |
| `sbom_3_0_1.cdx.json` | 1 (1 medium) |
| `sbom_3_0_1_rhlw_1.cdx.json` | 0 (0) |
| `sbom_3_0_2.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_2_0_0.cdx.json` | `2.0.0` | 0 (0) | 0 |
| `sbom_3_0_0.cdx.json` | `3.0.0` | 1 (1 medium) | 0 |
| `sbom_3_0_1.cdx.json` | `3.0.1` | 1 (1 medium) | 1 |
| `sbom_3_0_1_rhlw_1.cdx.json` | `3.0.1+rhlw.1` | 0 (0) | 0 |
| `sbom_3_0_2.cdx.json` | `3.0.2` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_2_0_0.cdx.json` | 0 | — | | | | | | |
| `sbom_3_0_0.cdx.json` | 1 (1 medium) | CVE-2023-36464 | 6.2 medium (3.1, CVE-2023-36464) | GHSA-4vvm-4w3v-6mr8 | — | 1 | 0 | `3.0.0`: vendor —, upstream — |
| `sbom_3_0_1.cdx.json` | 1 (1 medium) | CVE-2023-36464 | 6.2 medium (3.1, CVE-2023-36464) | GHSA-4vvm-4w3v-6mr8 | RHLW-2026-821eaab8409c2a61 | 1 | 1 | `3.0.1`: vendor `3.0.1+rhlw.1`, upstream — |
| `sbom_3_0_1_rhlw_1.cdx.json` | 0 | — | | | | | | |
| `sbom_3_0_2.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:pypi/pypdf2@2.0.0` | 0 (0) | 0 |
| `pkg:pypi/pypdf2@3.0.0` | 1 (1 medium) | 0 |
| `pkg:pypi/pypdf2@3.0.1` | 1 (1 medium) | 1 |
| `pkg:pypi/pypdf2@3.0.1+rhlw.1` | 0 (0) | 0 |
| `pkg:pypi/pypdf2@3.0.2` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:pypi/pypdf2@2.0.0` | none affected | | | |
| `pkg:pypi/pypdf2@3.0.0` | CVE-2023-36464 | 6.2 medium | — | — |
| `pkg:pypi/pypdf2@3.0.1` | CVE-2023-36464 | 6.2 medium | `3.0.1+rhlw.1` | — |
| `pkg:pypi/pypdf2@3.0.1+rhlw.1` | none affected | | | |
| `pkg:pypi/pypdf2@3.0.2` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2023-36464 | 6.2 medium (3.1, CVE-2023-36464) | CVE-2023-36464 (CVE record), GHSA-4vvm-4w3v-6mr8 (OSV) | RHLW-2026-821eaab8409c2a61 | `sbom_3_0_0.cdx.json` affected<br>`sbom_3_0_1.cdx.json` affected<br>`sbom_3_0_1_rhlw_1.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **1** SBOMs with recommendations, **1** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_2_0_0.cdx.json` | 0 | 0 |
| `sbom_3_0_0.cdx.json` | 0 | 0 |
| `sbom_3_0_1.cdx.json` | 1 | 1 |
| `sbom_3_0_1_rhlw_1.cdx.json` | 0 | 0 |
| `sbom_3_0_2.cdx.json` | 0 | 0 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `3.0.1` | `3.0.1+rhlw.1` | `RHLW-2026-821eaab8409c2a61` | CVE-2023-36464 | `sbom_3_0_1.cdx.json` |

## Cases

- **C-1 — Only remediation is Lightwell:** `3.0.1` → `lw_fixed: [3.0.1+rhlw.1]`, `upstream_fixed: []`; Remediations = 1 on the Packages tab and the Package list.
- **C-2 — No remediation:** `3.0.0` is affected, but has no Lightwell build (not a base) and no upstream fix, so Remediations = 0 and the report is `none`.
- **C-3 — Local version:** `3.0.1+rhlw.1` is matched to base `3.0.1` by its string and is Applied.

## Notes and open questions

- `2.0.0` and `3.0.2` lie outside the upstream range, so CVE-2023-36464 is `fixed` (Not affected (upstream)) for them. The CVE record names products `pypdf` / `PyPDF2` only in free text, so it does not match the `pypdf2` package; the GHSA alone decides.

## References
- LW advisories: `advisories/RHLW-2026-821eaab8409c2a61.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2023-36464.cve.json`, `advisories/GHSA-4vvm-4w3v-6mr8.json`
- SBOMs: `sbom_2_0_0.cdx.json`, `sbom_3_0_0.cdx.json`, `sbom_3_0_1.cdx.json`, `sbom_3_0_1_rhlw_1.cdx.json`, `sbom_3_0_2.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
