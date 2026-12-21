# lightwell_crossbranch_awscli — PyPI: one build per base across two minor lines (PEP 440 local versions)

`awscli` has 26 Lightwell advisories, one per base, each remediated as `<base>+rhlw.1` (a PEP 440 local version that sorts above its base). The `1.42.x` advisories fix CVE-2026-13769 and CVE-2026-18654; the `1.45.x` advisories fix CVE-2026-18654 only, because CVE-2026-13769 is fixed upstream in `1.44.78`. Under strict base only the exact base gets its own build, never a build of a neighbouring base.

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
| `RHLW-2026-25b237f54b4f9d3d` | `1.42.47` | `1.42.47+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-8065eda6bc963fa9` | `1.42.48` | `1.42.48+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-34a6fbbb3613d57f` | `1.42.49` | `1.42.49+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-7b77032877fa1d4b` | `1.42.50` | `1.42.50+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-48366294d4cd6593` | `1.42.52` | `1.42.52+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-7855ffd3c771f84b` | `1.42.54` | `1.42.54+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-73097f6ce756a988` | `1.42.55` | `1.42.55+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-3426680fa5972b01` | `1.42.56` | `1.42.56+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-1763f216d7094434` | `1.42.58` | `1.42.58+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-44708ceba415ae26` | `1.42.59` | `1.42.59+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-3c5ac26414ac9b77` | `1.42.60` | `1.42.60+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-0312b1cf47b59afa` | `1.42.61` | `1.42.61+rhlw.1` | CVE-2026-13769, CVE-2026-18654 | — |
| `RHLW-2026-bbb99ad3c1b670f2` | `1.45.5` | `1.45.5+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-5e763e72a48b6650` | `1.45.6` | `1.45.6+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-cb42e1f09802826e` | `1.45.7` | `1.45.7+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-9d28f6ff4e0d35fb` | `1.45.9` | `1.45.9+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-eda2d09955a817e6` | `1.45.10` | `1.45.10+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-7ef969e7634c1976` | `1.45.11` | `1.45.11+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-97e929296ede7d05` | `1.45.13` | `1.45.13+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-117e9d65cf818f64` | `1.45.17` | `1.45.17+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-f4d5a89c4ea8ef6f` | `1.45.18` | `1.45.18+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-3a892da0cc13f73e` | `1.45.20` | `1.45.20+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-fd7a3ee0235c73d3` | `1.45.22` | `1.45.22+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-b608f5dfb93c6055` | `1.45.23` | `1.45.23+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-99ebe1903e3c289b` | `1.45.25` | `1.45.25+rhlw.1` | CVE-2026-18654 | — |
| `RHLW-2026-f46f3f0d8767776c` | `1.45.26` | `1.45.26+rhlw.1` | CVE-2026-18654 | — |

Upstream advisories (decide affected / not affected):

| CVE | Package | Affected ranges | Fixed in | Advisory files |
|---|---|---|---|---|
| CVE-2026-13769 | `pypi/awscli` | `[0, 1.44.78)` | `1.44.78` | `advisories/CVE-2026-13769.cve.json`, `advisories/GHSA-wfp6-f47h-hxc3.json` |
| CVE-2026-18654 | `pypi/awscli` | `[0, 1.45.28)` | `1.45.28` | `advisories/CVE-2026-18654.cve.json`, `advisories/GHSA-hqvf-45jj-mccq.json` |

CVSS scores as Trustify stores them (computed from the vector; CSAF CVSS 4.0 is not ingested; RHLW scores are filed under the RHLW id). `base_score` is the CVE record's newest-version, highest score.

| CVE | base_score (CVE record) | Scores per advisory |
|---|---|---|
| CVE-2026-13769 | 6.8 medium (4.0) | CVE-2026-13769: 5.5 medium (3.1), 6.8 medium (4.0)<br>GHSA-wfp6-f47h-hxc3: 5.5 medium (3.1), 6.8 medium (4.0) |
| CVE-2026-18654 | 6.9 medium (4.0) | CVE-2026-18654: 6.9 medium (4.0), 6.8 medium (3.1)<br>GHSA-hqvf-45jj-mccq: 6.8 medium (3.1), 6.9 medium (4.0) |

Version ordering for `pypi/awscli` (PEP 440): `1.42.46` < `1.42.47` < `1.42.47+rhlw.1` < `1.42.48` < `1.42.48+rhlw.1` < `1.42.49` < `1.42.49+rhlw.1` < `1.42.50` < `1.42.50+rhlw.1` < `1.42.52` < `1.42.52+rhlw.1` < `1.42.54` < `1.42.54+rhlw.1` < `1.42.55` < `1.42.55+rhlw.1` < `1.42.56` < `1.42.56+rhlw.1` < `1.42.58` < `1.42.58+rhlw.1` < `1.42.59` < `1.42.59+rhlw.1` < `1.42.60` < `1.42.60+rhlw.1` < `1.42.61` < `1.42.61+rhlw.1` < `1.45.5` < `1.45.5+rhlw.1` < `1.45.6` < `1.45.6+rhlw.1` < `1.45.7` < `1.45.7+rhlw.1` < `1.45.9` < `1.45.9+rhlw.1` < `1.45.10` < `1.45.10+rhlw.1` < `1.45.11` < `1.45.11+rhlw.1` < `1.45.13` < `1.45.13+rhlw.1` < `1.45.17` < `1.45.17+rhlw.1` < `1.45.18` < `1.45.18+rhlw.1` < `1.45.20` < `1.45.20+rhlw.1` < `1.45.22` < `1.45.22+rhlw.1` < `1.45.23` < `1.45.23+rhlw.1` < `1.45.25` < `1.45.25+rhlw.1` < `1.45.26` < `1.45.26+rhlw.1` < `1.45.27`.

## SBOMs

| SBOM file | Component | purl | Purpose |
|---|---|---|---|
| `sbom_1_42_46.cdx.json` | `awscli-1_42_46` | `pkg:pypi/awscli@1.42.46` | Just below the first base: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_1_42_47.cdx.json` | `awscli-1_42_47` | `pkg:pypi/awscli@1.42.47` | First `1.42` base: `1.42.47+rhlw.1` fixes both CVEs |
| `sbom_1_42_61.cdx.json` | `awscli-1_42_61` | `pkg:pypi/awscli@1.42.61` | Last `1.42` base: `1.42.61+rhlw.1` fixes both CVEs |
| `sbom_1_45_5.cdx.json` | `awscli-1_45_5` | `pkg:pypi/awscli@1.45.5` | `1.45` base: CVE-2026-13769 fixed upstream; `1.45.5+rhlw.1` fixes CVE-2026-18654 |
| `sbom_1_45_26.cdx.json` | `awscli-1_45_26` | `pkg:pypi/awscli@1.45.26` | Last `1.45` base: `1.45.26+rhlw.1` fixes CVE-2026-18654 |
| `sbom_1_45_27.cdx.json` | `awscli-1_45_27` | `pkg:pypi/awscli@1.45.27` | Above the last base, below the upstream fix `1.45.28`: Not a base: status and fixes from upstream only, no Lightwell build |
| `sbom_1_45_26_rhlw_1.cdx.json` | `awscli-1_45_26_rhlw_1` | `pkg:pypi/awscli@1.45.26+rhlw.1` | The build: CVE-2026-18654 Applied, report `none` |

## Expected — per component

| Version | LW base | Remediation report | Vulnerabilities |
|---|---|---|---|
| `1.42.46` | — | `none` | <ul><li>`CVE-2026-13769` `affected` → `lw_fixed: []` + `upstream_fixed: [1.44.78]`</li><li>`CVE-2026-18654` `affected` → `lw_fixed: []` + `upstream_fixed: [1.45.28]`</li></ul> |
| `1.42.47` | `1.42.47` | `1.42.47+rhlw.1` fixes CVE-2026-13769, CVE-2026-18654 (`recommended`) | <ul><li>`CVE-2026-13769` `affected` → `lw_fixed: [1.42.47+rhlw.1]` + `upstream_fixed: [1.44.78]`</li><li>`CVE-2026-18654` `affected` → `lw_fixed: [1.42.47+rhlw.1]` + `upstream_fixed: [1.45.28]`</li></ul> |
| `1.42.61` | `1.42.61` | `1.42.61+rhlw.1` fixes CVE-2026-13769, CVE-2026-18654 (`recommended`) | <ul><li>`CVE-2026-13769` `affected` → `lw_fixed: [1.42.61+rhlw.1]` + `upstream_fixed: [1.44.78]`</li><li>`CVE-2026-18654` `affected` → `lw_fixed: [1.42.61+rhlw.1]` + `upstream_fixed: [1.45.28]`</li></ul> |
| `1.45.5` | `1.45.5` | `1.45.5+rhlw.1` fixes CVE-2026-18654 (`recommended`) | <ul><li>`CVE-2026-13769` `fixed` (Fixed (upstream))</li><li>`CVE-2026-18654` `affected` → `lw_fixed: [1.45.5+rhlw.1]` + `upstream_fixed: [1.45.28]`</li></ul> |
| `1.45.26` | `1.45.26` | `1.45.26+rhlw.1` fixes CVE-2026-18654 (`recommended`) | <ul><li>`CVE-2026-13769` `fixed` (Fixed (upstream))</li><li>`CVE-2026-18654` `affected` → `lw_fixed: [1.45.26+rhlw.1]` + `upstream_fixed: [1.45.28]`</li></ul> |
| `1.45.27` | — | `none` | <ul><li>`CVE-2026-13769` `fixed` (Fixed (upstream))</li><li>`CVE-2026-18654` `affected` → `lw_fixed: []` + `upstream_fixed: [1.45.28]`</li></ul> |
| `1.45.26+rhlw.1` | `1.45.26` | `none` | <ul><li>`CVE-2026-13769` `fixed` (Fixed (upstream))</li><li>`CVE-2026-18654` `fixed` (Applied)</li></ul> |

## Expected — UI pages

Counts are distinct vulnerability ids with status `affected`. Every view uses the same severity for a CVE: across all upstream sources (CVE record, OSV/GHSA, CSAF v2/v3) the newest CVSS version wins, then the highest score within it. This applies to the SBOM list, the SBOM Vulnerabilities tab and donut, the Packages tab, the Package list, package details and the vulnerability details header.

Trustify today picks severity differently per page (SBOM list: highest score of any advisory stating affected; Vulnerabilities tab: trustify-ui prefers CVSS 3.1 over 4.0 and shows `unknown` when one advisory has no score; package views: `base_score` only), so those pages can disagree with these expectations until the views follow this rule.

Full values are under `pages` in `expected-remediation.json`.

### SBOM list (vulnerabilities column)

| SBOM | Vulnerabilities |
|---|---|
| `sbom_1_42_46.cdx.json` | 2 (2 medium) |
| `sbom_1_42_47.cdx.json` | 2 (2 medium) |
| `sbom_1_42_61.cdx.json` | 2 (2 medium) |
| `sbom_1_45_5.cdx.json` | 1 (1 medium) |
| `sbom_1_45_26.cdx.json` | 1 (1 medium) |
| `sbom_1_45_27.cdx.json` | 1 (1 medium) |
| `sbom_1_45_26_rhlw_1.cdx.json` | 0 (0) |

### SBOM details — Packages tab

| SBOM | Component | Vulnerabilities | Remediations |
|---|---|---|---|
| `sbom_1_42_46.cdx.json` | `1.42.46` | 2 (2 medium) | 2 |
| `sbom_1_42_47.cdx.json` | `1.42.47` | 2 (2 medium) | 2 |
| `sbom_1_42_61.cdx.json` | `1.42.61` | 2 (2 medium) | 2 |
| `sbom_1_45_5.cdx.json` | `1.45.5` | 1 (1 medium) | 1 |
| `sbom_1_45_26.cdx.json` | `1.45.26` | 1 (1 medium) | 1 |
| `sbom_1_45_27.cdx.json` | `1.45.27` | 1 (1 medium) | 1 |
| `sbom_1_45_26_rhlw_1.cdx.json` | `1.45.26+rhlw.1` | 0 (0) | 0 |

### SBOM details — Vulnerabilities tab

Donut = the SBOM's total. One row per affected CVE: Sources are the upstream advisories stating it affected (the RHLW advisory is listed separately, as a remediation), Affected dependencies and Remediations count components.

| SBOM | Donut | CVE | CVSS shown | Sources | LW remediation | Affected deps | Remediations | Fixes per component |
|---|---|---|---|---|---|---|---|---|
| `sbom_1_42_46.cdx.json` | 2 (2 medium) | CVE-2026-13769 | 6.8 medium (4.0, CVE-2026-13769) | GHSA-wfp6-f47h-hxc3 | — | 1 | 1 | `1.42.46`: vendor —, upstream `1.44.78` |
|  |  | CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | GHSA-hqvf-45jj-mccq | — | 1 | 1 | `1.42.46`: vendor —, upstream `1.45.28` |
| `sbom_1_42_47.cdx.json` | 2 (2 medium) | CVE-2026-13769 | 6.8 medium (4.0, CVE-2026-13769) | GHSA-wfp6-f47h-hxc3 | RHLW-2026-25b237f54b4f9d3d | 1 | 1 | `1.42.47`: vendor `1.42.47+rhlw.1`, upstream `1.44.78` |
|  |  | CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | GHSA-hqvf-45jj-mccq | RHLW-2026-25b237f54b4f9d3d | 1 | 1 | `1.42.47`: vendor `1.42.47+rhlw.1`, upstream `1.45.28` |
| `sbom_1_42_61.cdx.json` | 2 (2 medium) | CVE-2026-13769 | 6.8 medium (4.0, CVE-2026-13769) | GHSA-wfp6-f47h-hxc3 | RHLW-2026-0312b1cf47b59afa | 1 | 1 | `1.42.61`: vendor `1.42.61+rhlw.1`, upstream `1.44.78` |
|  |  | CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | GHSA-hqvf-45jj-mccq | RHLW-2026-0312b1cf47b59afa | 1 | 1 | `1.42.61`: vendor `1.42.61+rhlw.1`, upstream `1.45.28` |
| `sbom_1_45_5.cdx.json` | 1 (1 medium) | CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | GHSA-hqvf-45jj-mccq | RHLW-2026-bbb99ad3c1b670f2 | 1 | 1 | `1.45.5`: vendor `1.45.5+rhlw.1`, upstream `1.45.28` |
| `sbom_1_45_26.cdx.json` | 1 (1 medium) | CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | GHSA-hqvf-45jj-mccq | RHLW-2026-f46f3f0d8767776c | 1 | 1 | `1.45.26`: vendor `1.45.26+rhlw.1`, upstream `1.45.28` |
| `sbom_1_45_27.cdx.json` | 1 (1 medium) | CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | GHSA-hqvf-45jj-mccq | — | 1 | 1 | `1.45.27`: vendor —, upstream `1.45.28` |
| `sbom_1_45_26_rhlw_1.cdx.json` | 0 | — | | | | | | |

### Package list

| Package | Vulnerabilities | Remediations |
|---|---|---|
| `pkg:pypi/awscli@1.42.46` | 2 (2 medium) | 2 |
| `pkg:pypi/awscli@1.42.47` | 2 (2 medium) | 2 |
| `pkg:pypi/awscli@1.42.61` | 2 (2 medium) | 2 |
| `pkg:pypi/awscli@1.45.5` | 1 (1 medium) | 1 |
| `pkg:pypi/awscli@1.45.26` | 1 (1 medium) | 1 |
| `pkg:pypi/awscli@1.45.27` | 1 (1 medium) | 1 |
| `pkg:pypi/awscli@1.45.26+rhlw.1` | 0 (0) | 0 |

### Package details — affected CVEs with remediation

| Package | CVE | CVSS | Vendor (Lightwell) | Upstream |
|---|---|---|---|---|
| `pkg:pypi/awscli@1.42.46` | CVE-2026-13769 | 6.8 medium | — | `1.44.78` |
|  | CVE-2026-18654 | 6.9 medium | — | `1.45.28` |
| `pkg:pypi/awscli@1.42.47` | CVE-2026-13769 | 6.8 medium | `1.42.47+rhlw.1` | `1.44.78` |
|  | CVE-2026-18654 | 6.9 medium | `1.42.47+rhlw.1` | `1.45.28` |
| `pkg:pypi/awscli@1.42.61` | CVE-2026-13769 | 6.8 medium | `1.42.61+rhlw.1` | `1.44.78` |
|  | CVE-2026-18654 | 6.9 medium | `1.42.61+rhlw.1` | `1.45.28` |
| `pkg:pypi/awscli@1.45.5` | CVE-2026-18654 | 6.9 medium | `1.45.5+rhlw.1` | `1.45.28` |
| `pkg:pypi/awscli@1.45.26` | CVE-2026-18654 | 6.9 medium | `1.45.26+rhlw.1` | `1.45.28` |
| `pkg:pypi/awscli@1.45.27` | CVE-2026-18654 | 6.9 medium | — | `1.45.28` |
| `pkg:pypi/awscli@1.45.26+rhlw.1` | none affected | | | |

### Vulnerability details

| CVE | Severity | Related advisories (upstream) | Related advisories (Lightwell remediation) | Related SBOMs |
|---|---|---|---|---|
| CVE-2026-13769 | 6.8 medium (4.0, CVE-2026-13769) | CVE-2026-13769 (CVE record), GHSA-wfp6-f47h-hxc3 (OSV) | RHLW-2026-0312b1cf47b59afa, RHLW-2026-1763f216d7094434, RHLW-2026-25b237f54b4f9d3d, RHLW-2026-3426680fa5972b01, RHLW-2026-34a6fbbb3613d57f, RHLW-2026-3c5ac26414ac9b77, RHLW-2026-44708ceba415ae26, RHLW-2026-48366294d4cd6593, RHLW-2026-73097f6ce756a988, RHLW-2026-7855ffd3c771f84b, RHLW-2026-7b77032877fa1d4b, RHLW-2026-8065eda6bc963fa9 | `sbom_1_42_46.cdx.json` affected<br>`sbom_1_42_47.cdx.json` affected<br>`sbom_1_42_61.cdx.json` affected |
| CVE-2026-18654 | 6.9 medium (4.0, CVE-2026-18654) | CVE-2026-18654 (CVE record), GHSA-hqvf-45jj-mccq (OSV) | RHLW-2026-0312b1cf47b59afa, RHLW-2026-117e9d65cf818f64, RHLW-2026-1763f216d7094434, RHLW-2026-25b237f54b4f9d3d, RHLW-2026-3426680fa5972b01, RHLW-2026-34a6fbbb3613d57f, RHLW-2026-3a892da0cc13f73e, RHLW-2026-3c5ac26414ac9b77, RHLW-2026-44708ceba415ae26, RHLW-2026-48366294d4cd6593, RHLW-2026-5e763e72a48b6650, RHLW-2026-73097f6ce756a988, RHLW-2026-7855ffd3c771f84b, RHLW-2026-7b77032877fa1d4b, RHLW-2026-7ef969e7634c1976, RHLW-2026-8065eda6bc963fa9, RHLW-2026-97e929296ede7d05, RHLW-2026-99ebe1903e3c289b, RHLW-2026-9d28f6ff4e0d35fb, RHLW-2026-b608f5dfb93c6055, RHLW-2026-bbb99ad3c1b670f2, RHLW-2026-cb42e1f09802826e, RHLW-2026-eda2d09955a817e6, RHLW-2026-f46f3f0d8767776c, RHLW-2026-f4d5a89c4ea8ef6f, RHLW-2026-fd7a3ee0235c73d3 | `sbom_1_42_46.cdx.json` affected<br>`sbom_1_42_47.cdx.json` affected<br>`sbom_1_42_61.cdx.json` affected<br>`sbom_1_45_5.cdx.json` affected<br>`sbom_1_45_26.cdx.json` affected<br>`sbom_1_45_27.cdx.json` affected<br>`sbom_1_45_26_rhlw_1.cdx.json` fixed |

### Remediation report (all SBOMs selected)

Impact summary: **4** SBOMs with recommendations, **4** addressable packages. Each affected CVE with a Lightwell fix sits under the lowest eligible build, so one installed version can have several rows. Applied fixes contribute no rows; a newer build can still address a remaining CVE.

| SBOM | Addressable packages | Vulnerabilities |
|---|---|---|
| `sbom_1_42_46.cdx.json` | 0 | 0 |
| `sbom_1_42_47.cdx.json` | 1 | 2 |
| `sbom_1_42_61.cdx.json` | 1 | 2 |
| `sbom_1_45_26.cdx.json` | 1 | 1 |
| `sbom_1_45_26_rhlw_1.cdx.json` | 0 | 0 |
| `sbom_1_45_27.cdx.json` | 0 | 0 |
| `sbom_1_45_5.cdx.json` | 1 | 1 |

| Package | Recommended | Advisory | Vulnerabilities | Found in |
|---|---|---|---|---|
| `1.42.47` | `1.42.47+rhlw.1` | `RHLW-2026-25b237f54b4f9d3d` | CVE-2026-13769, CVE-2026-18654 | `sbom_1_42_47.cdx.json` |
| `1.42.61` | `1.42.61+rhlw.1` | `RHLW-2026-0312b1cf47b59afa` | CVE-2026-13769, CVE-2026-18654 | `sbom_1_42_61.cdx.json` |
| `1.45.5` | `1.45.5+rhlw.1` | `RHLW-2026-bbb99ad3c1b670f2` | CVE-2026-18654 | `sbom_1_45_5.cdx.json` |
| `1.45.26` | `1.45.26+rhlw.1` | `RHLW-2026-f46f3f0d8767776c` | CVE-2026-18654 | `sbom_1_45_26.cdx.json` |

## Cases

- **C-1 — Own base only:** `1.42.47` → `1.42.47+rhlw.1`, never `1.42.48+rhlw.1` or a later base's build, even though those are higher.
- **C-2 — Upstream fixed on the newer line:** for `1.45.5` / `1.45.26` / `1.45.27` CVE-2026-13769 is `fixed` (Fixed (upstream), fixed in `1.44.78`), so only CVE-2026-18654 counts on the pages.
- **C-3 — PEP 440 local version:** `1.45.26+rhlw.1` is the installed build, matched to base `1.45.26` by its string. CVE-2026-18654 is Applied and the report is `none` (no rows).
- **C-4 — Not a base:** `1.42.46` and `1.45.27` get no Lightwell build; their report is `none`.

## Notes and open questions

- Seven SBOMs cover four of the 26 Lightwell bases, one installed build of a covered base, and two non-base negative cases. The other advisories are vendored so the whole package is loaded, as a user would load it.

## References
- LW advisories: `advisories/RHLW-2026-0312b1cf47b59afa.json`, `advisories/RHLW-2026-117e9d65cf818f64.json`, `advisories/RHLW-2026-1763f216d7094434.json`, `advisories/RHLW-2026-25b237f54b4f9d3d.json`, `advisories/RHLW-2026-3426680fa5972b01.json`, `advisories/RHLW-2026-34a6fbbb3613d57f.json`, `advisories/RHLW-2026-3a892da0cc13f73e.json`, `advisories/RHLW-2026-3c5ac26414ac9b77.json`, `advisories/RHLW-2026-44708ceba415ae26.json`, `advisories/RHLW-2026-48366294d4cd6593.json`, `advisories/RHLW-2026-5e763e72a48b6650.json`, `advisories/RHLW-2026-73097f6ce756a988.json`, `advisories/RHLW-2026-7855ffd3c771f84b.json`, `advisories/RHLW-2026-7b77032877fa1d4b.json`, `advisories/RHLW-2026-7ef969e7634c1976.json`, `advisories/RHLW-2026-8065eda6bc963fa9.json`, `advisories/RHLW-2026-97e929296ede7d05.json`, `advisories/RHLW-2026-99ebe1903e3c289b.json`, `advisories/RHLW-2026-9d28f6ff4e0d35fb.json`, `advisories/RHLW-2026-b608f5dfb93c6055.json`, `advisories/RHLW-2026-bbb99ad3c1b670f2.json`, `advisories/RHLW-2026-cb42e1f09802826e.json`, `advisories/RHLW-2026-eda2d09955a817e6.json`, `advisories/RHLW-2026-f46f3f0d8767776c.json`, `advisories/RHLW-2026-f4d5a89c4ea8ef6f.json`, `advisories/RHLW-2026-fd7a3ee0235c73d3.json`
- Upstream CVE/GHSA/CSAF: `advisories/CVE-2026-13769.cve.json`, `advisories/CVE-2026-18654.cve.json`, `advisories/GHSA-hqvf-45jj-mccq.json`, `advisories/GHSA-wfp6-f47h-hxc3.json`
- SBOMs: `sbom_1_42_46.cdx.json`, `sbom_1_42_47.cdx.json`, `sbom_1_42_61.cdx.json`, `sbom_1_45_5.cdx.json`, `sbom_1_45_26.cdx.json`, `sbom_1_45_27.cdx.json`, `sbom_1_45_26_rhlw_1.cdx.json`
- Source: RHLW advisories vendored verbatim from `project-lightwell/lightwell-osv`; upstream records from cvelistV5 (`CVE-*.cve.json`) and github/advisory-database (`GHSA-*.json`)
