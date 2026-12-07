# lightwell_triple_build_httpclient5 — three advisories on one base, mixed introduced, overlapping CVEs

## Data
Lightwell advisories on base(s), vendored verbatim. 2 advisory(ies) with `introduced: "0"` (`[0, fixed)`) where applicable.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-639f255bd180ae78` | 5.6.1 | `0` | `5.6.1.rhlw-00026` | CVE-2026-64607, CVE-2026-71290, GHSA-hjcp-jmpx-g3qm |
| `RHLW-2026-8118b2499151de91` | 5.6.1 | `5.6.1` | `5.6.1.rhlw-00012` | CVE-2026-64607, GHSA-hjcp-jmpx-g3qm |
| `RHLW-2026-90d30522143f301a` | 5.6.1 | `0` | `5.6.1.rhlw-00027` | CVE-2026-64607, CVE-2026-71290, GHSA-hjcp-jmpx-g3qm |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` + `GHSA-*.json` in `advisories/`):

| Advisory | CVE | affected | fixed | Upstream advisory files |
|---|---|---|---|---|
| CVE-2026-64607 | CVE-2026-64607 | `>= 5.0-alpha, <= 5.6.2` | 5.6.3 (first release after last affected `5.6.2`) | `advisories/CVE-2026-64607.cve.json` |
| GHSA-hjcp-jmpx-g3qm | CVE-2026-64607 | `>= 5.0-alpha1, < 5.6.3` | 5.6.3 | `advisories/GHSA-hjcp-jmpx-g3qm.json` |
| CVE-2026-71290 | CVE-2026-71290 | `>= 5.4-alpha, <= 5.6.3` | 5.6.4 (first release after last affected `5.6.3`; also stated in the description) | `advisories/CVE-2026-71290.cve.json` |

`upstream_fixed` reflects how ProdSec reads the advisories: CVE-2026-64607 → `[5.6.3]` (GHSA `fixed`); CVE-2026-71290 → `[5.6.4]` (CVE record says affected `<= 5.6.3` and recommends upgrading to 5.6.4; there is no GHSA). Trustify does not currently derive a fix version from a CVE `lessThanOrEqual` range, so this expectation tracks a known gap (see linked bug).

`lw_fixed` is the union of `fixed` versions from every LW advisory whose range contains the package version (ranges are `[introduced, fixed)`, so a version equal to an advisory's `fixed` is not covered by it).

Version ordering: `5.6.0` < `5.6.1` < `5.6.1.rhlw-00012` < `5.6.1.rhlw-00026` < `5.6.1.rhlw-00027` < `5.6.2`.

Package: `org.apache.httpcomponents.client5/httpclient5`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file (one-to-one mapping), CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_5_6_0.cdx.json` | `httpclient5-5_6_0` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_5_6_1.cdx.json` | `httpclient5-5_6_1` | On base — needs fix | Affected |
| `sbom_5_6_1_rhlw_00012.cdx.json` | `httpclient5-5_6_1_rhlw_00012` | On base — needs fix | Affected |
| `sbom_5_6_1_rhlw_00026.cdx.json` | `httpclient5-5_6_1_rhlw_00026` | On base — needs fix | Affected |
| `sbom_5_6_1_rhlw_00027.cdx.json` | `httpclient5-5_6_1_rhlw_00027` | Final rhlw — Applied | All LW fixes applied (still upstream-affected) |
| `sbom_5_6_2.cdx.json` | `httpclient5-5_6_2` | Not on LW base — no LW remediation | No LW remediation |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only** — package version must equal `backport_base_version`; `rhlw` already-installed may upgrade to higher `rhlw` on same base (Rule 2).
 - **Vulnerabilities tab** adds visuals: **blue chip** = `Applied`, **blue border** = on base, **green border** = `rhlw` needing higher `rhlw` / cross-branch.

| Package name | Version | CVE ID | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `org.apache.httpcomponents.client5/httpclient5` | `5.6.0` | CVE-2026-64607, CVE-2026-71290 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.4]`</li></ul></li></ul>|
| `org.apache.httpcomponents.client5/httpclient5` | `5.6.1` | CVE-2026-64607, CVE-2026-71290 | `5.6.1` | `5.6.1.rhlw-00027` |<ul><li>**Remediation report:** `5.6.1.rhlw-00027` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: [5.6.1.rhlw-00012, 5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.4]`</li></ul></li></ul>|
| `org.apache.httpcomponents.client5/httpclient5` | `5.6.1.rhlw-00012` | CVE-2026-64607, CVE-2026-71290 | `5.6.1` | `5.6.1.rhlw-00027` |<ul><li>**Remediation report:** `5.6.1.rhlw-00027` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00026, 5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.4]`</li></ul></li></ul>|
| `org.apache.httpcomponents.client5/httpclient5` | `5.6.1.rhlw-00026` | CVE-2026-64607, CVE-2026-71290 | `5.6.1` | `5.6.1.rhlw-00027` |<ul><li>**Remediation report:** `5.6.1.rhlw-00027` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: [5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: [5.6.1.rhlw-00027]` + `upstream_fixed: [5.6.4]`</li></ul></li></ul>|
| `org.apache.httpcomponents.client5/httpclient5` | `5.6.1.rhlw-00027` | CVE-2026-64607, CVE-2026-71290 | `5.6.1` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-64607` `affected` (upstream only; no LW range covers rhlw-00027) → `lw_fixed: []` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` (upstream only) → `lw_fixed: []` + `upstream_fixed: [5.6.4]`</li></ul></li></ul>|
| `org.apache.httpcomponents.client5/httpclient5` | `5.6.2` | CVE-2026-64607, CVE-2026-71290 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-64607` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.3]`</li><li>`CVE-2026-71290` `affected` → `lw_fixed: []` + `upstream_fixed: [5.6.4]`</li></ul></li></ul>|

## Cases

- **C-1 — httpclient5-5_6_0@5.6.0:** Not on LW base — no LW remediation — No LW remediation.
- **C-2 — httpclient5-5_6_1@5.6.1:** On base — needs fix — Affected.
- **C-3 — httpclient5-5_6_1_rhlw_00012@5.6.1.rhlw-00012:** On base — needs fix — Affected.
- **C-4 — httpclient5-5_6_1_rhlw_00026@5.6.1.rhlw-00026:** On base — needs fix — Affected.
- **C-5 — httpclient5-5_6_1_rhlw_00027@5.6.1.rhlw-00027:** Final rhlw — Applied — All LW fixes applied (still upstream-affected).
- **C-6 — httpclient5-5_6_2@5.6.2:** Not on LW base — no LW remediation — No LW remediation.

## References
- LW Advisories: `advisories/RHLW-2026-639f255bd180ae78.json`, `advisories/RHLW-2026-8118b2499151de91.json`, `advisories/RHLW-2026-90d30522143f301a.json`
- Upstream CVE/GHSA: advisories/CVE-2026-64607.cve.json, advisories/CVE-2026-71290.cve.json, advisories/GHSA-hjcp-jmpx-g3qm.json
