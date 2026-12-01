# lightwell_bundled_upstream_spring-expression — N upstream IDs collapse to one verdict, losslessly

## Data
Lightwell advisories on base(s), vendored verbatim. 1 advisory(ies) with `introduced: "0"` (`[0, fixed)`) where applicable.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-25544e781d50b856` | 5.3.18 | `0` | `5.3.18.rhlw-00010` | CVE-2024-38808, CVE-2023-20863, CVE-2023-20861, GHSA-9cmq-m9j5-mvww, GHSA-wxqc-pxw9-g2p8, GHSA-564r-hj7v-mcr5 |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` + `GHSA-*.json` in `advisories/`):

| CVE | affected | fixed | Upstream advisory files |
|---|---|---|---|
| CVE-2023-20861 | 6.0.0 | 5.2.23.RELEASE, 5.3.26, 6.0.7 | `advisories/CVE-2023-20861.cve.json` + `advisories/GHSA-564r-hj7v-mcr5.json` |
| CVE-2023-20863 | 6.0.0 | 5.2.24.RELEASE, 5.3.27, 6.0.8 | `advisories/CVE-2023-20863.cve.json` + `advisories/GHSA-wxqc-pxw9-g2p8.json` |
| CVE-2024-38808 | 0 | 5.3.39 | `advisories/CVE-2024-38808.cve.json` + `advisories/GHSA-9cmq-m9j5-mvww.json` |

Version ordering: `5.3.17` < `5.3.18` < `5.3.18.rhlw-00010` < `5.3.19`.

Package: `org.springframework/spring-expression`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file (one-to-one mapping), CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_5_3_17.cdx.json` | `spring-expression-5_3_17` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_5_3_18.cdx.json` | `spring-expression-5_3_18` | On base — needs fix | Affected |
| `sbom_5_3_18_rhlw_00010.cdx.json` | `spring-expression-5_3_18_rhlw_00010` | Final rhlw — Applied | All fixed |
| `sbom_5_3_19.cdx.json` | `spring-expression-5_3_19` | Not on LW base — no LW remediation | No LW remediation |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only** — package version must equal `backport_base_version`; `rhlw` already-installed may upgrade to higher `rhlw` on same base (Rule 2).
 - **Vulnerabilities tab** adds visuals: **blue chip** = `Applied`, **blue border** = on base, **green border** = `rhlw` needing higher `rhlw` / cross-branch.

| Package name | Version | CVE ID | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `org.springframework/spring-expression` | `5.3.17` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.3.39]`</li></ul></li></ul>|
| `org.springframework/spring-expression` | `5.3.18` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `5.3.18` | `5.3.18.rhlw-00010` |<ul><li>**Remediation report:** `5.3.18.rhlw-00010` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.3.39]`</li></ul></li></ul>|
| `org.springframework/spring-expression` | `5.3.18.rhlw-00010` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `5.3.18` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `fixed` → `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `fixed` → `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `fixed` → `upstream_fixed: [5.3.39]`</li></ul></li></ul>|
| `org.springframework/spring-expression` | `5.3.19` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.3.39]`</li></ul></li></ul>|

## Cases

- **C-1 — spring-expression-5_3_17@5.3.17:** Not on LW base — no LW remediation — No LW remediation.
- **C-2 — spring-expression-5_3_18@5.3.18:** On base — needs fix — Affected.
- **C-3 — spring-expression-5_3_18_rhlw_00010@5.3.18.rhlw-00010:** Final rhlw — Applied — All fixed.
- **C-4 — spring-expression-5_3_19@5.3.19:** Not on LW base — no LW remediation — No LW remediation.

## References
- LW Advisories: `advisories/RHLW-2026-25544e781d50b856.json`
- Upstream CVE/GHSA: advisories/CVE-2023-20861.cve.json, advisories/CVE-2023-20863.cve.json, advisories/CVE-2024-38808.cve.json, advisories/GHSA-564r-hj7v-mcr5.json, advisories/GHSA-9cmq-m9j5-mvww.json, advisories/GHSA-wxqc-pxw9-g2p8.json
