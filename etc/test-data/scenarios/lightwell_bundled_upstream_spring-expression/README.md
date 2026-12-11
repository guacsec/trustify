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
| CVE-2022-22950 *(not in any RHLW)* | 5.3.0 | 5.2.20.RELEASE, 5.3.17 | `advisories/CVE-2022-22950.cve.json` + `advisories/GHSA-558x-2xjg-6232.json` |
| CVE-2026-41852 *(not in any RHLW)* | 0 (5.x `last_affected: 5.3.39`) | 6.2.19, 7.0.8 | `advisories/CVE-2026-41852.cve.json` + `advisories/GHSA-9f52-rjqv-25qv.json` |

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
| `org.springframework/spring-expression` | `5.3.17` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.3.39]`</li><li>`CVE-2022-22950` `fixed` (Fixed (upstream)) → `upstream_fixed: []`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]` — **not fixed by Lightwell**</li></ul></li></ul>|
| `org.springframework/spring-expression` | `5.3.18` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `5.3.18` | `5.3.18.rhlw-00010` |<ul><li>**Remediation report:** `5.3.18.rhlw-00010` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: [5.3.18.rhlw-00010]` + `upstream_fixed: [5.3.39]`</li><li>`CVE-2022-22950` `fixed` (Fixed (upstream)) → `upstream_fixed: []`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]` — **not fixed by Lightwell**</li></ul></li></ul>|
| `org.springframework/spring-expression` | `5.3.18.rhlw-00010` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `5.3.18` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `fixed` → `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `fixed` → `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `fixed` → `upstream_fixed: [5.3.39]`</li><li>`CVE-2022-22950` `fixed` (Fixed (upstream)) → `upstream_fixed: []`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]` — **not fixed by Lightwell**</li></ul></li></ul>|
| `org.springframework/spring-expression` | `5.3.19` | CVE-2023-20861, CVE-2023-20863, CVE-2024-38808 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-20861` `affected` → `lw_fixed: []` + `upstream_fixed: [5.2.23.RELEASE, 5.3.26, 6.0.7]`</li><li>`CVE-2023-20863` `affected` → `lw_fixed: []` + `upstream_fixed: [5.2.24.RELEASE, 5.3.27, 6.0.8]`</li><li>`CVE-2024-38808` `affected` → `lw_fixed: []` + `upstream_fixed: [5.3.39]`</li><li>`CVE-2022-22950` `fixed` (Fixed (upstream)) → `upstream_fixed: []`</li><li>`CVE-2026-41852` `affected` → `lw_fixed: []` + `upstream_fixed: [6.2.19, 7.0.8]` — **not fixed by Lightwell**</li></ul></li></ul>|

## Upstream CVEs not fixed by Lightwell

Two upstream records for `spring-expression` are named by **no** RHLW advisory (searched all of lightwell-osv `5ed9e38`, withdrawn advisories included). They are vendored so that the advisory files are no longer one-to-one with the RHLW `upstream[]` list:

- **`CVE-2026-41852`** (GHSA-9f52-rjqv-25qv): the 5.x line is affected up to `last_affected: 5.3.39`, with no 5.x fix. It is `affected` on **every** SBOM version with `lw_fixed: []`, **including `5.3.18.rhlw-00010`**. The LW build fixes its three CVEs, but this one stays. So `GET /sbom/{id}/advisory` and `GET /purl/{purl}` must still return it for the LW build, and `POST /purl/recommend` must not offer an LW version for it. `upstream_fixed` lists the fix bounds of the other lines (`6.2.19`, `7.0.8`).
- **`CVE-2022-22950`** (GHSA-558x-2xjg-6232): affected `[5.3.0, 5.3.17)`. Every SBOM version is at or above `5.3.17`, so it is `fixed` (`Fixed (upstream)`) everywhere. This is a boundary check that an unrelated, already-fixed CVE does not show up as affected or get an LW suggestion.

The remediation report does not change: `5.3.18` is still `recommended` → `5.3.18.rhlw-00010`, and the LW build is still `applied`. `CVE-2026-41852` stays unremediated after the upgrade.

The Rust correlation test `lightwell_bundled_upstream_spring_expression` ingests only the RHLW file, so these additions do not affect it.

## Cases

- **C-1 — spring-expression-5_3_17@5.3.17:** Not on LW base — no LW remediation — No LW remediation.
- **C-2 — spring-expression-5_3_18@5.3.18:** On base — needs fix — Affected.
- **C-3 — spring-expression-5_3_18_rhlw_00010@5.3.18.rhlw-00010:** Final rhlw — Applied — All fixed.
- **C-4 — spring-expression-5_3_19@5.3.19:** Not on LW base — no LW remediation — No LW remediation.

## References
- LW Advisories: `advisories/RHLW-2026-25544e781d50b856.json`
- Upstream CVE/GHSA: advisories/CVE-2022-22950.cve.json, advisories/CVE-2026-41852.cve.json, advisories/GHSA-558x-2xjg-6232.json, advisories/GHSA-9f52-rjqv-25qv.json, advisories/CVE-2023-20861.cve.json, advisories/CVE-2023-20863.cve.json, advisories/CVE-2024-38808.cve.json, advisories/GHSA-564r-hj7v-mcr5.json, advisories/GHSA-9cmq-m9j5-mvww.json, advisories/GHSA-wxqc-pxw9-g2p8.json
