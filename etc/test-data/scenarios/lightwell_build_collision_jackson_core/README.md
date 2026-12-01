# lightwell_build_collision_jackson_core — two advisories on one base, successive builds with disjoint CVEs

## Data
Two `com.fasterxml.jackson.core:jackson-core` advisories on base `2.17.3`, vendored verbatim. Both use
`introduced: "0"`, so each interval is `[0, fixed)`.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-7dcb1a44e2edeb0e` | 2.17.3 | `0` | `2.17.3.rhlw-00005` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425 (+ 4 GHSA) |
| `RHLW-2026-18cc190ee66fb1ed` | 2.17.3 | `0` | `2.17.3.rhlw-00006` | CVE-2026-68498 (+ GHSA-649p-m576-vr99) |

Upstream CVE advisories (vendored as `CVE-*.cve.json` + `GHSA-*.json` in `advisories/`):

| CVE | affected | fixed | Upstream advisory files |
|---|---|---|---|
| CVE-2026-18401 | 2.15.0-2.18.5, 2.19.0-2.21.1, 3.0.0-3.1.0 | 2.18.6, 2.21.1, 3.1.0 | `advisories/CVE-2026-18401.cve.json` + `GHSA-72hv-8253-57qq.json` |
| CVE-2026-68494 | 2.15.0-2.18.7, 2.19.0-2.21.3, 3.0.0-3.1.3 | 2.18.8, 2.21.4, 3.1.4 | `advisories/CVE-2026-68494.cve.json` + `GHSA-r7wm-3cxj-wff9.json` |
| CVE-2026-68498 | 2.16.0-2.18.9, 2.19.0-2.21.5, 2.22.0-2.22.2, 3.0.0-3.1.5, 3.2.0-3.2.1 | 2.18.10, 2.21.6, 2.22.3, 3.1.6, 3.2.2 | `advisories/CVE-2026-68498.cve.json` + `GHSA-7hhh-6rmp-j9qf.json` (covers `CVE-2026-68498` via `RHLW-2026-18cc190ee66fb1ed`) |
| CVE-2026-89407 | 2.17.0-2.18.10, 2.19.0-2.21.6, 2.22.0-2.22.2, 3.0.0-3.1.6, 3.2.0-3.2.1 | 2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2 | `advisories/CVE-2026-89407.cve.json` + `GHSA-p6pp-m3f8-5c89.json` |
| CVE-2026-89425 | 2.8.0-2.18.10, 2.19.0-2.21.6, 2.22.0-2.22.2, 3.0.0-3.1.6, 3.2.0-3.2.2 | 2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.3 | `advisories/CVE-2026-89425.cve.json` + `GHSA-7hhh-6rmp-j9qf.json` |

Maven ordering: `2.17.3` < `2.17.3.rhlw-00005` < `2.17.3.rhlw-00006` < `2.18.0` < `2.18.10` < `2.22.2`.

Package: `com.fasterxml.jackson.core:jackson-core`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file (one-to-one mapping), CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_2_17_2.cdx.json` | `jackson-core@2.17.2` | Lower than LW base — affected | Lesser + affected (in `[0, fixed)`) |
| `sbom_2_17_3.cdx.json` | `jackson-core@2.17.3` | LW base — affected | On base, needs highest fix |
| `sbom_2_17_3_rhlw_00005.cdx.json` | `jackson-core@2.17.3.rhlw-00005` | Intermediate rhlw — partial fix | 4 CVEs fixed at this version (status `fixed`), 1 CVE still `affected` — needs `00006` |
| `sbom_2_17_3_rhlw_00006.cdx.json` | `jackson-core@2.17.3.rhlw-00006` | Final rhlw — Applied | All fixed |
| `sbom_2_18_0.cdx.json` | `jackson-core@2.18.0` | Higher than LW fix — still affected | Higher + affected (all 5, LW not applicable) |
| `sbom_2_18_10.cdx.json` | `jackson-core@2.18.10` | Higher than LW fix — at upstream boundary | Higher + partially fixed (3 fixed, 2 affected) |
| `sbom_2_22_2.cdx.json` | `jackson-core@2.22.2` | Higher than LW fix — partially affected | Higher + unaffected for 2 CVEs, affected for 3 |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`). 
 - **Remediation report is backport-only** — package version must equal `backport_base_version`; `rhlw` already-installed may upgrade to higher `rhlw` on same base (Rule 2).
 - **Vulnerabilities tab** adds visuals: **blue chip** = `Applied`, **blue border** = on base, **green border** = `rhlw` needing higher `rhlw` / cross-branch.

| Package name | Version | CVE ID | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `com.fasterxml.jackson.core:jackson-core` | `2.17.2` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425, CVE-2026-68498 | `2.17.3` | — (cross-branch) |<ul><li>**Remediation report:** `none` (no LW remediation — package version `2.17.2` ≠ `backport_base_version` `2.17.3`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-18401` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.6, 2.21.1, 3.1.0]`</li><li>`CVE-2026-68494` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-89407` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2]`</li><li>`CVE-2026-89425` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.3]`</li><li>`CVE-2026-68498` `affected` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2, 3.1.6, 3.2.2]` — all green border — per `expected-remediation.json#sbom_2_17_2`</li></ul></li></ul>|
| `com.fasterxml.jackson.core:jackson-core` | `2.17.3` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425, CVE-2026-68498 | `2.17.3` | `2.17.3.rhlw-00006` (highest of `…00005` + `…00006`) |<ul><li>**Remediation report:** `2.17.3.rhlw-00006` (`recommended`, highest backport per Rule 2) **blue border** (on base `2.17.3`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-18401` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.6, 2.21.1, 3.1.0]` **blue border** (on base `2.17.3`; `2.17.3.rhlw-00006` is the **highest/recommended**)</li><li>`CVE-2026-68494` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]` **blue border** (on base `2.17.3`; `00006` = highest)</li><li>`CVE-2026-89407` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2]` **blue border** (on base `2.17.3`; `00006` highest)</li><li>`CVE-2026-89425` `affected` → `lw_fixed: [2.17.3.rhlw-00005, 2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.3]` **blue border** (on base `2.17.3`; **`2.17.3.rhlw-00006` is the blue-border/highest**)</li><li>`CVE-2026-68498` `affected` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2, 3.1.6, 3.2.2]` **blue border** (on base `2.17.3`; sole LW fix `00006`) — per `expected-remediation.json#sbom_2_17_3`</li></ul></li></ul>|
| `com.fasterxml.jackson.core:jackson-core` | `2.17.3.rhlw-00005` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425, CVE-2026-68498 | `2.17.3` | — |<ul><li>**Remediation report:** `2.17.3.rhlw-00006` (`recommended` — new backport on same base per Rule 3, not `Applied`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-18401` `fixed` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.6, 2.21.1, 3.1.0]`</li><li>`CVE-2026-68494` `fixed` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.8, 2.21.4, 3.1.4]`</li><li>`CVE-2026-89407` `fixed` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2]`</li><li>`CVE-2026-89425` `fixed` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.3]` — all **green border** (higher `rhlw` on same base — cumulative-build: `00006` carries earlier fixes)</li><li>`CVE-2026-68498` `affected` → `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed: [2.18.10, 2.21.6, 2.22.2, 3.1.6, 3.2.2]` **green border** — per `expected-remediation.json#sbom_2_17_3_rhlw_00005` (previously mis-documented as `Applied` blue chip for first 4 CVEs)</li></ul></li></ul>|
| `com.fasterxml.jackson.core:jackson-core` | `2.17.3.rhlw-00006` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425, CVE-2026-68498 | `2.17.3` | — |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>all 5 `fixed` → `display: Applied` **blue chip**, `lw_fixed: []`, `upstream_fixed` per CVE as above — per `expected-remediation.json#sbom_2_17_3_rhlw_00006`</li></ul></li></ul>|
| `com.fasterxml.jackson.core:jackson-core` | `2.18.0` | CVE-2026-18401, CVE-2026-68494, CVE-2026-89407, CVE-2026-89425, CVE-2026-68498 | — (higher, no LW base) | — |<ul><li>**Remediation report:** `none` (higher than LW fix, base `2.18.0` ≠ `2.17.3` — LW remediation not applicable)</li><li>**Vulnerabilities tab:** <ul><li>all 5 `affected` → `lw_fixed: []` + `upstream_fixed` per CVE: `18401 → [2.18.6, 2.21.1, 3.1.0]`, `68494 → [2.18.8, 2.21.4, 3.1.4]`, `68498 → [2.18.10, 2.21.6, 2.22.2, 3.1.6, 3.2.2]`, `89407 → [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2]`, `89425 → [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.3]` — still affected, no LW candidate — per `expected-remediation.json#sbom_2_18_0`</li></ul></li></ul>|
| `com.fasterxml.jackson.core:jackson-core` | `2.18.10` | CVE-2026-89407, CVE-2026-89425 (plus 18401/68494/68498 already upstream-fixed) | — (higher) | — |<ul><li>**Remediation report:** `none`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-18401` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []`, `upstream_fixed: []`</li><li>`CVE-2026-68494` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []`</li><li>`CVE-2026-68498` `fixed` → `display: Fixed (upstream)`</li><li>`CVE-2026-89407/89425` `affected` → `lw_fixed: []` + `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2/3]` — per `expected-remediation.json#sbom_2_18_10`</li></ul></li></ul>|
| `com.fasterxml.jackson.core:jackson-core` | `2.22.2` | CVE-2026-89407, CVE-2026-89425, CVE-2026-68498 (plus 18401/68494 upstream-fixed) | — (higher) | — |<ul><li>**Remediation report:** `none` (higher, base mismatch)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-18401/68494` `fixed` → `display: Fixed (upstream)`</li><li>`CVE-2026-89407/89425` `affected` → `upstream_fixed: [2.18.11, 2.21.7, 2.22.3, 3.1.7, 3.2.2/3]`</li><li>`CVE-2026-68498` `affected` → `upstream_fixed: [2.18.10, 2.21.6, 2.22.2→2.22.3, 3.1.6, 3.2.2]` — per `expected-remediation.json#sbom_2_22_2`</li></ul></li></ul>|

## Cases

- **C-1 — Base affected, needs highest fix:** `jackson-core@2.17.3` is affected by both LW advisories (all 5 CVEs via union). Remediation report must show `2.17.3.rhlw-00006` (highest of `00005` + `00006`, `status: recommended`); vulnerabilities tab: `18401/68494/89407/89425` → `lw_fixed: [00005, 00006]` + `upstream_fixed`, `68498` → `lw_fixed: [00006]` (all `affected`, blue border — per `expected-remediation.json`).
- **C-2 — Lower than base, still affected:** `jackson-core@2.17.2` is below `2.17.3` but in `[0, fixed)` — cross-branch. **Remediation report:** `none` (no LW remediation — `2.17.2` ≠ `backport_base_version` `2.17.3`); **Vulnerabilities tab** still shows per-CVE `affected` with `lw_fixed` + `upstream_fixed` for reference, but report correctly shows no backport (Rule 1).
- **C-3 — Intermediate rhlw, partial fix (corrected):** `jackson-core@2.17.3.rhlw-00005` was previously documented as "4 CVEs `Applied`" but `expected-remediation.json#sbom_2_17_3_rhlw_00005` is the source of truth: remediation report is `2.17.3.rhlw-00006` (`recommended`, not `Applied` — Rule 3: new backport on same base supersedes); vulnerabilities tab: `18401/68494/89407/89425` are `fixed` (already fixed at `00005`) but still list `lw_fixed: [2.17.3.rhlw-00006]` + `upstream_fixed` (cumulative-build: later `rhlw` carries earlier fixes, so highest on base is `00006`); `68498` is `affected` → `lw_fixed: [00006]` + `upstream_fixed: [2.18.10 …]` — both **green border** (installed is `rhlw` needing higher `rhlw`). The `Applied` blue-chip claim for the first 4 CVEs was wrong.
- **C-4 — Final rhlw, fully Applied:** `jackson-core@2.17.3.rhlw-00006` is at/above all fixed bounds → `Applied` on both report and vulnerabilities tab.
- **C-5 — Higher than LW fix, still affected:** `jackson-core@2.18.0` is higher than LW fix but in upstream affected ranges — no LW remediation (base mismatch), upstream `fixed_in` (2.18.6-2.18.11) shows affected. Tests LW fix doesn't leak to higher bases.
- **C-6 — Higher than LW fix, at upstream boundary:** `jackson-core@2.18.10` is at/past some upstream fixes (`18401` fixed in 2.18.6, etc.) — 3 CVEs fixed, 2 still need `2.18.11`.
- **C-7 — Higher than LW fix, partially affected:** `jackson-core@2.22.2` is out of range for `18401`/`68494` (fixed), but affected for `89407`/`89425`/`68498` (need `2.22.3`). No LW remediation.

## References
- LW Advisories: [`RHLW-2026-7dcb1a44e2edeb0e`](https://github.com/project-lightwell/lightwell-osv/blob/main/advisories/RHLW-2026-7dcb1a44e2edeb0e.json), [`RHLW-2026-18cc190ee66fb1ed`](https://github.com/project-lightwell/lightwell-osv/blob/main/advisories/RHLW-2026-18cc190ee66fb1ed.json)
- Upstream CVE/GHSA: `advisories/CVE-*.cve.json` + `advisories/GHSA-*.json` (vendored CVE JSON + GHSA — not `upstream_CVE-*.osv.json`)

