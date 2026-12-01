# lightwell_woodstox — woodstox-core across three remediated branches

## Data
Lightwell advisories on base(s), vendored verbatim. 1 advisory(ies) with `introduced: "0"` (`[0, fixed)`) where applicable.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-dd8ed0b211be109b` | 5.0.3 | `0` | `5.0.3.rhlw-00001` | CVE-2022-40152, GHSA-3f7h-mf4q-vrm4 |
| `RHLW-2026-403d1e66c95ef9bb` | 6.0.3 | `6.0.3` | `6.0.3.rhlw-00001` | CVE-2022-40152, GHSA-3f7h-mf4q-vrm4 |
| `RHLW-2026-36d9ed0bb47c794f` | 6.2.2 | `6.2.2` | `6.2.2.rhlw-00004` | CVE-2022-40152, GHSA-3f7h-mf4q-vrm4 |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` + `GHSA-*.json` in `advisories/`):

| CVE | affected | fixed | Upstream advisory files |
|---|---|---|---|
| CVE-2022-40152 (5.x) | <5.4.0 | 5.4.0 | `advisories/CVE-2022-40152.cve.json` |
| CVE-2022-40152 (6.x) | <6.4.0 | 6.4.0 | `advisories/CVE-2022-40152.cve.json` |
| GHSA-3f7h-mf4q-vrm4 (5.x) | `[0, 5.4.0)` | 5.4.0 | `advisories/GHSA-3f7h-mf4q-vrm4.json` |
| GHSA-3f7h-mf4q-vrm4 (6.x) | `[6.0.0, 6.4.0)` | 6.4.0 | `advisories/GHSA-3f7h-mf4q-vrm4.json` |

Version ordering: `5.0.2` < `5.0.3` < `5.0.3.rhlw-00001` < `6.0.2` < `6.0.3` < `6.0.3.rhlw-00001` < `6.1.0` < `6.2.2` < `6.2.2.rhlw-00004` < `6.4.0`.

Package: `com.fasterxml.woodstox/woodstox-core`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file (one-to-one mapping), CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_5_0_2.cdx.json` | `woodstox-core-5_0_2` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_5_0_3.cdx.json` | `woodstox-core-5_0_3` | On base — needs fix | Affected |
| `sbom_5_0_3_rhlw_00001.cdx.json` | `woodstox-core-5_0_3_rhlw_00001` | Final rhlw — Applied | All fixed |
| `sbom_6_0_2.cdx.json` | `woodstox-core-6_0_2` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_6_0_3.cdx.json` | `woodstox-core-6_0_3` | On base — needs fix | Affected |
| `sbom_6_0_3_rhlw_00001.cdx.json` | `woodstox-core-6_0_3_rhlw_00001` | Final rhlw — Applied | All fixed |
| `sbom_6_1_0.cdx.json` | `woodstox-core-6_1_0` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_6_2_2.cdx.json` | `woodstox-core-6_2_2` | On base — needs fix | Affected |
| `sbom_6_2_2_rhlw_00004.cdx.json` | `woodstox-core-6_2_2_rhlw_00004` | Final rhlw — Applied | All fixed |
| `sbom_6_4_0.cdx.json` | `woodstox-core-6_4_0` | Not on LW base — no LW remediation | No LW remediation |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only** — package version must equal `backport_base_version`; `rhlw` already-installed may upgrade to higher `rhlw` on same base (Rule 2).
 - **Vulnerabilities tab** adds visuals: **blue chip** = `Applied`, **blue border** = on base, **green border** = `rhlw` needing higher `rhlw` / cross-branch.
 - **Vulnerabilities tab `lw_fixed`/`upstream_fixed` = all fixes ≥ package version (no downgrade)** — lower versions can upgrade to highest, higher versions don't list lower-branch fixes.

| Package name | Version | CVE ID | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `com.fasterxml.woodstox/woodstox-core` | `5.0.2` | CVE-2022-40152 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [5.0.3.rhlw-00001, 6.0.3.rhlw-00001, 6.2.2.rhlw-00004]` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `5.0.3` | CVE-2022-40152 | `5.0.3` | `5.0.3.rhlw-00001` |<ul><li>**Remediation report:** `5.0.3.rhlw-00001` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [5.0.3.rhlw-00001, 6.0.3.rhlw-00001, 6.2.2.rhlw-00004]` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `5.0.3.rhlw-00001` | CVE-2022-40152 | `5.0.3` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `fixed` → `lw_fixed: [6.0.3.rhlw-00001, 6.2.2.rhlw-00004]` + `upstream_fixed: [5.4.0, 6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.0.2` | CVE-2022-40152 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [6.0.3.rhlw-00001, 6.2.2.rhlw-00004]` + `upstream_fixed: [6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.0.3` | CVE-2022-40152 | `6.0.3` | `6.0.3.rhlw-00001` |<ul><li>**Remediation report:** `6.0.3.rhlw-00001` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [6.0.3.rhlw-00001, 6.2.2.rhlw-00004]` + `upstream_fixed: [6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.0.3.rhlw-00001` | CVE-2022-40152 | `6.0.3` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `fixed` → `lw_fixed: [ 6.2.2.rhlw-00004]` + `upstream_fixed: [6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.1.0` | CVE-2022-40152 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [6.2.2.rhlw-00004]` + `upstream_fixed: [6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.2.2` | CVE-2022-40152 | `6.2.2` | `6.2.2.rhlw-00004` |<ul><li>**Remediation report:** `6.2.2.rhlw-00004` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `affected` → `lw_fixed: [6.2.2.rhlw-00004]` + `upstream_fixed: [6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.2.2.rhlw-00004` | CVE-2022-40152 | `6.2.2` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `fixed` → `lw_fixed: []` + `upstream_fixed: [6.4.0]`</li></ul></li></ul>|
| `com.fasterxml.woodstox/woodstox-core` | `6.4.0` | CVE-2022-40152 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2022-40152` `fixed`</li></ul></li></ul>|

## Cases

- **C-1 — woodstox-core-5_0_2@5.0.2:** Not on LW base — no LW remediation — No LW remediation.
- **C-2 — woodstox-core-5_0_3@5.0.3:** On base — needs fix — Affected.
- **C-3 — woodstox-core-5_0_3_rhlw_00001@5.0.3.rhlw-00001:** Final rhlw — Applied — All fixed.
- **C-4 — woodstox-core-6_0_2@6.0.2:** Not on LW base — no LW remediation — No LW remediation.
- **C-5 — woodstox-core-6_0_3@6.0.3:** On base — needs fix — Affected.
- **C-6 — woodstox-core-6_0_3_rhlw_00001@6.0.3.rhlw-00001:** Final rhlw — Applied — All fixed.
- **C-7 — woodstox-core-6_1_0@6.1.0:** Not on LW base — no LW remediation — No LW remediation.
- **C-8 — woodstox-core-6_2_2@6.2.2:** On base — needs fix — Affected.
- **C-9 — woodstox-core-6_2_2_rhlw_00004@6.2.2.rhlw-00004:** Final rhlw — Applied — All fixed.
- **C-10 — woodstox-core-6_4_0@6.4.0:** Not on LW base — no LW remediation — No LW remediation.

## References
- LW Advisories: `advisories/RHLW-2026-dd8ed0b211be109b.json`, `advisories/RHLW-2026-403d1e66c95ef9bb.json`, `advisories/RHLW-2026-36d9ed0bb47c794f.json`
- Upstream CVE/GHSA: advisories/CVE-2022-40152.cve.json, advisories/GHSA-3f7h-mf4q-vrm4.json
