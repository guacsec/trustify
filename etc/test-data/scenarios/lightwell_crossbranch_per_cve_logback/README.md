# lightwell_crossbranch_per_cve_logback — cross-branch suppression is per CVE, not per advisory

## Data
Lightwell advisories on base(s), vendored verbatim. 3 advisory(ies) with `introduced: "0"` (`[0, fixed)`) where applicable.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-07e5370d09e5a6f8` | 1.5.9 | `0` | `1.5.9.rhlw-00031` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532, GHSA-pr98-23f8-jwxv, GHSA-6v67-2wr5-gvf4, GHSA-jhq6-gfmj-v8fx |
| `RHLW-2026-666a4e7d1066f856` | 1.5.16 | `0` | `1.5.16.rhlw-00002` | CVE-2026-10532, GHSA-jhq6-gfmj-v8fx |
| `RHLW-2026-730f8211b080b586` | 1.5.18 | `0` | `1.5.18.rhlw-00003` | CVE-2026-1225 |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` + `GHSA-*.json` in `advisories/`):

| CVE | affected | fixed | Upstream advisory files |
|---|---|---|---|
| CVE-2024-12798 | 0.1 - 1.3.14, 1.4.0 - 1.5.12 | 1.3.15, 1.5.13 | `advisories/CVE-2024-12798.cve.json` + `advisories/GHSA-pr98-23f8-jwxv.json` |
| CVE-2024-12801 | 0.1 - 1.3.14, 1.4.0 - 1.5.12 | 1.3.15, 1.5.13 | `advisories/CVE-2024-12801.cve.json` + `advisories/GHSA-6v67-2wr5-gvf4.json` |
| CVE-2026-10532 | 0 - 1.5.33 | 1.5.34 | `advisories/CVE-2026-10532.cve.json` + `advisories/GHSA-jhq6-gfmj-v8fx.json` |
| CVE-2026-1225 | 0.9.20 - 1.5.24 | 1.5.25 | `advisories/CVE-2026-1225.cve.json` |

Version ordering: `1.5.8` < `1.5.9` < `1.5.9.rhlw-00031` < `1.5.16` < `1.5.16.rhlw-00002` < `1.5.16.rhlw-00022` < `1.5.18` < `1.5.18.rhlw-00003` < `1.5.19`.

Package: `ch.qos.logback/logback-core`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file (one-to-one mapping), CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_1_5_8.cdx.json` | `logback-core-1_5_8` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_1_5_9.cdx.json` | `logback-core-1_5_9` | On base — needs fix | Affected |
| `sbom_1_5_9_rhlw_00031.cdx.json` | `logback-core-1_5_9_rhlw_00031` | Final rhlw — Applied | Fixed for base-`1.5.9` CVEs; CVE-2026-1225 still affected (cross-branch) |
| `sbom_1_5_16.cdx.json` | `logback-core-1_5_16` | On base — needs fix | Affected |
| `sbom_1_5_16_rhlw_00002.cdx.json` | `logback-core-1_5_16_rhlw_00002` | Final rhlw — Applied | CVE-2026-10532 fixed; CVE-2026-1225 still affected (cross-branch) |
| `sbom_1_5_16_rhlw_00022.cdx.json` | `logback-core-1_5_16_rhlw_00022` | Higher than fix — no remediation | No LW remediation |
| `sbom_1_5_18.cdx.json` | `logback-core-1_5_18` | On base — needs fix | Affected |
| `sbom_1_5_18_rhlw_00003.cdx.json` | `logback-core-1_5_18_rhlw_00003` | Final rhlw — Applied | CVE-2026-1225 fixed; CVE-2026-10532 still affected (upstream only) |
| `sbom_1_5_19.cdx.json` | `logback-core-1_5_19` | Not on LW base — no LW remediation | No LW remediation; CVE-2026-10532 + CVE-2026-1225 still affected upstream |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only** — package version must equal `backport_base_version`; `rhlw` already-installed may upgrade to higher `rhlw` on same base (Rule 2).
 - **Vulnerabilities tab** adds visuals: **blue chip** = `Applied`, **blue border** = on base, **green border** = `rhlw` needing higher `rhlw` / cross-branch.

| Package name | Version | CVE ID | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `ch.qos.logback/logback-core` | `1.5.8` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532, CVE-2026-1225 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2024-12798` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2024-12801` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2026-10532` `affected` → `lw_fixed: [1.5.9.rhlw-00031, 1.5.16.rhlw-00002]` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.9` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 | `1.5.9` | `1.5.9.rhlw-00031` |<ul><li>**Remediation report:** `1.5.9.rhlw-00031` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2024-12798` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2024-12801` `affected` → `lw_fixed: [1.5.9.rhlw-00031]` + `upstream_fixed: [1.3.15, 1.5.13]`</li><li>`CVE-2026-10532` `affected` → `lw_fixed: [1.5.9.rhlw-00031, 1.5.16.rhlw-00002]` + `upstream_fixed: [1.5.34]`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.9` | CVE-2026-1225 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version` for this CVE)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]` *(cross-branch, `1.5.18` base)*</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.9.rhlw-00031` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 | `1.5.9` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2024-12798` `fixed` → `display: Applied`, `lw_fixed: []` + `upstream_fixed: [1.3.15, 1.5.13]` (still inside the upstream range)</li><li>`CVE-2024-12801` `fixed` → `display: Applied`, `lw_fixed: []` + `upstream_fixed: [1.3.15, 1.5.13]` (still inside the upstream range)</li><li>`CVE-2026-10532` `fixed` → `display: Applied`, `lw_fixed: []` + `upstream_fixed: [1.5.34]` — the same-base fix overrides the cross-branch `1.5.16.rhlw-00002` advisory for this CVE</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.9.rhlw-00031` | CVE-2026-1225 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version` for this CVE)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]` *(cross-branch, `1.5.18` base — not overridden, because the `1.5.9` advisory does not cover this CVE)*</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.16` | CVE-2026-10532 | `1.5.16` | `1.5.16.rhlw-00002` |<ul><li>**Remediation report:** `1.5.16.rhlw-00002` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-10532` `affected` → `lw_fixed: [1.5.16.rhlw-00002]` + `upstream_fixed: [1.5.34]` (`1.5.9.rhlw-00031` < `1.5.16`, outside its range)</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.16` | CVE-2026-1225 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version` for this CVE)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]`</li><li>`CVE-2024-12798`, `CVE-2024-12801` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []` + `upstream_fixed: []` — at or above upstream fixed `1.5.13`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.16.rhlw-00002` | CVE-2026-10532 | `1.5.16` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-10532` `fixed` → `display: Applied`, `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.16.rhlw-00002` | CVE-2026-1225 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version` for this CVE)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]`</li><li>`CVE-2024-12798`, `CVE-2024-12801` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []` + `upstream_fixed: []`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.16.rhlw-00022` | CVE-2026-10532, CVE-2026-1225 | `1.5.16` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`, and it is already above the `1.5.16` fix)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-10532` `fixed` → `lw_fixed: []` + `upstream_fixed: [1.5.34]` — later build on base `1.5.16`, above `1.5.16.rhlw-00002`, so it already includes the fix</li><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]`</li><li>`CVE-2024-12798`, `CVE-2024-12801` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []` + `upstream_fixed: []`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.18` | CVE-2026-1225 | `1.5.18` | `1.5.18.rhlw-00003` |<ul><li>**Remediation report:** `1.5.18.rhlw-00003` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-1225` `affected` → `lw_fixed: [1.5.18.rhlw-00003]` + `upstream_fixed: [1.5.25]`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.18` | CVE-2026-10532 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version` for this CVE)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]` — both LW builds (`1.5.9.rhlw-00031`, `1.5.16.rhlw-00002`) are below `1.5.18`</li><li>`CVE-2024-12798`, `CVE-2024-12801` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []` + `upstream_fixed: []`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.18.rhlw-00003` | CVE-2026-1225 | `1.5.18` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-1225` `fixed` → `display: Applied`, `lw_fixed: []` + `upstream_fixed: [1.5.25]`</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.18.rhlw-00003` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version` for these CVEs)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2024-12798`, `CVE-2024-12801` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]` — the `1.5.18` advisory covers only `CVE-2026-1225`, so the build is still vulnerable to this CVE</li></ul></li></ul>|
| `ch.qos.logback/logback-core` | `1.5.19` | CVE-2024-12798, CVE-2024-12801, CVE-2026-10532, CVE-2026-1225 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2024-12798`, `CVE-2024-12801` `fixed` → `display: Fixed (upstream)`, `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-10532` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.34]`</li><li>`CVE-2026-1225` `affected` → `lw_fixed: []` + `upstream_fixed: [1.5.25]` (upstream affected up to `1.5.24`)</li></ul></li></ul>|

## Cases

- **C-1 — logback-core-1_5_8@1.5.8:** Not on LW base — no LW remediation — No LW remediation.
- **C-2 — logback-core-1_5_9@1.5.9:** On base — needs fix — Affected.
- **C-3 — logback-core-1_5_9_rhlw_00031@1.5.9.rhlw-00031:** Final rhlw — Applied — fixed for base-`1.5.9` CVEs; CVE-2026-1225 still affected.
- **C-4 — logback-core-1_5_16@1.5.16:** On base — needs fix — Affected.
- **C-5 — logback-core-1_5_16_rhlw_00002@1.5.16.rhlw-00002:** Final rhlw — Applied — CVE-2026-10532 fixed; CVE-2026-1225 still affected.
- **C-6 — logback-core-1_5_16_rhlw_00022@1.5.16.rhlw-00022:** Higher than fix — no remediation — No LW remediation.
- **C-7 — logback-core-1_5_18@1.5.18:** On base — needs fix — Affected.
- **C-8 — logback-core-1_5_18_rhlw_00003@1.5.18.rhlw-00003:** Final rhlw — Applied — CVE-2026-1225 fixed; CVE-2026-10532 still affected.
- **C-9 — logback-core-1_5_19@1.5.19:** Not on LW base — no LW remediation — No LW remediation; CVE-2026-10532 and CVE-2026-1225 still affected upstream.

## References
- LW Advisories: `advisories/RHLW-2026-07e5370d09e5a6f8.json`, `advisories/RHLW-2026-666a4e7d1066f856.json`, `advisories/RHLW-2026-730f8211b080b586.json`
- Upstream CVE/GHSA: advisories/CVE-2024-12798.cve.json, advisories/CVE-2024-12801.cve.json, advisories/CVE-2026-10532.cve.json, advisories/CVE-2026-1225.cve.json, advisories/GHSA-6v67-2wr5-gvf4.json, advisories/GHSA-jhq6-gfmj-v8fx.json, advisories/GHSA-pr98-23f8-jwxv.json