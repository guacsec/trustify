# lightwell_superseded_rebuild_assertj — a superseded build re-fixing the same CVE

## Data
Lightwell advisories on base(s), vendored verbatim. 0 advisory(ies) with `introduced: "0"` (`[0, fixed)`) where applicable.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-e6ec7dddaa32b002` | 3.24.2 | `3.24.2` | `3.24.2.rhlw-00001` | CVE-2026-24400, GHSA-rqfh-9r24-8c9r |
| `RHLW-2026-6c476562c22a0e5c` | 3.24.2 | `3.24.2` | `3.24.2.rhlw-00002` | CVE-2026-24400, GHSA-rqfh-9r24-8c9r |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` + `GHSA-*.json` in `advisories/`):

| CVE | affected | fixed | Upstream advisory files |
|---|---|---|---|
| CVE-2026-24400 | `>=1.4.0, <3.27.7` | 3.27.7 | `advisories/CVE-2026-24400.cve.json` + `advisories/GHSA-rqfh-9r24-8c9r.json` |

Version ordering: `3.24.1` < `3.24.2` < `3.24.2.rhlw-00001` < `3.24.2.rhlw-00002` < `3.25.0`.

Package: `org.assertj/assertj-core`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file (one-to-one mapping), CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_3_24_1.cdx.json` | `assertj-core-3_24_1` | Not on LW base — no LW remediation | No LW remediation |
| `sbom_3_24_2.cdx.json` | `assertj-core-3_24_2` | On base — needs fix | Affected |
| `sbom_3_24_2_rhlw_00001.cdx.json` | `assertj-core-3_24_2_rhlw_00001` | On base — needs fix | All fixed |
| `sbom_3_24_2_rhlw_00002.cdx.json` | `assertj-core-3_24_2_rhlw_00002` | Final rhlw — Applied | All fixed |
| `sbom_3_25_0.cdx.json` | `assertj-core-3_25_0` | Not on LW base — no LW remediation | No LW remediation |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only** — package version must equal `backport_base_version`; `rhlw` already-installed may upgrade to higher `rhlw` on same base (Rule 2).
 - **Vulnerabilities tab** adds visuals: **blue chip** = `Applied`, **blue border** = on base, **green border** = `rhlw` needing higher `rhlw` / cross-branch.

| Package name | Version | CVE ID | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `org.assertj/assertj-core` | `3.24.1` | CVE-2026-24400 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-24400` `affected` → `lw_fixed: [3.24.2.rhlw-00001, 3.24.2.rhlw-00002]` + `upstream_fixed: [3.27.7]`</li></ul></li></ul>|
| `org.assertj/assertj-core` | `3.24.2` | CVE-2026-24400 | `3.24.2` | `3.24.2.rhlw-00002` |<ul><li>**Remediation report:** `3.24.2.rhlw-00002` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-24400` `affected` → `lw_fixed: [3.24.2.rhlw-00001, 3.24.2.rhlw-00002]` + `upstream_fixed: [3.27.7]`</li></ul></li></ul>|
| `org.assertj/assertj-core` | `3.24.2.rhlw-00001` | CVE-2026-24400 | `3.24.2` | `3.24.2.rhlw-00002` |<ul><li>**Remediation report:** `3.24.2.rhlw-00002` (`recommended`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-24400` `fixed` → `upstream_fixed: [3.27.7]`</li></ul></li></ul>|
| `org.assertj/assertj-core` | `3.24.2.rhlw-00002` | CVE-2026-24400 | `3.24.2` | `—` |<ul><li>**Remediation report:** `Applied` (`status: applied`, `lw_fixed: []`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-24400` `fixed` → `lw_fixed: []` + `upstream_fixed: [3.27.7]`</li></ul></li></ul>|
| `org.assertj/assertj-core` | `3.25.0` | CVE-2026-24400 | `—` | `—` |<ul><li>**Remediation report:** `none` (no LW remediation — package version ≠ `backport_base_version`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-24400` `affected` → `lw_fixed: []` + `upstream_fixed: [3.27.7]`</li></ul></li></ul>|

## Cases

- **C-1 — assertj-core-3_24_1@3.24.1:** Not on LW base — no LW remediation — No LW remediation.
- **C-2 — assertj-core-3_24_2@3.24.2:** On base — needs fix — Affected.
- **C-3 — assertj-core-3_24_2_rhlw_00001@3.24.2.rhlw-00001:** On base — needs fix — All fixed.
- **C-4 — assertj-core-3_24_2_rhlw_00002@3.24.2.rhlw-00002:** Final rhlw — Applied — All fixed.
- **C-5 — assertj-core-3_25_0@3.25.0:** Not on LW base — no LW remediation — No LW remediation.

## References
- LW Advisories: `advisories/RHLW-2026-e6ec7dddaa32b002.json`, `advisories/RHLW-2026-6c476562c22a0e5c.json`
- Upstream CVE/GHSA: advisories/CVE-2026-24400.cve.json, advisories/GHSA-rqfh-9r24-8c9r.json
