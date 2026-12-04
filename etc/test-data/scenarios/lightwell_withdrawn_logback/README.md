# lightwell_withdrawn_logback — a withdrawn advisory contributes nothing

## Data
Two Lightwell advisories on the **same base** `1.5.16` for `ch.qos.logback:logback-classic`, vendored
verbatim. One is withdrawn and must be treated as if it were never published (Rule 6).

| Advisory | state | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|---|
| `RHLW-2026-96d3ee80fb77c7d0` | **withdrawn** `2026-11-25T16:26:16Z` | 1.5.16 | `0` | `1.5.16.rhlw-00002` | CVE-2026-10532 |
| `RHLW-2026-4f8afe0cda7c5f03` | active (published `2026-11-05`) | 1.5.16 | `0` | `1.5.16.rhlw-00003` | CVE-2026-104721, CVE-2026-19880 |

> **The withdrawn advisory is absent, not merely superseded.** It contributes no interval, no base, no
> build and no CVE. Concretely: `1.5.16.rhlw-00002` must never appear as a `fixed_version` or inside any
> `lw_fixed`, and `CVE-2026-10532` must produce **no row at all**. `expected-remediation.json`
> states this twice — once in the top-level `withdrawn` block, and once per component via `absent_cves`.

Upstream records (vendored in `advisories/`):

| CVE | targets | affected | fixed | files |
|---|---|---|---|---|
| CVE-2026-104721 | `ch.qos.logback:logback-classic` | `[0.9.14, 1.6.5)` | 1.6.5 | `advisories/CVE-2026-104721.cve.json` (no GHSA — not in OSV) |
| CVE-2026-19880 | `ch.qos.logback:logback-classic` | `[0.9.14, 1.6.3)` | 1.6.3 | `advisories/CVE-2026-19880.cve.json` (no GHSA — not in OSV) |
| CVE-2026-10532 | **`ch.qos.logback:logback-core`** — a different artifact | `[0, 1.5.34)` | 1.5.34 | `advisories/CVE-2026-10532.cve.json` + `advisories/GHSA-jhq6-gfmj-v8fx.json` |

> Note the second row: `CVE-2026-10532`'s own upstream record targets **`logback-core`**, not
> `logback-classic`. So the withdrawn Lightwell advisory was the *only* thing linking that CVE to this
> package. That makes the test sharp — if `withdrawn` were ignored, a row for it would appear with
> `lw_fixed: [1.5.16.rhlw-00002]`; honouring `withdrawn` is the only way to get no row.

Maven ordering:

```
1.5.15 < 1.5.16 < 1.5.16.rhlw-00002 < 1.5.16.rhlw-00003 < 1.5.17 < 1.6.3 < 1.6.5
```

Package: `ch.qos.logback:logback-classic`. Ecosystem: `Red Hat Lightwell:Maven`.

SBOMs — one component per file, CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_1_5_15.cdx.json` | `logback-classic@1.5.15` | Below the LW base | inside `[0, fixed)`, below base |
| `sbom_1_5_16.cdx.json` | `logback-classic@1.5.16` | The LW base | on base |
| `sbom_1_5_16_rhlw_00002.cdx.json` | `logback-classic@1.5.16.rhlw-00002` | **The withdrawn advisory's build** — installed, but no longer a documented fix | inside `[0, 1.5.16.rhlw-00003)` |
| `sbom_1_5_16_rhlw_00003.cdx.json` | `logback-classic@1.5.16.rhlw-00003` | The active build — `Applied` | at the active fixed bound |
| `sbom_1_5_17.cdx.json` | `logback-classic@1.5.17` | Above the LW line, still upstream-affected | past `[0, fixed)`, inside upstream |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only**, scoped per CVE to the advisories on the component's own base (Rule 3).
 - **The base is derived from the version string** by stripping the `rhlw` suffix, so `1.5.16.rhlw-00002` still maps to base `1.5.16` even though the advisory that produced it is withdrawn.
 - **Visuals:** **blue chip** = `Applied`; **blue border** = fix on the component's own base; **green border** = an `rhlw` build needing a higher `rhlw`.

| Package name | Version | CVE ID (remediated by backport) | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `ch.qos.logback:logback-classic` | `1.5.15` | — (none remediable by backport) | — (no active advisory on `1.5.15`) | — |<ul><li>**Remediation report:** `none` — no **active** advisory has `backport_base_version` = `1.5.15`, so `CVE-2026-104721`, `CVE-2026-19880` get no backport row despite being `affected`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-104721` `affected` → `lw_fixed: [1.5.16.rhlw-00003]` + `upstream_fixed: [1.6.5]` — **green border** (installed `1.5.15` is not the LW base `1.5.16` — cross-branch)</li><li>`CVE-2026-19880` `affected` → `lw_fixed: [1.5.16.rhlw-00003]` + `upstream_fixed: [1.6.3]` — **green border** (installed `1.5.15` is not the LW base `1.5.16` — cross-branch)</li><li>`CVE-2026-10532` → **no row** (`absent_cves`) — its only link to this package was the withdrawn advisory</li></ul> — per `expected-remediation.json#sbom_1_5_15.cdx.json`</li></ul>|
| `ch.qos.logback:logback-classic` | `1.5.16` | • `CVE-2026-104721`<br>• `CVE-2026-19880` | `1.5.16` | `1.5.16.rhlw-00003` |<ul><li>**Remediation report:** `1.5.16.rhlw-00003` (`status: recommended`) **blue border** (installed version is the base `1.5.16`) for `CVE-2026-104721`, `CVE-2026-19880` on base `1.5.16`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-104721` `affected` → `lw_fixed: [1.5.16.rhlw-00003]` + `upstream_fixed: [1.6.5]` — **blue border** (installed version *is* the LW base `1.5.16`)</li><li>`CVE-2026-19880` `affected` → `lw_fixed: [1.5.16.rhlw-00003]` + `upstream_fixed: [1.6.3]` — **blue border** (installed version *is* the LW base `1.5.16`)</li><li>`CVE-2026-10532` → **no row** (`absent_cves`) — its only link to this package was the withdrawn advisory</li></ul> — per `expected-remediation.json#sbom_1_5_16.cdx.json`</li></ul>|
| `ch.qos.logback:logback-classic` | `1.5.16.rhlw-00002` | • `CVE-2026-104721`<br>• `CVE-2026-19880` | `1.5.16` | `1.5.16.rhlw-00003` |<ul><li>**Remediation report:** `1.5.16.rhlw-00003` (`status: recommended`) **green border** (installed `rhlw` needs a higher `rhlw`) for `CVE-2026-104721`, `CVE-2026-19880` on base `1.5.16`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-104721` `affected` → `lw_fixed: [1.5.16.rhlw-00003]` + `upstream_fixed: [1.6.5]` — **green border** (installed `rhlw` build needs a higher `rhlw` on base `1.5.16`)</li><li>`CVE-2026-19880` `affected` → `lw_fixed: [1.5.16.rhlw-00003]` + `upstream_fixed: [1.6.3]` — **green border** (installed `rhlw` build needs a higher `rhlw` on base `1.5.16`)</li><li>`CVE-2026-10532` → **no row** (`absent_cves`) — its only link to this package was the withdrawn advisory</li></ul> — per `expected-remediation.json#sbom_1_5_16_rhlw_00002.cdx.json`</li></ul>|
| `ch.qos.logback:logback-classic` | `1.5.16.rhlw-00003` | • `CVE-2026-104721`<br>• `CVE-2026-19880` | `1.5.16` | — |<ul><li>**Remediation report:** `Applied` (`status: applied`) **blue chip** for `CVE-2026-104721`, `CVE-2026-19880` — highest **active** build on base `1.5.16`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-104721` `fixed` → `display: Applied` **blue chip**, `lw_fixed: []` + `upstream_fixed: [1.6.5]` (upstream still ranges over this build — §4)</li><li>`CVE-2026-19880` `fixed` → `display: Applied` **blue chip**, `lw_fixed: []` + `upstream_fixed: [1.6.3]` (upstream still ranges over this build — §4)</li><li>`CVE-2026-10532` → **no row** (`absent_cves`) — its only link to this package was the withdrawn advisory</li></ul> — per `expected-remediation.json#sbom_1_5_16_rhlw_00003.cdx.json`</li></ul>|
| `ch.qos.logback:logback-classic` | `1.5.17` | — (none remediable by backport) | — (no active advisory on `1.5.17`) | — |<ul><li>**Remediation report:** `none` — no **active** advisory has `backport_base_version` = `1.5.17`, so `CVE-2026-104721`, `CVE-2026-19880` get no backport row despite being `affected`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2026-104721` `affected` → `lw_fixed: []` + `upstream_fixed: [1.6.5]` — no LW candidate, upstream upgrade only</li><li>`CVE-2026-19880` `affected` → `lw_fixed: []` + `upstream_fixed: [1.6.3]` — no LW candidate, upstream upgrade only</li><li>`CVE-2026-10532` → **no row** (`absent_cves`) — its only link to this package was the withdrawn advisory</li></ul> — per `expected-remediation.json#sbom_1_5_17.cdx.json`</li></ul>|

## Cases

- **C-1 — Below the base:** `logback-classic@1.5.15` is inside the active `[0, 1.5.16.rhlw-00003)` interval and inside both upstream ranges. **Remediation report:** `none` — `1.5.15` is not a `backport_base_version`. The tab offers `1.5.16.rhlw-00003` as a candidate.

- **C-2 — On the base:** `logback-classic@1.5.16`. **Remediation report:** `1.5.16.rhlw-00003` **blue border** for both CVEs. The withdrawn `1.5.16.rhlw-00002` is *not* offered, and is not even considered when picking the highest build on the base.

- **C-3 — The withdrawn build is installed (the core case):** `logback-classic@1.5.16.rhlw-00002` is the version the *withdrawn* advisory produced. Because that advisory is absent, this build is just an ordinary version string that happens to carry an `rhlw` suffix — it carries **no** documented fix. Both CVEs remain `affected`, and the report recommends `1.5.16.rhlw-00003` **green border**. Note what must *not* happen: no `Applied` chip for `CVE-2026-10532`, and no row for that CVE at all.

- **C-4 — The active build:** `logback-classic@1.5.16.rhlw-00003` carries both CVEs → `Applied` **blue chip**. `upstream_fixed` stays populated (`1.6.5` / `1.6.3`) because upstream has no notion of the `rhlw` suffix and still ranges over this build — the `§4` false positive.

- **C-5 — Past the LW line:** `logback-classic@1.5.17` sorts above `1.5.16.rhlw-00003`, so it is outside the LW interval and gets no LW verdict — but it is still inside both upstream ranges (`< 1.6.3` / `< 1.6.5`). `lw_fixed: []`, **Remediation report:** `none`. Moving *forward* off the backport line loses the backport without gaining the upstream fix.

## How Rule 6 is encoded

Three independent assertions, so a regression cannot pass quietly:

1. Top-level `withdrawn.versions_never_recommended` lists `1.5.16.rhlw-00002`. The generator asserts that string appears nowhere in any `remediation_report` or `vulnerabilities` block.
2. Top-level `withdrawn.suppressed_cves` and per-component `absent_cves` list `CVE-2026-10532` — it must not appear as a key in any `vulnerabilities` map.
3. `remediation_report.fixed_version` on base `1.5.16` is `1.5.16.rhlw-00003`, chosen as the highest **active** build. If the withdrawn advisory were counted it would still lose the max() comparison, so this assertion alone is weak — which is exactly why assertions 1 and 2 exist.

## References
- LW advisories: [`RHLW-2026-4f8afe0cda7c5f03`](https://github.com/project-lightwell/lightwell-osv/blob/main/advisories/RHLW-2026-4f8afe0cda7c5f03.json) (active), [`RHLW-2026-96d3ee80fb77c7d0`](https://github.com/project-lightwell/lightwell-osv/blob/main/advisories/RHLW-2026-96d3ee80fb77c7d0.json) (**withdrawn**)
- Upstream: `advisories/CVE-*.cve.json` (cvelistV5) + `advisories/GHSA-jhq6-gfmj-v8fx.json`
- Rules: `../expected_results.md` §10 and Rule 6; clarifications: `../lightwell_CLARIFICATION.md` §6 (withdrawn lifecycle), §3 (base gains a new CVE)
