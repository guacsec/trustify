# lightwell_pep440_local_version_pypdf2 — `+rhlw` local version sorts above its base

## Data
One Lightwell advisory on base `3.0.1`, vendored verbatim. PyPI ecosystem, so ordering is **PEP 440**,
not Maven: a local version (`+rhlw.1`) sorts immediately **above** the release it qualifies and **below**
the next release.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-821eaab8409c2a61` | 3.0.1 | `0` | `3.0.1+rhlw.1` | CVE-2023-36464 |

Upstream (CVE-2023-36464 / GHSA-4vvm-4w3v-6mr8, vendored as `advisories/CVE-2023-36464.cve.json` + `advisories/GHSA-4vvm-4w3v-6mr8.json`):

| Coordinate | affected | fixed |
|---|---|---|
| `pkg:pypi/pypdf2` (**this scenario**) | `[2.2.0, 3.0.1]` (`last_affected`) | **none — no `fixed` event** |
| `pkg:pypi/pypdf` (different distribution) | `[3.1.0, 3.9.0)` | `3.9.0` |

> **`pypdf2` has no upstream fix.** The GHSA closes the `PyPDF2` range with `last_affected: 3.0.1`, not
> with a `fixed` event, and the CVE record says simply `PyPDF2: >= 2.2.0`. The `3.9.0` in that same GHSA
> belongs to `pypdf` — the renamed successor distribution, a different package that a `pypdf2` consumer
> cannot reach by a version bump. So `upstream_fixed` is `[]` on **every** component here, and the
> Lightwell backport `3.0.1+rhlw.1` is the only remediation that exists for this package.

PEP 440 ordering (the whole scenario depends on it):

```
2.0.0 < 2.2.0 < 3.0.0 < 3.0.1 < 3.0.1+rhlw.1 < 3.0.2
```

Two consequences of the local-version rule:

- `3.0.1+rhlw.1 > 3.0.1`, and `3.0.1` is the upstream `last_affected`, so the backport build falls
  **outside** the upstream affected range. Unlike the Maven `rhlw` cases (`lightwell_CLARIFICATION.md` §4),
  upstream raises **no false positive** against this build — PEP 440 local ordering happens to agree.
- `3.0.1+rhlw.1 < 3.0.2`, so a consumer on `3.0.2` is past the LW interval and gets no LW verdict.

Package: `pypdf2`. Ecosystem: `Red Hat Lightwell:PyPI`.

SBOMs — one component per file, CDX only:

| SBOM file | Component | Purpose | Version boundary |
|---|---|---|---|
| `sbom_2_0_0.cdx.json` | `pypdf2@2.0.0` | Below the upstream `introduced` bound — LW-only match | `2.0.0 < 2.2.0`, outside upstream; inside `[0, fixed)` |
| `sbom_3_0_0.cdx.json` | `pypdf2@3.0.0` | Inside both the upstream range and the LW interval | affected by both feeds |
| `sbom_3_0_1.cdx.json` | `pypdf2@3.0.1` | LW base **and** the upstream `last_affected` bound | on base; last upstream-affected version |
| `sbom_3_0_1_rhlw_1.cdx.json` | `pypdf2@3.0.1+rhlw.1` | PEP 440 local version — the backport | sorts above `3.0.1`, so above `last_affected` too |
| `sbom_3_0_2.cdx.json` | `pypdf2@3.0.2` | Above the local version | `3.0.1+rhlw.1 < 3.0.2`; outside every range |

## Expected — Remediation report + Vulnerabilities tab

 - Validated via `GET /sbom/{uuid}/advisory` (`SbomStatus.fixed_versions` → `fixed_in`) and `POST /purl/recommend` (`remediations[].data.fixed`).
 - **Remediation report is backport-only** — the component version must equal a `backport_base_version` (or be an `rhlw` build on one), and a CVE earns a row only if that base's advisory documents it (Rule 3).
 - **Vulnerabilities tab** consolidates both feeds. Here the upstream side contributes nothing, so `upstream_fixed` is always `[]`.
 - **Visuals:** **blue chip** = `Applied`; **blue border** = LW fix on the component's own base; **green border** = cross-branch LW fix.

| Package name | Version | CVE ID (remediated by backport) | LW base | LW fixed | Expected outcome |
|---|---|---|---|---|---|
| `pypdf2` | `2.0.0` | — (none remediable by backport) | — (no matching base) | — (cross-branch only) |<ul><li>**Remediation report:** `none` — `2.0.0` is not a `backport_base_version`, so `CVE-2023-36464` gets **no backport row** despite being `affected`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-36464` `affected` → `lw_fixed: [3.0.1+rhlw.1]` + `upstream_fixed: []` — **green border** (cross-branch — base `3.0.1`) — **LW-only**: upstream does not range over `2.0.0`</li></ul> — per `expected-remediation.json#sbom_2_0_0.cdx.json`</li></ul>|
| `pypdf2` | `3.0.0` | — (none remediable by backport) | — (no matching base) | — (cross-branch only) |<ul><li>**Remediation report:** `none` — `3.0.0` is not a `backport_base_version`, so `CVE-2023-36464` gets **no backport row** despite being `affected`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-36464` `affected` → `lw_fixed: [3.0.1+rhlw.1]` + `upstream_fixed: []` — **green border** (cross-branch — base `3.0.1`)</li></ul> — per `expected-remediation.json#sbom_3_0_0.cdx.json`</li></ul>|
| `pypdf2` | `3.0.1` | • `CVE-2023-36464` | `3.0.1` | `3.0.1+rhlw.1` |<ul><li>**Remediation report:** `3.0.1+rhlw.1` (`status: recommended`) **blue border** for `CVE-2023-36464` (own base `3.0.1`)</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-36464` `affected` → `lw_fixed: [3.0.1+rhlw.1]` + `upstream_fixed: []` — **blue border** (own base `3.0.1`)</li></ul> — per `expected-remediation.json#sbom_3_0_1.cdx.json`</li></ul>|
| `pypdf2` | `3.0.1+rhlw.1` | • `CVE-2023-36464` | `3.0.1` | — |<ul><li>**Remediation report:** `Applied` (`status: applied`) **blue chip** for `CVE-2023-36464` — highest build on base `3.0.1`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-36464` `fixed` → `display: Applied` **blue chip**, `lw_fixed: []` + `upstream_fixed: []` — and no upstream false positive, since `3.0.1+rhlw.1` sorts above the `last_affected` bound `3.0.1`</li></ul> — per `expected-remediation.json#sbom_3_0_1_rhlw_1.cdx.json`</li></ul>|
| `pypdf2` | `3.0.2` | — (none remediable by backport) | — (no matching base) | — |<ul><li>**Remediation report:** `none` — nothing affected at `3.0.2`</li><li>**Vulnerabilities tab:** <ul><li>`CVE-2023-36464` `fixed` → `display: Not affected (upstream)`, `lw_fixed: []`, `upstream_fixed: []` — past `last_affected` and past the LW interval; note this is **not** an upstream fix, only the end of the documented range</li></ul> — per `expected-remediation.json#sbom_3_0_2.cdx.json`</li></ul>|

## Cases

- **C-1 — Below the upstream range, LW-only:** `pypdf2@2.0.0` is below upstream `introduced: 2.2.0`, so upstream does not consider it affected. The LW advisory uses `introduced: "0"`, so `2.0.0` still falls inside `[0, 3.0.1+rhlw.1)` and reports `affected` with `lw_fixed: [3.0.1+rhlw.1]`. **Remediation report:** `none` — `2.0.0` is not a `backport_base_version`. This is the `§5` cross-branch shape, and the only row in the scenario where the two feeds disagree.

- **C-2 — Affected by both feeds, still no backport:** `pypdf2@3.0.0` sits inside the upstream range `[2.2.0, 3.0.1]` *and* the LW interval. Both agree it is vulnerable, yet the **Remediation report** is still `none`: `3.0.0` is not the LW base, and the report is backport-only. The tab offers `3.0.1+rhlw.1` as a green-border candidate; nothing upstream can be offered because no upstream fix exists.

- **C-3 — Base and `last_affected` coincide:** `pypdf2@3.0.1` is simultaneously the LW `backport_base_version` and the upstream `last_affected` bound. `last_affected` is **inclusive**, so `3.0.1` is affected (contrast with a `fixed` bound, which would be exclusive and make it clean). **Remediation report:** `3.0.1+rhlw.1` **blue border**.

- **C-4 — Local version applied, and no upstream false positive:** `pypdf2@3.0.1+rhlw.1` carries the backport → `Applied` **blue chip**. Worth contrasting with the Maven scenarios: there, an `rhlw` build stays inside the upstream range and upstream keeps reporting it (`§4`). Here PEP 440 puts `3.0.1+rhlw.1` above `3.0.1 = last_affected`, so upstream drops it too. Both feeds agree the build is clean — for different reasons.

- **C-5 — Above the local version:** `pypdf2@3.0.2` is past `3.0.1+rhlw.1`, so it is outside the LW interval, and past `last_affected: 3.0.1`, so outside the upstream range. No verdict from either feed and no remediation. The `display` is `Not affected (upstream)` rather than `Fixed (upstream)`: the range simply ended, and no upstream release ever fixed `pypdf2`.

## Notes on the expectation fields

- `upstream_fixed` is `[]` in every row — not an omission. The matching coordinate (`pkg:pypi/pypdf2`) has no `fixed` event anywhere in the upstream data. A previous revision of this file claimed `upstream_fixed: ["3.0.2"]`; no advisory states that, and PyPDF2 `3.0.2` was never released.
- `remediated_cves` / `unremediated_cves` scope the report row per CVE (Rule 3), as in `lightwell_jackson_databind`. With a single CVE the distinction is small, but it keeps the shape uniform across scenarios.
- `display: Not affected (upstream)` is used where other scenarios use `Fixed (upstream)`, because there is no upstream fix to point at.

## References
- LW advisory: [`RHLW-2026-821eaab8409c2a61`](https://github.com/project-lightwell/lightwell-osv/blob/main/advisories/RHLW-2026-821eaab8409c2a61.json)
- Upstream: `advisories/CVE-2023-36464.cve.json` (cvelistV5) + `advisories/GHSA-4vvm-4w3v-6mr8.json` (GHSA OSV record)
- Rules: `../expected_results.md` §7; clarifications: `../lightwell_CLARIFICATION.md` §4 (upstream disagreement), §5 (cross-branch)
