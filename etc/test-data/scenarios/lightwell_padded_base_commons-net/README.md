# lightwell_padded_base_commons-net — padded bases (`3.6` → `3.6.0.rhlw-00001`)

Six of the nine bases are two-component versions (`2.0`, `3.2`, `3.3`, `3.4`, `3.5`, `3.6`), and their builds pad them to three components (`3.6.0.rhlw-00001`). So the build string does **not** start with `base + ".rhlw-"`, and suffix detection that only strips `.rhlw-N` misses it. The base must come from `backport_base_version`, or the build from `remediated_version`. One CVE, so every row is about base and build detection.

## Data
Lightwell advisories for `commons-net/commons-net`, vendored verbatim from `lightwell-osv` commit `5ed9e38` (2026-12-10). Ecosystem: `Red Hat Lightwell:Maven`.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-93c3daf552b9d6bc` | 2.0 | `0` | `2.0.0.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-ce8caf53627ada47` | 3.2 | `3.2` | `3.2.0.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-b6ad3b6e26ec332f` | 3.3 | `3.3` | `3.3.0.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-94b9703160382a25` | 3.4 | `3.4` | `3.4.0.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-20f36034f30c7a24` | 3.5 | `3.5` | `3.5.0.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-e16a7a7e33d1bd95` | 3.6 | `3.6` | `3.6.0.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-71f0bc56442456d3` | 3.7.1 | `3.7.1` | `3.7.1.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-c7216db110a73995` | 3.7.2 | `3.7.2` | `3.7.2.rhlw-00001` | CVE-2021-37533 |
| `RHLW-2026-d10068b21671906a` | 3.8.0 | `3.8.0` | `3.8.0.rhlw-00001` | CVE-2021-37533 |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` from cvelistV5 + `GHSA-*.json` from github/advisory-database):

| CVE | upstream fix bounds for `commons-net` | Upstream advisory files |
|---|---|---|
| CVE-2021-37533 | `3.9.0` | `advisories/CVE-2021-37533.cve.json`, `advisories/GHSA-cgp8-4m63-fhh5.json` |

Version ordering (Maven): `1.4.1` < `2.0` < `2.0.0.rhlw-00001` < `3.6` < `3.6.0.rhlw-00001` < `3.7` < `3.7.2` < `3.7.2.rhlw-00001` < `3.8.0` < `3.8.0.rhlw-00001` < `3.9.0`.


SBOMs — one component per file, CDX only:

| SBOM file | Component | Purpose |
|---|---|---|
| `sbom_1_4_1.cdx.json` | `commons-net-1_4_1` | Below every base — inside `2.0`'s `introduced: 0` range → upgrade (green), report `none` |
| `sbom_2_0.cdx.json` | `commons-net-2_0` | Padded base with `introduced: 0` — backport |
| `sbom_2_0_0_rhlw_00001.cdx.json` | `commons-net-2_0_0_rhlw_00001` | Padded build — Applied |
| `sbom_3_6.cdx.json` | `commons-net-3_6` | Padded base — backport |
| `sbom_3_6_0_rhlw_00001.cdx.json` | `commons-net-3_6_0_rhlw_00001` | Padded build — Applied |
| `sbom_3_7.cdx.json` | `commons-net-3_7` | Between bases, no LW range covers it — upstream only |
| `sbom_3_7_2.cdx.json` | `commons-net-3_7_2` | Three-component base (control) — backport |
| `sbom_3_8_0.cdx.json` | `commons-net-3_8_0` | Three-component base (control) — backport |
| `sbom_3_8_0_rhlw_00001.cdx.json` | `commons-net-3_8_0_rhlw_00001` | Three-component build (control) — Applied |
| `sbom_3_9_0.cdx.json` | `commons-net-3_9_0` | Upstream fixed |

## Expected — Remediation report + Vulnerabilities tab

 - Generated with `tools/lightwell-core.js` in the default `lw-range` mode (see `tools/README.md` and `lightwell_CLARIFICATION.md` §7), then hand-checked.
 - `lw_fixed`: an LW build is listed when the installed version **is** the advisory's base (backport, blue) or lies in its `[introduced, fixed)` range (upgrade, green); later builds on a base carry earlier fixes.
 - Remediation report is backport-only: `recommended` only when the installed version is on a base (or is a lower build on it).

| Version | LW base | Remediation report | Vulnerabilities tab |
|---|---|---|---|
| `1.4.1` | — | `none` | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [2.0.0.rhlw-00001 🟢]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `2.0` | `2.0` | `2.0.0.rhlw-00001` (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [2.0.0.rhlw-00001 🔵]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `2.0.0.rhlw-00001` | `2.0` | `Applied` (`applied`) | <ul><li>`CVE-2021-37533` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.6` | `3.6` | `3.6.0.rhlw-00001` (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [3.6.0.rhlw-00001 🔵]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.6.0.rhlw-00001` | `3.6` | `Applied` (`applied`) | <ul><li>`CVE-2021-37533` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.7` | — | `none` | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: []` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.7.2` | `3.7.2` | `3.7.2.rhlw-00001` (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [3.7.2.rhlw-00001 🔵]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.8.0` | `3.8.0` | `3.8.0.rhlw-00001` (`recommended`) | <ul><li>`CVE-2021-37533` `affected` → `lw_fixed: [3.8.0.rhlw-00001 🔵]` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.8.0.rhlw-00001` | `3.8.0` | `Applied` (`applied`) | <ul><li>`CVE-2021-37533` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [3.9.0]`</li></ul> |
| `3.9.0` | — | `none` | <ul><li>`CVE-2021-37533` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li></ul> |

🔵 backport (installed version is the advisory's base) · 🟢 upgrade (installed version inside the advisory's range)

## Cases

- **C-1 — Padded build detected:** `2.0.0.rhlw-00001` and `3.6.0.rhlw-00001` are `Applied`, report `applied`, and are not treated as unknown versions above the base.**
- **C-2 — Padded base recommended:** `2.0` and `3.6` → report `recommended` with the padded build (backport, blue).**
- **C-3 — `introduced: 0` on the oldest base:** `1.4.1` gets `2.0.0.rhlw-00001` as an upgrade (green), and the report stays `none`.**
- **C-4 — Gap:** `3.7` is not a base and no range covers it, so it is `affected` with `lw_fixed: []`.**
- **C-5 — Controls:** `3.7.2` and `3.8.0` (three-component bases) behave like the padded ones.**
- **C-6 — Upstream fixed:** `3.9.0` → `Fixed (upstream)`.**

## Notes and open questions

- `3.6` and `3.6.0` are equal in Maven ordering, but `3.6.0` is not a published commons-net version, so it has no SBOM. If Trustify matches bases by string, a hypothetical `3.6.0` purl would be inside the range (upgrade) but not *on* the base (no backport report). That question is still open.
- Under the lightwell-osv scoping, 3.9.0+ has no LW advisories.

## References
- LW advisories: `advisories/RHLW-2026-20f36034f30c7a24.json`, `advisories/RHLW-2026-71f0bc56442456d3.json`, `advisories/RHLW-2026-93c3daf552b9d6bc.json`, `advisories/RHLW-2026-94b9703160382a25.json`, `advisories/RHLW-2026-b6ad3b6e26ec332f.json`, `advisories/RHLW-2026-c7216db110a73995.json`, `advisories/RHLW-2026-ce8caf53627ada47.json`, `advisories/RHLW-2026-d10068b21671906a.json`, `advisories/RHLW-2026-e16a7a7e33d1bd95.json`
- Upstream CVE/GHSA: `advisories/CVE-2021-37533.cve.json`, `advisories/GHSA-cgp8-4m63-fhh5.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10)
