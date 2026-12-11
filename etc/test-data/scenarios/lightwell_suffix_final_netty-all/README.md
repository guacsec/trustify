# lightwell_suffix_final_netty-all — `.Final-rhlw-N` builds

Netty bases end in `.Final`, and their builds append `-rhlw-NNNNN` (`4.1.31.Final-rhlw-00001`). This is the `.Final-rhlw-N` suffix shape (37 advisories in lightwell-osv). Maven treats `Final` as a release qualifier, so `4.1.31.Final < 4.1.31.Final-rhlw-00001 < 4.1.32.Final`. Seven bases, one with `introduced: 0`, all fixing `CVE-2019-16869`. A second upstream CVE (`CVE-2014-0193`, 4.0 line only) is fixed by no LW advisory.

## Data
Lightwell advisories for `io.netty/netty-all`, vendored verbatim from `lightwell-osv` commit `5ed9e38` (2026-12-10). Ecosystem: `Red Hat Lightwell:Maven`.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-c0e5ce9a117d1cee` | 4.1.13.Final | `0` | `4.1.13.Final-rhlw-00001` | CVE-2019-16869 |
| `RHLW-2026-0a637e8dd13a87bc` | 4.1.17.Final | `4.1.17.Final` | `4.1.17.Final-rhlw-00001` | CVE-2019-16869 |
| `RHLW-2026-9d1279bf91f4f273` | 4.1.19.Final | `4.1.19.Final` | `4.1.19.Final-rhlw-00001` | CVE-2019-16869 |
| `RHLW-2026-ebebc485721c8b42` | 4.1.23.Final | `4.1.23.Final` | `4.1.23.Final-rhlw-00001` | CVE-2019-16869 |
| `RHLW-2026-8853b50737e596b9` | 4.1.25.Final | `4.1.25.Final` | `4.1.25.Final-rhlw-00001` | CVE-2019-16869 |
| `RHLW-2026-65acca1347c95073` | 4.1.29.Final | `4.1.29.Final` | `4.1.29.Final-rhlw-00001` | CVE-2019-16869 |
| `RHLW-2026-59cc77c727f4f36d` | 4.1.31.Final | `4.1.31.Final` | `4.1.31.Final-rhlw-00001` | CVE-2019-16869 |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` from cvelistV5 + `GHSA-*.json` from github/advisory-database):

| CVE | upstream fix bounds for `netty-all` | Upstream advisory files |
|---|---|---|
| CVE-2014-0193 | `4.0.19.Final` | `advisories/CVE-2014-0193.cve.json`, `advisories/GHSA-7vpq-g998-qpv7.json` |
| CVE-2019-16869 | `4.1.42.Final` | `advisories/CVE-2019-16869.cve.json`, `advisories/GHSA-p979-4mfw-53vg.json` |

Version ordering (Maven): `4.0.18.Final` < `4.0.19.Final` < `4.1.12.Final` < `4.1.13.Final` < `4.1.13.Final-rhlw-00001` < `4.1.17.Final` < `4.1.18.Final` < `4.1.31.Final` < `4.1.31.Final-rhlw-00001` < `4.1.32.Final` < `4.1.42.Final`.


SBOMs — one component per file, CDX only:

| SBOM file | Component | Purpose |
|---|---|---|
| `sbom_4_0_18_final.cdx.json` | `netty-all-4_0_18_final` | 4.0 line — `CVE-2014-0193` affected with **no** LW fix; `CVE-2019-16869` upgrade via `4.1.13.Final`'s `introduced: 0` range |
| `sbom_4_1_12_final.cdx.json` | `netty-all-4_1_12_final` | Below every base — inside `4.1.13.Final`'s `introduced: 0` range → upgrade, report `none` |
| `sbom_4_1_13_final.cdx.json` | `netty-all-4_1_13_final` | Base with `introduced: 0` — backport |
| `sbom_4_1_13_final_rhlw_00001.cdx.json` | `netty-all-4_1_13_final_rhlw_00001` | `.Final-rhlw-` build — Applied |
| `sbom_4_1_17_final.cdx.json` | `netty-all-4_1_17_final` | Base — backport |
| `sbom_4_1_18_final.cdx.json` | `netty-all-4_1_18_final` | Between bases — upstream only |
| `sbom_4_1_31_final.cdx.json` | `netty-all-4_1_31_final` | Highest base — backport |
| `sbom_4_1_31_final_rhlw_00001.cdx.json` | `netty-all-4_1_31_final_rhlw_00001` | `.Final-rhlw-` build — Applied |
| `sbom_4_1_42_final.cdx.json` | `netty-all-4_1_42_final` | Upstream fixed |

## Expected — Remediation report + Vulnerabilities tab

 - Generated with `tools/lightwell-core.js` in the default `lw-range` mode (see `tools/README.md` and `lightwell_CLARIFICATION.md` §7), then hand-checked.
 - `lw_fixed`: an LW build is listed when the installed version **is** the advisory's base (backport, blue) or lies in its `[introduced, fixed)` range (upgrade, green); later builds on a base carry earlier fixes.
 - Remediation report is backport-only: `recommended` only when the installed version is on a base (or is a lower build on it).

| Version | LW base | Remediation report | Vulnerabilities tab |
|---|---|---|---|
| `4.0.18.Final` | — | `none` | <ul><li>`CVE-2014-0193` `affected` → `lw_fixed: []` + `upstream_fixed: [4.0.19.Final]`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.13.Final-rhlw-00001 🟢]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.12.Final` | — | `none` | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.13.Final-rhlw-00001 🟢]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.13.Final` | `4.1.13.Final` | `4.1.13.Final-rhlw-00001` (`recommended`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.13.Final-rhlw-00001 🔵]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.13.Final-rhlw-00001` | `4.1.13.Final` | `Applied` (`applied`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.17.Final` | `4.1.17.Final` | `4.1.17.Final-rhlw-00001` (`recommended`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.17.Final-rhlw-00001 🔵]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.18.Final` | — | `none` | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: []` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.31.Final` | `4.1.31.Final` | `4.1.31.Final-rhlw-00001` (`recommended`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `affected` → `lw_fixed: [4.1.31.Final-rhlw-00001 🔵]` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.31.Final-rhlw-00001` | `4.1.31.Final` | `Applied` (`applied`) | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [4.1.42.Final]`</li></ul> |
| `4.1.42.Final` | — | `none` | <ul><li>`CVE-2014-0193` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2019-16869` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li></ul> |

🔵 backport (installed version is the advisory's base) · 🟢 upgrade (installed version inside the advisory's range)

## Cases

- **C-1 — Suffix detected:** `4.1.13.Final-rhlw-00001` and `4.1.31.Final-rhlw-00001` are builds on their bases (`Applied`, report `applied`).**
- **C-2 — Backport:** each `.Final` base → report `recommended` with its build (blue).**
- **C-3 — `introduced: 0`:** `4.1.12.Final` → `4.1.13.Final-rhlw-00001` as an upgrade (green).**
- **C-4 — Gap:** `4.1.18.Final` → `affected`, `lw_fixed: []`.**
- **C-5 — Upstream fixed:** `4.1.42.Final` → `Fixed (upstream)`.**
- **C-6 — Not fixed by LW:** `4.0.18.Final` → `CVE-2014-0193` `affected`, `lw_fixed: []`, `upstream_fixed: [4.0.19.Final]`, next to `CVE-2019-16869` with `lw_fixed: [4.1.13.Final-rhlw-00001]` (green). Report `none`, `unremediated_cves` lists both. Every `4.1.x` version shows `CVE-2014-0193` as `Fixed (upstream)`.**

## Notes and open questions

- **Upstream CVEs no RHLW advisory fixes** (searched all of lightwell-osv `5ed9e38`, withdrawn advisories included): `CVE-2014-0193` / `GHSA-7vpq-g998-qpv7` (`[4.0.0.Alpha1, 4.0.19.Final)`). Vendored from osv.dev's package listing (GHSA from github/advisory-database, CVE from cvelistV5), so the scenario is no longer one-to-one between RHLW `upstream[]` and the advisory files. These CVEs must always have `lw_fixed: []`. When affected, they stay in `unremediated_cves`, even on an LW build whose report is `applied`.
- The GHSA record also lists `io.netty:netty` and `org.jboss.netty:netty` ranges (`last_affected`). They name other packages and must not affect `netty-all`.
- Both CVE5 records (`CVE-2019-16869`, `CVE-2014-0193`) have `n/a` products, so the GHSA records are the only upstream bounds.

## References
- LW advisories: `advisories/RHLW-2026-0a637e8dd13a87bc.json`, `advisories/RHLW-2026-59cc77c727f4f36d.json`, `advisories/RHLW-2026-65acca1347c95073.json`, `advisories/RHLW-2026-8853b50737e596b9.json`, `advisories/RHLW-2026-9d1279bf91f4f273.json`, `advisories/RHLW-2026-c0e5ce9a117d1cee.json`, `advisories/RHLW-2026-ebebc485721c8b42.json`
- Upstream CVE/GHSA: `advisories/CVE-2014-0193.cve.json`, `advisories/CVE-2019-16869.cve.json`, `advisories/GHSA-7vpq-g998-qpv7.json`, `advisories/GHSA-p979-4mfw-53vg.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10)
