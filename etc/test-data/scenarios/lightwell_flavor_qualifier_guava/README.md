# lightwell_flavor_qualifier_guava — `-jre` / `-android` flavours, builds that sort below their base, padded bases

Guava publishes every release in two flavours, `X.Y.Z-jre` and `X.Y.Z-android`, and in Maven ordering the two interleave (`32.0.0-android < 32.0.0-jre`). Upstream GHSA ranges use the `-android` fix (`fixed: 32.0.0-android`), and most `-jre` LW advisories use `introduced: "0"`, so their range also covers every `-android` version. This scenario pins down that LW builds of one flavour are **never** recommended for the other flavour. It also covers the flavoured build shape `X.Y.Z.jre-rhlw-N`. When the last component is non-zero, Maven sorts that build **below** its base (`33.2.1.jre-rhlw-00001 < 33.2.1-jre`, `30.1.1.android-rhlw-00002 < 30.1.1-android`). It also covers padded bases (`19.0` → `19.0.0.rhlw-00001`, `28.2-jre` → `28.2.0.jre-rhlw-00001`).

## Data
Lightwell advisories for `com.google.guava/guava`, vendored verbatim from `lightwell-osv` commit `5ed9e38` (2026-12-10). Ecosystem: `Red Hat Lightwell:Maven`.

| Advisory | base | introduced | fixed | upstream CVEs |
|---|---|---|---|---|
| `RHLW-2026-19a4c1f478f28da2` | 19.0 | `0` | `19.0.0.rhlw-00001` | CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 |
| `RHLW-2026-2659983f02741e63` | 20.0 | `20.0` | `20.0.0.rhlw-00001` | CVE-2018-10237, CVE-2023-2976, CVE-2026-102554 |
| `RHLW-2026-ec31891abee5e153` | 28.2-jre | `28.2-jre` | `28.2.0.jre-rhlw-00001` | CVE-2023-2976, CVE-2026-102554 |
| `RHLW-2026-5c305d26ad407498` | 30.1.1-android | `30.1.1.android` | `30.1.1.android-rhlw-00001` | CVE-2023-2976 |
| `RHLW-2026-650b83ecb6900404` | 30.1.1-android | `30.1.1.android` | `30.1.1.android-rhlw-00002` | CVE-2023-2976 |
| `RHLW-2026-027c7c2e848a6613` | 32.0.0-jre | `0` | `32.0.0.jre-rhlw-00001` | CVE-2026-102554 |
| `RHLW-2026-beae96651cf48d01` | 32.0.1-jre | `0` | `32.0.1.jre-rhlw-00001` | CVE-2026-102554 |
| `RHLW-2026-688eb055fb69a082` | 32.1.2-jre | `0` | `32.1.2.jre-rhlw-00001` | CVE-2026-102554 |
| `RHLW-2026-a17aafb21bdd3161` | 33.2.1-jre | `33.2.1.jre` | `33.2.1.jre-rhlw-00001` | CVE-2026-102554 |
| `RHLW-2026-739102fc575f2927` | 33.3.1-jre | `0` | `33.3.1.jre-rhlw-00001` | CVE-2026-102554 |
| `RHLW-2026-5a7d550c5b5ddb59` | 33.5.0-jre | `0` | `33.5.0.jre-rhlw-00001` | CVE-2026-102554 |

Upstream CVE/GHSA advisories (vendored as `CVE-*.cve.json` from cvelistV5 + `GHSA-*.json` from github/advisory-database):

| CVE | upstream fix bounds for `guava` | Upstream advisory files |
|---|---|---|
| CVE-2018-10237 | `24.1.1-android` | `advisories/CVE-2018-10237.cve.json`, `advisories/GHSA-mvr2-9pj6-7w5j.json` |
| CVE-2020-8908 | `32.0.0-android` | `advisories/CVE-2020-8908.cve.json`, `advisories/GHSA-5mg8-w23w-74h3.json` |
| CVE-2023-2976 | `32.0.0-android` | `advisories/CVE-2023-2976.cve.json`, `advisories/GHSA-7g45-4rm6-3mm3.json` |
| CVE-2026-102554 | `33.7.2-android` | `advisories/CVE-2026-102554.cve.json`, `advisories/GHSA-xxph-c9ww-hj94.json` |

Version ordering (Maven): `19.0` < `19.0.0.rhlw-00001` < `24.1.1-android` < `28.2-jre` < `28.2.0.jre-rhlw-00001` < `30.1.1.android` < `30.1.1.android-rhlw-00001` < `30.1.1.android-rhlw-00002` < `30.1.1-android` < `30.1.1-jre` < `32.0.0-android` < `32.0.0-jre` < `32.0.0.jre-rhlw-00001` < `33.2.1.jre` < `33.2.1.jre-rhlw-00001` < `33.2.1-jre` < `33.7.2-android` < `33.7.2-jre`.

Flavour of a version: `-jre` / `-android` on a base, `.jre-rhlw-N` / `.android-rhlw-N` on a build. `19.0` and `20.0` predate the split (22.0) and have no flavour.

**Maven quirk.** For `X.Y.Z-flavour` with Z ≠ 0, the build `X.Y.Z.flavour-rhlw-N` sorts *below* the base: the string item `flavour` loses to the `-flavour` sub-list. With trailing zeros, the zeros are trimmed from the base and the build sorts above it (`32.0.0-jre < 32.0.0.jre-rhlw-00001`). Bases affected: `30.1.1-android`, `32.0.1-jre`, `32.1.2-jre`, `33.2.1-jre`, `33.3.1-jre`. For these, the base is **not** inside its own `[introduced, fixed)` range. It counts as affected only through the advisory's `versions: [base]` / `backport_base_version`. Confirmed with lightwell-osv `tools/check_ranges.py` (`maven_cmp`, `in_range`: `33.2.1-jre` is not inside `[33.2.1.jre, 33.2.1.jre-rhlw-00001)`). Trustify's `mavenver_cmp` SQL uses its own qualifier heuristic (see `modules/ingestor/tests/version/mavenver.rs`) and has not been checked against these shapes.

SBOMs — one component per file, CDX only:

| SBOM file | Component | Purpose |
|---|---|---|
| `sbom_19_0.cdx.json` | `guava-19_0` | Flavourless padded base — backport `19.0.0.rhlw-00001`, plus `-jre` upgrades through their `introduced: 0` ranges |
| `sbom_19_0_0_rhlw_00001.cdx.json` | `guava-19_0_0_rhlw_00001` | Padded build — Applied |
| `sbom_28_2_jre.cdx.json` | `guava-28_2_jre` | Padded flavoured base (`28.2-jre` → `28.2.0.jre-rhlw-00001`) |
| `sbom_28_2_0_jre_rhlw_00001.cdx.json` | `guava-28_2_0_jre_rhlw_00001` | Padded flavoured build — Applied; later `-jre` builds still cover it for CVE-2026-102554 |
| `sbom_30_1_1_android.cdx.json` | `guava-30_1_1_android` | `-android` base, two builds, `introduced: 30.1.1.android` (OSGi form) |
| `sbom_30_1_1_android_rhlw_00001.cdx.json` | `guava-30_1_1_android_rhlw_00001` | Lower build on its base — recommended `00002` (cumulative) |
| `sbom_30_1_1_android_rhlw_00002.cdx.json` | `guava-30_1_1_android_rhlw_00002` | Top `-android` build — Applied; **no `-jre` builds** for CVE-2026-102554 |
| `sbom_30_1_1_jre.cdx.json` | `guava-30_1_1_jre` | Not a base, `-jre` — upgrade to the `-jre` builds only |
| `sbom_32_0_0_android.cdx.json` | `guava-32_0_0_android` | Not a base, `-android`, inside every `-jre` `[0, …)` range — **flavour mix-up guard** |
| `sbom_32_0_0_jre.cdx.json` | `guava-32_0_0_jre` | `-jre` base, also covered by later `-jre` ranges |
| `sbom_33_2_1_jre.cdx.json` | `guava-33_2_1_jre` | `-jre` base whose build sorts **below** it; `introduced: 33.2.1.jre` (OSGi form) |
| `sbom_33_2_1_jre_rhlw_00001.cdx.json` | `guava-33_2_1_jre_rhlw_00001` | Build that sorts below its base — still Applied (identified by `remediated_version`) |
| `sbom_33_7_2_jre.cdx.json` | `guava-33_7_2_jre` | Above every LW range; upstream fixed (`33.7.2-jre > 33.7.2-android`) |

## Expected — Remediation report + Vulnerabilities tab

 - Generated with `tools/lightwell-core.js` in the default `lw-range` mode (see `tools/README.md` and `lightwell_CLARIFICATION.md` §7), then hand-checked. **Plus the flavour rule**, applied before running the core: an LW advisory whose base has a flavour is ignored for an installed version of the *other* flavour. Flavourless versions and advisories are never filtered. The core and `lightwell-explorer.html` do not implement this rule yet, so `node tools/check-lightwell-core.mjs` reports the four `-android` rows as FAIL (their `CVE-2026-102554.lw_fixed` gets the `-jre` builds). That is expected until the rule is added.
 - `lw_fixed`: an LW build is listed when the installed version **is** the advisory's base (backport, blue) or lies in its `[introduced, fixed)` range (upgrade, green); later builds on a base carry earlier fixes.
 - Remediation report is backport-only: `recommended` only when the installed version is on a base (or is a lower build on it).

| Version | LW base | Remediation report | Vulnerabilities tab |
|---|---|---|---|
| `19.0` | `19.0` | `19.0.0.rhlw-00001` (`recommended`) | <ul><li>`CVE-2018-10237` `affected` → `lw_fixed: [19.0.0.rhlw-00001 🔵]` + `upstream_fixed: [24.1.1-android]`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: [19.0.0.rhlw-00001 🔵]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [19.0.0.rhlw-00001 🔵, 32.0.0.jre-rhlw-00001 🟢, 32.0.1.jre-rhlw-00001 🟢, 32.1.2.jre-rhlw-00001 🟢, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `19.0.0.rhlw-00001` | `19.0` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [24.1.1-android]`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `fixed` (Applied) → `lw_fixed: [32.0.0.jre-rhlw-00001 🟢, 32.0.1.jre-rhlw-00001 🟢, 32.1.2.jre-rhlw-00001 🟢, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `28.2-jre` | `28.2-jre` | `28.2.0.jre-rhlw-00001` (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: [28.2.0.jre-rhlw-00001 🔵]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [28.2.0.jre-rhlw-00001 🔵, 32.0.0.jre-rhlw-00001 🟢, 32.0.1.jre-rhlw-00001 🟢, 32.1.2.jre-rhlw-00001 🟢, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `28.2.0.jre-rhlw-00001` | `28.2-jre` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `fixed` (Applied) → `lw_fixed: [32.0.0.jre-rhlw-00001 🟢, 32.0.1.jre-rhlw-00001 🟢, 32.1.2.jre-rhlw-00001 🟢, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1-android` | `30.1.1-android` | `30.1.1.android-rhlw-00002` (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: [30.1.1.android-rhlw-00001 🔵, 30.1.1.android-rhlw-00002 🔵]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1.android-rhlw-00001` | `30.1.1-android` | `30.1.1.android-rhlw-00002` (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied) → `lw_fixed: [30.1.1.android-rhlw-00002 🟢]` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1.android-rhlw-00002` | `30.1.1-android` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `fixed` (Applied) → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `30.1.1-jre` | — | `none` | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2023-2976` `affected` → `lw_fixed: []` + `upstream_fixed: [32.0.0-android]`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [32.0.0.jre-rhlw-00001 🟢, 32.0.1.jre-rhlw-00001 🟢, 32.1.2.jre-rhlw-00001 🟢, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `32.0.0-android` | — | `none` | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: []` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `32.0.0-jre` | `32.0.0-jre` | `32.0.0.jre-rhlw-00001` (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [32.0.0.jre-rhlw-00001 🔵, 32.0.1.jre-rhlw-00001 🟢, 32.1.2.jre-rhlw-00001 🟢, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `33.2.1-jre` | `33.2.1-jre` | `33.2.1.jre-rhlw-00001` (`recommended`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-102554` `affected` → `lw_fixed: [33.2.1.jre-rhlw-00001 🔵, 33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `33.2.1.jre-rhlw-00001` | `33.2.1-jre` | `Applied` (`applied`) | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-102554` `fixed` (Applied) → `lw_fixed: [33.3.1.jre-rhlw-00001 🟢, 33.5.0.jre-rhlw-00001 🟢]` + `upstream_fixed: [33.7.2-android]`</li></ul> |
| `33.7.2-jre` | — | `none` | <ul><li>`CVE-2018-10237` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2020-8908` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2023-2976` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li><li>`CVE-2026-102554` `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []`</li></ul> |

🔵 backport (installed version is the advisory's base) · 🟢 upgrade (installed version inside the advisory's range)

## Cases

- **C-1 — Flavour mix-up:** `32.0.0-android` and the `30.1.1-android*` versions sit inside the `[0, X.jre-rhlw-N)` ranges of five `-jre` advisories. `lw_fixed` for CVE-2026-102554 must stay `[]`, and the verdict comes from upstream only.**
- **C-2 — Same flavour upgrade:** `30.1.1-jre` gets the five `-jre` builds (green), and no `-android` build.**
- **C-3 — Padded base:** `19.0` → `19.0.0.rhlw-00001` and `28.2-jre` → `28.2.0.jre-rhlw-00001` are detected as base and build (backport, blue; report `recommended`, then `applied`).**
- **C-4 — Build below its base:** `33.2.1-jre` and `30.1.1-android` are outside their own `[introduced, fixed)` range in Maven ordering. They must still be `affected` with the backport build (blue) and report `recommended`, matched through `versions` / `backport_base_version`. `33.2.1.jre-rhlw-00001` must be `Applied` / report `applied`, not read as an older unpatched version.**
- **C-5 — Upstream flavour bound:** upstream `fixed: 32.0.0-android` / `33.7.2-android` also clears `32.0.0-jre` / `33.7.2-jre`, because `-jre` sorts above `-android`. So `33.7.2-jre` shows `Fixed (upstream)`.**
- **C-6 — Cumulative builds:** `30.1.1.android-rhlw-00001` → recommended `00002`, and `lw_fixed: [00002]` stays on the CVE it already fixes.**
- **C-7 — Not fixed by LW:** `CVE-2020-8908` is `affected` by upstream on every version below `32.0.0-android`, with `lw_fixed: []`. That includes the `Applied` builds `19.0.0.rhlw-00001`, `28.2.0.jre-rhlw-00001` and `30.1.1.android-rhlw-00002`. Their report is `applied` with `unremediated_cves: [CVE-2020-8908]` (plus `CVE-2026-102554` for the `-android` build).**

## Notes and open questions

- **Upstream CVEs no RHLW advisory fixes** (searched all of lightwell-osv `5ed9e38`, withdrawn advisories included): `CVE-2020-8908` / `GHSA-5mg8-w23w-74h3` (`[0, 32.0.0-android)`). Vendored from osv.dev's package listing (GHSA from github/advisory-database, CVE from cvelistV5), so the scenario is no longer one-to-one between RHLW `upstream[]` and the advisory files. These CVEs must always have `lw_fixed: []`. When affected, they stay in `unremediated_cves`, even on an LW build whose report is `applied`.
- **Decision needed — flavour rule.** This fixture encodes *never cross flavours*. Without the rule, the `lw-range` core would recommend `32.0.0.jre-rhlw-00001` … `33.5.0.jre-rhlw-00001` to an `-android` user. That is a different artifact flavour, and pure Maven ordering cannot tell the two apart. Trustify needs the rule too, so a `-jre` LW build is never suggested for an `-android` purl.
- **Trustify check — ordering.** Any logic that decides *is the build newer than what is installed* by Maven comparison alone will treat `33.2.1.jre-rhlw-00001` as a downgrade from `33.2.1-jre`. The same happens for `30.1.1.android-rhlw-0000N`, `32.0.1.jre-…`, `32.1.2.jre-…` and `33.3.1.jre-…`. Base and build detection must use `backport_base_version` / `remediated_version`, and range checks must also honour the advisory's `versions` list.
- **Decision needed — flavourless versions.** `19.0` (pre-split) is treated as compatible with both flavours, so it gets the `-jre` upgrades. The only `-android` range (`[30.1.1.android, …)`) does not reach it anyway. If pre-22 versions should be treated as `-jre` only, the result stays the same.
- CVE-2018-10237 has no `-jre` fix bound upstream: GHSA uses `24.1.1-android`, and the CVE5 record has `n/a`. So `upstream_fixed` shows the `-android` bound even for `19.0`.
- `28.2.0.jre-rhlw-00001` is `Applied` for CVE-2026-102554, yet `lw_fixed` still lists five later `-jre` builds. Their `introduced: 0` ranges cover it, so this follows the agreed rule (same pattern as `lightwell_CLARIFICATION.md` §7b).

## References
- LW advisories: `advisories/RHLW-2026-027c7c2e848a6613.json`, `advisories/RHLW-2026-19a4c1f478f28da2.json`, `advisories/RHLW-2026-2659983f02741e63.json`, `advisories/RHLW-2026-5a7d550c5b5ddb59.json`, `advisories/RHLW-2026-5c305d26ad407498.json`, `advisories/RHLW-2026-650b83ecb6900404.json`, `advisories/RHLW-2026-688eb055fb69a082.json`, `advisories/RHLW-2026-739102fc575f2927.json`, `advisories/RHLW-2026-a17aafb21bdd3161.json`, `advisories/RHLW-2026-beae96651cf48d01.json`, `advisories/RHLW-2026-ec31891abee5e153.json`
- Upstream CVE/GHSA: `advisories/CVE-2018-10237.cve.json`, `advisories/CVE-2020-8908.cve.json`, `advisories/CVE-2023-2976.cve.json`, `advisories/CVE-2026-102554.cve.json`, `advisories/GHSA-5mg8-w23w-74h3.json`, `advisories/GHSA-7g45-4rm6-3mm3.json`, `advisories/GHSA-mvr2-9pj6-7w5j.json`, `advisories/GHSA-xxph-c9ww-hj94.json`
- Source: `lightwell-osv` commit `5ed9e38` (2026-12-10)
