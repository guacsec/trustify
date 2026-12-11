# lightwell_rh_csaf_agree_debezium_3_6 — real Red Hat product SBOM where Red Hat CSAF and Lightwell agree

A real Red Hat product SBOM (`rhint-debezium-3.6`, *Red Hat build of Debezium 3.6*), unchanged, with the Red Hat CSAF VEX and Lightwell advisories for the same Maven component and CVEs.
This is the **agreement** case from `lightwell_CLARIFICATION.md` §8c, on real data end to end:

- The SBOM ships Red Hat's rebuild `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001`.
- Red Hat CSAF says that exact purl is **`known_affected`** by CVE-2026-55856, CVE-2026-55857 and CVE-2026-55858 for *Red Hat build of Debezium 3* (`cpe:/a:redhat:debezium:3`). The SBOM's product CPE `cpe:/a:redhat:debezium:3.6` matches it through Trustify's major-version CPE generalisation (`3.6` → `3`).
- Lightwell's two advisories on base `3.5.8` cover `[0, 3.5.8.rhlw-0000N)`, so they also say **affected** and offer `3.5.8.rhlw-00003` / `3.5.8.rhlw-00005` as upgrades.

Both sources must show up for the component, attributed to their publisher, with no conflict.

Found by scanning all 294 non-RHEL SBOMs in Red Hat's SBOM index for the §8 purls: this and `rhboac-hawtio-4.4` are the only published Red Hat SBOMs that carry a §8 purl under a CPE the CSAF statement matches.

## Data

All files are real and unmodified; see `SOURCES.json` for URLs and SHA-256 (retrieved 2026-12-11).

SBOM `rhint-debezium-3.6.spdx.json` (SPDX 2.3, Red Hat Product Security, created 2026-10-21, 594 packages; downloaded as `.json.bz2` and decompressed). Product node `rhint-debezium-3.6`, CPE `cpe:/a:redhat:debezium:3.6`. The `mariadb-java-client` components:

| SPDX package | purl |
|---|---|
| `mariadb-java-client` `3.5.3.redhat-00001` (jar) | `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=jar` |
| `mariadb-java-client` `3.5.3.redhat-00001` (pom) | `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=pom` |
| `mariadb-java-client` `3.5.9.redhat-00001` (jar) | `pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=jar` |

Lightwell advisories for `org.mariadb.jdbc/mariadb-java-client` (all of them, from `lightwell-osv` commit `5ed9e38`):

| Advisory | base | range | fixed | upstream CVEs |
|---|---|---|---|---|
| `advisories/RHLW-2026-7e41b237dd570c9f.json` | `3.5.8` | `[0, 3.5.8.rhlw-00003)` | `3.5.8.rhlw-00003` | CVE-2026-55856, CVE-2026-55857, CVE-2026-55858 |
| `advisories/RHLW-2026-960f6729dc0b7204.json` | `3.5.8` | `[0, 3.5.8.rhlw-00005)` | `3.5.8.rhlw-00005` | CVE-2026-55856, CVE-2026-55857, CVE-2026-55858 |

Upstream records (same ranges for all three CVEs: `[0, 2.7.14)`, `[3.0.0, 3.3.5)`, `[3.4.0, 3.4.3)`, `[3.5.0, 3.5.9)`):

| CVE | GHSA | CVE 5 |
|---|---|---|
| CVE-2026-55856 | `advisories/GHSA-g9jj-cgmh-9f38.json` | `advisories/CVE-2026-55856.cve.json` |
| CVE-2026-55857 | `advisories/GHSA-qxvw-fvwx-5cp7.json` | `advisories/CVE-2026-55857.cve.json` |
| CVE-2026-55858 | `advisories/GHSA-xvr9-35cr-46v9.json` | `advisories/CVE-2026-55858.cve.json` |

Red Hat CSAF VEX (`advisories/rhsa-cve-*.json`, 1.8 MB each, as published; the Lightwell tools recognise CSAF and ignore it). The `pkg:maven/org.mariadb.jdbc/mariadb-java-client` statements are the same in all three:

| File | Status | purl | Product (CPE) |
|---|---|---|---|
| `advisories/rhsa-cve-2026-55856.json`, `advisories/rhsa-cve-2026-55857.json`, `advisories/rhsa-cve-2026-55858.json` | `known_affected` | `@3.5.3.redhat-00001` | **Red Hat build of Debezium 3 (`cpe:/a:redhat:debezium:3`)**; also Red Hat Build of Keycloak, Red Hat Fuse 7, Red Hat Single Sign-On 7, Red Hat build of Quarkus (`quarkus:3`) |
| same | `fixed` | `@3.5.9.redhat-00001` | Red Hat build of Quarkus 3.27.6 (`cpe:/a:redhat:quarkus:3.27::el8`) only |

## Expected

Generated with `tools/lightwell-core.js` (`lw-range`) from `advisories/`, then hand-checked; each row also records the Red Hat CSAF statement that reaches this SBOM (`red_hat_csaf`).

| Component | Version | Remediation report | Vulnerabilities (each of the three CVEs) | Red Hat CSAF for this SBOM |
|---|---|---|---|---|
| jar | `3.5.3.redhat-00001` | `none` (not on an LW base) | `affected` → `lw_fixed: [3.5.8.rhlw-00003 🟢, 3.5.8.rhlw-00005 🟢]` + `upstream_fixed: [2.7.14, 3.3.5, 3.4.3, 3.5.9]` | `known_affected` (Debezium 3) — **agrees** |
| pom | `3.5.3.redhat-00001` | `none` | same as the jar | `known_affected` (Debezium 3) — **agrees** |
| jar | `3.5.9.redhat-00001` | `none` | `fixed` (Fixed (upstream)) → `lw_fixed: []` + `upstream_fixed: []` | no statement for Debezium (the `fixed` statement is scoped to Quarkus 3.27.6) |

🟢 upgrade (installed version inside the advisory's range)

In Trustify, for this SBOM:

- `GET /api/v3/vulnerability/CVE-2026-5585{6,7,8}` lists the Red Hat CSAF advisory with `known_affected` for `3.5.3.redhat-00001` (context `cpe:/a:redhat:debezium:3`), the GHSA with `affected`, and the RHLW advisories (under their own `RHLW-…` ids) with `affected`.
- `POST /api/v3/purl/recommend` recommends nothing for either version (neither is on the LW base `3.5.8`).
- SBOM list vulnerability count for the mariadb components: **3** (the three CVEs), not more.

## Cases

- **C-1 — Agreement on a Red Hat rebuild.** Red Hat `known_affected` and Lightwell's range both cover `3.5.3.redhat-00001`; both must be shown, attributed, with Lightwell's upgrade builds.
- **C-2 — CPE generalisation.** SBOM `debezium:3.6` reaches CSAF `debezium:3`; the Quarkus-scoped `fixed` statement for `3.5.9.redhat-00001` must **not** reach this SBOM.
- **C-3 — Same version, two packaging types.** jar and pom entries share the version but differ in `type`; both get the same verdicts.
- **C-4 — Newer Red Hat rebuild outside the LW range.** `3.5.9.redhat-00001` sorts above `3.5.8.rhlw-00005`, so no LW build applies, and upstream marks it fixed (`>= 3.5.9`).

## Notes and open questions

- The Lightwell fix builds (`3.5.8.rhlw-0000N`) are **older** than the `3.5.9.redhat-00001` the same product already ships next to `3.5.3.redhat-00001`. Is an LW upgrade suggestion useful when the product's own newer rebuild is fixed upstream?
- Scope: only `mariadb-java-client` is covered. The SBOM has 37 other packages that Lightwell also covers (netty, jackson, commons-io, snakeyaml, …); their advisories are not loaded here.
- Red Hat CSAF also scopes the same `3.5.3.redhat-00001` statement to Keycloak, Fuse 7, SSO 7 and Quarkus 3; only the Debezium one may attach to this SBOM.

## References
- SBOM: `rhint-debezium-3.6.spdx.json`
- LW advisories: `advisories/RHLW-2026-7e41b237dd570c9f.json`, `advisories/RHLW-2026-960f6729dc0b7204.json`
- Upstream: `advisories/GHSA-g9jj-cgmh-9f38.json`, `advisories/GHSA-qxvw-fvwx-5cp7.json`, `advisories/GHSA-xvr9-35cr-46v9.json`, `advisories/CVE-2026-55856.cve.json`, `advisories/CVE-2026-55857.cve.json`, `advisories/CVE-2026-55858.cve.json`
- Red Hat CSAF: `advisories/rhsa-cve-2026-55856.json`, `advisories/rhsa-cve-2026-55857.json`, `advisories/rhsa-cve-2026-55858.json`
- Sources and hashes: `SOURCES.json`
