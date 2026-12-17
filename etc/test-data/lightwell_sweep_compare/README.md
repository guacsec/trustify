# Lightwell sweep comparator fixtures

Trimmed real scenarios for the default-running unit tests of
`modules/fundamental/src/correlation/lightwell_sweep/compare.rs`. Each file holds, for a few
SBOMs and CVEs of one scenario of guacsec/trustify PR #3030 @ `309147da`:

* `expected`: the scenario's `expected-remediation-detailed.json`, limited to those SBOMs, their
  components' packages and those CVEs (Recommendation entries and case assertions removed);
* `records`: the scenario's Lightwell record documents, unchanged;
* `baseline` and `full`: the snapshots the offline sweep (`lightwell_sweep::sweep`) recorded for
  the scenario on TC-7959, limited the same way (SBOM package listings removed).

| File | SBOMs | CVEs |
|---|---|---|
| `lightwell_crossbranch_per_cve_logback.json` | `sbom_1_5_16_rhlw_00022`, `sbom_1_5_16` | CVE-2026-10532, CVE-2026-1225 |
| `lightwell_build_collision_jackson_core.json` | `sbom_2_17_3_rhlw_00005`, `sbom_2_17_3_rhlw_00006` | CVE-2026-18401, CVE-2026-68498 |
| `lightwell_rh_csaf_agree_debezium_3_6.json` | `rhint-debezium-3.6` | CVE-2026-55856 |

The tests inject one regression into a `full` snapshot and require the comparator to reject it.
The full sweep still reads the complete fixture checkout (`LIGHTWELL_SWEEP_FIXTURES`).
