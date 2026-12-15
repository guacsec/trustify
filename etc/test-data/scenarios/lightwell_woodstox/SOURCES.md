# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959, not from
the snapshot's `expected-remediation.json` or README, which are not copied.

## Copied unchanged

From guacsec/trustify PR #2894, commit `b01c0dcf32bb2e69a8d2d770b7f3f80ffe33db80`, same paths
(byte-identical, checked with `git hash-object`):

- `advisories/CVE-2022-40152.cve.json`, `advisories/GHSA-3f7h-mf4q-vrm4.json`
- `advisories/RHLW-2026-{dd8ed0b211be109b,403d1e66c95ef9bb,36d9ed0bb47c794f}.json`
- `sbom_5_0_2.cdx.json`, `sbom_5_0_3.cdx.json`, `sbom_5_0_3_rhlw_00001.cdx.json`

## Release-local

- `sbom_mixed_5_0_2_5_0_3.cdx.json`: upstream `5.0.2` and `5.0.3` in one SBOM. Both are affected
  by CVE-2022-40152, but only `5.0.3` (the base of `RHLW-2026-dd8ed0b211be109b`) has the
  Lightwell fix `5.0.3.rhlw-00001`; the response must not attribute that fix to `5.0.2`.
