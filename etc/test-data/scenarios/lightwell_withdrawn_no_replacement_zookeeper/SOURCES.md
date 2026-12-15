# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959, not from
the snapshot's `expected-remediation.json` or README, which are not copied.

## Copied unchanged

From guacsec/trustify PR #3030, commit `d51ff2cb6ba18d50d9b25f00fda0d27169153ba0`, same paths
(byte-identical, checked with `git hash-object`). Only the inputs for the withdrawn record on base
3.4.14 are copied:

- `advisories/CVE-2023-44981.cve.json`, `advisories/GHSA-7286-pgfv-vxvh.json` (upstream: 3.4.14
  and its builds affected)
- `advisories/RHLW-2026-94bfc0f50bbf8711.json` (base 3.4.14, fix `3.4.14.rhlw-00001`, withdrawn
  `2026-12-01T19:45:56Z`)
- `sbom_3_4_14.cdx.json`, `sbom_3_4_14_rhlw_00001.cdx.json`
