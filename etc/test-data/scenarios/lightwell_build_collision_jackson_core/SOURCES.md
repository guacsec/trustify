# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959, not from
the snapshot's `expected-remediation.json` or README, which are not copied.

## Copied unchanged

From guacsec/trustify PR #2894, commit `b01c0dcf32bb2e69a8d2d770b7f3f80ffe33db80`, same paths
(byte-identical, checked with `git hash-object`):

- `advisories/CVE-2026-{18401,68494,68498,89407,89425}.cve.json`
- `advisories/GHSA-{72hv-8253-57qq,7hhh-6rmp-j9qf,p6pp-m3f8-5c89,r7wm-3cxj-wff9}.json`
- `advisories/RHLW-2026-{7dcb1a44e2edeb0e,18cc190ee66fb1ed}.json`
- `sbom_2_17_3.cdx.json`, `sbom_2_17_3_rhlw_00005.cdx.json`, `sbom_2_17_3_rhlw_00006.cdx.json`

## Release-local

- `derived/TRUSTIFY-TEST-2026-68498.osv.json`: the Maven ranges stated by
  `advisories/CVE-2026-68498.cve.json`, restated as OSV. That record uses
  `collectionURL: https://repo.maven.apache.org/maven2` (no trailing slash), which the release CVE
  loader did not map to a PURL before TC-7959 normalized the trailing slash; until then the
  vendored upstream documents established only four of the five findings. The record is now
  redundant with the CVE record, carries no score and nothing from a Lightwell record.
- `sbom_mixed_rhlw_00005_00006.cdx.json`: `2.17.3.rhlw-00005` and `2.17.3.rhlw-00006` in one SBOM.
- `sbom_mixed_2_17_3_rhlw_00005_00006.cdx.json`: the same plus the vulnerable base `2.17.3`.
