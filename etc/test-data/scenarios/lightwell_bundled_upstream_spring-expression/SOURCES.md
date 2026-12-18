# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959, not from
the snapshot's `expected-remediation.json` or README, which are not copied.

## Copied unchanged

From guacsec/trustify PR #3030, commit `cb61821f8`, same paths (byte-identical, checked with
`git hash-object`). Only the inputs for CVE-2023-20863 on base 5.3.18 are copied:

- `advisories/CVE-2023-20863.cve.json` (CVE record: product only, no `collectionURL`, so it
  correlates to no package; its only score is CISA-ADP CVSS 3.1 6.5 medium)
- `advisories/GHSA-wxqc-pxw9-g2p8.json` (upstream: CVSS 3.1 7.5 high, fixed in 5.3.27)
- `advisories/RHLW-2026-25544e781d50b856.json` (base 5.3.18, fix `5.3.18.rhlw-00010`, names
  CVE-2023-20863)
- `sbom_5_3_17.cdx.json`, `sbom_5_3_18.cdx.json`, `sbom_5_3_18_rhlw_00010.cdx.json`
