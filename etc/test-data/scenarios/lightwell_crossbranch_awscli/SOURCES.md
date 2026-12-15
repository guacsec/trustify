# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959, not from
the snapshot's `expected-remediation.json` or README, which are not copied.

## Copied unchanged

From guacsec/trustify PR #2894, commit `b01c0dcf32bb2e69a8d2d770b7f3f80ffe33db80`, same paths
(byte-identical, checked with `git hash-object`). Only the inputs for installed `awscli` 1.42.61
are copied:

- `advisories/CVE-2026-13769.cve.json`, `advisories/CVE-2026-18654.cve.json`
- `advisories/GHSA-wfp6-f47h-hxc3.json`, `advisories/GHSA-hqvf-45jj-mccq.json`
- `advisories/RHLW-2026-0312b1cf47b59afa.json` (base 1.42.61, fix `1.42.61+rhlw.1`)
- `sbom_1_42_61.cdx.json`
