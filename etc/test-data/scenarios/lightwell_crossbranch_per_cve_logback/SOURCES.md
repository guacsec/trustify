# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959, not from
the snapshot's `expected-remediation.json` or README, which are not copied: TC-7959 keeps the
unlisted-build rule, so `1.5.16.rhlw-00022` carries the `1.5.16.rhlw-00002` fix for
CVE-2026-10532, which the snapshot's expectations do not.

## Copied unchanged

From guacsec/trustify PR #3030, commit `309147da49f1a0be83dc39bd57170d0945d92ed5`, same paths
(byte-identical, checked with `git hash-object`). Only the inputs for the unlisted build on base
1.5.16 are copied:

- `advisories/CVE-2026-10532.cve.json`, `advisories/GHSA-jhq6-gfmj-v8fx.json` (upstream: fixed in
  1.5.34)
- `advisories/CVE-2026-1225.cve.json`, `advisories/GHSA-qqpg-mvqg-649v.json` (upstream: fixed in
  1.5.25)
- `advisories/RHLW-2026-666a4e7d1066f856.json` (base 1.5.16, fix `1.5.16.rhlw-00002`, names
  CVE-2026-10532)
- `advisories/RHLW-2026-730f8211b080b586.json` (base 1.5.18, fix `1.5.18.rhlw-00003`, names
  CVE-2026-1225: another base, so no credit on 1.5.16)
- `sbom_1_5_16.cdx.json`, `sbom_1_5_16_rhlw_00022.cdx.json`
