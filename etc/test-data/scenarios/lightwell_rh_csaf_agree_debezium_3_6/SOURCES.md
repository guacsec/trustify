# Sources (TC-7959)

Release-local inputs for the TC-7959 regression tests in
`modules/fundamental/src/correlation/lightwell.rs`. Expected values come from TC-7959 (Red Hat
MariaDB rebuilds get no Lightwell effects; other vendors' assessments are preserved), not from
the snapshot's `expected-remediation.json` or README, which are not copied.

## Copied unchanged

From guacsec/trustify PR #2894, commit `b01c0dcf32bb2e69a8d2d770b7f3f80ffe33db80`, same paths
(byte-identical, checked with `git hash-object`):

- `rhint-debezium-3.6.spdx.json`: Red Hat Product Security SBOM for Red Hat build of Debezium
  3.6, decompressed from
  https://security.access.redhat.com/data/sbom/v1/spdx/rhint-debezium-3.6.json.bz2
  (SHA-256 `e9a0bab2269b909439d7b027dbdbb74864b47cfb03d3f4ac8a52764b1435cfed`).
- `advisories/rhsa-cve-2026-55856.json`: Red Hat CSAF VEX,
  https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-55856.json
  (SHA-256 `fc31e91a1c387c0e63f828b87c1ede41bf4fa7e4e4438fe221055c9e366c15c1`). One of the three
  VEX documents is enough to check that the Red Hat assessment is preserved.
- `advisories/RHLW-2026-7e41b237dd570c9f.json`, `advisories/RHLW-2026-960f6729dc0b7204.json`
  (lightwell-osv commit `5ed9e38`; both on base 3.5.8).
- `advisories/CVE-2026-5585{6,7,8}.cve.json` and
  `advisories/GHSA-{g9jj-cgmh-9f38,qxvw-fvwx-5cp7,xvr9-35cr-46v9}.json` (GitHub reviewed).
