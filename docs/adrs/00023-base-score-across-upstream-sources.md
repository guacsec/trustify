# 00023. Select a vulnerability's base score across all upstream sources

Date: 2026-12-22

## Status

ACCEPTED — amends [ADR 00015](00015-authoritative-advisory-scores.md) (TC-7959)

## Context

[ADR 00014](00014-advisory-vulnerability-scores.md) introduced `base_score` (type, score, severity)
on vulnerabilities, and [ADR 00015](00015-authoritative-advisory-scores.md) linked it to the
authoritative advisory: the CVE loader set `base_score` from the CVE record's own best score, and
no other source changed it.

That leaves a vulnerability unscored when its CVE record carries no CVSS score although a GHSA or
CSAF advisory does, and it reports an older CVSS version when another upstream source scores the
same CVE with a newer one. Red Hat Lightwell records, which name upstream CVEs, also publish CVSS
vectors; they are remediation evidence and must never decide a CVE's severity.

## Decision

The `base_score` of a vulnerability is selected across the valid scores of all upstream
advisories linked to it — CVE record, OSV/GHSA, CSAF (and NVD):

1. the newest CVSS version present (4.0 > 3.1 > 3.0 > 2.0);
2. within that version, the highest score;
3. the severity is the selected score's own.

* Deprecated (superseded) advisory versions do not count.
* Lightwell records never count, whatever their format (OSV or CSAF). They are recognized by their
  document ID (`RHLW-…`: the OSV record ID or the CSAF tracking ID).
* Without an eligible score, `base_score` is null.

A lower numeric score therefore wins when its CVSS version is newer, and the result does not
depend on the order in which documents are ingested.

### What stays as in ADR 00015

* Every advisory keeps its own native scores and provenance in `advisory_vulnerability_score`.
* `authoritative_advisory_id` is still set by the CVE loader only and still names the CVE record.
* `GET /api/v3/vulnerability/{id}?scores=true` still lists the authoritative (CVE record) advisory's
  scores. The `base_score` need not be one of them anymore.

### Maintenance

* Every loader that stores scores (CVE, OSV, CSAF, NVD) re-selects the base score of the
  vulnerabilities whose eligible score set may have changed: those the advisory scores now and those
  any stored version of the same advisory scored before.
* Deleting an advisory re-selects the base score of the vulnerabilities any version of it scored.
* Migration `m0002760_select_base_score_across_sources` re-selects every stored aggregate once, so
  existing databases match fresh ingestion. It must stay equivalent to `SELECT_BASE_SCORES_SQL` in
  `modules/ingestor/src/graph/cvss.rs`.

### SBOM list severity buckets

An SBOM's severity buckets count each affected vulnerability once, with the same selection rule
(newest CVSS version, then highest score, never a Lightwell record) applied to the advisories that
establish the finding for that SBOM. It no longer takes the highest severity across all CVSS
versions. They keep using the establishing advisories rather than every upstream source, as before:
an SBOM is counted by the evidence that matched it. When those advisories carry the selected score,
the bucket equals the vulnerability's base severity.

## Consequences

* Non-Lightwell results change: for example CVE-2021-32714, whose CVE record scores 3.1/5.9 and
  whose RUSTSEC/GHSA record scores 3.1/9.1, now reports 9.1 (critical) instead of 5.9 (medium).
* One additional batched `UPDATE` per ingested advisory, restricted to its vulnerabilities and
  skipping rows that already hold the selected value.
* Clients that need the authoritative CVE record's own scores keep using `?scores=true`.
