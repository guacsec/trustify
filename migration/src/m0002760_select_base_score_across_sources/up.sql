-- Re-select every vulnerability's aggregate base score across all upstream sources
-- (ADR 00015, amended by TC-7959).
--
-- Until now the base score was the CVE record's own best score. It is now selected across the
-- valid scores of all upstream advisories linked to the vulnerability — CVE record, OSV/GHSA,
-- CSAF: the newest CVSS version present, then the highest score within that version. The
-- severity is the selected score's own. Deprecated (superseded) advisory versions do not count,
-- and Lightwell records (document ID `RHLW-…`, in any format) never count: they supply
-- remediation evidence, not severity. Without an eligible score the base score is null.
--
-- This must stay equivalent to `SELECT_BASE_SCORES_SQL` in the ingestor's `graph::cvss`, which
-- applies the same selection whenever an advisory's scores change.
UPDATE vulnerability AS v
SET base_score = best.score,
    base_severity = best.severity,
    base_type = best.type
FROM vulnerability AS t
LEFT JOIN LATERAL (
    SELECT round(avs.score::numeric, 1)::double precision AS score,
           avs.severity,
           avs.type
    FROM advisory_vulnerability_score avs
    JOIN advisory a ON a.id = avs.advisory_id
    WHERE avs.vulnerability_id = t.id
      AND NOT a.deprecated
      AND a.document_id NOT LIKE 'RHLW-%'
    ORDER BY avs.type DESC, avs.score DESC
    LIMIT 1
) best ON true
WHERE v.id = t.id
  AND (v.base_score, v.base_severity, v.base_type)
      IS DISTINCT FROM (best.score, best.severity, best.type);
