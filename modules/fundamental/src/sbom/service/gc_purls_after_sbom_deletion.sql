-- Each statement sees the previous deletion. Only parents of rows actually
-- deleted become candidates, so we never need to subtract a deleted set from
-- the pre-delete snapshot. Analyze each batch: its size can vary considerably.
ANALYZE gc_qualified_purls;

CREATE TEMP TABLE gc_versioned_purls ON COMMIT DROP AS
WITH deleted AS (
    DELETE FROM qualified_purl q
    USING gc_qualified_purls c, versioned_purl v
    WHERE q.id = c.qualified_purl_id
      AND v.id = q.versioned_purl_id
      AND NOT EXISTS (
          SELECT 1 FROM sbom_node_purl_ref r WHERE r.qualified_purl_id = c.qualified_purl_id
      )
      -- An advisory protects every version and qualifier of its base (ADR 00009).
      AND NOT EXISTS (
          SELECT 1 FROM purl_status s WHERE s.base_purl_id = v.base_purl_id
      )
    RETURNING q.versioned_purl_id
)
SELECT DISTINCT versioned_purl_id FROM deleted;

ANALYZE gc_versioned_purls;

CREATE TEMP TABLE gc_base_purls ON COMMIT DROP AS
WITH deleted AS (
    DELETE FROM versioned_purl v
    USING gc_versioned_purls c
    WHERE v.id = c.versioned_purl_id
      AND NOT EXISTS (
          SELECT 1 FROM qualified_purl q WHERE q.versioned_purl_id = v.id
      )
      AND NOT EXISTS (
          SELECT 1 FROM purl_status s WHERE s.base_purl_id = v.base_purl_id
      )
    RETURNING v.base_purl_id
)
SELECT DISTINCT base_purl_id FROM deleted;

ANALYZE gc_base_purls;

DELETE FROM base_purl b
USING gc_base_purls c
WHERE b.id = c.base_purl_id
  AND NOT EXISTS (
      SELECT 1 FROM versioned_purl v WHERE v.base_purl_id = b.id
  )
  AND NOT EXISTS (
      SELECT 1 FROM purl_status s WHERE s.base_purl_id = b.id
  );

-- A transaction may process more than one batch.
DROP TABLE gc_qualified_purls, gc_versioned_purls, gc_base_purls;
