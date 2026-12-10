-- Verdicts are derived from correlation evidence. Clear the old publication in the
-- same transaction that installs the new storage format and queues full rebuilds.
TRUNCATE correlation_verdict, correlation_verdict_count, correlation_verdict_dirty_group,
    correlation_verdict_current;

CREATE TABLE correlation_verdict_fact (
    sbom_id uuid NOT NULL REFERENCES sbom (sbom_id) ON DELETE CASCADE,
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('component','vulnerability','advisory','evidence')),
    payload jsonb NOT NULL,
    references_count bigint NOT NULL DEFAULT 0 CHECK (references_count >= 0),
    PRIMARY KEY (sbom_id, id)
);

CREATE INDEX correlation_verdict_fact_unreferenced_idx
    ON correlation_verdict_fact (sbom_id) WHERE references_count = 0;

ALTER TABLE correlation_verdict ADD COLUMN fact_ids uuid[] NOT NULL;

CREATE FUNCTION correlation_verdict_update_fact_references() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    source_rows text;
BEGIN
    source_rows := CASE TG_OP
        WHEN 'INSERT' THEN
            'SELECT sbom_id, unnest(fact_ids) AS id, 1 AS delta FROM new_verdicts'
        WHEN 'DELETE' THEN
            'SELECT sbom_id, unnest(fact_ids) AS id, -1 AS delta FROM old_verdicts'
        ELSE
            'SELECT sbom_id, unnest(fact_ids) AS id, 1 AS delta FROM new_verdicts
             UNION ALL
             SELECT sbom_id, unnest(fact_ids) AS id, -1 AS delta FROM old_verdicts'
    END;
    EXECUTE format(
        'UPDATE correlation_verdict_fact f SET references_count = f.references_count + d.delta
         FROM (SELECT sbom_id, id, sum(delta) AS delta FROM (%s) rows
               GROUP BY sbom_id, id HAVING sum(delta) <> 0) d
         WHERE f.sbom_id = d.sbom_id AND f.id = d.id',
        source_rows
    );
    RETURN NULL;
END;
$$;

CREATE TRIGGER correlation_verdict_fact_references_insert
    AFTER INSERT ON correlation_verdict REFERENCING NEW TABLE AS new_verdicts
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_update_fact_references();
CREATE TRIGGER correlation_verdict_fact_references_update
    AFTER UPDATE ON correlation_verdict REFERENCING OLD TABLE AS old_verdicts NEW TABLE AS new_verdicts
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_update_fact_references();
CREATE TRIGGER correlation_verdict_fact_references_delete
    AFTER DELETE ON correlation_verdict REFERENCING OLD TABLE AS old_verdicts
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_update_fact_references();

-- Keep the decision fields accessible to SQL clients without hydrating display data.
CREATE VIEW correlation_verdict_decision AS
SELECT v.sbom_id, v.node_id, v.vulnerability_id, v.status,
       CASE WHEN v.snapshot->'explanation'->>'winner' IS NOT NULL
            THEN (f.payload->>'advisory_id')::uuid END AS winning_advisory_id,
       (v.snapshot->>'confidence')::double precision AS confidence,
       (v.snapshot->>'has_conflict')::boolean AS has_conflict,
       v.remediation_count, s.generation
FROM correlation_verdict v
JOIN correlation_verdict_fact f
  ON f.sbom_id = v.sbom_id AND f.id = (v.snapshot->>'vulnerability')::uuid AND f.kind='vulnerability'
JOIN correlation_verdict_state s ON s.sbom_id = v.sbom_id;

UPDATE correlation_verdict_state
SET completed_revision = 0, completed_input_revision = 0, generation = NULL,
    completed_at = NULL, queued_at = clock_timestamp(), attempts = 0, retry_at = clock_timestamp();

-- Fence older workers and make all existing SBOMs pending.
UPDATE correlation_verdict_revision
SET resolver_version = 5, revision = revision + 1, changed_at = clock_timestamp();

UPDATE correlation_verdict_publication SET revision = revision + 1;
