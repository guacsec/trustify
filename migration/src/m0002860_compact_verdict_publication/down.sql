DROP VIEW correlation_verdict_decision;

DROP TRIGGER correlation_verdict_fact_references_insert ON correlation_verdict;
DROP TRIGGER correlation_verdict_fact_references_update ON correlation_verdict;
DROP TRIGGER correlation_verdict_fact_references_delete ON correlation_verdict;
DROP FUNCTION correlation_verdict_update_fact_references();

-- The previous release rebuilds its publication format from the retained evidence.
TRUNCATE correlation_verdict, correlation_verdict_count, correlation_verdict_dirty_group,
    correlation_verdict_current;
ALTER TABLE correlation_verdict DROP COLUMN fact_ids;
DROP TABLE correlation_verdict_fact;

UPDATE correlation_verdict_state
SET completed_revision = 0, completed_input_revision = 0, generation = NULL,
    completed_at = NULL, queued_at = clock_timestamp(), attempts = 0, retry_at = clock_timestamp();

UPDATE correlation_verdict_revision
SET resolver_version = 4, revision = revision + 1, changed_at = clock_timestamp();

UPDATE correlation_verdict_publication SET revision = revision + 1;
