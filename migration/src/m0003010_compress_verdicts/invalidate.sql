-- Only derived publications change format. Keep evidence, node mappings and
-- extraction work intact. A missing generation forces a full verdict rebuild,
-- including for SBOMs whose previous publication had no findings.
DROP VIEW correlation_verdict;
TRUNCATE correlation_verdict_row, correlation_verdict_count,
         correlation_verdict_dirty_group, correlation_verdict_current;

UPDATE correlation_verdict_state
SET generation = NULL, completed_at = NULL,
    completed_revision = 0, completed_input_revision = 0,
    attempts = 0, retry_at = now(), queued_at = now();
UPDATE correlation_verdict_publication SET revision = revision + 1;
