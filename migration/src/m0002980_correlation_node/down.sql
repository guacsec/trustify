DROP VIEW correlation_evidence_detail;
DROP VIEW correlation_evidence, correlation_verdict;
DROP FUNCTION correlation_write_node();
CREATE FUNCTION pg_temp.node_name(uuid) RETURNS text LANGUAGE sql STABLE STRICT AS $$
    SELECT node_id FROM correlation_node WHERE id=$1
$$;
ALTER TABLE correlation_evidence_row DROP CONSTRAINT evidence_node_fk;
ALTER TABLE correlation_verdict_row DROP CONSTRAINT verdict_node_fk;
ALTER TABLE correlation_verdict_dirty_group DROP CONSTRAINT dirty_node_fk;
ALTER TABLE correlation_evidence_row ALTER COLUMN node_id TYPE text USING pg_temp.node_name(node_id);
ALTER TABLE correlation_verdict_row ALTER COLUMN node_id TYPE text COLLATE "C" USING pg_temp.node_name(node_id);
ALTER TABLE correlation_verdict_dirty_group ALTER COLUMN node_id TYPE text COLLATE "C" USING pg_temp.node_name(node_id);
ALTER TABLE correlation_evidence_row RENAME TO correlation_evidence;
ALTER TABLE correlation_verdict_row RENAME TO correlation_verdict;
DROP FUNCTION pg_temp.node_name(uuid);
DROP TABLE correlation_node;
