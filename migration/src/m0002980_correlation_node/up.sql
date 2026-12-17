CLOSE correlation_node_keys;
ANALYZE correlation_node;
DROP VIEW correlation_evidence_detail;
CREATE FUNCTION pg_temp.node_key(uuid, text) RETURNS uuid LANGUAGE sql STABLE STRICT AS $$
    SELECT id FROM correlation_node WHERE sbom_id=$1 AND node_id=$2 COLLATE "C"
$$;

ALTER TABLE correlation_evidence RENAME TO correlation_evidence_row;
ALTER TABLE correlation_verdict RENAME TO correlation_verdict_row;
ALTER TABLE correlation_evidence_row ALTER COLUMN node_id TYPE uuid USING pg_temp.node_key(sbom_id, node_id);
ALTER TABLE correlation_verdict_row ALTER COLUMN node_id TYPE uuid USING pg_temp.node_key(sbom_id, node_id);
ALTER TABLE correlation_verdict_dirty_group ALTER COLUMN node_id TYPE uuid USING pg_temp.node_key(sbom_id, node_id);
DROP FUNCTION pg_temp.node_key(uuid, text);

ALTER TABLE correlation_evidence_row ADD CONSTRAINT evidence_node_fk FOREIGN KEY (sbom_id,node_id) REFERENCES correlation_node(sbom_id,id);
ALTER TABLE correlation_verdict_row ADD CONSTRAINT verdict_node_fk FOREIGN KEY (sbom_id,node_id) REFERENCES correlation_node(sbom_id,id);
ALTER TABLE correlation_verdict_dirty_group ADD CONSTRAINT dirty_node_fk FOREIGN KEY (sbom_id,node_id) REFERENCES correlation_node(sbom_id,id);

-- Keep textual identities and ordering at the read boundary.
CREATE VIEW correlation_evidence AS
SELECT e.id, e.sbom_id, n.node_id COLLATE "default" AS node_id, e.advisory_id, e.vulnerability_id,
       e.status, e.confidence, e.extractor, e.matched_value_id, e.confidence_factors_id,
       e.source_assertions, e.created_at, e.context_set_id
FROM correlation_evidence_row e JOIN correlation_node n ON n.id=e.node_id AND n.sbom_id=e.sbom_id;

CREATE VIEW correlation_verdict AS
SELECT v.sbom_id, n.node_id, v.vulnerability_id, v.status, v.snapshot, v.remediation_count, v.snapshot_hash
FROM correlation_verdict_row v JOIN correlation_node n ON n.id=v.node_id AND n.sbom_id=v.sbom_id;

-- Set-based deletes preserve the statement-level transition tables.
CREATE RULE evidence_delete AS ON DELETE TO correlation_evidence DO INSTEAD
    DELETE FROM correlation_evidence_row WHERE id=OLD.id;
CREATE RULE verdict_delete AS ON DELETE TO correlation_verdict DO INSTEAD
    DELETE FROM correlation_verdict_row v USING correlation_node n
    WHERE n.sbom_id=OLD.sbom_id AND n.node_id=OLD.node_id AND v.sbom_id=n.sbom_id
      AND v.node_id=n.id AND v.vulnerability_id=OLD.vulnerability_id;

-- Single-row SeaORM writes use the textual views. Bulk writers register
-- UUIDv7 keys in Rust and bypass these triggers entirely.
CREATE FUNCTION correlation_write_node() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    k uuid;
    bytes bytea;
BEGIN
    SELECT id INTO k FROM correlation_node WHERE sbom_id=NEW.sbom_id AND node_id=NEW.node_id;
    IF k IS NULL THEN
        -- PostgreSQL before 18 lacks uuidv7(). Use the low 48 bits of epoch
        -- milliseconds and retain the random UUID's variant and random bits.
        bytes := overlay(uuid_send(gen_random_uuid()) placing
            substring(int8send(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint) from 3) from 1 for 6);
        bytes := set_byte(bytes, 6, 112 | (get_byte(bytes,6) & 15));
        INSERT INTO correlation_node VALUES (encode(bytes,'hex')::uuid, NEW.sbom_id, NEW.node_id)
            ON CONFLICT (sbom_id,node_id) DO NOTHING;
        SELECT id INTO STRICT k FROM correlation_node WHERE sbom_id=NEW.sbom_id AND node_id=NEW.node_id;
    END IF;
    IF TG_TABLE_NAME='correlation_evidence' THEN
            INSERT INTO correlation_evidence_row (id,sbom_id,node_id,advisory_id,vulnerability_id,status,confidence,
                extractor,matched_value_id,confidence_factors_id,source_assertions,created_at,context_set_id)
            VALUES (NEW.id,NEW.sbom_id,k,NEW.advisory_id,NEW.vulnerability_id,NEW.status,NEW.confidence,
                NEW.extractor,NEW.matched_value_id,NEW.confidence_factors_id,NEW.source_assertions,NEW.created_at,NEW.context_set_id);
    ELSE
        INSERT INTO correlation_verdict_row VALUES (NEW.sbom_id,k,NEW.vulnerability_id,NEW.status,NEW.snapshot,
            NEW.remediation_count,NEW.snapshot_hash);
    END IF;
    RETURN NEW;
END $$;
ALTER VIEW correlation_evidence ALTER COLUMN id SET DEFAULT gen_random_uuid();
ALTER VIEW correlation_evidence ALTER COLUMN created_at SET DEFAULT now();
ALTER VIEW correlation_verdict ALTER COLUMN snapshot_hash SET DEFAULT ''::bytea;
CREATE TRIGGER evidence_write INSTEAD OF INSERT ON correlation_evidence FOR EACH ROW EXECUTE FUNCTION correlation_write_node();
CREATE TRIGGER verdict_write INSTEAD OF INSERT ON correlation_verdict FOR EACH ROW EXECUTE FUNCTION correlation_write_node();

-- Keep the transition tables intact for multi-row updates too.
CREATE RULE evidence_update AS ON UPDATE TO correlation_evidence DO INSTEAD
UPDATE correlation_evidence_row SET id=NEW.id,sbom_id=NEW.sbom_id,node_id=(SELECT id FROM correlation_node WHERE sbom_id=NEW.sbom_id AND node_id=NEW.node_id),advisory_id=NEW.advisory_id,
    vulnerability_id=NEW.vulnerability_id,status=NEW.status,confidence=NEW.confidence,extractor=NEW.extractor,
    matched_value_id=NEW.matched_value_id,confidence_factors_id=NEW.confidence_factors_id,
    source_assertions=NEW.source_assertions,created_at=NEW.created_at,context_set_id=NEW.context_set_id WHERE id=OLD.id;
CREATE RULE verdict_update AS ON UPDATE TO correlation_verdict DO INSTEAD
UPDATE correlation_verdict_row SET sbom_id=NEW.sbom_id,node_id=(SELECT id FROM correlation_node WHERE sbom_id=NEW.sbom_id AND node_id=NEW.node_id),vulnerability_id=NEW.vulnerability_id,
    status=NEW.status,snapshot=NEW.snapshot,remediation_count=NEW.remediation_count,snapshot_hash=NEW.snapshot_hash
WHERE sbom_id=OLD.sbom_id AND node_id=(SELECT id FROM correlation_node WHERE sbom_id=OLD.sbom_id AND node_id=OLD.node_id)
    AND vulnerability_id=OLD.vulnerability_id;
