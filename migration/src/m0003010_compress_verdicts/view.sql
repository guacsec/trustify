CREATE VIEW correlation_verdict AS
SELECT v.sbom_id, n.node_id, v.vulnerability_id, v.status, v.snapshot, v.remediation_count, v.snapshot_hash
FROM correlation_verdict_row v JOIN correlation_node n ON n.id=v.node_id AND n.sbom_id=v.sbom_id;
CREATE RULE verdict_delete AS ON DELETE TO correlation_verdict DO INSTEAD
    DELETE FROM correlation_verdict_row v USING correlation_node n
    WHERE n.sbom_id=OLD.sbom_id AND n.node_id=OLD.node_id AND v.sbom_id=n.sbom_id
      AND v.node_id=n.id AND v.vulnerability_id=OLD.vulnerability_id;
ALTER VIEW correlation_verdict ALTER COLUMN snapshot_hash SET DEFAULT ''::bytea;
CREATE TRIGGER verdict_write INSTEAD OF INSERT ON correlation_verdict FOR EACH ROW EXECUTE FUNCTION correlation_write_node();
CREATE RULE verdict_update AS ON UPDATE TO correlation_verdict DO INSTEAD
UPDATE correlation_verdict_row SET sbom_id=NEW.sbom_id,node_id=(SELECT id FROM correlation_node WHERE sbom_id=NEW.sbom_id AND node_id=NEW.node_id),vulnerability_id=NEW.vulnerability_id,
    status=NEW.status,snapshot=NEW.snapshot,remediation_count=NEW.remediation_count,snapshot_hash=NEW.snapshot_hash
WHERE sbom_id=OLD.sbom_id AND node_id=(SELECT id FROM correlation_node WHERE sbom_id=OLD.sbom_id AND node_id=OLD.node_id)
    AND vulnerability_id=OLD.vulnerability_id;
