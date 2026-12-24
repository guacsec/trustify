-- Block writers until the backfill and triggers commit together. Existing readers
-- can keep using purl_status. Build the index after the ordered bulk load.
LOCK TABLE purl_status IN SHARE ROW EXCLUSIVE MODE;

-- Matching groups requests by package. Keep their detail rows close together
-- on disk and keep the range and status columns in the original covering index.
CREATE TABLE purl_status_lookup AS
SELECT id, advisory_id, base_purl_id, qualified_purl_id, assertion_context_id,
       is_default, vulnerability_id, source_provider
FROM purl_status
ORDER BY base_purl_id, id;

ALTER TABLE purl_status_lookup ADD PRIMARY KEY (id);
ANALYZE purl_status_lookup;

CREATE FUNCTION sync_purl_status_lookup() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        TRUNCATE purl_status_lookup;
    ELSIF TG_OP = 'DELETE' THEN
        DELETE FROM purl_status_lookup WHERE id = OLD.id;
    ELSIF TG_OP = 'INSERT' THEN
        INSERT INTO purl_status_lookup
            (id, advisory_id, base_purl_id, qualified_purl_id, assertion_context_id,
             is_default, vulnerability_id, source_provider)
        VALUES (NEW.id, NEW.advisory_id, NEW.base_purl_id, NEW.qualified_purl_id,
                NEW.assertion_context_id, NEW.is_default, NEW.vulnerability_id, NEW.source_provider);
    ELSE
        UPDATE purl_status_lookup
        SET id = NEW.id, advisory_id = NEW.advisory_id, base_purl_id = NEW.base_purl_id,
            qualified_purl_id = NEW.qualified_purl_id, assertion_context_id = NEW.assertion_context_id,
            is_default = NEW.is_default, vulnerability_id = NEW.vulnerability_id,
            source_provider = NEW.source_provider
        WHERE id = OLD.id;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER sync_purl_status_lookup
AFTER INSERT OR UPDATE OR DELETE ON purl_status
FOR EACH ROW EXECUTE FUNCTION sync_purl_status_lookup();

CREATE TRIGGER truncate_purl_status_lookup
AFTER TRUNCATE ON purl_status
FOR EACH STATEMENT EXECUTE FUNCTION sync_purl_status_lookup();
