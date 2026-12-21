-- Evidence is only stored for current advisories. Queue an advisory superseded by a later revision,
-- to remove its evidence, and one which is current again (its later revision was deleted), to
-- extract it. The deprecation is updated for all revisions of a document, mostly without a change.
--
-- Evidence already stored for deprecated advisories stays until its SBOM is refreshed. Verdicts
-- ignore it, and deleting most of a large table here would take far too long.
CREATE FUNCTION correlation_advisory_deprecated() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO correlation_extraction_queue(id, entity_type, entity_id)
        SELECT gen_random_uuid(), 'advisory', n.id
        FROM new_rows n JOIN old_rows o ON o.id = n.id
        WHERE n.deprecated <> o.deprecated;
    RETURN NULL;
END $$;

CREATE TRIGGER correlation_advisory_deprecated AFTER UPDATE ON advisory
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_advisory_deprecated();
