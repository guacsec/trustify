-- Statement-level triggers fire for every statement, even one changing no row, like an insert whose
-- rows all conflict, or an update of columns verdicts don't read. Each of those invalidated the
-- verdicts of every SBOM. Now a statement only invalidates them if it changes rows, and an update
-- only if it changes one of the columns given to the trigger.
CREATE FUNCTION correlation_verdict_input_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    changed boolean;
BEGIN
    IF current_setting('trustify.correlation_defer_invalidation', true) = 'on' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT' THEN
        changed := EXISTS (SELECT 1 FROM new_rows);
    ELSIF TG_OP = 'DELETE' THEN
        changed := EXISTS (SELECT 1 FROM old_rows);
    ELSIF TG_NARGS = 0 THEN
        changed := EXISTS (SELECT 1 FROM new_rows);
    ELSE
        -- the arguments include the primary key, so rows swapping values still count as changed
        EXECUTE format('SELECT EXISTS (SELECT %1$s FROM old_rows EXCEPT ALL SELECT %1$s FROM new_rows)',
            (SELECT string_agg(quote_ident(c), ', ') FROM unnest(TG_ARGV) c))
            INTO changed;
    END IF;
    IF changed THEN
        UPDATE correlation_verdict_revision SET revision = revision + 1, changed_at = clock_timestamp();
    END IF;
    RETURN NULL;
END $$;

-- Replaces the trigger `correlation_verdict_global_changed` on a table with one trigger per
-- operation, as transition tables require. `columns` are the primary key and the columns verdicts
-- read; empty treats every updated row as changed.
CREATE FUNCTION correlation_verdict_input_triggers(tbl text, ops text[], columns text[]) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    op text;
    args text := (SELECT coalesce(string_agg(quote_literal(c), ', '), '') FROM unnest(columns) c);
BEGIN
    EXECUTE format('DROP TRIGGER correlation_verdict_global_changed ON %I', tbl);
    FOREACH op IN ARRAY ops LOOP
        EXECUTE CASE op
            WHEN 'ins' THEN format('CREATE TRIGGER correlation_verdict_input_changed_ins AFTER INSERT ON %I REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_input_changed()', tbl)
            WHEN 'upd' THEN format('CREATE TRIGGER correlation_verdict_input_changed_upd AFTER UPDATE ON %I REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_input_changed(%s)', tbl, args)
            WHEN 'del' THEN format('CREATE TRIGGER correlation_verdict_input_changed_del AFTER DELETE ON %I REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_input_changed()', tbl)
        END;
    END LOOP;
END $$;

SELECT correlation_verdict_input_triggers('correlation_provider_alias', ARRAY['ins', 'upd', 'del'], ARRAY[]::text[]);
SELECT correlation_verdict_input_triggers('remediation', ARRAY['ins', 'upd', 'del'], ARRAY['id', 'advisory_id', 'vulnerability_id', 'category', 'details', 'url']);
SELECT correlation_verdict_input_triggers('remediation_purl_status', ARRAY['ins', 'upd', 'del'], ARRAY[]::text[]);
SELECT correlation_verdict_input_triggers('remediation_cpe_assertion', ARRAY['ins', 'upd', 'del'], ARRAY[]::text[]);
SELECT correlation_verdict_input_triggers('remediation_hash_assertion', ARRAY['ins', 'upd', 'del'], ARRAY[]::text[]);
SELECT correlation_verdict_input_triggers('remediation_product_identifier_assertion', ARRAY['ins', 'upd', 'del'], ARRAY[]::text[]);
SELECT correlation_verdict_input_triggers('organization', ARRAY['ins', 'upd', 'del'], ARRAY['id', 'name']);
SELECT correlation_verdict_input_triggers('assertion_context', ARRAY['ins', 'upd', 'del'], ARRAY['id', 'category', 'name']);
SELECT correlation_verdict_input_triggers('advisory', ARRAY['upd', 'del'], ARRAY['id', 'identifier', 'labels', 'deprecated', 'issuer_id', 'publisher_namespace']);
SELECT correlation_verdict_input_triggers('vulnerability', ARRAY['upd'], ARRAY['id', 'title']);
SELECT correlation_verdict_input_triggers('sbom', ARRAY['upd'], ARRAY['sbom_id', 'node_id', 'suppliers']);
SELECT correlation_verdict_input_triggers('sbom_package', ARRAY['upd'], ARRAY['sbom_id', 'node_id', 'supplier']);
SELECT correlation_verdict_input_triggers('sbom_node', ARRAY['upd'], ARRAY['sbom_id', 'node_id', 'name']);
DROP FUNCTION correlation_verdict_input_triggers(text, text[], text[]);

-- Verdicts read remediations through the assertions they remediate, never through product statuses.
DROP TRIGGER correlation_verdict_global_changed ON remediation_product_status;

DROP FUNCTION correlation_verdict_global_changed();
