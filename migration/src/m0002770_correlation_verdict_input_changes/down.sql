-- As left by m0002610 and m0002710: every statement invalidates the verdicts of every SBOM.
CREATE FUNCTION correlation_verdict_global_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('trustify.correlation_defer_invalidation', true) = 'on' THEN
        RETURN NULL;
    END IF;
    UPDATE correlation_verdict_revision SET revision = revision + 1, changed_at = clock_timestamp();
    RETURN NULL;
END $$;

DO $$ DECLARE t text; op text; BEGIN
    FOREACH t IN ARRAY ARRAY['correlation_provider_alias', 'remediation', 'remediation_purl_status',
        'remediation_cpe_assertion', 'remediation_hash_assertion',
        'remediation_product_identifier_assertion', 'organization', 'assertion_context',
        'advisory', 'vulnerability', 'sbom', 'sbom_package', 'sbom_node'] LOOP
        FOREACH op IN ARRAY ARRAY['ins', 'upd', 'del'] LOOP
            EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', 'correlation_verdict_input_changed_' || op, t);
        END LOOP;
    END LOOP;
    FOREACH t IN ARRAY ARRAY['correlation_provider_alias', 'remediation', 'remediation_purl_status',
        'remediation_product_status', 'remediation_cpe_assertion', 'remediation_hash_assertion',
        'remediation_product_identifier_assertion', 'organization', 'assertion_context'] LOOP
        EXECUTE format('CREATE TRIGGER correlation_verdict_global_changed AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed()', t);
    END LOOP;
END $$;
CREATE TRIGGER correlation_verdict_global_changed AFTER UPDATE OR DELETE ON advisory
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed();
CREATE TRIGGER correlation_verdict_global_changed AFTER UPDATE ON vulnerability
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed();
CREATE TRIGGER correlation_verdict_global_changed AFTER UPDATE ON sbom
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed();
CREATE TRIGGER correlation_verdict_global_changed AFTER UPDATE ON sbom_package
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed();
CREATE TRIGGER correlation_verdict_global_changed AFTER UPDATE ON sbom_node
    FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed();

DROP FUNCTION correlation_verdict_input_changed();
