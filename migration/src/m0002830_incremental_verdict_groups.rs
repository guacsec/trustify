use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_unprepared(
            r#"
ALTER TABLE correlation_verdict_state ADD COLUMN full_input_revision bigint NOT NULL DEFAULT 1;
UPDATE correlation_verdict_state SET full_input_revision = input_revision;

CREATE TABLE correlation_verdict_dirty_group (
    sbom_id uuid NOT NULL REFERENCES sbom(sbom_id) ON DELETE CASCADE,
    node_id text COLLATE "C" NOT NULL,
    vulnerability_id text COLLATE "C" NOT NULL,
    input_revision bigint NOT NULL,
    PRIMARY KEY (sbom_id, node_id, vulnerability_id)
);

-- Keep the original entry point for changes that aren't tied to individual groups.
CREATE OR REPLACE FUNCTION correlation_verdict_dirty(ids uuid[]) RETURNS void LANGUAGE sql AS $$
    INSERT INTO correlation_verdict_state(sbom_id)
        SELECT sbom_id FROM sbom WHERE sbom_id = ANY(ids) ORDER BY sbom_id
    ON CONFLICT(sbom_id) DO UPDATE SET
        input_revision = correlation_verdict_state.input_revision + 1,
        full_input_revision = correlation_verdict_state.input_revision + 1,
        queued_at = CASE WHEN correlation_verdict_state.input_revision = correlation_verdict_state.completed_input_revision
            THEN clock_timestamp() ELSE correlation_verdict_state.queued_at END,
        attempts = 0, retry_at = clock_timestamp();
$$;
"#,
        ).await?;

        install_group_functions(manager, false, true).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        for (table, trigger, function) in [
            (
                "correlation_evidence",
                "correlation_verdict_evidence_changed",
                "correlation_verdict_rows_changed",
            ),
            (
                "correlation_evidence_context",
                "correlation_verdict_context_changed",
                "correlation_verdict_context_changed",
            ),
        ] {
            for (suffix, event, references) in [
                ("ins", "INSERT", "NEW TABLE AS new_rows"),
                (
                    "upd",
                    "UPDATE",
                    "OLD TABLE AS old_rows NEW TABLE AS new_rows",
                ),
                ("del", "DELETE", "OLD TABLE AS old_rows"),
            ] {
                db.execute_unprepared(&format!(
                    "CREATE OR REPLACE TRIGGER {trigger}_{suffix} AFTER {event} ON {table} \
                     REFERENCING {references} FOR EACH STATEMENT \
                     WHEN (current_setting('trustify.correlation_defer_refresh_verdict', true) IS DISTINCT FROM 'on') \
                     EXECUTE FUNCTION {function}(); DROP FUNCTION {trigger}_{suffix}_groups()"
                )).await?;
            }
        }
        db.execute_unprepared(
            r#"
CREATE OR REPLACE FUNCTION correlation_verdict_dirty(ids uuid[]) RETURNS void LANGUAGE sql AS $$
    INSERT INTO correlation_verdict_state(sbom_id)
        SELECT sbom_id FROM sbom WHERE sbom_id = ANY(ids) ORDER BY sbom_id
    ON CONFLICT(sbom_id) DO UPDATE SET
        input_revision = correlation_verdict_state.input_revision + 1,
        queued_at = CASE WHEN correlation_verdict_state.input_revision = correlation_verdict_state.completed_input_revision
            THEN clock_timestamp() ELSE correlation_verdict_state.queued_at END,
        attempts = 0, retry_at = clock_timestamp();
$$;
DROP TABLE correlation_verdict_dirty_group;
ALTER TABLE correlation_verdict_state DROP COLUMN full_input_revision;
"#,
        ).await?;
        Ok(())
    }
}

pub(super) async fn install_group_functions(
    manager: &SchemaManager<'_>,
    deferred: bool,
    create_triggers: bool,
) -> Result<(), DbErr> {
    install_groups(manager, deferred, create_triggers, false).await
}

pub(super) async fn install_groups(
    manager: &SchemaManager<'_>,
    deferred: bool,
    create_triggers: bool,
    compact: bool,
) -> Result<(), DbErr> {
    let evidence = if compact {
        "correlation_evidence_row"
    } else {
        "correlation_evidence"
    };
    let node = if compact {
        "node_id"
    } else {
        r#"node_id COLLATE "C""#
    };
    let db = manager.get_connection();
    for (table, trigger) in [
        (
            "correlation_evidence",
            "correlation_verdict_evidence_changed",
        ),
        (
            "correlation_evidence_context",
            "correlation_verdict_context_changed",
        ),
    ] {
        for (suffix, event, references, rows) in [
            ("ins", "INSERT", "NEW TABLE AS new_rows", &["new_rows"][..]),
            (
                "upd",
                "UPDATE",
                "OLD TABLE AS old_rows NEW TABLE AS new_rows",
                &["old_rows", "new_rows"],
            ),
            ("del", "DELETE", "OLD TABLE AS old_rows", &["old_rows"]),
        ] {
            let function = format!("{trigger}_{suffix}_groups");
            let keys = rows
                .iter()
                .map(|rows| {
                    if table == "correlation_evidence" {
                        format!("SELECT sbom_id, node_id, vulnerability_id FROM {rows}")
                    } else {
                        format!(
                            "SELECT e.sbom_id, e.node_id, e.vulnerability_id FROM {rows} r \
                            JOIN {evidence} e ON e.id = r.evidence_id"
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join(" UNION ALL ");
            let collect = if deferred {
                format!(
                    r#"
    IF current_setting('trustify.correlation_defer_refresh_verdict', true) = 'groups' THEN
        INSERT INTO pg_temp.correlation_pending_groups
        SELECT sbom_id, node_id, vulnerability_id FROM ({keys}) k
        ON CONFLICT DO NOTHING;
        RETURN NULL;
    END IF;"#
                )
            } else {
                String::new()
            };
            db.execute_unprepared(&format!(
                    r#"CREATE OR REPLACE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN{collect}
    WITH groups AS MATERIALIZED (
        SELECT DISTINCT sbom_id, {node} AS node_id,
                        vulnerability_id COLLATE "C" AS vulnerability_id FROM ({keys}) k
    ), changed AS (
        INSERT INTO correlation_verdict_state(sbom_id)
            SELECT sbom_id FROM sbom WHERE sbom_id IN (SELECT sbom_id FROM groups) ORDER BY sbom_id
        ON CONFLICT(sbom_id) DO UPDATE SET
            input_revision = correlation_verdict_state.input_revision + 1,
            queued_at = CASE WHEN correlation_verdict_state.input_revision = correlation_verdict_state.completed_input_revision
                THEN clock_timestamp() ELSE correlation_verdict_state.queued_at END,
            attempts = 0, retry_at = clock_timestamp()
        RETURNING sbom_id, input_revision
    )
    INSERT INTO correlation_verdict_dirty_group
    SELECT g.sbom_id, g.node_id, g.vulnerability_id, c.input_revision
    FROM groups g JOIN changed c USING (sbom_id)
    ON CONFLICT (sbom_id, node_id, vulnerability_id)
    DO UPDATE SET input_revision = excluded.input_revision;
    RETURN NULL;
END $$;"#
                )).await?;
            if create_triggers {
                db.execute_unprepared(&format!(
                    r#"
CREATE OR REPLACE TRIGGER {trigger}_{suffix} AFTER {event} ON {table}
    REFERENCING {references} FOR EACH STATEMENT
    WHEN (current_setting('trustify.correlation_defer_refresh_verdict', true) IS DISTINCT FROM 'on')
    EXECUTE FUNCTION {function}();"#
                ))
                .await?;
            }
        }
    }
    Ok(())
}
