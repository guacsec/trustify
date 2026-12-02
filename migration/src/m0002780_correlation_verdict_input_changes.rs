//! Statement-level triggers fire for every statement, even one changing no row, like an insert
//! whose rows all conflict, or an update of columns verdicts don't read. Each of those invalidated
//! the verdicts of every SBOM. Now a statement only invalidates them if it changes rows, and an
//! update only if it changes one of the columns verdicts read.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const ALL: &[&str] = &["INSERT", "UPDATE", "DELETE"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // invalidate the verdicts of every SBOM, unless the transaction defers it (see m0002710)
        db.execute_unprepared(
            r#"CREATE FUNCTION correlation_verdict_invalidate() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('trustify.correlation_defer_invalidation', true) IS DISTINCT FROM 'on' THEN
        UPDATE correlation_verdict_revision SET revision = revision + 1, changed_at = clock_timestamp();
    END IF;
END $$"#,
        )
        .await?;
        // invalidate verdicts if a statement changed rows
        db.execute_unprepared(
            r#"CREATE FUNCTION correlation_verdict_input_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM old_rows) THEN
            PERFORM correlation_verdict_invalidate();
        END IF;
    ELSIF EXISTS (SELECT 1 FROM new_rows) THEN
        PERFORM correlation_verdict_invalidate();
    END IF;
    RETURN NULL;
END $$"#,
        )
        .await?;

        invalidate_on(db, "correlation_provider_alias", ALL, &[]).await?;
        invalidate_on(db, "remediation_purl_status", ALL, &[]).await?;
        invalidate_on(db, "remediation_cpe_assertion", ALL, &[]).await?;
        invalidate_on(db, "remediation_hash_assertion", ALL, &[]).await?;
        invalidate_on(db, "remediation_product_identifier_assertion", ALL, &[]).await?;
        invalidate_on(
            db,
            "remediation",
            ALL,
            &[
                "id",
                "advisory_id",
                "vulnerability_id",
                "category",
                "details",
                "url",
            ],
        )
        .await?;
        invalidate_on(db, "organization", ALL, &["id", "name"]).await?;
        invalidate_on(db, "assertion_context", ALL, &["id", "category", "name"]).await?;
        invalidate_on(
            db,
            "advisory",
            &["UPDATE", "DELETE"],
            &[
                "id",
                "identifier",
                "labels",
                "deprecated",
                "issuer_id",
                "publisher_namespace",
            ],
        )
        .await?;
        invalidate_on(db, "vulnerability", &["UPDATE"], &["id", "title"]).await?;
        invalidate_on(
            db,
            "sbom",
            &["UPDATE"],
            &["sbom_id", "node_id", "suppliers"],
        )
        .await?;
        invalidate_on(
            db,
            "sbom_package",
            &["UPDATE"],
            &["sbom_id", "node_id", "supplier"],
        )
        .await?;
        invalidate_on(
            db,
            "sbom_node",
            &["UPDATE"],
            &["sbom_id", "node_id", "name"],
        )
        .await?;

        // verdicts read remediations through the assertions they remediate, not product statuses
        db.execute_unprepared(
            "DROP TRIGGER correlation_verdict_global_changed ON remediation_product_status",
        )
        .await?;
        db.execute_unprepared("DROP FUNCTION correlation_verdict_global_changed()")
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // as left by m0002610 and m0002710
        db.execute_unprepared(
            r#"CREATE FUNCTION correlation_verdict_global_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('trustify.correlation_defer_invalidation', true) = 'on' THEN
        RETURN NULL;
    END IF;
    UPDATE correlation_verdict_revision SET revision = revision + 1, changed_at = clock_timestamp();
    RETURN NULL;
END $$"#,
        )
        .await?;

        restore_global(db, "correlation_provider_alias", ALL).await?;
        restore_global(db, "remediation_purl_status", ALL).await?;
        restore_global(db, "remediation_cpe_assertion", ALL).await?;
        restore_global(db, "remediation_hash_assertion", ALL).await?;
        restore_global(db, "remediation_product_identifier_assertion", ALL).await?;
        restore_global(db, "remediation", ALL).await?;
        restore_global(db, "remediation_product_status", ALL).await?;
        restore_global(db, "organization", ALL).await?;
        restore_global(db, "assertion_context", ALL).await?;
        restore_global(db, "advisory", &["UPDATE", "DELETE"]).await?;
        restore_global(db, "vulnerability", &["UPDATE"]).await?;
        restore_global(db, "sbom", &["UPDATE"]).await?;
        restore_global(db, "sbom_package", &["UPDATE"]).await?;
        restore_global(db, "sbom_node", &["UPDATE"]).await?;

        db.execute_unprepared("DROP FUNCTION correlation_verdict_input_changed()")
            .await?;
        db.execute_unprepared("DROP FUNCTION correlation_verdict_invalidate()")
            .await?;
        Ok(())
    }
}

/// Replace the global trigger on `table` with triggers invalidating verdicts on `events`, only if
/// a statement changes rows.
///
/// An update only invalidates them if it changes one of `columns`: the primary key, so rows
/// swapping values count, and the columns verdicts read. Empty treats every updated row as changed.
async fn invalidate_on(
    db: &impl ConnectionTrait,
    table: &str,
    events: &[&str],
    columns: &[&str],
) -> Result<(), DbErr> {
    db.execute_unprepared(&format!(
        "DROP TRIGGER correlation_verdict_global_changed ON {table}"
    ))
    .await?;
    for event in events {
        let mut function = "correlation_verdict_input_changed".to_string();
        let transition_tables = match *event {
            "INSERT" => "NEW TABLE AS new_rows",
            "DELETE" => "OLD TABLE AS old_rows",
            _ => {
                if !columns.is_empty() {
                    function = format!("correlation_verdict_input_{table}_changed");
                    let columns = columns.join(", ");
                    db.execute_unprepared(&format!(
                        r#"CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT {columns} FROM old_rows EXCEPT ALL SELECT {columns} FROM new_rows) THEN
        PERFORM correlation_verdict_invalidate();
    END IF;
    RETURN NULL;
END $$"#
                    ))
                    .await?;
                }
                "OLD TABLE AS old_rows NEW TABLE AS new_rows"
            }
        };
        db.execute_unprepared(&format!(
            "CREATE TRIGGER correlation_verdict_input_changed_{} AFTER {event} ON {table} REFERENCING {transition_tables} FOR EACH STATEMENT EXECUTE FUNCTION {function}()",
            event.to_lowercase()
        ))
        .await?;
    }
    Ok(())
}

/// Restore the global trigger of m0002610 on `table`, invalidating verdicts on `events`.
async fn restore_global(
    db: &impl ConnectionTrait,
    table: &str,
    events: &[&str],
) -> Result<(), DbErr> {
    for event in events {
        db.execute_unprepared(&format!(
            "DROP TRIGGER IF EXISTS correlation_verdict_input_changed_{} ON {table}",
            event.to_lowercase()
        ))
        .await?;
    }
    db.execute_unprepared(&format!(
        "DROP FUNCTION IF EXISTS correlation_verdict_input_{table}_changed()"
    ))
    .await?;
    db.execute_unprepared(&format!(
        "CREATE TRIGGER correlation_verdict_global_changed AFTER {} ON {table} FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed()",
        events.join(" OR ")
    ))
    .await?;
    Ok(())
}
