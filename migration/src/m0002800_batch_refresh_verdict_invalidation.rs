use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        replace_triggers(
            manager,
            "WHEN (current_setting('trustify.correlation_defer_refresh_verdict', true) IS DISTINCT FROM 'on')",
        )
        .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        replace_triggers(manager, "").await
    }
}

async fn replace_triggers(manager: &SchemaManager<'_>, condition: &str) -> Result<(), DbErr> {
    let db = manager.get_connection();
    // Keep the original trigger functions for incremental extraction and other writes.
    // A full refresh already knows its SBOM, so it skips the transition-table queries.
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
                 REFERENCING {references} FOR EACH STATEMENT {condition} EXECUTE FUNCTION {function}()"
            ))
            .await?;
        }
    }
    Ok(())
}
