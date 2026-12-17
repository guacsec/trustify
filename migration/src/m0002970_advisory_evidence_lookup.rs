use sea_orm_migration::{
    prelude::*,
    sea_orm::{DbBackend, Statement},
};

#[derive(DeriveMigrationName)]
pub struct Migration;

const ADVISORY: &str = "idx_correlation_evidence_advisory";
const PAIR: &str = "idx_correlation_evidence_advisory_sbom";

// Install the replacement before dropping the old index. The advisory prefix
// still supports deletion and advisory-only reads. A new pair must not require
// another scan of every SBOM associated with the same advisory.
async fn replace_index(
    manager: &SchemaManager<'_>,
    old: &str,
    new: &str,
    columns: &str,
) -> Result<(), DbErr> {
    let db = manager.get_connection();
    // Interrupted concurrent builds can leave an unusable index that would
    // otherwise cause IF NOT EXISTS to silently skip the retry.
    let invalid = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM pg_index WHERE indexrelid = to_regclass($1)
             AND indrelid = 'correlation_evidence'::regclass AND NOT indisvalid",
            [new.into()],
        ))
        .await?
        .is_some();
    if invalid {
        db.execute_unprepared(&format!("DROP INDEX CONCURRENTLY IF EXISTS {new}"))
            .await?;
    }
    db.execute_unprepared(&format!(
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS {new} ON correlation_evidence ({columns})"
    ))
    .await?;
    db.execute_unprepared(&format!("DROP INDEX CONCURRENTLY IF EXISTS {old}"))
        .await?;
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    fn use_transaction(&self) -> Option<bool> {
        Some(false)
    }

    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        replace_index(manager, ADVISORY, PAIR, "advisory_id, sbom_id").await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        replace_index(manager, PAIR, ADVISORY, "advisory_id").await
    }
}
