use sea_orm_migration::{
    prelude::*,
    sea_orm::{DbBackend, Statement},
};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    fn use_transaction(&self) -> Option<bool> {
        // PostgreSQL cannot create or drop an index concurrently in a transaction.
        Some(false)
    }

    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // A failed concurrent build can leave an invalid index behind. Remove it so
        // IF NOT EXISTS can adopt a valid manual build without hiding a failed one.
        let invalid = db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT 1 FROM pg_index \
                 WHERE indexrelid = to_regclass('purl_status_match_cover_idx') \
                   AND indrelid = 'purl_status'::regclass AND NOT indisvalid",
            ))
            .await?
            .is_some();
        if invalid {
            self.down(manager).await?;
        }

        // The matcher scans by base PURL and needs the advisory, status, range and row IDs.
        db.execute_unprepared(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS purl_status_match_cover_idx \
             ON purl_status (base_purl_id, advisory_id, status_id) INCLUDE (version_range_id, id)",
        )
        .await
        .map(|_| ())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP INDEX CONCURRENTLY IF EXISTS purl_status_match_cover_idx")
            .await
            .map(|_| ())
    }
}
