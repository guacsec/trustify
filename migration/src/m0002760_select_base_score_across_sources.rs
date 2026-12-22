use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(include_str!(
                "m0002760_select_base_score_across_sources/up.sql"
            ))
            .await
            .map(|_| ())
    }

    // Data-fix only: the previous (CVE-record-only) aggregates are re-derived by the ingestor
    // rule they came from only on re-ingestion, so rollback leaves the selected values in place.
    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}
