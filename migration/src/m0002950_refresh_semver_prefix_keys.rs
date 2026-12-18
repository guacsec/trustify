use sea_orm_migration::prelude::*;
use trustify_module_ingestor::graph::version_keys::backfill_stated_ranges;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_unprepared(
            "DELETE FROM version_range_key
             WHERE state = 'unevaluable' AND scheme IN ('semver', 'npm', 'cargo')",
        )
        .await?;
        backfill_stated_ranges(db).await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // The preceding schema migrations own the derived keys.
        Ok(())
    }
}
