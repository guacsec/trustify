use sea_orm_migration::prelude::*;
use trustify_module_ingestor::graph::version_keys::backfill_stated_ranges;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_unprepared(
            r#"DELETE FROM version_range_key k USING version_range r
            WHERE k.version_range_id = r.id AND k.state = 'unevaluable'
              AND k.scheme IN ('semver', 'npm', 'cargo')
              AND ((r.low_version = '0' AND r.low_inclusive AND r.high_version IS DISTINCT FROM '0')
                   OR r.low_version ~ '^[0-9]+\.[0-9]+$'
                   OR r.high_version ~ '^[0-9]+\.[0-9]+$')"#,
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
