use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // Defensive backfill: column is nullable with DEFAULT false, entity expects bool.
        // Dump has 0 NULLs, but ensure NOT NULL can be set without failure.
        db.execute_unprepared("UPDATE advisory SET deprecated = false WHERE deprecated IS NULL")
            .await?;
        db.execute_unprepared("ALTER TABLE advisory ALTER COLUMN deprecated SET NOT NULL")
            .await?;
        db.execute_unprepared("ALTER TABLE advisory ALTER COLUMN deprecated SET DEFAULT false")
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_unprepared("ALTER TABLE advisory ALTER COLUMN deprecated DROP NOT NULL")
            .await?;
        Ok(())
    }
}
