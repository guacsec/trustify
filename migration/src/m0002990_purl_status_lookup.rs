use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(include_str!("m0002990_purl_status_lookup/up.sql"))
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "DROP TRIGGER sync_purl_status_lookup ON purl_status;
                 DROP TRIGGER truncate_purl_status_lookup ON purl_status;
                 DROP FUNCTION sync_purl_status_lookup();
                 DROP TABLE purl_status_lookup;",
            )
            .await?;
        Ok(())
    }
}
