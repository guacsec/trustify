use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(concat!(
                include_str!("m0003010_compress_verdicts/invalidate.sql"),
                include_str!("m0003010_compress_verdicts/up.sql"),
                include_str!("m0003010_compress_verdicts/view.sql"),
            ))
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(concat!(
                include_str!("m0003010_compress_verdicts/invalidate.sql"),
                include_str!("m0003010_compress_verdicts/down.sql"),
                include_str!("m0003010_compress_verdicts/view.sql"),
            ))
            .await?;
        Ok(())
    }
}
