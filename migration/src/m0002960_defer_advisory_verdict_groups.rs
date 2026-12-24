use super::m0002830_incremental_verdict_groups::install_group_functions;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        install_group_functions(manager, true, false).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        install_group_functions(manager, false, false).await
    }
}
