use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Recomputing an SBOM's verdicts only writes the ones whose snapshot changed, which the
        // hash tells without reading the stored snapshot. Existing verdicts get an empty hash,
        // which no snapshot has, so their next computation writes them once. A constant default
        // doesn't rewrite the table.
        manager
            .alter_table(
                Table::alter()
                    .table(CorrelationVerdict::Table)
                    .add_column_if_not_exists(
                        ColumnDef::new(CorrelationVerdict::SnapshotHash)
                            .binary()
                            .not_null()
                            .default(Expr::cust("''::bytea")),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(CorrelationVerdict::Table)
                    .drop_column(CorrelationVerdict::SnapshotHash)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum CorrelationVerdict {
    Table,
    SnapshotHash,
}
