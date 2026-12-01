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
            .await?;
        // Computing all verdicts again stores their hash, and the scores the resolver left out
        // for all but one node of a vulnerability in a batch. Keeps older workers from publishing.
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE correlation_verdict_revision SET resolver_version = 3, revision = revision + 1, changed_at = clock_timestamp()",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE correlation_verdict_revision SET resolver_version = 2, revision = revision + 1, changed_at = clock_timestamp()",
            )
            .await?;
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
