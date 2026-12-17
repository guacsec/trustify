use super::{
    m0002830_incremental_verdict_groups::install_groups, m0002840_evidence_detail_context_set,
};
use sea_orm_migration::{
    prelude::*,
    sea_orm::{DbBackend, Statement},
};
use uuid::Uuid;

#[derive(DeriveMigrationName)]
pub struct Migration;

// Both directions rewrite the derived tables. Run with workers stopped.
// Preserve existing snapshots, evidence IDs, links and pending revisions.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_unprepared(include_str!("m0002980_correlation_node/prepare.sql"))
            .await?;
        loop {
            let rows = db
                .query_all_raw(Statement::from_string(
                    DbBackend::Postgres,
                    "FETCH FORWARD 5000 FROM correlation_node_keys",
                ))
                .await?;
            if rows.is_empty() {
                break;
            }
            let mut ids = Vec::with_capacity(rows.len());
            let mut sboms = Vec::with_capacity(rows.len());
            let mut names = Vec::with_capacity(rows.len());
            for row in rows {
                ids.push(Uuid::now_v7());
                sboms.push(row.try_get_by_index::<Uuid>(0)?);
                names.push(row.try_get_by_index::<String>(1)?);
            }
            db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                "INSERT INTO correlation_node SELECT * FROM unnest($1::uuid[], $2::uuid[], $3::text[])",
                [ids.into(), sboms.into(), names.into()])).await?;
        }
        db.execute_unprepared(include_str!("m0002980_correlation_node/up.sql"))
            .await?;
        install_groups(manager, true, false, true).await?;
        m0002840_evidence_detail_context_set::Migration
            .up(manager)
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(include_str!("m0002980_correlation_node/down.sql"))
            .await?;
        install_groups(manager, true, false, false).await?;
        m0002840_evidence_detail_context_set::Migration
            .up(manager)
            .await
    }
}
