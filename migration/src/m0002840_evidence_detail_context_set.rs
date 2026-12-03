use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const EVIDENCE_DETAIL: &str =
    "SELECT e.id, e.sbom_id, e.node_id, e.advisory_id, e.vulnerability_id,
       e.status, e.confidence, e.extractor, m.value AS matched_value, e.created_at,
       f.value AS confidence_factors, e.source_assertions";
const EVIDENCE_JOINS: &str = "FROM correlation_evidence e
LEFT JOIN correlation_matched_value m ON m.id = e.matched_value_id
LEFT JOIN correlation_confidence_factors f ON f.id = e.confidence_factors_id";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(&format!(
                "CREATE OR REPLACE VIEW correlation_evidence_detail AS
                 {EVIDENCE_DETAIL}, e.context_set_id {EVIDENCE_JOINS}"
            ))
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // CREATE OR REPLACE VIEW can append columns but cannot remove them.
        manager
            .get_connection()
            .execute_unprepared(&format!(
                "DROP VIEW correlation_evidence_detail;
                 CREATE VIEW correlation_evidence_detail AS {EVIDENCE_DETAIL} {EVIDENCE_JOINS}"
            ))
            .await?;
        Ok(())
    }
}
