use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                r#"
ALTER TABLE correlation_evidence ADD COLUMN context_set_id uuid;

-- Sets are local to an SBOM, so workers don't contend on shared sets and deletion
-- of the SBOM collects them. Existing evidence is left in the original link table.
CREATE TABLE correlation_evidence_context_set_link (
    sbom_id uuid NOT NULL REFERENCES sbom(sbom_id) ON DELETE CASCADE,
    set_id uuid NOT NULL,
    context_id uuid NOT NULL REFERENCES assertion_context(id),
    source correlation_context_source NOT NULL,
    distance integer NOT NULL,
    node_identifier text NOT NULL,
    context_identifier text NOT NULL,
    confidence double precision NOT NULL,
    PRIMARY KEY (sbom_id, set_id, context_id, node_identifier, context_identifier)
);
CREATE INDEX correlation_evidence_context_set_context_idx
    ON correlation_evidence_context_set_link (context_id);

CREATE VIEW correlation_evidence_context_detail AS
SELECT evidence_id, context_id, source, distance, node_identifier, context_identifier, confidence
FROM correlation_evidence_context
UNION ALL
SELECT e.id, c.context_id, c.source, c.distance, c.node_identifier, c.context_identifier, c.confidence
FROM correlation_evidence e
JOIN correlation_evidence_context_set_link c ON c.sbom_id = e.sbom_id AND c.set_id = e.context_set_id;

-- Rebuild verdict snapshots and keep workers that don't read shared context sets from publishing.
UPDATE correlation_verdict_revision
SET resolver_version = 4, revision = revision + 1, changed_at = clock_timestamp();
"#,
            )
            .await
            .map(|_| ())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                r#"
UPDATE correlation_verdict_revision
SET resolver_version = 3, revision = revision + 1, changed_at = clock_timestamp();

-- The global revision invalidates all verdicts; suppress per-SBOM invalidation while copying links.
DO $$
DECLARE
    previous text := coalesce(current_setting('trustify.correlation_defer_refresh_verdict', true), '');
BEGIN
    PERFORM set_config('trustify.correlation_defer_refresh_verdict', 'on', true);
    INSERT INTO correlation_evidence_context
        (evidence_id, context_id, source, distance, node_identifier, context_identifier, confidence)
    SELECT e.id, c.context_id, c.source, c.distance, c.node_identifier, c.context_identifier, c.confidence
    FROM correlation_evidence e
    JOIN correlation_evidence_context_set_link c ON c.sbom_id = e.sbom_id AND c.set_id = e.context_set_id
    ON CONFLICT (evidence_id, context_id, node_identifier, context_identifier) DO NOTHING;
    PERFORM set_config('trustify.correlation_defer_refresh_verdict', previous, true);
END $$;
DROP VIEW correlation_evidence_context_detail;
DROP TABLE correlation_evidence_context_set_link;
ALTER TABLE correlation_evidence DROP COLUMN context_set_id;
"#,
            )
            .await
            .map(|_| ())
    }
}
