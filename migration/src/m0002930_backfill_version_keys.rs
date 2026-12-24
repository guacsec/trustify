use sea_orm_migration::prelude::*;
use trustify_common::db::sql;
use trustify_module_ingestor::graph::{
    purl::backfill_observed_purl_keys, version_keys::backfill_stated_ranges,
};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let observed = backfill_observed_purl_keys(db).await?;
        tracing::info!(observed, "Finished observed PURL version-key backfill");
        let ranges = backfill_stated_ranges(db).await?;
        tracing::info!(ranges, "Finished stated range-key backfill");
        for row in db
            .query_all_raw(sql(
                "SELECT 'range' AS source, scheme, reason, count(*) AS records
             FROM version_range_key WHERE reason IS NOT NULL GROUP BY scheme, reason
             UNION ALL
             SELECT 'observed PURL', scheme, reason, count(*)
             FROM versioned_purl_key WHERE reason IS NOT NULL GROUP BY scheme, reason
             ORDER BY source, scheme, reason",
                [],
            ))
            .await?
        {
            tracing::info!(
                source = row.try_get::<String>("", "source")?,
                scheme = row.try_get::<String>("", "scheme")?,
                reason = row.try_get::<String>("", "reason")?,
                records = row.try_get::<i64>("", "records")?,
                "Unevaluable version keys"
            );
        }
        let coverage = db.query_one_raw(sql(
            "SELECT
                 (SELECT count(*) FROM version_range r
                    WHERE NOT EXISTS (SELECT 1 FROM version_range_key k WHERE k.version_range_id = r.id)) AS ranges,
                 (SELECT count(*) FROM versioned_purl v
                    WHERE NOT EXISTS (SELECT 1 FROM versioned_purl_key k
                        WHERE k.versioned_purl_id = v.id AND k.scheme = 'generic')) AS observed",
            [],
        )).await?.ok_or_else(|| DbErr::Custom("Missing version-key backfill coverage counts".into()))?;
        let ranges = coverage.try_get::<i64>("", "ranges")?;
        let observed = coverage.try_get::<i64>("", "observed")?;
        if ranges != 0 || observed != 0 {
            return Err(DbErr::Custom(format!(
                "Version-key backfill left {ranges} ranges and {observed} observed versions without projections"
            )));
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // The preceding schema migrations own these projections, which ingestion also writes.
        Ok(())
    }
}
