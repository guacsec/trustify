//! Opt-in timings of refreshing real SBOMs in an existing local database, without committing.

use sea_orm::{ConnectionTrait, Database, TransactionTrait};
use std::{env, time::Instant};
use trustify_common::db::sql;
use trustify_module_correlation::{extractor::Extractors, service::freshness::refresh_sbom};
use uuid::Uuid;

/// The evidence verdicts read: the one of current advisories. Its IDs, contexts and sources are
/// deterministic, so the digest is the same for two revisions producing the same evidence.
const DIGEST: &str = r#"
SELECT count(*) AS stored,
       count(*) FILTER (WHERE NOT a.deprecated) AS current,
       (sum(hashtextextended((to_jsonb(e) - 'created_at')::text, 0)) FILTER (WHERE NOT a.deprecated))::text AS digest
FROM correlation_evidence e JOIN advisory a ON a.id = e.advisory_id WHERE e.sbom_id = $1
"#;

#[tokio::test]
#[ignore = "requires an existing local Trustify database"]
async fn replay_sboms() -> anyhow::Result<()> {
    let db = Database::connect(env::var("CORRELATION_PROFILE_DATABASE")?).await?;
    for sbom in env::var("CORRELATION_PROFILE_IDS")?.split(',') {
        let sbom = Uuid::parse_str(sbom)?;
        let tx = db.begin().await?;
        let start = Instant::now();
        refresh_sbom(&Extractors::default(), sbom, &(), &tx).await?;
        let seconds = start.elapsed().as_secs_f64();
        let row = tx
            .query_one_raw(sql(DIGEST, [sbom.into()]))
            .await?
            .expect("the aggregate always returns one row");
        println!(
            "SBOM_REPLAY sbom={sbom} seconds={seconds:.3} stored={} current={} digest={:?}",
            row.try_get::<i64>("", "stored")?,
            row.try_get::<i64>("", "current")?,
            row.try_get::<Option<String>>("", "digest")?,
        );
        tx.rollback().await?;
    }
    Ok(())
}
