//! Opt-in timings for real advisories in an existing local database. No migrations or commits.

use sea_orm::{ConnectionTrait, Database, TransactionTrait};
use std::{env, time::Instant};
use trustify_common::db::sql;
use trustify_module_correlation::extractor::Extractors;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires an existing local Trustify database"]
async fn replay_advisories() -> anyhow::Result<()> {
    let db = Database::connect(env::var("CORRELATION_PROFILE_DATABASE")?).await?;
    let advisories = env::var("CORRELATION_PROFILE_IDS")?
        .split(',')
        .map(Uuid::parse_str)
        .collect::<Result<Vec<_>, _>>()?;
    let workers = env::var("CORRELATION_PROFILE_WORKERS")
        .ok()
        .map(|value| value.parse::<std::num::NonZeroUsize>())
        .transpose()?
        .map_or(1, std::num::NonZeroUsize::get);
    for batch in advisories.chunks(workers) {
        let mut tasks = tokio::task::JoinSet::new();
        for &advisory in batch {
            let db = db.clone();
            tasks.spawn(async move {
                let tx = db.begin().await?;
                tx.execute_unprepared(
                    "SET LOCAL work_mem='4MB'; SET LOCAL statement_timeout='5min'",
                )
                .await?;
                if env::var_os("CORRELATION_PROFILE_COMPACT_SAMPLE").is_some() {
                    compact_sample(&tx, advisory).await?;
                }
                let start = Instant::now();
                // Use the transaction for shared evidence details too.
                let result = Extractors::default()
                    .extract_for_advisory(advisory, &tx)
                    .await;
                let elapsed = start.elapsed();
                let digest = if result.is_ok() {
                    tx.query_one_raw(sql(
                        "SELECT count(*) AS stored,
                                sum(hashtextextended((to_jsonb(e) - 'created_at')::text, 0))::text AS digest
                         FROM correlation_evidence e WHERE advisory_id = $1",
                        [advisory.into()],
                    ))
                    .await
                } else {
                    Ok(None)
                };
                tx.rollback().await?;
                let evidence = result?;
                let digest = digest?.expect("the aggregate always returns one row");
                let stored: i64 = digest.try_get("", "stored")?;
                let digest: Option<String> = digest.try_get("", "digest")?;
                println!(
                    "ADVISORY_REPLAY advisory={advisory} seconds={:.6} evidence={evidence} stored={stored} digest={digest:?}",
                    elapsed.as_secs_f64()
                );
                Ok::<_, anyhow::Error>(())
            });
        }
        while let Some(result) = tasks.join_next().await {
            result??;
        }
    }
    Ok(())
}

/// Replay against an older database without migrating it. Only the selected
/// advisory's derived data is copied. Setup and indexing are outside the timer.
async fn compact_sample(tx: &sea_orm::DatabaseTransaction, advisory: Uuid) -> anyhow::Result<()> {
    tx.execute_unprepared(
        "CREATE TEMP TABLE correlation_node (
             id uuid PRIMARY KEY, sbom_id uuid NOT NULL, node_id text COLLATE \"C\" NOT NULL,
             UNIQUE(sbom_id,node_id), UNIQUE(sbom_id,id)
         ) ON COMMIT DROP",
    )
    .await?;
    tx.execute_raw(sql(
        "CREATE TEMP TABLE sample ON COMMIT DROP AS
         SELECT * FROM public.correlation_evidence WHERE advisory_id=$1",
        [advisory.into()],
    ))
    .await?;
    tx.execute_unprepared(
        "DECLARE keys NO SCROLL CURSOR FOR SELECT DISTINCT sbom_id,node_id FROM sample ORDER BY 1,2",
    ).await?;
    loop {
        let rows = tx.query_all_raw(sql("FETCH 5000 FROM keys", [])).await?;
        if rows.is_empty() {
            break;
        }
        let mut ids = Vec::new();
        let mut parents = Vec::new();
        let mut names = Vec::new();
        for row in rows {
            ids.push(Uuid::now_v7());
            parents.push(row.try_get_by_index::<Uuid>(0)?);
            names.push(row.try_get_by_index::<String>(1)?);
        }
        tx.execute_raw(sql(
            "INSERT INTO correlation_node SELECT * FROM unnest($1::uuid[], $2::uuid[], $3::text[])",
            [ids.into(), parents.into(), names.into()],
        ))
        .await?;
    }
    tx.execute_unprepared(
        "CLOSE keys;
         CREATE TEMP TABLE correlation_evidence_row ON COMMIT DROP AS
         SELECT e.id,e.sbom_id,n.id AS node_id,e.advisory_id,e.vulnerability_id,e.status,e.confidence,
                e.extractor,e.matched_value_id,e.confidence_factors_id,e.source_assertions,e.created_at,e.context_set_id
         FROM sample e JOIN correlation_node n USING (sbom_id,node_id);
         DROP TABLE pg_temp.sample;
         ALTER TABLE correlation_evidence_row ADD PRIMARY KEY(id);
         CREATE INDEX ON correlation_evidence_row(advisory_id,sbom_id);
         CREATE INDEX ON correlation_evidence_row(sbom_id,node_id,vulnerability_id);
         ANALYZE correlation_evidence_row;
         CREATE TEMP VIEW correlation_evidence AS
         SELECT e.id,e.sbom_id,n.node_id,e.advisory_id,e.vulnerability_id,e.status,e.confidence,
                e.extractor,e.matched_value_id,e.confidence_factors_id,e.source_assertions,e.created_at,e.context_set_id
         FROM correlation_evidence_row e JOIN correlation_node n ON n.id=e.node_id",
    ).await?;
    Ok(())
}
