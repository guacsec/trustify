//! Opt-in timings for real advisories in an existing local database. No migrations or commits.

use sea_orm::{ConnectionTrait, Database, TransactionTrait};
use std::{env, time::Instant};
use trustify_common::db::sql;
use trustify_module_correlation::{extractor::Extractors, service::tuning::AdvisoryWriteConfig};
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
    let pair_locks = env::var("CORRELATION_PROFILE_PAIR_LOCKS")
        .ok()
        .map(|value| value.parse::<bool>())
        .transpose()?
        .unwrap_or_default();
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
                let start = Instant::now();
                // Use the transaction for shared evidence details too.
                let result = Extractors::default()
                    .with_advisory_config(
                        Default::default(),
                        AdvisoryWriteConfig {
                            pair_locks,
                            ..Default::default()
                        },
                    )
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
