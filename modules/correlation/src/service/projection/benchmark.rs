//! Opt-in measurement on a populated database. Only a rollback-scoped schema is written.
use super::*;
use sea_orm::{ConnectOptions, Database};
use std::{
    env,
    hash::{DefaultHasher, Hasher},
    time::{Duration, Instant},
};
use trustify_common::model::Paginated;

async fn write_legacy_verdicts(
    id: Uuid,
    verdicts: Vec<VerdictSummary>,
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    if verdicts.is_empty() {
        return Ok(());
    }
    // serializing thousands of snapshots is CPU-heavy, keep it off the async runtime
    let (nodes, vulnerabilities, statuses, snapshots, remediation_counts) = on_worker(move || {
        let mut nodes = Vec::with_capacity(verdicts.len());
        let mut vulnerabilities = Vec::with_capacity(verdicts.len());
        let mut statuses = Vec::with_capacity(verdicts.len());
        let mut snapshots = Vec::with_capacity(verdicts.len());
        let mut remediation_counts = Vec::with_capacity(verdicts.len());
        for verdict in verdicts {
            let distinct = verdict
                .evidence
                .iter()
                .flat_map(|e| e.remediations.iter().map(move |r| (e.advisory_id, r)))
                .collect::<HashSet<_>>();
            remediation_counts.push(distinct.len() as i64);
            snapshots.push(serde_json::to_value(&verdict).map_err(Error::MatchedValue)?);
            statuses.push(StoredVerdictStatus::from(verdict.status).to_value());
            nodes.push(verdict.component.node_id);
            vulnerabilities.push(verdict.vulnerability.id);
        }
        Ok((
            nodes,
            vulnerabilities,
            statuses,
            snapshots,
            remediation_counts,
        ))
    })
    .await?;

    // Unchanged verdicts are left out before the insert: `ON CONFLICT DO UPDATE` locks every
    // conflicting row, even ones its condition doesn't update. Only this computation writes the
    // SBOM's verdicts, as it holds the SBOM's claim. The hash is of the stored snapshot's text,
    // which, unlike the serialized value, doesn't depend on the order of object keys.
    tx.execute_raw(sql(
        r#"INSERT INTO correlation_verdict (sbom_id, node_id, vulnerability_id, status, snapshot, remediation_count, snapshot_hash)
SELECT $1::uuid, v.node_id, v.vulnerability_id, v.status, v.snapshot, v.remediation_count, v.snapshot_hash
FROM (
    SELECT node_id, vulnerability_id, status, snapshot, remediation_count,
           sha256(convert_to(snapshot::text, 'UTF8')) AS snapshot_hash
    FROM (
        SELECT unnest($2::text[]) AS node_id, unnest($3::text[]) AS vulnerability_id,
               unnest($4::text[])::verdict_status AS status, unnest($5::jsonb[]) AS snapshot,
               unnest($6::bigint[]) AS remediation_count
    ) AS input
) v
LEFT JOIN correlation_verdict c ON c.sbom_id = $1 AND c.node_id = v.node_id AND c.vulnerability_id = v.vulnerability_id
WHERE c.sbom_id IS NULL OR (c.snapshot_hash, c.status, c.remediation_count) <> (v.snapshot_hash, v.status, v.remediation_count)
ON CONFLICT (sbom_id, node_id, vulnerability_id) DO UPDATE SET status = excluded.status, snapshot = excluded.snapshot, remediation_count = excluded.remediation_count, snapshot_hash = excluded.snapshot_hash"#,
        vec![
            id.into(),
            nodes.into(),
            vulnerabilities.into(),
            statuses.into(),
            snapshots.into(),
            remediation_counts.into(),
        ],
    ))
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "explicit publication benchmark on a populated local database"]
async fn publication_formats() -> anyhow::Result<()> {
    let id: Uuid = env::var("VERDICT_BENCH_SBOM")?.parse()?;
    let compact = match env::var("VERDICT_BENCH_FORMAT")?.as_str() {
        "legacy" => false,
        "compact" => true,
        format => anyhow::bail!("unknown publication format {format}"),
    };
    let max_groups = env::var("VERDICT_BENCH_MAX_GROUPS")
        .ok()
        .map(|limit| limit.parse::<usize>())
        .transpose()?;
    let mut options = ConnectOptions::new(env::var("VERDICT_BENCH_DATABASE_URL")?);
    options
        .max_connections(2)
        .min_connections(2)
        .sqlx_logging(false);
    let db = Database::connect(options).await?;
    let reads = db.begin_read().await?;
    let writes = db.begin().await?;
    for tx in [&reads, &writes] {
        tx.execute_unprepared("SET LOCAL statement_timeout = '60s'; SET LOCAL lock_timeout = '1s'")
            .await?;
    }
    let schema = format!("verdict_bench_{}", Uuid::new_v4().simple());
    writes
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await?;
    writes
        .execute_raw(sql(
            "SELECT set_config('search_path',$1,true)",
            [format!("{schema},public").into()],
        ))
        .await?;
    writes.execute_unprepared(
        "CREATE TABLE correlation_verdict (LIKE public.correlation_verdict INCLUDING ALL);
         ALTER TABLE correlation_verdict DROP COLUMN IF EXISTS fact_ids;
         ALTER TABLE correlation_verdict ADD FOREIGN KEY (sbom_id) REFERENCES public.sbom(sbom_id) ON DELETE CASCADE;
         CREATE TABLE correlation_verdict_count (LIKE public.correlation_verdict_count INCLUDING ALL);
         ALTER TABLE correlation_verdict_count ADD FOREIGN KEY (sbom_id) REFERENCES public.sbom(sbom_id) ON DELETE CASCADE",
    ).await?;
    if compact {
        let migration = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../migration/src/m0002860_compact_verdict_publication/up.sql"
        ));
        let start = migration
            .find("CREATE TABLE correlation_verdict_fact")
            .ok_or_else(|| anyhow::anyhow!("fact schema missing"))?;
        let end = migration
            .find("UPDATE correlation_verdict_state")
            .ok_or_else(|| anyhow::anyhow!("publication reset missing"))?;
        writes.execute_unprepared(&migration[start..end]).await?;
    }
    let service = CorrelationService::default();
    let request = ResolutionRequest {
        include_explanation: true,
        ..Default::default()
    };
    let start = Instant::now();
    let (groups, evidence_rows, write_time) = if compact {
        write_full_publication(id, BATCH_SIZE, max_groups, None, &reads, &writes).await?
    } else {
        let mut snapshot = ProviderSnapshot::load_sboms(&reads, &[id]).await?;
        pagination::open_verdict_evidence(id, &reads).await?;
        let mut batches = pagination::VerdictEvidence::default();
        let mut evidence_rows = 0;
        let mut groups = 0;
        let mut write_time = Duration::ZERO;
        loop {
            let limit = max_groups.map_or(BATCH_SIZE, |limit| BATCH_SIZE.min(limit - groups));
            let (evidence, count) = batches.next_batch(limit, &reads).await?;
            if count == 0 {
                break;
            }
            evidence_rows += evidence.len();
            groups += count;
            let verdicts = service
                .verdicts(id, &request, evidence, &mut snapshot, &reads, false)
                .await?;
            anyhow::ensure!(verdicts.len() == count);
            let stage = Instant::now();
            write_legacy_verdicts(id, verdicts, &writes).await?;
            write_time += stage.elapsed();
            if batches.finished() || max_groups == Some(groups) {
                break;
            }
        }
        reads.execute_unprepared("CLOSE verdict_evidence").await?;
        (groups, evidence_rows, write_time)
    };
    anyhow::ensure!(groups != 0, "no eligible evidence");
    if compact {
        writes
            .execute_raw(sql(
                "DELETE FROM correlation_verdict_fact WHERE sbom_id=$1 AND references_count=0",
                [id.into()],
            ))
            .await?;
    }
    write_counts(id, &writes).await?;
    let publication_s = start.elapsed().as_secs_f64();
    let storage_sql = if compact {
        "SELECT pg_total_relation_size('correlation_verdict') + pg_total_relation_size('correlation_verdict_fact')"
    } else {
        "SELECT pg_total_relation_size('correlation_verdict')"
    };
    let size = writes
        .query_one_raw(sql(storage_sql, []))
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing storage size"))?
        .try_get_by_index::<i64>(0)?;
    let records = writes.query_all_raw(sql(
        "SELECT node_id FROM correlation_verdict WHERE sbom_id=$1 ORDER BY node_id,vulnerability_id LIMIT 10",
        [id.into()],
    )).await?;
    let cache = PaginationCache::new(Duration::from_secs(60), 100);
    let mut page_ns = Vec::new();
    let mut fingerprint = DefaultHasher::new();
    for row in records {
        let request = ResolutionRequest {
            node_id: Some(row.try_get_by_index(0)?),
            ..request.clone()
        };
        for iteration in 0..4 {
            let start = Instant::now();
            let page = if compact {
                service
                    .verdict_page(
                        id,
                        &request,
                        Paginated {
                            limit: 25,
                            ..Default::default()
                        },
                        &cache,
                        &writes,
                    )
                    .await?
                    .items
            } else {
                let node = request
                    .node_id
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing sample node"))?;
                let generation = state(&[id], &writes)
                    .await?
                    .remove(&id)
                    .and_then(|state| state.generation)
                    .unwrap_or_default();
                let page = correlation_verdict::Entity::find()
                    .select_only()
                    .columns([
                        correlation_verdict::Column::NodeId,
                        correlation_verdict::Column::Snapshot,
                    ])
                    .filter(correlation_verdict::Column::SbomId.eq(id))
                    .filter(
                        Expr::col(correlation_verdict::Column::NodeId)
                            .eq(class::representative(id, node)),
                    )
                    .column_as(Expr::val(node), "member_node_id")
                    .filter(Expr::val(generation).eq(generation))
                    .order_by_asc(correlation_verdict::Column::VulnerabilityId)
                    .limiting_as::<VerdictRow>(
                        &writes,
                        Paginated {
                            limit: 25,
                            ..Default::default()
                        },
                        &cache,
                    )?
                    .fetch()
                    .await?;
                let names = class::names(
                    id,
                    page.items
                        .iter()
                        .filter(|row| row.member_node_id != row.node_id)
                        .map(|row| row.member_node_id.clone())
                        .collect(),
                    &writes,
                )
                .await?;
                page.items
                    .into_iter()
                    .map(|row| {
                        let verdict = serde_json::from_value(row.snapshot)?;
                        Ok(class::for_member(verdict, &row.member_node_id, &names))
                    })
                    .collect::<Result<Vec<_>, serde_json::Error>>()?
            };
            if iteration > 0 {
                page_ns.push(start.elapsed().as_nanos());
            }
            anyhow::ensure!(!page.is_empty(), "detail page had no verdicts");
            let payload = serde_json::to_vec(&page)?;
            fingerprint.write_usize(payload.len());
            fingerprint.write(&payload);
        }
    }
    page_ns.sort_unstable();
    let p95 = page_ns[(page_ns.len() * 95).div_ceil(100) - 1] as f64 / 1e6;
    reads.rollback().await?;
    writes.rollback().await?;
    println!(
        "PUBLICATION_BENCH {}",
        serde_json::json!({
            "sbom":id,"compact":compact,"verdicts":groups,"evidence_rows":evidence_rows,
            "publication_s":publication_s,"write_s":write_time.as_secs_f64(),
            "storage_bytes":size,"detail_p95_ms":p95,"detail_fingerprint":format!("{:016x}",fingerprint.finish())
        })
    );
    Ok(())
}
