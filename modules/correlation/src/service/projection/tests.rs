use super::*;
use crate::{
    extractor::Extractors,
    model::FreshnessStatus,
    service::{extraction, freshness},
};
use rstest::rstest;
use std::collections::BTreeSet;
use test_context::test_context;
use trustify_common::model::Paginated;
use trustify_test_context::TrustifyContext;

/// Drain advisory ingestion work and the automatically scheduled SBOM refresh.
async fn drain_extraction(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let db = db::ReadWrite::new(ctx.db.clone());
    let extractors = Extractors::default();
    while extraction::run_step(&db, &extractors, &WorkerConfig::default()).await?
        | freshness::run_step(&db, &extractors, &WorkerConfig::default()).await?
    {}
    Ok(())
}

async fn fixture(ctx: &TrustifyContext) -> anyhow::Result<Uuid> {
    ctx.ingest_document("osv/RUSTSEC-2021-0079.json").await?;
    let id = Uuid::parse_str(
        &ctx.ingest_document("correlation/osv/hyper-0.14.1.cdx.json")
            .await?
            .id,
    )?;
    drain_extraction(ctx).await?;
    Ok(id)
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn zero_findings_are_distinct_from_uncomputed(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    let tx = ctx.db.begin().await?;
    assert!(state(&[id], &tx).await?[&id].generation.is_none());
    assert!(lag(&tx).await?.pending > 0);
    tx.commit().await?;
    drain_extraction(ctx).await?;
    while run_step(
        &db::ReadWrite::new(ctx.db.clone()),
        &WorkerConfig::default(),
    )
    .await?
    {}
    let tx = ctx.db.begin().await?;
    assert!(state(&[id], &tx).await?[&id].generation.is_some());
    assert_eq!(counts(&[id], &tx).await?[0].affected, 0);
    assert_eq!(
        state(&[id], &tx).await?[&id].status,
        FreshnessStatus::Current
    );
    tx.commit().await?;

    let new_id = Uuid::parse_str(
        &ctx.ingest_document("correlation/osv/hyper-0.14.1.cdx.json")
            .await?
            .id,
    )?;
    let tx = ctx.db.begin().await?;
    let states = state(&[id, new_id], &tx).await?;
    assert_eq!(states[&id].status, FreshnessStatus::Current);
    assert_eq!(states[&new_id].status, FreshnessStatus::Unknown);
    let overview = freshness::overview(&tx).await?;
    assert_eq!((overview.total, overview.verdict_lag.pending), (2, 1));
    assert_eq!(count_current(&tx).await?, 1);
    Ok(())
}

/// The progress of a computation is visible while it is updated, and gone once it is done.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn progress_is_visible_while_computing(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    let current = || async {
        let tx = ctx.db.begin().await?;
        let current = lag(&tx)
            .await?
            .current
            .into_iter()
            .map(|c| (c.sbom_id, c.progress))
            .collect::<Vec<_>>();
        Ok::<_, anyhow::Error>(current)
    };

    // as published by a worker after its first batch
    ctx.db
        .execute_raw(sql(
            "INSERT INTO correlation_verdict_current(sbom_id, started_at, updated_at, groups, done) VALUES ($1, now(), now(), 3000, 1000)",
            vec![id.into()],
        ))
        .await?;
    assert_eq!(
        current().await?,
        vec![(
            id,
            Some(WorkProgress {
                done: 1000,
                total: 3000
            })
        )]
    );

    // left behind by a crashed worker
    ctx.db
        .execute_raw(sql(
            "UPDATE correlation_verdict_current SET updated_at = now() - interval '1 hour'",
            vec![],
        ))
        .await?;
    assert_eq!(current().await?, vec![]);

    // computing replaces it, and removes it when done
    while run_step(&db, &WorkerConfig::default()).await? {}
    let rows = ctx
        .db
        .query_all_raw(sql(
            "SELECT sbom_id FROM correlation_verdict_current",
            vec![],
        ))
        .await?;
    assert_eq!(rows.len(), 0);
    Ok(())
}

/// Verdicts of an SBOM waiting for an extraction are computed after it, not from the evidence
/// about to be replaced.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn stale_extraction_is_computed_after_its_refresh(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    while run_step(&db, &WorkerConfig::default()).await? {}

    // new settings, and new inputs for the verdicts
    ctx.db
        .execute_raw(sql(
            "UPDATE correlation_extraction_revision SET revision = revision + 1",
            vec![],
        ))
        .await?;
    ctx.db
        .execute_raw(sql(
            "UPDATE correlation_verdict_state SET input_revision = input_revision + 1 WHERE sbom_id = $1",
            vec![id.into()],
        ))
        .await?;
    assert!(!run_step(&db, &WorkerConfig::default()).await?);

    drain_extraction(ctx).await?;
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    assert_eq!(
        state(&[id], &tx).await?[&id].status,
        FreshnessStatus::Current
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn snapshot_matches_resolver_and_is_readable_after_failed_refresh(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    while run_step(&db, &WorkerConfig::default()).await? {}
    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let cache = PaginationCache::new(std::time::Duration::from_secs(60), 25);
    let request = ResolutionRequest {
        include_explanation: true,
        ..Default::default()
    };
    let page = service
        .verdict_page(
            id,
            &request,
            Paginated {
                total: true,
                ..Default::default()
            },
            &cache,
            &tx,
        )
        .await?;
    let live = service
        .correlate_sbom_with(id, false, &request, &tx)
        .await?;
    assert_eq!(page.items, live.verdicts);
    assert!(!page.items.is_empty());
    assert_eq!(page.total, Some(page.items.len() as u64));
    let original = page.freshness.generation;
    assert_eq!(page.freshness.status, FreshnessStatus::Current);
    let count = counts(&[id, id], &tx).await?;
    assert_eq!(count[0], count[1]);
    assert_eq!(count[0].remediations, 1);
    tx.execute_raw(sql(
        "WITH invalid AS (INSERT INTO correlation_matched_value (id, value) VALUES (correlation_detail_id('\"invalid\"'), '\"invalid\"') ON CONFLICT (id) DO NOTHING) UPDATE correlation_evidence SET matched_value_id = correlation_detail_id('\"invalid\"') WHERE sbom_id=$1",
        vec![id.into()],
    ))
    .await?;
    tx.commit().await?;
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    let failed = service
        .verdict_page(id, &request, Paginated::default(), &cache, &tx)
        .await?;
    assert_eq!(failed.items, page.items);
    assert_eq!(failed.freshness.generation, original);
    assert_eq!(failed.freshness.status, FreshnessStatus::Stale);
    assert_eq!(lag(&tx).await?.failed, 1);
    // Ordinary reads and count-only reads use the prior snapshot, not invalid resolver input.
    for total in [false, true] {
        let empty = service
            .verdict_page(
                id,
                &request,
                Paginated {
                    limit: 0,
                    offset: 99,
                    total,
                },
                &cache,
                &tx,
            )
            .await?;
        assert!(empty.items.is_empty());
        assert_eq!(empty.total, total.then_some(page.items.len() as u64));
    }
    tx.commit().await?;
    let tx = ctx.db.begin().await?;
    freshness::refresh_sbom(&Extractors::default(), id, &(), &tx).await?;
    tx.commit().await?;
    while run_step(&db, &WorkerConfig::default()).await? {}
    let tx = ctx.db.begin().await?;
    assert_eq!(
        state(&[id], &tx).await?[&id].status,
        FreshnessStatus::Current
    );
    assert_ne!(state(&[id], &tx).await?[&id].generation, original);
    assert_eq!(lag(&tx).await?.pending, 0);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn upstream_work_and_global_revisions_invalidate_without_eager_queue_expansion(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    while run_step(&db, &WorkerConfig::default()).await? {}
    let tx = ctx.db.begin().await?;
    let before = state(&[id], &tx).await?[&id].clone();
    assert_eq!(count_current(&tx).await?, 1);
    tx.execute_raw(sql("INSERT INTO correlation_extraction_queue(id,entity_type,entity_id) VALUES($1,'advisory',$2)", vec![Uuid::now_v7().into(),Uuid::now_v7().into()])).await?;
    assert_eq!(state(&[id], &tx).await?[&id].status, FreshnessStatus::Stale);
    assert_eq!(lag(&tx).await?.pending, 0);
    assert_eq!(count_current(&tx).await?, 0);
    tx.commit().await?;
    drain_extraction(ctx).await?;
    let tx = ctx.db.begin().await?;
    assert_eq!(state(&[id], &tx).await?[&id], before);
    tx.execute_unprepared(
        "UPDATE correlation_verdict_revision SET revision=revision+1,changed_at=clock_timestamp()",
    )
    .await?;
    assert_eq!(lag(&tx).await?.pending, 1);
    assert_eq!(count_current(&tx).await?, 0);
    assert_eq!(state(&[id], &tx).await?[&id].status, FreshnessStatus::Stale);
    tx.commit().await?;
    while run_step(&db, &WorkerConfig::default()).await? {}
    let tx = ctx.db.begin().await?;
    assert_eq!(
        state(&[id], &tx).await?[&id].status,
        FreshnessStatus::Current
    );
    assert_ne!(state(&[id], &tx).await?[&id].generation, before.generation);
    // A worker compiled with an older resolver never acknowledges a newer version.
    tx.execute_unprepared(
        "UPDATE correlation_verdict_revision SET resolver_version=resolver_version+1,revision=revision+1",
    )
    .await?;
    tx.commit().await?;
    assert!(!run_step(&db, &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    assert_eq!(lag(&tx).await?.pending, 1);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn publication_rolls_back_and_cached_totals_follow_the_generation(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    while run_step(&db, &WorkerConfig::default()).await? {}
    let service = CorrelationService::default();
    let cache = PaginationCache::new(std::time::Duration::from_secs(60), 25);
    let page = Paginated {
        total: true,
        ..Default::default()
    };
    // A node filter still uses the generation-keyed pagination cache.
    let request = ResolutionRequest {
        node_id: Some("hyper".into()),
        ..Default::default()
    };
    let tx = ctx.db.begin().await?;
    let first = service
        .verdict_page(id, &request, page, &cache, &tx)
        .await?;
    assert_eq!(first.total, Some(1));
    let work = tx.begin().await?;
    correlation_verdict::Entity::delete_many()
        .exec(&work)
        .await?;
    work.rollback().await?;
    assert_eq!(
        service
            .verdict_page(id, &request, page, &cache, &tx)
            .await?
            .items,
        first.items
    );
    tx.execute_raw(sql(
        "DELETE FROM correlation_evidence WHERE sbom_id=$1",
        vec![id.into()],
    ))
    .await?;
    tx.commit().await?;
    while run_step(&db, &WorkerConfig::default()).await? {}
    let tx = ctx.db.begin().await?;
    let empty = service
        .verdict_page(id, &request, page, &cache, &tx)
        .await?;
    assert_eq!(empty.total, Some(0));
    assert!(empty.items.is_empty());
    assert_ne!(empty.freshness.generation, first.freshness.generation);
    assert!(
        service
            .verdict_page(id, &request, Paginated { limit: 26, ..page }, &cache, &tx)
            .await
            .is_err()
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn verdict_page_uses_current_published_totals(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    while run_step(&db, &WorkerConfig::default()).await? {}
    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let cache = PaginationCache::for_test();
    let page = Paginated {
        limit: 0,
        total: true,
        ..Default::default()
    };
    let verdict = service
        .verdict_page(
            id,
            &ResolutionRequest::default(),
            Paginated::default(),
            &cache,
            &tx,
        )
        .await?
        .items
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("fixture has no published verdict"))?;
    let status = verdict.status;
    let other_status = if status == VerdictStatus::Fixed {
        VerdictStatus::Affected
    } else {
        VerdictStatus::Fixed
    };
    let request = ResolutionRequest::default();
    assert_eq!(page_state_with_total(id, None, &tx).await?.1, Some(1));
    for (filter, expected) in [(None, 1), (Some(status), 1), (Some(other_status), 0)] {
        let result = service
            .filtered_verdict_page(id, &request, filter, page, &cache, &tx)
            .await?;
        assert_eq!(result.total, Some(expected));
        assert!(result.items.is_empty());
        assert_eq!(result.freshness.status, FreshnessStatus::Current);
    }

    // A changed class can fan out an old snapshot to additional members before
    // its replacement is published. The live page should retain that behavior.
    tx.execute_raw(sql(
        "INSERT INTO correlation_node_class(sbom_id, node_id, representative_node_id) \
         VALUES ($1, 'new-member-for-total-test', $2)",
        [id.into(), verdict.component.node_id.into()],
    ))
    .await?;
    tx.execute_raw(sql(
        "SELECT correlation_verdict_dirty(ARRAY[$1]::uuid[])",
        [id.into()],
    ))
    .await?;
    assert_eq!(page_state_with_total(id, None, &tx).await?.1, None);
    let result = service
        .filtered_verdict_page(id, &request, Some(status), page, &cache, &tx)
        .await?;
    assert_eq!(result.freshness.status, FreshnessStatus::Stale);
    assert_eq!(result.total, Some(2));
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn batched_computation_and_workers_preserve_complete_groups(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let tx = ctx.db.begin().await?;
    tx.execute_raw(sql("INSERT INTO sbom_node(sbom_id,node_id,name) SELECT $1,'batch-' || lpad(n::text,4,'0'),'Batch component' FROM generate_series(1,300) n",vec![id.into()])).await?;
    tx.execute_raw(sql("INSERT INTO correlation_evidence(id,sbom_id,node_id,advisory_id,vulnerability_id,status,confidence,extractor,matched_value_id,created_at,confidence_factors_id,source_assertions) SELECT gen_random_uuid(),e.sbom_id,'batch-' || lpad(n::text,4,'0'),advisory_id,vulnerability_id,status,confidence,extractor,matched_value_id,created_at,confidence_factors_id,source_assertions FROM correlation_evidence e CROSS JOIN generate_series(1,300) n WHERE sbom_id=$1",vec![id.into()])).await?;
    tx.commit().await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    // A claimed job is skipped; rolling its transaction back makes it available again.
    let claim = ctx.db.begin().await?;
    claim
        .query_one_raw(sql(
            "SELECT sbom_id FROM correlation_verdict_state WHERE sbom_id=$1 FOR UPDATE",
            vec![id.into()],
        ))
        .await?;
    assert!(!run_step(&db, &WorkerConfig::default()).await?);
    claim.rollback().await?;
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let cache = PaginationCache::for_test();
    let mut keys = Vec::new();
    for offset in (0..350).step_by(25) {
        let page = service
            .verdict_page(
                id,
                &ResolutionRequest::default(),
                Paginated {
                    offset,
                    limit: 25,
                    total: true,
                },
                &cache,
                &tx,
            )
            .await?;
        assert_eq!(page.total, Some(301));
        keys.extend(page.items.into_iter().map(|v| v.component.node_id));
    }
    assert_eq!(keys.len(), 301);
    assert!(keys.windows(2).all(|p| p[0] < p[1]));
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn workers_skip_claimed_sboms_and_publish_other_work(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let first = fixture(ctx).await?;
    let second = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    drain_extraction(ctx).await?;
    let claim = ctx.db.begin().await?;
    claim
        .query_one_raw(sql(
            "SELECT sbom_id FROM sbom WHERE sbom_id=$1 FOR NO KEY UPDATE",
            vec![first.into()],
        ))
        .await?;
    claim
        .query_one_raw(sql(
            "SELECT sbom_id FROM correlation_verdict_state WHERE sbom_id=$1 FOR UPDATE",
            vec![first.into()],
        ))
        .await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let states = state(&[first, second], &ctx.db).await?;
    assert!(states[&first].generation.is_none());
    assert!(states[&second].generation.is_some());
    claim.rollback().await?;
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    assert!(state(&[first], &ctx.db).await?[&first].generation.is_some());
    Ok(())
}

/// Computing verdicts again only writes the changed ones, and removes the ones without evidence,
/// across batches.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn computation_writes_only_changed_verdicts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let tx = ctx.db.begin().await?;
    tx.execute_raw(sql("INSERT INTO sbom_node(sbom_id,node_id,name) SELECT $1,'batch-' || lpad(n::text,4,'0'),'Batch component' FROM generate_series(1,20) n",vec![id.into()])).await?;
    tx.execute_raw(sql("INSERT INTO correlation_evidence(id,sbom_id,node_id,advisory_id,vulnerability_id,status,confidence,extractor,matched_value_id,created_at,confidence_factors_id,source_assertions) SELECT gen_random_uuid(),e.sbom_id,'batch-' || lpad(n::text,4,'0'),advisory_id,vulnerability_id,status,confidence,extractor,matched_value_id,created_at,confidence_factors_id,source_assertions FROM correlation_evidence e CROSS JOIN generate_series(1,20) n WHERE sbom_id=$1",vec![id.into()])).await?;
    tx.commit().await?;

    // the verdicts by key, with the transactions which wrote or locked them
    let verdicts = || async {
        let rows = ctx
            .db
            .query_all_raw(sql(
                "SELECT node_id, vulnerability_id, xmin::text || ':' || xmax::text AS xmin FROM correlation_verdict WHERE sbom_id=$1 ORDER BY node_id COLLATE \"C\", vulnerability_id COLLATE \"C\"",
                vec![id.into()],
            ))
            .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    (
                        row.try_get::<String>("", "node_id")?,
                        row.try_get::<String>("", "vulnerability_id")?,
                    ),
                    row.try_get::<String>("", "xmin")?,
                ))
            })
            .collect::<anyhow::Result<Vec<_>>>()
    };
    let publish = || async {
        let tx = ctx.db.begin().await?;
        publish_in_batches_for_test(id, 7, &tx).await?;
        tx.commit().await?;
        verdicts().await
    };

    let first = publish().await?;
    assert_eq!(first.len(), 21);
    assert_eq!(publish().await?, first);

    // remove nodes in the first and last batch, and change one in between
    let tx = ctx.db.begin().await?;
    tx.execute_unprepared(
        "DELETE FROM correlation_evidence WHERE node_id IN ('batch-0003','batch-0015')",
    )
    .await?;
    tx.execute_unprepared("UPDATE sbom_node SET name='Changed' WHERE node_id='batch-0010'")
        .await?;
    tx.commit().await?;
    let changed = publish()
        .await?
        .into_iter()
        .map(|(key, xmin)| {
            let before = first.iter().find(|(k, _)| *k == key).map(|(_, x)| x);
            (key.0, before != Some(&xmin))
        })
        .collect::<Vec<_>>();
    let expected = first
        .iter()
        .filter(|((node, _), _)| !matches!(node.as_str(), "batch-0003" | "batch-0015"))
        .map(|((node, _), _)| (node.clone(), node == "batch-0010"))
        .collect::<Vec<_>>();
    assert_eq!(changed, expected);

    // without evidence, no verdict remains
    ctx.db
        .execute_raw(sql(
            "DELETE FROM correlation_evidence WHERE sbom_id=$1",
            vec![id.into()],
        ))
        .await?;
    assert_eq!(publish().await?, Vec::new());
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn incremental_publication_leaves_unqueued_groups_and_consumes_only_seen_keys(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let (initial, _, _) = published(id, &ctx.db).await?;
    assert_eq!(initial.len(), 1);

    add_evidence(id, "before-snapshot", &ctx.db).await?;
    let reads = db.begin_read().await?;
    let inputs = verdict_inputs(id, &reads).await?;
    assert!(inputs.full_input_revision <= inputs.completed_input_revision);
    assert!(
        !published(id, &reads)
            .await?
            .0
            .contains(&"before-snapshot".into())
    );

    add_evidence(id, "after-snapshot", &ctx.db).await?;
    // A marker on an unqueued snapshot lets the test distinguish incremental resolving from
    // a full pass, even if both only write changed snapshots.
    ctx.db
        .execute_raw(sql(
            "UPDATE correlation_verdict SET snapshot_hash=''::bytea WHERE sbom_id=$1",
            [id.into()],
        ))
        .await?;
    let writes = ctx.db.begin().await?;
    rebuild(
        id,
        verdict_revision(&reads).await?,
        inputs,
        1,
        None,
        &reads,
        &writes,
    )
    .await?;
    reads.rollback().await?;
    writes.commit().await?;

    let queued = EvidenceGroup::find_by_statement(sql(
        "SELECT node_id, vulnerability_id FROM correlation_verdict_dirty_group WHERE sbom_id=$1",
        [id.into()],
    ))
    .all(&ctx.db)
    .await?;
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].node_id, "after-snapshot");
    let (nodes, completed, current) = published(id, &ctx.db).await?;
    assert!(nodes.contains(&"before-snapshot".into()));
    assert!(!nodes.contains(&"after-snapshot".into()));
    assert!(completed < current);
    let untouched = ctx
        .db
        .query_one_raw(sql(
            "SELECT count(*) FROM correlation_verdict WHERE sbom_id=$1 AND snapshot_hash=''::bytea",
            [id.into()],
        ))
        .await?
        .unwrap();
    assert_eq!(untouched.try_get_by_index::<i64>(0)?, 1);

    assert!(run_step(&db, &WorkerConfig::default()).await?);
    assert!(
        published(id, &ctx.db)
            .await?
            .0
            .contains(&"after-snapshot".into())
    );
    Ok(())
}

/// Every node with a vulnerability carries its scores, not only the first one of a batch.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn verdicts_of_a_vulnerability_share_its_scores(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let tx = ctx.db.begin().await?;
    add_evidence(id, "other-1", &tx).await?;
    add_evidence(id, "other-2", &tx).await?;
    publish_for_test(id, &tx).await?;
    let rows = CorrelationService::default()
        .verdict_page(
            id,
            &ResolutionRequest::default(),
            Paginated::default(),
            &PaginationCache::for_test(),
            &tx,
        )
        .await?
        .items
        .into_iter()
        .map(|row| (row.component.node_id, row.vulnerability.scores.len()))
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        vec![
            ("hyper".to_string(), 1),
            ("other-1".to_string(), 1),
            ("other-2".to_string(), 1)
        ]
    );
    Ok(())
}

/// Add evidence for a new node, by copying the SBOM's evidence.
async fn add_evidence(id: Uuid, node: &str, tx: &impl ConnectionTrait) -> anyhow::Result<()> {
    tx.execute_raw(sql(
        "INSERT INTO sbom_node(sbom_id,node_id,name) VALUES ($1,$2,$2)",
        vec![id.into(), node.into()],
    ))
    .await?;
    tx.execute_raw(sql(
        "INSERT INTO correlation_evidence(id,sbom_id,node_id,advisory_id,vulnerability_id,status,confidence,extractor,matched_value_id,created_at,confidence_factors_id,source_assertions) SELECT gen_random_uuid(),sbom_id,$2,advisory_id,vulnerability_id,status,confidence,extractor,matched_value_id,created_at,confidence_factors_id,source_assertions FROM correlation_evidence WHERE sbom_id=$1",
        vec![id.into(), node.into()],
    ))
    .await?;
    Ok(())
}

async fn verdict_revision(tx: &impl ConnectionTrait) -> anyhow::Result<i64> {
    let row = tx
        .query_one_raw(sql(
            "SELECT revision FROM correlation_verdict_revision",
            vec![],
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing verdict revision"))?;
    Ok(row.try_get("", "revision")?)
}

/// Verdicts wait until no advisory waits for extraction, except ones whose extraction failed.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn verdicts_wait_for_queued_advisories(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    let queued = Uuid::now_v7();
    db.execute_raw(sql(
        "INSERT INTO correlation_extraction_queue(id,entity_type,entity_id) VALUES($1,'advisory',$2)",
        vec![queued.into(), Uuid::now_v7().into()],
    ))
    .await?;

    let computed = || async {
        let tx = ctx.db.begin().await?;
        Ok::<_, anyhow::Error>(state(&[id], &tx).await?[&id].generation.is_some())
    };
    assert_eq!(
        (
            run_step(&db, &WorkerConfig::default()).await?,
            computed().await?
        ),
        (false, false)
    );

    db.execute_raw(sql(
        "UPDATE correlation_extraction_queue SET attempts=1 WHERE id=$1",
        vec![queued.into()],
    ))
    .await?;
    assert_eq!(
        (
            run_step(&db, &WorkerConfig::default()).await?,
            computed().await?
        ),
        (true, true)
    );
    Ok(())
}

/// Only statements changing what verdicts read invalidate them: changing no row, or only columns
/// verdicts don't read, keeps them current.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn only_changed_inputs_invalidate_all_verdicts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    fixture(ctx).await?;
    let statements = [
        // no rows
        "INSERT INTO organization(name) SELECT name FROM organization WHERE false",
        "INSERT INTO assertion_context(id,category,name) SELECT id,category,name FROM assertion_context ON CONFLICT (id) DO NOTHING",
        "DELETE FROM remediation WHERE false",
        // columns verdicts don't read
        "UPDATE advisory SET title = 'changed'",
        "UPDATE vulnerability SET authoritative_advisory_id = NULL, published = now()",
        "UPDATE sbom_node SET name = name",
        // an upsert writing the same values
        "INSERT INTO vulnerability(id,title) SELECT id,title FROM vulnerability ON CONFLICT (id) DO UPDATE SET title = excluded.title",
        // changes verdicts read
        "UPDATE vulnerability SET title = 'changed'",
        "UPDATE advisory SET deprecated = NOT deprecated",
        "UPDATE sbom_node SET name = name || ' changed'",
        "INSERT INTO organization(name) VALUES ('changed')",
        "DELETE FROM organization WHERE name = 'changed'",
    ];

    let tx = ctx.db.begin().await?;
    let mut invalidated = Vec::new();
    for statement in statements {
        let before = verdict_revision(&tx).await?;
        tx.execute_unprepared(statement).await?;
        invalidated.push((statement, verdict_revision(&tx).await? != before));
    }
    tx.rollback().await?;

    assert_eq!(
        invalidated,
        statements
            .iter()
            .enumerate()
            .map(|(index, statement)| (*statement, index >= 7))
            .collect::<Vec<_>>()
    );
    Ok(())
}

/// The nodes of the published verdicts, and the input revisions: completed and current.
async fn published(id: Uuid, db: &impl ConnectionTrait) -> anyhow::Result<(Vec<String>, i64, i64)> {
    let nodes = db
        .query_all_raw(sql(
            "SELECT DISTINCT node_id FROM correlation_verdict WHERE sbom_id=$1 ORDER BY node_id",
            vec![id.into()],
        ))
        .await?
        .into_iter()
        .map(|row| row.try_get("", "node_id"))
        .collect::<Result<Vec<String>, _>>()?;
    let row = db
        .query_one_raw(sql(
            "SELECT completed_input_revision, input_revision FROM correlation_verdict_state WHERE sbom_id=$1",
            vec![id.into()],
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing verdict state"))?;
    Ok((
        nodes,
        row.try_get("", "completed_input_revision")?,
        row.try_get("", "input_revision")?,
    ))
}

/// A claimed SBOM keeps other workers off, but evidence can still be written.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn evidence_changes_do_not_wait_for_a_computation(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let worker = ctx.db.begin().await?;
    let revision = verdict_revision(&worker).await?;
    assert_eq!(claim(revision, &worker).await?, Some(id));

    let other_worker = ctx.db.begin().await?;
    assert_eq!(claim(revision, &other_worker).await?, None);
    other_worker.rollback().await?;

    let writer = ctx.db.begin().await?;
    writer
        .execute_raw(sql("SET LOCAL lock_timeout = '5s'", vec![]))
        .await?;
    add_evidence(id, "during-computation", &writer).await?;
    writer.commit().await?;

    worker.rollback().await?;
    Ok(())
}

/// A computation publishes what its snapshot saw, and changes after it make the SBOM pending.
#[test_context(TrustifyContext)]
#[rstest]
#[test_log::test(actix_web::test)]
async fn computation_publishes_its_snapshot(
    ctx: &TrustifyContext,
    #[values(false, true)] global_change: bool,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());

    let reads = db.begin_read().await?;
    let inputs = verdict_inputs(id, &reads).await?;
    let seen = inputs.input_revision;
    let revision = verdict_revision(&reads).await?;
    if global_change {
        ctx.db
            .execute_unprepared(
                "UPDATE correlation_verdict_revision SET revision=revision+1,changed_at=clock_timestamp()",
            )
            .await?;
    } else {
        add_evidence(id, "after-snapshot", &ctx.db).await?;
    }

    let writes = ctx.db.begin().await?;
    rebuild(id, revision, inputs, BATCH_SIZE, None, &reads, &writes).await?;
    reads.rollback().await?;
    writes.commit().await?;

    let (nodes, completed, current) = published(id, &ctx.db).await?;
    assert!(!nodes.is_empty());
    assert!(!nodes.contains(&"after-snapshot".to_string()));
    assert_eq!(completed, seen);
    assert_eq!(current > seen, !global_change);
    let freshness = state(&[id], &ctx.db).await?.remove(&id).unwrap();
    assert!(freshness.generation.is_some());
    assert_eq!(freshness.completed_revision, Some(revision));
    assert_eq!(freshness.required_revision > revision, global_change);
    assert_eq!(freshness.status, FreshnessStatus::Stale);
    assert_eq!(lag(&ctx.db.begin().await?).await?.failed, 0);

    // computed again, now with the change
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let mut expected = nodes;
    if !global_change {
        expected.push("after-snapshot".to_string());
    }
    expected.sort();
    assert_eq!(published(id, &ctx.db).await?, (expected, current, current));
    assert_eq!(
        state(&[id], &ctx.db).await?[&id].status,
        FreshnessStatus::Current
    );
    Ok(())
}

/// A resolver upgrade during computation still prevents an incompatible publication.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn resolver_upgrade_during_computation_rejects_publication(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let before = state(&[id], &ctx.db).await?.remove(&id).unwrap();
    let original = published(id, &ctx.db).await?;
    let reads = db.begin_read().await?;
    let inputs = verdict_inputs(id, &reads).await?;
    let revision = verdict_revision(&reads).await?;
    ctx.db
        .execute_unprepared(
            "UPDATE correlation_verdict_revision SET resolver_version=resolver_version+1,revision=revision+1",
        )
        .await?;

    let writes = ctx.db.begin().await?;
    let result = rebuild(id, revision, inputs, BATCH_SIZE, None, &reads, &writes).await;
    assert!(matches!(result, Err(Error::Conflict(_))));
    writes.rollback().await?;
    reads.rollback().await?;
    assert_eq!(published(id, &ctx.db).await?, original);
    let after = state(&[id], &ctx.db).await?.remove(&id).unwrap();
    assert_eq!(after.generation, before.generation);
    assert_eq!(after.status, FreshnessStatus::Stale);
    Ok(())
}

/// An SBOM with an evidence writer in flight is left for later, without idling on it.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn claim_skips_sboms_with_a_writer_in_flight(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let first = fixture(ctx).await?;
    let second = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    drain_extraction(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());

    // the one a worker would pick first
    let peek = ctx.db.begin().await?;
    let revision = verdict_revision(&peek).await?;
    let held = claim(revision, &peek)
        .await?
        .ok_or_else(|| anyhow::anyhow!("nothing to claim"))?;
    peek.rollback().await?;
    let other = if held == first { second } else { first };

    let writer = ctx.db.begin().await?;
    writer
        .execute_raw(sql(
            "SELECT correlation_verdict_dirty(ARRAY[$1]::uuid[])",
            vec![held.into()],
        ))
        .await?;

    assert!(run_step(&db, &WorkerConfig::default()).await?);
    let states = state(&[held, other], &ctx.db).await?;
    assert!(states[&held].generation.is_none());
    assert!(states[&other].generation.is_some());

    writer.commit().await?;
    assert!(run_step(&db, &WorkerConfig::default()).await?);
    assert!(state(&[held], &ctx.db).await?[&held].generation.is_some());
    Ok(())
}

/// Reproducible read-path scale check; run explicitly when changing the projection or indexes.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
#[ignore = "explicit read-path scale measurement"]
async fn published_page_scale(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    while run_step(&db, &WorkerConfig::default()).await? {}
    for size in [100_i32, 10_000] {
        let tx = ctx.db.begin().await?;
        tx.execute_raw(sql("INSERT INTO correlation_verdict(sbom_id,node_id,vulnerability_id,status,snapshot,remediation_count,fact_ids) SELECT sbom_id,'scale-'||lpad(n::text,6,'0'),vulnerability_id,status,snapshot,remediation_count,fact_ids FROM (SELECT * FROM correlation_verdict WHERE sbom_id=$1 LIMIT 1) sample CROSS JOIN generate_series(1,$2) n ON CONFLICT DO NOTHING",vec![id.into(),size.into()])).await?;
        tx.execute_unprepared("ANALYZE correlation_verdict").await?;
        let started = std::time::Instant::now();
        let page = CorrelationService::default()
            .verdict_page(
                id,
                &ResolutionRequest::default(),
                Paginated::default(),
                &PaginationCache::for_test(),
                &tx,
            )
            .await?;
        assert_eq!(page.items.len(), 25);
        let elapsed = started.elapsed();
        let plan = tx.query_one_raw(sql("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT snapshot FROM correlation_verdict WHERE sbom_id=$1 ORDER BY node_id,vulnerability_id LIMIT 25",vec![id.into()])).await?.unwrap();
        let plan: serde_json::Value = plan.try_get_by_index(0)?;
        assert!(plan.to_string().contains("correlation_verdict_pkey"));
        println!("{size} verdicts: page read {elapsed:?}; query plan {plan}");
        tx.commit().await?;
    }
    Ok(())
}

/// The input revision of an SBOM, and the versions of its evidence rows.
async fn evidence_versions(
    id: Uuid,
    db: &impl ConnectionTrait,
) -> anyhow::Result<(i64, Vec<String>)> {
    let rows = db
        .query_all_raw(sql(
            "SELECT xmin::text AS version FROM correlation_evidence WHERE sbom_id=$1 ORDER BY id",
            vec![id.into()],
        ))
        .await?
        .into_iter()
        .map(|row| row.try_get("", "version"))
        .collect::<Result<Vec<String>, _>>()?;
    let row = db
        .query_one_raw(sql(
            "SELECT input_revision FROM correlation_verdict_state WHERE sbom_id=$1",
            vec![id.into()],
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing verdict state"))?;
    Ok((row.try_get("", "input_revision")?, rows))
}

/// Queue all advisories for extraction again, and extract them.
async fn extract_advisories_again(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ctx.db
        .execute_unprepared(
            "INSERT INTO change_log (id, entity_type, entity_id, operation) \
             SELECT gen_random_uuid(), 'advisory', id, 'added' FROM advisory",
        )
        .await?;
    drain_extraction(ctx).await
}

/// Finding the same evidence again changes nothing, so the verdicts aren't rebuilt for it.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn unchanged_evidence_is_no_change(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let before = evidence_versions(id, &ctx.db).await?;
    assert!(!before.1.is_empty());

    extract_advisories_again(ctx).await?;

    assert_eq!(evidence_versions(id, &ctx.db).await?, before);
    Ok(())
}

/// The sources of the evidence of an SBOM, as sets.
async fn evidence_sources(
    id: Uuid,
    db: &impl ConnectionTrait,
) -> anyhow::Result<Vec<BTreeSet<String>>> {
    db.query_all_raw(sql(
        "SELECT source_assertions FROM correlation_evidence WHERE sbom_id=$1 ORDER BY id",
        vec![id.into()],
    ))
    .await?
    .into_iter()
    .map(|row| {
        let sources: serde_json::Value = row.try_get("", "source_assertions")?;
        Ok(sources
            .as_array()
            .into_iter()
            .flatten()
            .map(ToString::to_string)
            .collect())
    })
    .collect()
}

/// Evidence found by another statement gets that source, which is a change.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn new_source_is_a_change(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let stale = r#"{"stale":true}"#;
    let expected = evidence_sources(id, &ctx.db)
        .await?
        .into_iter()
        .map(|mut sources| {
            sources.insert(stale.to_string());
            sources
        })
        .collect::<Vec<_>>();
    // as if it was only found by another statement so far
    ctx.db
        .execute_raw(sql(
            "UPDATE correlation_evidence SET source_assertions = jsonb_build_array($2::jsonb) WHERE sbom_id=$1",
            vec![id.into(), stale.into()],
        ))
        .await?;
    let (revision, versions) = evidence_versions(id, &ctx.db).await?;

    extract_advisories_again(ctx).await?;

    let (new_revision, new_versions) = evidence_versions(id, &ctx.db).await?;
    assert_eq!(evidence_sources(id, &ctx.db).await?, expected);
    assert!(new_revision > revision);
    assert!(
        new_versions
            .iter()
            .zip(&versions)
            .all(|(new, old)| new != old)
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn cutover_clears_legacy_verdicts_and_regenerates(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let request = ResolutionRequest {
        include_explanation: true,
        ..Default::default()
    };
    let cache = PaginationCache::for_test();
    let live = service
        .correlate_sbom_with(id, false, &request, &tx)
        .await?;
    publish_for_test(id, &tx).await?;

    // Move back to the old schema and seed a legacy snapshot and generation.
    tx.execute_unprepared(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../migration/src/m0002860_compact_verdict_publication/down.sql"
    )))
    .await?;
    let [verdict] = live.verdicts.as_slice() else {
        anyhow::bail!("expected a single fixture verdict");
    };
    tx.execute_raw(sql(
        "INSERT INTO correlation_verdict (sbom_id,node_id,vulnerability_id,status,snapshot,remediation_count)
         VALUES ($1,$2,$3,$4::verdict_status,$5,1)",
        [
            id.into(),
            verdict.component.node_id.clone().into(),
            verdict.vulnerability.id.clone().into(),
            StoredVerdictStatus::from(verdict.status).to_value().into(),
            serde_json::to_value(verdict)?.into(),
        ],
    )).await?;
    tx.execute_raw(sql(
        "UPDATE correlation_verdict_state SET generation=gen_random_uuid() WHERE sbom_id=$1",
        [id.into()],
    ))
    .await?;

    tx.execute_unprepared(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../migration/src/m0002860_compact_verdict_publication/up.sql"
    )))
    .await?;
    let pending = service
        .verdict_page(id, &request, Paginated::default(), &cache, &tx)
        .await?;
    assert!(pending.items.is_empty());
    assert_eq!(pending.freshness.generation, None);
    assert_ne!(pending.freshness.status, FreshnessStatus::Current);
    publish_for_test(id, &tx).await?;
    let compact = service
        .verdict_page(id, &request, Paginated::default(), &cache, &tx)
        .await?;
    assert_eq!(compact.items, live.verdicts);
    assert_eq!(compact.freshness.status, FreshnessStatus::Current);
    let decision = tx.query_one_raw(sql(
        "SELECT status::text, winning_advisory_id, confidence, has_conflict, remediation_count, generation
         FROM correlation_verdict_decision WHERE sbom_id=$1",
        [id.into()],
    )).await?.ok_or_else(|| anyhow::anyhow!("missing SQL decision"))?;
    assert_eq!(
        decision.try_get::<String>("", "status")?,
        StoredVerdictStatus::from(verdict.status).to_value()
    );
    assert_eq!(
        decision.try_get::<Uuid>("", "winning_advisory_id")?,
        verdict.vulnerability.advisory_id
    );
    assert_eq!(
        decision.try_get::<f64>("", "confidence")?,
        verdict.resolution.confidence
    );
    assert_eq!(
        decision.try_get::<bool>("", "has_conflict")?,
        verdict.resolution.has_conflict
    );
    assert_eq!(
        decision.try_get::<Option<Uuid>>("", "generation")?,
        compact.freshness.generation
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn publication_reclaims_only_unreferenced_facts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = fixture(ctx).await?;
    let tx = ctx.db.begin().await?;
    add_evidence(id, "second-node", &tx).await?;
    publish_for_test(id, &tx).await?;
    let counts = || async {
        let row = tx
            .query_one_raw(sql(
                "SELECT count(*) AS total,
                    count(*) FILTER (WHERE references_count > 1) AS shared,
                    count(*) FILTER (WHERE references_count = 0) AS unused
             FROM correlation_verdict_fact WHERE sbom_id=$1",
                [id.into()],
            ))
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing published fact counts"))?;
        Ok::<_, anyhow::Error>((
            row.try_get::<i64>("", "total")?,
            row.try_get::<i64>("", "shared")?,
            row.try_get::<i64>("", "unused")?,
        ))
    };
    let (total, shared, unused) = counts().await?;
    assert!(shared > 0);
    assert_eq!(unused, 0);

    tx.execute_raw(sql(
        "DELETE FROM correlation_evidence WHERE sbom_id=$1 AND node_id='second-node'",
        [id.into()],
    ))
    .await?;
    publish_for_test(id, &tx).await?;
    let (after, shared, unused) = counts().await?;
    assert!(after > 0 && after < total);
    assert_eq!((shared, unused), (0, 0));

    tx.execute_raw(sql(
        "DELETE FROM correlation_evidence WHERE sbom_id=$1",
        [id.into()],
    ))
    .await?;
    publish_for_test(id, &tx).await?;
    assert_eq!(counts().await?, (0, 0, 0));
    Ok(())
}
