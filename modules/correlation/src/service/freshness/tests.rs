use super::*;
use crate::extractor::{ComponentMatch, Extractor, NodeIdentifier, NodeRef};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration as StdDuration,
};
use test_context::test_context;
use test_log::test;
use tokio::{sync::Barrier, time::timeout};
use trustify_entity::{
    correlation_evidence, correlation_evidence_detail, correlation_node_class, sbom,
};
use trustify_test_context::TrustifyContext;

async fn ingest(ctx: &TrustifyContext) -> anyhow::Result<Uuid> {
    Ok(Uuid::parse_str(
        &ctx.ingest_document("spdx/simple.json").await?.id,
    )?)
}

async fn counts(ctx: &TrustifyContext) -> anyhow::Result<FreshnessOverview> {
    Ok(overview(&ctx.db.begin().await?).await?)
}

async fn option_change(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ctx.db.execute_unprepared("UPDATE correlation_option SET value = to_jsonb(NOT (value::boolean)) WHERE publisher_namespace = 'https://www.redhat.com' AND key = 'versionless_purl'").await?;
    Ok(())
}

async fn queue(ctx: &TrustifyContext) -> anyhow::Result<RefreshJob> {
    let tx = ctx.db.begin().await?;
    let job = start(&tx).await?;
    tx.commit().await?;
    Ok(job)
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn completion_counts_include_zero_matches_and_deletions(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let initial = counts(ctx).await?;
    assert_eq!(
        (
            initial.total,
            initial.current,
            initial.unknown,
            initial.needs_refresh
        ),
        (1, 0, 1, 1)
    );
    let tx = ctx.db.begin().await?;
    refresh_sbom(&Extractors::default(), id, &(), &tx).await?;
    tx.commit().await?;
    let done = counts(ctx).await?;
    assert_eq!(
        (done.total, done.current, done.unknown, done.needs_refresh),
        (1, 1, 0, 0)
    );
    assert_eq!(
        correlation_evidence::Entity::find()
            .filter(correlation_evidence::Column::SbomId.eq(id))
            .all(&ctx.db)
            .await?
            .len(),
        0
    );
    let tx = ctx.db.begin().await?;
    let current = for_sboms(&tx, &[id]).await?.remove(&id).unwrap();
    assert_eq!(current.status, FreshnessStatus::Current);
    assert!(current.completed_at.is_some());
    tx.rollback().await?;
    sbom::Entity::delete_by_id(id).exec(&ctx.db).await?;
    let deleted = counts(ctx).await?;
    assert_eq!(
        (deleted.total, deleted.current, deleted.needs_refresh),
        (0, 0, 0)
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn option_invalidation_and_description_changes(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let tx = ctx.db.begin().await?;
    refresh_sbom(&Extractors::default(), id, &(), &tx).await?;
    tx.commit().await?;
    let original = counts(ctx).await?.revision;
    ctx.db
        .execute_unprepared("UPDATE correlation_option SET reason = 'description only'")
        .await?;
    assert_eq!(counts(ctx).await?.revision, original);
    option_change(ctx).await?;
    let stale = counts(ctx).await?;
    assert_eq!(stale.revision, original + 1);
    assert_eq!((stale.current, stale.stale, stale.needs_refresh), (0, 1, 1));
    let tx = ctx.db.begin().await?;
    assert_eq!(
        for_sboms(&tx, &[id]).await?[&id].status,
        FreshnessStatus::Stale
    );
    // A partial advisory extraction cannot promote an outdated SBOM.
    Extractors::default()
        .extract_for_advisory(Uuid::new_v4(), &tx)
        .await?;
    assert_eq!(
        for_sboms(&tx, &[id]).await?[&id].status,
        FreshnessStatus::Stale
    );
    tx.commit().await?;
    ctx.db.execute_unprepared("INSERT INTO correlation_option(id,key,publisher_namespace,value) VALUES ('00000000-0000-0000-0000-000000002680','versionless_purl','https://new.example','true')").await?;
    assert_eq!(counts(ctx).await?.revision, original + 2);
    ctx.db.execute_unprepared("UPDATE correlation_option SET publisher_namespace = 'https://renamed.example' WHERE publisher_namespace = 'https://new.example'").await?;
    assert_eq!(counts(ctx).await?.revision, original + 3);
    ctx.db.execute_unprepared("UPDATE correlation_option SET key = 'fixed_is_first_fixed' WHERE publisher_namespace = 'https://renamed.example'").await?;
    assert_eq!(counts(ctx).await?.revision, original + 4);
    ctx.db
        .execute_unprepared(
            "DELETE FROM correlation_option WHERE publisher_namespace = 'https://renamed.example'",
        )
        .await?;
    assert_eq!(counts(ctx).await?.revision, original + 5);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn durable_jobs_are_deduplicated_and_resumable(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let queued = queue(ctx).await?;
    assert_eq!(queued.id, queue(ctx).await?.id);
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    // A new registry/worker instance resumes from the committed job outcomes.
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    let details = job(&tx, queued.id, Paginated::default()).await?;
    assert_eq!(details.job.status, RefreshJobStatus::Completed);
    assert_eq!((details.job.processed, details.job.failed), (1, 0));
    assert_eq!(
        for_sboms(&tx, &[id]).await?[&id].status,
        FreshnessStatus::Current
    );
    tx.rollback().await?;
    assert_eq!(counts(ctx).await?.needs_refresh, 0);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn ingested_sboms_are_refreshed_by_an_automatic_job(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let db = db::ReadWrite::new(ctx.db.clone());
    // Nothing to do: no job is scheduled.
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert_eq!(counts(ctx).await?.latest_job, None);
    let id = ingest(ctx).await?;
    // Ingestion does not use the advisory queue for SBOMs.
    let lag = counts(ctx).await?.extraction_lag.unwrap_or_default();
    assert_eq!(lag, ExtractionLag::default());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let scheduled = counts(ctx).await?;
    let active = scheduled.active_job.unwrap();
    assert_eq!(
        (
            active.status,
            active.remaining,
            active.estimated_completion_at
        ),
        (RefreshJobStatus::Queued, 1, None)
    );
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let done = counts(ctx).await?;
    assert_eq!(done.active_job, None);
    let latest = done.latest_job.unwrap();
    assert_eq!(
        (
            latest.id,
            latest.status,
            latest.processed,
            latest.remaining,
            latest.estimated_completion_at
        ),
        (active.id, RefreshJobStatus::Completed, 1, 0, None)
    );
    let tx = ctx.db.begin().await?;
    assert_eq!(
        for_sboms(&tx, &[id]).await?[&id].status,
        FreshnessStatus::Current
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn documents_ingested_during_a_job_are_processed_by_it(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let first = ingest(ctx).await?;
    let tx = ctx.db.begin().await?;
    refresh_sbom(&Extractors::default(), first, &(), &tx).await?;
    tx.commit().await?;
    option_change(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let queued = counts(ctx).await?.active_job.unwrap();
    // The stale document is behind, but a new document is picked up first.
    let second = Uuid::parse_str(
        &ctx.ingest_document("correlation/openssl_el8_newer.cdx.json")
            .await?
            .id,
    )?;
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    assert_eq!(
        for_sboms(&tx, &[second]).await?[&second].status,
        FreshnessStatus::Current
    );
    assert_eq!(
        for_sboms(&tx, &[first]).await?[&first].status,
        FreshnessStatus::Stale
    );
    tx.rollback().await?;
    let running = counts(ctx).await?.active_job.unwrap();
    assert_eq!(
        (
            running.id,
            running.status,
            running.processed,
            running.remaining
        ),
        (queued.id, RefreshJobStatus::Running, 1, 1)
    );
    assert!(running.estimated_completion_at.is_some());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let state = counts(ctx).await?;
    assert_eq!((state.current, state.needs_refresh), (2, 0));
    assert_eq!(state.latest_job.map(|job| job.id), Some(queued.id));
    Ok(())
}

struct PausedExtractor(Arc<Barrier>);

#[async_trait::async_trait]
impl Extractor for PausedExtractor {
    fn id(&self) -> &'static str {
        "paused"
    }
    async fn sbom_identifiers(
        &self,
        _: Uuid,
        _: Option<&[&str]>,
        _: &DatabaseTransaction,
    ) -> Result<Vec<NodeIdentifier>, Error> {
        self.0.wait().await;
        self.0.wait().await;
        Ok(vec![])
    }
}

/// While a long document is extracted, the job reports it as running with that document,
/// although the job's own updates commit only with the document.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn the_current_document_is_visible_while_extracting(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let queued = counts(ctx).await?.active_job.unwrap();
    assert_eq!(
        (queued.status, queued.current),
        (RefreshJobStatus::Queued, vec![])
    );

    let barrier = Arc::new(Barrier::new(2));
    let extractors = Extractors::new(vec![Box::new(PausedExtractor(barrier.clone()))]);
    let worker = {
        let db = db.clone();
        tokio::spawn(async move { run_step(&db, &extractors, &WorkerConfig::default()).await })
    };
    timeout(StdDuration::from_secs(10), barrier.wait()).await?;
    let running = counts(ctx).await?.active_job.unwrap();
    let current = running.current[0].clone();
    assert_eq!(
        (
            running.id,
            running.status,
            running.processed,
            current.sbom_id
        ),
        (queued.id, RefreshJobStatus::Running, 0, id)
    );
    // Other workers find nothing to claim while the only document is in flight.
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    barrier.wait().await;
    assert!(worker.await??);

    let done = counts(ctx).await?.active_job.unwrap();
    assert_eq!(
        (done.status, done.processed, done.current),
        (RefreshJobStatus::Running, 1, vec![])
    );
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    Ok(())
}

/// Has a chunk for each of three representative nodes, with chunks of one node, and pauses while
/// matching the second.
struct PausedChunks {
    barrier: Arc<Barrier>,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl Extractor for PausedChunks {
    fn id(&self) -> &'static str {
        "paused_chunks"
    }
    async fn sbom_identifiers(
        &self,
        sbom_id: Uuid,
        _: Option<&[&str]>,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<NodeIdentifier>, Error> {
        Ok(correlation_node_class::Entity::find()
            .select_only()
            .column(correlation_node_class::Column::RepresentativeNodeId)
            .distinct()
            .filter(correlation_node_class::Column::SbomId.eq(sbom_id))
            .order_by_asc(correlation_node_class::Column::RepresentativeNodeId)
            .limit(3)
            .into_tuple::<String>()
            .all(tx)
            .await?
            .into_iter()
            .map(|node_id| NodeIdentifier {
                identifier: IdentifierRef {
                    kind: IdentifierKind::Purl,
                    value: format!("pkg:generic/{node_id}"),
                },
                node: NodeRef { sbom_id, node_id },
            })
            .collect())
    }
    async fn match_identifiers(
        &self,
        _: &[Vec<IdentifierRef>],
        _: &DatabaseTransaction,
    ) -> Result<Vec<ComponentMatch>, Error> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
            self.barrier.wait().await;
            self.barrier.wait().await;
        }
        Ok(vec![])
    }
}

/// While a document of several chunks is extracted, the job reports the chunks done.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn the_current_document_reports_its_chunks(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);

    let barrier = Arc::new(Barrier::new(2));
    let extractors = Extractors::new(vec![Box::new(PausedChunks {
        barrier: barrier.clone(),
        calls: AtomicUsize::new(0),
    })])
    .with_chunk(1);
    let worker = {
        let db = db.clone();
        tokio::spawn(async move { run_step(&db, &extractors, &WorkerConfig::default()).await })
    };
    timeout(StdDuration::from_secs(10), barrier.wait()).await?;
    let running = counts(ctx).await?.active_job.unwrap();
    assert_eq!(
        running
            .current
            .into_iter()
            .map(|current| (current.sbom_id, current.progress))
            .collect::<Vec<_>>(),
        vec![(id, Some(WorkProgress { done: 1, total: 3 }))]
    );
    barrier.wait().await;
    assert!(worker.await??);
    Ok(())
}

/// A document left behind by a stopped worker isn't shown as being extracted.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn document_of_a_stopped_worker_is_not_current(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let queued = counts(ctx).await?.active_job.unwrap();
    // as published by a worker which stopped while extracting it
    ctx.db
        .execute_raw(sql(
            "INSERT INTO correlation_refresh_current(job_id, sbom_id, started_at) VALUES ($1, $2, now())",
            vec![queued.id.into(), id.into()],
        ))
        .await?;

    let job = counts(ctx).await?.active_job.unwrap();
    assert_eq!((job.id, job.current), (queued.id, vec![]));
    Ok(())
}

/// Workers extract documents of the same job in parallel, and the job shows all of them.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn workers_extract_in_parallel(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let first = ingest(ctx).await?;
    let second = Uuid::parse_str(
        &ctx.ingest_document("correlation/openssl_el8_newer.cdx.json")
            .await?
            .id,
    )?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let queued = counts(ctx).await?.active_job.unwrap();

    // both workers and the test
    let barrier = Arc::new(Barrier::new(3));
    let workers = [(); 2].map(|()| {
        let db = db.clone();
        let extractors = Extractors::new(vec![Box::new(PausedExtractor(barrier.clone()))]);
        tokio::spawn(async move { run_step(&db, &extractors, &WorkerConfig::default()).await })
    });
    timeout(StdDuration::from_secs(10), barrier.wait()).await?;
    let running = counts(ctx).await?.active_job.unwrap();
    let mut current = running
        .current
        .iter()
        .map(|current| current.sbom_id)
        .collect::<Vec<_>>();
    current.sort();
    let mut expected = vec![first, second];
    expected.sort();
    assert_eq!(
        (running.id, running.status, current),
        (queued.id, RefreshJobStatus::Running, expected)
    );
    // a third worker finds nothing to claim
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);

    barrier.wait().await;
    for worker in workers {
        assert!(worker.await??);
    }
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    let details = job(&tx, queued.id, Paginated::default()).await?.job;
    assert_eq!(
        (
            details.status,
            details.processed,
            details.failed,
            details.current
        ),
        (RefreshJobStatus::Completed, 2, 0, vec![])
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn concurrent_workers_extract_different_documents(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let first = ingest(ctx).await?;
    let tx = ctx.db.begin().await?;
    refresh_sbom(&Extractors::default(), first, &(), &tx).await?;
    tx.commit().await?;
    option_change(ctx).await?;
    // never extracted, so it sorts before the stale one
    let second = Uuid::parse_str(
        &ctx.ingest_document("correlation/openssl_el8_newer.cdx.json")
            .await?
            .id,
    )?;
    let queued = queue(ctx).await?;

    // another worker extracting the second document
    let other = ctx.db.begin().await?;
    other
        .query_one_raw(sql(
            "SELECT pg_advisory_xact_lock(2681, hashtext($1::text))",
            vec![second.into()],
        ))
        .await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    // the second one is in flight, which keeps the job from completing
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let state = counts(ctx).await?;
    assert_eq!(
        (
            state.current,
            state.active_job.map(|job| (job.id, job.processed))
        ),
        (1, Some((queued.id, 1)))
    );
    assert_eq!(
        for_sboms(&ctx.db.begin().await?, &[first]).await?[&first].status,
        FreshnessStatus::Current
    );

    // the other worker crashed, so the document is claimed again
    other.rollback().await?;
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let state = counts(ctx).await?;
    assert_eq!(
        (state.current, state.stale, state.unknown, state.active_job),
        (2, 0, 0, None)
    );
    let tx = ctx.db.begin().await?;
    let details = job(&tx, queued.id, Paginated::default()).await?.job;
    assert_eq!(
        (details.status, details.processed, details.failed),
        (RefreshJobStatus::Completed, 2, 0)
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn changed_settings_supersede_a_job(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let queued = queue(ctx).await?;
    option_change(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    let tx = ctx.db.begin().await?;
    let details = job(&tx, queued.id, Paginated::default()).await?;
    assert_eq!(details.job.status, RefreshJobStatus::Superseded);
    assert_eq!(
        (
            details.job.processed,
            details.job.remaining,
            details.job.estimated_completion_at
        ),
        (0, 0, None)
    );
    tx.rollback().await?;
    // A follow-up job for the new settings is scheduled right away, by the same step.
    let next = counts(ctx).await?.active_job.unwrap();
    assert_ne!(next.id, queued.id);
    assert_eq!(next.revision, queued.revision + 1);
    Ok(())
}

struct FailingExtractor;
#[async_trait::async_trait]
impl Extractor for FailingExtractor {
    fn id(&self) -> &'static str {
        "test_failure"
    }
    async fn sbom_identifiers(
        &self,
        _: Uuid,
        _: Option<&[&str]>,
        _: &DatabaseTransaction,
    ) -> Result<Vec<NodeIdentifier>, Error> {
        Err(Error::BadRequest("deliberate extraction failure".into()))
    }
}

async fn verdict_input_revision(db: &impl ConnectionTrait, id: Uuid) -> anyhow::Result<i64> {
    let row = db
        .query_one_raw(sql(
            "SELECT input_revision FROM correlation_verdict_state WHERE sbom_id = $1",
            [id.into()],
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing verdict state"))?;
    Ok(row.try_get("", "input_revision")?)
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn failed_jobs_preserve_evidence_and_can_be_retried(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let evidence = seed_verdict_evidence(ctx).await?;
    let id = evidence.sbom_id;
    let queued = queue(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    let failing = Extractors::new(vec![Box::new(FailingExtractor)]);
    let before = verdict_input_revision(&ctx.db, id).await?;
    assert!(run_step(&db, &failing, &WorkerConfig::default()).await?);
    assert!(!run_step(&db, &failing, &WorkerConfig::default()).await?);
    // Failed documents are retried automatically, but only after a back-off.
    assert!(!run_step(&db, &failing, &WorkerConfig::default()).await?);
    assert_eq!(
        counts(ctx).await?.latest_job.map(|job| job.id),
        Some(queued.id)
    );
    assert!(
        correlation_evidence::Entity::find_by_id(evidence.id)
            .one(&ctx.db)
            .await?
            .is_some()
    );
    assert_eq!(verdict_input_revision(&ctx.db, id).await?, before);
    let tx = ctx.db.begin().await?;
    let details = job(&tx, queued.id, Paginated::default()).await?;
    assert_eq!(
        (
            details.job.processed,
            details.job.failed,
            details.failures.len()
        ),
        (0, 1, 1)
    );
    assert_eq!(
        for_sboms(&tx, &[id]).await?[&id].status,
        FreshnessStatus::Unknown
    );
    tx.rollback().await?;
    ctx.db
        .execute_unprepared(
            "UPDATE correlation_refresh_job SET finished_at = finished_at - interval '1 minute'",
        )
        .await?;
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert_ne!(
        counts(ctx).await?.active_job.map(|job| job.id),
        Some(queued.id)
    );
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert!(
        correlation_evidence::Entity::find_by_id(evidence.id)
            .one(&ctx.db)
            .await?
            .is_none()
    );
    assert_eq!(counts(ctx).await?.needs_refresh, 0);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn extraction_locks_settings_and_document_writes(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let first = ctx.db.begin().await?;
    lock_revision(&first).await?;
    lock_sboms(&first, vec![id]).await?;
    let other = ctx.db.begin().await?;
    other
        .execute_unprepared("SET LOCAL lock_timeout = '50ms'")
        .await?;
    assert!(lock_sboms(&other, vec![id]).await.is_err());
    other.rollback().await?;
    let option = ctx.db.begin().await?;
    option
        .execute_unprepared("SET LOCAL lock_timeout = '50ms'")
        .await?;
    assert!(option.execute_unprepared("UPDATE correlation_option SET value = 'false' WHERE key = 'versionless_purl' AND publisher_namespace = 'https://www.redhat.com'").await.is_err());
    option.rollback().await?;
    first.rollback().await?;
    option_change(ctx).await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn advisory_pair_locks_share_sboms_and_exclude_refresh(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let sbom = ingest(ctx).await?;
    let advisory = Uuid::new_v4();
    let first = ctx.db.begin().await?;
    assert_eq!(
        lock_advisory_sboms(&first, vec![sbom], advisory).await?,
        [sbom]
    );

    let second = ctx.db.begin().await?;
    assert!(matches!(
        lock_advisory_sboms(&second, vec![sbom], advisory).await,
        Err(Error::AdvisoryLockBusy)
    ));
    assert_eq!(
        lock_advisory_sboms(&second, vec![sbom], Uuid::new_v4()).await?,
        [sbom]
    );
    let refresh = ctx.db.begin().await?;
    refresh
        .execute_unprepared("SET LOCAL lock_timeout = '50ms'")
        .await?;
    assert!(lock_sboms(&refresh, vec![sbom]).await.is_err());
    refresh.rollback().await?;
    second.rollback().await?;
    first.rollback().await?;

    let refresh = ctx.db.begin().await?;
    assert_eq!(lock_sboms(&refresh, vec![sbom]).await?, [sbom]);
    let advisory_tx = ctx.db.begin().await?;
    assert!(matches!(
        lock_advisory_sboms(&advisory_tx, vec![sbom], advisory).await,
        Err(Error::AdvisoryLockBusy)
    ));
    advisory_tx.rollback().await?;
    refresh.rollback().await?;

    let advisory_tx = ctx.db.begin().await?;
    assert_eq!(
        lock_advisory_sboms(&advisory_tx, vec![sbom], advisory).await?,
        [sbom]
    );
    assert!(
        lock_advisory_sboms(&advisory_tx, vec![Uuid::new_v4()], advisory)
            .await?
            .is_empty()
    );
    advisory_tx.rollback().await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn document_pages_filter_order_and_count(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use std::time::Duration;
    let cache = PaginationCache::new(Duration::ZERO, 2);
    let mut ids = Vec::new();
    for name in ["unknown", "stale", "current"] {
        let document = serde_json::json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": name}}
        });
        ids.push(Uuid::parse_str(
            &ctx.ingest_read(serde_json::to_vec(&document)?.as_slice())
                .await?
                .id,
        )?);
    }
    let tx = ctx.db.begin().await?;
    tx.execute_unprepared("UPDATE correlation_extraction_revision SET revision = 2")
        .await?;
    for (id, revision) in [(ids[1], 1_i64), (ids[2], 2_i64)] {
        tx.execute_raw(sql(
            "UPDATE correlation_extraction_state SET completed_revision = $2 WHERE sbom_id = $1",
            vec![id.into(), revision.into()],
        ))
        .await?;
    }
    for (status, expected) in [
        (None, vec![ids[0], ids[1]]),
        (Some(FreshnessStatus::Unknown), vec![ids[0]]),
        (Some(FreshnessStatus::Stale), vec![ids[1]]),
        (Some(FreshnessStatus::Current), vec![ids[2]]),
    ] {
        for total in [false, true] {
            for offset in 0..=expected.len() {
                let page = documents(
                    &tx,
                    status,
                    Paginated {
                        offset: offset as u64,
                        limit: 1,
                        total,
                    },
                    &cache,
                )
                .await?;
                assert_eq!(page.total, total.then_some(expected.len() as u64));
                assert_eq!(
                    page.items
                        .iter()
                        .map(|item| item.sbom_id)
                        .collect::<Vec<_>>(),
                    expected
                        .iter()
                        .skip(offset)
                        .take(1)
                        .copied()
                        .collect::<Vec<_>>()
                );
            }
            let page = documents(
                &tx,
                status,
                Paginated {
                    offset: 999,
                    limit: 0,
                    total,
                },
                &cache,
            )
            .await?;
            assert!(page.items.is_empty());
            assert_eq!(page.total, total.then_some(expected.len() as u64));
        }
    }
    assert_eq!(
        documents(
            &tx,
            None,
            Paginated {
                limit: 2,
                ..Default::default()
            },
            &cache
        )
        .await?
        .items
        .len(),
        2
    );
    assert!(matches!(
        documents(
            &tx,
            None,
            Paginated {
                limit: 3,
                ..Default::default()
            },
            &cache
        )
        .await,
        Err(Error::Limit(_))
    ));
    assert_eq!(
        documents(
            &tx,
            None,
            Paginated {
                limit: 1001,
                ..Default::default()
            },
            &PaginationCache::for_test()
        )
        .await?
        .items
        .len(),
        2
    );
    tx.rollback().await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn document_pages_read_only_required_tables(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let locked = ctx.db.begin().await?;
    locked.execute_unprepared("LOCK TABLE correlation_extraction_queue, correlation_refresh_job IN ACCESS EXCLUSIVE MODE").await?;
    let reader = ctx.db.begin().await?;
    reader
        .execute_unprepared("SET LOCAL lock_timeout = '100ms'")
        .await?;
    let cache = PaginationCache::for_test();
    for total in [false, true] {
        let page = documents(
            &reader,
            None,
            Paginated {
                limit: 1,
                total,
                ..Default::default()
            },
            &cache,
        )
        .await?;
        assert_eq!(page.items.len(), 1);
    }
    reader.rollback().await?;
    locked
        .execute_unprepared("LOCK TABLE correlation_extraction_count IN ACCESS EXCLUSIVE MODE")
        .await?;
    let reader = ctx.db.begin().await?;
    reader
        .execute_unprepared("SET LOCAL lock_timeout = '100ms'")
        .await?;
    assert_eq!(
        documents(&reader, None, Paginated::default(), &cache)
            .await?
            .items
            .len(),
        1
    );
    reader.rollback().await?;
    locked.rollback().await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn lists_include_unknowns_and_honor_pagination(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = ingest(ctx).await?;
    let tx = ctx.db.begin().await?;
    let page = documents(
        &tx,
        None,
        Paginated {
            offset: 0,
            limit: 1,
            total: true,
        },
        &PaginationCache::for_test(),
    )
    .await?;
    assert_eq!(page.total, Some(1));
    assert_eq!(page.items[0].sbom_id, id);
    assert_eq!(page.items[0].freshness.status, FreshnessStatus::Unknown);
    assert_eq!(
        documents(
            &tx,
            None,
            Paginated {
                offset: 1,
                limit: 1,
                total: true
            },
            &PaginationCache::for_test(),
        )
        .await?
        .items
        .len(),
        0
    );
    assert!(
        documents(
            &tx,
            Some(FreshnessStatus::Current),
            Paginated::default(),
            &PaginationCache::for_test()
        )
        .await?
        .items
        .is_empty()
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn refresh_replaces_changed_evidence_and_finds_new_matches(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let id = Uuid::parse_str(
        &ctx.ingest_document(
            "scenarios/S5_positive_baseline_openssl_el8/sbom_openssl_el8_below-fix.cdx.json",
        )
        .await?
        .id,
    )?;
    ctx.ingest_document("scenarios/S5_positive_baseline_openssl_el8/vex/CVE-2023-0215.json.xz")
        .await?;
    // Extract through the ordinary writer first, so we can compare the expanded links with
    // the shared-set representation produced by a full refresh of the same document.
    let legacy = ctx.db.begin().await?;
    let extractors = Extractors::default();
    extractors.extract_for_sbom(id, &legacy).await?;
    let legacy_rows = correlation_evidence_detail::Entity::find()
        .all(&legacy)
        .await?;
    assert!(legacy_rows.iter().all(|row| row.context_set_id.is_none()));
    let legacy_contexts = super::super::load_evidence_contexts(id, &legacy_rows, &legacy).await?;
    assert!(!legacy_contexts.is_empty());
    legacy.rollback().await?;

    let tx = ctx.db.begin().await?;
    let before = verdict_input_revision(&tx, id).await?;
    refresh_sbom(&Extractors::default(), id, &(), &tx).await?;
    assert_eq!(verdict_input_revision(&tx, id).await?, before + 1);
    let shared_rows = correlation_evidence_detail::Entity::find().all(&tx).await?;
    assert!(shared_rows.iter().any(|row| row.context_set_id.is_some()));
    assert_eq!(
        super::super::load_evidence_contexts(id, &shared_rows, &tx).await?,
        legacy_contexts
    );
    assert!(
        trustify_entity::correlation_evidence_context::Entity::find()
            .all(&tx)
            .await?
            .is_empty()
    );
    assert_eq!(verdict_input_revision(&ctx.db, id).await?, before);
    tx.commit().await?;
    let original = correlation_evidence_detail::Entity::find()
        .all(&ctx.db)
        .await?;
    assert!(!original.is_empty());
    ctx.db.execute_unprepared(r#"
        WITH factors AS (
            INSERT INTO correlation_confidence_factors (id, value) VALUES (correlation_detail_id('[]'), '[]') ON CONFLICT (id) DO NOTHING
        ), matched AS (
            INSERT INTO correlation_matched_value (id, value)
            SELECT correlation_detail_id(jsonb_set(value, '{ranges}', '[]')), jsonb_set(value, '{ranges}', '[]') FROM correlation_matched_value
            ON CONFLICT (id) DO NOTHING
        )
        UPDATE correlation_evidence e SET confidence = 0.01, confidence_factors_id = correlation_detail_id('[]'),
            matched_value_id = (SELECT correlation_detail_id(jsonb_set(v.value, '{ranges}', '[]')) FROM correlation_matched_value v WHERE v.id = e.matched_value_id)
    "#).await?;
    let tx = ctx.db.begin().await?;
    let before = verdict_input_revision(&tx, id).await?;
    refresh_sbom(&Extractors::default(), id, &(), &tx).await?;
    assert_eq!(verdict_input_revision(&tx, id).await?, before + 1);
    // An ordinary write in the caller's transaction must still invalidate verdicts.
    tx.execute_raw(sql(
        "UPDATE correlation_evidence SET confidence = confidence WHERE sbom_id = $1",
        [id.into()],
    ))
    .await?;
    assert_eq!(verdict_input_revision(&tx, id).await?, before + 2);
    tx.commit().await?;
    let restored = correlation_evidence_detail::Entity::find()
        .all(&ctx.db)
        .await?;
    assert_eq!(restored.len(), original.len());
    for old in &original {
        let new = restored.iter().find(|r| r.id == old.id).unwrap();
        assert_eq!(new.confidence, old.confidence);
        assert_eq!(new.confidence_factors, old.confidence_factors);
        assert_eq!(new.matched_value, old.matched_value);
    }
    ctx.db.execute_unprepared("UPDATE correlation_option SET value = 'false' WHERE key = 'fixed_is_first_fixed' AND publisher_namespace = 'https://www.redhat.com'").await?;
    assert_eq!(counts(ctx).await?.stale, 1);
    let reader = ctx.db.begin().await?;
    reader
        .execute_unprepared("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await?;
    assert_eq!(
        for_sboms(&reader, &[id]).await?[&id].status,
        FreshnessStatus::Stale
    );
    let tx = ctx.db.begin().await?;
    refresh_sbom(&Extractors::default(), id, &(), &tx).await?;
    tx.commit().await?;
    // A response already being read cannot attach new freshness to its old evidence.
    assert_eq!(
        for_sboms(&reader, &[id]).await?[&id].status,
        FreshnessStatus::Stale
    );
    assert_eq!(
        correlation_evidence::Entity::find()
            .all(&reader)
            .await?
            .len(),
        original.len()
    );
    reader.rollback().await?;
    assert!(
        correlation_evidence::Entity::find()
            .all(&ctx.db)
            .await?
            .is_empty()
    );
    assert!(
        trustify_entity::correlation_evidence_context::Entity::find()
            .all(&ctx.db)
            .await?
            .is_empty()
    );
    ctx.db.execute_unprepared("UPDATE correlation_option SET value = 'true' WHERE key = 'fixed_is_first_fixed' AND publisher_namespace = 'https://www.redhat.com'").await?;
    queue(ctx).await?;
    let db = db::ReadWrite::new(ctx.db.clone());
    assert!(run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert!(!run_step(&db, &Extractors::default(), &WorkerConfig::default()).await?);
    assert_eq!(
        correlation_evidence::Entity::find()
            .all(&ctx.db)
            .await?
            .len(),
        original.len()
    );
    assert_eq!(counts(ctx).await?.current, 1);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn overview_uses_counters_and_discovery_can_use_the_completion_index(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    ingest(ctx).await?;
    let tx = ctx.db.begin().await?;
    let row = tx
        .query_one_raw(sql(
            &format!("EXPLAIN (FORMAT JSON) {OVERVIEW_COUNTS_SQL}"),
            vec![],
        ))
        .await?
        .unwrap();
    let plan: serde_json::Value = row.try_get_by_index(0)?;
    let plan = plan.to_string();
    assert!(plan.contains("correlation_extraction_count"));
    assert!(!plan.contains("correlation_evidence"));
    assert!(!plan.contains("\"Relation Name\":\"sbom\""));
    assert!(!plan.contains("correlation_extraction_state"));
    tx.execute_unprepared("SET LOCAL enable_seqscan = off")
        .await?;
    let row = tx
        .query_one_raw(sql(
            &format!("EXPLAIN (FORMAT JSON) {NEXT_DOCUMENTS_SQL}"),
            vec![1_i64.into(), Uuid::nil().into()],
        ))
        .await?
        .unwrap();
    let plan: serde_json::Value = row.try_get_by_index(0)?;
    assert!(
        plan.to_string()
            .contains("correlation_extraction_state_revision")
    );
    Ok(())
}

fn refresh_job(processed: u64, failed: u64, created_at: OffsetDateTime) -> RefreshJob {
    RefreshJob {
        id: Uuid::nil(),
        revision: 1,
        status: RefreshJobStatus::Running,
        processed,
        failed,
        remaining: 0,
        estimated_completion_at: None,
        created_at,
        finished_at: None,
        current: vec![],
    }
}

/// The estimate extrapolates the average rate, excluding documents failed in this job.
#[test]
fn estimate_extrapolates_the_average_rate() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::days(1);
    let started = now - Duration::minutes(10);
    assert_eq!(estimate(&refresh_job(0, 0, started), 5, now), (5, None));
    assert_eq!(
        estimate(&refresh_job(4, 1, started), 11, now),
        (10, Some(now + Duration::minutes(20)))
    );
    assert_eq!(
        estimate(&refresh_job(2, 0, started), 0, now),
        (0, Some(now))
    );
    assert_eq!(estimate(&refresh_job(1, 0, now), 1, now), (1, None));
}

/// Documents show the number of packages of their SBOM.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn documents_count_packages(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let cache = PaginationCache::new(std::time::Duration::ZERO, 10);
    let mut expected = Vec::new();
    for (name, components) in [("empty", 0), ("two", 2)] {
        let document = serde_json::json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": name, "bom-ref": "root"}},
            "components": (0..components).map(|i| serde_json::json!({
                "type": "library", "name": format!("lib{i}"), "version": "1.0", "bom-ref": format!("lib{i}")
            })).collect::<Vec<_>>(),
        });
        let id = Uuid::parse_str(
            &ctx.ingest_read(serde_json::to_vec(&document)?.as_slice())
                .await?
                .id,
        )?;
        expected.push((id, components + 1));
    }
    expected.sort();

    let tx = ctx.db.begin().await?;
    let mut packages = documents(
        &tx,
        None,
        Paginated {
            limit: 10,
            ..Default::default()
        },
        &cache,
    )
    .await?
    .items
    .into_iter()
    .map(|doc| (doc.sbom_id, doc.packages))
    .collect::<Vec<_>>();
    packages.sort();
    assert_eq!(packages, expected);
    Ok(())
}

async fn seed_verdict_evidence(
    ctx: &TrustifyContext,
) -> anyhow::Result<correlation_evidence::Model> {
    use sea_orm::{ActiveModelTrait, Set};
    let id = ingest(ctx).await?;
    let advisory = Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
    let evidence = correlation_evidence::ActiveModel {
        id: Set(Uuid::new_v4()),
        sbom_id: Set(id),
        node_id: Set("SPDXRef-Package".into()),
        advisory_id: Set(advisory),
        vulnerability_id: Set("CVE-2023-33201".into()),
        status: Set(correlation_evidence::AssertionStatus::Affected),
        confidence: Set(0.1),
        extractor: Set("obsolete".into()),
        matched_value_id: Set(None),
        created_at: Set(OffsetDateTime::now_utc()),
        context_set_id: Set(None),
        confidence_factors_id: Set(trustify_entity::correlation_confidence_factors::store(
            &ctx.db,
            serde_json::json!([]),
        )
        .await?),
        source_assertions: Set(serde_json::json!([{"kind": "digest", "id": Uuid::new_v4()}])),
    }
    .insert(&ctx.db)
    .await?;
    Ok(evidence)
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn advisory_writes_wait_for_verdict_state_only_at_publication(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let evidence = seed_verdict_evidence(ctx).await?;
    let id = evidence.sbom_id;
    let before = verdict_input_revision(&ctx.db, id).await?;
    let publisher = ctx.db.begin().await?;
    publisher
        .query_one_raw(sql(
            "SELECT 1 FROM correlation_verdict_state WHERE sbom_id=$1 FOR UPDATE",
            [id.into()],
        ))
        .await?;
    let writer = ctx.db.begin().await?;
    writer
        .execute_unprepared("SET LOCAL lock_timeout='1s'")
        .await?;
    let invalidation = DeferredVerdictInvalidation::begin(&writer).await?;
    for confidence in [0.2, 0.3] {
        writer
            .execute_raw(sql(
                "UPDATE correlation_evidence SET confidence=$1 WHERE id=$2",
                [confidence.into(), evidence.id.into()],
            ))
            .await?;
    }
    assert_eq!(verdict_input_revision(&writer, id).await?, before);
    publisher.commit().await?;
    invalidation.publish().await?;
    assert_eq!(verdict_input_revision(&writer, id).await?, before + 1);
    writer
        .execute_raw(sql(
            "DELETE FROM correlation_evidence WHERE id=$1",
            [evidence.id.into()],
        ))
        .await?;
    assert_eq!(verdict_input_revision(&writer, id).await?, before + 2);
    writer.rollback().await?;
    assert_eq!(verdict_input_revision(&ctx.db, id).await?, before);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn failed_verdict_publication_rolls_back_the_advisory_savepoint(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let evidence = seed_verdict_evidence(ctx).await?;
    let id = evidence.sbom_id;
    let before = verdict_input_revision(&ctx.db, id).await?;
    let tx = ctx.db.begin().await?;
    let writer = tx.begin().await?;
    let invalidation = DeferredVerdictInvalidation::begin(&writer).await?;
    writer
        .execute_raw(sql(
            "DELETE FROM correlation_evidence WHERE id=$1",
            [evidence.id.into()],
        ))
        .await?;
    // Force publication to fail after the trigger has collected the deleted group.
    writer
        .execute_unprepared("DROP TABLE pg_temp.correlation_pending_groups")
        .await?;
    assert!(invalidation.publish().await.is_err());
    writer.rollback().await?;
    assert_eq!(verdict_input_revision(&tx, id).await?, before);
    assert!(
        correlation_evidence::Entity::find_by_id(evidence.id)
            .one(&tx)
            .await?
            .is_some()
    );
    let retry = DeferredVerdictInvalidation::begin(&tx).await?;
    tx.execute_raw(sql(
        "DELETE FROM correlation_evidence WHERE id=$1",
        [evidence.id.into()],
    ))
    .await?;
    retry.publish().await?;
    assert_eq!(verdict_input_revision(&tx, id).await?, before + 1);
    tx.commit().await?;
    Ok(())
}
