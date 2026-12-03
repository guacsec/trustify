use super::*;
use crate::{
    extractor::{Extractors, worker::run_extraction_workers},
    model::ExtractionLag,
    service::{detail, extraction, freshness, projection, tuning::WorkerConfig},
};
use std::time::Duration;
use test_context::test_context;
use tokio::task::JoinSet;
use trustify_common::db::change::{
    ChangeBroadcaster, ChangeEntity, ChangeOperation, record_change,
};
use trustify_test_context::TrustifyContext;
use uuid::Uuid;

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn pause_drains_in_flight_work_and_running_workers_resume(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let db = ReadWrite::new(ctx.db.clone());
    assert!(enabled(&db).await?);
    let in_flight = begin_step(&db).await?.expect("processing enabled");
    set_enabled(&db, false).await?;
    assert!(!enabled(&db).await?);

    let config = WorkerConfig::default();
    let extractors = Extractors::default();
    ctx.ingest_document("osv/RUSTSEC-2021-0079.json").await?;
    ctx.ingest_document("correlation/osv/hyper-0.14.1.cdx.json")
        .await?;
    assert!(!extraction::run_step(&db, &extractors, &config).await?);
    assert!(!freshness::run_step(&db, &extractors, &config).await?);
    assert!(!projection::run_step(&db, &config).await?);
    assert_eq!(detail::run_step(&db).await?, None);
    assert!(matches!(
        set_enabled(&db, true).await,
        Err(Error::Conflict(_))
    ));
    assert!(!enabled(&db).await?);
    in_flight.commit().await?;

    let broadcaster = ChangeBroadcaster::new(
        &db,
        Duration::from_secs(86400),
        Duration::from_secs(30),
        Duration::from_secs(300),
    )?;
    let mut workers = JoinSet::new();
    workers.spawn(run_extraction_workers(broadcaster, db.clone(), config));
    let (first, second) = tokio::join!(set_enabled(&db, true), set_enabled(&db, true));
    assert_eq!(first? + second?, 1);
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let tx = db.begin().await?;
            let overview = freshness::overview(&tx).await?;
            tx.commit().await?;
            if overview.needs_refresh == 0 {
                return anyhow::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    workers.shutdown().await;
    assert_eq!(
        extraction::lag(&db.begin().await?).await?,
        ExtractionLag::default()
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn resume_replaces_advisory_backlog_with_full_sbom_refresh(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let db = ReadWrite::new(ctx.db.clone());
    let config = WorkerConfig::default();
    let extractors = Extractors::default();
    set_enabled(&db, false).await?;

    let early = Uuid::parse_str(&ctx.ingest_document("osv/RUSTSEC-2021-0079.json").await?.id)?;
    ctx.ingest_document("correlation/osv/hyper-0.14.1.cdx.json")
        .await?;
    ctx.ingest_document("correlation/buildah_el9_4.cdx.json")
        .await?;
    let late = Uuid::parse_str(
        &ctx.ingest_document("correlation/cve-2024-34155.json.xz")
            .await?
            .id,
    )?;
    let no_matches = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    db.execute_unprepared(
        "UPDATE correlation_extraction_queue SET attempts = 3, retry_at = now() + interval '1 day'",
    )
    .await?;

    assert_eq!(set_enabled(&db, true).await?, 2);
    assert!(!extraction::run_step(&db, &extractors, &config).await?);
    assert_eq!(
        freshness::overview(&db.begin().await?).await?.needs_refresh,
        3
    );
    while freshness::run_step(&db, &extractors, &config).await? {}
    assert_eq!(
        freshness::overview(&db.begin().await?).await?.needs_refresh,
        0
    );

    // Compare the SBOM pass with genuinely matching results from advisory extraction.
    let refreshed_evidence = evidence(&db).await?;
    for id in [early, late] {
        assert!(
            refreshed_evidence
                .iter()
                .any(|entry| entry["advisory_id"] == id.to_string())
        );
    }
    assert!(
        !refreshed_evidence
            .iter()
            .any(|entry| entry["sbom_id"] == no_matches.to_string())
    );
    let tx = db.begin().await?;
    tx.execute_unprepared("DELETE FROM correlation_evidence")
        .await?;
    for id in [early, late] {
        record_change(
            &tx,
            ChangeEntity::Advisory,
            Some(id),
            ChangeOperation::Added,
        )
        .await?;
    }
    tx.commit().await?;
    while extraction::run_step(&db, &extractors, &config).await? {}
    assert_eq!(refreshed_evidence, evidence(&db).await?);

    // A real pause/resume invalidates current SBOMs even without advisory changes.
    set_enabled(&db, false).await?;
    assert_eq!(set_enabled(&db, true).await?, 0);
    let revision = freshness::overview(&db.begin().await?).await?;
    assert_eq!(revision.needs_refresh, 3);
    assert_eq!(set_enabled(&db, true).await?, 0);
    assert_eq!(
        freshness::overview(&db.begin().await?).await?.revision,
        revision.revision
    );
    assert_eq!(
        extraction::lag(&db.begin().await?).await?,
        ExtractionLag::default()
    );
    Ok(())
}

async fn evidence(db: &ReadWrite) -> anyhow::Result<Vec<serde_json::Value>> {
    db.query_all_raw(sql(
        "SELECT to_jsonb(e) - 'id' - 'created_at' AS evidence FROM correlation_evidence e
         ORDER BY sbom_id, node_id, advisory_id, vulnerability_id, status, extractor",
        [],
    ))
    .await?
    .into_iter()
    .map(|row| Ok(row.try_get("", "evidence")?))
    .collect()
}

#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn resume_preserves_advisory_ingestion_open_at_the_handoff(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use trustify_test_context::document_bytes;

    let db = ReadWrite::new(ctx.db.clone());
    let config = WorkerConfig::default();
    let extractors = Extractors::default();
    set_enabled(&db, false).await?;
    ctx.ingest_document("correlation/osv/hyper-0.14.1.cdx.json")
        .await?;
    let tx = db.begin().await?;
    let document = document_bytes("osv/RUSTSEC-2021-0079.json").await?;
    ctx.ingestor
        .ingest(
            &document,
            "osv".parse()?,
            ("source", "test"),
            None,
            Default::default(),
            &tx,
        )
        .await?;

    assert_eq!(set_enabled(&db, true).await?, 0);
    while freshness::run_step(&db, &extractors, &config).await? {}
    assert!(evidence(&db).await?.is_empty());
    tx.commit().await?;
    assert_eq!(
        extraction::lag(&db.begin().await?)
            .await?
            .pending_advisories,
        1
    );
    assert!(extraction::run_step(&db, &extractors, &config).await?);
    assert!(!evidence(&db).await?.is_empty());
    assert_eq!(
        extraction::lag(&db.begin().await?).await?,
        ExtractionLag::default()
    );
    Ok(())
}
