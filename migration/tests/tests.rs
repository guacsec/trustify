#![recursion_limit = "256"]
use migration::{Migrator, MigratorTraitSelf, data::Options};
use test_context::test_context;
use test_log::test;
use trustify_test_context::TrustifyContext;

/// A migrator for testing other migrations, leaving out the backfill which would run on their way
/// back up.
fn without_backfill(ctx: &TrustifyContext) -> Migrator {
    Migrator::new(
        ctx.storage.clone(),
        Options {
            skip: vec!["m0002710_backfill_advisory_assertions".into()],
            ..Default::default()
        },
    )
}

/// The number of applied migrations from the named one on, to roll back to just before it (and
/// re-apply them), independent of migrations added later.
async fn since(
    migrator: &Migrator,
    db: &sea_orm::DatabaseConnection,
    name: &str,
) -> anyhow::Result<u32> {
    let names = migrator
        .get_applied_migrations(db)
        .await?
        .iter()
        .map(|migration| migration.name().to_string())
        .collect::<Vec<_>>();
    let position = names
        .iter()
        .position(|applied| applied == name)
        .ok_or_else(|| anyhow::anyhow!("migration {name} is not applied"))?;
    Ok(u32::try_from(names.len() - position)?)
}

/// The concurrent CPE index is valid, covers the ID, rolls back, and tolerates a manual index.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn cpe_vendor_product_version_index_migration(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;
    use trustify_common::db::sql;

    let index_definition = async || -> anyhow::Result<Option<String>> {
        Ok(ctx
            .db
            .query_one_raw(sql(
                "SELECT pg_get_indexdef(indexrelid) AS indexdef FROM pg_index \
                 WHERE indexrelid = to_regclass('public.cpe_vendor_product_version_idx') \
                 AND indisvalid AND indisready",
                [],
            ))
            .await?
            .map(|row| row.try_get::<String>("", "indexdef"))
            .transpose()?)
    };
    let definition = "CREATE INDEX cpe_vendor_product_version_idx ON public.cpe \
                      USING btree (vendor, product, version) INCLUDE (id)";
    assert_eq!(index_definition().await?.as_deref(), Some(definition));

    let migrator = without_backfill(ctx);
    let steps = since(
        &migrator,
        &ctx.db,
        "m0002730_cpe_vendor_product_version_index",
    )
    .await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(index_definition().await?, None);

    // An operator may already have installed the index to mitigate a slow query.
    ctx.db.execute_unprepared(definition).await?;
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(index_definition().await?.as_deref(), Some(definition));
    Ok(())
}

/// The covering index can be rolled back and a valid manual build is reused without rebuilding.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn purl_status_match_cover_index_migration(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;
    use trustify_common::db::sql;

    let index = async || -> anyhow::Result<Option<(String, i64)>> {
        let row = ctx
            .db
            .query_one_raw(sql(
                "SELECT pg_get_indexdef(indexrelid) AS definition, indexrelid::bigint AS oid \
                 FROM pg_index WHERE indexrelid = to_regclass('public.purl_status_match_cover_idx') \
                 AND indisvalid AND indisready",
                [],
            ))
            .await?;
        Ok(row
            .map(|row| {
                Ok::<_, sea_orm::DbErr>((row.try_get("", "definition")?, row.try_get("", "oid")?))
            })
            .transpose()?)
    };
    let definition = "CREATE INDEX purl_status_match_cover_idx ON public.purl_status USING btree \
                      (base_purl_id, advisory_id, status_id) INCLUDE (version_range_id, id)";
    assert_eq!(
        index().await?.as_ref().map(|(def, _)| def.as_str()),
        Some(definition)
    );

    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002791_purl_status_match_cover_index").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(index().await?, None);

    ctx.db.execute_unprepared(definition).await?;
    let manual = index().await?;
    assert!(manual.is_some());
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(index().await?, manual);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn advisory_evidence_lookup_migration(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;
    use trustify_common::db::sql;

    let indexes = async || -> anyhow::Result<Vec<String>> {
        let rows = ctx
            .db
            .query_all_raw(sql(
                "SELECT pg_get_indexdef(indexrelid) FROM pg_index
             WHERE indrelid = coalesce(to_regclass('correlation_evidence_row'), 'correlation_evidence'::regclass)
             AND indexrelid IN (to_regclass('idx_correlation_evidence_advisory'),
                                to_regclass('idx_correlation_evidence_advisory_sbom'))
             AND indisvalid AND indisready",
                [],
            ))
            .await?;
        Ok(rows
            .iter()
            .map(|row| row.try_get_by_index(0))
            .collect::<Result<_, _>>()?)
    };
    let pair = "CREATE INDEX idx_correlation_evidence_advisory_sbom ON public.correlation_evidence USING btree (advisory_id, sbom_id)";
    let original = "CREATE INDEX idx_correlation_evidence_advisory ON public.correlation_evidence USING btree (advisory_id)";
    assert_eq!(
        indexes().await?,
        [pair.replace(
            "correlation_evidence USING",
            "correlation_evidence_row USING"
        )]
    );

    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002970_advisory_evidence_lookup").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(indexes().await?, [original]);
    // A previous attempt can have finished the build before dropping the old index.
    ctx.db.execute_unprepared(pair).await?;
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(
        indexes().await?,
        [pair.replace(
            "correlation_evidence USING",
            "correlation_evidence_row USING"
        )]
    );
    Ok(())
}

/// Rollback expands the stored sets without losing old or incremental links.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn shared_evidence_context_sets_rollback(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;
    use trustify_common::db::sql;
    use uuid::Uuid;

    let sbom = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    let advisory = Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
    let set = Uuid::from_u128(1);
    let product = Uuid::from_u128(2);
    ctx.db
        .execute_raw(sql(
            "INSERT INTO assertion_context(id, name) VALUES ($1, 'product')",
            [product.into()],
        ))
        .await?;
    ctx.db
        .execute_raw(sql(
            "INSERT INTO correlation_evidence_context_set_link VALUES \
         ($1, $2, $3, 'node', 0, 'node', 'product', 0.9)",
            [sbom.into(), set.into(), product.into()],
        ))
        .await?;
    ctx.db.execute_raw(sql(
        "INSERT INTO correlation_evidence \
         (id, sbom_id, node_id, advisory_id, vulnerability_id, status, confidence, extractor, \
          confidence_factors_id, source_assertions, context_set_id) \
         VALUES (gen_random_uuid(), $1, 'a', $2, 'CVE-2023-33201', 'affected', 0.9, 'purl', \
                 correlation_detail_id('[]'), jsonb_build_array(jsonb_build_object('kind', 'purl', 'id', gen_random_uuid())), $3)",
        [sbom.into(), advisory.into(), set.into()],
    )).await?;
    ctx.db
        .execute_raw(sql(
            "INSERT INTO correlation_evidence_context \
         SELECT id, $2, 'node', 0, 'other node identifier', 'product', 0.8 \
         FROM correlation_evidence WHERE sbom_id = $1",
            [sbom.into(), product.into()],
        ))
        .await?;
    let read_links = async |table| -> anyhow::Result<Vec<String>> {
        let query = format!("SELECT to_jsonb(c)::text FROM {table} c ORDER BY 1");
        Ok(ctx
            .db
            .query_all_raw(sql(&query, []))
            .await?
            .iter()
            .map(|row| row.try_get_by_index::<String>(0))
            .collect::<Result<Vec<_>, _>>()?)
    };
    let expected = read_links("correlation_evidence_context_detail").await?;
    assert_eq!(expected.len(), 2);
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002810_share_evidence_context_sets").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(read_links("correlation_evidence_context").await?, expected);
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(
        read_links("correlation_evidence_context_detail").await?,
        expected
    );
    Ok(())
}

/// Queue installation leaves existing advisories to the extraction of the SBOMs, which sees all of
/// them, and reinstalls verdict work metadata.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn extraction_queue_migration_queues_no_existing_advisories(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;
    use trustify_common::db::sql;
    use uuid::Uuid;

    let sbom = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    ctx.ingest_document("csaf/cve-2023-33201.json").await?;
    ctx.db
        .execute_unprepared("DELETE FROM correlation_extraction_queue")
        .await?;
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002590_correlation_extraction_queue").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    migrator.up(&ctx.db, Some(steps)).await?;
    // Later, m0002620 leaves SBOMs to refresh jobs.
    let rows = ctx
        .db
        .query_all_raw(sql(
            "SELECT entity_id FROM correlation_extraction_queue",
            [],
        ))
        .await?;
    assert_eq!(rows.len(), 0);
    let state = ctx.db.query_one_raw(sql("SELECT generation IS NULL AND completed_at IS NULL AND completed_revision=0 AND completed_input_revision=0 AS uncomputed FROM correlation_verdict_state WHERE sbom_id=$1", vec![sbom.into()])).await?.unwrap();
    assert!(state.try_get::<bool>("", "uncomputed")?);
    Ok(())
}

/// SBOMs leave the ingestion queue for refresh jobs, and downgrading requeues unchecked ones.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn unified_refresh_migration_moves_sboms_to_refresh_jobs(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{ConnectionTrait, DbErr};
    use trustify_common::db::sql;
    use uuid::Uuid;

    let queued = async || -> anyhow::Result<Vec<(String, Uuid)>> {
        Ok(ctx
            .db
            .query_all_raw(sql(
                "SELECT entity_type, entity_id FROM correlation_extraction_queue ORDER BY entity_type",
                vec![],
            ))
            .await?
            .iter()
            .map(|row| Ok((row.try_get("", "entity_type")?, row.try_get("", "entity_id")?)))
            .collect::<Result<_, DbErr>>()?)
    };
    let sbom = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    let advisory = Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
    assert_eq!(queued().await?, vec![("advisory".to_string(), advisory)]);
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002620_correlation_unified_refresh").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(
        queued().await?,
        vec![
            ("advisory".to_string(), advisory),
            ("sbom".to_string(), sbom)
        ]
    );
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(queued().await?, vec![("advisory".to_string(), advisory)]);
    Ok(())
}

/// Freshness metadata can be recreated without removing documents or their evidence.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn freshness_migration_preserves_documents_and_resets_to_unknown(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{ConnectionTrait, EntityTrait};
    use trustify_common::db::sql;
    use trustify_entity::{advisory, sbom};
    use uuid::Uuid;

    let id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    ctx.ingest_document("csaf/cve-2023-33201.json").await?;
    // Seed evidence directly: this test exercises schema lifecycle, not extraction.
    ctx.db.execute_unprepared("INSERT INTO correlation_confidence_factors(id,value) VALUES (correlation_detail_id('[]'),'[]') ON CONFLICT (id) DO NOTHING; INSERT INTO correlation_evidence(id,sbom_id,node_id,advisory_id,vulnerability_id,status,confidence,extractor,created_at,confidence_factors_id,source_assertions) SELECT gen_random_uuid(),n.sbom_id,n.node_id,a.advisory_id,a.vulnerability_id,'affected',1,'purl',now(),correlation_detail_id('[]'),jsonb_build_array(jsonb_build_object('kind','purl','id',a.id)) FROM sbom_node n CROSS JOIN purl_status a LIMIT 1").await?;
    assert_eq!(evidence_count(&ctx.db).await?, 1);
    let documents = sbom::Entity::find().all(&ctx.db).await?;
    let advisories = advisory::Entity::find().all(&ctx.db).await?;
    ctx.db
        .execute_unprepared(
            "UPDATE correlation_extraction_state SET completed_revision=1,completed_at=now()",
        )
        .await?;
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002570_correlation_freshness").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(evidence_count(&ctx.db).await?, 1);
    assert_eq!(sbom::Entity::find().all(&ctx.db).await?, documents);
    assert_eq!(advisory::Entity::find().all(&ctx.db).await?, advisories);
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(evidence_count(&ctx.db).await?, 1);
    assert_eq!(sbom::Entity::find().all(&ctx.db).await?, documents);
    assert_eq!(advisory::Entity::find().all(&ctx.db).await?, advisories);
    let state = ctx.db.query_one_raw(sql("SELECT completed_revision=0 AND completed_at IS NULL AS unknown FROM correlation_extraction_state WHERE sbom_id=$1", vec![id.into()])).await?.unwrap();
    assert!(state.try_get::<bool>("", "unknown")?);
    let count = ctx.db.query_one_raw(sql("SELECT sum(documents)::bigint AS unknown FROM correlation_extraction_count WHERE revision=0", [])).await?.unwrap();
    assert_eq!(count.try_get::<i64>("", "unknown")?, 1);
    Ok(())
}

/// The number of evidence rows, read without the entity, whose columns may not exist yet.
async fn evidence_count(db: &sea_orm::DatabaseConnection) -> anyhow::Result<i64> {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    Ok(db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT count(*) AS count FROM correlation_evidence".to_string(),
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("no count"))?
        .try_get("", "count")?)
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(tokio::test)]
async fn test_migrations(ctx: TrustifyContext) -> Result<(), anyhow::Error> {
    let db = &ctx.db;
    let migrator = Migrator::new(ctx.storage.clone(), ());

    let migrations = migrator.get_applied_migrations(db).await?;
    // 'Migrator.up' was called in bootstrap function when using TrustifyContext.
    // At this point we already have migrations.
    assert!(!migrations.is_empty());

    trustify_db::Database(db).refresh(&migrator).await?;

    let rolled_back_and_reapplied_migrations = migrator.get_applied_migrations(db).await?;
    assert!(!rolled_back_and_reapplied_migrations.is_empty());

    Ok(())
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(tokio::test)]
async fn only_up_migration(_ctx: TrustifyContext) -> Result<(), anyhow::Error> {
    // The initialization of the database will already call the `up` function. So we
    // don't need any extra code here
    Ok(())
}

/// The new relationship is nullable for old data and exposed by the fundamental bridge view.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn qualified_purl_relationship_upgrade_and_downgrade(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, EntityTrait, Set};
    use trustify_entity::{correlation_evidence, purl_status, qualified_purl};
    use uuid::Uuid;

    let migrator = without_backfill(ctx);
    ctx.ingest_document("csaf/CVE-2024-34502.json").await?;
    let rows = purl_status::Entity::find().all(&ctx.db).await?;
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|row| row.qualified_purl_id.is_some()));
    assert!(!purl_status::find_effective().all(&ctx.db).await?.is_empty());
    let original_ids = rows
        .iter()
        .map(|r| r.id)
        .collect::<std::collections::BTreeSet<_>>();

    // Reject dangling references while leaving the original PURL data intact.
    let referenced = rows[0].qualified_purl_id.unwrap();
    assert!(
        qualified_purl::Entity::delete_by_id(referenced)
            .exec(&ctx.db)
            .await
            .is_err()
    );
    let sbom = ctx.ingest_document("spdx/simple.json").await?;
    for (identifier, provider, status) in [
        (
            "pkg:rpm/redhat/mediawiki",
            "A",
            correlation_evidence::AssertionStatus::Affected,
        ),
        (
            "pkg:rpm/redhat/mediawiki?arch=src",
            "A",
            correlation_evidence::AssertionStatus::Affected,
        ),
        (
            "pkg:rpm/redhat/mediawiki",
            "B",
            correlation_evidence::AssertionStatus::Affected,
        ),
        (
            "pkg:rpm/redhat/mediawiki",
            "A",
            correlation_evidence::AssertionStatus::NotAffected,
        ),
    ] {
        correlation_evidence::ActiveModel {
            id: Set(Uuid::new_v4()),
            sbom_id: Set(Uuid::parse_str(&sbom.id)?),
            node_id: Set("SPDXRef-Package".into()),
            advisory_id: Set(rows[0].advisory_id),
            vulnerability_id: Set(rows[0].vulnerability_id.clone()),
            status: Set(status),
            confidence: Set(1.0),
            extractor: Set("purl".into()),
            matched_value_id: Set(Some(
                trustify_entity::correlation_matched_value::store(
                    &ctx.db,
                    serde_json::json!({
                        "identifier": identifier,
                        "source_provider": {"identifiers": [format!("name:{provider}")]}
                    }),
                )
                .await?,
            )),
            created_at: Set(sea_orm::prelude::TimeDateTimeWithTimeZone::UNIX_EPOCH),
            context_set_id: Default::default(),
            confidence_factors_id: Set(trustify_entity::correlation_confidence_factors::store(
                &ctx.db,
                serde_json::json!([]),
            )
            .await?),
            source_assertions: Set(serde_json::json!([{"kind": "purl", "id": rows[0].id}])),
        }
        .insert(&ctx.db)
        .await?;
    }
    assert_eq!(
        correlation_evidence::Entity::find()
            .all(&ctx.db)
            .await?
            .len(),
        4
    );
    let evidence = correlation_evidence::Entity::find().all(&ctx.db).await?;
    // Roll back source columns and the bridge view, preserving distinct evidence rows.
    let migrations = since(&migrator, &ctx.db, "m0002530_purl_status_effective").await?;
    migrator.down(&ctx.db, Some(migrations)).await?;
    assert_eq!(evidence_count(&ctx.db).await?, 4);
    migrator.up(&ctx.db, Some(migrations)).await?;
    let restored = purl_status::Entity::find().all(&ctx.db).await?;
    assert_eq!(
        restored
            .iter()
            .map(|r| r.id)
            .collect::<std::collections::BTreeSet<_>>(),
        original_ids
    );
    assert!(restored.iter().all(|row| row.qualified_purl_id.is_none()));
    assert!(!purl_status::find_effective().all(&ctx.db).await?.is_empty());
    for row in evidence {
        assert_eq!(
            correlation_evidence::Entity::find_by_id(row.id)
                .one(&ctx.db)
                .await?,
            Some(row)
        );
    }
    Ok(())
}

/// Roll back the complete PR schema with populated assertions, then upgrade a database that
/// already contains advisories and SBOMs. Both unspecified schemes can scope product identifiers.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn correlation_migrations_upgrade_and_downgrade(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ConnectionTrait, EntityTrait, PaginatorTrait, QuerySelect};
    use trustify_entity::{advisory, advisory_vulnerability_product_identifier, sbom};

    ctx.ingest_document("spdx/simple.json").await?;
    ctx.ingest_document("csaf/rhsa-2024_3666.json").await?;
    ctx.ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json")
        .await?;
    assert!(
        advisory_vulnerability_product_identifier::Entity::find()
            .count(&ctx.db)
            .await?
            > 0
    );
    ctx.db
        .execute_unprepared(
            r#"
INSERT INTO version_range (id, version_scheme_id) VALUES
    ('00000000-0000-0000-0000-000000000001', 'vls'),
    ('00000000-0000-0000-0000-000000000002', 'custom');
INSERT INTO advisory_vulnerability_product_identifier
    (id, advisory_id, vulnerability_id, status, identifier_type, value, version_range_id)
SELECT gen_random_uuid(), a.advisory_id, a.vulnerability_id, a.status, a.identifier_type,
    a.value, vr.id
FROM (SELECT * FROM advisory_vulnerability_product_identifier LIMIT 1) a
CROSS JOIN version_range vr
WHERE vr.id IN ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002');
"#,
        )
        .await?;
    let advisories = advisory::Entity::find().count(&ctx.db).await?;
    let sboms = sbom::Entity::find().count(&ctx.db).await?;
    let migrator = without_backfill(ctx);
    let migrations = since(&migrator, &ctx.db, "m0002410_create_correlation_evidence").await?;
    migrator.down(&ctx.db, Some(migrations)).await?;
    assert_eq!(
        advisory::Entity::find()
            .select_only()
            .column(advisory::Column::Id)
            .count(&ctx.db)
            .await?,
        advisories
    );
    assert_eq!(sbom::Entity::find().count(&ctx.db).await?, sboms);
    migrator.up(&ctx.db, Some(migrations)).await?;
    assert_eq!(advisory::Entity::find().count(&ctx.db).await?, advisories);
    assert_eq!(sbom::Entity::find().count(&ctx.db).await?, sboms);
    assert_eq!(evidence_count(&ctx.db).await?, 0);
    Ok(())
}

/// Upgrading preserves old associations and evidence; source applicability is populated only
/// by fresh ingestion/extraction. Downgrading removes only the added links.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn remediation_assertions_upgrade_and_downgrade(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, EntityTrait, Set};
    use trustify_entity::{
        advisory_vulnerability_product_identifier, correlation_evidence,
        correlation_evidence::{AssertionStatus, SourceAssertionRef},
        remediation_cpe_assertion, remediation_product_status, remediation_purl_status,
    };
    use uuid::Uuid;

    ctx.ingest_document("csaf/rhsa-2024_3666.json").await?;
    let advisory = ctx
        .ingest_document("scenarios/S20_cpe_range_wago/vex/vde-2025-081.json")
        .await?;
    let sbom = ctx.ingest_document("spdx/simple.json").await?;
    let links = remediation_cpe_assertion::Entity::find()
        .all(&ctx.db)
        .await?;
    assert!(!links.is_empty());
    let evidence = correlation_evidence::ActiveModel {
        id: Set(Uuid::new_v4()),
        sbom_id: Set(Uuid::parse_str(&sbom.id)?),
        node_id: Set("SPDXRef-Package".into()),
        advisory_id: Set(Uuid::parse_str(&advisory.id)?),
        vulnerability_id: Set("CVE-2099-2738".into()),
        status: Set(AssertionStatus::Affected),
        confidence: Set(0.8),
        extractor: Set("cpe".into()),
        matched_value_id: Set(None),
        created_at: Set(sea_orm::prelude::TimeDateTimeWithTimeZone::UNIX_EPOCH),
        context_set_id: Default::default(),
        confidence_factors_id: Set(trustify_entity::correlation_confidence_factors::store(
            &ctx.db,
            serde_json::json!([]),
        )
        .await?),
        source_assertions: Set(serde_json::to_value([SourceAssertionRef::Cpe(
            links[0].assertion_id,
        )])?),
    }
    .insert(&ctx.db)
    .await?;

    // The same identifier/status/context retains distinct version ranges across rollback.
    ctx.ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json")
        .await?;
    let identifiers = advisory_vulnerability_product_identifier::Entity::find()
        .all(&ctx.db)
        .await?;
    let source = identifiers
        .iter()
        .find(|row| row.version_range_id.is_some())
        .unwrap();
    let mut duplicate: advisory_vulnerability_product_identifier::ActiveModel =
        source.clone().into();
    duplicate.id = Set(Uuid::new_v4());
    duplicate.version_range_id = Set(None);
    duplicate.insert(&ctx.db).await?;

    let legacy_purls = remediation_purl_status::Entity::find().all(&ctx.db).await?;
    let legacy_products = remediation_product_status::Entity::find()
        .all(&ctx.db)
        .await?;
    assert!(!legacy_purls.is_empty());
    assert!(!legacy_products.is_empty());
    let migrator = without_backfill(ctx);
    let migrations = since(&migrator, &ctx.db, "m0002580_remediation_assertions").await?;
    migrator.down(&ctx.db, Some(migrations)).await?;
    assert_eq!(evidence_count(&ctx.db).await?, 1);
    assert_eq!(
        remediation_purl_status::Entity::find()
            .all(&ctx.db)
            .await?
            .len(),
        legacy_purls.len()
    );
    assert_eq!(
        remediation_product_status::Entity::find()
            .all(&ctx.db)
            .await?
            .len(),
        legacy_products.len()
    );
    assert_eq!(
        advisory_vulnerability_product_identifier::Entity::find()
            .all(&ctx.db)
            .await?
            .len(),
        identifiers.len() + 1
    );
    migrator.up(&ctx.db, Some(migrations)).await?;
    assert!(
        remediation_cpe_assertion::Entity::find()
            .all(&ctx.db)
            .await?
            .is_empty()
    );
    assert_eq!(
        correlation_evidence::Entity::find_by_id(evidence.id)
            .one(&ctx.db)
            .await?
            .unwrap(),
        evidence
    );
    Ok(())
}

use trustify_entity::crypto_remediation;

const CRYPTO_REMEDIATION_MIGRATION: &str = "m0002740_preload_nist_crypto_remediation";

/// All remediation rows, including metadata, in a deterministic order.
async fn crypto_remediation_rows(
    ctx: &TrustifyContext,
) -> anyhow::Result<Vec<crypto_remediation::Model>> {
    use sea_orm::{EntityTrait, QueryOrder};

    Ok(crypto_remediation::Entity::find()
        .order_by_asc(crypto_remediation::Column::AlgorithmName)
        .order_by_asc(crypto_remediation::Column::AlgorithmPrimitive)
        .all(&ctx.db)
        .await?)
}

/// Compare all five source fields, including nulls, and check generated UUIDv7 IDs.
async fn assert_crypto_remediation_source(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use serde_json::{Value, json};

    let mut expected: Vec<Value> = serde_json::from_str(include_str!(
        "../src/m0002740_preload_nist_crypto_remediation/NIST-Only-PQC-Remediation-2026-11.display.json"
    ))?;
    let mut actual = crypto_remediation_rows(ctx)
        .await?
        .into_iter()
        .map(|row| {
            assert_eq!(row.id.get_version_num(), 7);
            json!({
                "algorithm_name": row.algorithm_name,
                "algorithm_primitive": row.algorithm_primitive,
                "replacement_name": row.replacement_name,
                "replacement_standard": row.replacement_standard,
                "replacement_primitive": row.replacement_primitive,
            })
        })
        .collect::<Vec<_>>();
    expected.sort_by_cached_key(Value::to_string);
    actual.sort_by_cached_key(Value::to_string);
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 32);
    Ok(())
}

/// Insert arbitrary operator-managed mappings directly, without an application upload API.
async fn insert_crypto_remediations(
    ctx: &TrustifyContext,
    keys: &[(&str, Option<&str>)],
) -> anyhow::Result<Vec<crypto_remediation::Model>> {
    use sea_orm::{ActiveModelTrait, Set, prelude::TimeDateTimeWithTimeZone};
    use uuid::Uuid;

    let mut rows = Vec::new();
    for (name, primitive) in keys {
        rows.push(
            crypto_remediation::ActiveModel {
                id: Set(Uuid::now_v7()),
                algorithm_name: Set((*name).into()),
                algorithm_primitive: Set(primitive.map(str::to_owned)),
                replacement_name: Set("operator recommendation".into()),
                replacement_standard: Set(Some("operator standard".into())),
                replacement_primitive: Set(None),
                updated_at: Set(TimeDateTimeWithTimeZone::UNIX_EPOCH),
            }
            .insert(&ctx.db)
            .await?,
        );
    }
    Ok(rows)
}

/// Fresh database migration seeds exactly the bundled 32 mappings with UUIDv7 IDs.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
async fn crypto_remediation_preload_fresh(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given a fresh database, already migrated by the test context.
    // When its persisted reference rows are read, no runtime population is needed.
    // Then all five fields, including nulls and advisory text, match the sole source.
    assert_crypto_remediation_source(ctx).await
}

/// Empty-table seeding is reversible, and migration history prevents reseeding.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
async fn crypto_remediation_preload_up_down_up(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given an empty reference table immediately before the seed migration.
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, CRYPTO_REMEDIATION_MIGRATION).await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert!(crypto_remediation_rows(ctx).await?.is_empty());

    // When the seed runs, normal migration history prevents a second application.
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_crypto_remediation_source(ctx).await?;
    let seeded = crypto_remediation_rows(ctx).await?;
    migrator.up(&ctx.db, None).await?;
    assert_eq!(crypto_remediation_rows(ctx).await?, seeded);

    // Then rollback removes the unchanged seed and allows it to be applied again.
    migrator.down(&ctx.db, Some(steps)).await?;
    assert!(crypto_remediation_rows(ctx).await?.is_empty());
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_crypto_remediation_source(ctx).await
}

/// The initial seed replaces earlier development mappings, including overlapping natural keys.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::foreign(vec![("foreign-only", None)])]
#[case::shared(vec![("rsa", None), ("RSA-2048", Some("KEM"))])]
#[test_log::test(tokio::test)]
async fn crypto_remediation_preload_replaces_development_data(
    ctx: &TrustifyContext,
    #[case] keys: Vec<(&str, Option<&str>)>,
) -> anyhow::Result<()> {
    // Given development mappings, whether foreign or sharing bundled natural keys.
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, CRYPTO_REMEDIATION_MIGRATION).await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    insert_crypto_remediations(ctx, &keys).await?;

    // When normal migration Up initializes the reference data.
    migrator.up(&ctx.db, Some(steps)).await?;

    // Then only the exact bundled mappings remain, with no stale development rows.
    assert_crypto_remediation_source(ctx).await
}

/// A failed seed restores development mappings, and migration history permits a retry.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
async fn crypto_remediation_preload_failure_is_atomic(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;

    // Given development data and a constraint that rejects the bundled mappings.
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, CRYPTO_REMEDIATION_MIGRATION).await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    insert_crypto_remediations(ctx, &[("foreign-only", None)]).await?;
    let original = crypto_remediation_rows(ctx).await?;
    ctx.db
        .execute_unprepared(
            "ALTER TABLE crypto_remediation \
             ADD CONSTRAINT crypto_remediation_seed_rejected \
             CHECK (algorithm_name = 'foreign-only')",
        )
        .await?;

    // When insertion fails after the table has been cleared.
    let error = migrator.up(&ctx.db, Some(steps)).await.unwrap_err();

    // Then the transaction restores every original row, including IDs and timestamps.
    assert!(
        error
            .to_string()
            .contains("crypto_remediation_seed_rejected")
    );
    assert_eq!(crypto_remediation_rows(ctx).await?, original);

    // When the constraint is removed, the same migration can be retried successfully.
    ctx.db
        .execute_unprepared(
            "ALTER TABLE crypto_remediation DROP CONSTRAINT crypto_remediation_seed_rejected",
        )
        .await?;
    migrator.up(&ctx.db, Some(steps)).await?;
    assert_crypto_remediation_source(ctx).await
}

/// Rollback compares all five source fields, preserving customized and foreign rows verbatim.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::algorithm_name(crypto_remediation::Column::AlgorithmName)]
#[case::algorithm_primitive(crypto_remediation::Column::AlgorithmPrimitive)]
#[case::replacement_name(crypto_remediation::Column::ReplacementName)]
#[case::replacement_standard(crypto_remediation::Column::ReplacementStandard)]
#[case::replacement_primitive(crypto_remediation::Column::ReplacementPrimitive)]
#[test_log::test(tokio::test)]
async fn crypto_remediation_preload_rollback_preserves_customizations(
    ctx: &TrustifyContext,
    #[case] column: crypto_remediation::Column,
) -> anyhow::Result<()> {
    use sea_orm::ActiveModelTrait;

    // Given a seeded row with null source fields, customized in exactly one of the five fields.
    let mut customized: crypto_remediation::ActiveModel = crypto_remediation_rows(ctx)
        .await?
        .into_iter()
        .find(|row| row.algorithm_name == "rsa")
        .unwrap()
        .into();
    customized.set(column, "operator customization".into());
    let customized = customized.update(&ctx.db).await?;
    let foreign = insert_crypto_remediations(ctx, &[("foreign-only", None)]).await?;
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, CRYPTO_REMEDIATION_MIGRATION).await?;

    // When the seed migration is rolled back.
    migrator.down(&ctx.db, Some(steps)).await?;

    // Then only unchanged bundled rows are deleted, including those with matching nulls.
    let remaining = crypto_remediation_rows(ctx).await?;
    assert_eq!(remaining.len(), 2);
    assert!(remaining.contains(&customized));
    assert!(remaining.contains(&foreign[0]));
    Ok(())
}

/// The normal seed is not a separately runnable data migration and ignores data skip controls.
#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
async fn crypto_remediation_preload_is_normal(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use migration::data::MigratorWithData;

    // Given an empty reference table and data migrations disabled.
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, CRYPTO_REMEDIATION_MIGRATION).await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert!(crypto_remediation_rows(ctx).await?.is_empty());
    let skipping = Migrator::new(
        ctx.storage.clone(),
        Options {
            skip_all: true,
            ..Default::default()
        },
    );

    // When normal database migrations run.
    skipping.up(&ctx.db, Some(steps)).await?;

    // Then the seed still installs the bundled mappings and is absent from the data runner.
    assert_crypto_remediation_source(ctx).await?;
    assert!(
        !Migrator::data_migrations()
            .iter()
            .any(|migration| migration.name() == CRYPTO_REMEDIATION_MIGRATION)
    );
    Ok(())
}

/// The details of evidence move to their own tables, stored once, and back, without changing the
/// evidence as read.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn evidence_details_are_stored_once(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, ConnectionTrait, DbBackend, FromQueryResult, Set, Statement};
    use serde_json::json;
    use trustify_entity::{
        correlation_confidence_factors, correlation_evidence, correlation_matched_value,
    };
    use uuid::Uuid;

    #[derive(Debug, PartialEq, FromQueryResult)]
    struct Row {
        node_id: String,
        matched_value: Option<serde_json::Value>,
        confidence_factors: serde_json::Value,
    }
    async fn rows(db: &sea_orm::DatabaseConnection, from: &str) -> anyhow::Result<Vec<Row>> {
        Ok(Row::find_by_statement(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "SELECT node_id, matched_value, confidence_factors FROM {from} ORDER BY node_id"
            ),
        ))
        .all(db)
        .await?)
    }
    async fn count(db: &sea_orm::DatabaseConnection, table: &str) -> anyhow::Result<i64> {
        let row = db
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                format!("SELECT count(*) AS count FROM {table}"),
            ))
            .await?
            .ok_or_else(|| anyhow::anyhow!("no count"))?;
        Ok(row.try_get("", "count")?)
    }

    let sbom_id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    let advisory_id = Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
    let matched_value = json!({"identifier": "pkg:rpm/redhat/openssl", "origin": "stated"});
    let factors = json!([{"factor": 0.9, "reason": {"kind": "purl"}}]);
    for (node, matched_value) in [
        ("a", Some(matched_value.clone())),
        ("b", Some(matched_value.clone())),
        ("c", None),
    ] {
        let matched_value_id = match matched_value {
            Some(value) => Some(correlation_matched_value::store(&*ctx.db, value).await?),
            None => None,
        };
        correlation_evidence::ActiveModel {
            id: Set(Uuid::new_v4()),
            sbom_id: Set(sbom_id),
            node_id: Set(node.into()),
            advisory_id: Set(advisory_id),
            vulnerability_id: Set("CVE-2023-33201".into()),
            status: Set(correlation_evidence::AssertionStatus::Affected),
            confidence: Set(0.9),
            extractor: Set("purl".into()),
            matched_value_id: Set(matched_value_id),
            context_set_id: Default::default(),
            confidence_factors_id: Set(correlation_confidence_factors::store(
                &*ctx.db,
                factors.clone(),
            )
            .await?),
            source_assertions: Set(json!([{"kind": "purl", "id": Uuid::new_v4()}])),
            created_at: Set(sea_orm::prelude::TimeDateTimeWithTimeZone::UNIX_EPOCH),
        }
        .insert(&*ctx.db)
        .await?;
    }
    let expected = vec![
        Row {
            node_id: "a".into(),
            matched_value: Some(matched_value.clone()),
            confidence_factors: factors.clone(),
        },
        Row {
            node_id: "b".into(),
            matched_value: Some(matched_value.clone()),
            confidence_factors: factors.clone(),
        },
        Row {
            node_id: "c".into(),
            matched_value: None,
            confidence_factors: factors.clone(),
        },
    ];
    assert_eq!(
        rows(&ctx.db, "correlation_evidence_detail").await?,
        expected
    );

    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002760_correlation_evidence_details").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    assert_eq!(rows(&ctx.db, "correlation_evidence").await?, expected);

    migrator.up(&ctx.db, Some(steps)).await?;
    assert_eq!(
        rows(&ctx.db, "correlation_evidence_detail").await?,
        expected
    );
    assert_eq!(count(&ctx.db, "correlation_matched_value").await?, 1);
    assert_eq!(count(&ctx.db, "correlation_confidence_factors").await?, 1);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn correlation_node_round_trip(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;
    use trustify_common::db::sql;
    use uuid::Uuid;

    let sbom = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    let advisory = Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002980_correlation_node").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    ctx.db.execute_raw(sql(
        "INSERT INTO correlation_evidence
         (id,sbom_id,node_id,advisory_id,vulnerability_id,status,confidence,extractor,confidence_factors_id,source_assertions)
         SELECT gen_random_uuid(), $1, 'node/日本語', $2, 'CVE-' || i, 'affected', 1, 'purl',
                correlation_detail_id('[]'), jsonb_build_array(jsonb_build_object('kind','purl','id',gen_random_uuid()))
         FROM generate_series(1,2) i",
        [sbom.into(), advisory.into()],
    )).await?;
    ctx.db.execute_raw(sql(
        "INSERT INTO correlation_verdict(sbom_id,node_id,vulnerability_id,status,snapshot,remediation_count)
         VALUES ($1,'node/日本語','CVE-1','affected','{}',0), ($1,'obsolete','CVE-3','fixed','{}',0)",
        [sbom.into()],
    )).await?;
    let snapshot = async || -> anyhow::Result<String> {
        Ok(ctx.db.query_one_raw(sql(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM correlation_evidence e WHERE sbom_id=$1),
                (SELECT jsonb_agg(to_jsonb(v) ORDER BY vulnerability_id) FROM correlation_verdict v WHERE sbom_id=$1)
             )::text",
            [sbom.into()],
        )).await?.unwrap().try_get_by_index(0)?)
    };
    let expected = snapshot().await?;
    // Exercise only the node migration. m0003010 intentionally invalidates verdicts.
    for _ in 0..2 {
        migrator.up(&ctx.db, Some(1)).await?;
        assert_eq!(snapshot().await?, expected);
        let rows = ctx
            .db
            .query_all_raw(sql(
                "SELECT id FROM correlation_node WHERE sbom_id=$1",
                [sbom.into()],
            ))
            .await?;
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.try_get_by_index::<Uuid>(0)?.get_version_num(), 7);
        }
        let count: i64 = ctx.db.query_one_raw(sql(
            "SELECT count(*) FROM correlation_verdict_dirty_group g
             JOIN correlation_evidence_row e USING(sbom_id,node_id,vulnerability_id) WHERE sbom_id=$1",
            [sbom.into()],
        )).await?.unwrap().try_get_by_index(0)?;
        assert_eq!(count, 2);
        migrator.down(&ctx.db, Some(1)).await?;
        assert_eq!(snapshot().await?, expected);
    }
    migrator.up(&ctx.db, Some(steps)).await?;
    // The full upgrade must preserve the evidence and discard both JSONB verdicts.
    let mut invalidated: serde_json::Value = serde_json::from_str(&expected)?;
    invalidated[1] = serde_json::Value::Null;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&snapshot().await?)?,
        invalidated
    );
    ctx.db
        .execute_raw(sql("DELETE FROM sbom WHERE sbom_id=$1", [sbom.into()]))
        .await?;
    assert!(
        ctx.db
            .query_one_raw(sql(
                "SELECT id FROM correlation_node WHERE sbom_id=$1",
                [sbom.into()]
            ))
            .await?
            .is_none()
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn purl_status_lookup_backfill_and_sync(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ConnectionTrait, TransactionTrait};
    use trustify_common::db::sql;

    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0002990_purl_status_lookup").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    ctx.ingest_document("scenarios/S5_positive_baseline_openssl_el8/vex/CVE-2023-0215.json.xz")
        .await?;
    migrator.up(&ctx.db, Some(steps)).await?;

    let check = async |db: &sea_orm::DatabaseTransaction| -> anyhow::Result<i64> {
        let row = db
            .query_one_raw(sql(
                "WITH expected AS (
                SELECT id, advisory_id, base_purl_id, qualified_purl_id, assertion_context_id,
                       is_default, vulnerability_id, source_provider FROM purl_status
             )
             SELECT count(*) AS total,
                    count(*) FILTER (WHERE e IS DISTINCT FROM l) AS mismatches
             FROM expected e FULL JOIN purl_status_lookup l USING (id)",
                [],
            ))
            .await?
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "mismatches")?, 0);
        Ok(row.try_get("", "total")?)
    };
    let tx = ctx.db.begin().await?;
    let count = check(&tx).await?;
    assert!(count > 0);
    tx.execute_unprepared(
        "DELETE FROM remediation_purl_status;
         UPDATE purl_status SET id = gen_random_uuid(), qualified_purl_id = NULL,
         is_default = NOT is_default, source_provider = '{\"name\":\"test\"}'::jsonb",
    )
    .await?;
    assert_eq!(check(&tx).await?, count);
    tx.execute_unprepared("DELETE FROM purl_status").await?;
    assert_eq!(check(&tx).await?, 0);
    tx.rollback().await?;

    let tx = ctx.db.begin().await?;
    assert_eq!(check(&tx).await?, count);
    tx.execute_unprepared("TRUNCATE purl_status CASCADE")
        .await?;
    assert_eq!(check(&tx).await?, 0);
    tx.rollback().await?;
    Ok(())
}

/// Only advisories whose deprecation changes are queued. The deprecation is updated for all
/// revisions of a document, whether it changes or not.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn deprecation_changes_are_queued(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::ConnectionTrait;

    let migrator = without_backfill(ctx);
    let steps = since(&migrator, &ctx.db, "m0003000_requeue_deprecated_advisories").await?;
    migrator.down(&ctx.db, Some(steps)).await?;
    ctx.ingest_document("csaf/cve-2023-33201.json").await?;
    migrator.up(&ctx.db, Some(steps)).await?;

    let queued = async |statement: &str| -> anyhow::Result<i64> {
        ctx.db
            .execute_unprepared("DELETE FROM correlation_extraction_queue")
            .await?;
        ctx.db.execute_unprepared(statement).await?;
        Ok(ctx
            .db
            .query_one_raw(trustify_common::db::sql(
                "SELECT count(*) FROM correlation_extraction_queue q \
                 JOIN advisory a ON a.id = q.entity_id WHERE q.entity_type = 'advisory'",
                [],
            ))
            .await?
            .unwrap()
            .try_get_by_index(0)?)
    };
    assert_eq!(queued("UPDATE advisory SET deprecated = true").await?, 1);
    assert_eq!(queued("UPDATE advisory SET deprecated = true").await?, 0);
    assert_eq!(queued("UPDATE advisory SET title = 'changed'").await?, 0);
    assert_eq!(queued("SELECT update_deprecated_advisory()").await?, 1);
    Ok(())
}
