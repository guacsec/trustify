use super::*;
use crate::{advisory::model::AdvisoryHead, source_document::model::SourceDocument};
use rstest::rstest;
use sea_orm::{ColumnTrait, QueryFilter, TransactionTrait};
use std::{collections::HashMap, str::FromStr};
use test_context::test_context;
use test_log::test;
use time::OffsetDateTime;
use trustify_common::{
    db::{pagination_cache::PaginationCache, query::q},
    hashing::Digests,
    model::Paginated,
    purl::Purl,
};
use trustify_entity::{
    advisory_vulnerability_score::{ScoreType, Severity},
    labels::Labels,
    version_scheme::VersionScheme,
};
use trustify_module_ingestor::graph::{
    Outcome,
    advisory::{
        AdvisoryContext, AdvisoryInformation,
        advisory_vulnerability::AdvisoryVulnerabilityContext,
        version::{VersionInfo, VersionSpec},
    },
    cvss::{ScoreCreator, ScoreInformation},
    error::Error as GraphError,
};
use trustify_test_context::TrustifyContext;

pub async fn ingest_sample_advisory<'a>(
    ctx: &'a TrustifyContext,
    id: &'a str,
    title: &'a str,
) -> Result<AdvisoryContext<'a>, GraphError> {
    ctx.graph
        .ingest_advisory(
            title,
            ("source", "http://redhat.com/"),
            &Digests::digest(title),
            AdvisoryInformation {
                id: id.to_string(),
                title: Some(title.to_string()),
                version: None,
                issuer: None,
                published: Some(OffsetDateTime::now_utc()),
                modified: None,
                withdrawn: None,
                publisher_namespace: None,
            },
            &ctx.db,
        )
        .await
        .map(Outcome::into_inner)
}

pub async fn ingest_and_link_advisory(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let advisory = ingest_sample_advisory(ctx, "RHSA-1", "RHSA-1").await?;

    let advisory_vuln = advisory
        .link_to_vulnerability("CVE-123", None, &ctx.db)
        .await?;

    let mut creator = ScoreCreator::new(advisory_vuln.advisory.advisory.id);
    creator.add(ScoreInformation {
        vulnerability_id: "CVE-123".to_string(),
        r#type: ScoreType::V3_0,
        vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H".to_string(),
        score: 9.1,
        severity: Severity::Critical,
    });
    creator.create(&ctx.db).await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn all_advisories(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ingest_and_link_advisory(ctx).await?;

    ingest_sample_advisory(ctx, "RHSA-2", "RHSA-2").await?;

    let fetch = AdvisoryService::new(PaginationCache::for_test());
    let fetched = fetch
        .fetch_advisories(
            q(""),
            Paginated {
                total: true,
                ..Default::default()
            },
            Default::default(),
            &ctx.db,
        )
        .await?;

    assert_eq!(fetched.total, Some(2));
    Ok(())
}

#[rstest]
#[case(Deprecation::Ignore)]
#[case(Deprecation::Consider)]
#[test_log::test]
fn pagination_before_joins_sql(#[case] deprecation: Deprecation) {
    let query = advisory::Entity::find()
        .with_deprecation(deprecation)
        .join(
            JoinType::InnerJoin,
            advisory::Relation::SourceDocument.def(),
        )
        .join(JoinType::LeftJoin, advisory::Relation::Issuer.def());
    let sql = paginate_advisories(
        query,
        Paginated {
            offset: 100,
            limit: 1,
            total: false,
        },
        deprecation,
    )
    .build(DatabaseBackend::Postgres)
    .to_string();

    let (page, outer) = sql.split_once(") SELECT").unwrap();
    assert!(page.starts_with(r#"WITH "page" AS (SELECT "advisory"."id" FROM "advisory""#));
    assert!(page.ends_with("LIMIT 1 OFFSET 100"));
    assert!(!page.contains("JOIN"));
    assert_eq!(
        page.contains("deprecated"),
        deprecation == Deprecation::Ignore
    );
    assert!(outer.contains(r#"INNER JOIN "source_document""#));
    assert!(outer.contains(r#"LEFT JOIN "organization""#));
    assert!(outer.contains(r#"INNER JOIN "page" ON "advisory"."id" = "page"."id""#));
    assert!(!outer.contains("LIMIT"));
    assert!(!outer.contains("OFFSET"));
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn paginated_advisories(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ingest_and_link_advisory(ctx).await?;
    ingest_sample_advisory(ctx, "RHSA-2", "RHSA-2").await?;
    let deprecated = ingest_sample_advisory(ctx, "RHSA-3", "RHSA-3").await?;
    advisory::Entity::update_many()
        .col_expr(advisory::Column::Deprecated, Expr::value(true))
        .filter(advisory::Column::Id.eq(deprecated.advisory.id))
        .exec(&ctx.db)
        .await?;

    let service = AdvisoryService::new(PaginationCache::for_test());
    for deprecation in [Deprecation::Ignore, Deprecation::Consider] {
        let expected_total: u64 = if deprecation == Deprecation::Ignore {
            2
        } else {
            3
        };
        let reference = service
            .fetch_advisories(
                q("").sort("id:asc"),
                Paginated::default(),
                deprecation,
                &ctx.db,
            )
            .await?;

        for total in [false, true] {
            for (offset, limit) in [(0, 0), (0, 3), (1, 1), (2, 1), (3, 1), (100, 1)] {
                let fetched = service
                    .fetch_advisories(
                        q(""),
                        Paginated {
                            offset,
                            limit,
                            total,
                        },
                        deprecation,
                        &ctx.db,
                    )
                    .await?;
                assert_eq!(fetched.total, total.then_some(expected_total));
                assert_eq!(
                    fetched.items.len() as u64,
                    Ord::min(limit, expected_total.saturating_sub(offset)),
                );
                for item in fetched.items {
                    let expected = reference
                        .items
                        .iter()
                        .find(|r| r.head.uuid == item.head.uuid)
                        .unwrap();
                    assert_eq!(serde_json::to_value(item)?, serde_json::to_value(expected)?);
                }
            }
        }
    }
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn single_advisory(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let digests = Digests::digest("RHSA-1");

    let advisory = ingest_sample_advisory(ctx, "RHSA-1", "RHSA-1").await?;

    let advisory_vuln: AdvisoryVulnerabilityContext<'_> = advisory
        .link_to_vulnerability("CVE-123", None, &ctx.db)
        .await?;
    let mut creator = ScoreCreator::new(advisory_vuln.advisory.advisory.id);
    creator.add(ScoreInformation {
        vulnerability_id: "CVE-123".to_string(),
        r#type: ScoreType::V3_0,
        vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H".to_string(),
        score: 9.1,
        severity: Severity::Critical,
    });
    creator.create(&ctx.db).await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    ingest_sample_advisory(ctx, "RHSA-2", "RHSA-2").await?;

    let fetch = AdvisoryService::new(PaginationCache::for_test());
    let jenny256 = Id::sha256(&digests.sha256);
    let jenny384 = Id::sha384(&digests.sha384);
    let jenny512 = Id::sha512(&digests.sha512);
    let fetched = fetch.fetch_advisory(jenny256.clone(), &ctx.db).await?;
    let id = Id::Uuid(fetched.as_ref().unwrap().head.uuid);

    assert!(matches!(
            fetched,
            Some(AdvisoryDetails {
                head: AdvisoryHead { .. },
            source_document: SourceDocument {
                sha256,
                sha384,
                sha512,
                ..
            },
                ..
            })
        if sha256 == jenny256.to_string() && sha384 == jenny384.to_string() && sha512 == jenny512.to_string()));

    let fetched = fetch.fetch_advisory(id, &ctx.db).await?;
    assert!(matches!(
            fetched,
            Some(AdvisoryDetails {
                head: AdvisoryHead { .. },
                source_document: SourceDocument {
                    sha256,
                    sha384,
                    sha512,
                    ..
                },
                ..
            })
        if sha256 == jenny256.to_string() && sha384 == jenny384.to_string() && sha512 == jenny512.to_string()));

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn delete_advisory(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let digests = Digests::digest("RHSA-1");

    let advisory = ingest_sample_advisory(ctx, "RHSA-1", "RHSA-1").await?;

    let advisory_vuln = advisory
        .link_to_vulnerability("CVE-123", None, &ctx.db)
        .await?;
    let mut creator = ScoreCreator::new(advisory_vuln.advisory.advisory.id);
    creator.add(ScoreInformation {
        vulnerability_id: "CVE-123".to_string(),
        r#type: ScoreType::V3_0,
        vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H".to_string(),
        score: 9.1,
        severity: Severity::Critical,
    });
    creator.create(&ctx.db).await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    let fetch = AdvisoryService::new(PaginationCache::for_test());
    let jenny256 = Id::sha256(&digests.sha256);
    let fetched = fetch.fetch_advisory(jenny256.clone(), &ctx.db).await?;

    let fetched = fetched.expect("Advisory not found");

    assert!(fetch.delete_advisory(fetched.head.uuid, &ctx.db).await?);
    assert!(!fetch.delete_advisory(fetched.head.uuid, &ctx.db).await?);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn set_advisory_label(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let digests = Digests::digest("RHSA-1");

    let advisory = ingest_sample_advisory(ctx, "RHSA-1", "RHSA-1").await?;

    let advisory_vuln = advisory
        .link_to_vulnerability("CVE-123", None, &ctx.db)
        .await?;
    let mut creator = ScoreCreator::new(advisory_vuln.advisory.advisory.id);
    creator.add(ScoreInformation {
        vulnerability_id: "CVE-123".to_string(),
        r#type: ScoreType::V3_0,
        vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H".to_string(),
        score: 9.1,
        severity: Severity::Critical,
    });
    creator.create(&ctx.db).await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    let advisory_service = AdvisoryService::new(PaginationCache::for_test());
    let jenny256 = Id::sha256(&digests.sha256);

    let fetched = advisory_service
        .fetch_advisory(jenny256.clone(), &ctx.db)
        .await?;
    let id = Id::Uuid(fetched.as_ref().unwrap().head.uuid);

    let mut map = HashMap::new();
    map.insert("label_1".to_string(), "First Label".to_string());
    map.insert("label_2".to_string(), "Second Label".to_string());
    let new_labels = Labels(map);
    advisory_service
        .set_labels(id.clone(), new_labels, &ctx.db)
        .await?;

    let fetched_again = advisory_service.fetch_advisory(id.clone(), &ctx.db).await?;
    let advisory = fetched_again.expect("The advisory does not exist.");
    assert_eq!(
        advisory.head.labels.0,
        HashMap::from([
            ("label_1".into(), "First Label".into()),
            ("label_2".into(), "Second Label".into())
        ]),
        "Labels were not set correctly"
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn update_advisory_label(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let digests = Digests::digest("RHSA-1");

    let advisory = ingest_sample_advisory(ctx, "RHSA-1", "RHSA-1").await?;

    let advisory_vuln = advisory
        .link_to_vulnerability("CVE-123", None, &ctx.db)
        .await?;
    let mut creator = ScoreCreator::new(advisory_vuln.advisory.advisory.id);
    creator.add(ScoreInformation {
        vulnerability_id: "CVE-123".to_string(),
        r#type: ScoreType::V3_0,
        vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H".to_string(),
        score: 9.1,
        severity: Severity::Critical,
    });
    creator.create(&ctx.db).await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    advisory_vuln
        .ingest_package_status(
            None,
            &Purl::from_str("pkg:maven/org.apache/log4j")?,
            "fixed",
            VersionInfo {
                scheme: VersionScheme::Maven,
                spec: VersionSpec::Exact("1.2.3".to_string()),
            },
            &ctx.db,
        )
        .await?;

    let advisory_service = AdvisoryService::new(PaginationCache::for_test());
    let jenny256 = Id::sha256(&digests.sha256);

    let fetched = advisory_service
        .fetch_advisory(jenny256.clone(), &ctx.db)
        .await?;
    let id = Id::Uuid(fetched.as_ref().unwrap().head.uuid);

    let mut map = HashMap::new();
    map.insert("label_1".to_string(), "First Label".to_string());
    map.insert("label_2".to_string(), "Second Label".to_string());
    let new_labels = Labels(map);
    advisory_service
        .set_labels(id.clone(), new_labels, &ctx.db)
        .await?;

    let mut update_map = HashMap::new();
    update_map.insert("label_2".to_string(), "Label no 2".to_string());
    update_map.insert("label_3".to_string(), "Third Label".to_string());
    let update_labels = Labels(update_map);
    let update = trustify_entity::labels::Update::new();
    let tx = ctx.db.begin().await?;
    advisory_service
        .update_labels(id.clone(), |_| update.apply_to(update_labels), &tx)
        .await?;
    tx.commit().await?;

    let fetched_again = advisory_service.fetch_advisory(id.clone(), &ctx.db).await?;
    //update only alters values of pre-existing keys - it won't add in an entirely new key/value pair
    assert_eq!(fetched_again.clone().unwrap().head.labels.len(), 2);
    assert_eq!(
        fetched_again.clone().unwrap().head.labels.0.get("label_2"),
        Some("Label no 2".to_string()).as_ref()
    );

    Ok(())
}

/// Deleting an advisory deletes the assertion contexts only it referenced. A context which
/// another advisory references too remains.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn delete_advisory_contexts(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    use sea_orm::{EntityTrait, PaginatorTrait};
    use trustify_common::db::sql;
    use trustify_entity::assertion_context;

    // the same document twice, as two advisories, sharing their context
    let mut doc: serde_json::Value = serde_json::from_slice(
        &trustify_test_context::document_bytes("csaf/ranges/vers-and-vls.json").await?,
    )?;
    let first = ctx.ingest_json(doc.clone()).await?;
    doc["document"]["tracking"]["id"] = "EXAMPLE-RANGES-0002".into();
    let second = ctx.ingest_json(doc).await?;

    let contexts = || assertion_context::Entity::find().count(&ctx.db);
    assert_eq!(contexts().await?, 1);
    let sbom = ctx
        .ingest_document("spdx/simple.json")
        .await?
        .id
        .parse::<Uuid>()?;
    let set = Uuid::new_v4();
    ctx.db
        .execute_raw(sql(
            "INSERT INTO correlation_evidence_context_set_link \
         SELECT $1, $2, id, 'node', 0, 'node', 'product', 0.9 FROM assertion_context",
            [sbom.into(), set.into()],
        ))
        .await?;
    for advisory in [&first, &second] {
        ctx.db.execute_raw(sql(
            "INSERT INTO correlation_evidence \
             (id, sbom_id, node_id, advisory_id, vulnerability_id, status, confidence, extractor, \
              confidence_factors_id, source_assertions, context_set_id) \
             VALUES (gen_random_uuid(), $1, 'node', $2, 'CVE-2023-33201', 'affected', 0.9, 'purl', \
                     correlation_detail_id('[]'), jsonb_build_array(jsonb_build_object('kind', 'purl', 'id', gen_random_uuid())), $3)",
            [sbom.into(), advisory.id.parse::<Uuid>()?.into(), set.into()],
        )).await?;
    }

    let service = AdvisoryService::new(PaginationCache::for_test());
    assert!(service.delete_advisory(first.id.parse()?, &ctx.db).await?);
    assert_eq!(contexts().await?, 1);
    let links = ctx
        .db
        .query_one_raw(sql(
            "SELECT count(*) FROM correlation_evidence_context_detail",
            [],
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing link count"))?;
    assert_eq!(links.try_get_by_index::<i64>(0)?, 1);

    assert!(service.delete_advisory(second.id.parse()?, &ctx.db).await?);
    assert_eq!(contexts().await?, 0);

    Ok(())
}
