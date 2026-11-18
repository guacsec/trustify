use crate::extractor::{Assertion, Extractors, purl::test::assert_independent_of_row_order};
use crate::{
    model::{
        ApiAssertionStatus, AssertionOrigin, ComponentRef, ConfidenceFactor, ConfidenceReason,
        CorrelationResult, CvssVersion, IdentifierKind, IdentifierRef, MatchedRange, MatchedValue,
        QueryMatch, QueryResult, QueryVerdict, RangeBound, SbomVerdictCounts, ScoreRef,
        ScoreSeverity, VerdictStatus, combine,
    },
    service::{CorrelationService, ReportQueryCache, resolution::ProviderSnapshot},
};
use rstest::rstest;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
    TransactionTrait,
};
use std::collections::{BTreeMap, HashSet};
use test_context::test_context;
use test_log::test;
use time::OffsetDateTime;
use trustify_entity::{
    correlation_evidence::{self, AssertionStatus},
    correlation_evidence_context::{self, ContextSource},
    correlation_evidence_detail,
};
use trustify_test_context::{TrustifyContext, document_bytes};
use uuid::Uuid;

/// Creates equal-provider exact-version assessments whose context specificity determines the winner.
async fn weighted_context_assessments(ctx: &TrustifyContext) -> anyhow::Result<[Uuid; 2]> {
    let template: serde_json::Value =
        serde_json::from_slice(&document_bytes("csaf/versionless/redhat.json").await?)?;
    let mut ids = Vec::new();
    for (tracking, cpe, status) in [
        (
            "WEIGHTED-FIXED",
            "cpe:/a:example:weighted-product:1.0",
            "fixed",
        ),
        (
            "WEIGHTED-AFFECTED",
            "cpe:/a:example:weighted-product:2.0",
            "known_affected",
        ),
    ] {
        let mut advisory = template.clone();
        advisory["document"]["tracking"]["id"] = serde_json::json!(tracking);
        // Isolate source/distance from Red Hat's provider-specific first-fixed derivations.
        advisory["document"]["publisher"]["namespace"] =
            serde_json::json!("https://weighted.example.com");
        advisory["product_tree"]["branches"][0]["branches"][0]["branches"][0]["product"]["product_identification_helper"]
            ["cpe"] = serde_json::json!(cpe);
        advisory["product_tree"]["branches"][0]["branches"][1]["product"]["product_identification_helper"]
            ["purl"] = serde_json::json!("pkg:generic/weighted-context@1.0.0");
        advisory["vulnerabilities"][0]["product_status"] =
            serde_json::json!({status: ["red_hat_storage_3:golang.src"]});
        ids.push(Uuid::parse_str(&ctx.ingest_json(advisory).await?.id)?);
    }
    Ok([ids[0], ids[1]])
}

/// Creates an already-matched transient assertion at the version absent from the catalog.
fn transient_candidate_assertion(
    advisory_id: Uuid,
    status: AssertionStatus,
    context_id: Option<Uuid>,
) -> Assertion {
    Assertion {
        extractor: "purl_vendor_fix_test",
        advisory_id,
        vulnerability_id: "CVE-2023-44487".into(),
        status,
        confidence: 1.0,
        factors: vec![ConfidenceFactor::new(ConfidenceReason::Purl, 1.0)],
        matched_value: MatchedValue::new("pkg:generic/weighted-context@2.0.0"),
        context_id,
        requires_context: false,
        version_range_id: None,
        source_assertions: Default::default(),
    }
}

/// Verifies exact transient verdict and winning provenance follow provider authority, not Fixed presence.
#[test_context(TrustifyContext)]
#[rstest]
#[case::fix(
    "https://www.redhat.com",
    "https://upstream.example.com",
    AssertionStatus::Affected,
    VerdictStatus::Fixed,
    true
)]
#[case::affected(
    "https://upstream.example.com",
    "https://www.redhat.com",
    AssertionStatus::Affected,
    VerdictStatus::Affected,
    false
)]
#[case::investigating(
    "https://upstream.example.com",
    "https://www.redhat.com",
    AssertionStatus::UnderInvestigation,
    VerdictStatus::UnderInvestigation,
    false
)]
#[test_log::test(actix_web::test)]
async fn transient_candidate_preserves_authoritative_verdict(
    ctx: &TrustifyContext,
    #[case] fixing_provider: &str,
    #[case] opposing_provider: &str,
    #[case] opposing_status: AssertionStatus,
    #[case] expected: VerdictStatus,
    #[case] fixing_wins: bool,
) -> anyhow::Result<()> {
    use crate::model::{ProviderIdentity, ResolutionRequest};

    // Given conflicting, equally confident stated evidence with explicit source providers.
    let [fixing, opposing] = weighted_context_assessments(ctx).await?;
    let mut fixed = transient_candidate_assertion(fixing, AssertionStatus::Fixed, None);
    fixed.matched_value.source_provider = Some(ProviderIdentity {
        identifiers: vec![format!("namespace:{fixing_provider}")],
        ..Default::default()
    });
    let mut other = transient_candidate_assertion(opposing, opposing_status, None);
    other.matched_value.source_provider = Some(ProviderIdentity {
        identifiers: vec![format!("namespace:{opposing_provider}")],
        ..Default::default()
    });
    let tx = ctx.db.begin().await?;
    let mut cache = ReportQueryCache::new(ProviderSnapshot::load(&tx, &[], &[]).await?);

    // When the existing resolver receives both assertions in the component's provider context.
    let results = CorrelationService::default()
        .query_purl_candidates(
            &[(
                "pkg:generic/weighted-context@2.0.0".parse()?,
                vec![fixed, other],
            )],
            &ResolutionRequest {
                component_provider: Some("https://www.redhat.com".into()),
                ..Default::default()
            },
            Some(&[]),
            &mut cache,
            &tx,
        )
        .await?;

    // Then status and advisory identify the selected evidence, not an any-Fixed shortcut.
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].verdicts.len(), 1);
    let verdict = &results[0].verdicts[0];
    assert_eq!(verdict.vulnerability_id, "CVE-2023-44487");
    assert_eq!(verdict.status, expected);
    assert_eq!(
        verdict.winning_advisory_id,
        Some(if fixing_wins { fixing } else { opposing })
    );
    assert_eq!(verdict.resolution.confidence, 1.0);
    assert!(verdict.resolution.has_conflict);
    Ok(())
}

/// Verifies supplemental qualifier checks share ordinary PURL eligibility, including positive matches.
#[test_context(TrustifyContext)]
#[rstest]
#[case::missing_module("", false)]
#[case::different_module("?rpmmod=nodejs:20:other:context", false)]
#[case::matching_module("?rpmmod=nodejs:18:module:context", true)]
#[test_log::test(actix_web::test)]
async fn transient_candidate_preserves_module_eligibility(
    ctx: &TrustifyContext,
    #[case] qualifiers: &str,
    #[case] eligible: bool,
) -> anyhow::Result<()> {
    use crate::model::ResolutionRequest;

    // Given explicit fixing evidence scoped to a specific module.
    let [advisory, _] = weighted_context_assessments(ctx).await?;
    let mut assertion = transient_candidate_assertion(advisory, AssertionStatus::Fixed, None);
    assertion.matched_value =
        MatchedValue::new("pkg:rpm/redhat/scoped@1.0.0?rpmmod=nodejs:18:module:context");
    let tx = ctx.db.begin().await?;
    let mut cache = ReportQueryCache::new(ProviderSnapshot::load(&tx, &[], &[]).await?);

    // When the candidate carries no module, another module, or the matching module.
    let results = CorrelationService::default()
        .query_purl_candidates(
            &[(
                format!("pkg:rpm/redhat/scoped@1.0.0{qualifiers}").parse()?,
                vec![assertion],
            )],
            &ResolutionRequest::default(),
            Some(&[]),
            &mut cache,
            &tx,
        )
        .await?;

    // Then only compatible source evidence participates in resolution.
    let selected = results[0]
        .verdicts
        .iter()
        .map(|verdict| {
            (
                verdict.vulnerability_id.as_str(),
                verdict.status,
                verdict.winning_advisory_id,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        if eligible {
            vec![("CVE-2023-44487", VerdictStatus::Fixed, Some(advisory))]
        } else {
            vec![]
        }
    );
    Ok(())
}

/// Verifies transient assertions use weighted context, source provenance and request-local metadata.
#[test_context(TrustifyContext)]
#[rstest]
#[case::local_over_root((ContextSource::Node, 0), (ContextSource::Describing, 0), VerdictStatus::Fixed, 1.0)]
#[case::nearer_ancestor((ContextSource::AncestorNode, 1), (ContextSource::AncestorNode, 2), VerdictStatus::Fixed, 0.9)]
#[case::farther_ancestor((ContextSource::AncestorNode, 3), (ContextSource::AncestorNode, 1), VerdictStatus::Affected, 0.9)]
#[case::ancestor_sbom((ContextSource::AncestorSbom, 1), (ContextSource::AncestorSbom, 2), VerdictStatus::Fixed, 0.7)]
#[test_log::test(actix_web::test)]
async fn transient_candidate_preserves_weighted_context(
    ctx: &TrustifyContext,
    #[case] fixed_context: (ContextSource, u32),
    #[case] affected_context: (ContextSource, u32),
    #[case] expected_status: VerdictStatus,
    #[case] expected_confidence: f64,
) -> anyhow::Result<()> {
    use crate::{extractor::context::NodeCpe, model::ResolutionRequest};
    use sea_orm::TryIntoModel;
    use trustify_common::{cpe::Cpe, purl::Purl};
    use trustify_entity::{cpe, purl_status, versioned_purl};

    // Given assertions at an ad-hoc version outside both fixtures' stored version ranges.
    let (fixed_source, fixed_distance) = fixed_context;
    let (affected_source, affected_distance) = affected_context;
    let [fixed_id, affected_id] = weighted_context_assessments(ctx).await?;
    let target = "pkg:generic/weighted-context@2.0.0".parse::<Purl>()?;
    let mut evidence = Vec::new();
    let mut contexts = Vec::new();
    for (advisory_id, status, cpe, source, distance) in [
        (
            fixed_id,
            AssertionStatus::Fixed,
            "cpe:/a:example:weighted-product:1.0",
            fixed_source,
            fixed_distance,
        ),
        (
            affected_id,
            AssertionStatus::Affected,
            "cpe:/a:example:weighted-product:2.0",
            affected_source,
            affected_distance,
        ),
    ] {
        let context_id = purl_status::Entity::find()
            .filter(purl_status::Column::AdvisoryId.eq(advisory_id))
            .one(&ctx.db)
            .await?
            .unwrap()
            .assertion_context_id;
        assert!(context_id.is_some());
        evidence.push(transient_candidate_assertion(
            advisory_id,
            status,
            context_id,
        ));
        contexts.push(NodeCpe {
            cpe: cpe::ActiveModel::from(cpe.parse::<Cpe>()?).try_into_model()?,
            source,
            distance,
        });
    }
    let tx = ctx.db.begin().await?;
    let mut cache = ReportQueryCache::new(ProviderSnapshot::load(&tx, &[], &[]).await?);
    let candidates = vec![(target.clone(), evidence)];
    let service = CorrelationService::default();
    let prepared = service.prepare_purl_candidates(&candidates, &tx).await?;
    let targets = vec![target.clone()];

    // When the same raw transient evidence is resolved with different weighted node contexts.
    let resolved = CorrelationService::query_prepared_purl_candidates(
        &prepared,
        &targets,
        &ResolutionRequest::default(),
        Some(&contexts),
        &mut cache,
        &tx,
    )
    .await?;
    let result = targets
        .iter()
        .filter_map(|target| resolved.get(target).cloned())
        .collect::<Vec<_>>();
    contexts[0].source = affected_source;
    contexts[0].distance = affected_distance;
    contexts[1].source = fixed_source;
    contexts[1].distance = fixed_distance;
    let resolved = CorrelationService::query_prepared_purl_candidates(
        &prepared,
        &targets,
        &ResolutionRequest::default(),
        Some(&contexts),
        &mut cache,
        &tx,
    )
    .await?;
    let changed = targets
        .iter()
        .filter_map(|target| resolved.get(target).cloned())
        .collect::<Vec<_>>();

    // Then selection retains exact vulnerability/source/confidence, and no scoped verdict is cached.
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].verdicts.len(), 1);
    let verdict = &result[0].verdicts[0];
    assert_eq!(verdict.vulnerability_id, "CVE-2023-44487");
    assert_eq!(verdict.status, expected_status);
    assert_eq!(verdict.resolution.confidence, expected_confidence);
    assert_eq!(
        verdict.winning_advisory_id,
        Some(if expected_status == VerdictStatus::Fixed {
            fixed_id
        } else {
            affected_id
        })
    );
    assert_eq!(
        verdict
            .matches
            .iter()
            .map(|matched| matched.advisory_id)
            .collect::<HashSet<_>>(),
        HashSet::from([fixed_id, affected_id])
    );
    assert!(
        verdict
            .matches
            .iter()
            .all(|matched| matched.extractor == "purl_vendor_fix_test")
    );
    assert_ne!(changed[0].verdicts[0].status, expected_status);
    assert_eq!(
        versioned_purl::Entity::find_by_id(target.version_uuid())
            .one(&tx)
            .await?,
        None
    );
    Ok(())
}

/// Verifies weighted identifier resolution retains every source and hop-distance confidence.
#[test_context(TrustifyContext)]
#[rstest]
#[case::local_over_root((ContextSource::Node, 0, 1.0), (ContextSource::Describing, 0, 0.8), VerdictStatus::Fixed)]
#[case::nearer_ancestor((ContextSource::AncestorNode, 1, 0.9), (ContextSource::AncestorNode, 2, 0.85), VerdictStatus::Fixed)]
#[case::farther_ancestor((ContextSource::AncestorNode, 3, 0.8), (ContextSource::AncestorNode, 1, 0.9), VerdictStatus::Affected)]
#[case::ancestor_sbom((ContextSource::AncestorSbom, 1, 0.7), (ContextSource::AncestorSbom, 2, 0.65), VerdictStatus::Fixed)]
#[case::rpm_qualifier_over_release((ContextSource::PurlQualifier, 0, 0.85), (ContextSource::PurlRelease, 0, 0.75), VerdictStatus::Fixed)]
#[test_log::test(actix_web::test)]
async fn query_identifier_preserves_weighted_context(
    ctx: &TrustifyContext,
    #[case] fixed_context: (ContextSource, u32, f64),
    #[case] affected_context: (ContextSource, u32, f64),
    #[case] expected_status: VerdictStatus,
) -> anyhow::Result<()> {
    use crate::{extractor::context::NodeCpe, model::ResolutionRequest};
    use sea_orm::TryIntoModel;
    use trustify_common::cpe::Cpe;
    use trustify_entity::cpe;

    // Given conflicting assessments with equal provider/directness/version matching.
    let [fixed_id, affected_id] = weighted_context_assessments(ctx).await?;
    let (fixed_source, fixed_distance, fixed_confidence) = fixed_context;
    let (affected_source, affected_distance, affected_confidence) = affected_context;
    let mut contexts = Vec::new();
    for (value, source, distance) in [
        (
            "cpe:/a:example:weighted-product:1.0",
            fixed_source,
            fixed_distance,
        ),
        (
            "cpe:/a:example:weighted-product:2.0",
            affected_source,
            affected_distance,
        ),
    ] {
        contexts.push(NodeCpe {
            cpe: cpe::ActiveModel::from(value.parse::<Cpe>()?).try_into_model()?,
            source,
            distance,
        });
    }
    let tx = ctx.db.begin().await?;

    // When the report's internal route consumes the original weighted contexts.
    let result = CorrelationService::default()
        .query_identifier_with_node_context(
            IdentifierRef {
                kind: IdentifierKind::Purl,
                value: "pkg:generic/weighted-context@1.0.0".into(),
            },
            &ResolutionRequest::default(),
            &contexts,
            &tx,
        )
        .await?;

    // The report's request-local metadata reuse must preserve the full weighted response.
    let mut cache = ReportQueryCache::new(ProviderSnapshot::load(&tx, &[], &[]).await?);
    let cached = CorrelationService::default()
        .query_identifier_with_node_context_cached(
            IdentifierRef {
                kind: IdentifierKind::Purl,
                value: "pkg:generic/weighted-context@1.0.0".into(),
            },
            &ResolutionRequest::default(),
            &contexts,
            &mut cache,
            &tx,
        )
        .await?;
    assert_eq!(
        serde_json::to_value(&cached)?,
        serde_json::to_value(&result)?
    );

    // Reusing metadata cannot reuse a verdict across components with different weighted context.
    let mut changed = contexts.clone();
    changed[0].source = affected_source;
    changed[0].distance = affected_distance;
    changed[1].source = fixed_source;
    changed[1].distance = fixed_distance;
    let changed_identifier = IdentifierRef {
        kind: IdentifierKind::Purl,
        value: "pkg:generic/weighted-context@1.0.0".into(),
    };
    let uncached_changed = CorrelationService::default()
        .query_identifier_with_node_context(
            changed_identifier.clone(),
            &ResolutionRequest::default(),
            &changed,
            &tx,
        )
        .await?;
    let cached_changed = CorrelationService::default()
        .query_identifier_with_node_context_cached(
            changed_identifier,
            &ResolutionRequest::default(),
            &changed,
            &mut cache,
            &tx,
        )
        .await?;
    assert_ne!(cached_changed.verdicts[0].status, expected_status);
    assert_eq!(
        serde_json::to_value(cached_changed)?,
        serde_json::to_value(uncached_changed)?
    );

    // Then confidence, verdict and winning advisory reflect source and distance, not status alone.
    assert_eq!(result.verdicts.len(), 1);
    let verdict = &result.verdicts[0];
    assert_eq!(verdict.status, expected_status);
    assert_eq!(
        verdict.winning_advisory_id,
        Some(if expected_status == VerdictStatus::Fixed {
            fixed_id
        } else {
            affected_id
        })
    );
    let fixed = verdict
        .matches
        .iter()
        .find(|item| item.advisory_id == fixed_id)
        .unwrap();
    let affected = verdict
        .matches
        .iter()
        .find(|item| item.advisory_id == affected_id)
        .unwrap();
    assert_eq!(fixed.confidence, fixed_confidence);
    assert_eq!(affected.confidence, affected_confidence);
    Ok(())
}

/// Verifies weighted empty context and explicit ad-hoc context retain their distinct semantics.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_identifier_keeps_adhoc_and_empty_node_context_distinct(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use crate::model::ResolutionRequest;

    // Given an exact-version identifier with contextual assessments but no known node CPEs.
    weighted_context_assessments(ctx).await?;
    let identifier = IdentifierRef {
        kind: IdentifierKind::Purl,
        value: "pkg:generic/weighted-context@1.0.0".into(),
    };
    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;

    // When querying ad-hoc, with empty known node context, and with explicitly supplied CPEs.
    let adhoc = service.query_identifier(identifier.clone(), &tx).await?;
    let node = service
        .query_identifier_with_node_context(
            identifier.clone(),
            &ResolutionRequest::default(),
            &[],
            &tx,
        )
        .await?;
    let explicit = service
        .query_identifier_with(
            identifier,
            &ResolutionRequest {
                product_context: [
                    "cpe:/a:example:weighted-product:1.0",
                    "cpe:/a:example:weighted-product:2.0",
                ]
                .into_iter()
                .map(|value| IdentifierRef {
                    kind: IdentifierKind::Cpe,
                    value: value.into(),
                })
                .collect(),
                ..Default::default()
            },
            &tx,
        )
        .await?;

    // Then only the known-empty node scope reduces unconfirmed product confidence.
    for (result, expected_confidence) in [(adhoc, 1.0), (node, 0.7), (explicit, 1.0)] {
        assert_eq!(result.verdicts.len(), 1);
        assert_eq!(result.verdicts[0].status, VerdictStatus::Affected);
        assert_eq!(result.verdicts[0].matches.len(), 2);
        for matched in &result.verdicts[0].matches {
            assert_eq!(matched.confidence, expected_confidence);
        }
    }
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn empty_sbom_returns_no_verdicts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;
    let result = service.correlate_sbom(Uuid::new_v4(), false, &tx).await?;
    assert!(result.verdicts.is_empty());
    assert!(result.unmatched_components.is_none());
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn evidence_produces_verdict(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let sbom = ctx.ingest_document("spdx/simple.json").await?;
    let advisory = ctx.ingest_document("csaf/cve-2023-33201.json").await?;

    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let advisory_id = Uuid::parse_str(&advisory.id)?;

    let evidence = correlation_evidence::ActiveModel {
        id: Set(Uuid::new_v4()),
        sbom_id: Set(sbom_id),
        node_id: Set("SPDXRef-Package".to_string()),
        advisory_id: Set(advisory_id),
        vulnerability_id: Set("CVE-2023-33201".to_string()),
        status: Set(AssertionStatus::Affected),

        confidence: Set(0.95),
        extractor: Set("digest".to_string()),
        matched_value_id: Set(None),
        created_at: Set(time::OffsetDateTime::now_utc()),
        confidence_factors_id: Set(trustify_entity::correlation_confidence_factors::store(
            &ctx.db,
            serde_json::json!([]),
        )
        .await?),
        source_assertions: Set(serde_json::json!([{"kind": "digest", "id": Uuid::new_v4()}])),
    };
    evidence.insert(&ctx.db).await?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;
    let result = service.correlate_sbom(sbom_id, false, &tx).await?;

    assert_eq!(result.verdicts.len(), 1);
    let verdict = &result.verdicts[0];
    assert_eq!(verdict.vulnerability.id, "CVE-2023-33201");
    assert_eq!(verdict.status, VerdictStatus::Affected);
    assert_eq!(verdict.evidence.len(), 1);
    assert_eq!(verdict.evidence[0].extractor, "digest");
    assert!(result.unmatched_components.is_none());

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn include_unmatched_returns_components_without_evidence(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let sbom = ctx.ingest_document("spdx/simple.json").await?;
    let advisory = ctx.ingest_document("csaf/cve-2023-33201.json").await?;

    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let advisory_id = Uuid::parse_str(&advisory.id)?;

    let evidence = correlation_evidence::ActiveModel {
        id: Set(Uuid::new_v4()),
        sbom_id: Set(sbom_id),
        node_id: Set("SPDXRef-A".to_string()),
        advisory_id: Set(advisory_id),
        vulnerability_id: Set("CVE-2023-33201".to_string()),
        status: Set(AssertionStatus::Affected),

        confidence: Set(0.9),
        extractor: Set("digest".to_string()),
        matched_value_id: Set(None),
        created_at: Set(time::OffsetDateTime::now_utc()),
        confidence_factors_id: Set(trustify_entity::correlation_confidence_factors::store(
            &ctx.db,
            serde_json::json!([]),
        )
        .await?),
        source_assertions: Set(serde_json::json!([{"kind": "digest", "id": Uuid::new_v4()}])),
    };
    evidence.insert(&ctx.db).await?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;
    let result = service.correlate_sbom(sbom_id, true, &tx).await?;

    assert_eq!(result.verdicts.len(), 1);
    assert_eq!(result.verdicts[0].component.node_id, "SPDXRef-A");

    let unmatched = result
        .unmatched_components
        .as_ref()
        .expect("should be Some");
    assert!(
        !unmatched.is_empty(),
        "should contain components without evidence"
    );
    assert!(
        !unmatched.iter().any(|c| c.node_id == "SPDXRef-A"),
        "matched component should not appear in unmatched"
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn include_unmatched_no_evidence_returns_all_components(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let sbom = ctx.ingest_document("spdx/simple.json").await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;
    let result = service.correlate_sbom(sbom_id, true, &tx).await?;

    assert!(result.verdicts.is_empty());
    let unmatched = result
        .unmatched_components
        .as_ref()
        .expect("should be Some");
    assert!(
        !unmatched.is_empty(),
        "should contain all package components"
    );

    Ok(())
}

const S18_DIGEST: &str = "d62b79b11e2ec822514b5b75fc7733e274b7efc722a3d099e10c4e1184dcf849";

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_digest(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let advisory = ctx
        .ingest_document("scenarios/S18_digest_correlation/vex/vde-2025-106.json")
        .await?;
    let advisory_id = Uuid::parse_str(&advisory.id)?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;

    let digest = |value: String| IdentifierRef {
        kind: IdentifierKind::Digest,
        value,
    };

    let expected = |query: IdentifierRef| QueryResult {
        query,
        verdicts: vec![QueryVerdict {
            resolution: crate::model::ResolutionSummary {
                confidence: 1.0,
                has_conflict: false,
                explanation: None,
            },
            vulnerability_id: "CVE-2025-41768".into(),
            vulnerability_title: None,
            status: VerdictStatus::Fixed,
            scores: vec![ScoreRef {
                version: CvssVersion::V3_1,
                vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N".into(),
                score: 5.5,
                severity: ScoreSeverity::Medium,
            }],
            winning_advisory_id: Some(advisory_id),
            matches: vec![QueryMatch {
                remediations: vec![],
                kind: IdentifierKind::Digest,
                value: MatchedValue::new(format!("sha256:{S18_DIGEST}")),
                advisory_id,
                advisory_identifier: "https://www.beckhoff.com/#VDE-2025-106".into(),
                advisory_type: Some("csaf".into()),
                status: ApiAssertionStatus::Fixed,
                extractor: "digest".into(),
                confidence: 1.0,
            }],
        }],
    };

    // bare value matches any algorithm
    let query = digest(S18_DIGEST.into());
    assert_eq!(
        service.query_identifier(query.clone(), &tx).await?,
        expected(query)
    );

    // explicit algorithm must match
    let query = digest(format!("sha256:{S18_DIGEST}"));
    assert_eq!(
        service.query_identifier(query.clone(), &tx).await?,
        expected(query)
    );

    let query = digest(format!("md5:{S18_DIGEST}"));
    assert_eq!(
        service.query_identifier(query.clone(), &tx).await?,
        QueryResult {
            query,
            verdicts: vec![],
        }
    );

    Ok(())
}

/// The query re-uses the extractor matching, including CSAF wildcards. Only the firmware is
/// affected, not the device series it is installed on.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_wildcard_model_number(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let advisory = ctx
        .ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0004.json")
        .await?;
    let advisory_id = Uuid::parse_str(&advisory.id)?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;

    let model_number = IdentifierRef {
        kind: IdentifierKind::ModelNumber,
        value: "Flip 5".into(),
    };
    assert_eq!(
        service.query_identifier(model_number.clone(), &tx).await?,
        QueryResult {
            query: model_number,
            verdicts: vec![QueryVerdict {
                resolution: crate::model::ResolutionSummary {
                    confidence: 1.0,
                    has_conflict: false,
                    explanation: None
                },
                vulnerability_id: "CVE-2026-50001".into(),
                vulnerability_title: None,
                status: VerdictStatus::Affected,
                scores: vec![ScoreRef {
                    version: CvssVersion::V3_1,
                    vector: "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".into(),
                    score: 8.8,
                    severity: ScoreSeverity::High,
                }],
                winning_advisory_id: Some(advisory_id),
                matches: vec![QueryMatch {
                    remediations: vec![],
                    kind: IdentifierKind::ModelNumber,
                    value: MatchedValue {
                        ranges: vec![MatchedRange {
                            scheme: "semver".into(),
                            low: None,
                            high: Some(RangeBound {
                                version: "5.0.0".into(),
                                inclusive: false,
                            }),
                        }],
                        ..MatchedValue::new("Flip ?")
                    },
                    advisory_id,
                    advisory_identifier: "https://www.harman.com/#HBSA-2025-0004".into(),
                    advisory_type: Some("csaf".into()),
                    status: ApiAssertionStatus::Affected,
                    extractor: "product_identifier".into(),
                    confidence: 1.0,
                }],
            }],
        }
    );

    // the device series' SKU only names the product the firmware is installed on
    let sku = IdentifierRef {
        kind: IdentifierKind::Sku,
        value: "6925281924439".into(),
    };
    assert_eq!(
        service.query_identifier(sku.clone(), &tx).await?,
        QueryResult {
            query: sku,
            verdicts: vec![],
        }
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn components_list_identifiers(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let sbom = ctx
        .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;

    let component =
        |node_id: &str, name: &str, identifiers: &[(IdentifierKind, &str)]| ComponentRef {
            node_id: node_id.into(),
            name: name.into(),
            identifiers: identifiers
                .iter()
                .map(|(kind, value)| IdentifierRef {
                    kind: *kind,
                    value: (*value).into(),
                })
                .collect(),
        };

    assert_eq!(
        service.correlate_sbom(sbom_id, true, &tx).await?,
        CorrelationResult {
            freshness: super::freshness::for_sboms(&tx, &[sbom_id])
                .await?
                .remove(&sbom_id)
                .unwrap(),
            sbom_id,
            sbom_name: Some("JBL Flip 4".into()),
            verdicts: vec![],
            unmatched_components: Some(vec![
                component(
                    "comp-bt-lib",
                    "bluetooth-stack",
                    &[(IdentifierKind::Purl, "pkg:generic/bluetooth-stack@3.0.0")],
                ),
                component(
                    "comp-flip4-device",
                    "JBL Flip 4 Speaker",
                    &[
                        (IdentifierKind::SerialNumber, "SN-JBL-FLIP4-001"),
                        (IdentifierKind::Sku, "050036337366"),
                        (IdentifierKind::Sku, "6925281924439"),
                    ],
                ),
                component(
                    "comp-flip4-fw",
                    "JBL Flip 4 Firmware",
                    &[(IdentifierKind::ModelNumber, "Flip 4")],
                ),
                component("jbl-flip4-root", "JBL Flip 4", &[]),
            ]),
        }
    );

    Ok(())
}

/// Expected verdicts of a correlation scenario (`expected*.json`).
#[derive(serde::Deserialize)]
struct Scenario {
    advisories: Vec<String>,
    /// SBOM file -> node ID -> vulnerability -> verdict status
    sboms: BTreeMap<String, BTreeMap<String, BTreeMap<String, VerdictStatus>>>,
}

/// Run a scenario: ingest its documents, extracting evidence after each one as the extraction
/// worker does, and compare the verdicts with the selected manifest. Components without a verdict
/// must not appear. Separate manifests isolate advisory formats. The verdicts must not depend on
/// whether the SBOMs or the advisories come first.
#[test_context(TrustifyContext)]
#[rstest]
#[case::s1_combined("S1_crossstream_bind-libs", "expected.json")]
#[case::s2_combined("S2_wrongscheme_golang_oci", "expected.json")]
#[case::s3_combined("S3_wrongproduct_hummingbird_curl", "expected.json")]
#[case::s4_combined("S4_wrongproduct_satellite_chardet", "expected.json")]
#[case::s4_cve("S4_wrongproduct_satellite_chardet", "expected-cve.json")]
#[case::s4_vex("S4_wrongproduct_satellite_chardet", "expected-vex.json")]
#[case::s5_combined("S5_positive_baseline_openssl_el8", "expected.json")]
#[case::s5_cve("S5_positive_baseline_openssl_el8", "expected-cve.json")]
#[case::s5_vex("S5_positive_baseline_openssl_el8", "expected-vex.json")]
#[case::s6_combined("S6_positive_baseline_osv_urllib3", "expected.json")]
#[case::s8_combined("S8_epoch_mismatch_openjdk", "expected.json")]
#[case::s8_cve("S8_epoch_mismatch_openjdk", "expected-cve.json")]
#[case::s8_vex("S8_epoch_mismatch_openjdk", "expected-vex.json")]
#[case::s9_combined("S9_substream_openssl_el8", "expected.json")]
#[case::s9_cve("S9_substream_openssl_el8", "expected-cve.json")]
#[case::s9_vex("S9_substream_openssl_el8", "expected-vex.json")]
#[case::s10_combined("S10_combined_describing_cpe", "expected.json")]
#[case::s10_cve("S10_combined_describing_cpe", "expected-cve.json")]
#[case::s10_osv("S10_combined_describing_cpe", "expected-osv.json")]
#[case::s10_vex("S10_combined_describing_cpe", "expected-vex.json")]
#[case::s12_combined("S12_notaffected_ignored_thunderbird", "expected.json")]
#[case::s11_reviewed("S11_bareaffected_substream_firefox", "expected-reviewed.json")]
#[case::s12_control("S12_notaffected_ignored_thunderbird", "expected-control.json")]
#[case::s13_combined("S13_aliasless_osv_drop", "expected.json")]
#[case::s14_combined("S14_productstatus_versionfilter_netty", "expected.json")]
#[case::s15_combined("S15_versioncmp_rpm_openssh", "expected.json")]
#[case::s16_combined("S16_crossscheme_purlquery_golang", "expected.json")]
#[case::s17_combined("S17_crossproduct_ocp_kernel_go", "expected.json")]
#[case::s30_combined("S30_crossproduct_curl_notaffected", "expected.json")]
#[case::s20_combined("S20_cpe_range_wago", "expected.json")]
#[case::s21_combined("S21_cpe_extended_attributes_beckhoff", "expected.json")]
#[case::s22_combined("S22_cpe_third_party_openssl_phoenix", "expected.json")]
#[case::s23_combined("S23_suse_codestream_openssl", "expected.json")]
#[case::s24_combined("S24_rhel10_minor_streams_ubi10", "expected.json")]
#[case::s25_combined("S25_cve_package_url", "expected.json")]
#[case::s26_combined("S26_cve_cpe_applicability_kernel", "expected.json")]
#[case::s27_combined("S27_cve_identifier_synonyms_log4j", "expected.json")]
#[case::s29_provider("S29_provider_weighting", "expected.json")]
#[case::s28_regression("S28_fixed_then_regression", "expected.json")]
#[case::lightwell_scoped_ecosystem("lightwell_scoped_ecosystem_woodstox", "expected.json")]
#[case::lightwell_introduced_zero("lightwell_introduced_zero_woodstox", "expected.json")]
#[case::lightwell_branch_isolation("lightwell_branch_isolation_woodstox", "expected.json")]
#[case::lightwell_coverage_gap("lightwell_coverage_gap_woodstox", "expected.json")]
#[case::lightwell_crossbranch_per_cve("lightwell_crossbranch_per_cve_logback", "expected.json")]
#[case::lightwell_bundled_upstream("lightwell_bundled_upstream_spring-expression", "expected.json")]
#[case::lightwell_pep440_local_version("lightwell_pep440_local_version_pypdf2", "expected.json")]
#[case::lightwell_upstream_false_positive(
    "lightwell_upstream_false_positive_woodstox",
    "expected.json"
)]
#[case::lightwell_suffix_detection("lightwell_suffix_detection", "expected.json")]
#[test_log::test(actix_web::test)]
async fn scenario(
    ctx: &TrustifyContext,
    #[case] name: &str,
    #[case] expectations: &str,
    #[values(false, true)] sboms_first: bool,
) -> anyhow::Result<()> {
    let base = format!("scenarios/{name}");
    let expected: Scenario =
        serde_json::from_slice(&document_bytes(format!("{base}/{expectations}")).await?)?;

    if name == "S29_provider_weighting" {
        let tx = ctx.db.begin().await?;
        for provider in ["A", "B"] {
            super::resolution::store::save_alias(
                None,
                crate::model::ProviderAliasData {
                    provider: provider.into(),
                    aliases: vec![crate::model::ProviderAliasIdentifier::Name(format!(
                        "Provider {provider}"
                    ))],
                },
                &tx,
            )
            .await?;
        }
        tx.commit().await?;
    }
    let extractors = Extractors::default();
    let ingest_advisories = async || -> anyhow::Result<()> {
        for advisory in &expected.advisories {
            let id = ctx.ingest_document(&format!("{base}/{advisory}")).await?.id;
            let tx = ctx.db.begin().await?;
            extractors
                .extract_for_advisory(Uuid::parse_str(&id)?, &tx)
                .await?;
            tx.commit().await?;
        }
        Ok(())
    };

    if !sboms_first {
        ingest_advisories().await?;
    }
    let mut sboms = Vec::with_capacity(expected.sboms.len());
    for (sbom, expected) in &expected.sboms {
        let sbom_id = Uuid::parse_str(&ctx.ingest_document(&format!("{base}/{sbom}")).await?.id)?;
        let tx = ctx.db.begin().await?;
        extractors.extract_for_sbom(sbom_id, &tx).await?;
        tx.commit().await?;
        sboms.push((sbom, sbom_id, expected));
    }
    if sboms_first {
        ingest_advisories().await?;
    }

    let service = CorrelationService::default();
    for (sbom, sbom_id, expected) in sboms {
        let tx = ctx.db.begin().await?;
        let mut actual = BTreeMap::<_, BTreeMap<_, _>>::new();
        let mut remediations = HashSet::new();
        for verdict in service
            .correlate_sbom_with(
                sbom_id,
                false,
                &crate::model::ResolutionRequest {
                    include_explanation: name == "S23_suse_codestream_openssl",
                    ..Default::default()
                },
                &tx,
            )
            .await?
            .verdicts
        {
            if name == "S23_suse_codestream_openssl"
                && verdict.component.name == "openssl"
                && verdict.vulnerability.id == "CVE-2025-9230"
            {
                assert!(verdict.resolution.has_conflict);
                assert_eq!(
                    verdict
                        .resolution
                        .explanation
                        .as_ref()
                        .unwrap()
                        .deciding_criterion,
                    crate::model::SelectionReason::StatusPriority
                );
            }
            for evidence in &verdict.evidence {
                for remediation in &evidence.remediations {
                    remediations.insert((
                        verdict.component.node_id.clone(),
                        verdict.vulnerability.id.clone(),
                        evidence.advisory_id,
                        remediation.clone(),
                    ));
                }
            }
            actual
                .entry(verdict.component.node_id)
                .or_default()
                .insert(verdict.vulnerability.id, verdict.status);
        }

        assert_eq!(
            &actual, expected,
            "{name} ({expectations}): {sbom}, SBOMs first: {sboms_first}"
        );

        // each confidence is the product of its factors
        {
            for evidence in correlation_evidence_detail::Entity::find()
                .filter(correlation_evidence_detail::Column::SbomId.eq(sbom_id))
                .all(&tx)
                .await?
            {
                let factors =
                    serde_json::from_value::<Vec<ConfidenceFactor>>(evidence.confidence_factors)?;
                assert!(!factors.is_empty(), "{name}: {sbom}, {}", evidence.id);
                assert_eq!(
                    combine(&factors),
                    evidence.confidence,
                    "{name}: {sbom}, {factors:?}"
                );
            }
        }

        super::projection::publish_for_test(sbom_id, &tx).await?;
        // the counts must agree with the verdicts
        let mut counts = SbomVerdictCounts {
            verdict_freshness: super::projection::state(&[sbom_id], &tx)
                .await?
                .remove(&sbom_id)
                .unwrap(),
            freshness: super::freshness::for_sboms(&tx, &[sbom_id])
                .await?
                .remove(&sbom_id)
                .unwrap(),
            sbom_id,
            remediations: remediations.len() as u64,
            ..Default::default()
        };
        for status in actual.values().flat_map(BTreeMap::values) {
            match status {
                VerdictStatus::Affected => counts.affected += 1,
                VerdictStatus::Fixed => counts.fixed += 1,
                VerdictStatus::NotAffected => counts.not_affected += 1,
                VerdictStatus::UnderInvestigation => counts.under_investigation += 1,
                VerdictStatus::None => counts.none += 1,
            }
        }
        assert_eq!(
            service.count_verdicts(&[sbom_id], &tx).await?,
            vec![counts],
            "{name}: {sbom}"
        );
    }

    Ok(())
}

/// The stored evidence, without when it was written, and its contexts.
async fn stored_evidence(
    ctx: &TrustifyContext,
) -> anyhow::Result<(
    Vec<correlation_evidence::Model>,
    Vec<correlation_evidence_context::Model>,
)> {
    let mut evidence = correlation_evidence::Entity::find()
        .order_by_asc(correlation_evidence::Column::Id)
        .all(&ctx.db)
        .await?;
    for row in &mut evidence {
        row.created_at = OffsetDateTime::UNIX_EPOCH;
    }
    let contexts = correlation_evidence_context::Entity::find()
        .order_by_asc(correlation_evidence_context::Column::EvidenceId)
        .order_by_asc(correlation_evidence_context::Column::ContextId)
        .order_by_asc(correlation_evidence_context::Column::NodeIdentifier)
        .order_by_asc(correlation_evidence_context::Column::ContextIdentifier)
        .all(&ctx.db)
        .await?;
    Ok((evidence, contexts))
}

/// Extracting from the SBOMs and from the advisories must store the same evidence: a new SBOM only
/// gets the former, a new advisory only the latter. Matching must not depend on the order of the
/// rows either, including for advisories stored without their PURL and product.
#[test_context(TrustifyContext)]
#[rstest]
#[case::s1_combined("S1_crossstream_bind-libs", "expected.json")]
#[case::s2_combined("S2_wrongscheme_golang_oci", "expected.json")]
#[case::s3_combined("S3_wrongproduct_hummingbird_curl", "expected.json")]
#[case::s4_combined("S4_wrongproduct_satellite_chardet", "expected.json")]
#[case::s4_cve("S4_wrongproduct_satellite_chardet", "expected-cve.json")]
#[case::s4_vex("S4_wrongproduct_satellite_chardet", "expected-vex.json")]
#[case::s5_combined("S5_positive_baseline_openssl_el8", "expected.json")]
#[case::s5_cve("S5_positive_baseline_openssl_el8", "expected-cve.json")]
#[case::s5_vex("S5_positive_baseline_openssl_el8", "expected-vex.json")]
#[case::s6_combined("S6_positive_baseline_osv_urllib3", "expected.json")]
#[case::s8_combined("S8_epoch_mismatch_openjdk", "expected.json")]
#[case::s8_cve("S8_epoch_mismatch_openjdk", "expected-cve.json")]
#[case::s8_vex("S8_epoch_mismatch_openjdk", "expected-vex.json")]
#[case::s9_combined("S9_substream_openssl_el8", "expected.json")]
#[case::s9_cve("S9_substream_openssl_el8", "expected-cve.json")]
#[case::s9_vex("S9_substream_openssl_el8", "expected-vex.json")]
#[case::s10_combined("S10_combined_describing_cpe", "expected.json")]
#[case::s10_cve("S10_combined_describing_cpe", "expected-cve.json")]
#[case::s10_osv("S10_combined_describing_cpe", "expected-osv.json")]
#[case::s10_vex("S10_combined_describing_cpe", "expected-vex.json")]
#[case::s12_combined("S12_notaffected_ignored_thunderbird", "expected.json")]
#[case::s11_reviewed("S11_bareaffected_substream_firefox", "expected-reviewed.json")]
#[case::s12_control("S12_notaffected_ignored_thunderbird", "expected-control.json")]
#[case::s13_combined("S13_aliasless_osv_drop", "expected.json")]
#[case::s14_combined("S14_productstatus_versionfilter_netty", "expected.json")]
#[case::s15_combined("S15_versioncmp_rpm_openssh", "expected.json")]
#[case::s16_combined("S16_crossscheme_purlquery_golang", "expected.json")]
#[case::s17_combined("S17_crossproduct_ocp_kernel_go", "expected.json")]
#[case::s30_combined("S30_crossproduct_curl_notaffected", "expected.json")]
#[case::s20_combined("S20_cpe_range_wago", "expected.json")]
#[case::s21_combined("S21_cpe_extended_attributes_beckhoff", "expected.json")]
#[case::s22_combined("S22_cpe_third_party_openssl_phoenix", "expected.json")]
#[case::s23_combined("S23_suse_codestream_openssl", "expected.json")]
#[case::s24_combined("S24_rhel10_minor_streams_ubi10", "expected.json")]
#[case::s25_combined("S25_cve_package_url", "expected.json")]
#[case::s26_combined("S26_cve_cpe_applicability_kernel", "expected.json")]
#[case::s27_combined("S27_cve_identifier_synonyms_log4j", "expected.json")]
#[case::s29_provider("S29_provider_weighting", "expected.json")]
#[case::s28_regression("S28_fixed_then_regression", "expected.json")]
#[case::lightwell_scoped_ecosystem("lightwell_scoped_ecosystem_woodstox", "expected.json")]
#[case::lightwell_introduced_zero("lightwell_introduced_zero_woodstox", "expected.json")]
#[case::lightwell_branch_isolation("lightwell_branch_isolation_woodstox", "expected.json")]
#[case::lightwell_coverage_gap("lightwell_coverage_gap_woodstox", "expected.json")]
#[case::lightwell_crossbranch_per_cve("lightwell_crossbranch_per_cve_logback", "expected.json")]
#[case::lightwell_bundled_upstream("lightwell_bundled_upstream_spring-expression", "expected.json")]
#[case::lightwell_pep440_local_version("lightwell_pep440_local_version_pypdf2", "expected.json")]
#[case::lightwell_upstream_false_positive(
    "lightwell_upstream_false_positive_woodstox",
    "expected.json"
)]
#[case::lightwell_suffix_detection("lightwell_suffix_detection", "expected.json")]
#[test_log::test(actix_web::test)]
async fn directions_agree(
    ctx: &TrustifyContext,
    #[case] name: &str,
    #[case] expectations: &str,
) -> anyhow::Result<()> {
    let base = format!("scenarios/{name}");
    let scenario: Scenario =
        serde_json::from_slice(&document_bytes(format!("{base}/{expectations}")).await?)?;
    let advisories = scenario
        .advisories
        .iter()
        .map(|advisory| format!("{base}/{advisory}"))
        .collect::<Vec<_>>();
    let sboms = scenario
        .sboms
        .keys()
        .map(|sbom| format!("{base}/{sbom}"))
        .collect::<Vec<_>>();
    assert_directions_agree(ctx, &advisories, &sboms).await
}

/// Like [`directions_agree`], for documents without a verdict manifest, which are the only ones
/// using digests and product identifiers, or a package with fixes of several kinds of streams.
#[test_context(TrustifyContext)]
#[rstest]
#[case::s18(&["scenarios/S18_digest_correlation/vex/vde-2025-106.json"], &["scenarios/S18_digest_correlation/sbom/libcrypto.cdx.json"])]
#[case::s19(&["scenarios/S19_sku_correlation/vex/hbsa-2025-0002.json", "scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json", "scenarios/S19_sku_correlation/vex/hbsa-2025-0004.json"], &["scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json", "scenarios/S19_sku_correlation/sbom/jbl_flip4_assembly.cdx.json", "scenarios/S19_sku_correlation/sbom/jbl_flip4_assembly_fw_4.1.0.cdx.json", "scenarios/S19_sku_correlation/sbom/jbl_flip5.cdx.json"])]
#[case::s7(&["scenarios/S7_cpeonly_node_hummingbird/cve/CVE-2026-12151.json", "scenarios/S7_cpeonly_node_hummingbird/cve/CVE-2026-16730.json", "scenarios/S7_cpeonly_node_hummingbird/cve/CVE-2026-33815.json"], &["scenarios/S7_cpeonly_node_hummingbird/sbom_cpeonly_hummingbird.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_cpeonly_hummingbird.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_caddy.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_caddy.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_dbusbroker.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_dbusbroker.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_nodejs25.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_nodejs25.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_nodejs26_fixed.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_nodejs26_fixed.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_nodejs26_vuln.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_nodejs26_vuln.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_rust.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_rust.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_rust_detached.cdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_hummingbird_rust_detached.spdx.json", "scenarios/S7_cpeonly_node_hummingbird/sbom_opentofu_image.cdx.json.xz"])]
#[case::module_and_dist_tag(
    &["correlation/cve-2024-34155.json.xz"],
    &["correlation/buildah_el9_4.cdx.json"]
)]
#[case::versionless(
    &["correlation/cve-2025-27148.json"],
    &["correlation/versionless_okhttp.cdx.json"]
)]
#[test_log::test(actix_web::test)]
async fn directions_agree_without_manifest(
    ctx: &TrustifyContext,
    #[case] advisories: &[&str],
    #[case] sboms: &[&str],
) -> anyhow::Result<()> {
    assert_directions_agree(ctx, advisories, sboms).await
}

async fn assert_directions_agree(
    ctx: &TrustifyContext,
    advisories: &[impl AsRef<str>],
    sboms: &[impl AsRef<str>],
) -> anyhow::Result<()> {
    let mut advisory_ids = Vec::new();
    for advisory in advisories {
        let id = ctx.ingest_document(advisory.as_ref()).await?.id;
        advisory_ids.push(Uuid::parse_str(&id)?);
    }
    let mut sbom_ids = Vec::new();
    for sbom in sboms {
        let id = ctx.ingest_document(sbom.as_ref()).await?.id;
        sbom_ids.push(Uuid::parse_str(&id)?);
    }

    let extractors = Extractors::default();
    for sbom in &sbom_ids {
        let tx = ctx.db.begin().await?;
        extractors.extract_for_sbom(*sbom, &tx).await?;
        tx.commit().await?;
    }
    let from_sboms = stored_evidence(ctx).await?;

    correlation_evidence::Entity::delete_many()
        .exec(&ctx.db)
        .await?;
    for advisory in &advisory_ids {
        let tx = ctx.db.begin().await?;
        extractors.extract_for_advisory(*advisory, &tx).await?;
        tx.commit().await?;
    }
    assert_eq!(stored_evidence(ctx).await?, from_sboms);

    let tx = ctx.db.begin().await?;
    for advisory in &advisory_ids {
        assert_independent_of_row_order(*advisory, &tx).await?;
    }
    tx.rollback().await?;

    ctx.db
        .execute_unprepared(
            "UPDATE purl_status SET qualified_purl_id = NULL, assertion_context_id = NULL",
        )
        .await?;
    let tx = ctx.db.begin().await?;
    for advisory in &advisory_ids {
        assert_independent_of_row_order(*advisory, &tx).await?;
    }
    Ok(())
}

/// Both the materialized and live paths retain the statements explaining a regression.
#[test_context(TrustifyContext)]
#[rstest]
#[test_log::test(actix_web::test)]
async fn regression_evidence_and_query(
    ctx: &TrustifyContext,
    #[values("cdx", "spdx")] format: &str,
    #[values(false, true)] sboms_first: bool,
) -> anyhow::Result<()> {
    const BASE: &str = "scenarios/S28_fixed_then_regression";
    let extractors = Extractors::default();
    let ingest_advisory = async || -> anyhow::Result<()> {
        let advisory = ctx
            .ingest_document(&format!("{BASE}/vex/regression.json"))
            .await?;
        let tx = ctx.db.begin().await?;
        extractors
            .extract_for_advisory(Uuid::parse_str(&advisory.id)?, &tx)
            .await?;
        tx.commit().await?;
        Ok(())
    };
    if !sboms_first {
        ingest_advisory().await?;
    }
    let sbom = ctx
        .ingest_document(&format!("{BASE}/sbom/regression.{format}.json"))
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    extractors.extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;
    if sboms_first {
        ingest_advisory().await?;
    }

    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let result = service.correlate_sbom(sbom_id, false, &tx).await?;
    let node = if format == "cdx" {
        "regression"
    } else {
        "SPDXRef-regression"
    };
    let regression = result
        .verdicts
        .iter()
        .find(|v| v.component.node_id == node)
        .unwrap();
    assert_eq!(regression.status, VerdictStatus::Affected);
    assert!(regression.evidence.iter().any(|e| {
        e.assertion_status == ApiAssertionStatus::Affected
            && e.matched_value
                .as_ref()
                .is_some_and(|v| v.origin == AssertionOrigin::Stated)
    }));
    assert!(regression.evidence.iter().any(|e| {
        e.assertion_status == ApiAssertionStatus::Fixed
            && e.matched_value
                .as_ref()
                .is_some_and(|v| v.origin == AssertionOrigin::PublisherPolicy)
    }));

    for (version, major, status) in [
        (1, 9, Some(VerdictStatus::Affected)),
        (2, 9, Some(VerdictStatus::Fixed)),
        (3, 9, Some(VerdictStatus::Affected)),
        (4, 9, Some(VerdictStatus::Fixed)),
        (5, 9, Some(VerdictStatus::Fixed)),
        (3, 8, None),
    ] {
        let query = service
            .query_identifier(
                IdentifierRef {
                    kind: IdentifierKind::Purl,
                    value: format!(
                        "pkg:rpm/redhat/demo-regression@1.0-{version}.el{major}?arch=x86_64"
                    ),
                },
                &tx,
            )
            .await?;
        assert_eq!(
            query.verdicts.iter().map(|v| v.status).collect::<Vec<_>>(),
            status.into_iter().collect::<Vec<_>>()
        );
        if version == 3 && major == 9 {
            let matches = &query.verdicts[0].matches;
            assert!(
                matches
                    .iter()
                    .any(|m| m.status == ApiAssertionStatus::Affected
                        && m.value.origin == AssertionOrigin::Stated)
            );
            assert!(matches.iter().any(|m| m.status == ApiAssertionStatus::Fixed
                && m.value.origin == AssertionOrigin::PublisherPolicy));
        }
    }
    let identifier = IdentifierRef {
        kind: IdentifierKind::Purl,
        value: "pkg:rpm/redhat/demo-regression@1.0-3.el9?arch=x86_64".into(),
    };
    for (major, expected) in [(8, 0), (9, 1)] {
        let contextual = service
            .query_identifier_with(
                identifier.clone(),
                &crate::model::ResolutionRequest {
                    product_context: vec![IdentifierRef {
                        kind: IdentifierKind::Cpe,
                        value: format!("cpe:/o:redhat:enterprise_linux:{major}"),
                    }],
                    ..Default::default()
                },
                &tx,
            )
            .await?;
        assert_eq!(contextual.verdicts.len(), expected);
    }
    Ok(())
}

/// Provider aliases and temporary context re-resolve evidence without re-extraction.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn provider_aliases_and_context_preview(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use super::resolution::store;
    use crate::model::{ProviderAliasData, ResolutionRequest, SelectionReason};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    let tx = ctx.db.begin().await?;
    for provider in ["A", "B"] {
        store::save_alias(
            None,
            ProviderAliasData {
                provider: provider.into(),
                aliases: vec![crate::model::ProviderAliasIdentifier::Name(format!(
                    "Provider {provider}"
                ))],
            },
            &tx,
        )
        .await?;
    }
    tx.commit().await?;
    for file in ["cve/providers.json", "osv/generic.json"] {
        ctx.ingest_document(&format!("scenarios/S29_provider_weighting/{file}"))
            .await?;
    }
    let sbom = ctx
        .ingest_document("scenarios/S29_provider_weighting/sbom/providers.cdx.json")
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;
    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let rows = correlation_evidence::Entity::find()
        .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
        .all(&tx)
        .await?;
    let request = ResolutionRequest {
        include_explanation: true,
        node_id: Some("b-build".into()),
        ..Default::default()
    };
    let read = service
        .correlate_sbom_with(sbom_id, false, &request, &tx)
        .await?;
    let verdict = &read.verdicts[0];
    assert_eq!(verdict.status, VerdictStatus::NotAffected);
    assert!(verdict.resolution.has_conflict);
    assert_eq!(verdict.evidence.len(), 3);
    let trace = verdict.resolution.explanation.as_ref().unwrap();
    assert_eq!(trace.component_provider.provider.as_deref(), Some("B"));
    assert_eq!(trace.component_provider.source, "component supplier");
    assert_eq!(
        trace
            .evidence
            .iter()
            .filter(|e| e.provider.provider.as_deref() == Some("B"))
            .count(),
        1
    );
    assert_eq!(
        verdict.resolution.confidence,
        trace.evidence[0].match_confidence
    );
    assert_eq!(
        trace.deciding_criterion,
        SelectionReason::ProviderRelationship
    );
    let original_revision = trace.resolution_revision;
    let inherited = service
        .correlate_sbom_with(
            sbom_id,
            false,
            &ResolutionRequest {
                include_explanation: true,
                node_id: Some("inherited-build".into()),
                ..Default::default()
            },
            &tx,
        )
        .await?;
    let inherited_provider = &inherited.verdicts[0]
        .resolution
        .explanation
        .as_ref()
        .unwrap()
        .component_provider;
    assert_eq!(inherited_provider.provider.as_deref(), Some("A"));
    assert_eq!(inherited_provider.source, "product supplier");

    let temporary = ResolutionRequest {
        component_provider: Some("A".into()),
        ..request.clone()
    };
    let preview = service
        .correlate_sbom_with(sbom_id, false, &temporary, &tx)
        .await?;
    assert_eq!(preview.verdicts[0].status, VerdictStatus::Affected);
    let preview_trace = preview.verdicts[0].resolution.explanation.as_ref().unwrap();
    assert_eq!(preview_trace.component_provider.source, "request context");
    assert_ne!(preview_trace.resolution_revision, original_revision);
    let ordinary = service
        .correlate_sbom_with(sbom_id, false, &request, &tx)
        .await?;
    assert_eq!(ordinary.verdicts[0].status, VerdictStatus::NotAffected);
    super::projection::publish_for_test(sbom_id, &tx).await?;
    let counts = service.count_verdicts(&[sbom_id, sbom_id], &tx).await?;
    assert_eq!(counts[0], counts[1]);
    assert_eq!((counts[0].affected, counts[0].not_affected), (2, 1));
    assert_eq!(
        correlation_evidence::Entity::find()
            .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
            .all(&tx)
            .await?,
        rows
    );
    let query = service
        .query_identifier_with(
            IdentifierRef {
                kind: IdentifierKind::Purl,
                value: "pkg:generic/demo-weighting@1.0.0".into(),
            },
            &ResolutionRequest {
                include_explanation: true,
                component_provider: Some("B".into()),
                ..Default::default()
            },
            &tx,
        )
        .await?;
    assert_eq!(query.verdicts[0].status, VerdictStatus::NotAffected);
    assert_eq!(query.verdicts[0].matches.len(), 3);
    let aliases = store::list_aliases(&tx).await?;
    let alias = aliases.iter().find(|a| a.data.provider == "B").unwrap();
    let a = aliases.iter().find(|a| a.data.provider == "A").unwrap();
    let mut data = a.data.clone();
    data.aliases.extend(alias.data.aliases.clone());
    store::delete_alias(alias.id, &tx).await?;
    store::save_alias(Some(a.id), data, &tx).await?;
    let changed = service
        .correlate_sbom_with(sbom_id, false, &request, &tx)
        .await?;
    assert_eq!(changed.verdicts[0].status, VerdictStatus::Affected);
    super::projection::publish_for_test(sbom_id, &tx).await?;
    let changed_counts = service.count_verdicts(&[sbom_id], &tx).await?;
    assert_eq!(
        (changed_counts[0].affected, changed_counts[0].not_affected),
        (3, 0)
    );
    assert_ne!(
        changed.verdicts[0]
            .resolution
            .explanation
            .as_ref()
            .unwrap()
            .resolution_revision,
        original_revision
    );
    let evidence_after = correlation_evidence::Entity::find()
        .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
        .all(&tx)
        .await?;
    assert_eq!(evidence_after, rows);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_identifier_exposes_winning_advisory_id(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use super::resolution::store;
    use crate::model::ResolutionRequest;

    let tx = ctx.db.begin().await?;
    for provider in ["A", "B"] {
        store::save_alias(
            None,
            crate::model::ProviderAliasData {
                provider: provider.into(),
                aliases: vec![crate::model::ProviderAliasIdentifier::Name(format!(
                    "Provider {provider}"
                ))],
            },
            &tx,
        )
        .await?;
    }
    tx.commit().await?;

    let provider_a = ctx
        .ingest_document("scenarios/S29_provider_weighting/cve/providers.json")
        .await?;
    let provider_b = ctx
        .ingest_document("scenarios/S29_provider_weighting/osv/generic.json")
        .await?;
    let sbom = ctx
        .ingest_document("scenarios/S29_provider_weighting/sbom/providers.cdx.json")
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;

    let service = CorrelationService::default();
    let tx = ctx.db.begin().await?;
    let query = service
        .query_identifier_with(
            IdentifierRef {
                kind: IdentifierKind::Purl,
                value: "pkg:generic/demo-weighting@1.0.0".into(),
            },
            &ResolutionRequest {
                include_explanation: true,
                component_provider: Some("B".into()),
                ..Default::default()
            },
            &tx,
        )
        .await?;
    let actual = serde_json::to_value(query)?;

    assert_eq!(actual["verdicts"][0]["status"], "not_affected");
    assert_eq!(
        actual["verdicts"][0]["winning_advisory_id"],
        serde_json::Value::String(provider_a.id.clone())
    );
    assert_ne!(provider_a.id, provider_b.id);

    Ok(())
}

/// The evidence of a statement in a product lists that product, and how the component got into it.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn evidence_contexts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use crate::model::{ContextCategory, ContextSource, EvidenceContext};

    let sbom = ctx
        .ingest_document(
            "scenarios/S16_crossscheme_purlquery_golang/sbom_golang_rpm_storage3.cdx.json",
        )
        .await?;
    ctx.ingest_document("csaf/versionless/redhat.json").await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;

    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    let result = CorrelationService::default()
        .correlate_sbom(sbom_id, false, &tx)
        .await?;

    let contexts = result
        .verdicts
        .iter()
        .flat_map(|verdict| &verdict.evidence)
        .flat_map(|evidence| &evidence.contexts)
        .map(|context| EvidenceContext {
            // generated
            context_id: Uuid::nil(),
            ..context.clone()
        })
        .collect::<Vec<_>>();
    let storage = "cpe:2.3:a:redhat:storage:3:*:*:*:*:*:*:*".to_string();
    assert_eq!(
        contexts,
        [EvidenceContext {
            context_id: Uuid::nil(),
            name: "Red Hat Storage 3".into(),
            category: Some(ContextCategory::DefaultComponentOf),
            source: ContextSource::AncestorNode,
            distance: 1,
            node_identifier: storage.clone(),
            context_identifier: storage,
            confidence: 0.9,
        }]
    );

    Ok(())
}

/// The explanation reports the products a statement was matched in, and the component
/// identifiers confirming them.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn explanation_reports_contexts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use crate::model::{ContextSource, ResolutionRequest};

    let sbom = ctx
        .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4_assembly.cdx.json")
        .await?;
    ctx.ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json")
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;

    let tx = ctx.db.begin().await?;
    let request = ResolutionRequest {
        include_explanation: true,
        node_id: Some("comp-flip4-fw".into()),
        ..Default::default()
    };
    let read = CorrelationService::default()
        .correlate_sbom_with(sbom_id, false, &request, &tx)
        .await?;

    let mut contexts = read.verdicts[0]
        .resolution
        .explanation
        .as_ref()
        .unwrap()
        .evidence
        .iter()
        .flat_map(|e| &e.contexts)
        .map(|c| {
            (
                c.name.clone(),
                c.source,
                c.node_identifier.clone(),
                c.confidence,
            )
        })
        .collect::<Vec<_>>();
    contexts.sort_by(|a, b| a.2.cmp(&b.2));
    assert_eq!(
        contexts,
        vec![
            (
                "JBL Flip 4".to_string(),
                ContextSource::AncestorNode,
                "sku:050036337366".to_string(),
                0.9
            ),
            (
                "JBL Flip 4".to_string(),
                ContextSource::AncestorNode,
                "sku:6925281924439".to_string(),
                0.9
            ),
        ]
    );

    // how its confidence comes about
    let factors = read.verdicts[0]
        .resolution
        .explanation
        .as_ref()
        .unwrap()
        .evidence
        .iter()
        .map(|e| e.confidence_factors.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        factors,
        vec![vec![
            ConfidenceFactor::new(ConfidenceReason::ProductIdentifier, 1.0),
            ConfidenceFactor::new(
                ConfidenceReason::ProductConfirmed {
                    source: ContextSource::AncestorNode,
                    distance: 1,
                    source_factor: Some(0.9),
                    wildcard_factor: Some(1.0),
                },
                0.9
            ),
        ]]
    );
    Ok(())
}

/// The version fixing an OSV interval is offered as a remediation of the affected evidence, in the
/// evidence and in the explanation.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn osv_fixed_remediation(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use crate::model::{EvidenceRemediation, RemediationCategory, ResolutionRequest};

    let sbom = ctx
        .ingest_document("correlation/osv/hyper-0.14.1.cdx.json")
        .await?;
    ctx.ingest_document("osv/RUSTSEC-2021-0079.json").await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;

    let tx = ctx.db.begin().await?;
    let result = CorrelationService::default()
        .correlate_sbom_with(
            sbom_id,
            false,
            &ResolutionRequest {
                include_explanation: true,
                ..Default::default()
            },
            &tx,
        )
        .await?;

    let fix = vec![EvidenceRemediation {
        category: RemediationCategory::VendorFix,
        details: Some("Fixed in 0.14.10".into()),
        url: None,
    }];
    let [verdict] = result.verdicts.as_slice() else {
        panic!("expected one verdict: {:?}", result.verdicts);
    };
    assert_eq!(verdict.status, VerdictStatus::Affected);
    assert_eq!(
        verdict
            .evidence
            .iter()
            .map(|e| e.remediations.clone())
            .collect::<Vec<_>>(),
        vec![fix.clone()]
    );
    assert_eq!(
        verdict
            .resolution
            .explanation
            .as_ref()
            .unwrap()
            .evidence
            .iter()
            .map(|e| e.remediations.clone())
            .collect::<Vec<_>>(),
        vec![fix]
    );

    super::projection::publish_for_test(sbom_id, &tx).await?;
    // the SBOM list counts it
    assert_eq!(
        CorrelationService::default()
            .count_verdicts(&[sbom_id], &tx)
            .await?,
        vec![SbomVerdictCounts {
            verdict_freshness: super::projection::state(&[sbom_id], &tx)
                .await?
                .remove(&sbom_id)
                .unwrap(),
            freshness: super::freshness::for_sboms(&tx, &[sbom_id])
                .await?
                .remove(&sbom_id)
                .unwrap(),
            sbom_id,
            affected: 1,
            remediations: 1,
            ..Default::default()
        }]
    );
    Ok(())
}

/// A distribution's OSV record keeps its statements under its own ID, and names the upstream CVEs
/// on the verdict.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn osv_upstream(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use crate::model::{EvidenceRemediation, RemediationCategory};

    let sbom = ctx
        .ingest_document("correlation/osv/node-dompurify-debian-12.cdx.json")
        .await?;
    ctx.ingest_document("osv/DSA-5790-1.json").await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;

    let tx = ctx.db.begin().await?;
    let result = CorrelationService::default()
        .correlate_sbom(sbom_id, false, &tx)
        .await?;
    let verdicts = result
        .verdicts
        .iter()
        .map(|v| {
            (
                v.component.node_id.clone(),
                v.vulnerability.id.clone(),
                v.vulnerability.upstream.clone(),
                v.status,
                v.evidence
                    .iter()
                    .flat_map(|e| e.remediations.clone())
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        verdicts,
        vec![(
            "node-dompurify".to_string(),
            "DSA-5790-1".to_string(),
            vec![
                "CVE-2024-47875".to_string(),
                "DEBIAN-CVE-2024-47875".to_string()
            ],
            VerdictStatus::Affected,
            vec![EvidenceRemediation {
                category: RemediationCategory::VendorFix,
                details: Some("Fixed in 2.4.1+dfsg+~2.4.0-2".into()),
                url: None,
            }]
        )]
    );
    Ok(())
}

/// A Lightwell record that remediates many upstream vulnerabilities at once collapses to a single
/// verdict, and that verdict still names every upstream identifier.
///
/// `expected.json` for `lightwell_bundled_upstream_spring-expression` can only assert that exactly
/// one verdict key appears; this asserts the other half of the scenario — that collapsing 14
/// upstream IDs into one verdict is lossless. See that scenario's README.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn lightwell_bundled_upstream_spring_expression(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the bundled advisory and an SBOM whose component sits inside its range
    const BASE: &str = "scenarios/lightwell_bundled_upstream_spring-expression";
    const ADVISORY: &str = "RHLW-2026-25544e781d50b856";
    ctx.ingest_document(&format!("{BASE}/advisories/{ADVISORY}.json"))
        .await?;
    let sbom = ctx
        .ingest_document(&format!(
            "{BASE}/sbom_bundled_upstream_spring-expression.cdx.json"
        ))
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
    tx.commit().await?;

    // When the SBOM is correlated
    let tx = ctx.db.begin().await?;
    let verdicts = CorrelationService::default()
        .correlate_sbom(sbom_id, false, &tx)
        .await?
        .verdicts;

    // Then each affected component carries one verdict, under the advisory's own ID, naming all
    // 14 upstream identifiers: 7 CVE and 7 GHSA.
    let mut affected = verdicts
        .iter()
        .map(|verdict| {
            let mut upstream = verdict.vulnerability.upstream.clone();
            upstream.sort();
            (
                verdict.component.node_id.as_str(),
                verdict.vulnerability.id.as_str(),
                verdict.status,
                upstream,
            )
        })
        .collect::<Vec<_>>();
    // `VerdictStatus` is not `Ord`; the node/vulnerability pair already orders these uniquely.
    affected.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));

    let upstream = [
        "CVE-2023-20860",
        "CVE-2023-20861",
        "CVE-2023-20863",
        "CVE-2024-22243",
        "CVE-2024-38808",
        "CVE-2024-38816",
        "CVE-2025-41249",
        "GHSA-564r-hj7v-mcr5",
        "GHSA-7phw-cxx7-q9vq",
        "GHSA-9cmq-m9j5-mvww",
        "GHSA-ccgv-vj62-xf9h",
        "GHSA-cx7f-g6mp-7hqm",
        "GHSA-jmp9-x22r-554x",
        "GHSA-wxqc-pxw9-g2p8",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(
        affected,
        vec![
            (
                "spring-expression-5.3.17",
                ADVISORY,
                VerdictStatus::Affected,
                upstream.clone()
            ),
            (
                "spring-expression-5.3.18",
                ADVISORY,
                VerdictStatus::Affected,
                upstream
            ),
        ]
    );
    Ok(())
}

/// Lightwell NuGet uses the ecosystem/name spelling; ordinary OSV retains both candidates.
/// This is not general case-insensitive matching: other spellings remain distinct identities.
#[test_context(TrustifyContext)]
#[rstest]
#[case::ordinary("NuGet", &["PowerShell", "powershell"])]
#[case::lightwell("Red Hat Lightwell:NuGet", &["PowerShell"])]
#[test_log::test(actix_web::test)]
async fn osv_nuget_inferred_spelling(
    ctx: &TrustifyContext,
    #[case] ecosystem: &str,
    #[case] expected_names: &[&str],
    #[values(false, true)] explicit_versions: bool,
    #[values(false, true)] sbom_first: bool,
) -> anyhow::Result<()> {
    use crate::extractor::purl::PurlExtractor;
    use serde_json::json;
    use trustify_entity::{base_purl, purl_status, qualified_purl};

    const REPOSITORY: &str = "https://vendor.example/nuget";
    let mut affected = json!({"package": {
        "ecosystem": ecosystem,
        "name": "PowerShell",
        "purl": "pkg:nuget/powershell?repository_url=https:%2F%2Fvendor.example%2Fnuget"
    }});
    if explicit_versions {
        affected["versions"] = json!(["1.0.0"]);
    } else {
        affected["ranges"] = json!([{
            "type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]
        }]);
    }
    let osv = json!({
        "id": "OSV-NUGET-SPELLING", "modified": "2026-01-01T00:00:00Z",
        "affected": [affected]
    });
    let mut components = vec![];
    for name in ["PowerShell", "powershell", "POWERSHELL"] {
        for version in ["0.9.0", "1.0.0", "2.0.0"] {
            components.push(json!({
                "type": "library", "bom-ref": format!("{name}-{version}"), "name": name,
                "version": version, "purl": format!("pkg:nuget/{name}@{version}")
            }));
        }
    }
    let cdx = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": format!("urn:uuid:{}", Uuid::new_v4()),
        "components": components
    });
    let (advisory, sbom) = if sbom_first {
        let sbom = ctx.ingest_json(cdx).await?;
        (ctx.ingest_json(osv).await?, sbom)
    } else {
        let advisory = ctx.ingest_json(osv).await?;
        (advisory, ctx.ingest_json(cdx).await?)
    };
    assert!(advisory.warnings.is_empty(), "{:?}", advisory.warnings);
    assert!(sbom.warnings.is_empty(), "{:?}", sbom.warnings);
    let advisory_id = Uuid::parse_str(&advisory.id)?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let stored = purl_status::Entity::find()
        .filter(purl_status::Column::AdvisoryId.eq(advisory_id))
        .find_also_related(base_purl::Entity)
        .all(&ctx.db)
        .await?;
    assert_eq!(stored.len(), expected_names.len());
    assert_eq!(
        stored
            .iter()
            .map(|(_, base)| base.as_ref().unwrap().name.as_str())
            .collect::<HashSet<_>>(),
        expected_names.iter().copied().collect()
    );
    if ecosystem == "Red Hat Lightwell:NuGet" {
        // Preserve qualifiers in storage without asserting repository-aware matching.
        let qualified = qualified_purl::Entity::find_by_id(stored[0].0.qualified_purl_id.unwrap())
            .one(&ctx.db)
            .await?
            .unwrap();
        assert_eq!(
            qualified
                .qualifiers
                .0
                .get("repository_url")
                .map(String::as_str),
            Some(REPOSITORY)
        );
    }
    assert!(
        correlation_evidence::Entity::find()
            .all(&ctx.db)
            .await?
            .is_empty()
    );
    let extractors = Extractors::new(vec![Box::new(PurlExtractor)]);
    let tx = ctx.db.begin().await?;
    if sbom_first {
        extractors.extract_for_advisory(advisory_id, &tx).await?;
    } else {
        extractors.extract_for_sbom(sbom_id, &tx).await?;
    }
    tx.commit().await?;
    let rows = correlation_evidence::Entity::find()
        .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
        .all(&ctx.db)
        .await?;
    let expected_nodes = expected_names
        .iter()
        .map(|name| format!("{name}-1.0.0"))
        .collect::<HashSet<_>>();
    assert_eq!(
        rows.iter()
            .map(|r| r.node_id.clone())
            .collect::<HashSet<_>>(),
        expected_nodes
    );
    assert!(
        rows.iter()
            .all(|r| r.extractor == "purl" && r.advisory_id == advisory_id)
    );
    let tx = ctx.db.begin().await?;
    let service = CorrelationService::default();
    let result = service.correlate_sbom(sbom_id, false, &tx).await?;
    assert_eq!(
        result
            .verdicts
            .iter()
            .map(|v| v.component.node_id.clone())
            .collect::<HashSet<_>>(),
        expected_nodes
    );
    assert!(
        result
            .verdicts
            .iter()
            .all(|v| v.status == VerdictStatus::Affected)
    );
    let query = service
        .query_identifier(
            IdentifierRef {
                kind: IdentifierKind::Purl,
                value: "pkg:nuget/PowerShell@1.0.0".into(),
            },
            &tx,
        )
        .await?;
    assert_eq!(query.verdicts.len(), 1);
    Ok(())
}

/// Array parameters of empty lookups select nothing, like an empty `IN` list.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn empty_lookups(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let tx = ctx.db.begin().await?;
    assert_eq!(super::load_advisory_names(&[], &tx).await?.len(), 0);
    assert_eq!(super::load_vulnerability_titles(&[], &tx).await?.len(), 0);
    assert_eq!(super::load_scores(&[], &[], &tx).await?.len(), 0);
    Ok(())
}
