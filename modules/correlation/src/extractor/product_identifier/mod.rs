//! Correlation by product identifier (SKU, model number, serial number):
//! `sbom_node_product_identifier` ↔ `advisory_vulnerability_product_identifier`.
//!
//! Advisory values may contain CSAF glob wildcards (see [`wildcard`]).

pub mod wildcard;

use super::{
    AdvisoryMatches, Assertion, ComponentMatch, Extractor, NodeIdentifier, NodeMatch, NodeRef,
    advisory_cursor::matching_nodes, current_advisory, indexed,
};
use crate::{
    error::Error,
    model::{ConfidenceFactor, ConfidenceReason, IdentifierKind, IdentifierRef, MatchedValue},
};
use futures_util::TryStreamExt;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    QueryFilter, QueryTrait, sea_query::Expr,
};
use std::collections::{BTreeSet, HashMap};
use tracing::{Instrument, info_span, instrument};
use trustify_entity::{
    advisory_vulnerability_product_identifier::{self, ProductIdentifierType},
    query::ForNodes,
    sbom_node_product_identifier, version_range,
};
use uuid::Uuid;
use wildcard::{csaf_glob_matches, csaf_glob_to_like, has_wildcards};

/// Extracts correlation evidence by matching SBOM product identifiers
/// (SKU, model number, serial number) against advisory product identifiers.
pub struct ProductIdentifierExtractor;

/// ID of the extractor, and type of its evidence.
const ID: &str = "product_identifier";

pub(crate) const CONFIDENCE: f64 = 1.0;

/// Map an identifier kind to a product identifier type, if it is one.
fn identifier_type(kind: IdentifierKind) -> Option<ProductIdentifierType> {
    match kind {
        IdentifierKind::Sku => Some(ProductIdentifierType::Sku),
        IdentifierKind::ModelNumber => Some(ProductIdentifierType::ModelNumber),
        IdentifierKind::SerialNumber => Some(ProductIdentifierType::SerialNumber),
        IdentifierKind::Digest | IdentifierKind::Purl | IdentifierKind::Cpe => None,
    }
}

/// The version ranges of advisory product identifiers, by ID.
type Ranges = HashMap<Uuid, version_range::Model>;

/// The assertion of an advisory product identifier. The identifier names a product, its versions
/// are the ones of the product's version range, checked against the node's version.
fn assertion(ap: &advisory_vulnerability_product_identifier::Model, ranges: &Ranges) -> Assertion {
    let mut matched_value = MatchedValue::new(ap.value.clone());
    matched_value.ranges = ap
        .version_range_id
        .and_then(|id| ranges.get(&id))
        .map(|range| range.clone().into())
        .into_iter()
        .collect();
    Assertion {
        source_assertions: [super::SourceAssertionRef::ProductIdentifier(ap.id)].into(),
        extractor: ID,
        advisory_id: ap.advisory_id,
        vulnerability_id: ap.vulnerability_id.clone(),
        status: ap.status,
        confidence: CONFIDENCE,
        factors: vec![ConfidenceFactor::new(
            ConfidenceReason::ProductIdentifier,
            CONFIDENCE,
        )],
        matched_value,
        context_id: ap.assertion_context_id,
        requires_context: false,
        version_range_id: ap.version_range_id,
    }
}

/// Load the version ranges of advisory product identifiers.
async fn load_ranges<'a>(
    rows: impl IntoIterator<Item = &'a advisory_vulnerability_product_identifier::Model>,
    connection: &impl ConnectionTrait,
) -> Result<Ranges, Error> {
    let ids = rows
        .into_iter()
        .filter_map(|row| row.version_range_id)
        .collect::<BTreeSet<_>>();
    if ids.is_empty() {
        return Ok(Ranges::new());
    }
    Ok(version_range::Entity::find()
        .filter(version_range::Column::Id.is_in(ids))
        .all(connection)
        .instrument(info_span!("loading product version ranges"))
        .await?
        .into_iter()
        .map(|range| (range.id, range))
        .collect())
}

#[async_trait::async_trait]
impl Extractor for ProductIdentifierExtractor {
    fn id(&self) -> &'static str {
        ID
    }

    #[instrument(
        skip(self, nodes, tx),
        fields(nodes = ?nodes.map(<[_]>::len)),
        err(level = tracing::Level::INFO)
    )]
    async fn sbom_identifiers(
        &self,
        sbom_id: Uuid,
        nodes: Option<&[&str]>,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<NodeIdentifier>, Error> {
        let rows = sbom_node_product_identifier::Entity::find()
            .filter(sbom_node_product_identifier::Column::SbomId.eq(sbom_id))
            .for_nodes(nodes)
            .all(tx)
            .await?;

        Ok(rows
            .into_iter()
            .map(|row| NodeIdentifier {
                identifier: IdentifierRef {
                    kind: row.identifier_type.into(),
                    value: row.value,
                },
                node: NodeRef {
                    sbom_id: row.sbom_id,
                    node_id: row.node_id,
                },
            })
            .collect())
    }

    /// Look up advisory product identifiers by value, exactly and by CSAF glob patterns.
    ///
    /// Indexes the SKU, model number and serial number identifiers by value, then:
    ///
    /// 1. Exact values: loads all advisory rows having one of the values, in chunks.
    /// 2. Patterns: loads all advisory rows whose value contains a wildcard (`*`, `?`), across all
    ///    advisories, and matches each against every identifier value in memory.
    ///
    /// In both cases, the identifier type must be equal (a SKU only matches a SKU).
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn match_identifiers(
        &self,
        components: &[Vec<IdentifierRef>],
        tx: &DatabaseTransaction,
    ) -> Result<Vec<ComponentMatch>, Error> {
        // value -> [(component, type)]
        let mut value_map = HashMap::<&str, Vec<(usize, ProductIdentifierType)>>::new();
        for (idx, identifier) in indexed(components) {
            if let Some(id_type) = identifier_type(identifier.kind) {
                value_map
                    .entry(identifier.value.as_str())
                    .or_default()
                    .push((idx, id_type));
            }
        }

        if value_map.is_empty() {
            return Ok(Vec::new());
        }

        let values = value_map.keys().copied().collect::<Vec<_>>();
        let exact = load_product_identifiers_by_values(&values, tx).await?;
        let wildcards = load_wildcard_product_identifiers(tx).await?;
        let ranges = load_ranges(exact.iter().chain(&wildcards), tx).await?;

        let mut result = Vec::new();
        let mut push_matches =
            |ap: &advisory_vulnerability_product_identifier::Model,
             entries: &[(usize, ProductIdentifierType)]| {
                for (idx, id_type) in entries {
                    if *id_type == ap.identifier_type {
                        result.push(ComponentMatch {
                            component: *idx,
                            assertion: assertion(ap, &ranges),
                        });
                    }
                }
            };

        for ap in &exact {
            if let Some(entries) = value_map.get(ap.value.as_str()) {
                push_matches(ap, entries);
            }
        }

        for ap in &wildcards {
            for (value, entries) in &value_map {
                if csaf_glob_matches(&ap.value, value) {
                    push_matches(ap, entries);
                }
            }
        }

        Ok(result)
    }

    /// Look up an advisory's exact values and CSAF globs in one query per identifier type.
    async fn match_advisory<'a>(
        &'a self,
        advisory_id: Uuid,
        tx: &'a DatabaseTransaction,
    ) -> Result<AdvisoryMatches<'a>, Error> {
        self.match_advisory_configured(advisory_id, tx, Default::default())
            .await
    }

    #[instrument(skip(self, tx), err(level = tracing::Level::INFO))]
    async fn match_advisory_configured<'a>(
        &'a self,
        advisory_id: Uuid,
        tx: &'a DatabaseTransaction,
        config: crate::service::tuning::AdvisoryMatchConfig,
    ) -> Result<AdvisoryMatches<'a>, Error> {
        let advisory_pids = advisory_vulnerability_product_identifier::Entity::find()
            .filter(advisory_vulnerability_product_identifier::Column::AdvisoryId.eq(advisory_id))
            .all(tx)
            .instrument(info_span!("loading advisory product identifiers"))
            .await?;
        if advisory_pids.is_empty() {
            return Ok(Box::pin(futures_util::stream::empty()));
        }

        let ranges = load_ranges(&advisory_pids, tx).await?;
        let mut by_type = HashMap::<_, ProductAssertions>::new();
        for assertion in advisory_pids {
            let typed = by_type.entry(assertion.identifier_type).or_default();
            let by_value = if has_wildcards(&assertion.value) {
                &mut typed.globs
            } else {
                &mut typed.exact
            };
            by_value
                .entry(assertion.value.clone())
                .or_default()
                .push(assertion);
        }

        let candidates = by_type
            .iter()
            .fold(Condition::any(), |condition, (&kind, assertions)| {
                use sbom_node_product_identifier::Column;
                let mut values = Condition::any();
                if !assertions.exact.is_empty() {
                    values = values.add(Expr::cust_with_exprs(
                        "$1 = ANY($2::text[])",
                        [
                            Expr::col(Column::Value),
                            Expr::val(assertions.exact.keys().cloned().collect::<Vec<_>>()),
                        ],
                    ));
                }
                if !assertions.globs.is_empty() {
                    let patterns = assertions
                        .globs
                        .keys()
                        .map(|pattern| csaf_glob_to_like(pattern))
                        .collect::<Vec<_>>();
                    values = values.add(Expr::cust_with_exprs(
                        "$1 LIKE ANY($2::text[])",
                        [Expr::col(Column::Value), Expr::val(patterns)],
                    ));
                }
                condition.add(
                    Condition::all()
                        .add(Column::IdentifierType.eq(kind))
                        .add(values),
                )
            });

        let rows = matching_nodes(
            "advisory_product_identifier",
            sbom_node_product_identifier::Entity::find()
                .filter(candidates)
                .build(DbBackend::Postgres),
            |row: &sbom_node_product_identifier::Model| (row.sbom_id, &row.node_id),
            tx,
            config.fetch_rows,
        )
        .await?;
        Ok(Box::pin(rows.map_ok(move |candidates| {
            let mut result = Vec::new();
            for candidate in candidates {
                let Some(assertions) = by_type.get(&candidate.identifier_type) else {
                    continue;
                };
                let matching = assertions
                    .exact
                    .get(&candidate.value)
                    .into_iter()
                    .flatten()
                    .chain(
                        assertions
                            .globs
                            .iter()
                            .filter(|(pattern, _)| csaf_glob_matches(pattern, &candidate.value))
                            .flat_map(|(_, entries)| entries),
                    );
                for ap in matching {
                    result.push(NodeMatch {
                        node: NodeRef {
                            sbom_id: candidate.sbom_id,
                            node_id: candidate.node_id.clone(),
                        },
                        assertion: assertion(ap, &ranges),
                    });
                }
            }
            result
        })))
    }
}

#[derive(Default)]
struct ProductAssertions {
    exact: HashMap<String, Vec<advisory_vulnerability_product_identifier::Model>>,
    globs: HashMap<String, Vec<advisory_vulnerability_product_identifier::Model>>,
}

/// Load advisory_vulnerability_product_identifier rows matching any of the given values.
async fn load_product_identifiers_by_values(
    values: &[&str],
    connection: &impl ConnectionTrait,
) -> Result<Vec<advisory_vulnerability_product_identifier::Model>, Error> {
    let mut results = Vec::new();
    for chunk in values.chunks(5000) {
        let rows = advisory_vulnerability_product_identifier::Entity::find()
            .filter(
                advisory_vulnerability_product_identifier::Column::Value
                    .is_in(chunk.iter().copied()),
            )
            .filter(current_advisory(
                advisory_vulnerability_product_identifier::Column::AdvisoryId,
            ))
            .all(connection)
            .instrument(info_span!("loading product identifiers by value"))
            .await?;
        results.extend(rows);
    }
    Ok(results)
}

// ponytail: loads all wildcard rows globally; add boolean column/index if table grows large
/// Load advisory product identifier rows whose value contains CSAF glob wildcards.
async fn load_wildcard_product_identifiers(
    connection: &impl ConnectionTrait,
) -> Result<Vec<advisory_vulnerability_product_identifier::Model>, Error> {
    Ok(advisory_vulnerability_product_identifier::Entity::find()
        .filter(
            Condition::any()
                .add(advisory_vulnerability_product_identifier::Column::Value.like("%*%"))
                .add(advisory_vulnerability_product_identifier::Column::Value.like("%?%")),
        )
        .filter(current_advisory(
            advisory_vulnerability_product_identifier::Column::AdvisoryId,
        ))
        .all(connection)
        .instrument(info_span!("loading wildcard product identifiers"))
        .await?)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{extractor::Extractors, model::ContextSource as ApiContextSource};
    use sea_orm::{FromQueryResult, QueryOrder, TransactionTrait};
    use serde_json::{Value, json};
    use test_context::test_context;
    use test_log::test;
    use trustify_entity::{
        correlation_evidence::{self, AssertionStatus},
        correlation_evidence_context,
        correlation_evidence_context::ContextSource,
        correlation_evidence_detail,
    };
    use trustify_test_context::{TrustifyContext, document_bytes};

    const EXTRACTOR_ID: &str = "product_identifier";

    fn extractors() -> Extractors {
        Extractors::new(vec![Box::new(ProductIdentifierExtractor)])
    }

    async fn extract_for_sbom(ctx: &TrustifyContext, sbom_id: Uuid) -> anyhow::Result<usize> {
        let tx = ctx.db.begin().await?;
        let count = extractors().extract_for_sbom(sbom_id, &tx).await?;
        tx.commit().await?;
        Ok(count)
    }

    async fn extract_for_advisory(
        ctx: &TrustifyContext,
        advisory_id: Uuid,
    ) -> anyhow::Result<usize> {
        let tx = ctx.db.begin().await?;
        let count = extractors().extract_for_advisory(advisory_id, &tx).await?;
        tx.commit().await?;
        Ok(count)
    }

    /// The evidence of an SBOM, by node: vulnerability, status, confidence, the matched value and
    /// context links.
    async fn evidence_of(ctx: &TrustifyContext, sbom_id: Uuid) -> anyhow::Result<Vec<Evidence>> {
        let mut result = Vec::new();
        for evidence in correlation_evidence_detail::Entity::find()
            .filter(correlation_evidence_detail::Column::SbomId.eq(sbom_id))
            .filter(correlation_evidence_detail::Column::Extractor.eq(EXTRACTOR_ID))
            .order_by_asc(correlation_evidence_detail::Column::NodeId)
            .order_by_asc(correlation_evidence_detail::Column::VulnerabilityId)
            .all(&ctx.db)
            .await?
        {
            let links =
                correlation_evidence_context::Model::find_by_statement(trustify_common::db::sql(
                    "SELECT evidence_id, context_id, source::text, distance, node_identifier, \
                 context_identifier, confidence FROM correlation_evidence_context_detail \
                 WHERE evidence_id=$1 ORDER BY node_identifier, context_identifier",
                    [evidence.id.into()],
                ))
                .all(&ctx.db)
                .await?
                .into_iter()
                .map(|link| {
                    (
                        link.source,
                        link.node_identifier,
                        link.context_identifier,
                        link.confidence,
                    )
                })
                .collect();
            result.push(Evidence {
                node_id: evidence.node_id,
                vulnerability_id: evidence.vulnerability_id,
                status: evidence.status,
                confidence: evidence.confidence,
                factors: serde_json::from_value(evidence.confidence_factors)?,
                matched_value: evidence.matched_value.unwrap_or_default(),
                links,
            });
        }
        Ok(result)
    }

    /// An evidence row, as compared by the tests.
    #[derive(Debug, PartialEq)]
    struct Evidence {
        node_id: String,
        vulnerability_id: String,
        status: AssertionStatus,
        confidence: f64,
        factors: Vec<ConfidenceFactor>,
        matched_value: Value,
        links: Vec<(ContextSource, String, String, f64)>,
    }

    /// The factors of a product identifier match, in a confirmed or unconfirmed product.
    fn factors(product: Option<ConfidenceFactor>) -> Vec<ConfidenceFactor> {
        let mut factors = vec![ConfidenceFactor::new(
            ConfidenceReason::ProductIdentifier,
            1.0,
        )];
        factors.extend(product);
        factors
    }

    /// The factor of a product confirmed by the parent's SKUs.
    fn by_parent() -> Option<ConfidenceFactor> {
        Some(ConfidenceFactor::new(
            ConfidenceReason::ProductConfirmed {
                source: ApiContextSource::AncestorNode,
                distance: 1,
                source_factor: Some(0.9),
                wildcard_factor: Some(1.0),
            },
            0.9,
        ))
    }

    /// The factor of a product nothing confirms.
    fn not_confirmed() -> Option<ConfidenceFactor> {
        Some(ConfidenceFactor::new(
            ConfidenceReason::ProductNotConfirmed,
            0.7,
        ))
    }

    /// The SKUs of the JBL Flip 4 in HBSA-2025-0003, as recorded on an unconfirmed context link.
    const FLIP4_SKUS: &str = "sku:050036336109, sku:050036336116, sku:050036336123, \
        sku:050036336130, sku:050036336147, sku:050036337366, sku:050036337373, sku:050036337380, \
        sku:050036337397, sku:050036337403, sku:050036337441, sku:6925281922404, sku:6925281922411, \
        sku:6925281922428, sku:6925281922435, sku:6925281922442, sku:6925281924408, sku:6925281924415, \
        sku:6925281924422, sku:6925281924439, sku:6925281924446, sku:6925281924545";

    /// The matched value of model number `Flip 4`, for firmware below 4.1.0 or exactly 4.1.0.
    fn flip4(fixed: bool) -> Value {
        let range = match fixed {
            false => json!({"scheme": "semver", "high": {"version": "4.1.0", "inclusive": false}}),
            true => json!({
                "scheme": "generic",
                "low": {"version": "4.1.0", "inclusive": true},
                "high": {"version": "4.1.0", "inclusive": true},
            }),
        };
        json!({"origin": "stated", "identifier": "Flip 4", "ranges": [range]})
    }

    /// Ingest an S19 SBOM and advisory, and extract the evidence of the SBOM.
    async fn s19(ctx: &TrustifyContext, sbom: &str, advisory: &str) -> anyhow::Result<Uuid> {
        let sbom = ctx
            .ingest_document(&format!("scenarios/S19_sku_correlation/sbom/{sbom}"))
            .await?;
        ctx.ingest_document(&format!("scenarios/S19_sku_correlation/vex/{advisory}"))
            .await?;
        let sbom_id = Uuid::parse_str(&sbom.id)?;
        extract_for_sbom(ctx, sbom_id).await?;
        Ok(sbom_id)
    }

    /// Only the firmware is affected, not the device it is installed on. Contained in the device,
    /// the device's SKUs confirm the product the statement is about. The firmware's version is
    /// below 4.1.0, so the statement of the fixed 4.1.0 doesn't apply.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn sku_confirms_firmware_in_assembly(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = s19(ctx, "jbl_flip4_assembly.cdx.json", "hbsa-2025-0003.json").await?;

        let link = |sku: &str| {
            (
                ContextSource::AncestorNode,
                format!("sku:{sku}"),
                format!("sku:{sku}"),
                0.9,
            )
        };
        assert_eq!(
            evidence_of(ctx, sbom_id).await?,
            vec![Evidence {
                node_id: "comp-flip4-fw".into(),
                vulnerability_id: "CVE-2025-41725".into(),
                status: AssertionStatus::Affected,
                confidence: 0.9,
                factors: factors(by_parent()),
                matched_value: flip4(false),
                links: vec![link("050036337366"), link("6925281924439")],
            }]
        );

        Ok(())
    }

    /// The firmware 4.1.0 is only in the fixed statement.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn fixed_firmware_version(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = s19(
            ctx,
            "jbl_flip4_assembly_fw_4.1.0.cdx.json",
            "hbsa-2025-0003.json",
        )
        .await?;

        let link = |sku: &str| {
            (
                ContextSource::AncestorNode,
                format!("sku:{sku}"),
                format!("sku:{sku}"),
                0.9,
            )
        };
        assert_eq!(
            evidence_of(ctx, sbom_id).await?,
            vec![Evidence {
                node_id: "comp-flip4-fw".into(),
                vulnerability_id: "CVE-2025-41725".into(),
                status: AssertionStatus::Fixed,
                confidence: 0.9,
                factors: factors(by_parent()),
                matched_value: flip4(true),
                links: vec![link("050036337366"), link("6925281924439")],
            }]
        );

        Ok(())
    }

    /// Next to the device, nothing confirms the product the firmware is stated in.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn model_number_match(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = s19(ctx, "jbl_flip4.cdx.json", "hbsa-2025-0003.json").await?;

        assert_eq!(
            evidence_of(ctx, sbom_id).await?,
            vec![Evidence {
                node_id: "comp-flip4-fw".into(),
                vulnerability_id: "CVE-2025-41725".into(),
                status: AssertionStatus::Affected,
                confidence: 0.7,
                factors: factors(not_confirmed()),
                matched_value: flip4(false),
                links: vec![(
                    ContextSource::Unconfirmed,
                    String::new(),
                    FLIP4_SKUS.to_string(),
                    0.7
                )],
            }]
        );

        Ok(())
    }

    /// A product stated without a relationship is affected through its own SKU, in all versions.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn sku_of_device(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = s19(ctx, "jbl_flip5.cdx.json", "hbsa-2025-0002.json").await?;

        assert_eq!(
            evidence_of(ctx, sbom_id).await?,
            vec![Evidence {
                node_id: "comp-flip5-device".into(),
                vulnerability_id: "CVE-2024-2105".into(),
                status: AssertionStatus::Affected,
                confidence: 1.0,
                factors: factors(None),
                matched_value: json!({"origin": "stated", "identifier": "050036359160"}),
                links: vec![],
            }]
        );

        Ok(())
    }

    /// A node without a version is in no version range.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn no_version_no_range(ctx: &TrustifyContext) -> anyhow::Result<()> {
        use crate::extractor::version::retain_in_range;

        let sbom = ctx
            .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
            .await?;
        let advisory = ctx
            .ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json")
            .await?;
        let sbom_id = Uuid::parse_str(&sbom.id)?;

        let tx = ctx.db.begin().await?;
        let matches = ProductIdentifierExtractor
            .match_advisory(Uuid::parse_str(&advisory.id)?, &tx)
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .filter(|m| m.node.sbom_id == sbom_id)
            .map(|m| {
                (
                    NodeRef {
                        sbom_id,
                        // no package, so no version
                        node_id: "unknown".into(),
                    },
                    m.assertion,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 2);
        assert_eq!(retain_in_range(matches, &tx).await?, vec![]);

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn extract_for_advisory_finds_matches(ctx: &TrustifyContext) -> anyhow::Result<()> {
        const ADVISORY: &str = "scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json";
        let sbom = ctx
            .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
            .await?;
        let advisory = ctx.ingest_document(ADVISORY).await?;
        // A second advisory reports the same product and therefore the same context links.
        let mut other_advisory: Value = serde_json::from_slice(&document_bytes(ADVISORY).await?)?;
        other_advisory["document"]["tracking"]["id"] = json!("HBSA-2025-0003-copy");
        let other_advisory = ctx.ingest_json(other_advisory).await?;

        let sbom_id = Uuid::parse_str(&sbom.id)?;
        for advisory in [advisory, other_advisory] {
            let count = extract_for_advisory(ctx, Uuid::parse_str(&advisory.id)?).await?;
            assert!(count > 0, "should produce evidence from advisory direction");
        }

        let evidence = correlation_evidence::Entity::find()
            .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
            .filter(correlation_evidence::Column::Extractor.eq(EXTRACTOR_ID))
            .all(&ctx.db)
            .await?;
        let [first, second] = evidence.as_slice() else {
            anyhow::bail!("expected one evidence row per advisory");
        };
        assert!(first.context_set_id.is_some());
        assert!(second.context_set_id.is_some());
        assert_ne!(first.context_set_id, second.context_set_id);

        let expanded = evidence_of(ctx, sbom_id).await?;
        assert_eq!(expanded.len(), 2);
        assert!(!expanded[0].links.is_empty());
        assert_eq!(expanded[0].links, expanded[1].links);

        Ok(())
    }

    /// Both directions must produce the same evidence rows (same deterministic IDs).
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn both_directions_produce_same_evidence(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom = ctx
            .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
            .await?;
        let advisory = ctx
            .ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0003.json")
            .await?;

        let sbom_id = Uuid::parse_str(&sbom.id)?;
        let advisory_id = Uuid::parse_str(&advisory.id)?;

        let load = || async {
            let mut ids = correlation_evidence::Entity::find()
                .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
                .all(&ctx.db)
                .await?
                .into_iter()
                .map(|e| e.id)
                .collect::<Vec<_>>();
            ids.sort();
            Ok::<_, anyhow::Error>(ids)
        };

        extract_for_sbom(ctx, sbom_id).await?;
        let from_sbom = load().await?;
        assert!(!from_sbom.is_empty());

        extract_for_advisory(ctx, advisory_id).await?;
        assert_eq!(from_sbom, load().await?);

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn no_match_without_advisory(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom = ctx
            .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
            .await?;
        let sbom_id = Uuid::parse_str(&sbom.id)?;

        let count = extract_for_sbom(ctx, sbom_id).await?;
        assert_eq!(count, 0, "no advisory means no matches");

        Ok(())
    }

    /// The wildcard model number matches the firmware; the wildcard SKU of the device series is
    /// what would have confirmed it.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn wildcard_model_number_match_from_sbom(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = s19(ctx, "jbl_flip4.cdx.json", "hbsa-2025-0004.json").await?;

        assert_eq!(
            evidence_of(ctx, sbom_id).await?,
            vec![Evidence {
                node_id: "comp-flip4-fw".into(),
                vulnerability_id: "CVE-2026-50001".into(),
                status: AssertionStatus::Affected,
                confidence: 0.7,
                factors: factors(not_confirmed()),
                matched_value: json!({
                    "origin": "stated",
                    "identifier": "Flip ?",
                    "ranges": [{"scheme": "semver", "high": {"version": "5.0.0", "inclusive": false}}],
                }),
                links: vec![(
                    ContextSource::Unconfirmed,
                    String::new(),
                    "sku:6925281*".to_string(),
                    0.7
                )],
            }]
        );

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn wildcard_match_from_advisory(ctx: &TrustifyContext) -> anyhow::Result<()> {
        ctx.ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
            .await?;
        let advisory = ctx
            .ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0004.json")
            .await?;

        let advisory_id = Uuid::parse_str(&advisory.id)?;

        let count = extract_for_advisory(ctx, advisory_id).await?;
        assert!(
            count > 0,
            "wildcard advisory patterns should match SBOM values"
        );

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn overlapping_advisory_patterns_match_each_source_once(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        use trustify_common::db::sql;

        let sbom = ctx
            .ingest_document("scenarios/S19_sku_correlation/sbom/jbl_flip4.cdx.json")
            .await?;
        let advisory = ctx
            .ingest_document("scenarios/S19_sku_correlation/vex/hbsa-2025-0004.json")
            .await?;
        let sbom_id = Uuid::parse_str(&sbom.id)?;
        let advisory_id = Uuid::parse_str(&advisory.id)?;
        let tx = ctx.db.begin().await?;
        tx.execute_raw(sql(
            "INSERT INTO sbom_node_product_identifier (sbom_id, node_id, identifier_type, value) \
             VALUES ($1, 'test-sku', 'sku', 'test-literal%_42'), \
                    ($1, 'test-serial', 'serial_number', 'test-literal%_42'), \
                    ($1, 'test-other', 'sku', 'test-literalAB42')",
            [sbom_id.into()],
        ))
        .await?;
        tx.execute_raw(sql(
            "INSERT INTO advisory_vulnerability_product_identifier \
                 (id, advisory_id, vulnerability_id, status, identifier_type, value) \
             SELECT gen_random_uuid(), $1, 'test-vulnerability', 'affected', 'sku', value \
             FROM unnest(ARRAY['test-literal%_42', 'test-literal%_*', 'test-literal%_4?']) AS p(value)",
            [advisory_id.into()],
        ))
        .await?;

        let mut matches = ProductIdentifierExtractor
            .match_advisory(advisory_id, &tx)
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .filter(|m| m.assertion.vulnerability_id == "test-vulnerability")
            .map(|m| (m.node.node_id, m.assertion.matched_value.identifier))
            .collect::<Vec<_>>();
        matches.sort();
        assert_eq!(
            matches,
            ["test-literal%_*", "test-literal%_42", "test-literal%_4?"]
                .map(|value| ("test-sku".to_string(), value.to_string())),
        );
        Ok(())
    }
}
