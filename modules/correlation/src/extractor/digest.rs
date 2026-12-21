//! Correlation by digest: `sbom_node_checksum` ↔ `advisory_vulnerability_hash`.

use super::{
    AdvisoryMatches, Assertion, ComponentMatch, Extractor, NodeIdentifier, NodeMatch, NodeRef,
    advisory_cursor::matching_nodes, current_advisory, indexed,
};
use crate::{
    error::Error,
    model::{ConfidenceFactor, ConfidenceReason, IdentifierKind, IdentifierRef, MatchedValue},
};
use futures_util::TryStreamExt;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter};
use std::collections::HashMap;
use tracing::{Instrument, info_span, instrument};
use trustify_common::{db::sql, hashing::normalize_algorithm};
use trustify_entity::{advisory_vulnerability_hash, query::ForNodes, sbom_node_checksum};
use uuid::Uuid;

/// Extracts correlation evidence by matching checksums/digests.
///
/// Identifier values use the format `<algorithm>:<value>`, with a normalized algorithm.
/// A value without an algorithm (only possible from a query) matches any algorithm.
pub struct DigestExtractor;

/// ID of the extractor, and type of its evidence.
const ID: &str = "digest";

pub(crate) const CONFIDENCE: f64 = 1.0;

fn format_digest(algorithm: &str, value: &str) -> String {
    format!("{algorithm}:{value}")
}

/// Split a digest identifier into an optional (normalized) algorithm and the value.
fn parse_digest(value: &str) -> (Option<String>, &str) {
    match value.split_once(':') {
        Some((algorithm, value)) => (Some(normalize_algorithm(algorithm)), value),
        None => (None, value),
    }
}

#[async_trait::async_trait]
impl Extractor for DigestExtractor {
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
        let checksums = sbom_node_checksum::Entity::find()
            .filter(sbom_node_checksum::Column::SbomId.eq(sbom_id))
            .for_nodes(nodes)
            .all(tx)
            .await?;

        Ok(checksums
            .into_iter()
            .map(|cs| NodeIdentifier {
                identifier: IdentifierRef {
                    kind: IdentifierKind::Digest,
                    value: format_digest(&normalize_algorithm(&cs.r#type), &cs.value),
                },
                node: NodeRef {
                    sbom_id: cs.sbom_id,
                    node_id: cs.node_id,
                },
            })
            .collect())
    }

    /// Look up advisory hashes by digest value.
    ///
    /// Indexes the digest identifiers by their hash value (one value may occur for several
    /// identifiers), then loads all `advisory_vulnerability_hash` rows having one of those values,
    /// in chunks. A row matches an identifier if the algorithms are equal, or if the identifier
    /// has no algorithm (a query by bare value). Algorithms are normalized on both sides, so e.g.
    /// `SHA-256` and `sha256` are the same.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn match_identifiers(
        &self,
        components: &[Vec<IdentifierRef>],
        tx: &DatabaseTransaction,
    ) -> Result<Vec<ComponentMatch>, Error> {
        // hash value -> [(component, algorithm)]
        let mut value_map = HashMap::<&str, Vec<(usize, Option<String>)>>::new();
        for (idx, identifier) in indexed(components) {
            if identifier.kind != IdentifierKind::Digest {
                continue;
            }
            let (algorithm, value) = parse_digest(&identifier.value);
            value_map.entry(value).or_default().push((idx, algorithm));
        }

        if value_map.is_empty() {
            return Ok(Vec::new());
        }

        let values = value_map.keys().copied().collect::<Vec<_>>();
        let advisory_hashes = load_advisory_hashes_by_values(&values, tx).await?;

        let mut result = Vec::new();
        for ah in advisory_hashes {
            let Some(entries) = value_map.get(ah.value.as_str()) else {
                continue;
            };
            for (idx, algorithm) in entries {
                if algorithm.as_ref().is_none_or(|a| *a == ah.algorithm) {
                    result.push(ComponentMatch {
                        component: *idx,
                        assertion: Assertion {
                            source_assertions: [super::SourceAssertionRef::Digest(ah.id)].into(),
                            extractor: ID,
                            advisory_id: ah.advisory_id,
                            vulnerability_id: ah.vulnerability_id.clone(),
                            status: ah.status,
                            confidence: CONFIDENCE,
                            factors: vec![ConfidenceFactor::new(
                                ConfidenceReason::Digest,
                                CONFIDENCE,
                            )],
                            matched_value: MatchedValue::new(format_digest(
                                &ah.algorithm,
                                &ah.value,
                            )),
                            context_id: ah.assertion_context_id,
                            requires_context: false,
                            version_range_id: None,
                        },
                    });
                }
            }
        }

        Ok(result)
    }

    /// Look up SBOM checksums by value, then compare normalized algorithms.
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
        let hashes = advisory_vulnerability_hash::Entity::find()
            .filter(advisory_vulnerability_hash::Column::AdvisoryId.eq(advisory_id))
            .all(tx)
            .await?;
        if hashes.is_empty() {
            return Ok(Box::pin(futures_util::stream::empty()));
        }
        let mut value_map = HashMap::<_, Vec<_>>::new();
        for hash in hashes {
            value_map.entry(hash.value.clone()).or_default().push(hash);
        }
        let rows = matching_nodes(
            "advisory_digest",
            sql(
                "SELECT c.* FROM sbom_node_checksum c WHERE c.value = ANY($1::text[])",
                [value_map.keys().cloned().collect::<Vec<_>>().into()],
            ),
            |row: &sbom_node_checksum::Model| (row.sbom_id, &row.node_id),
            tx,
            config.fetch_rows,
        )
        .await?;
        Ok(Box::pin(rows.map_ok(move |checksums| {
            let mut result = Vec::new();
            for cs in checksums {
                let Some(entries) = value_map.get(&cs.value) else {
                    continue;
                };
                let algorithm = normalize_algorithm(&cs.r#type);
                for ah in entries {
                    if algorithm == ah.algorithm {
                        result.push(NodeMatch {
                            node: NodeRef {
                                sbom_id: cs.sbom_id,
                                node_id: cs.node_id.clone(),
                            },
                            assertion: Assertion {
                                source_assertions: [super::SourceAssertionRef::Digest(ah.id)]
                                    .into(),
                                extractor: ID,
                                advisory_id,
                                vulnerability_id: ah.vulnerability_id.clone(),
                                status: ah.status,
                                confidence: CONFIDENCE,
                                factors: vec![ConfidenceFactor::new(
                                    ConfidenceReason::Digest,
                                    CONFIDENCE,
                                )],
                                matched_value: MatchedValue::new(format_digest(
                                    &ah.algorithm,
                                    &ah.value,
                                )),
                                context_id: ah.assertion_context_id,
                                requires_context: false,
                                version_range_id: None,
                            },
                        });
                    }
                }
            }
            result
        })))
    }
}

/// Load advisory_vulnerability_hash rows matching any of the given hash values.
async fn load_advisory_hashes_by_values(
    values: &[&str],
    connection: &impl ConnectionTrait,
) -> Result<Vec<advisory_vulnerability_hash::Model>, Error> {
    let mut results = Vec::new();
    for chunk in values.chunks(5000) {
        let rows = advisory_vulnerability_hash::Entity::find()
            .filter(advisory_vulnerability_hash::Column::Value.is_in(chunk.iter().copied()))
            .filter(current_advisory(
                advisory_vulnerability_hash::Column::AdvisoryId,
            ))
            .all(connection)
            .instrument(info_span!("loading advisory hashes by value"))
            .await?;
        results.extend(rows);
    }
    Ok(results)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::extractor::Extractors;
    use sea_orm::TransactionTrait;
    use test_context::test_context;
    use test_log::test;
    use trustify_entity::correlation_evidence;
    use trustify_test_context::TrustifyContext;

    /// Both directions must find matches and produce the same evidence rows.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn extract_both_directions(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom = ctx
            .ingest_document("scenarios/S18_digest_correlation/sbom/libcrypto.cdx.json")
            .await?;
        let advisory = ctx
            .ingest_document("scenarios/S18_digest_correlation/vex/vde-2025-106.json")
            .await?;
        let sbom_id = Uuid::parse_str(&sbom.id)?;
        let advisory_id = Uuid::parse_str(&advisory.id)?;

        let extractors = Extractors::new(vec![Box::new(DigestExtractor)]);
        let load = || async {
            let mut ids = correlation_evidence::Entity::find()
                .filter(correlation_evidence::Column::SbomId.eq(sbom_id))
                .filter(correlation_evidence::Column::Extractor.eq("digest"))
                .all(&ctx.db)
                .await?
                .into_iter()
                .map(|e| e.id)
                .collect::<Vec<_>>();
            ids.sort();
            Ok::<_, anyhow::Error>(ids)
        };

        let tx = ctx.db.begin().await?;
        assert!(extractors.extract_for_sbom(sbom_id, &tx).await? > 0);
        tx.commit().await?;
        let from_sbom = load().await?;
        assert!(!from_sbom.is_empty());

        let tx = ctx.db.begin().await?;
        assert!(extractors.extract_for_advisory(advisory_id, &tx).await? > 0);
        tx.commit().await?;
        assert_eq!(from_sbom, load().await?);

        Ok(())
    }

    #[test]
    fn parse_with_algorithm() {
        let (algorithm, value) = parse_digest("SHA-256:abc");
        assert_eq!(algorithm, Some(normalize_algorithm("SHA-256")));
        assert_eq!(value, "abc");
    }

    #[test]
    fn parse_without_algorithm() {
        assert_eq!(parse_digest("abc"), (None, "abc"));
    }
}
