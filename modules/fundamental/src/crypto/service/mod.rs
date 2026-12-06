mod key_findings;
pub mod policy;

use crate::{
    Error,
    crypto::{
        model::{
            AlgorithmPolicyResult, CryptoAlgorithmSummary, CryptoInventoryFinding, CryptoSummary,
            PolicyEvaluationResponse, PolicySummaryResult, RemediationMapping,
        },
        service::policy::{PolicyVerdict, evaluate_algorithm},
    },
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, FromQueryResult, JoinType, LoaderTrait,
    QueryFilter, QueryOrder, QuerySelect, RelationTrait,
    sea_query::{Expr, ExprTrait, extension::postgres::PgFunc},
};
use std::collections::{HashMap, HashSet};
use tracing::instrument;
use trustify_common::{
    db::{
        limiter::{LimitedResult, LimiterAsModelTrait},
        pagination_cache::PaginationCache,
        query::{Columns, Filtering, Query},
    },
    model::{PaginatedResults, Pagination},
};
use trustify_entity::{
    crypto_remediation, package_relates_to_package, relationship::Relationship, sbom_crypto,
    sbom_crypto::CryptoAssetType, sbom_node,
};
use uuid::Uuid;

/// A paginated inventory row with its representative occurrence and report provenance.
#[derive(FromQueryResult)]
struct InventoryRow {
    #[sea_orm(nested)]
    crypto: sbom_crypto::Model,
    name: String,
    source_sbom_ids: Vec<Uuid>,
}

impl InventoryRow {
    /// Every source of this finding, or just the occurrence itself for an ungrouped row.
    fn sources(&self) -> &[Uuid] {
        if self.source_sbom_ids.is_empty() {
            std::slice::from_ref(&self.crypto.sbom_id)
        } else {
            &self.source_sbom_ids
        }
    }
}

#[derive(Default)]
struct GeneratingPackages {
    count: i64,
    has_purl: bool,
}

pub struct CryptoService {
    cache: PaginationCache,
}

impl CryptoService {
    pub fn new(cache: PaginationCache) -> Self {
        Self { cache }
    }

    /// List crypto assets with optional filtering by asset type and SBOM.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    pub async fn list_algorithms<C: ConnectionTrait>(
        &self,
        query: Query,
        paginated: impl Pagination,
        asset_type: Option<CryptoAssetType>,
        sbom_id: Option<Uuid>,
        connection: &C,
    ) -> Result<PaginatedResults<CryptoAlgorithmSummary>, Error> {
        Ok(self
            .list_inventory(query, paginated, asset_type, sbom_id, connection)
            .await?
            .map(|finding| finding.summary))
    }

    /// List inventory findings, retaining the contributing SBOMs for grouped Keys results.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    pub async fn list_inventory<C: ConnectionTrait>(
        &self,
        mut query: Query,
        paginated: impl Pagination,
        asset_type: Option<CryptoAssetType>,
        sbom_id: Option<Uuid>,
        connection: &C,
    ) -> Result<PaginatedResults<CryptoInventoryFinding>, Error> {
        let mut select = sbom_crypto::Entity::find()
            .join(JoinType::InnerJoin, sbom_node::Relation::Crypto.def().rev());

        if let Some(at) = asset_type {
            select = select.filter(sbom_crypto::Column::AssetType.eq(at));
        }

        if let Some(id) = sbom_id {
            select = select.filter(sbom_crypto::Column::SbomId.eq(id));
        }

        let columns = Columns::from_entity::<sbom_crypto::Entity>()
            .add_columns(Columns::from_entity::<sbom_node::Entity>());
        let global_keys = key_findings::is_global(&query, asset_type, sbom_id);
        let select = if global_keys {
            let filter = Query {
                q: std::mem::take(&mut query.q),
                ..Default::default()
            };
            key_findings::group(select.filtering_with(filter, columns.clone())?)
                .join(JoinType::InnerJoin, sbom_node::Relation::Crypto.def().rev())
        } else {
            select.column_as(Expr::cust("ARRAY[]::uuid[]"), "source_sbom_ids")
        };
        let limiter = select
            .column_as(sbom_node::Column::Name, "name")
            .filtering_with(query, columns)?
            .order_by_asc(sbom_crypto::Column::SbomId)
            .order_by_asc(sbom_crypto::Column::NodeId)
            .limiting_as::<InventoryRow>(connection, paginated, &self.cache)?;

        let LimitedResult { items, total } = limiter.fetch().await?;
        // A new report can add a group immediately. A cached count could describe a
        // different set of findings from the rows in this request's read snapshot.
        let total = if global_keys && paginated.total() {
            Some(total.uncached().await?)
        } else {
            total.requested(paginated.total()).await?
        };
        let pkg_counts = self.batch_packages_count(&items, connection).await?;
        let names: Vec<_> = items
            .iter()
            .filter(|row| row.source_sbom_ids.is_empty())
            .map(|row| row.name.clone())
            .collect();
        let sbom_counts = self.batch_sboms_count(&names, connection).await?;
        let algo_names: Vec<_> = items
            .iter()
            .filter(|row| row.crypto.asset_type == CryptoAssetType::Algorithm)
            .map(|row| row.name.clone())
            .collect();
        let recommendations = self.batch_recommendations(&algo_names, connection).await?;

        let algorithms = items
            .into_iter()
            .zip(pkg_counts)
            .map(|(row, packages)| {
                let InventoryRow {
                    crypto,
                    name,
                    source_sbom_ids,
                } = row;
                let verdict = evaluate_algorithm(&name, &crypto.properties);
                let primitive = crypto
                    .properties
                    .get("primitive")
                    .and_then(|p| p.as_str())
                    .map(String::from);
                let sc = if global_keys {
                    source_sbom_ids.len() as i64
                } else {
                    sbom_counts.get(&name).copied().unwrap_or(0)
                };
                let recommendation = if crypto.asset_type == CryptoAssetType::Algorithm {
                    recommendations
                        .get(&(name.clone(), primitive.clone()))
                        .or_else(|| recommendations.get(&(name.clone(), None)))
                        .cloned()
                } else {
                    None
                };
                CryptoInventoryFinding {
                    summary: CryptoAlgorithmSummary {
                        sbom_id: crypto.sbom_id,
                        node_id: crypto.node_id,
                        name,
                        asset_type: crypto.asset_type,
                        oid: crypto.oid,
                        primitive,
                        policy_status: verdict,
                        properties: crypto.properties,
                        packages_count: packages.count,
                        has_package_purl: packages.has_purl,
                        sboms_count: sc,
                        recommendation,
                    },
                    source_sbom_ids,
                }
            })
            .collect();

        Ok(PaginatedResults {
            items: algorithms,
            total,
        })
    }

    /// List all stored remediation mappings.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    pub async fn list_remediations<C: ConnectionTrait>(
        &self,
        connection: &C,
    ) -> Result<Vec<RemediationMapping>, Error> {
        let models = crypto_remediation::Entity::find()
            .order_by_asc(crypto_remediation::Column::AlgorithmName)
            .all(connection)
            .await?;

        Ok(models
            .into_iter()
            .map(|m| RemediationMapping {
                id: m.id,
                algorithm_name: m.algorithm_name,
                algorithm_primitive: m.algorithm_primitive,
                replacement_name: m.replacement_name,
                replacement_standard: m.replacement_standard,
                replacement_primitive: m.replacement_primitive,
            })
            .collect())
    }

    /// Compute aggregate KPI metrics across all SBOMs.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    pub async fn fetch_summary<C: ConnectionTrait>(
        &self,
        connection: &C,
    ) -> Result<CryptoSummary, Error> {
        let all_algos = sbom_crypto::Entity::find()
            .filter(sbom_crypto::Column::AssetType.eq(CryptoAssetType::Algorithm))
            .all(connection)
            .await?;
        let nodes = all_algos.load_one(sbom_node::Entity, connection).await?;

        let total_algorithms = all_algos.len() as i64;
        let mut pqc_compliant: i64 = 0;
        let mut sbom_all_compliant: HashMap<Uuid, bool> = HashMap::new();

        for (crypto, node) in all_algos.iter().zip(&nodes) {
            if let Some(node) = node {
                let verdict = evaluate_algorithm(&node.name, &crypto.properties);
                if verdict == PolicyVerdict::Compliant {
                    pqc_compliant += 1;
                }
                let entry = sbom_all_compliant.entry(crypto.sbom_id).or_insert(true);
                if verdict != PolicyVerdict::Compliant {
                    *entry = false;
                }
            }
        }

        let classical = total_algorithms - pqc_compliant;
        let classical_share_pct = if total_algorithms > 0 {
            (classical as f64 / total_algorithms as f64) * 100.0
        } else {
            0.0
        };

        let sboms_meeting_pqc = sbom_all_compliant.values().filter(|&&v| v).count() as i64;

        Ok(CryptoSummary {
            total_algorithms,
            pqc_compliant,
            classical_share_pct,
            sboms_meeting_pqc,
        })
    }

    /// Count package-to-asset Generates relationships from all contributing reports for each row.
    ///
    /// Only real packages (nodes with an `sbom_package` row) are counted: other kinds of nodes
    /// (e.g. a CycloneDX machine-learning model) may also generate a crypto asset.
    async fn batch_packages_count<C: ConnectionTrait>(
        &self,
        items: &[InventoryRow],
        connection: &C,
    ) -> Result<Vec<GeneratingPackages>, Error> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut condition = Condition::any();
        for row in items {
            let source_sboms = Expr::col((
                package_relates_to_package::Entity,
                package_relates_to_package::Column::SbomId,
            ))
            .eq(PgFunc::any(row.sources().to_vec()));
            condition = condition.add(Condition::all().add(source_sboms).add(
                package_relates_to_package::Column::RightNodeId.eq(row.crypto.node_id.clone()),
            ));
        }

        let rows: Vec<(Uuid, String, i64, bool)> = package_relates_to_package::Entity::find()
            .join(
                JoinType::InnerJoin,
                package_relates_to_package::Relation::LeftPackage.def(),
            )
            .select_only()
            .column(package_relates_to_package::Column::SbomId)
            .column(package_relates_to_package::Column::RightNodeId)
            .column_as(
                package_relates_to_package::Column::LeftNodeId.count(),
                "packages_count",
            )
            .filter(condition)
            .filter(package_relates_to_package::Column::Relationship.eq(Relationship::Generates))
            .group_by(package_relates_to_package::Column::SbomId)
            .group_by(package_relates_to_package::Column::RightNodeId)
            // EXISTS leaves the Generates rows intact: multiple PURLs on one package count once.
            .column_as(
                Expr::cust(
                    "bool_or(EXISTS (SELECT 1 FROM sbom_node_purl_ref p \
                    WHERE (p.sbom_id, p.node_id) = (package_relates_to_package.sbom_id, \
                    package_relates_to_package.left_node_id)))",
                ),
                "has_package_purl",
            )
            .into_tuple()
            .all(connection)
            .await?;

        let by_occurrence: HashMap<_, _> = rows
            .iter()
            .map(|(sbom, node, count, has_purl)| ((*sbom, node.as_str()), (*count, *has_purl)))
            .collect();
        Ok(items
            .iter()
            .map(|row| {
                row.sources()
                    .iter()
                    .filter_map(|id| by_occurrence.get(&(*id, row.crypto.node_id.as_str())))
                    .fold(
                        GeneratingPackages::default(),
                        |mut packages, &(count, has_purl)| {
                            packages.count += count;
                            packages.has_purl |= has_purl;
                            packages
                        },
                    )
            })
            .collect())
    }

    /// Count distinct SBOMs containing each algorithm name.
    async fn batch_sboms_count<C: ConnectionTrait>(
        &self,
        names: &[String],
        connection: &C,
    ) -> Result<HashMap<String, i64>, Error> {
        if names.is_empty() {
            return Ok(HashMap::new());
        }

        let unique_names: Vec<&str> = names
            .iter()
            .map(|s| s.as_str())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let rows: Vec<(Uuid, String)> = sbom_crypto::Entity::find()
            .join(JoinType::InnerJoin, sbom_node::Relation::Crypto.def().rev())
            .select_only()
            .column(sbom_crypto::Column::SbomId)
            .column(sbom_node::Column::Name)
            .filter(sbom_node::Column::Name.is_in(unique_names))
            .into_tuple()
            .all(connection)
            .await?;

        let mut counts: HashMap<String, HashSet<Uuid>> = HashMap::new();
        for (sbom_id, name) in rows {
            counts.entry(name).or_default().insert(sbom_id);
        }

        Ok(counts
            .into_iter()
            .map(|(name, ids)| (name, ids.len() as i64))
            .collect())
    }

    /// Look up NIST replacement recommendations for the given algorithm names.
    /// Returns a map keyed by `(algorithm_name, algorithm_primitive)` so that
    /// distinct primitives of the same algorithm name receive distinct recommendations.
    async fn batch_recommendations<C: ConnectionTrait>(
        &self,
        names: &[String],
        connection: &C,
    ) -> Result<HashMap<(String, Option<String>), String>, Error> {
        if names.is_empty() {
            return Ok(HashMap::new());
        }

        let unique_names: Vec<&str> = names
            .iter()
            .map(|s| s.as_str())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let rows = crypto_remediation::Entity::find()
            .filter(crypto_remediation::Column::AlgorithmName.is_in(unique_names))
            .all(connection)
            .await?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let text = match &r.replacement_standard {
                    Some(std) => format!("{} ({})", r.replacement_name, std),
                    None => r.replacement_name.clone(),
                };
                ((r.algorithm_name, r.algorithm_primitive), text)
            })
            .collect())
    }

    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    pub async fn evaluate_policy<C: ConnectionTrait>(
        &self,
        sbom_id: Option<Uuid>,
        connection: &C,
    ) -> Result<PolicyEvaluationResponse, Error> {
        let mut query = sbom_crypto::Entity::find()
            .filter(sbom_crypto::Column::AssetType.eq(CryptoAssetType::Algorithm));

        if let Some(id) = sbom_id {
            query = query.filter(sbom_crypto::Column::SbomId.eq(id));
        }

        let items = query.all(connection).await?;
        let nodes = items.load_one(sbom_node::Entity, connection).await?;

        let results: Vec<AlgorithmPolicyResult> = items
            .into_iter()
            .zip(nodes)
            .filter_map(|(crypto, node)| {
                let node = node?;
                let verdict = evaluate_algorithm(&node.name, &crypto.properties);
                Some(AlgorithmPolicyResult {
                    sbom_id: crypto.sbom_id,
                    node_id: crypto.node_id,
                    name: node.name,
                    oid: crypto.oid,
                    verdict,
                    properties: crypto.properties,
                })
            })
            .collect();

        let summary = PolicySummaryResult {
            total: results.len(),
            compliant: results
                .iter()
                .filter(|r| r.verdict == PolicyVerdict::Compliant)
                .count(),
            warning: results
                .iter()
                .filter(|r| r.verdict == PolicyVerdict::Warning)
                .count(),
            non_compliant: results
                .iter()
                .filter(|r| r.verdict == PolicyVerdict::NonCompliant)
                .count(),
        };

        Ok(PolicyEvaluationResponse { summary, results })
    }
}
