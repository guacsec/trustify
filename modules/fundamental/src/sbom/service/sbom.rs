use super::SbomService;
use crate::{
    Error,
    common::{
        LicenseInfo,
        license_filtering::{LICENSE, license_text_coalesce},
    },
    purl::model::summary::purl::PurlSummary,
    sbom::model::{
        AffectedSeverity, ModelCatcher, SbomAdvisorySummary, SbomExternalPackageReference,
        SbomModel, SbomNodeReference, SbomPackage, SbomPackageRelation, SbomPackageSummary,
        SbomSummary, Which, details::SbomDetails, raw_sql,
    },
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, FromJsonQueryResult, FromQueryResult,
    IntoSimpleExpr, QueryFilter, QueryOrder, QueryResult, QuerySelect, QueryTrait, RelationTrait,
    Select, Statement, StreamTrait, prelude::Uuid,
};
use sea_query::{ColumnType, Expr, ExprTrait, JoinType, UnionType, extension::postgres::PgExpr};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashMap, fmt::Debug, sync::Arc, vec::Vec};
use tracing::{Instrument, info_span, instrument};
use trustify_api::correlation::VerdictStatus;
use trustify_common::{
    cpe::Cpe,
    db::{
        limiter::{LimitedResult, LimiterTrait, limit_selector},
        multi_model::{FromQueryResultMultiModel, SelectIntoMultiModel},
        query::{Columns, Filtering, IntoColumns, Query, q},
        sql,
    },
    id::{Id, TrySelectForId},
    model::{PaginatedResults, Pagination},
    purl::Purl,
    requested_field::BoolRequestedField,
    service::{Mappable, Resulting},
};
use trustify_entity::{
    advisory, advisory_vulnerability, base_purl, correlation_verdict, correlation_verdict_count,
    correlation_verdict_freshness,
    cpe::{self, CpeDto},
    labels::Labels,
    license, organization, package_relates_to_package, qualified_purl,
    relationship::Relationship,
    sbom, sbom_ai, sbom_crypto, sbom_group_assignment, sbom_license_expanded, sbom_node,
    sbom_node_cpe_ref, sbom_node_purl_ref, sbom_package, sbom_package_license, source_document,
    status, versioned_purl, vulnerability,
};

#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    labels: Labels,
    groups: Option<Vec<Uuid>>,
    crypto: Option<Vec<String>>,
    pub advisories: bool,
    /// Filter on the published default verdict, before paging SBOMs.
    pub verdict_status: Option<VerdictStatus>,
    /// Match the same verdict as the status filter.
    pub verdict_vulnerability_id: Option<String>,
}

impl FetchOptions {
    /// Filter SBOMs using a single published verdict matching both optional constraints.
    pub fn verdicts(
        mut self,
        status: Option<VerdictStatus>,
        vulnerability: Option<String>,
    ) -> Self {
        self.verdict_status = status;
        self.verdict_vulnerability_id = vulnerability;
        self
    }
    pub fn labels(mut self, labels: impl Into<Labels>) -> Self {
        self.labels = labels.into();
        self
    }

    pub fn groups(mut self, groups: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.groups = Some(
            groups
                .into_iter()
                .filter_map(|s| Uuid::parse_str(s.as_ref()).ok())
                .collect(),
        );
        self
    }

    pub fn crypto(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.crypto = Some(names.into_iter().map(|s| s.into()).collect());
        self
    }

    /// Include advisory severity summary counts in the response.
    pub fn advisories(mut self, advisories: bool) -> Self {
        self.advisories = advisories;
        self
    }
}

impl SbomService {
    /// Resolve the complete SBOM ID set matching the same filters used by the
    /// listing endpoint. Deliberately does not paginate the source set.
    #[cfg(feature = "sbom_generation")]
    pub async fn matching_sbom_ids<C: ConnectionTrait>(
        &self,
        search: Query,
        options: FetchOptions,
        source_formats: trustify_module_analysis::sbom_generation::SourceFormatFilter,
        connection: &C,
    ) -> Result<Vec<Uuid>, Error> {
        use trustify_module_analysis::sbom_generation::SourceFormatFilter;

        let mut query = Self::filtered_sbom_query(connection, &search, &options)
            .await?
            .join(JoinType::InnerJoin, sbom::Relation::Node.def())
            .join(JoinType::LeftJoin, sbom::Relation::SourceDocument.def())
            .filtering_with(
                search,
                Columns::from_entity::<sbom::Entity>()
                    .add_columns(sbom_node::Entity)
                    .add_columns(source_document::Entity)
                    .translator(|field, op, value| match field.split_once(':') {
                        Some(("label", key)) => Some(format!("labels:{key}{op}{value}")),
                        Some((LICENSE, _)) => Some(String::new()),
                        _ => None,
                    }),
            )?;
        match source_formats {
            SourceFormatFilter::Spdx => {
                query = query.filter(
                    Expr::col(sbom::Column::Labels)
                        .contains(trustify_entity::labels::Labels::from_one("type", "spdx")),
                );
            }
            SourceFormatFilter::CycloneDx => {
                query = query.filter(Expr::col(sbom::Column::Labels).contains(
                    trustify_entity::labels::Labels::from_one("type", "cyclonedx"),
                ));
            }
            SourceFormatFilter::Both => {}
        }
        Ok(query
            .select_only()
            .distinct()
            .column(sbom::Column::SbomId)
            .limit((trustify_module_analysis::sbom_generation::MAX_SOURCE_SBOMS + 1) as u64)
            .into_tuple::<Uuid>()
            .all(connection)
            .await?)
    }

    async fn filtered_sbom_query<C: ConnectionTrait>(
        connection: &C,
        search: &Query,
        options: &FetchOptions,
    ) -> Result<Select<sbom::Entity>, Error> {
        let mut query = if options.labels.is_empty() {
            sbom::Entity::find()
        } else {
            sbom::Entity::find()
                .filter(Expr::col(sbom::Column::Labels).contains(options.labels.clone()))
        };
        let correlation =
            options.verdict_status.is_some() || options.verdict_vulnerability_id.is_some();
        if correlation {
            let status = options
                .verdict_status
                .map(correlation_verdict::VerdictStatus::from);
            let filter = if let Some(vulnerability) = &options.verdict_vulnerability_id {
                let mut verdicts = correlation_verdict::Entity::find()
                    .select_only()
                    .column(correlation_verdict::Column::SbomId)
                    .filter(
                        Expr::col((
                            correlation_verdict::Entity,
                            correlation_verdict::Column::SbomId,
                        ))
                        .equals((sbom::Entity, sbom::Column::SbomId)),
                    )
                    .filter(correlation_verdict::Column::VulnerabilityId.eq(vulnerability));
                if let Some(status) = status {
                    verdicts = verdicts.filter(correlation_verdict::Column::Status.eq(status));
                }
                verdicts.into_query()
            } else {
                // the stored counts, instead of searching the verdicts of every SBOM
                let mut counts = correlation_verdict_count::Entity::find()
                    .select_only()
                    .column(correlation_verdict_count::Column::SbomId)
                    .filter(
                        Expr::col((
                            correlation_verdict_count::Entity,
                            correlation_verdict_count::Column::SbomId,
                        ))
                        .equals((sbom::Entity, sbom::Column::SbomId)),
                    );
                if let Some(status) = status {
                    counts =
                        counts.filter(correlation_verdict_count::Column::for_status(status).gt(0));
                }
                counts.into_query()
            };
            query = query.filter(Expr::exists(filter));
            // Publication commits together with the snapshots, so cached totals cannot
            // outlive the generation that produced them, including across server instances.
            let row = connection
                .query_one_raw(sql(
                    "SELECT revision FROM correlation_verdict_publication",
                    [],
                ))
                .await?
                .ok_or_else(|| DbErr::Custom("missing verdict publication".into()))?;
            let revision: i64 = row.try_get("", "revision")?;
            query = query.filter(Expr::val(revision).eq(revision));
        }
        if let Some(group_ids) = options.groups.as_ref() {
            query = query.filter(
                sbom::Column::SbomId.in_subquery(
                    sbom_group_assignment::Entity::find()
                        .select_only()
                        .column(sbom_group_assignment::Column::SbomId)
                        .filter(sbom_group_assignment::Column::GroupId.is_in(group_ids.clone()))
                        .into_query(),
                ),
            );
        }
        if let Some(crypto_names) = options.crypto.as_ref() {
            query = query.filter(
                sbom::Column::SbomId.in_subquery(
                    sbom_crypto::Entity::find()
                        .join(JoinType::InnerJoin, sbom_node::Relation::Crypto.def().rev())
                        .select_only()
                        .column(sbom_crypto::Column::SbomId)
                        .filter(sbom_node::Column::Name.is_in(crypto_names.clone()))
                        .into_query(),
                ),
            );
        }
        if let Some(license_query) = search
            .get_constraint_for_field(LICENSE)
            .map(|constraint| q(&format!("{constraint}")))
        {
            let mut spdx_query = sbom_license_expanded::Entity::find()
                .select_only()
                .distinct()
                .column(sbom_license_expanded::Column::SbomId)
                .join(
                    JoinType::InnerJoin,
                    sbom_license_expanded::Relation::ExpandedLicense.def(),
                )
                .filtering_with(
                    license_query.clone(),
                    Columns::default()
                        .add_column("expanded_text", ColumnType::Text)
                        .translator(|field, operator, value| match field {
                            LICENSE => Some(format!("expanded_text{operator}{value}")),
                            _ => None,
                        }),
                )?;
            let cyclonedx_query = sbom_package_license::Entity::find()
                .select_only()
                .distinct()
                .column(sbom_package_license::Column::SbomId)
                .join(
                    JoinType::InnerJoin,
                    sbom_package_license::Relation::License.def(),
                )
                .filtering_with(
                    license_query,
                    license::Entity
                        .columns()
                        .translator(|field, operator, value| match field {
                            LICENSE => Some(format!("text{operator}{value}")),
                            _ => None,
                        }),
                )?;
            QueryTrait::query(&mut spdx_query)
                .union(UnionType::Distinct, cyclonedx_query.into_query());
            query = query.filter(sbom::Column::SbomId.in_subquery(spdx_query.into_query()));
        }
        Ok(query)
    }

    /// Fetch an SBOM, its node, and source document
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn fetch_sbom<C: ConnectionTrait>(
        &self,
        id: Id,
        connection: &C,
    ) -> Result<Option<(sbom::Model, sbom_node::Model, source_document::Model)>, Error> {
        let select = sbom::Entity::find()
            .find_also_linked(sbom::SbomNodeLink)
            .find_also_related(source_document::Entity)
            .try_filter(id)?;

        let map = |(sbom, node, source_document)| Some((sbom, node?, source_document?));

        Ok(select.one(connection).await?.and_then(map))
    }

    /// fetch one sbom
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn fetch_sbom_details<C>(
        &self,
        id: Id,
        statuses: Vec<String>,
        connection: &C,
    ) -> Result<Option<SbomDetails>, Error>
    where
        C: ConnectionTrait + StreamTrait,
    {
        Ok(match self.fetch_sbom(id, connection).await? {
            Some(row) => SbomDetails::from_entity(row, self, connection, statuses).await?,
            None => None,
        })
    }

    /// fetch the summary of one sbom
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn fetch_sbom_summary<C: ConnectionTrait>(
        &self,
        id: Id,
        connection: &C,
    ) -> Result<Option<SbomSummary>, Error> {
        Ok(match self.fetch_sbom(id, connection).await? {
            Some(row) => Some(SbomSummary::from_entity(row, self, connection).await?),
            None => None,
        })
    }

    /// delete multiple sboms
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn delete_sboms<C: ConnectionTrait>(
        &self,
        ids: Vec<Uuid>,
        connection: &C,
    ) -> Result<Vec<String>, Error> {
        if ids.is_empty() {
            return Ok(vec![]);
        }

        // IMPORTANT: Capture qualified_purl IDs before CASCADE deletion.
        // After SBOMs deletion, CASCADE removes sbom_node_purl_ref entries,
        // then GC uses the captured IDs to clean up orphaned PURLs.
        let qualified_purl_ids: Vec<Uuid> = sbom_node_purl_ref::Entity::find()
            .select_only()
            .column(sbom_node_purl_ref::Column::QualifiedPurlId)
            .filter(sbom_node_purl_ref::Column::SbomId.is_in(ids.clone()))
            .into_tuple()
            .all(connection)
            .await?;

        log::debug!(
            "Captured {} qualified_purl IDs from SBOMs {:?} for cleanup",
            qualified_purl_ids.len(),
            ids
        );

        // Delete SBOMs - CASCADE will properly delete sbom_package and sbom_node_purl_ref
        let stmt = Statement::from_sql_and_values(
            connection.get_database_backend(),
            r#"DELETE FROM sbom WHERE sbom_id = ANY($1) RETURNING source_document_id"#,
            vec![ids.clone().into()],
        );

        let result = connection.query_all_raw(stmt).await?;

        let source_document_ids: Vec<_> = result
            .iter()
            .map(|r| r.try_get_by_index::<Uuid>(0))
            .collect::<Result<_, _>>()?;

        let digests = match source_document_ids.is_empty() {
            true => vec![],
            false => source_document::Entity::delete_many()
                .filter(source_document::Column::Id.is_in(source_document_ids))
                .exec_with_returning(connection)
                .await?
                .iter()
                .map(|x| x.sha256.clone())
                .collect(),
        };

        // Cleanup orphaned PURLs if deletion succeeded and we had PURLs to check
        if !qualified_purl_ids.is_empty() {
            let gc_stmt = Statement::from_sql_and_values(
                connection.get_database_backend(),
                // it looks much more readable in an SQL file
                include_str!("gc_purls_after_sbom_deletion.sql"),
                vec![qualified_purl_ids.into()],
            );

            let gc_result = connection
                .execute_raw(gc_stmt)
                .instrument(info_span!("delete_sboms::gc"))
                .await?;
            log::debug!(
                "Cleaned up {} orphaned purl records after SBOMs {:?} deletion",
                gc_result.rows_affected(),
                ids,
            );
        }

        // Return a list of keys of blobs to be removed from the storage
        Ok(digests)
    }

    /// fetch all SBOMs
    #[instrument(
        skip(self, connection),
        err(level=tracing::Level::INFO)
    )]
    pub async fn fetch_sboms<C, P>(
        &self,
        search: Query,
        paginated: impl Pagination,
        options: FetchOptions,
        connection: &C,
    ) -> Result<PaginatedResults<SbomSummary<P>>, Error>
    where
        C: ConnectionTrait,
        P: IntoPackage,
    {
        let correlation =
            options.verdict_status.is_some() || options.verdict_vulnerability_id.is_some();
        let query = Self::filtered_sbom_query(connection, &search, &options).await?;

        let limiter = query
            .join(JoinType::InnerJoin, sbom::Relation::SbomNode.def())
            .select_also(sbom_node::Entity)
            .find_also_related(source_document::Entity)
            .filtering_with(
                search,
                Columns::from_entity::<sbom::Entity>()
                    .add_columns(sbom_node::Entity)
                    .add_columns(source_document::Entity)
                    .translator(|f, op, v| match f.split_once(':') {
                        Some(("label", key)) => Some(format!("labels:{key}{op}{v}")),
                        _ => match f {
                            // Add an empty condition (effectively TRUE) to the main SQL query
                            // since the real filtering by license happens in the license subqueries above
                            LICENSE => Some("".to_string()),
                            _ => None,
                        },
                    }),
            )?
            .order_by_asc(sbom::Column::SbomId)
            .limiting(connection, paginated, &self.cache)?;

        let LimitedResult {
            items: sboms,
            total,
        } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        let filtered: Vec<_> = sboms
            .into_iter()
            .filter_map(|(sbom, node, source_document)| Some((sbom, node?, source_document?)))
            .collect();

        let mut items =
            SbomSummary::from_entities(filtered, self, options.advisories, connection).await?;

        if correlation && !items.is_empty() {
            let mut states: HashMap<_, _> = correlation_verdict_freshness::Entity::find()
                .filter(
                    correlation_verdict_freshness::Column::SbomId
                        .is_in(items.iter().map(|s| s.head.id)),
                )
                .all(connection)
                .await?
                .into_iter()
                .map(|row| (row.sbom_id, row.into()))
                .collect();
            for item in &mut items {
                item.correlation = states.remove(&item.head.id);
            }
        }

        Ok(PaginatedResults { total, items })
    }

    /// Fetch all packages from an SBOM.
    ///
    /// If you need to find packages based on their relationship, even in the relationship to
    /// SBOM itself, use [`Self::fetch_related_packages`].
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn fetch_sbom_packages<C: ConnectionTrait>(
        &self,
        sbom_id: Uuid,
        search: Query,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<PaginatedResults<SbomPackage>, Error> {
        let mut query = sbom_package::Entity::find()
            .filter(sbom_package::Column::SbomId.eq(sbom_id))
            .join(JoinType::Join, sbom_package::Relation::Node.def())
            .select_only()
            .column_as(sbom_package::Column::NodeId, "id")
            .group_by(sbom_package::Column::NodeId)
            .column_as(sbom_package::Column::Version, "version")
            .group_by(sbom_package::Column::Version)
            .column_as(sbom_node::Column::Name, "name")
            .group_by(sbom_node::Column::Name)
            .join(JoinType::LeftJoin, sbom_node::Relation::Purl.def())
            .join(JoinType::LeftJoin, sbom_node::Relation::Cpe.def());

        query = join_licenses(query);

        // Apply license filter via subqueries, matching the same pattern as `fetch_sboms`.
        // The `filtering_with` translator cannot express OR across two different table columns,
        // so we pre-filter node_ids: any package whose SPDX-expanded text OR raw license text
        // matches the query is included.
        if let Some(license_constraint) = search
            .get_constraint_for_field(LICENSE)
            .map(|constraint| q(&format!("{constraint}")))
        {
            // SPDX path: match via expanded_license dictionary
            let mut spdx_pkg_select = sbom_package_license::Entity::find()
                .select_only()
                .distinct()
                .column(sbom_package_license::Column::NodeId)
                .join(
                    JoinType::InnerJoin,
                    sbom_package_license::Relation::SbomLicenseExpanded.def(),
                )
                .join(
                    JoinType::InnerJoin,
                    sbom_license_expanded::Relation::ExpandedLicense.def(),
                )
                .filter(sbom_package_license::Column::SbomId.eq(sbom_id))
                .filtering_with(
                    license_constraint.clone(),
                    Columns::default()
                        .add_column("expanded_text", ColumnType::Text)
                        .translator(|field, operator, value| match field {
                            LICENSE => Some(format!("expanded_text{operator}{value}")),
                            _ => None,
                        }),
                )?;

            // CycloneDX path: match raw license text directly
            let cdx_pkg_select = sbom_package_license::Entity::find()
                .select_only()
                .distinct()
                .column(sbom_package_license::Column::NodeId)
                .join(
                    JoinType::InnerJoin,
                    sbom_package_license::Relation::License.def(),
                )
                .filter(sbom_package_license::Column::SbomId.eq(sbom_id))
                .filtering_with(
                    license_constraint,
                    license::Entity
                        .columns()
                        .translator(|field, operator, value| match field {
                            LICENSE => Some(format!("text{operator}{value}")),
                            _ => None,
                        }),
                )?;

            QueryTrait::query(&mut spdx_pkg_select)
                .union(UnionType::Distinct, cdx_pkg_select.into_query());
            query = query
                .filter(sbom_package::Column::NodeId.in_subquery(spdx_pkg_select.into_query()));
        }

        query = join_purls_and_cpes(query)
            .filtering_with(
                search,
                sbom_package::Entity
                    .columns()
                    .add_columns(sbom_node::Entity)
                    .add_columns(base_purl::Entity)
                    .add_columns(sbom_node_cpe_ref::Entity)
                    .add_columns(sbom_package_license::Entity)
                    .add_columns(license::Entity)
                    .add_columns(sbom_node_purl_ref::Entity)
                    .translator(|field, _operator, _value| {
                        match field {
                            // License filtering is handled via subqueries above; return an empty
                            // condition here so the main query is not further restricted.
                            LICENSE => Some("".to_string()),
                            _ => None,
                        }
                    }),
            )?
            // default order
            .order_by_asc(sbom_node::Column::Name)
            .order_by_asc(sbom_package::Column::Version);

        // limit and execute

        let limiter =
            limit_selector::<_, _, _, PackageCatcher>(connection, query, paginated, &self.cache)?;

        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;
        let items = items.into_iter().map(SbomPackage::from_row).collect();

        Ok(PaginatedResults { items, total })
    }

    /// Fetch AI models associated with an SBOM.
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn fetch_sbom_models<C: ConnectionTrait>(
        &self,
        sbom_id: Option<Uuid>,
        search: Query,
        paginated: impl Pagination,
        include_counts: bool,
        connection: &C,
    ) -> Result<PaginatedResults<SbomModel>, Error> {
        let mut query = join_purls_and_cpes(
            sbom_ai::Entity::find()
                .select_only()
                .column_as(sbom_ai::Column::NodeId, "id")
                .group_by(sbom_ai::Column::NodeId)
                .column(sbom_node::Column::Name)
                .group_by(sbom_node::Column::Name)
                .column(sbom_ai::Column::Properties)
                .group_by(sbom_ai::Column::Properties)
                .join(JoinType::LeftJoin, sbom_ai::Relation::Node.def())
                .join(JoinType::LeftJoin, sbom_ai::Relation::Purl.def())
                .join(JoinType::LeftJoin, sbom_ai::Relation::Cpe.def())
                .filtering_with(
                    search,
                    Columns::from_entity::<sbom_ai::Entity>()
                        .add_columns(sbom_node::Entity)
                        .add_columns(qualified_purl::Entity)
                        .translator(|f, op, v| match f {
                            "purl:type" => Some(format!("purl:ty{op}{v}")),
                            "purl" => Purl::translate(op, v),
                            _ => None,
                        }),
                )?,
        );
        if let Some(id) = sbom_id {
            query = query.filter(sbom_ai::Column::SbomId.eq(id));
        }

        let limiter =
            limit_selector::<_, _, _, ModelCatcher>(connection, query, paginated, &self.cache)?;

        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        // Parse PURLs once per model and collect all unique PURL UUIDs
        let parsed: Vec<(String, String, serde_json::Value, Vec<PurlSummary>)> = items
            .into_iter()
            .map(|c| {
                let purls = PurlSummary::from_values(c.purls);
                (c.id, c.name, c.properties, purls)
            })
            .collect();

        let mut all_purl_uuids = Vec::new();
        for (.., purls) in &parsed {
            all_purl_uuids.extend(purls.iter().map(|p| p.head.uuid));
        }
        all_purl_uuids.sort_unstable();
        all_purl_uuids.dedup();

        // Batch count: how many distinct SBOMs reference each PURL
        let counts_by_uuid: HashMap<Uuid, i64> = if all_purl_uuids.is_empty() || !include_counts {
            HashMap::new()
        } else {
            sbom_node_purl_ref::Entity::find()
                .select_only()
                .column(sbom_node_purl_ref::Column::QualifiedPurlId)
                .column_as(sbom_node_purl_ref::Column::SbomId.count(), "count")
                .filter(sbom_node_purl_ref::Column::QualifiedPurlId.is_in(all_purl_uuids))
                .group_by(sbom_node_purl_ref::Column::QualifiedPurlId)
                .into_tuple::<(Uuid, i64)>()
                .all(connection)
                .instrument(info_span!("count sboms per model"))
                .await?
                .into_iter()
                .collect()
        };

        let items = parsed
            .into_iter()
            .map(|(id, name, properties, purls)| {
                let sbom_count = include_counts.then_requested(|| {
                    purls
                        .iter()
                        .flat_map(|p| counts_by_uuid.get(&p.head.uuid).copied())
                        .max()
                });
                let properties = match properties {
                    serde_json::Value::Object(m) => m,
                    _ => serde_json::Map::new(),
                };
                SbomModel {
                    id,
                    name,
                    purls,
                    properties,
                    sbom_count,
                }
            })
            .collect();

        Ok(PaginatedResults { items, total })
    }

    /// Get all packages describing the SBOM.
    #[instrument(skip(self, db), err(level=tracing::Level::INFO))]
    pub async fn describes_packages<C, R, P>(
        &self,
        sbom_id: Uuid,
        paginated: R,
        db: &C,
    ) -> Result<R::Output<P>, Error>
    where
        C: ConnectionTrait,
        R: Resulting,
        P: IntoPackage,
    {
        self.fetch_related_packages(
            sbom_id,
            Default::default(),
            paginated,
            Which::Left,
            SbomNodeReference::All,
            Some(Relationship::Describes),
            db,
        )
        .await
        .map(|r| r.map_all(|rel| rel.package))
    }

    /// Load the packages describing an SBOM, with their PURLs, CPEs and licenses.
    ///
    /// PURLs, CPEs and licenses are independent one-to-many relations of a node. Selecting
    /// them in one statement multiplies rows (`purls × cpes × licenses`) and forces `DISTINCT`
    /// aggregation over that inflated set, so each dimension is loaded separately and joined
    /// in memory instead.
    #[instrument(skip(self, db), err(level=tracing::Level::INFO))]
    pub async fn describing_packages<C: ConnectionTrait>(
        &self,
        sbom_id: Uuid,
        db: &C,
    ) -> Result<Vec<SbomPackage>, Error> {
        let nodes: Vec<PackageCatcherBase> = package_relates_to_package::Entity::find()
            .filter(package_relates_to_package::Column::SbomId.eq(sbom_id))
            .filter(package_relates_to_package::Column::Relationship.eq(Relationship::Describes))
            .join(
                JoinType::Join,
                package_relates_to_package::Relation::Right.def(),
            )
            .join(JoinType::Join, sbom_node::Relation::Package.def())
            .select_only()
            .distinct()
            .column_as(sbom_node::Column::NodeId, "id")
            .column_as(sbom_node::Column::Name, "name")
            .column_as(sbom_package::Column::Group, "group")
            .column_as(sbom_package::Column::Version, "version")
            .order_by_asc(sbom_node::Column::NodeId)
            .into_model()
            .all(db)
            .await?;

        if nodes.is_empty() {
            return Ok(Vec::new());
        }

        let node_ids: Vec<_> = nodes.iter().map(|node| node.id.clone()).collect();
        let mut purls = self.node_purls(sbom_id, &node_ids, db).await?;
        let mut cpes = self.node_cpes(sbom_id, &node_ids, db).await?;
        let mut licenses = self.node_licenses(sbom_id, &node_ids, db).await?;

        Ok(nodes
            .into_iter()
            .map(|node| SbomPackage {
                purl: purls.remove(&node.id).unwrap_or_default(),
                cpe: cpes.remove(&node.id).unwrap_or_default(),
                licenses: licenses.remove(&node.id).unwrap_or_default(),
                id: node.id,
                name: node.name,
                group: node.group,
                version: node.version,
                #[allow(deprecated)]
                licenses_ref_mapping: Vec::new(),
            })
            .collect())
    }

    /// Load the PURLs of the provided nodes, keyed by node ID.
    async fn node_purls<C: ConnectionTrait>(
        &self,
        sbom_id: Uuid,
        node_ids: &[String],
        db: &C,
    ) -> Result<HashMap<String, Vec<PurlSummary>>, Error> {
        let rows = sbom_node_purl_ref::Entity::find()
            .filter(sbom_node_purl_ref::Column::SbomId.eq(sbom_id))
            .filter(sbom_node_purl_ref::Column::NodeId.is_in(node_ids.to_vec()))
            .find_also_related(qualified_purl::Entity)
            .order_by_asc(qualified_purl::Column::Purl)
            .all(db)
            .await?;

        let mut result: HashMap<String, Vec<PurlSummary>> = HashMap::new();
        for (reference, purl) in rows {
            let Some(purl) = purl else { continue };
            result
                .entry(reference.node_id)
                .or_default()
                .push(PurlSummary::from_entity(&purl));
        }
        Ok(result)
    }

    /// Load the CPEs of the provided nodes, keyed by node ID.
    async fn node_cpes<C: ConnectionTrait>(
        &self,
        sbom_id: Uuid,
        node_ids: &[String],
        db: &C,
    ) -> Result<HashMap<String, Vec<String>>, Error> {
        let rows = sbom_node_cpe_ref::Entity::find()
            .filter(sbom_node_cpe_ref::Column::SbomId.eq(sbom_id))
            .filter(sbom_node_cpe_ref::Column::NodeId.is_in(node_ids.to_vec()))
            .find_also_related(cpe::Entity)
            .order_by_asc(cpe::Column::Id)
            .all(db)
            .await?;

        let mut result: HashMap<String, Vec<String>> = HashMap::new();
        for (reference, cpe) in rows {
            let Some(cpe) = cpe else { continue };
            match Cpe::try_from(CpeDto::from(cpe)) {
                Ok(cpe) => result
                    .entry(reference.node_id)
                    .or_default()
                    .push(cpe.to_string()),
                Err(err) => log::warn!("Failed to build CPE: {err}"),
            }
        }
        Ok(result)
    }

    /// Load the license assertions of the provided nodes, keyed by node ID.
    async fn node_licenses<C: ConnectionTrait>(
        &self,
        sbom_id: Uuid,
        node_ids: &[String],
        db: &C,
    ) -> Result<HashMap<String, Vec<LicenseInfo>>, Error> {
        #[derive(FromQueryResult)]
        struct Row {
            node_id: String,
            license_name: String,
            license_type: i32,
        }

        let rows: Vec<Row> = sbom_package_license::Entity::find()
            .filter(sbom_package_license::Column::SbomId.eq(sbom_id))
            .filter(sbom_package_license::Column::NodeId.is_in(node_ids.to_vec()))
            .join(
                JoinType::LeftJoin,
                sbom_package_license::Relation::SbomLicenseExpanded.def(),
            )
            .join(
                JoinType::LeftJoin,
                sbom_license_expanded::Relation::ExpandedLicense.def(),
            )
            .join(
                JoinType::LeftJoin,
                sbom_package_license::Relation::License.def(),
            )
            .filter(Expr::col((license::Entity, license::Column::Text)).is_not_null())
            .select_only()
            .distinct()
            .column(sbom_package_license::Column::NodeId)
            .column_as(license_text_coalesce(), "license_name")
            .column(sbom_package_license::Column::LicenseType)
            .order_by_asc(license_text_coalesce())
            .order_by_asc(sbom_package_license::Column::LicenseType)
            .into_model()
            .all(db)
            .await?;

        let mut result: HashMap<String, Vec<LicenseInfo>> = HashMap::new();
        for row in rows {
            result.entry(row.node_id).or_default().push(
                LicenseBasicInfo {
                    license_name: row.license_name,
                    license_type: row.license_type,
                }
                .into(),
            );
        }
        Ok(result)
    }

    /// Count packages for multiple SBOMs in a single query.
    #[instrument(skip(self, db), err(level=tracing::Level::INFO))]
    pub async fn batch_package_counts<C: ConnectionTrait>(
        &self,
        sbom_ids: &[Uuid],
        db: &C,
    ) -> Result<HashMap<Uuid, u64>, Error> {
        if sbom_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let counts: Vec<(Uuid, i64)> = sbom_package::Entity::find()
            .select_only()
            .column(sbom_package::Column::SbomId)
            .column_as(sbom_package::Column::NodeId.count(), "count")
            .filter(sbom_package::Column::SbomId.is_in(sbom_ids.to_vec()))
            .group_by(sbom_package::Column::SbomId)
            .into_tuple()
            .all(db)
            .await?;
        Ok(counts.into_iter().map(|(id, c)| (id, c as u64)).collect())
    }

    /// Fetch describing packages for multiple SBOMs in a single batch query.
    #[instrument(skip(self, db), err(level=tracing::Level::INFO))]
    pub async fn batch_describes_packages<C, P>(
        &self,
        sbom_ids: &[Uuid],
        db: &C,
    ) -> Result<HashMap<Uuid, Vec<P>>, Error>
    where
        C: ConnectionTrait,
        P: IntoPackage,
    {
        if sbom_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let mut query = package_relates_to_package::Entity::find()
            .filter(package_relates_to_package::Column::SbomId.is_in(sbom_ids.to_vec()))
            .filter(package_relates_to_package::Column::Relationship.eq(Relationship::Describes))
            .select_only()
            .column(package_relates_to_package::Column::SbomId)
            .column_as(sbom_node::Column::NodeId, "id")
            .column_as(sbom_node::Column::Name, "name")
            .column_as(sbom_package::Column::Group, "group")
            .column_as(sbom_package::Column::Version, "version")
            // join the right side (the described node) → package
            .join(
                JoinType::Join,
                package_relates_to_package::Relation::Right.def(),
            )
            .join(JoinType::Join, sbom_node::Relation::Package.def())
            .join(JoinType::Join, sbom_node::Relation::Sbom.def());

        query = P::build_query(query);

        // All selected columns must appear in GROUP BY. For SbomPackage,
        // P::build_query already adds most of these (duplicates are harmless);
        // for SbomPackageSummary (no-op build_query), these are essential.
        query = query
            .group_by(package_relates_to_package::Column::SbomId)
            .group_by(sbom_node::Column::NodeId)
            .group_by(sbom_node::Column::Name)
            .group_by(sbom_package::Column::Group)
            .group_by(sbom_package::Column::Version);

        #[derive(FromQueryResult)]
        struct BatchRow<R: FromQueryResult> {
            sbom_id: Uuid,
            #[sea_orm(nested)]
            package: R,
        }

        let rows: Vec<BatchRow<P::Row>> = query.into_model().all(db).await?;

        let mut result: HashMap<Uuid, Vec<P>> = HashMap::new();
        for row in rows {
            result
                .entry(row.sbom_id)
                .or_default()
                .push(P::from_row(row.package));
        }
        Ok(result)
    }

    /// Count affected vulnerabilities grouped by severity for multiple SBOMs
    /// in a single batch query, combining both PURL and CPE matching paths.
    #[instrument(skip(self, db), err(level=tracing::Level::INFO))]
    pub async fn batch_advisory_severity_counts<C: ConnectionTrait>(
        &self,
        sbom_ids: &[Uuid],
        db: &C,
    ) -> Result<HashMap<Uuid, SbomAdvisorySummary>, Error> {
        if sbom_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let stmt = Statement::from_sql_and_values(
            db.get_database_backend(),
            raw_sql::batch_severity_counts_sql(),
            vec![sbom_ids.to_vec().into()],
        );

        let rows = db.query_all_raw(stmt).await?;

        let mut result: HashMap<Uuid, SbomAdvisorySummary> = HashMap::new();
        for row in rows {
            let sbom_id: Uuid = row.try_get("", "sbom_id")?;
            let severity_str: String = row.try_get("", "severity")?;
            let count: i64 = row.try_get("", "count")?;

            let severity = match severity_str.as_str() {
                "none" => AffectedSeverity::None,
                "low" => AffectedSeverity::Low,
                "medium" => AffectedSeverity::Medium,
                "high" => AffectedSeverity::High,
                "critical" => AffectedSeverity::Critical,
                _ => AffectedSeverity::Unknown,
            };

            result
                .entry(sbom_id)
                .or_default()
                .insert(severity, count as u64);
        }

        Ok(result)
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn count_related_sboms<C: ConnectionTrait>(
        &self,
        references: Vec<SbomExternalPackageReference<'_>>,
        connection: &C,
    ) -> Result<Vec<i64>, Error> {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        enum Id {
            Cpe(Uuid),
            Purl(Uuid),
        }

        let ids = references
            .iter()
            .map(|r| match r {
                SbomExternalPackageReference::Cpe(c) => Id::Cpe(c.uuid()),
                SbomExternalPackageReference::Purl(p) => Id::Purl(p.qualifier_uuid()),
            })
            .collect::<Vec<_>>();

        let mut counts_map = HashMap::new();

        let cpes = ids
            .iter()
            .filter_map(|id| match id {
                Id::Cpe(id) => Some(*id),
                _ => None,
            })
            .collect::<Vec<_>>();

        counts_map.extend(
            sbom::Entity::find()
                .join(JoinType::Join, sbom::Relation::Node.def())
                .join(JoinType::Join, sbom_node::Relation::Cpe.def())
                .filter(sbom_node_cpe_ref::Column::CpeId.is_in(cpes))
                .group_by(sbom_node_cpe_ref::Column::CpeId)
                .select_only()
                .column(sbom_node_cpe_ref::Column::CpeId)
                .column_as(sbom_node::Column::SbomId.count(), "count")
                .into_tuple::<(Uuid, i64)>()
                .all(connection)
                .await?
                .into_iter()
                .map(|(id, count)| (Id::Cpe(id), count)),
        );

        let purls = ids
            .iter()
            .filter_map(|id| match id {
                Id::Purl(id) => Some(*id),
                _ => None,
            })
            .collect::<Vec<_>>();

        counts_map.extend(
            sbom::Entity::find()
                .join(JoinType::Join, sbom::Relation::Node.def())
                .join(JoinType::Join, sbom_node::Relation::Purl.def())
                .filter(sbom_node_purl_ref::Column::QualifiedPurlId.is_in(purls))
                .group_by(sbom_node_purl_ref::Column::QualifiedPurlId)
                .select_only()
                .column(sbom_node_purl_ref::Column::QualifiedPurlId)
                .column_as(sbom_node::Column::SbomId.count(), "count")
                .into_tuple::<(Uuid, i64)>()
                .all(connection)
                .await?
                .into_iter()
                .map(|(id, count)| (Id::Purl(id), count)),
        );

        // now use the inbound order and retrieve results in that order

        let result: Vec<i64> = ids
            .into_iter()
            .map(|id| counts_map.get(&id).copied().unwrap_or_default())
            .collect();

        // return result

        Ok(result)
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn find_related_sboms<C: ConnectionTrait>(
        &self,
        package_ref: SbomExternalPackageReference<'_>,
        paginated: impl Pagination,
        query: Query,
        connection: &C,
    ) -> Result<PaginatedResults<SbomSummary>, Error> {
        let select = sbom::Entity::find().join(JoinType::Join, sbom::Relation::Node.def());

        let select = match package_ref {
            SbomExternalPackageReference::Purl(purl) => select
                .join(JoinType::Join, sbom_node::Relation::Purl.def())
                .filter(sbom_node_purl_ref::Column::QualifiedPurlId.eq(purl.qualifier_uuid())),
            SbomExternalPackageReference::Cpe(cpe) => select
                .join(JoinType::Join, sbom_node::Relation::Cpe.def())
                .filter(sbom_node_cpe_ref::Column::CpeId.eq(cpe.uuid())),
        };

        let query = select
            .find_also_linked(sbom::SbomNodeLink)
            .find_also_related(source_document::Entity)
            .filtering_with(
                query,
                Columns::from_entity::<sbom::Entity>()
                    .add_columns(sbom_node::Entity)
                    .alias("sbom_node", "r0"),
            )?;

        // limit and execute

        let limiter = query.limiting(connection, paginated, &self.cache)?;

        let LimitedResult {
            items: sboms,
            total,
        } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        let filtered: Vec<_> = sboms
            .into_iter()
            .filter_map(|(sbom, node, source_document)| Some((sbom, node?, source_document?)))
            .collect();

        let items = SbomSummary::from_entities(filtered, self, false, connection).await?;

        Ok(PaginatedResults { items, total })
    }

    /// Fetch all related packages in the context of an SBOM.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip(self, db), err(level=tracing::Level::INFO))]
    pub async fn fetch_related_packages<C, R, P>(
        &self,
        sbom_id: Uuid,
        search: Query,
        options: R,
        which: Which,
        reference: impl Into<SbomNodeReference<'_>> + Debug,
        relationship: Option<Relationship>,
        db: &C,
    ) -> Result<R::Output<SbomPackageRelation<P>>, Error>
    where
        C: ConnectionTrait,
        R: Resulting,
        P: IntoPackage,
    {
        // which way

        log::debug!("Which: {which:?}");

        // select all qualified packages for which we have relationships

        let (filter, join) = match which {
            Which::Left => (
                package_relates_to_package::Column::LeftNodeId,
                package_relates_to_package::Relation::Right,
            ),
            Which::Right => (
                package_relates_to_package::Column::RightNodeId,
                package_relates_to_package::Relation::Left,
            ),
        };

        let mut query = package_relates_to_package::Entity::find()
            .filter(package_relates_to_package::Column::SbomId.eq(sbom_id))
            .select_only()
            .column_as(sbom_node::Column::NodeId, "id")
            .column_as(sbom_node::Column::Name, "name")
            .column_as(
                package_relates_to_package::Column::Relationship,
                "relationship",
            )
            .column_as(sbom_package::Column::Group, "group")
            .column_as(sbom_package::Column::Version, "version")
            // join the other side
            .join(JoinType::Join, join.def())
            .join(JoinType::Join, sbom_node::Relation::Package.def());

        query = P::build_query(query);

        // filter for reference

        query = match reference.into() {
            SbomNodeReference::All => {
                // sbom - add join to sbom table
                query.join(JoinType::Join, sbom_node::Relation::Sbom.def())
            }
            SbomNodeReference::Package(node_id) => {
                // package - set node id filter
                query.filter(filter.eq(node_id))
            }
        };

        // apply filter conditions

        query = query.filtering(search)?;

        // add relationship type filter

        if let Some(relationship) = relationship {
            query = query.filter(package_relates_to_package::Column::Relationship.eq(relationship));
        }

        // execute

        #[derive(FromQueryResult)]
        struct Row<P: FromQueryResult> {
            relationship: Relationship,
            #[sea_orm(nested)]
            package: P,
        }

        let r: R::Output<Row<P::Row>> = R::get(options, db, query, &self.cache).await?;

        Ok(r.flat_map_all(|row| {
            Some(SbomPackageRelation {
                relationship: row.relationship,
                package: P::from_row(row.package),
            })
        }))
    }

    /// A simplified version of [`Self::fetch_related_packages`].
    ///
    /// It uses [`Which::Right`] and the provided reference, [`Default::default`] for the rest.
    pub async fn related_packages<C: ConnectionTrait>(
        &self,
        sbom_id: Uuid,
        relationship: impl Into<Option<Relationship>>,
        pkg: impl Into<SbomNodeReference<'_>> + Debug,
        tx: &C,
    ) -> Result<Vec<SbomPackage>, Error> {
        let result = self
            .fetch_related_packages(
                sbom_id,
                Default::default(),
                (),
                Which::Left,
                pkg,
                relationship.into(),
                tx,
            )
            .await?;

        // turn into a map, removing duplicates

        let result: HashMap<_, _> = result
            .into_iter()
            .map(|r: SbomPackageRelation<SbomPackage>| (r.package.id.clone(), r.package))
            .collect();

        // take the de-duplicated values and return them

        Ok(result.into_values().collect())
    }
}

pub trait IntoPackage: Sized {
    type Row: FromQueryResult + Send + Sync + 'static;

    fn build_query(
        query: Select<package_relates_to_package::Entity>,
    ) -> Select<package_relates_to_package::Entity>;

    fn from_row(row: Self::Row) -> Self;
}

impl IntoPackage for SbomPackageSummary {
    type Row = PackageCatcherBase;

    fn build_query(
        query: Select<package_relates_to_package::Entity>,
    ) -> Select<package_relates_to_package::Entity> {
        query
    }

    fn from_row(row: Self::Row) -> Self {
        Self {
            id: row.id,
            name: row.name,
            group: row.group,
            version: row.version,
        }
    }
}

impl IntoPackage for SbomPackage {
    type Row = PackageCatcher;

    fn build_query(
        mut query: Select<package_relates_to_package::Entity>,
    ) -> Select<package_relates_to_package::Entity> {
        // we're joining more, so we need to group now

        query = query
            .group_by(sbom_node::Column::NodeId)
            .group_by(sbom_node::Column::Name)
            .group_by(package_relates_to_package::Column::Relationship)
            .group_by(sbom_package::Column::Group)
            .group_by(sbom_package::Column::Version);

        // join ref tables

        query = query
            .join(JoinType::LeftJoin, sbom_node::Relation::Purl.def())
            .join(JoinType::LeftJoin, sbom_node::Relation::Cpe.def());

        // collect licenses

        query = join_licenses(query);

        // collect PURLs and CPEs

        query = join_purls_and_cpes(query);

        query
    }

    fn from_row(row: Self::Row) -> Self {
        let purl = PurlSummary::from_values(row.purls);

        let cpe = row
            .cpes
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|cpe| {
                serde_json::from_value::<CpeDto>(cpe.clone())
                    .inspect_err(|err| {
                        log::warn!("Failed to deserialize CPE: {err}");
                    })
                    .ok()
            })
            .flat_map(|cpe| {
                log::debug!("CPE: {cpe:?}");
                Cpe::try_from(cpe)
                    .inspect_err(|err| {
                        log::warn!("Failed to build CPE: {err}");
                    })
                    .ok()
            })
            .map(|cpe| cpe.to_string())
            .collect();

        // License names are now pre-expanded via JOIN with expanded_license table
        // No need to build licenses_ref_mapping manually
        let licenses = row
            .licenses
            .into_iter()
            .map(|license| license.into())
            .collect();

        SbomPackage {
            id: row.base.id,
            name: row.base.name,
            group: row.base.group,
            version: row.base.version,
            purl,
            cpe,
            licenses,
            #[allow(deprecated)]
            licenses_ref_mapping: vec![], // No longer needed - licenses are pre-expanded
        }
    }
}

/// Join CPE and PURL information.
///
/// Given a select over something which already joins sbom_node_purl_ref and
/// sbom_node_cpe_ref, this adds joins to fetch the data for PURLs and CPEs so that it can be
/// built using [`package_from_row`].
///
/// This will add the columns `purls` and `cpes` to the selected output.
fn join_purls_and_cpes<E>(query: Select<E>) -> Select<E>
where
    E: EntityTrait,
{
    query
        .join(JoinType::LeftJoin, sbom_node_purl_ref::Relation::Purl.def())
        .join(
            JoinType::LeftJoin,
            qualified_purl::Relation::VersionedPurl.def(),
        )
        .join(JoinType::LeftJoin, versioned_purl::Relation::BasePurl.def())
        // aggregate the purls
        .column_as(
            Expr::cust_with_exprs(
                "coalesce(array_agg(distinct $1) filter (where $2), '{}')",
                [
                    qualified_purl::Column::Purl.into_simple_expr(),
                    sbom_node_purl_ref::Column::QualifiedPurlId
                        .is_not_null()
                        .into_simple_expr(),
                ],
            ),
            "purls",
        )
        .join(JoinType::LeftJoin, sbom_node_cpe_ref::Relation::Cpe.def())
        // aggregate the cpes
        .column_as(
            Expr::cust_with_exprs(
                "to_json(coalesce(array_agg(distinct $1) filter (where $2), '{}'))",
                [
                    Expr::col(cpe::Entity).into_simple_expr(),
                    sbom_node_cpe_ref::Column::CpeId.is_not_null(),
                ],
            ),
            "cpes",
        )
}

/// Join License information.
///
/// Given a select over sbom_package, this adds joins to fetch the data for Licenses so that it can be
/// built using [`package_from_row`].
///
/// This will add the column `licenses` to the selected output.
fn join_licenses<E>(query: Select<E>) -> Select<E>
where
    E: EntityTrait,
{
    query
        .column_as(
            Expr::cust_with_exprs(
                "coalesce(json_agg(distinct jsonb_build_object('license_name', $1, 'license_type', $2)) filter (where $3), '[]'::json)",
                [
                    license_text_coalesce(),
                    sbom_package_license::Column::LicenseType.into_simple_expr(),
                    Expr::col((license::Entity, license::Column::Text)).is_not_null(),
                ],
            ),
            "licenses",
        )
        .join(
            JoinType::LeftJoin,
            sbom_node::Relation::PackageLicense.def(),
        )
        .join(
            JoinType::LeftJoin,
            sbom_package_license::Relation::SbomLicenseExpanded.def(),
        )
        .join(
            JoinType::LeftJoin,
            sbom_license_expanded::Relation::ExpandedLicense.def(),
        )
        .join(
            JoinType::LeftJoin,
            sbom_package_license::Relation::License.def(),
        )
}

#[derive(FromQueryResult)]
pub struct PackageCatcher {
    #[sea_orm(nested)]
    base: PackageCatcherBase,

    purls: Vec<Value>,
    cpes: Value,

    licenses: Vec<LicenseBasicInfo>,
}

#[derive(FromQueryResult)]
pub struct PackageCatcherBase {
    id: String,
    name: String,
    group: Option<String>,
    version: Option<String>,
}

#[derive(Serialize, Deserialize, FromJsonQueryResult)]
pub struct LicenseBasicInfo {
    pub license_name: String,
    pub license_type: i32,
}

#[derive(Debug)]
pub struct QueryCatcher {
    pub advisory: Arc<advisory::Model>,
    pub qualified_purl: Option<Arc<qualified_purl::Model>>,
    /// The base PURL ID for the matched purl_status row. None for CPE-based product status rows.
    pub base_purl_id: Option<Uuid>,
    pub sbom_package: Arc<sbom_package::Model>,
    pub sbom_node: Arc<sbom_node::Model>,
    pub advisory_vulnerability: Arc<advisory_vulnerability::Model>,
    pub vulnerability: Arc<vulnerability::Model>,
    pub context_cpe: Option<Arc<cpe::Model>>,
    pub assertion_context_id: Option<Uuid>,
    pub status: Arc<status::Model>,
    pub organization: Option<Arc<organization::Model>>,
}

impl FromQueryResult for QueryCatcher {
    fn from_query_result(res: &QueryResult, _pre: &str) -> Result<Self, DbErr> {
        Ok(Self {
            advisory: Arc::new(Self::from_query_result_multi_model(
                res,
                "",
                advisory::Entity,
            )?),
            advisory_vulnerability: Arc::new(Self::from_query_result_multi_model(
                res,
                "",
                advisory_vulnerability::Entity,
            )?),
            vulnerability: Arc::new(Self::from_query_result_multi_model(
                res,
                "",
                vulnerability::Entity,
            )?),
            qualified_purl: Self::from_query_result_multi_model_optional(
                res,
                "",
                qualified_purl::Entity,
            )?
            .map(Arc::new),
            base_purl_id: res
                .try_get::<Option<Uuid>>("", "base_purl_id")
                .unwrap_or(None),
            sbom_package: Arc::new(Self::from_query_result_multi_model(
                res,
                "",
                sbom_package::Entity,
            )?),
            sbom_node: Arc::new(Self::from_query_result_multi_model(
                res,
                "",
                sbom_node::Entity,
            )?),
            context_cpe: Self::from_query_result_multi_model_optional(res, "", cpe::Entity)?
                .map(Arc::new),
            assertion_context_id: res.try_get("", "assertion_context_id")?,
            status: Arc::new(Self::from_query_result_multi_model(
                res,
                "",
                status::Entity,
            )?),
            organization: Self::from_query_result_multi_model_optional(
                res,
                "",
                organization::Entity,
            )?
            .map(Arc::new),
        })
    }
}

impl FromQueryResultMultiModel for QueryCatcher {
    fn try_into_multi_model<E: EntityTrait>(select: Select<E>) -> Result<Select<E>, DbErr> {
        select
            .column_as(
                trustify_entity::purl_status::Column::AssertionContextId,
                "assertion_context_id",
            )
            .try_model_columns(advisory::Entity)?
            .try_model_columns(advisory_vulnerability::Entity)?
            .try_model_columns(vulnerability::Entity)?
            .try_model_columns(base_purl::Entity)?
            .try_model_columns(versioned_purl::Entity)?
            .try_model_columns(qualified_purl::Entity)?
            .try_model_columns(sbom_package::Entity)?
            .try_model_columns(sbom_node::Entity)?
            .try_model_columns(status::Entity)?
            .try_model_columns(cpe::Entity)?
            .try_model_columns(organization::Entity)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use test_context::test_context;
    use test_log::test;

    use trustify_common::db::pagination_cache::PaginationCache;
    use trustify_common::db::query::q;
    use trustify_common::hashing::Digests;
    use trustify_common::model::Paginated;
    use trustify_entity::labels::Labels;
    use trustify_test_context::TrustifyContext;

    #[test_context(TrustifyContext)]
    #[test(tokio::test)]
    async fn all_sboms(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
        let sbom_v1 = ctx
            .graph
            .ingest_sbom(
                Labels::default(),
                &Digests::digest("RHSA-1"),
                Some("http://redhat.com/test.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;
        let sbom_v1_again = ctx
            .graph
            .ingest_sbom(
                Labels::default(),
                &Digests::digest("RHSA-1"),
                Some("http://redhat.com/test.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;
        let sbom_v2 = ctx
            .graph
            .ingest_sbom(
                Labels::default(),
                &Digests::digest("RHSA-2"),
                Some("http://myspace.com/test.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;

        let _other_sbom = ctx
            .graph
            .ingest_sbom(
                Labels::default(),
                &Digests::digest("RHSA-3"),
                Some("http://geocities.com/other.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;

        assert_eq!(sbom_v1.sbom.sbom_id, sbom_v1_again.sbom.sbom_id);
        assert_ne!(sbom_v1.sbom.sbom_id, sbom_v2.sbom.sbom_id);

        let fetch = SbomService::new(PaginationCache::for_test());

        let fetched = fetch
            .fetch_sboms::<_, SbomPackage>(
                q("MySpAcE").sort("name,authors,published"),
                Paginated {
                    total: true,
                    ..Default::default()
                },
                Default::default(),
                &ctx.db,
            )
            .await?;

        log::debug!("{:#?}", fetched.items);
        assert_eq!(Some(1), fetched.total);

        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(tokio::test)]
    async fn labels(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
        let _sbom1 = ctx
            .graph
            .ingest_sbom(
                Labels::new()
                    .add("source", "test")
                    .add("ci", "job1")
                    .add("team", "a"),
                &Digests::digest("RHSA-1"),
                Some("http://redhat.com/test1.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;

        let _sbom2 = ctx
            .graph
            .ingest_sbom(
                Labels::new()
                    .add("source", "test")
                    .add("ci", "job2")
                    .add("team", "b"),
                &Digests::digest("RHSA-2"),
                Some("http://redhat.com/test2.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;

        let _sbom3 = ctx
            .graph
            .ingest_sbom(
                Labels::new()
                    .add("source", "test")
                    .add("ci", "job2")
                    .add("team", "a"),
                &Digests::digest("RHSA-3"),
                Some("http://redhat.com/test3.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;

        let service = SbomService::new(PaginationCache::for_test());

        let paginated_with_total = Paginated {
            total: true,
            ..Default::default()
        };

        let fetched = service
            .fetch_sboms::<_, SbomPackage>(
                Query::default(),
                paginated_with_total,
                FetchOptions::default().labels(("ci", "job1")),
                &ctx.db,
            )
            .await?;
        assert_eq!(Some(1), fetched.total);

        let fetched = service
            .fetch_sboms::<_, SbomPackage>(
                Query::default(),
                paginated_with_total,
                FetchOptions::default().labels(("ci", "job2")),
                &ctx.db,
            )
            .await?;
        assert_eq!(Some(2), fetched.total);

        let fetched = service
            .fetch_sboms::<_, SbomPackage>(
                Query::default(),
                paginated_with_total,
                FetchOptions::default().labels(("ci", "job3")),
                &ctx.db,
            )
            .await?;
        assert_eq!(Some(0), fetched.total);

        let fetched = service
            .fetch_sboms::<_, SbomPackage>(
                Query::default(),
                paginated_with_total,
                FetchOptions::default().labels(("foo", "bar")),
                &ctx.db,
            )
            .await?;
        assert_eq!(Some(0), fetched.total);

        let fetched = service
            .fetch_sboms::<_, SbomPackage>(
                Query::default(),
                paginated_with_total,
                Default::default(),
                &ctx.db,
            )
            .await?;
        assert_eq!(Some(3), fetched.total);

        let fetched = service
            .fetch_sboms::<_, SbomPackage>(
                Query::default(),
                paginated_with_total,
                FetchOptions::default().labels([("ci", "job2"), ("team", "a")]),
                &ctx.db,
            )
            .await?;
        assert_eq!(Some(1), fetched.total);

        Ok(())
    }

    #[test_context(TrustifyContext, skip_teardown)]
    #[test(tokio::test)]
    async fn delete_sbom(ctx: TrustifyContext) -> Result<(), anyhow::Error> {
        let sbom_v1 = ctx
            .graph
            .ingest_sbom(
                Labels::default(),
                &Digests::digest("RHSA-1"),
                Some("http://redhat.com/test.json".to_string()),
                (),
                &ctx.db,
            )
            .await?;

        let service = SbomService::new(PaginationCache::for_test());

        assert!(
            // A digest is expected
            !service
                .delete_sboms(vec![sbom_v1.sbom.sbom_id], &ctx.db)
                .await?
                .is_empty()
        );
        assert!(
            // No SBOM, no digest
            service
                .delete_sboms(vec![sbom_v1.sbom.sbom_id], &ctx.db)
                .await?
                .is_empty()
        );

        Ok(())
    }
}
