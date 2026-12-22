use super::SbomSummary;
use crate::{
    Error,
    advisory::model::AdvisoryHead,
    common::{
        fix_statement::{fix_statement, reported_slug_sql},
        model::ScoredVector,
    },
    lightwell,
    purl::model::{details::purl::StatusContext, summary::purl::PurlSummary},
    sbom::{
        model::{SbomPackage, raw_sql},
        service::{SbomService, sbom::QueryCatcher},
    },
    vulnerability::model::VulnerabilityHead,
};
use ::cpe::uri::OwnedUri;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, FromQueryResult, JoinType,
    ModelTrait, QueryFilter, QueryOrder, QueryResult, QuerySelect, RelationTrait, Statement,
};
use sea_query::{Asterisk, Expr, ExprTrait, Func, PgFunc, SimpleExpr};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map},
    sync::Arc,
};
use tracing::{Instrument, info_span, instrument};
use trustify_common::{db::VersionMatches, memo::Memo};
use trustify_entity::{
    advisory, advisory_vulnerability, advisory_vulnerability_score, base_purl, cpe, organization,
    purl_status, qualified_purl, sbom, sbom_node, sbom_node_purl_ref, sbom_package,
    source_document, status, version_range, versioned_purl, vulnerability,
};
use utoipa::ToSchema;
use uuid::Uuid;

/// Lightweight struct to collect only IDs from the initial query
#[derive(Debug, Clone)]
struct IdSet {
    advisory_id: Uuid,
    qualified_purl_id: Option<Uuid>,
    base_purl_id: Option<Uuid>,
    sbom_id: Uuid,
    sbom_node_id: String,
    advisory_vulnerability_advisory_id: Uuid,
    advisory_vulnerability_vulnerability_id: String,
    vulnerability_id: String,
    context_cpe_id: Option<Uuid>,
    status_id: Uuid,
    organization_id: Option<Uuid>,
}

impl FromQueryResult for IdSet {
    fn from_query_result(res: &QueryResult, _pre: &str) -> Result<Self, DbErr> {
        Ok(Self {
            advisory_id: res.try_get("", "advisory_id")?,
            qualified_purl_id: res.try_get::<Option<Uuid>>("", "qualified_purl_id")?,
            base_purl_id: res.try_get::<Option<Uuid>>("", "base_purl_id")?,
            sbom_id: res.try_get("", "sbom_id")?,
            sbom_node_id: res.try_get("", "node_id")?,
            advisory_vulnerability_advisory_id: res.try_get("", "av_advisory_id")?,
            advisory_vulnerability_vulnerability_id: res.try_get("", "av_vulnerability_id")?,
            vulnerability_id: res.try_get("", "vulnerability_id")?,
            context_cpe_id: res.try_get::<Option<Uuid>>("", "cpe_id")?,
            status_id: res.try_get("", "status_id")?,
            organization_id: res.try_get::<Option<Uuid>>("", "organization_id")?,
        })
    }
}

/// Fix version info from "fixed" purl_status entries
#[derive(Debug, FromQueryResult)]
struct FixVersionEntry {
    advisory_id: Uuid,
    vulnerability_id: String,
    base_purl_id: Uuid,
    context_cpe_id: Option<Uuid>,
    high_version: Option<String>,
}

/// Advisory, vulnerability, package and CPE identity of a fix.
type FixVersionKey = (Uuid, String, Uuid, Option<Uuid>);

/// Same-line Lightwell fixes of a remaining finding, by package, installed version and CVE, each
/// with the Lightwell record (advisory ID) it is attributed to, in resolver order.
pub type LightwellFixes = BTreeMap<(Uuid, String, String), Vec<(Uuid, String)>>;

/// Findings an installed Lightwell build resolves, by package, installed version and CVE, with the
/// Lightwell records (advisory IDs) the fix is attributed to. Collected only when the caller asks
/// for resolved statuses.
pub type LightwellResolved = BTreeMap<(Uuid, String, String), Vec<Uuid>>;

/// A Lightwell status of the response: record, CVE, status slug and the record's fixes.
type LightwellStatusKey = (Uuid, String, String, Vec<String>);

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SbomDetails {
    #[serde(flatten)]
    pub summary: SbomSummary<SbomPackage>,

    pub advisories: Vec<SbomAdvisory>,
}

/// Resolved statuses of SBOM components an upstream advisory speaks for without any of its
/// statements matching the installed version: `fixed` from an upstream fix version at or below
/// the installed one, `not_affected` otherwise (see [`raw_sql::derived_resolved_statuses_sql`]).
///
/// They only supplement `matched`: a component and vulnerability pair any matched statement
/// covers, with whatever status, keeps exactly the matched statuses.
async fn derived_resolved_statuses<C: ConnectionTrait>(
    sbom: &sbom::Model,
    matched: &[IdSet],
    tx: &C,
) -> Result<Vec<IdSet>, Error> {
    let covered: BTreeSet<(&str, &str)> = matched
        .iter()
        .map(|id_set| {
            (
                id_set.sbom_node_id.as_str(),
                id_set.vulnerability_id.as_str(),
            )
        })
        .collect();

    let status_ids: BTreeMap<String, Uuid> = status::Entity::find()
        .filter(status::Column::Slug.is_in(["fixed", "not_affected"]))
        .all(tx)
        .await?
        .into_iter()
        .map(|status| (status.slug, status.id))
        .collect();

    let rows = tx
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            raw_sql::derived_resolved_statuses_sql(),
            [sbom.sbom_id.into()],
        ))
        .instrument(info_span!("derived_resolved_statuses_sql"))
        .await?;

    let mut derived = Vec::new();
    for row in rows {
        let sbom_node_id: String = row.try_get("", "node_id")?;
        let vulnerability_id: String = row.try_get("", "vulnerability_id")?;
        if covered.contains(&(sbom_node_id.as_str(), vulnerability_id.as_str())) {
            continue;
        }
        let slug: String = row.try_get("", "resolved_slug")?;
        let status_id = *status_ids
            .get(&slug)
            .ok_or_else(|| Error::Internal(format!("the `{slug}` status is missing")))?;
        derived.push(IdSet {
            advisory_id: row.try_get("", "advisory_id")?,
            qualified_purl_id: row.try_get("", "qualified_purl_id")?,
            base_purl_id: row.try_get("", "base_purl_id")?,
            sbom_id: row.try_get("", "sbom_id")?,
            sbom_node_id,
            advisory_vulnerability_advisory_id: row.try_get("", "av_advisory_id")?,
            advisory_vulnerability_vulnerability_id: row.try_get("", "av_vulnerability_id")?,
            vulnerability_id,
            context_cpe_id: row.try_get("", "cpe_id")?,
            status_id,
            organization_id: row.try_get("", "organization_id")?,
        });
    }

    Ok(derived)
}

/// `not_affected` statuses, under the live Lightwell records naming them, for the CVEs a record
/// of an SBOM component's package names while no upstream statement speaks for that component
/// and CVE (none is in `covered`). Lightwell never marks a package affected: such a CVE is not
/// affected, unless the installed build resolves it, which the caller lists as Applied.
async fn lightwell_only_statuses<C: ConnectionTrait>(
    sbom: &sbom::Model,
    covered: &[IdSet],
    tx: &C,
) -> Result<Vec<IdSet>, Error> {
    #[derive(FromQueryResult)]
    struct PackagePurl {
        node_id: String,
        qualified_purl_id: Uuid,
        base_purl_id: Uuid,
    }
    let packages = PackagePurl::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        raw_sql::sbom_package_purls_sql(),
        [sbom.sbom_id.into()],
    ))
    .all(tx)
    .instrument(info_span!("sbom_package_purls_sql"))
    .await?;

    let evidence =
        lightwell::Evidence::load(packages.iter().map(|package| package.base_purl_id), tx).await?;
    let covered: BTreeSet<(&str, &str)> = covered
        .iter()
        .map(|id_set| {
            (
                id_set.sbom_node_id.as_str(),
                id_set.vulnerability_id.as_str(),
            )
        })
        .collect();
    let candidates = packages
        .iter()
        .flat_map(|package| {
            evidence
                .named_cves(package.base_purl_id)
                .into_iter()
                .filter(|(_, cve)| !covered.contains(&(package.node_id.as_str(), *cve)))
                .map(move |(record, cve)| (package, record, cve.to_string()))
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Ok(vec![]);
    }

    // A CVE a record names without any vulnerability entry has nothing to report.
    let known = vulnerability::Entity::find()
        .filter(
            vulnerability::Column::Id.is_in(
                candidates
                    .iter()
                    .map(|(_, _, cve)| cve.clone())
                    .collect::<BTreeSet<_>>(),
            ),
        )
        .all(tx)
        .await?
        .into_iter()
        .map(|vulnerability| vulnerability.id)
        .collect::<BTreeSet<_>>();
    let records = advisory::Entity::find()
        .filter(
            advisory::Column::Id.is_in(
                candidates
                    .iter()
                    .map(|(_, record, _)| *record)
                    .collect::<BTreeSet<_>>(),
            ),
        )
        .all(tx)
        .await?
        .into_iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let not_affected = status::Entity::find()
        .filter(status::Column::Slug.eq("not_affected"))
        .one(tx)
        .await?
        .ok_or_else(|| Error::Internal("the `not_affected` status is missing".into()))?
        .id;

    Ok(candidates
        .into_iter()
        .filter(|(_, _, cve)| known.contains(cve))
        .filter_map(|(package, record, cve)| {
            let record = records.get(&record)?;
            Some(IdSet {
                advisory_id: record.id,
                qualified_purl_id: Some(package.qualified_purl_id),
                base_purl_id: Some(package.base_purl_id),
                sbom_id: sbom.sbom_id,
                sbom_node_id: package.node_id.clone(),
                // the record's own entry: its statuses are filed under its identifier
                advisory_vulnerability_advisory_id: record.id,
                advisory_vulnerability_vulnerability_id: record.identifier.clone(),
                vulnerability_id: cve,
                context_cpe_id: None,
                status_id: not_affected,
                organization_id: record.issuer_id,
            })
        })
        .collect())
}

impl SbomDetails {
    /// turn an (sbom, sbom_node) row into an [`SbomDetails`], if possible
    #[instrument(skip(service, tx), err(level=tracing::Level::INFO))]
    pub async fn from_entity<C>(
        (sbom, node, source_document): (sbom::Model, sbom_node::Model, source_document::Model),
        service: &SbomService,
        tx: &C,
        statuses: Vec<String>,
    ) -> Result<Option<SbomDetails>, Error>
    where
        C: ConnectionTrait,
    {
        let summary =
            SbomSummary::from_entity((sbom.clone(), node, source_document), service, tx).await?;
        // Whether the caller asks for resolved (`fixed`) statuses too; no filter means all.
        let include_resolved = statuses.is_empty() || statuses.iter().any(|slug| slug == "fixed");

        let mut query = sbom
            .find_related(sbom_package::Entity)
            .distinct()
            .select_only()
            .column_as(advisory::Column::Id, "advisory_id")
            .column_as(advisory_vulnerability::Column::AdvisoryId, "av_advisory_id")
            .column_as(
                advisory_vulnerability::Column::VulnerabilityId,
                "av_vulnerability_id",
            )
            .column_as(vulnerability::Column::Id, "vulnerability_id")
            .column_as(qualified_purl::Column::Id, "qualified_purl_id")
            .column_as(base_purl::Column::Id, "base_purl_id")
            .column_as(sbom_package::Column::SbomId, "sbom_id")
            .column_as(sbom_package::Column::NodeId, "node_id")
            // A statement naming a fix version is reported as `fixed`, even when phrased as an
            // exact `not_affected` (see `common::fix_statement`).
            .column_as(
                Expr::cust(format!(
                    // the seed data holds two `fixed` rows; any one carries the slug
                    r#"(SELECT "reported"."id" FROM "status" AS "reported" WHERE "reported"."slug" = {} ORDER BY "reported"."id" LIMIT 1)"#,
                    reported_slug_sql()
                )),
                "status_id",
            )
            .column_as(cpe::Column::Id, "cpe_id")
            .column_as(organization::Column::Id, "organization_id")
            .join(JoinType::Join, sbom_package::Relation::Node.def())
            .join(JoinType::LeftJoin, sbom_node::Relation::Purl.def())
            .join(JoinType::LeftJoin, sbom_node_purl_ref::Relation::Purl.def())
            .join(
                JoinType::LeftJoin,
                qualified_purl::Relation::VersionedPurl.def(),
            )
            .join(JoinType::LeftJoin, versioned_purl::Relation::BasePurl.def())
            .join(JoinType::Join, base_purl::Relation::PurlStatus.def())
            .join(JoinType::Join, purl_status::Relation::Status.def());

        if !statuses.is_empty() {
            query = query
                .filter(Expr::col((status::Entity, status::Column::Slug)).is_in(statuses.clone()));
        }

        query = query.filter(Expr::cust_with_values(
            raw_sql::context_cpe_filter_sql(),
            vec![sbom.sbom_id],
        ));

        // Dual query strategy to collect vulnerability matches by both PURL and CPE:
        // 1. SeaORM query: PURL-based vulnerability matching through purl_status table
        //    - Matches packages by Package URL (e.g., pkg:maven/org.example/lib@1.2.3)
        //    - Uses version_matches() function to check if package version falls in vulnerable range
        // 2. Raw SQL query: CPE-based vulnerability matching through product_status table
        //    - Matches packages by Common Platform Enumeration (e.g., cpe:2.3:a:vendor:product:1.0)
        //    - Handles products identified by CPE rather than PURL
        // Both queries collect the same ID structure and are combined to ensure comprehensive coverage

        // Collect only IDs from the first query
        let mut id_sets: Vec<IdSet> = query
            .join(
                JoinType::LeftJoin,
                purl_status::Relation::VersionRange.def(),
            )
            .filter(SimpleExpr::FunctionCall(
                Func::cust(VersionMatches)
                    .arg(Expr::col((
                        versioned_purl::Entity,
                        versioned_purl::Column::Version,
                    )))
                    .arg(Expr::col((version_range::Entity, Asterisk))),
            ))
            .join(JoinType::LeftJoin, purl_status::Relation::ContextCpe.def())
            .join(JoinType::Join, purl_status::Relation::Advisory.def())
            .filter(Expr::col((advisory::Entity, advisory::Column::Deprecated)).eq(false))
            .join(JoinType::LeftJoin, advisory::Relation::Issuer.def())
            .join(
                JoinType::Join,
                purl_status::Relation::AdvisoryVulnerability.def(),
            )
            .join(
                JoinType::Join,
                advisory_vulnerability::Relation::Vulnerability.def(),
            )
            .into_model::<IdSet>()
            .all(tx)
            .instrument(info_span!("fetch IDs"))
            .await?;

        tracing::debug!("Collected {} ID sets from first query", id_sets.len());

        // Execute the raw SQL query and collect IDs
        let raw_results = tx
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                raw_sql::product_advisory_info_sql(),
                [sbom.sbom_id.into(), statuses.clone().into()],
            ))
            .instrument(info_span!("product_advisory_info_sql"))
            .await?;

        // Convert raw SQL results to IdSet objects
        for row in raw_results {
            match IdSet::from_query_result(&row, "") {
                Ok(result) => id_sets.push(result),
                Err(err) => return Err(Error::from(err)),
            }
        }

        // Raw SQL query 2: CPE-based vulnerability matching through
        // sbom_node_cpe_ref x cpe_status (package-level CPE identity,
        // populated by the CVE loader from affected[].cpes). Deliberately
        // does not apply context_cpe_filter_sql(): that filter encodes Red Hat
        // product-stream membership, which is unrelated to component-level
        // CPEs harvested from third-party SBOMs.
        let cpe_raw_results = tx
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                raw_sql::cpe_advisory_info_sql(),
                [sbom.sbom_id.into(), statuses.clone().into()],
            ))
            .instrument(info_span!("cpe_advisory_info_sql"))
            .await?;

        for row in cpe_raw_results {
            match IdSet::from_query_result(&row, "") {
                Ok(result) => id_sets.push(result),
                Err(err) => return Err(Error::from(err)),
            }
        }

        // A Lightwell record key is remediation evidence, never a vulnerability of the SBOM.
        id_sets.retain(|id_set| !lightwell::is_record_key(&id_set.vulnerability_id));

        // Derived resolved statuses answer an explicit request for resolved statuses (the
        // `include_resolved` projection). Without a status filter, the details list the matched
        // statements only, as before.
        // Derived rows, and the Lightwell-only rows of CVEs no upstream statement speaks for,
        // are candidates for Lightwell resolution (Applied) like affected rows; one Lightwell
        // does not resolve is kept only when its own status is requested.
        let mut derived_keys = BTreeSet::<(String, String)>::new();
        let mut lightwell_only = BTreeSet::<(Uuid, String, String)>::new();
        if statuses
            .iter()
            .any(|slug| slug == "fixed" || slug == "not_affected")
        {
            let derived = derived_resolved_statuses(&sbom, &id_sets, tx).await?;
            id_sets.extend(derived.iter().cloned());
            let only = lightwell_only_statuses(&sbom, &id_sets, tx).await?;
            lightwell_only.extend(only.iter().map(|id_set| {
                (
                    id_set.advisory_id,
                    id_set.sbom_node_id.clone(),
                    id_set.vulnerability_id.clone(),
                )
            }));
            derived_keys.extend(
                derived
                    .iter()
                    .chain(&only)
                    .map(|id_set| (id_set.sbom_node_id.clone(), id_set.vulnerability_id.clone())),
            );
            id_sets.extend(only);
        }

        tracing::debug!("Combined {} total ID sets", id_sets.len());

        // Extract unique IDs for each entity type
        let mut advisory_ids_set: BTreeSet<Uuid> = BTreeSet::new();
        let mut qualified_purl_ids_set: BTreeSet<Uuid> = BTreeSet::new();
        let mut sbom_package_ids_set: BTreeSet<(Uuid, String)> = BTreeSet::new();
        let mut advisory_vulnerability_ids_set: BTreeSet<(Uuid, String)> = BTreeSet::new();
        let mut vulnerability_ids_set: BTreeSet<String> = BTreeSet::new();
        let mut cpe_ids_set: BTreeSet<Uuid> = BTreeSet::new();
        let mut status_ids_set: BTreeSet<Uuid> = BTreeSet::new();
        let mut organization_ids_set: BTreeSet<Uuid> = BTreeSet::new();

        for id_set in &id_sets {
            advisory_ids_set.insert(id_set.advisory_id);
            if let Some(qp_id) = id_set.qualified_purl_id {
                qualified_purl_ids_set.insert(qp_id);
            }
            sbom_package_ids_set.insert((id_set.sbom_id, id_set.sbom_node_id.clone()));
            advisory_vulnerability_ids_set.insert((
                id_set.advisory_vulnerability_advisory_id,
                id_set.advisory_vulnerability_vulnerability_id.clone(),
            ));
            vulnerability_ids_set.insert(id_set.vulnerability_id.clone());
            if let Some(cpe_id) = id_set.context_cpe_id {
                cpe_ids_set.insert(cpe_id);
            }
            status_ids_set.insert(id_set.status_id);
            if let Some(org_id) = id_set.organization_id {
                organization_ids_set.insert(org_id);
            }
        }

        let advisory_ids: Vec<Uuid> = advisory_ids_set.into_iter().collect();
        let qualified_purl_ids: Vec<Uuid> = qualified_purl_ids_set.into_iter().collect();
        let sbom_package_ids: Vec<(Uuid, String)> = sbom_package_ids_set.into_iter().collect();
        let advisory_vulnerability_ids: Vec<(Uuid, String)> =
            advisory_vulnerability_ids_set.into_iter().collect();
        let vulnerability_ids: Vec<String> = vulnerability_ids_set.into_iter().collect();
        let cpe_ids: Vec<Uuid> = cpe_ids_set.into_iter().collect();
        let status_ids: Vec<Uuid> = status_ids_set.into_iter().collect();
        let organization_ids: Vec<Uuid> = organization_ids_set.into_iter().collect();

        // Pre-fetch all entities in bulk and build lookup maps with Arc
        let advisories_map: BTreeMap<Uuid, Arc<advisory::Model>> = advisory::Entity::find()
            .filter(Expr::col(advisory::Column::Id).eq(PgFunc::any(advisory_ids.clone())))
            .all(tx)
            .await?
            .into_iter()
            .map(|adv| (adv.id, Arc::new(adv)))
            .collect();
        tracing::debug!("Pre-fetched {} advisories", advisories_map.len());

        let qualified_purls_map: BTreeMap<Uuid, Arc<qualified_purl::Model>> =
            qualified_purl::Entity::find()
                .filter(Expr::col(qualified_purl::Column::Id).eq(PgFunc::any(qualified_purl_ids)))
                .all(tx)
                .await?
                .into_iter()
                .map(|qp| (qp.id, Arc::new(qp)))
                .collect();
        tracing::debug!("Pre-fetched {} qualified_purls", qualified_purls_map.len());

        let (sbom_ids, node_ids): (Vec<Uuid>, Vec<String>) =
            sbom_package_ids.iter().cloned().unzip();
        let sbom_packages_map: BTreeMap<(Uuid, String), Arc<sbom_package::Model>> =
            sbom_package::Entity::find()
                .filter(Expr::col(sbom_package::Column::SbomId).eq(PgFunc::any(sbom_ids)))
                .filter(Expr::col(sbom_package::Column::NodeId).eq(PgFunc::any(node_ids.clone())))
                .all(tx)
                .await?
                .into_iter()
                .map(|sp| ((sp.sbom_id, sp.node_id.clone()), Arc::new(sp)))
                .collect();
        tracing::debug!("Pre-fetched {} sbom_packages", sbom_packages_map.len());

        let sbom_nodes_map: BTreeMap<String, Arc<sbom_node::Model>> = sbom_node::Entity::find()
            .filter(Expr::col(sbom_node::Column::NodeId).eq(PgFunc::any(node_ids)))
            .all(tx)
            .await?
            .into_iter()
            .map(|sn| (sn.node_id.clone(), Arc::new(sn)))
            .collect();
        tracing::debug!("Pre-fetched {} sbom_nodes", sbom_nodes_map.len());

        let (av_advisory_ids, av_vulnerability_ids): (Vec<Uuid>, Vec<String>) =
            advisory_vulnerability_ids.iter().cloned().unzip();
        let advisory_vulnerabilities_map: BTreeMap<
            (Uuid, String),
            Arc<advisory_vulnerability::Model>,
        > = advisory_vulnerability::Entity::find()
            .filter(
                Expr::col(advisory_vulnerability::Column::AdvisoryId)
                    .eq(PgFunc::any(av_advisory_ids)),
            )
            .filter(
                Expr::col(advisory_vulnerability::Column::VulnerabilityId)
                    .eq(PgFunc::any(av_vulnerability_ids)),
            )
            .all(tx)
            .instrument(info_span!("fetch advisory vulnerabilities"))
            .await?
            .into_iter()
            .map(|av| ((av.advisory_id, av.vulnerability_id.clone()), Arc::new(av)))
            .collect();
        tracing::debug!(
            "Pre-fetched {} advisory_vulnerabilities",
            advisory_vulnerabilities_map.len()
        );

        let vulnerabilities_map: BTreeMap<String, Arc<vulnerability::Model>> =
            vulnerability::Entity::find()
                .filter(
                    Expr::col(vulnerability::Column::Id).eq(PgFunc::any(vulnerability_ids.clone())),
                )
                .all(tx)
                .instrument(info_span!("fetch vulnerabilities"))
                .await?
                .into_iter()
                .map(|v| (v.id.clone(), Arc::new(v)))
                .collect();
        tracing::debug!("Pre-fetched {} vulnerabilities", vulnerabilities_map.len());

        let cpes_map: BTreeMap<Uuid, Arc<cpe::Model>> = cpe::Entity::find()
            .filter(Expr::col(cpe::Column::Id).eq(PgFunc::any(cpe_ids)))
            .all(tx)
            .instrument(info_span!("fetch CPEs"))
            .await?
            .into_iter()
            .map(|c| (c.id, Arc::new(c)))
            .collect();
        tracing::debug!("Pre-fetched {} cpes", cpes_map.len());

        let statuses_map: BTreeMap<Uuid, Arc<status::Model>> = status::Entity::find()
            .filter(Expr::col(status::Column::Id).eq(PgFunc::any(status_ids)))
            .all(tx)
            .instrument(info_span!("fetch status"))
            .await?
            .into_iter()
            .map(|s| (s.id, Arc::new(s)))
            .collect();
        tracing::debug!("Pre-fetched {} statuses", statuses_map.len());

        let organizations_map: BTreeMap<Uuid, Arc<organization::Model>> =
            organization::Entity::find()
                .filter(Expr::col(organization::Column::Id).eq(PgFunc::any(organization_ids)))
                .all(tx)
                .instrument(info_span!("fetch organizations"))
                .await?
                .into_iter()
                .map(|o| (o.id, Arc::new(o)))
                .collect();
        tracing::debug!("Pre-fetched {} organizations", organizations_map.len());

        // Pre-fetch scores from advisory_vulnerability_score table
        let scores = advisory_vulnerability_score::Entity::find()
            .filter(
                Expr::col(advisory_vulnerability_score::Column::AdvisoryId)
                    .eq(PgFunc::any(advisory_ids.clone())),
            )
            .filter(
                Expr::col(advisory_vulnerability_score::Column::VulnerabilityId)
                    .eq(PgFunc::any(vulnerability_ids.clone())),
            )
            .all(tx)
            .instrument(info_span!("fetch scores"))
            .await?;
        tracing::debug!("Pre-fetched {} scores", scores.len());

        // Build scores lookup map (needs special handling for Vec aggregation)
        let mut scores_map: BTreeMap<(Uuid, String), Vec<advisory_vulnerability_score::Model>> =
            BTreeMap::new();
        for score in scores {
            scores_map
                .entry((score.advisory_id, score.vulnerability_id.clone()))
                .or_default()
                .push(score);
        }

        // Pre-fetch fix versions from "fixed" purl_status entries
        let fix_version_entries: Vec<FixVersionEntry> = purl_status::Entity::find()
            .select_only()
            .column_as(purl_status::Column::AdvisoryId, "advisory_id")
            .column_as(purl_status::Column::VulnerabilityId, "vulnerability_id")
            .column_as(purl_status::Column::BasePurlId, "base_purl_id")
            .column_as(purl_status::Column::ContextCpeId, "context_cpe_id")
            .column_as(version_range::Column::HighVersion, "high_version")
            .join(JoinType::Join, purl_status::Relation::Status.def())
            .join(JoinType::Join, purl_status::Relation::VersionRange.def())
            // Statements naming a fix version: `fixed`, or an exact `not_affected` closing an
            // affected range of the same advisory (see `common::fix_statement`).
            .filter(fix_statement())
            .filter(
                Expr::col((purl_status::Entity, purl_status::Column::AdvisoryId))
                    .eq(PgFunc::any(advisory_ids)),
            )
            .filter(
                Expr::col((purl_status::Entity, purl_status::Column::VulnerabilityId))
                    .eq(PgFunc::any(vulnerability_ids)),
            )
            .order_by_asc(version_range::Column::HighVersion)
            .into_model::<FixVersionEntry>()
            .all(tx)
            .instrument(info_span!("fetch fix versions"))
            .await?;
        tracing::debug!(
            "Pre-fetched {} fix version entries",
            fix_version_entries.len()
        );

        // A matching RPM must not inherit another product's fix merely because
        // that product shares the same advisory, vulnerability and package name.
        let mut fix_versions_map: BTreeMap<FixVersionKey, Vec<String>> = BTreeMap::new();
        for entry in fix_version_entries {
            if let Some(version) = entry.high_version {
                // Skip container image digests — only keep actual version strings
                if version.starts_with("sha256:") {
                    continue;
                }
                let versions = fix_versions_map
                    .entry((
                        entry.advisory_id,
                        entry.vulnerability_id,
                        entry.base_purl_id,
                        entry.context_cpe_id,
                    ))
                    .or_default();
                if !versions.contains(&version) {
                    versions.push(version);
                }
            }
        }

        // Lightwell evidence for the PURL-matched packages, resolved per component and CVE below.
        let lightwell =
            lightwell::Evidence::load(id_sets.iter().filter_map(|id_set| id_set.base_purl_id), tx)
                .await?;
        let mut lightwell_fixes = LightwellFixes::new();
        let mut lightwell_resolved = LightwellResolved::new();

        // Reconstruct QueryCatcher objects from IDs and lookup maps
        let mut relevant_advisory_info = Vec::with_capacity(id_sets.len());
        for id_set in id_sets {
            let advisory = advisories_map.get(&id_set.advisory_id).ok_or_else(|| {
                Error::NotFound(format!(
                    "Advisory {} not found in lookup",
                    id_set.advisory_id
                ))
            })?;
            let qualified_purl = id_set
                .qualified_purl_id
                .map(|qp_id| {
                    qualified_purls_map.get(&qp_id).cloned().ok_or_else(|| {
                        Error::NotFound(format!("QualifiedPurl {qp_id} not found in lookup",))
                    })
                })
                .transpose()?;
            let sbom_package = sbom_packages_map
                .get(&(id_set.sbom_id, id_set.sbom_node_id.clone()))
                .ok_or_else(|| {
                    Error::NotFound(format!(
                        "SbomPackage ({}, {}) not found in lookup",
                        id_set.sbom_id, id_set.sbom_node_id
                    ))
                })?;
            let sbom_node = sbom_nodes_map.get(&id_set.sbom_node_id).ok_or_else(|| {
                Error::NotFound(format!(
                    "SbomNode {} not found in lookup",
                    id_set.sbom_node_id
                ))
            })?;
            let advisory_vulnerability = advisory_vulnerabilities_map
                .get(&(
                    id_set.advisory_vulnerability_advisory_id,
                    id_set.advisory_vulnerability_vulnerability_id.clone(),
                ))
                .ok_or_else(|| {
                    Error::NotFound(format!(
                        "AdvisoryVulnerability ({}, {}) not found in lookup",
                        id_set.advisory_vulnerability_advisory_id,
                        id_set.advisory_vulnerability_vulnerability_id
                    ))
                })?;
            let vulnerability = vulnerabilities_map
                .get(&id_set.vulnerability_id)
                .ok_or_else(|| {
                    Error::NotFound(format!(
                        "Vulnerability {} not found in lookup",
                        id_set.vulnerability_id
                    ))
                })?;
            let context_cpe = id_set
                .context_cpe_id
                .and_then(|id| cpes_map.get(&id).cloned());
            let status = statuses_map.get(&id_set.status_id).ok_or_else(|| {
                Error::NotFound(format!("Status {} not found in lookup", id_set.status_id))
            })?;
            let organization = id_set
                .organization_id
                .and_then(|id| organizations_map.get(&id).cloned());

            // An installed Lightwell build can resolve a PURL-matched finding: it is then not
            // affected, and listed as fixed only when resolved statuses are requested. Otherwise
            // an affected finding remains, with any same-line Lightwell fixes for that component.
            // A derived row is resolved the same way, and otherwise kept only when its own status
            // is requested.
            let derived = derived_keys
                .contains(&(id_set.sbom_node_id.clone(), id_set.vulnerability_id.clone()));
            let affected = status.slug == "affected";
            let resolution = match (
                id_set.base_purl_id,
                qualified_purl
                    .as_deref()
                    .and_then(|qp| qp.purl.version.as_deref()),
            ) {
                (Some(base_purl_id), Some(version))
                    if (affected || derived) && lightwell.covers(base_purl_id) =>
                {
                    Some((
                        base_purl_id,
                        version,
                        lightwell.resolve(base_purl_id, version, &id_set.vulnerability_id),
                    ))
                }
                _ => None,
            };
            if derived
                && !matches!(resolution, Some((_, _, lightwell::Resolution::Resolved)))
                && !statuses.contains(&status.slug)
            {
                continue;
            }
            if let Some((base_purl_id, version, resolution)) = resolution {
                match resolution {
                    lightwell::Resolution::Resolved => {
                        let records = lightwell
                            .attribute(
                                base_purl_id,
                                &id_set.vulnerability_id,
                                vec![version.to_string()],
                            )
                            .into_iter()
                            .map(|(record, _)| record)
                            .collect::<Vec<_>>();
                        if !include_resolved || records.is_empty() {
                            continue;
                        }
                        lightwell_resolved.insert(
                            (
                                base_purl_id,
                                version.to_string(),
                                id_set.vulnerability_id.clone(),
                            ),
                            records,
                        );
                    }
                    lightwell::Resolution::Remaining { fixes } if affected && !fixes.is_empty() => {
                        let fixes =
                            lightwell.attribute(base_purl_id, &id_set.vulnerability_id, fixes);
                        lightwell_fixes.insert(
                            (
                                base_purl_id,
                                version.to_string(),
                                id_set.vulnerability_id.clone(),
                            ),
                            fixes,
                        );
                    }
                    lightwell::Resolution::Remaining { .. } => {}
                }
            }

            relevant_advisory_info.push(QueryCatcher {
                advisory: Arc::clone(advisory),
                qualified_purl: qualified_purl.clone(),
                base_purl_id: id_set.base_purl_id,
                sbom_package: Arc::clone(sbom_package),
                sbom_node: Arc::clone(sbom_node),
                advisory_vulnerability: Arc::clone(advisory_vulnerability),
                vulnerability: Arc::clone(vulnerability),
                context_cpe,
                status: Arc::clone(status),
                organization,
            });
        }

        // The Lightwell records the remaining and resolving fixes are attributed to.
        let record_ids = lightwell_fixes
            .values()
            .flatten()
            .map(|(advisory_id, _)| *advisory_id)
            .chain(lightwell_resolved.values().flatten().copied())
            .chain(lightwell_only.iter().map(|(record, _, _)| *record))
            .collect::<BTreeSet<_>>();
        let lightwell_records = if record_ids.is_empty() {
            BTreeMap::new()
        } else {
            advisory::Entity::find()
                .filter(advisory::Column::Id.is_in(record_ids))
                .all(tx)
                .instrument(info_span!("fetch lightwell records"))
                .await?
                .into_iter()
                .map(|record| (record.id, record))
                .collect()
        };

        let advisories = SbomAdvisory::from_models(
            relevant_advisory_info,
            &scores_map,
            &fix_versions_map,
            &lightwell_fixes,
            &lightwell_resolved,
            &lightwell_records,
            &lightwell_only,
            tx,
        )
        .await?;

        Ok(Some(SbomDetails {
            summary,
            advisories,
        }))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SbomAdvisory {
    #[serde(flatten)]
    pub head: AdvisoryHead,
    /// Status entries are scoped to a product context. A vulnerability and
    /// status can occur more than once; deduplicate by vulnerability identifier
    /// when counting vulnerabilities.
    pub status: Vec<SbomStatus>,
}

impl SbomAdvisory {
    #[allow(deprecated)]
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all, err(level=tracing::Level::INFO))]
    pub async fn from_models<C: ConnectionTrait>(
        statuses: Vec<QueryCatcher>,
        scores_map: &BTreeMap<(Uuid, String), Vec<advisory_vulnerability_score::Model>>,
        fix_versions_map: &BTreeMap<FixVersionKey, Vec<String>>,
        lightwell_fixes: &LightwellFixes,
        lightwell_resolved: &LightwellResolved,
        lightwell_records: &BTreeMap<Uuid, advisory::Model>,
        lightwell_only: &BTreeSet<(Uuid, String, String)>,
        tx: &C,
    ) -> Result<Vec<Self>, Error> {
        let mut advisories = BTreeMap::new();
        // The response has one context per status. Never put packages and fixes
        // from different product contexts under the first context encountered.
        let mut status_indices = BTreeMap::<_, usize>::new();
        let mut lightwell_status_indices = BTreeMap::<LightwellStatusKey, usize>::new();

        for each in statuses {
            let package = SbomPackage {
                id: each.sbom_package.node_id.clone(),
                name: each.sbom_node.name.clone(),
                group: each.sbom_package.group.clone(),
                version: each.sbom_package.version.clone(),
                purl: each
                    .qualified_purl
                    .as_deref()
                    .map(|qp| vec![PurlSummary::from_entity(qp)])
                    .unwrap_or_default(),
                cpe: vec![],
                licenses: vec![],
                licenses_ref_mapping: vec![],
            };
            let lightwell_key = match (
                each.base_purl_id,
                each.qualified_purl
                    .as_deref()
                    .and_then(|qp| qp.purl.version.clone()),
            ) {
                (Some(base_purl_id), Some(version)) => {
                    Some((base_purl_id, version, each.vulnerability.id.clone()))
                }
                _ => None,
            };

            // A CVE only a Lightwell record names, unresolved on this component, is not affected,
            // listed under the record like its other statuses.
            if lightwell_only.contains(&(
                each.advisory.id,
                each.sbom_package.node_id.clone(),
                each.vulnerability.id.clone(),
            )) && !lightwell_key
                .as_ref()
                .is_some_and(|key| lightwell_resolved.contains_key(key))
            {
                push_lightwell_status(
                    &mut advisories,
                    &mut lightwell_status_indices,
                    lightwell_records,
                    each.advisory.id,
                    &each.vulnerability,
                    "not_affected",
                    vec![],
                    &package,
                    tx,
                )
                .await?;
                continue;
            }

            // A finding an installed Lightwell build resolves is not affected: it is listed as
            // fixed under the records the fix is attributed to, never under the upstream advisory.
            // Only affected and derived rows are ever resolved, so the key alone decides.
            if let Some(records) = lightwell_key
                .as_ref()
                .and_then(|key| lightwell_resolved.get(key))
            {
                for record_id in records {
                    push_lightwell_status(
                        &mut advisories,
                        &mut lightwell_status_indices,
                        lightwell_records,
                        *record_id,
                        &each.vulnerability,
                        "fixed",
                        vec![],
                        &package,
                        tx,
                    )
                    .await?;
                }
                continue;
            }

            let status_cpe = each
                .context_cpe
                .as_ref()
                .and_then(|cpe| cpe.as_ref().try_into().ok());

            let advisory = if let Some(advisory) = advisories.get_mut(&each.advisory.id) {
                advisory
            } else {
                advisories.insert(
                    each.advisory.id,
                    SbomAdvisory {
                        head: AdvisoryHead::from_advisory(
                            &each.advisory,
                            Memo::Provided(each.organization.as_deref().cloned()),
                            tx,
                        )
                        .await?,
                        status: vec![],
                    },
                );

                advisories
                    .get_mut(&each.advisory.id)
                    .ok_or(Error::Data("Failed to build advisories".to_string()))?
            };

            let context_cpe_id = each.context_cpe.as_ref().map(|cpe| cpe.id);

            // The same-line Lightwell fixes of this package for a remaining finding, by record.
            let package_lightwell_fixes = lightwell_key
                .as_ref()
                .filter(|_| each.status.slug == "affected")
                .and_then(|key| lightwell_fixes.get(key))
                .cloned()
                .unwrap_or_default();

            let status_key = (
                each.advisory.id,
                each.vulnerability.id.clone(),
                each.status.slug.clone(),
                context_cpe_id,
            );
            let index = if let Some(index) = status_indices.get(&status_key) {
                *index
            } else {
                let status = SbomStatus::new(
                    &each.advisory_vulnerability,
                    &each.vulnerability,
                    each.status.slug.clone(),
                    status_cpe,
                    vec![],
                    // Look up pre-fetched scores from the map
                    scores_map
                        .get(&(each.advisory.id, each.vulnerability.id.clone()))
                        .cloned()
                        .unwrap_or_default(),
                    vec![],
                )?;
                let index = advisory.status.len();
                advisory.status.push(status);
                status_indices.insert(status_key, index);
                index
            };
            let sbom_status = &mut advisory.status[index];

            // Every package contributes its applicable fixes, not only the row
            // which created the status. Only genuinely context-free fixes are shared.
            if let Some(base_purl_id) = each.base_purl_id {
                let key = (
                    each.advisory.id,
                    each.vulnerability.id.clone(),
                    base_purl_id,
                    context_cpe_id,
                );
                sbom_status
                    .fixed_versions
                    .extend(fix_versions_map.get(&key).into_iter().flatten().cloned());
                if key.3.is_some() {
                    sbom_status.fixed_versions.extend(
                        fix_versions_map
                            .get(&(key.0, key.1, key.2, None))
                            .into_iter()
                            .flatten()
                            .cloned(),
                    );
                }
                sbom_status.fixed_versions.sort();
                sbom_status.fixed_versions.dedup();
            }

            advisory.status[index].packages.push(package.clone());

            // The Lightwell fixes of a remaining finding are listed under the records they are
            // attributed to, never under the upstream advisory establishing the finding.
            // Packages share a status only when their fixes from the record agree.
            let mut by_record = BTreeMap::<Uuid, Vec<String>>::new();
            for (record_id, fix) in &package_lightwell_fixes {
                by_record.entry(*record_id).or_default().push(fix.clone());
            }
            for (record_id, fixes) in by_record {
                push_lightwell_status(
                    &mut advisories,
                    &mut lightwell_status_indices,
                    lightwell_records,
                    record_id,
                    &each.vulnerability,
                    &each.status.slug,
                    fixes,
                    &package,
                    tx,
                )
                .await?;
            }
        }

        if tracing::enabled!(tracing::Level::INFO) {
            tracing::info!("Advisories: {}", advisories.len());
            tracing::info!(
                "  Statuses: {}",
                advisories.values().map(|v| v.status.len()).sum::<usize>()
            );
            tracing::info!(
                "  Packages: {}",
                advisories
                    .values()
                    .flat_map(|v| &v.status)
                    .map(|v| v.packages.len())
                    .sum::<usize>()
            );
        }

        Ok(advisories.into_values().collect::<Vec<_>>())
    }
}

/// List `package` under the Lightwell record `record_id` with `status` for `vulnerability` and
/// the record's `fixes`. Such a status carries no native scores and no description of its own:
/// the record only supplies fixes, while the base score stays the CVE's selected score.
#[allow(clippy::too_many_arguments)]
async fn push_lightwell_status<C: ConnectionTrait>(
    advisories: &mut BTreeMap<Uuid, SbomAdvisory>,
    indices: &mut BTreeMap<LightwellStatusKey, usize>,
    records: &BTreeMap<Uuid, advisory::Model>,
    record_id: Uuid,
    vulnerability: &vulnerability::Model,
    status: &str,
    fixes: Vec<String>,
    package: &SbomPackage,
    tx: &C,
) -> Result<(), Error> {
    let Some(record) = records.get(&record_id) else {
        return Err(Error::Data(format!(
            "Lightwell record {record_id} not found in lookup"
        )));
    };
    let record_advisory = match advisories.entry(record_id) {
        btree_map::Entry::Occupied(entry) => entry.into_mut(),
        btree_map::Entry::Vacant(entry) => entry.insert(SbomAdvisory {
            head: AdvisoryHead::from_advisory(record, Memo::NotProvided, tx).await?,
            status: vec![],
        }),
    };
    let key = (
        record_id,
        vulnerability.id.clone(),
        status.to_string(),
        fixes.clone(),
    );
    let index = *indices.entry(key).or_insert_with(|| {
        record_advisory.status.push(SbomStatus {
            vulnerability: VulnerabilityHead::from_vulnerability_entity_and_description(
                vulnerability,
                None,
            ),
            status: status.to_string(),
            context: None,
            packages: vec![],
            scores: vec![],
            fixed_versions: fixes,
        });
        record_advisory.status.len() - 1
    });
    let lightwell_status = &mut record_advisory.status[index];
    let purls = |p: &SbomPackage| p.purl.iter().map(|s| s.head.uuid).collect::<Vec<_>>();
    if !lightwell_status
        .packages
        .iter()
        .any(|existing| existing.id == package.id && purls(existing) == purls(package))
    {
        lightwell_status.packages.push(package.clone());
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SbomStatus {
    #[serde(flatten)]
    pub vulnerability: VulnerabilityHead,
    pub status: String,
    pub context: Option<StatusContext>,
    pub packages: Vec<SbomPackage>,
    pub scores: Vec<ScoredVector>,
    /// Versions that fix this vulnerability, extracted from "fixed" advisory entries. Under a
    /// Lightwell advisory, the same-line Lightwell builds attributed to it that fix the
    /// vulnerability for the packages of this status, in build order; packages with different
    /// Lightwell fixes are listed in separate statuses.
    #[serde(default)]
    #[schema(required)]
    pub fixed_versions: Vec<String>,
}

impl SbomStatus {
    pub fn new(
        advisory_vulnerability: &advisory_vulnerability::Model,
        vulnerability: &vulnerability::Model,
        status: String,
        cpe: Option<OwnedUri>,
        packages: Vec<SbomPackage>,
        score_models: Vec<advisory_vulnerability_score::Model>,
        fixed_versions: Vec<String>,
    ) -> Result<Self, Error> {
        // Convert all scores (all versions) to ScoredVector model
        let scores = score_models.into_iter().map(ScoredVector::from).collect();

        Ok(Self {
            vulnerability: VulnerabilityHead::from_advisory_vulnerability_entity(
                advisory_vulnerability,
                vulnerability,
            ),
            context: cpe.as_ref().map(|e| StatusContext::Cpe(e.to_string())),
            status,
            packages,
            scores,
            fixed_versions,
        })
    }

    pub fn identifier(&self) -> &str {
        &self.vulnerability.identifier
    }
}
