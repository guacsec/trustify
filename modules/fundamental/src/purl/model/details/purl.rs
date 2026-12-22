use crate::{
    Error,
    advisory::model::AdvisoryHead,
    common::{
        LicenseInfo, LicenseRefMapping,
        fix_statement::{fix_statement, fix_statement_ids},
        license_filtering::license_text_coalesce,
        model::ScoredVector,
    },
    legacy_context, lightwell,
    purl::model::{
        BasePurlHead, PurlHead, VersionedPurlHead, details::version_range::VersionRange,
    },
    sbom::{model::SbomHead, service::sbom::LicenseBasicInfo},
    vulnerability::model::VulnerabilityHead,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, FromQueryResult, LoaderTrait,
    ModelTrait, QueryFilter, QueryOrder, QueryResult, QuerySelect, QueryTrait, RelationTrait,
    Select,
};
use sea_query::{
    Alias, Asterisk, ColumnRef, Expr, ExprTrait, Func, IntoIden, JoinType, PgFunc, SimpleExpr,
    UnionType,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, hash_map::Entry};
use trustify_common::{
    db::VersionMatches,
    db::multi_model::{FromQueryResultMultiModel, SelectIntoMultiModel},
    memo::Memo,
    purl::Purl,
};
use trustify_entity::{
    advisory, advisory_vulnerability_score, base_purl, cpe, license, organization, product,
    product_status, product_version, product_version_range, purl_status, qualified_purl, sbom,
    sbom_describing_cpe, sbom_license_expanded, sbom_node, sbom_node_purl_ref,
    sbom_package_license, status, version_range, versioned_purl, vulnerability,
};
use trustify_module_ingestor::common::{Deprecation, DeprecationForExt};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Serialize, Deserialize, Debug, ToSchema)]
pub struct PurlDetails {
    #[serde(flatten)]
    pub head: PurlHead,
    pub version: VersionedPurlHead,
    pub base: BasePurlHead,
    pub advisories: Vec<PurlAdvisory>,
    pub licenses: Vec<LicenseInfo>,
    #[deprecated]
    pub licenses_ref_mapping: Vec<LicenseRefMapping>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, ToSchema, FromQueryResult)]
pub struct PurlLicenseResult {
    pub license_name: String,
    pub license_type: i32,
}

impl PurlDetails {
    #[allow(deprecated)]
    pub async fn from_entity<C: ConnectionTrait>(
        package: Option<base_purl::Model>,
        package_version: Option<versioned_purl::Model>,
        qualified_package: &qualified_purl::Model,
        deprecation: Deprecation,
        tx: &C,
    ) -> Result<Self, Error> {
        let package_version = if let Some(package_version) = package_version {
            package_version
        } else {
            qualified_package
                .find_related(versioned_purl::Entity)
                .one(tx)
                .await?
                .ok_or(Error::Data(
                    "underlying package-version missing".to_string(),
                ))?
        };

        let package = if let Some(package) = package {
            package
        } else {
            package_version
                .find_related(base_purl::Entity)
                .one(tx)
                .await?
                .ok_or(Error::Data("underlying package missing".to_string()))?
        };

        let purl_statuses = purl_status::Entity::find()
            .filter(purl_status::Column::BasePurlId.eq(package.id))
            .left_join(version_range::Entity)
            .left_join(base_purl::Entity)
            .filter(SimpleExpr::FunctionCall(
                Func::cust(VersionMatches)
                    .arg(Expr::value(package_version.version.clone()))
                    .arg(Expr::col((version_range::Entity, Asterisk))),
            ))
            .filter(package_context_filter(
                "purl_status.context_cpe_id",
                "COALESCE(version_range.high_version, version_range.low_version)",
                qualified_package,
            ))
            .distinct_on([ColumnRef::Column(sea_query::ColumnName::from((
                purl_status::Entity.into_iden(),
                purl_status::Column::Id.into_iden(),
            )))])
            .with_deprecation_related(deprecation)
            .all(tx)
            .await?;

        let (purl_statuses, lightwell_fixes) =
            resolve_lightwell(package.id, &package_version.version, purl_statuses, tx).await?;

        let product_statuses = get_product_statuses_for_purl(
            tx,
            qualified_package,
            &package.name,
            package.namespace.as_deref(),
        )
        .await?;

        let mut license_results = sbom_node_purl_ref::Entity::find()
            .distinct()
            .select_only()
            .column_as(license_text_coalesce(), "license_name")
            .column(sbom_package_license::Column::LicenseType)
            .filter(sbom_node_purl_ref::Column::QualifiedPurlId.eq(qualified_package.id))
            .join(JoinType::Join, sbom_node_purl_ref::Relation::Node.def())
            .join(JoinType::Join, sbom_node::Relation::PackageLicense.def())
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
            .into_model::<PurlLicenseResult>()
            .all(tx)
            .await?;
        license_results.sort_unstable_by_key(|r| r.license_type);
        let licenses: Vec<LicenseInfo> = license_results
            .iter()
            .map(|purl_license_result| {
                LicenseInfo::from(LicenseBasicInfo {
                    license_name: purl_license_result.license_name.clone(),
                    license_type: purl_license_result.license_type,
                })
            })
            .collect();

        Ok(PurlDetails {
            head: PurlHead::from_entity(&package, &package_version, qualified_package),
            version: VersionedPurlHead::from_entity(&package, &package_version),
            base: BasePurlHead::from_entity(&package),
            advisories: PurlAdvisory::from_entities(
                package.id,
                purl_statuses,
                &lightwell_fixes,
                product_statuses,
                tx,
            )
            .await?,
            licenses,
            licenses_ref_mapping: vec![],
        })
    }
}

/// Same-line Lightwell fixes for the statuses of one installed package version, by status id.
pub type LightwellFixes = HashMap<Uuid, Vec<String>>;

/// Apply Lightwell evidence to the statuses of one installed package version.
///
/// Statuses keyed on a Lightwell record are dropped: a record supplies remediation only. An
/// affected status that the installed Lightwell build resolves is dropped too; an affected
/// status that remains gets the same-line Lightwell builds that fix it.
pub(crate) async fn resolve_lightwell<C: ConnectionTrait>(
    base_purl_id: Uuid,
    version: &str,
    purl_statuses: Vec<purl_status::Model>,
    tx: &C,
) -> Result<(Vec<purl_status::Model>, LightwellFixes), Error> {
    let purl_statuses: Vec<_> = purl_statuses
        .into_iter()
        .filter(|ps| !lightwell::is_record_key(&ps.vulnerability_id))
        .collect();

    let evidence = lightwell::Evidence::load([base_purl_id], tx).await?;
    let mut fixes = LightwellFixes::new();
    if !evidence.covers(base_purl_id) {
        return Ok((purl_statuses, fixes));
    }

    let statuses = purl_statuses.load_one(status::Entity, tx).await?;
    let mut remaining = Vec::with_capacity(purl_statuses.len());
    for (purl_status, status) in purl_statuses.into_iter().zip(statuses) {
        if status.is_some_and(|status| status.slug == "affected") {
            match evidence.resolve(base_purl_id, version, &purl_status.vulnerability_id) {
                lightwell::Resolution::Resolved => continue,
                lightwell::Resolution::Remaining { fixes: found } if !found.is_empty() => {
                    fixes.insert(purl_status.id, found);
                }
                lightwell::Resolution::Remaining { .. } => {}
            }
        }
        remaining.push(purl_status);
    }

    Ok((remaining, fixes))
}

/// Build the two subqueries needed for CPE context filtering:
/// 1. `allowed_cpe_ids` — CPE IDs from the describing CPEs of SBOMs
///    containing the given PURL, plus generalized (major-version-only)
///    variants.
/// 2. `sbom_has_cpes` — EXISTS subquery that checks whether any SBOM
///    containing the PURL has describing CPEs at all.
///
/// The returned pair is used in a three-way filter:
///   context_cpe_id IS NULL
///   OR context_cpe_id IN (allowed_cpe_ids)
///   OR NOT EXISTS (sbom_has_cpes)
fn cpe_context_subqueries(
    qualified_purl_id: Uuid,
) -> (sea_query::SelectStatement, sea_query::SelectStatement) {
    let sbom_ids = sbom_node_purl_ref::Entity::find()
        .select_only()
        .column(sbom_node_purl_ref::Column::SbomId)
        .filter(sbom_node_purl_ref::Column::QualifiedPurlId.eq(qualified_purl_id))
        .into_query();

    let c = Alias::new("c");
    let sc = Alias::new("sc");
    let sdc = Alias::new("sdc");
    let generalized_cpe_ids = sea_query::Query::select()
        .expr(Expr::col((c.clone(), cpe::Column::Id)))
        .from_as(cpe::Entity, c.clone())
        .join_as(
            JoinType::InnerJoin,
            cpe::Entity,
            sc.clone(),
            Condition::all()
                .add(
                    Expr::col((c.clone(), cpe::Column::Vendor))
                        .equals((sc.clone(), cpe::Column::Vendor)),
                )
                .add(
                    Expr::col((c.clone(), cpe::Column::Product))
                        .equals((sc.clone(), cpe::Column::Product)),
                )
                .add(
                    Expr::col((c.clone(), cpe::Column::Version)).eq(SimpleExpr::FunctionCall(
                        Func::cust(Alias::new("split_part"))
                            .arg(Expr::col((sc.clone(), cpe::Column::Version)))
                            .arg(Expr::value("."))
                            .arg(Expr::value(1i32)),
                    )),
                ),
        )
        .join_as(
            JoinType::InnerJoin,
            sbom_describing_cpe::Entity,
            sdc.clone(),
            Expr::col((sdc.clone(), sbom_describing_cpe::Column::CpeId))
                .equals((sc.clone(), cpe::Column::Id)),
        )
        .and_where(
            Expr::col((sdc.clone(), sbom_describing_cpe::Column::SbomId))
                .in_subquery(sbom_ids.clone()),
        )
        .to_owned();

    let mut allowed_cpe_ids = sbom_describing_cpe::Entity::find()
        .select_only()
        .column(sbom_describing_cpe::Column::CpeId)
        .filter(sbom_describing_cpe::Column::SbomId.in_subquery(sbom_ids.clone()))
        .into_query();
    allowed_cpe_ids.union(UnionType::Distinct, generalized_cpe_ids);

    let sbom_has_cpes = sea_query::Query::select()
        .expr(Expr::value(1i32))
        .from(sbom_describing_cpe::Entity)
        .and_where(sbom_describing_cpe::Column::SbomId.in_subquery(sbom_ids))
        .to_owned();

    (allowed_cpe_ids, sbom_has_cpes)
}

/// Bind the requested PURL itself, rather than inferring its distro from the
/// union of SBOM roots that happen to contain it (or requiring ingestion first).
fn package_context_filter(
    context: &str,
    bound: &str,
    package: &qualified_purl::Model,
) -> SimpleExpr {
    let (allowed, has_cpes) = cpe_context_subqueries(package.id);
    Expr::cust_with_exprs(
        legacy_context::filter(context, "$1", bound, "$2", "$3", "$4"),
        [
            Expr::value(package.purl.clone()),
            Expr::cust(context.to_owned()).in_subquery(allowed),
            Expr::exists(has_cpes).not(),
            Expr::cust_with_values(
                legacy_context::attribute_proof(
                    "proof_d.sbom_id IN (SELECT sbom_id FROM sbom_node_purl_ref WHERE qualified_purl_id = $1)",
                ),
                [package.id],
            ),
        ],
    )
}

async fn get_product_statuses_for_purl<C: ConnectionTrait>(
    tx: &C,
    qualified_package: &qualified_purl::Model,
    purl_name: &str,
    namespace_name: Option<&str>,
) -> Result<Vec<ProductStatusCatcher>, Error> {
    // Subquery to get all SBOM IDs for the given purl
    let sbom_ids_query = sbom::Entity::find()
        .join(JoinType::Join, sbom::Relation::Node.def())
        .join(JoinType::Join, sbom::Relation::Packages.def())
        .join(JoinType::Join, sbom_node::Relation::Purl.def())
        .filter(sbom_node_purl_ref::Column::QualifiedPurlId.eq(qualified_package.id))
        .select_only()
        .column(sbom::Column::SbomId)
        .into_query();

    // CPE context filtering — only return product statuses whose
    // CPE context filtering — only return product statuses whose
    // context CPE matches the describing CPEs of SBOMs containing this
    // PURL.  Mirrors the purl_status CPE context filter in
    // PurlDetails::from_entity.

    // Main query to get product statuses
    let product_statuses_query = product_status::Entity::find()
        .join(JoinType::Join, product_status::Relation::ContextCpe.def())
        .join(
            JoinType::Join,
            product_status::Relation::ProductVersionRange.def(),
        )
        .join(
            JoinType::Join,
            product_version_range::Relation::VersionRange.def(),
        )
        .join(JoinType::Join, cpe::Relation::Product.def())
        .join(JoinType::LeftJoin, product::Relation::ProductVersion.def())
        .join(JoinType::Join, product_status::Relation::Status.def())
        .join(JoinType::Join, product_status::Relation::Advisory.def())
        .join(
            JoinType::Join,
            product_status::Relation::Vulnerability.def(),
        )
        .filter(product_version::Column::SbomId.in_subquery(sbom_ids_query))
        // NOTE: no version_matches filter here. The version_range in
        // product_status refers to the *product* version (e.g. Quarkus
        // 2.x), not the *package* version (e.g. keycloak-core 18.0.6).
        // Product applicability is validated through the product_version
        // → SBOM join chain above.
        .filter(package_context_filter(
            "product_status.context_cpe_id",
            "NULL::text",
            qualified_package,
        ))
        .filter(Expr::col(product_status::Column::Package).eq(purl_name).or(
            namespace_name.map_or(Expr::value(false), |ns| {
                Expr::col(product_status::Column::Package).eq(format!("{ns}/{purl_name}"))
            }),
        ))
        .distinct_on([
            (product_status::Entity, product_status::Column::ContextCpeId),
            (product_status::Entity, product_status::Column::StatusId),
            (product_status::Entity, product_status::Column::Package),
            (
                product_status::Entity,
                product_status::Column::VulnerabilityId,
            ),
        ])
        .order_by_asc(product_status::Column::ContextCpeId)
        .order_by_asc(product_status::Column::StatusId)
        .order_by_asc(product_status::Column::Package)
        .order_by_asc(product_status::Column::VulnerabilityId);

    let product_statuses = product_statuses_query
        .try_into_multi_model::<ProductStatusCatcher>()?
        .all(tx)
        .await?;

    Ok(product_statuses)
}

/// A fixed version together with the package and product context it belongs to.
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

/// Versions applicable to the product context identified by the given identity.
///
/// A fix stated without any product context (`context_cpe_id` unset) applies to
/// every product context, so it is included alongside the context's own fixes.
fn applicable_fixed_versions(
    map: &HashMap<FixVersionKey, Vec<String>>,
    advisory_id: Uuid,
    vulnerability_id: &str,
    base_purl_id: Uuid,
    context_cpe_id: Option<Uuid>,
) -> Vec<String> {
    let mut versions = map
        .get(&(
            advisory_id,
            vulnerability_id.to_string(),
            base_purl_id,
            context_cpe_id,
        ))
        .cloned()
        .unwrap_or_default();

    // A fix stated without any product context applies to every product context.
    if context_cpe_id.is_some()
        && let Some(context_free) = map.get(&(
            advisory_id,
            vulnerability_id.to_string(),
            base_purl_id,
            None,
        ))
    {
        versions.extend(context_free.iter().cloned());
    }

    versions.sort();
    versions.dedup();
    versions
}

#[derive(Serialize, Deserialize, Debug, ToSchema, PartialEq)]
pub struct PurlAdvisory {
    #[serde(flatten)]
    pub head: AdvisoryHead,
    pub status: Vec<PurlStatus>,
}

impl PurlAdvisory {
    /// Assemble advisory statuses and applicable fixes for the requested base package.
    pub async fn from_entities<C: ConnectionTrait>(
        base_purl_id: Uuid,
        purl_statuses: Vec<purl_status::Model>,
        lightwell_fixes: &LightwellFixes,
        product_statuses: Vec<ProductStatusCatcher>,
        tx: &C,
    ) -> Result<Vec<Self>, Error> {
        let vulns = purl_statuses.load_one(vulnerability::Entity, tx).await?;

        let advisories = purl_statuses.load_one(advisory::Entity, tx).await?;

        // Bulk-fetch fix versions for all (advisory, vulnerability) pairs
        let mut all_advisory_ids: Vec<Uuid> = purl_statuses.iter().map(|s| s.advisory_id).collect();
        let mut all_vuln_ids: Vec<String> = purl_statuses
            .iter()
            .map(|s| s.vulnerability_id.clone())
            .collect();
        for ps in &product_statuses {
            all_advisory_ids.push(ps.advisory.id);
            all_vuln_ids.push(ps.vulnerability.id.clone());
        }
        all_advisory_ids.sort();
        all_advisory_ids.dedup();
        all_vuln_ids.sort();
        all_vuln_ids.dedup();

        let fix_versions_map = if all_advisory_ids.is_empty() {
            HashMap::new()
        } else {
            let advisory_ids = all_advisory_ids.to_vec();
            let vulnerability_ids = all_vuln_ids.clone();

            let fix_version_entries: Vec<FixVersionEntry> = purl_status::Entity::find()
                .select_only()
                .column_as(purl_status::Column::AdvisoryId, "advisory_id")
                .column_as(purl_status::Column::VulnerabilityId, "vulnerability_id")
                .column_as(purl_status::Column::BasePurlId, "base_purl_id")
                .column_as(purl_status::Column::ContextCpeId, "context_cpe_id")
                .column_as(version_range::Column::HighVersion, "high_version")
                .join(JoinType::Join, purl_status::Relation::Status.def())
                .join(JoinType::Join, purl_status::Relation::VersionRange.def())
                .filter(purl_status::Column::BasePurlId.eq(base_purl_id))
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
                .await?;

            // CPE applicability (including generalization) has already selected the
            // returned statuses. Preserve each status's own product context here,
            // rather than associating fixes with the union of eligible SBOM contexts.
            let mut map: HashMap<FixVersionKey, Vec<String>> = HashMap::new();
            for entry in fix_version_entries {
                if let Some(version) = entry.high_version {
                    if version.starts_with("sha256:") {
                        continue;
                    }
                    let versions = map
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
            map
        };

        // Statements naming a fix version are reported as `fixed`, even when phrased as an exact
        // `not_affected` (see `common::fix_statement`).
        let fix_statements =
            fix_statement_ids(purl_statuses.iter().map(|status| status.id).collect(), tx).await?;

        let mut results: Vec<PurlAdvisory> = Vec::new();

        for ((vuln, advisory), status) in vulns
            .into_iter()
            .zip(advisories.iter())
            .zip(purl_statuses.iter())
        {
            let vulnerability = vuln.unwrap_or(vulnerability::Model {
                id: status.vulnerability_id.clone(),
                title: None,
                reserved: None,
                published: None,
                modified: None,
                withdrawn: None,
                cwes: None,
                base_type: None,
                base_severity: None,
                base_score: None,
                authoritative_advisory_id: None,
                id_sort_key: None, // Fallback only; normally loaded from database
            });

            if let Some(advisory) = advisory {
                let mut fv = applicable_fixed_versions(
                    &fix_versions_map,
                    status.advisory_id,
                    &status.vulnerability_id,
                    status.base_purl_id,
                    status.context_cpe_id,
                );
                if let Some(fixes) = lightwell_fixes.get(&status.id) {
                    fv.extend(fixes.iter().cloned());
                    fv.sort();
                    fv.dedup();
                }

                let mut qualified_package_status =
                    PurlStatus::from_entity(&vulnerability, advisory, status, fv, tx).await?;
                if fix_statements.contains(&status.id) {
                    qualified_package_status.status = "fixed".to_string();
                }

                if let Some(entry) = results.iter_mut().find(|e| e.head.uuid == advisory.id) {
                    entry.status.push(qualified_package_status)
                } else {
                    let organization = advisory.find_related(organization::Entity).one(tx).await?;

                    results.push(Self {
                        head: AdvisoryHead::from_advisory(
                            advisory,
                            Memo::Provided(organization),
                            tx,
                        )
                        .await?,
                        status: vec![qualified_package_status],
                    })
                }
            }
        }

        for product_status in product_statuses {
            // Product statuses do not carry a base PURL.
            // Use the requested package and this returned status's own CPE, not
            // every package/product mentioned by the advisory.
            let fv: Vec<String> = {
                let mut all = Vec::new();
                for ((adv_id, vuln_id, package_id, cpe_id), versions) in &fix_versions_map {
                    // Match this status's own CPE, plus fixes stated without any product
                    // context (they apply everywhere).
                    let same_product = *cpe_id == Some(product_status.cpe.id);
                    let context_free = cpe_id.is_none();
                    if *adv_id == product_status.advisory.id
                        && *vuln_id == product_status.vulnerability.id
                        && *package_id == base_purl_id
                        && (same_product || context_free)
                    {
                        all.extend(versions.iter().cloned());
                    }
                }
                all.sort();
                all.dedup();
                all
            };

            let purl_status = PurlStatus::new(
                &product_status.vulnerability,
                &product_status.advisory,
                product_status.status.slug.clone(),
                Some(VersionRange::from_entity(product_status.version_range)?),
                Some(product_status.cpe.to_string()),
                fv,
                tx,
            )
            .await?;

            if let Some(entry) = results
                .iter_mut()
                .find(|e| e.head.uuid == product_status.advisory.id)
            {
                entry.status.push(purl_status)
            } else {
                let organization = product_status
                    .advisory
                    .find_related(organization::Entity)
                    .one(tx)
                    .await?;

                results.push(Self {
                    head: AdvisoryHead::from_advisory(
                        &product_status.advisory,
                        Memo::Provided(organization),
                        tx,
                    )
                    .await?,
                    status: vec![purl_status],
                })
            }
        }

        Ok(results)
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, ToSchema, PartialEq)]
pub struct PurlStatus {
    pub vulnerability: VulnerabilityHead,
    pub advisory: AdvisoryHead,
    /// All CVSS scores associated with the vulnerability
    pub scores: Vec<ScoredVector>,
    pub status: String,
    #[schema(required)]
    pub context: Option<StatusContext>,
    pub version_range: Option<VersionRange>,
    #[serde(default)]
    #[schema(required)]
    pub fixed_versions: Vec<String>,
}

#[derive(Serialize, Clone, Deserialize, Debug, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StatusContext {
    Purl(Purl),
    Cpe(String),
}

impl PurlStatus {
    pub async fn new<C: ConnectionTrait>(
        vuln: &vulnerability::Model,
        advisory: &advisory::Model,
        status: String,
        version_range: Option<VersionRange>,
        cpe: Option<String>,
        fixed_versions: Vec<String>,
        tx: &C,
    ) -> Result<Self, Error> {
        // Query scores from the new advisory_vulnerability_score table
        let score_models = vuln
            .find_related(advisory_vulnerability_score::Entity)
            .all(tx)
            .await?;

        let all_scores = score_models.into_iter().map(ScoredVector::from).collect();
        let issuer = Memo::Provided(advisory.find_related(organization::Entity).one(tx).await?);

        Ok(Self {
            vulnerability: VulnerabilityHead::from_vulnerability_entity(
                vuln,
                Memo::NotProvided,
                tx,
            )
            .await?,
            advisory: AdvisoryHead::from_advisory(advisory, issuer, tx).await?,
            scores: all_scores,
            status,
            context: cpe.map(StatusContext::Cpe),
            version_range,
            fixed_versions,
        })
    }

    pub fn from_head(
        vulnerability: VulnerabilityHead,
        advisory: AdvisoryHead,
        status: String,
        version_range: Option<VersionRange>,
        cpe: Option<String>,
        score_models: &[advisory_vulnerability_score::Model],
        fixed_versions: Vec<String>,
    ) -> Result<Self, Error> {
        let scores = score_models
            .iter()
            .cloned()
            .map(ScoredVector::from)
            .collect();

        Ok(Self {
            vulnerability,
            advisory,
            scores,
            status,
            context: cpe.map(StatusContext::Cpe),
            version_range,
            fixed_versions,
        })
    }

    pub async fn from_entity<C: ConnectionTrait>(
        vuln: &vulnerability::Model,
        advisory: &advisory::Model,
        package_status: &purl_status::Model,
        fixed_versions: Vec<String>,
        tx: &C,
    ) -> Result<Self, Error> {
        let status = status::Entity::find_by_id(package_status.status_id)
            .one(tx)
            .await?
            .map(|e| e.slug)
            .unwrap_or("unknown".into());
        let cpe = match package_status.context_cpe_id {
            Some(context_cpe) => {
                let cpe = cpe::Entity::find_by_id(context_cpe).one(tx).await?;
                cpe.map(|v| v.to_string())
            }
            _ => None,
        };
        let version_range = version_range::Entity::find_by_id(package_status.version_range_id)
            .one(tx)
            .await?
            .map(VersionRange::from_entity)
            .transpose()?;

        PurlStatus::new(
            vuln,
            advisory,
            status,
            version_range,
            cpe,
            fixed_versions,
            tx,
        )
        .await
    }
}

#[derive(Serialize, Clone, Deserialize, Debug, ToSchema, Default)]
pub struct PurlLicenseSummary {
    pub sbom: SbomHead,
    pub licenses: Vec<String>,
}

impl PurlLicenseSummary {
    pub async fn from_entities<C: ConnectionTrait>(
        entities: &[LicenseCatcher],
        tx: &C,
    ) -> Result<Vec<Self>, Error> {
        let mut summaries = HashMap::new();

        for row in entities {
            let entry = summaries.entry(row.sbom.sbom_id);
            if let Entry::Vacant(entry) = entry {
                let summary = PurlLicenseSummary {
                    sbom: SbomHead::from_entity(&row.sbom, &row.sbom_node, tx).await?,
                    licenses: vec![],
                };

                entry.insert(summary);
            }
        }

        for row in entities {
            if let Some(summary) = summaries.get_mut(&row.sbom.sbom_id) {
                summary.licenses.push(row.license.text.clone());
            }
        }

        Ok(summaries.values().cloned().collect())
    }
}

#[derive(Debug)]
pub struct LicenseCatcher {
    sbom: sbom::Model,
    sbom_node: sbom_node::Model,
    license: license::Model,
}

impl FromQueryResult for LicenseCatcher {
    fn from_query_result(res: &QueryResult, _pre: &str) -> Result<Self, DbErr> {
        Ok(Self {
            sbom: Self::from_query_result_multi_model(res, "", sbom::Entity)?,
            sbom_node: Self::from_query_result_multi_model(res, "", sbom_node::Entity)?,
            license: Self::from_query_result_multi_model(res, "", license::Entity)?,
        })
    }
}

impl FromQueryResultMultiModel for LicenseCatcher {
    fn try_into_multi_model<E: EntityTrait>(select: Select<E>) -> Result<Select<E>, DbErr> {
        select
            .try_model_columns(sbom::Entity)?
            .try_model_columns(sbom_node::Entity)?
            .try_model_columns(license::Entity)
    }
}

#[derive(Debug)]
pub struct ProductStatusCatcher {
    advisory: advisory::Model,
    vulnerability: vulnerability::Model,
    cpe: trustify_entity::cpe::Model,
    status: status::Model,
    version_range: version_range::Model,
}

impl FromQueryResult for ProductStatusCatcher {
    fn from_query_result(res: &QueryResult, _pre: &str) -> Result<Self, DbErr> {
        Ok(Self {
            advisory: Self::from_query_result_multi_model(res, "", advisory::Entity)?,
            vulnerability: Self::from_query_result_multi_model(res, "", vulnerability::Entity)?,
            cpe: Self::from_query_result_multi_model(res, "", trustify_entity::cpe::Entity)?,
            status: Self::from_query_result_multi_model(res, "", status::Entity)?,
            version_range: Self::from_query_result_multi_model(res, "", version_range::Entity)?,
        })
    }
}

impl FromQueryResultMultiModel for ProductStatusCatcher {
    fn try_into_multi_model<E: EntityTrait>(select: Select<E>) -> Result<Select<E>, DbErr> {
        select
            .try_model_columns(advisory::Entity)?
            .try_model_columns(vulnerability::Entity)?
            .try_model_columns(trustify_entity::cpe::Entity)?
            .try_model_columns(status::Entity)?
            .try_model_columns(version_range::Entity)
    }
}
