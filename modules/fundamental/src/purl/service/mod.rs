use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashMap, HashSet},
    iter::once,
};

use crate::{
    Error,
    common::license_filtering::LICENSE,
    purl::model::{
        RecommendEntry, RecommendReportImpactSummary, RecommendReportPackage,
        RecommendReportResponse, RecommendReportSbom, VexStatus, VulnerabilityStatus,
        details::{
            base_purl::BasePurlDetails, purl::PurlDetails, versioned_purl::VersionedPurlDetails,
        },
        summary::{
            base_purl::BasePurlSummary, purl::PurlSummary, remediation::RemediationSummary,
            r#type::TypeSummary,
        },
    },
};
use regex::Regex;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, FromQueryResult,
    LoaderTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait, RelationTrait, Select,
    prelude::Uuid,
};
use sea_query::{
    Alias, Asterisk, ColumnType, Expr, ExprTrait, Func, IntoIden, IntoValueTuple,
    JoinType::{self, InnerJoin},
    Order, SimpleExpr, TableRef, UnionType, ValueTuple,
    extension::postgres::PgExpr,
};
use tracing::{Instrument, info_span, instrument};
use trustify_api::correlation::{
    ConfidenceFactor, ConfidenceReason, MatchedValue, ProviderIdentity, QueryResult, QueryVerdict,
    ResolutionRequest, VerdictStatus,
};
use trustify_common::{
    db::{
        VersionMatches,
        chunk::chunked_with,
        limiter::{LimitedResult, LimiterTrait},
        pagination_cache::PaginationCache,
        query::{Columns, Filtering, IntoColumns, Query, q},
    },
    model::{PaginatedResults, Pagination},
    purl::{Purl, PurlErr},
};
use trustify_entity::{
    advisory, base_purl,
    correlation_evidence::AssertionStatus,
    correlation_evidence_context::ContextSource,
    license, package_relates_to_package, purl_status,
    qualified_purl::{self, CanonicalPurl},
    relationship::Relationship,
    remediation, remediation_purl_status, sbom, sbom_crypto, sbom_license_expanded, sbom_node,
    sbom_node_purl_ref, sbom_package, sbom_package_license, status, version_range, versioned_purl,
    vulnerability,
};
use trustify_module_correlation::{
    extractor::{
        Assertion, NodeRef, SourceAssertionRef,
        context::{
            AssertionContext, NodeCpe, Scope, format_cpe, load_contexts, load_node_cpes, scope,
        },
    },
    service::{
        CorrelationService, ReportQueryCache, query_match_evidence_ref,
        resolution::{ProviderSnapshot, store::provider_identifiers},
    },
};
use trustify_module_ingestor::common::Deprecation;

/// Composite key identifying a base PURL by type, namespace, and name (without version).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct PurlKey<'a> {
    ty: &'a str,
    namespace: Option<&'a str>,
    name: &'a str,
}

/// Vulnerability status record linking a vulnerability ID to its VEX status and remediations.
#[derive(Clone)]
struct StatusInfo {
    vuln_id: String,
    status_slug: String,
    remediations: Vec<remediation::Model>,
    /// The advisory identifier that reported this status.
    advisory_id: Option<String>,
    advisory_pk: Uuid,
    derived: bool,
    is_default: bool,
    stated_id: Uuid,
    context_cpe_id: Option<Uuid>,
    assertion_context_id: Option<Uuid>,
}

/// The effective-view PURL status plus its view-only origin metadata, matched to the
/// recommendation winner whose version it applies to.
#[derive(FromQueryResult)]
struct EffectivePurlStatus {
    #[sea_orm(nested)]
    status: purl_status::Model,
    derived: bool,
    stated_id: Uuid,
    /// The winning versioned PURL whose version matched this status.
    winner_versioned_purl_id: Uuid,
}

// Three VALUES columns plus one explicit base-PURL filter parameter per winner.
const RECOMMENDATION_WINNER_BINDS: usize = 4;

/// Identifies the synthetic fixing assertions whose originating affected interval must apply.
const VENDOR_FIX_EXTRACTOR: &str = "purl_vendor_fix";

/// A PURL-to-SBOM association row fetched for the recommendation report endpoint.
#[derive(FromQueryResult)]
struct SbomPurlRow {
    sbom_id: Uuid,
    node_id: String,
    base_purl_id: Uuid,
    version: String,
    purl_type: String,
    purl_namespace: Option<String>,
    purl_name: String,
}

/// SBOM root-node name row used to populate the report's sboms list.
#[derive(FromQueryResult)]
struct SbomNameRow {
    sbom_id: Uuid,
    name: String,
}

/// Metadata collected per `(base_purl_id, version)` group during report generation.
#[derive(PartialEq, Eq, Hash)]
struct ReportVersionKey {
    base_purl_id: Uuid,
    version: String,
    component_provider: Option<String>,
    product_context: Vec<(String, ContextSource, u32)>,
}

/// Metadata grouped only when provider and weighted product contexts are equivalent.
struct VersionGroup {
    purl_type: String,
    namespace: Option<String>,
    name: String,
    component_provider: Option<String>,
    product_context: Vec<NodeCpe>,
    sbom_ids: Vec<Uuid>,
}

/// A vendor fixing target retained for an upstream package during report generation.
///
/// Several targets can share the same `upstream_purl`, each carrying the evidence of its own
/// advisory instead of evidence merged from another build.
struct ReportFixingTarget {
    upstream_purl: String,
    recommended_purl: String,
    verdicts: Vec<QueryVerdict>,
    found_in: Vec<Uuid>,
}

/// Addressability statuses that can be represented in a recommendation report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum ReportVerdictStatus {
    Fixed,
    NotAffected,
}

/// Group key for report rows, preserving each target's resolved status and provenance.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ReportPackageKey {
    purl: String,
    recommended_purl: String,
    status: ReportVerdictStatus,
    advisory_id: Option<String>,
    found_in: Vec<Uuid>,
}

/// Accumulated report data for matching PURL, context membership, status, and advisory.
#[derive(Default)]
struct ReportPackageAccumulator {
    vulnerabilities: BTreeSet<String>,
}

/// The highest Red Hat patch version selected for a given input PURL, used to build the recommendation.
struct Winner<'a> {
    purl_string: String,
    versioned_purl: &'a versioned_purl::Model,
    base: &'a base_purl::Model,
}

/// Recommendation candidates per base PURL: persisted versioned PURLs plus the versions
/// synthesized from advisory data, with the provenance and fixed statuses of the latter.
#[derive(Default)]
struct AdvisoryVersionedPurls {
    /// Candidate versioned PURLs, grouped by base PURL ID.
    by_base: HashMap<Uuid, Vec<versioned_purl::Model>>,
    /// The candidates known only from a VendorFix remediation. Such a version may never have
    /// shipped, so it only displaces another candidate when it fixes a vulnerability whose
    /// effective assessment affects that candidate; otherwise it is a fallback when no other
    /// candidate matches.
    vendor_fix_only_vp_ids: HashSet<Uuid>,
    /// Fixed statuses of the candidates whose version is fixed by a VendorFix remediation.
    vendor_fix_statuses_by_vp: HashMap<Uuid, Vec<StatusInfo>>,
    /// Exact fixing assertions, retaining original source and product context for resolution.
    vendor_fix_evidence_by_vp: HashMap<Uuid, Vec<Assertion>>,
}

impl AdvisoryVersionedPurls {
    /// Collects the preferred build and only those higher synthetic builds that can displace it.
    fn selection_candidates<'a>(
        &self,
        matching: &[&'a versioned_purl::Model],
    ) -> Vec<&'a versioned_purl::Model> {
        let Some(&preferred) = matching
            .iter()
            .find(|vp| !self.vendor_fix_only_vp_ids.contains(&vp.id))
            .or_else(|| matching.first())
        else {
            return Vec::new();
        };
        let higher = matching.iter().copied().filter(|vp| {
            vp.version > preferred.version && self.vendor_fix_only_vp_ids.contains(&vp.id)
        });
        once(preferred).chain(higher).collect()
    }

    /// Builds an exact, qualifier-free recommendation target and its unscoped fixing evidence.
    fn candidate_query(
        &self,
        base: &base_purl::Model,
        vp: &versioned_purl::Model,
    ) -> (Purl, Vec<Assertion>) {
        (
            Purl {
                ty: base.r#type.clone(),
                namespace: base.namespace.clone(),
                name: base.name.clone(),
                version: Some(vp.version.clone()),
                qualifiers: Default::default(),
            },
            self.vendor_fix_evidence_by_vp
                .get(&vp.id)
                .cloned()
                .unwrap_or_default(),
        )
    }

    /// Promotes only applicable fixing targets under already-resolved authority/context policy.
    /// Independent source dates and unrelated vulnerabilities never decide eligibility.
    fn select_winner<'a>(
        &self,
        matching: &[&'a versioned_purl::Model],
        verdicts: &HashMap<Uuid, QueryResult>,
    ) -> Option<&'a versioned_purl::Model> {
        let targets = self.selection_candidates(matching);
        let preferred = *targets.first()?;
        let affected = verdicts
            .get(&preferred.id)
            .into_iter()
            .flat_map(|result| &result.verdicts)
            .filter(|verdict| verdict.status == VerdictStatus::Affected)
            .map(|verdict| verdict.vulnerability_id.as_str())
            .collect::<HashSet<_>>();
        for candidate in targets.into_iter().skip(1) {
            let Some(result) = verdicts.get(&candidate.id) else {
                continue;
            };
            let fixes = self
                .vendor_fix_evidence_by_vp
                .get(&candidate.id)
                .into_iter()
                .flatten()
                .map(|assertion| assertion.vulnerability_id.as_str())
                .collect::<HashSet<_>>();
            if result.verdicts.iter().any(|verdict| {
                affected.contains(verdict.vulnerability_id.as_str())
                    && fixes.contains(verdict.vulnerability_id.as_str())
                    && matches!(
                        verdict.status,
                        VerdictStatus::Fixed | VerdictStatus::NotAffected
                    )
            }) {
                return Some(candidate);
            }
        }
        Some(preferred)
    }
}

/// A VendorFix remediation whose fixed version closes the affected range it remediates, or which
/// is attached to an exact-version affected status used as a fallback.
#[derive(FromQueryResult)]
struct VendorFixRow {
    base_purl_id: Uuid,
    vulnerability_id: String,
    fixed_version: String,
    advisory_identifier: String,
    source_provider: Option<serde_json::Value>,
    source_purl: Option<CanonicalPurl>,
    purl_status_id: Uuid,
    purl_status_advisory_id: Uuid,
    context_cpe_id: Option<Uuid>,
    assertion_context_id: Option<Uuid>,
    remediation_id: Uuid,
    remediation_advisory_id: Uuid,
    remediation_vulnerability_id: String,
    remediation_details: Option<String>,
    remediation_url: Option<String>,
    remediation_data: serde_json::Value,
}

impl<'a> PurlKey<'a> {
    fn from_purl(purl: &'a Purl) -> Self {
        Self {
            ty: &purl.ty,
            namespace: purl.namespace.as_deref(),
            name: &purl.name,
        }
    }

    fn from_base_purl(bp: &'a base_purl::Model) -> Self {
        Self {
            ty: &bp.r#type,
            namespace: bp.namespace.as_deref(),
            name: &bp.name,
        }
    }

    fn as_condition(&self) -> Condition {
        let mut cond = Condition::all()
            .add(base_purl::Column::Type.eq(self.ty))
            .add(base_purl::Column::Name.eq(self.name));
        if let Some(ns) = self.namespace {
            cond = cond.add(base_purl::Column::Namespace.eq(ns));
        } else {
            cond = cond.add(base_purl::Column::Namespace.is_null());
        }
        cond
    }
}

/// A user-supplied PURL paired with its parsed semver version for version comparison.
struct InputPurl {
    purl: Purl,
    input_version: semver::Version,
}

impl InputPurl {
    fn try_from_purl(purl: &Purl) -> Option<Self> {
        let input_version_str = purl.version.as_ref()?;
        let input_version = lenient_semver::parse(input_version_str)
            .inspect_err(|_| {
                tracing::debug!(
                    "input purl {} version {:?} failed to parse",
                    purl,
                    input_version_str
                );
            })
            .ok()?;
        Some(Self {
            purl: purl.clone(),
            input_version,
        })
    }
}

/// Default input PURL-to-SBOM association capacity of a recommendation report.
pub(crate) const DEFAULT_REPORT_PACKAGE_LIMIT: u64 = 10_000;
/// Default candidate evaluation capacity across independent report contexts.
/// Accommodates two evaluations per default input association, not a latency guarantee.
pub(crate) const DEFAULT_REPORT_CANDIDATE_LIMIT: u64 = 20_000;

pub struct PurlService {
    cache: PaginationCache,
    recommend_patterns: Vec<Regex>,
    pub(crate) report_package_limit: u64,
    report_candidate_limit: u64,
}

impl PurlService {
    pub fn new(cache: PaginationCache) -> Self {
        Self {
            cache,
            recommend_patterns: vec![],
            report_package_limit: DEFAULT_REPORT_PACKAGE_LIMIT,
            report_candidate_limit: DEFAULT_REPORT_CANDIDATE_LIMIT,
        }
    }

    pub fn with_default_patterns(self) -> Self {
        Self {
            recommend_patterns: Self::default_recommend_patterns(),
            ..self
        }
    }

    pub fn with_recommend_patterns(self, patterns: Vec<Regex>) -> Self {
        Self {
            recommend_patterns: patterns,
            ..self
        }
    }

    /// Returns the configured recommend patterns.
    pub fn recommend_patterns(&self) -> &[Regex] {
        &self.recommend_patterns
    }

    /// Sets the maximum input PURL-to-SBOM association count for a recommendation report.
    pub fn with_report_package_limit(self, limit: u64) -> Self {
        Self {
            report_package_limit: limit,
            ..self
        }
    }

    /// Sets the maximum candidate evaluations across independent report contexts.
    ///
    /// This budget is independent of the input package limit. Exceeding it rejects the entire
    /// report before candidate evidence preparation; zero allows only reports with no candidates.
    pub fn with_report_candidate_limit(self, limit: u64) -> Self {
        Self {
            report_candidate_limit: limit,
            ..self
        }
    }

    /// Default recommend patterns for vendor rebuilds.
    ///
    /// Matches both dot-separated (`3.0.3.redhat-00002`) and hyphen-separated (`0.14.1-redhat-00001`) vendor rebuilds.
    /// `expect` is safe: the regex is a hardcoded literal known to be valid at compile time.
    #[allow(clippy::expect_used)]
    pub fn default_recommend_patterns() -> Vec<Regex> {
        vec![Regex::new(r"^(.+)[.-]redhat-[0-9]+$").expect("valid default pattern")]
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn purl_types<C: ConnectionTrait>(
        &self,
        connection: &C,
    ) -> Result<Vec<TypeSummary>, Error> {
        #[derive(FromQueryResult)]
        struct Ecosystem {
            r#type: String,
        }

        let ecosystems: Vec<_> = base_purl::Entity::find()
            .select_only()
            .column(base_purl::Column::Type)
            .group_by(base_purl::Column::Type)
            .distinct()
            .order_by(base_purl::Column::Type, Order::Asc)
            .into_model::<Ecosystem>()
            .all(connection)
            .await?
            .into_iter()
            .map(|e| e.r#type)
            .collect();

        TypeSummary::from_names(&ecosystems, connection).await
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn base_purls_by_type<C: ConnectionTrait>(
        &self,
        r#type: &str,
        query: Query,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<PaginatedResults<BasePurlSummary>, Error> {
        let limiter = base_purl::Entity::find()
            .filter(base_purl::Column::Type.eq(r#type))
            .filtering(query)?
            .limiting(connection, paginated, &self.cache)?;

        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            items: BasePurlSummary::from_entities(&items).await?,
            total,
        })
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn base_purl<C: ConnectionTrait>(
        &self,
        r#type: &str,
        namespace: Option<String>,
        name: &str,
        connection: &C,
    ) -> Result<Option<BasePurlDetails>, Error> {
        let mut query = base_purl::Entity::find()
            .filter(base_purl::Column::Type.eq(r#type))
            .filter(base_purl::Column::Name.eq(name));

        if let Some(ns) = namespace {
            query = query.filter(base_purl::Column::Namespace.eq(ns));
        } else {
            query = query.filter(base_purl::Column::Namespace.is_null());
        }

        if let Some(package) = query.one(connection).await? {
            Ok(Some(
                BasePurlDetails::from_entity(&package, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn versioned_purl<C: ConnectionTrait>(
        &self,
        r#type: &str,
        namespace: Option<String>,
        name: &str,
        version: &str,
        connection: &C,
    ) -> Result<Option<VersionedPurlDetails>, Error> {
        let mut query = versioned_purl::Entity::find()
            .left_join(base_purl::Entity)
            .filter(base_purl::Column::Type.eq(r#type))
            .filter(base_purl::Column::Name.eq(name))
            .filter(versioned_purl::Column::Version.eq(version));

        if let Some(ns) = namespace {
            query = query.filter(base_purl::Column::Namespace.eq(ns));
        } else {
            query = query.filter(base_purl::Column::Namespace.is_null());
        }

        let package_version = query.one(connection).await?;

        if let Some(package_version) = package_version {
            Ok(Some(
                VersionedPurlDetails::from_entity(None, &package_version, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn base_purl_by_uuid<C: ConnectionTrait>(
        &self,
        base_purl_uuid: &Uuid,
        connection: &C,
    ) -> Result<Option<BasePurlDetails>, Error> {
        if let Some(package) = base_purl::Entity::find_by_id(*base_purl_uuid)
            .one(connection)
            .await?
        {
            Ok(Some(
                BasePurlDetails::from_entity(&package, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn base_purl_by_purl<C: ConnectionTrait>(
        &self,
        purl: &Purl,
        connection: &C,
    ) -> Result<Option<BasePurlDetails>, Error> {
        let mut query = base_purl::Entity::find()
            .filter(base_purl::Column::Type.eq(&purl.ty))
            .filter(base_purl::Column::Name.eq(&purl.name));

        if let Some(ns) = &purl.namespace {
            query = query.filter(base_purl::Column::Namespace.eq(ns));
        } else {
            query = query.filter(base_purl::Column::Namespace.is_null());
        }

        if let Some(base_purl) = query.one(connection).await? {
            Ok(Some(
                BasePurlDetails::from_entity(&base_purl, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn versioned_purl_by_uuid<C: ConnectionTrait>(
        &self,
        purl_version_uuid: &Uuid,
        connection: &C,
    ) -> Result<Option<VersionedPurlDetails>, Error> {
        if let Some(package_version) = versioned_purl::Entity::find_by_id(*purl_version_uuid)
            .one(connection)
            .await?
        {
            Ok(Some(
                VersionedPurlDetails::from_entity(None, &package_version, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn versioned_purl_by_purl<C: ConnectionTrait>(
        &self,
        purl: &Purl,
        connection: &C,
    ) -> Result<Option<VersionedPurlDetails>, Error> {
        if let Some(version) = &purl.version {
            let mut query = versioned_purl::Entity::find()
                .left_join(base_purl::Entity)
                .filter(base_purl::Column::Type.eq(&purl.ty))
                .filter(base_purl::Column::Name.eq(&purl.name))
                .filter(versioned_purl::Column::Version.eq(version));

            if let Some(ns) = &purl.namespace {
                query = query.filter(base_purl::Column::Namespace.eq(ns));
            } else {
                query = query.filter(base_purl::Column::Namespace.is_null());
            }

            let package_version = query.one(connection).await?;

            if let Some(package_version) = package_version {
                Ok(Some(
                    VersionedPurlDetails::from_entity(None, &package_version, connection).await?,
                ))
            } else {
                Ok(None)
            }
        } else {
            Err(Error::Purl(PurlErr::MissingVersion(
                "A versioned pURL requires a version".to_string(),
            )))
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn purl_by_purl<C: ConnectionTrait>(
        &self,
        purl: &Purl,
        deprecation: Deprecation,
        connection: &C,
    ) -> Result<Option<PurlDetails>, Error> {
        let canonical = CanonicalPurl::from(purl.clone());
        match qualified_purl::Entity::find()
            .filter(qualified_purl::Column::Purl.eq(canonical))
            .one(connection)
            .await?
        {
            Some(purl) => Ok(Some(
                PurlDetails::from_entity(None, None, &purl, deprecation, connection).await?,
            )),
            None => Ok(None),
        }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn purl_by_uuid<C: ConnectionTrait>(
        &self,
        purl_uuid: &Uuid,
        deprecation: Deprecation,
        connection: &C,
    ) -> Result<Option<PurlDetails>, Error> {
        match qualified_purl::Entity::find_by_id(*purl_uuid)
            .one(connection)
            .await?
        {
            Some(pkg) => Ok(Some(
                PurlDetails::from_entity(None, None, &pkg, deprecation, connection).await?,
            )),
            None => Ok(None),
        }
    }

    pub async fn base_purls<C: ConnectionTrait>(
        &self,
        query: Query,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<PaginatedResults<BasePurlSummary>, Error> {
        let limiter = base_purl::Entity::find().filtering(query)?.limiting(
            connection,
            paginated,
            &self.cache,
        )?;

        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            items: BasePurlSummary::from_entities(&items).await?,
            total,
        })
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn purls<C: ConnectionTrait>(
        &self,
        query: Query,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<PaginatedResults<PurlSummary>, Error> {
        self.purls_with_crypto(query, Vec::<String>::new(), paginated, connection)
            .await
    }

    /// List PURLs, optionally restricted to packages that generate a crypto asset (algorithm,
    /// key, ...) with one of the given names. An empty `crypto` list applies no restriction.
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn purls_with_crypto<C: ConnectionTrait>(
        &self,
        query: Query,
        crypto: Vec<String>,
        paginated: impl Pagination,
        connection: &C,
    ) -> Result<PaginatedResults<PurlSummary>, Error> {
        let mut select = qualified_purl::Entity::find().filtering_with(
            query.clone(),
            qualified_purl::Entity
                .columns()
                .json_keys("purl", &["ty", "namespace", "name", "version"])
                .json_keys("qualifiers", &["arch", "distro", "repository_url"])
                .translator(|f, op, v| match f {
                    "type" | "purl:type" => Some(format!("purl:ty{op}{v}")),
                    "purl" => Purl::translate(op, v),
                    // Add an empty condition (effectively TRUE) to the main SQL query
                    // since the real filtering by license happens in the license subqueries below
                    LICENSE => Some("".to_string()),
                    _ => None,
                }),
        )?;

        // Add license filtering if license query is present
        if let Some(license_query) = query
            .get_constraint_for_field(LICENSE)
            .map(|constraint| q(&format!("{constraint}")))
        {
            let base = || {
                sbom_node_purl_ref::Entity::find()
                    .select_only()
                    .distinct()
                    .column(sbom_node_purl_ref::Column::QualifiedPurlId)
                    .join(
                        JoinType::InnerJoin,
                        sbom_node_purl_ref::Relation::Node.def(),
                    )
                    .join(
                        JoinType::InnerJoin,
                        sbom_node::Relation::PackageLicense.def(),
                    )
            };

            // Apply as subquery filter using UNION to allow index lookups instead of a full table scan
            let mut spdx_select = base()
                .join(
                    JoinType::InnerJoin,
                    sbom_package_license::Relation::SbomLicenseExpanded.def(),
                )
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

            let cyclonedx_select = base()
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

            QueryTrait::query(&mut spdx_select)
                .union(UnionType::Distinct, cyclonedx_select.into_query());

            select =
                select.filter(qualified_purl::Column::Id.in_subquery(spdx_select.into_query()));
        }

        if !crypto.is_empty() {
            // packages (left) generating (relationship) a crypto asset (right) with a given name;
            // the `sbom_package` join ensures the left node really is a package (other node kinds,
            // e.g. a CycloneDX machine-learning model, may carry a PURL too), and the
            // `sbom_crypto` join ensures the generated node really is a crypto asset, and not
            // just a node which happens to share its name
            let generated = sea_query::Query::select()
                .column((
                    sbom_node_purl_ref::Entity,
                    sbom_node_purl_ref::Column::QualifiedPurlId,
                ))
                .from(sbom_node_purl_ref::Entity)
                .join(
                    InnerJoin,
                    package_relates_to_package::Entity,
                    Expr::col((
                        sbom_node_purl_ref::Entity,
                        sbom_node_purl_ref::Column::SbomId,
                    ))
                    .equals((
                        package_relates_to_package::Entity,
                        package_relates_to_package::Column::SbomId,
                    ))
                    .and(
                        Expr::col((
                            sbom_node_purl_ref::Entity,
                            sbom_node_purl_ref::Column::NodeId,
                        ))
                        .equals((
                            package_relates_to_package::Entity,
                            package_relates_to_package::Column::LeftNodeId,
                        )),
                    ),
                )
                .join(
                    InnerJoin,
                    sbom_package::Entity,
                    Expr::col((sbom_package::Entity, sbom_package::Column::SbomId))
                        .equals((
                            package_relates_to_package::Entity,
                            package_relates_to_package::Column::SbomId,
                        ))
                        .and(
                            Expr::col((sbom_package::Entity, sbom_package::Column::NodeId)).equals(
                                (
                                    package_relates_to_package::Entity,
                                    package_relates_to_package::Column::LeftNodeId,
                                ),
                            ),
                        ),
                )
                .join(
                    InnerJoin,
                    sbom_node::Entity,
                    Expr::col((sbom_node::Entity, sbom_node::Column::SbomId))
                        .equals((
                            package_relates_to_package::Entity,
                            package_relates_to_package::Column::SbomId,
                        ))
                        .and(
                            Expr::col((sbom_node::Entity, sbom_node::Column::NodeId)).equals((
                                package_relates_to_package::Entity,
                                package_relates_to_package::Column::RightNodeId,
                            )),
                        ),
                )
                .join(
                    InnerJoin,
                    sbom_crypto::Entity,
                    Expr::col((sbom_crypto::Entity, sbom_crypto::Column::SbomId))
                        .equals((
                            package_relates_to_package::Entity,
                            package_relates_to_package::Column::SbomId,
                        ))
                        .and(
                            Expr::col((sbom_crypto::Entity, sbom_crypto::Column::NodeId)).equals((
                                package_relates_to_package::Entity,
                                package_relates_to_package::Column::RightNodeId,
                            )),
                        ),
                )
                .and_where(
                    Expr::col((
                        package_relates_to_package::Entity,
                        package_relates_to_package::Column::Relationship,
                    ))
                    .eq(Relationship::Generates),
                )
                .and_where(Expr::col((sbom_node::Entity, sbom_node::Column::Name)).is_in(crypto))
                .to_owned();

            select = select.filter(qualified_purl::Column::Id.in_subquery(generated));
        }

        let limiter = select.limiting(connection, paginated, &self.cache)?;
        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            items: PurlSummary::from_entities(&items),
            total,
        })
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn recommend_purls(
        &self,
        purls: &[Purl],
        connection: &DatabaseTransaction,
    ) -> Result<HashMap<String, Vec<RecommendEntry>>, Error> {
        let mut recommendations = HashMap::with_capacity(purls.len());

        let mut seen_inputs = HashSet::new();
        let input_purls: Vec<_> = purls
            .iter()
            .filter(|purl| seen_inputs.insert(*purl))
            .filter_map(InputPurl::try_from_purl)
            .collect();
        if input_purls.is_empty() {
            return Ok(recommendations);
        }

        let base_purls = Self::fetch_base_purls(&input_purls, connection).await?;
        if base_purls.is_empty() {
            for ip in &input_purls {
                recommendations.insert(ip.purl.to_string(), Vec::new());
            }
            return Ok(recommendations);
        }

        let candidates = Self::fetch_versioned_purls_by_base(&base_purls, connection).await?;

        let base_purl_map: HashMap<_, _> = base_purls
            .iter()
            .map(|bp| (PurlKey::from_base_purl(bp), bp))
            .collect();

        // Resolve the pattern-matching candidates of every input before selecting a winner: the
        // precedence rules need the statuses of more than one candidate, because a version known
        // only from an advisory may be an unshipped rebuild that must not displace a shipped one.
        let mut matched = Vec::new();
        for ip in &input_purls {
            let key = PurlKey::from_purl(&ip.purl);
            let Some(&base) = base_purl_map.get(&key) else {
                recommendations.insert(ip.purl.to_string(), Vec::new());
                continue;
            };

            let matching = Self::matching_candidates(
                &self.recommend_patterns,
                &ip.input_version,
                candidates.by_base.get(&base.id),
            );
            if matching.is_empty() {
                recommendations.insert(ip.purl.to_string(), Vec::new());
                continue;
            }
            matched.push((ip, base, matching));
        }

        // Fetch the statuses of every matching candidate in one batch, keyed by each candidate's
        // versioned PURL ID. Every candidate is matched against its own version, so candidates
        // sharing a base PURL with different versions cannot pick up each other's version-range
        // statuses.
        let mut statuses_by_vp = Self::fetch_vulnerability_statuses(
            matched.iter().flat_map(|(_, base, matching)| {
                matching
                    .iter()
                    .map(move |vp| (base.id, vp.version.as_str(), vp.id))
            }),
            connection,
        )
        .await?;

        // VendorFix records their fixed version at an exclusive range boundary, so ordinary
        // version matching does not return the status for these candidates.
        for (vp_id, vendor_fix_statuses) in &candidates.vendor_fix_statuses_by_vp {
            statuses_by_vp
                .entry(*vp_id)
                .or_default()
                .extend(vendor_fix_statuses.iter().cloned());
        }

        // Extract every potentially promoted candidate once for the entire request, including
        // repeated packages and shared versions. Ordinary requests need no eligibility queries.
        let queries = matched
            .iter()
            .flat_map(|(_, base, matching)| {
                let targets = candidates.selection_candidates(matching);
                if targets.len() > 1 {
                    targets
                        .into_iter()
                        .map(|vp| candidates.candidate_query(base, vp))
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                }
            })
            .collect::<Vec<_>>();
        let eligibility = if queries.is_empty() {
            HashMap::new()
        } else {
            let mut query_cache =
                ReportQueryCache::new(ProviderSnapshot::load(connection, &[], &[]).await?);
            let results = CorrelationService::default()
                .query_purl_candidates(
                    &queries,
                    &ResolutionRequest::default(),
                    None,
                    &mut query_cache,
                    connection,
                )
                .await?;
            queries
                .into_iter()
                .zip(results)
                .map(|((purl, _), result)| (purl.version_uuid(), result))
                .collect()
        };
        let mut winners = Vec::new();
        for (ip, base, matching) in matched {
            if let Some(versioned_purl) = candidates.select_winner(&matching, &eligibility) {
                winners.push(Winner {
                    purl_string: ip.purl.to_string(),
                    versioned_purl,
                    base,
                });
            } else {
                recommendations.insert(ip.purl.to_string(), Vec::new());
            }
        }

        // Assemble recommendations from per-winner statuses
        for winner in winners {
            let entry = Self::assemble_recommend_entry(&winner, &statuses_by_vp);
            recommendations.insert(winner.purl_string, vec![entry]);
        }

        Ok(recommendations)
    }

    /// Effective statements plus defaults, retained only as suppression inputs for recommendations.
    fn recommendation_statuses() -> Select<purl_status::Entity> {
        let mut defaults = purl_status::Entity::find()
            .column_as(Expr::value(false), "derived")
            .column_as(purl_status::Column::Id, "stated_id")
            .filter(purl_status::Column::IsDefault.eq(true));
        let mut effective = purl_status::find_effective()
            .column_as(
                Expr::col((purl_status::Entity, Alias::new("derived"))),
                "derived",
            )
            .column_as(
                Expr::col((purl_status::Entity, Alias::new("stated_id"))),
                "stated_id",
            );
        QueryTrait::query(&mut effective)
            .union(UnionType::All, QueryTrait::query(&mut defaults).clone());
        let mut query = purl_status::Entity::find();
        QueryTrait::query(&mut query).from_clear().from_subquery(
            QueryTrait::query(&mut effective).clone(),
            purl_status::Entity,
        );
        query
    }

    /// Batch-loads vulnerability statuses for recommendation winners, keyed by each winner's
    /// versioned PURL ID.
    ///
    /// `winners` yields `(base_purl_id, version, versioned_purl_id)`. They are joined as an inline
    /// `VALUES` table and every status is matched against its winner's literal version, so
    /// version-range matching stays scoped to one winner even when several winners share a base
    /// PURL. Matching the literal version also covers advisory-synthesized winners, which have no
    /// persisted `versioned_purl` row. Chunks the winners to stay within Postgres bind parameter
    /// limits.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn fetch_vulnerability_statuses<'a, C: ConnectionTrait>(
        winners: impl IntoIterator<Item = (Uuid, &'a str, Uuid)>,
        connection: &C,
    ) -> Result<HashMap<Uuid, Vec<StatusInfo>>, Error> {
        let mut statuses_by_vp: HashMap<_, Vec<StatusInfo>> = HashMap::new();
        for query in Self::recommendation_status_queries(winners) {
            let all_statuses: Vec<EffectivePurlStatus> = query
                .into_model()
                .all(connection)
                .instrument(info_span!("querying purl statuses"))
                .await?;

            for (versioned_purl_id, infos) in
                Self::load_status_infos_by_winner(all_statuses, connection).await?
            {
                statuses_by_vp
                    .entry(versioned_purl_id)
                    .or_default()
                    .extend(infos);
            }
        }

        Ok(statuses_by_vp)
    }

    /// Deduplicate and chunk winners through the same query construction used for execution.
    fn recommendation_status_queries<'a>(
        winners: impl IntoIterator<Item = (Uuid, &'a str, Uuid)>,
    ) -> impl Iterator<Item = Select<purl_status::Entity>> {
        let mut seen = HashSet::new();
        let winners = winners
            .into_iter()
            .filter(move |(_, _, versioned_purl_id)| seen.insert(*versioned_purl_id));
        chunked_with(RECOMMENDATION_WINNER_BINDS, winners)
            .map(|chunk| Self::recommendation_status_query(&chunk))
    }

    fn recommendation_status_query(winners: &[(Uuid, &str, Uuid)]) -> Select<purl_status::Entity> {
        // Postgres names the columns of an aliased `VALUES` list `column1`, `column2`, ...
        let winners_table = Alias::new("recommend_winner");
        let winner_base_purl_id = Expr::col((winners_table.clone(), Alias::new("column1")));
        let winner_version = Expr::col((winners_table.clone(), Alias::new("column2")));
        let winner_versioned_purl_id = Expr::col((winners_table.clone(), Alias::new("column3")));
        let winner_rows: Vec<ValueTuple> = winners
            .iter()
            .copied()
            .map(IntoValueTuple::into_value_tuple)
            .collect();

        // Do not select joined columns that share a `purl_status` column name (such as
        // `version_range.id`): they would overwrite the status `id` used to load remediations.
        let mut query = Self::recommendation_statuses()
            .column_as(
                Expr::col((purl_status::Entity, Alias::new("derived"))),
                "derived",
            )
            .column_as(
                Expr::col((purl_status::Entity, Alias::new("stated_id"))),
                "stated_id",
            )
            .column_as(winner_versioned_purl_id, "winner_versioned_purl_id")
            .join(JoinType::LeftJoin, purl_status::effective_version_range())
            // The VALUES join alone does not push the package restriction into both UNION
            // branches. An explicit filter lets PostgreSQL use their base-PURL indexes rather
            // than scanning all effective/default statuses before joining the winners.
            .filter(
                purl_status::Column::BasePurlId
                    .is_in(winners.iter().map(|(base_purl_id, _, _)| *base_purl_id)),
            );
        QueryTrait::query(&mut query)
            .join(
                JoinType::InnerJoin,
                TableRef::ValuesList(winner_rows, winners_table.into_iden()),
                winner_base_purl_id.equals((purl_status::Entity, purl_status::Column::BasePurlId)),
            )
            .and_where(SimpleExpr::FunctionCall(
                Func::cust(VersionMatches)
                    .arg(winner_version)
                    .arg(Expr::col((version_range::Entity, Asterisk))),
            ));
        query
    }

    /// Loads vulnerability status associations for PURL status rows, grouped by the winning
    /// versioned PURL ID each row was matched to.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn load_status_infos_by_winner<C: ConnectionTrait>(
        all_statuses: Vec<EffectivePurlStatus>,
        connection: &C,
    ) -> Result<HashMap<Uuid, Vec<StatusInfo>>, Error> {
        let status_models = all_statuses
            .iter()
            .map(|row| row.status.clone())
            .collect::<Vec<_>>();
        let vulns = status_models
            .load_one(vulnerability::Entity, connection)
            .instrument(info_span!("loading vulnerabilities"))
            .await?;
        let advisories_loaded = status_models
            .load_one(advisory::Entity, connection)
            .instrument(info_span!("loading advisories"))
            .await?;
        let loaded_statuses = status_models
            .load_one(status::Entity, connection)
            .instrument(info_span!("loading statuses"))
            .await?;
        let status_slug_map = loaded_statuses
            .into_iter()
            .flatten()
            .map(|s| (s.id, s.slug))
            .collect::<HashMap<_, _>>();
        let remediations = status_models
            .load_many_to_many(
                remediation::Entity,
                remediation_purl_status::Entity,
                connection,
            )
            .instrument(info_span!("loading remediations"))
            .await?;

        let mut statuses_by_vp: HashMap<_, Vec<StatusInfo>> = HashMap::new();
        for (((vuln, advisory), effective), rems) in vulns
            .into_iter()
            .zip(advisories_loaded)
            .zip(all_statuses)
            .zip(remediations)
        {
            if let (Some(v), Some(advisory)) = (vuln, advisory) {
                // Superseded revisions of a republished advisory keep their `purl_status` rows but
                // are marked deprecated. Reporting them would surface a stale assessment under the
                // same advisory identifier, so only the current revision's statuses are eligible.
                if advisory.deprecated {
                    continue;
                }
                let slug = status_slug_map
                    .get(&effective.status.status_id)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                statuses_by_vp
                    .entry(effective.winner_versioned_purl_id)
                    .or_default()
                    .push(StatusInfo {
                        vuln_id: v.id,
                        status_slug: slug,
                        remediations: rems,
                        advisory_id: Some(advisory.identifier),
                        advisory_pk: effective.status.advisory_id,
                        derived: effective.derived,
                        is_default: effective.status.is_default,
                        stated_id: effective.stated_id,
                        context_cpe_id: effective.status.context_cpe_id,
                        assertion_context_id: effective.status.assertion_context_id,
                    });
            }
        }

        Ok(statuses_by_vp)
    }

    /// Builds a single recommendation entry from a winner and its vulnerability statuses.
    ///
    /// Returns the versioned PURL (without qualifiers) as the recommended package string.
    /// Qualifiers are context-dependent (arch, repository_url, type) and the system cannot
    /// know which qualifiers match the caller's environment.
    fn assemble_recommend_entry(
        winner: &Winner<'_>,
        statuses_by_vp: &HashMap<Uuid, Vec<StatusInfo>>,
    ) -> RecommendEntry {
        let package_str = Purl {
            ty: winner.base.r#type.clone(),
            namespace: winner.base.namespace.clone(),
            name: winner.base.name.clone(),
            version: Some(winner.versioned_purl.version.clone()),
            qualifiers: Default::default(),
        }
        .to_string();

        // One advisory can state the same status for a purl under several product contexts
        // (different CPEs), which yields one `purl_status` row per context. Collapse those
        // identical assessments — keyed on vulnerability, status, and advisory — into a single
        // entry. Assessments that differ in status or source are kept: conflicting sources (e.g.
        // vendor "Fixed" alongside upstream "Affected") are all reported, distinguished by
        // `advisory_id`. Sorting first makes the reported order deterministic.
        let mut statuses = statuses_by_vp
            .get(&winner.versioned_purl.id)
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        statuses.retain(|status| {
            !status.is_default
                && (!status.derived
                    || !statuses_by_vp
                        .get(&winner.versioned_purl.id)
                        .into_iter()
                        .flatten()
                        .any(|direct| {
                            !direct.derived
                                && direct.stated_id != status.stated_id
                                && direct.vuln_id == status.vuln_id
                                && direct.advisory_pk == status.advisory_pk
                                && direct.context_cpe_id == status.context_cpe_id
                                && direct.assertion_context_id == status.assertion_context_id
                        }))
        });
        statuses.sort_by(|a, b| {
            (&a.vuln_id, &a.status_slug, &a.advisory_id, a.stated_id).cmp(&(
                &b.vuln_id,
                &b.status_slug,
                &b.advisory_id,
                b.stated_id,
            ))
        });
        RecommendEntry {
            package: package_str,
            vulnerabilities: statuses
                .chunk_by(|a, b| {
                    a.vuln_id == b.vuln_id
                        && a.status_slug == b.status_slug
                        && a.advisory_id == b.advisory_id
                })
                .map(|group| {
                    let info = group[0];
                    let mut remediations = group
                        .iter()
                        .flat_map(|status| RemediationSummary::from_entities(&status.remediations))
                        .collect::<Vec<_>>();
                    // Database IDs and source-row order do not define remediation equivalence.
                    // Keep every projected field, including data, in the content ordering.
                    remediations.sort_by_cached_key(|remediation| {
                        (
                            remediation.category.clone().remediation_category_key(),
                            remediation.details.clone(),
                            remediation.url.clone(),
                            remediation.data.to_string(),
                        )
                    });
                    remediations.dedup();
                    let vex_status = match info.status_slug.as_str() {
                        "affected" => VexStatus::Affected,
                        "fixed" => VexStatus::Fixed,
                        "not_affected" => VexStatus::NotAffected,
                        "under_investigation" => VexStatus::UnderInvestigation,
                        "recommended" => VexStatus::Recommended,
                        other => VexStatus::Other(other.to_string()),
                    };
                    VulnerabilityStatus {
                        id: info.vuln_id.clone(),
                        status: Some(vex_status),
                        justification: None,
                        remediations,
                        advisory_id: info.advisory_id.clone(),
                    }
                })
                .collect(),
        }
    }

    /// Batch-fetches base PURL entities for the deduplicated set of input PURLs.
    /// Chunks the OR conditions to stay within Postgres bind parameter limits.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn fetch_base_purls<C: ConnectionTrait>(
        input_purls: &[InputPurl],
        connection: &C,
    ) -> Result<Vec<base_purl::Model>, Error> {
        let mut seen_keys = HashSet::new();
        let unique_keys: Vec<_> = input_purls
            .iter()
            .filter_map(|ip| {
                let key = PurlKey::from_purl(&ip.purl);
                seen_keys.insert(key).then_some(key)
            })
            .collect();

        let mut results = Vec::new();
        let key_chunks = chunked_with(3, unique_keys.into_iter());
        for chunk in key_chunks {
            let condition = chunk
                .iter()
                .fold(Condition::any(), |cond, key| cond.add(key.as_condition()));
            let batch = base_purl::Entity::find()
                .filter(condition)
                .all(connection)
                .await?;
            results.extend(batch);
        }
        Ok(results)
    }

    /// Loads all versioned PURLs for the given base PURLs, grouped by base PURL ID, plus the
    /// candidates synthesized from advisory data.
    /// Chunks the IN clause to stay within Postgres bind parameter limits.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn fetch_versioned_purls_by_base<C: ConnectionTrait>(
        base_purls: &[base_purl::Model],
        connection: &C,
    ) -> Result<AdvisoryVersionedPurls, Error> {
        let base_purl_ids: Vec<_> = base_purls.iter().map(|bp| bp.id).collect();

        let mut candidates = AdvisoryVersionedPurls::default();
        let id_chunks = chunked_with(1, base_purl_ids.iter().copied());
        for chunk in id_chunks {
            let batch = versioned_purl::Entity::find()
                .filter(versioned_purl::Column::BasePurlId.is_in(chunk))
                .all(connection)
                .await?;
            for vp in batch {
                candidates
                    .by_base
                    .entry(vp.base_purl_id)
                    .or_default()
                    .push(vp);
            }
        }

        // Supplement with exact-version advisory entries and explicit VendorFix versions. In
        // advisory-only deployments without vendor SBOMs, these rows are the only source of
        // vendor-rebuilt versions. Deterministic IDs let the rest of the pipeline treat synthetic
        // candidates uniformly with persisted versioned PURLs.
        Self::extend_with_advisory_versions(base_purls, &mut candidates, connection).await?;

        Ok(candidates)
    }

    /// Fetches exact-status advisory versions and explicit OSV VendorFix versions, adding missing
    /// candidates to `candidates` and associating fixed status metadata with each VendorFix
    /// version.
    ///
    /// Synthesize at query time so advisory-only deployments need no vendor SBOM or persisted
    /// vendor PURL, and ingestion stays independent of recommendation patterns.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn extend_with_advisory_versions<C: ConnectionTrait>(
        base_purls: &[base_purl::Model],
        candidates: &mut AdvisoryVersionedPurls,
        connection: &C,
    ) -> Result<(), Error> {
        #[derive(FromQueryResult)]
        struct AdvisoryVersion {
            base_purl_id: Uuid,
            version: String,
        }

        let AdvisoryVersionedPurls {
            by_base,
            vendor_fix_only_vp_ids,
            vendor_fix_statuses_by_vp,
            vendor_fix_evidence_by_vp,
        } = candidates;

        let base_purl_ids = base_purls.iter().map(|base| base.id).collect::<Vec<_>>();
        let bases = base_purls
            .iter()
            .map(|base| (base.id, base))
            .collect::<HashMap<_, _>>();

        let id_chunks = chunked_with(1, base_purl_ids.iter().copied());
        for chunk in id_chunks {
            let rows: Vec<AdvisoryVersion> = purl_status::Entity::find()
                .select_only()
                .column_as(purl_status::Column::BasePurlId, "base_purl_id")
                .column_as(version_range::Column::HighVersion, "version")
                .join(InnerJoin, purl_status::Relation::Status.def())
                .join(InnerJoin, purl_status::Relation::VersionRange.def())
                .filter(status::Column::Slug.is_in(["not_affected", "fixed"]))
                .filter(purl_status::Column::BasePurlId.is_in(chunk))
                .filter(version_range::Column::HighVersion.is_not_null())
                .filter(
                    Expr::col(version_range::Column::LowVersion)
                        .eq(Expr::col(version_range::Column::HighVersion)),
                )
                .into_model::<AdvisoryVersion>()
                .all(connection)
                .await?;

            for row in rows {
                let entry = by_base.entry(row.base_purl_id).or_default();
                if entry.iter().any(|vp| vp.version == row.version) {
                    continue;
                }
                entry.push(versioned_purl::Model {
                    id: Uuid::new_v5(&row.base_purl_id, row.version.as_bytes()),
                    base_purl_id: row.base_purl_id,
                    version: row.version,
                });
            }
        }

        let id_chunks = chunked_with(1, base_purl_ids.iter().copied());
        for chunk in id_chunks {
            for row in Self::fetch_vendor_fix_rows(chunk, connection).await? {
                let entry = by_base.entry(row.base_purl_id).or_default();
                let id = if let Some(versioned_purl) =
                    entry.iter().find(|vp| vp.version == row.fixed_version)
                {
                    versioned_purl.id
                } else {
                    let id = Uuid::new_v5(&row.base_purl_id, row.fixed_version.as_bytes());
                    vendor_fix_only_vp_ids.insert(id);
                    entry.push(versioned_purl::Model {
                        id,
                        base_purl_id: row.base_purl_id,
                        version: row.fixed_version.clone(),
                    });
                    id
                };

                if let Some(base) = bases.get(&row.base_purl_id) {
                    let source_provider = row.source_provider.clone().map(|provider| {
                        serde_json::from_value(provider)
                            .inspect_err(|error| {
                                tracing::warn!(
                                    name: "invalid vendor-fix source provider",
                                    advisory_id = %row.purl_status_advisory_id,
                                    status_id = %row.purl_status_id,
                                    %error,
                                    "failed to decode vendor-fix source provider"
                                );
                            })
                            .unwrap_or(ProviderIdentity {
                                unavailable: true,
                                ..Default::default()
                            })
                    });
                    let mut fixed_purl = Purl {
                        ty: base.r#type.clone(),
                        namespace: base.namespace.clone(),
                        name: base.name.clone(),
                        version: Some(row.fixed_version.clone()),
                        qualifiers: Default::default(),
                    };
                    if let Some(source) = &row.source_purl {
                        fixed_purl.qualifiers = Purl::from(source.clone()).qualifiers;
                    }
                    vendor_fix_evidence_by_vp
                        .entry(id)
                        .or_default()
                        .push(Assertion {
                            extractor: VENDOR_FIX_EXTRACTOR,
                            advisory_id: row.purl_status_advisory_id,
                            vulnerability_id: row.vulnerability_id.clone(),
                            status: AssertionStatus::Fixed,
                            confidence: 1.0,
                            factors: vec![ConfidenceFactor::new(ConfidenceReason::Purl, 1.0)],
                            matched_value: MatchedValue {
                                source_provider,
                                ..MatchedValue::new(fixed_purl.to_string())
                            },
                            context_id: row.assertion_context_id,
                            requires_context: false,
                            version_range_id: None,
                            source_assertions: BTreeSet::from([SourceAssertionRef::Purl(
                                row.purl_status_id,
                            )]),
                        });
                }

                vendor_fix_statuses_by_vp
                    .entry(id)
                    .or_default()
                    .push(StatusInfo {
                        vuln_id: row.vulnerability_id,
                        status_slug: "fixed".to_string(),
                        remediations: vec![remediation::Model {
                            id: row.remediation_id,
                            advisory_id: row.remediation_advisory_id,
                            vulnerability_id: row.remediation_vulnerability_id,
                            category: remediation::RemediationCategory::VendorFix,
                            details: row.remediation_details,
                            url: row.remediation_url,
                            data: row.remediation_data,
                        }],
                        advisory_id: Some(row.advisory_identifier),
                        advisory_pk: row.purl_status_advisory_id,
                        derived: false,
                        is_default: false,
                        stated_id: row.purl_status_id,
                        context_cpe_id: row.context_cpe_id,
                        assertion_context_id: row.assertion_context_id,
                    });
            }
        }

        Ok(())
    }

    /// Fetches current, non-deprecated OSV fixed events of the given base PURLs in one query: non-default `affected`
    /// statuses whose VendorFix remediation fixes the exclusive upper bound of the status range,
    /// or is attached to an exact-version fallback status with inclusive, equal bounds.
    ///
    /// The filtering runs in SQL so the cost follows the number of fixed events rather than the
    /// number of `affected` statuses. Base PURL IDs are the only unbounded bind input; fixed
    /// predicates fit the headroom reserved by `chunked_with` for the Postgres parameter limit.
    #[instrument(name = "querying vendor-fix statuses", skip_all, err(level = tracing::Level::INFO))]
    async fn fetch_vendor_fix_rows<C: ConnectionTrait>(
        base_purl_ids: impl IntoIterator<Item = Uuid>,
        connection: &C,
    ) -> Result<Vec<VendorFixRow>, Error> {
        let fixed_version =
            Expr::col((remediation::Entity, remediation::Column::Data)).cast_json_field("fixed");

        let query = purl_status::Entity::find()
            .select_only()
            .column_as(purl_status::Column::BasePurlId, "base_purl_id")
            .column_as(purl_status::Column::VulnerabilityId, "vulnerability_id")
            .expr_as(fixed_version.clone(), "fixed_version")
            .column_as(advisory::Column::Identifier, "advisory_identifier")
            .column_as(purl_status::Column::SourceProvider, "source_provider")
            .column_as(qualified_purl::Column::Purl, "source_purl")
            .column_as(purl_status::Column::Id, "purl_status_id")
            .column_as(purl_status::Column::AdvisoryId, "purl_status_advisory_id")
            .column_as(purl_status::Column::ContextCpeId, "context_cpe_id")
            .column_as(
                purl_status::Column::AssertionContextId,
                "assertion_context_id",
            )
            .column_as(remediation::Column::Id, "remediation_id")
            .column_as(remediation::Column::AdvisoryId, "remediation_advisory_id")
            .column_as(
                remediation::Column::VulnerabilityId,
                "remediation_vulnerability_id",
            )
            .column_as(remediation::Column::Details, "remediation_details")
            .column_as(remediation::Column::Url, "remediation_url")
            .column_as(remediation::Column::Data, "remediation_data")
            .join(InnerJoin, purl_status::Relation::Status.def())
            .join(InnerJoin, purl_status::Relation::Advisory.def())
            .join(
                JoinType::LeftJoin,
                purl_status::Relation::QualifiedPurl.def(),
            )
            .join(InnerJoin, purl_status::Relation::VersionRange.def())
            .join(
                InnerJoin,
                remediation_purl_status::Relation::PurlStatus.def().rev(),
            )
            .join(
                InnerJoin,
                remediation_purl_status::Relation::Remediation.def(),
            )
            .filter(purl_status::Column::BasePurlId.is_in(base_purl_ids))
            .filter(advisory::Column::Deprecated.eq(false))
            .filter(purl_status::Column::IsDefault.eq(false))
            .filter(status::Column::Slug.eq("affected"))
            .filter(remediation::Column::Category.eq(remediation::RemediationCategory::VendorFix))
            .filter(fixed_version.clone().is_not_null())
            .filter(
                Condition::any()
                    .add(
                        Condition::all()
                            .add(version_range::Column::HighInclusive.eq(false))
                            .add(
                                Expr::col((
                                    version_range::Entity,
                                    version_range::Column::HighVersion,
                                ))
                                .eq(fixed_version),
                            ),
                    )
                    .add(
                        Condition::all()
                            .add(version_range::Column::LowInclusive.eq(true))
                            .add(version_range::Column::HighInclusive.eq(true))
                            .add(
                                Expr::col((
                                    version_range::Entity,
                                    version_range::Column::LowVersion,
                                ))
                                .eq(Expr::col((
                                    version_range::Entity,
                                    version_range::Column::HighVersion,
                                ))),
                            ),
                    ),
            )
            .into_model::<VendorFixRow>();

        Ok(query.all(connection).await?)
    }

    /// Collects the candidates matching an input version across all recommend patterns, highest
    /// version first and without duplicates.
    fn matching_candidates<'a>(
        patterns: &[Regex],
        input_version: &semver::Version,
        candidates: Option<&'a Vec<versioned_purl::Model>>,
    ) -> Vec<&'a versioned_purl::Model> {
        let Some(candidates) = candidates else {
            return Vec::new();
        };
        let mut matching: Vec<_> = candidates
            .iter()
            .filter(|vp| {
                patterns
                    .iter()
                    .any(|pattern| Self::matches_vendor_patch(pattern, input_version, &vp.version))
            })
            .collect();
        matching.sort_unstable_by(|a, b| b.version.cmp(&a.version));
        matching
    }

    /// Whether capture group 1 of a vendor version names the requested upstream major/minor/patch.
    fn matches_vendor_patch(
        pattern: &Regex,
        input_version: &semver::Version,
        vendor_version: &str,
    ) -> bool {
        let Some(upstream_str) = pattern
            .captures(vendor_version)
            .and_then(|captures| captures.get(1))
            .map(|capture| capture.as_str())
        else {
            return false;
        };
        let Ok(upstream) = lenient_semver::parse(upstream_str).inspect_err(|_| {
            tracing::debug!(
                "extracted upstream version {upstream_str:?} from {vendor_version:?} failed to parse"
            );
        }) else {
            return false;
        };
        upstream.major == input_version.major
            && upstream.minor == input_version.minor
            && upstream.patch == input_version.patch
    }

    /// Compares report targets with installed builds without changing ordinary recommendations.
    ///
    /// A shared configured pattern must identify the same upstream patch and vendor family before
    /// terminal decimal build numbers are compared numerically. Leading zeroes do not distinguish
    /// builds, and comparing digit lengths then bytes avoids integer overflow. Other configured
    /// version forms retain lexical ordering after optional leading-`v` normalization.
    fn compare_report_vendor_builds(
        patterns: &[Regex],
        input_version: &semver::Version,
        candidate: &str,
        installed: &str,
    ) -> Ordering {
        for pattern in patterns {
            let Some((candidate_prefix, candidate_family, candidate_number)) =
                Self::report_vendor_build_parts(pattern, input_version, candidate)
            else {
                continue;
            };
            let Some((installed_prefix, installed_family, installed_number)) =
                Self::report_vendor_build_parts(pattern, input_version, installed)
            else {
                continue;
            };
            if candidate_prefix == installed_prefix && candidate_family == installed_family {
                return candidate_number
                    .len()
                    .cmp(&installed_number.len())
                    .then_with(|| candidate_number.cmp(installed_number));
            }
        }

        candidate
            .strip_prefix('v')
            .unwrap_or(candidate)
            .cmp(installed.strip_prefix('v').unwrap_or(installed))
    }

    /// Extracts the vendor prefix, suffix family, and significant terminal build digits for reports.
    ///
    /// Capture group 1 is the configured upstream version, not part of the vendor family. A lone
    /// leading `v` outside that capture is normalized; all other prefixes remain distinct. A missing
    /// terminal number yields no numeric comparison; an all-zero number has no significant digits.
    fn report_vendor_build_parts<'a>(
        pattern: &Regex,
        input_version: &semver::Version,
        version: &'a str,
    ) -> Option<(&'a str, &'a str, &'a str)> {
        if !Self::matches_vendor_patch(pattern, input_version, version) {
            return None;
        }
        let captures = pattern.captures(version)?;
        let upstream = captures.get(1)?;
        let suffix = &version[upstream.end()..];
        let family = suffix.trim_end_matches(|character: char| character.is_ascii_digit());
        if family.len() == suffix.len() {
            return None;
        }
        let number = suffix[family.len()..].trim_start_matches('0');
        let prefix = match &version[..upstream.start()] {
            "v" => "",
            prefix => prefix,
        };
        Some((prefix, family, number))
    }

    /// Counts the total number of PURL-to-SBOM associations for the given SBOM IDs.
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn count_sbom_packages<C: ConnectionTrait>(
        &self,
        sbom_ids: &[Uuid],
        connection: &C,
    ) -> Result<u64, Error> {
        use sea_orm::PaginatorTrait;
        Ok(sbom_node_purl_ref::Entity::find()
            .filter(sbom_node_purl_ref::Column::SbomId.is_in(sbom_ids.iter().copied()))
            .count(connection)
            .await?)
    }

    /// Generates an aggregated recommendation report for a set of SBOMs using query-time pattern matching.
    ///
    /// For each SBOM package whose upstream version can be matched to a vendor rebuild via
    /// `recommend_patterns`, the report collects: the recommended vendor PURL, associated
    /// vulnerabilities, the advisory that reported the status, and which SBOMs contain the
    /// package. Every applicable fixing build is retained as its own row, so a single upstream
    /// package can appear once per fixing target while the impact summary still counts it once.
    /// VendorFix boundary evidence applies only inside its originating affected interval; each
    /// target's provider/product-context verdict remains independent of the installed verdict.
    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn report_for_sboms(
        &self,
        sbom_ids: &[Uuid],
        connection: &DatabaseTransaction,
    ) -> Result<RecommendReportResponse, Error> {
        if sbom_ids.is_empty() {
            return Ok(RecommendReportResponse::default());
        }

        // --- Fetch SBOM names ---
        let sbom_name_map = Self::fetch_sbom_names(sbom_ids, connection).await?;

        // --- Fetch all (sbom_id, base_purl, version) rows for the requested SBOMs ---
        let rows = Self::fetch_sbom_purl_rows(sbom_ids, connection).await?;

        if rows.is_empty() {
            let sboms = sbom_ids
                .iter()
                .map(|id| RecommendReportSbom {
                    id: *id,
                    name: sbom_name_map.get(id).cloned().unwrap_or_default(),
                    addressable_packages: 0,
                    vulnerability_count: 0,
                })
                .collect();
            return Ok(RecommendReportResponse {
                sboms,
                ..Default::default()
            });
        }

        let providers = ProviderSnapshot::load(connection, sbom_ids, &[]).await?;
        let provider_context = providers.context(&ResolutionRequest::default())?;
        let node_keys = rows
            .iter()
            .map(|row| (row.sbom_id, row.node_id.clone()))
            .collect();
        let identifiers_by_node = provider_identifiers(connection, &node_keys).await?;
        let product_context_by_node = Self::fetch_component_product_contexts(
            rows.iter().map(|row| NodeRef {
                sbom_id: row.sbom_id,
                node_id: row.node_id.clone(),
            }),
            connection,
        )
        .await?;

        // Keep component provider and product context in the key until after resolution.
        let mut version_groups: HashMap<ReportVersionKey, VersionGroup> = HashMap::new();
        let mut unique_base_ids: HashSet<Uuid> = HashSet::new();

        for row in &rows {
            let node_key = (row.sbom_id, row.node_id.clone());
            let identifiers = identifiers_by_node
                .get(&node_key)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let component_provider = providers
                .component_provider(
                    Some(row.sbom_id),
                    Some(&row.node_id),
                    identifiers,
                    &provider_context,
                )
                .provider;
            let product_context = product_context_by_node
                .get(&node_key)
                .cloned()
                .unwrap_or_default();
            let mut context_key = product_context
                .iter()
                .map(|item| (format_cpe(&item.cpe), item.source, item.distance))
                .collect::<Vec<_>>();
            context_key.sort();
            context_key.dedup();
            let key = ReportVersionKey {
                base_purl_id: row.base_purl_id,
                version: row.version.clone(),
                component_provider: component_provider.clone(),
                product_context: context_key,
            };
            let group = version_groups.entry(key).or_insert_with(|| VersionGroup {
                purl_type: row.purl_type.clone(),
                namespace: row.purl_namespace.clone(),
                name: row.purl_name.clone(),
                component_provider,
                product_context,
                sbom_ids: Vec::new(),
            });
            group.sbom_ids.push(row.sbom_id);
            unique_base_ids.insert(row.base_purl_id);
        }

        // Deduplicate sbom_ids per group.
        for group in version_groups.values_mut() {
            group.sbom_ids.sort();
            group.sbom_ids.dedup();
        }

        // Fetch all versioned PURLs for the relevant base PURLs to find vendor patches.
        let base_purl_ids_vec: Vec<Uuid> = unique_base_ids.into_iter().collect();
        let base_purls: Vec<base_purl::Model> = base_purl::Entity::find()
            .filter(base_purl::Column::Id.is_in(base_purl_ids_vec))
            .all(connection)
            .await?;
        let candidates = Self::fetch_versioned_purls_by_base(&base_purls, connection).await?;

        // Bound the total context/target expansion before cloning or resolving fixing evidence.
        // Matching patterns and equivalent SBOM contexts do not multiply the same target.
        let mut groups = Vec::with_capacity(version_groups.len());
        let mut candidate_count = 0;
        for (key, group) in &version_groups {
            let Ok(input_version) = lenient_semver::parse(&key.version) else {
                continue;
            };
            let installed_vendor_build = self
                .recommend_patterns
                .iter()
                .any(|pattern| Self::matches_vendor_patch(pattern, &input_version, &key.version));
            let mut matching = Vec::new();
            for candidate in candidates
                .by_base
                .get(&key.base_purl_id)
                .into_iter()
                .flatten()
            {
                if !self.recommend_patterns.iter().any(|pattern| {
                    Self::matches_vendor_patch(pattern, &input_version, &candidate.version)
                }) {
                    continue;
                }
                // Reports expose upgrades only, excluding equal builds before budgets and counts.
                // Unrebuilt inputs still retain every matching fix; ordinary selection is unchanged.
                if installed_vendor_build
                    && !Self::compare_report_vendor_builds(
                        &self.recommend_patterns,
                        &input_version,
                        &candidate.version,
                        &key.version,
                    )
                    .is_gt()
                {
                    continue;
                }
                if candidate_count == self.report_candidate_limit {
                    return Err(Error::ReportCandidateLimit {
                        limit: self.report_candidate_limit,
                    });
                }
                candidate_count += 1;
                matching.push(candidate);
            }
            if !matching.is_empty() {
                groups.push((key, group, matching));
            }
        }

        let mut query_cache = ReportQueryCache::new(providers);
        let bases_by_id = base_purls
            .iter()
            .map(|base| (base.id, base))
            .collect::<HashMap<_, _>>();
        // A fixed boundary is useful only to installed versions in its own affected interval.
        // Match source rows in batches without resolving the installed package's verdict: an
        // independent authoritative assessment must not suppress another target's fixing source.
        let affected_sources = Self::fetch_report_affected_sources(
            groups
                .iter()
                .filter(|(_, _, matching)| {
                    matching.iter().any(|target| {
                        candidates
                            .vendor_fix_evidence_by_vp
                            .contains_key(&target.id)
                    })
                })
                .map(|(key, _, _)| {
                    (
                        key.base_purl_id,
                        key.version.as_str(),
                        Uuid::new_v5(&key.base_purl_id, key.version.as_bytes()),
                    )
                }),
            connection,
        )
        .await?;
        let correlation = CorrelationService::default();
        // Reports enumerate every matching target instead of selecting a single best build.
        // Prepare evidence once, then keep only effective Fixed/NotAffected targets per context.
        let queries = groups
            .iter()
            .flat_map(|(key, _, matching)| {
                let Some(base) = bases_by_id.get(&key.base_purl_id) else {
                    return Vec::new();
                };
                matching
                    .iter()
                    .map(|vp| candidates.candidate_query(base, vp))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let fixing_contexts = load_contexts(
            queries
                .iter()
                .flat_map(|(_, assertions)| assertions)
                .filter_map(|assertion| assertion.context_id)
                .collect::<HashSet<_>>(),
            connection,
        )
        .await?;
        let prepared = correlation
            .prepare_purl_candidates(&queries, connection)
            .await?;
        let mut fixing_targets: Vec<ReportFixingTarget> = Vec::new();

        for (key, group, matching) in groups {
            let Some(base) = bases_by_id.get(&key.base_purl_id) else {
                continue;
            };
            let targets = matching
                .into_iter()
                .map(|vp| (vp, candidates.candidate_query(base, vp).0))
                .collect::<Vec<_>>();
            let target_purls = targets
                .iter()
                .map(|(_, purl)| purl.clone())
                .collect::<Vec<_>>();
            let mut verdicts = CorrelationService::query_prepared_purl_candidates(
                &prepared,
                &target_purls,
                &ResolutionRequest {
                    include_explanation: true,
                    component_provider: group.component_provider.clone(),
                    ..Default::default()
                },
                Some(&group.product_context),
                &mut query_cache,
                connection,
            )
            .await?
            .into_iter()
            .map(|(purl, result)| (purl.version_uuid(), result))
            .collect::<HashMap<_, _>>();

            let upstream_purl = Purl {
                ty: group.purl_type.clone(),
                namespace: group.namespace.clone(),
                name: group.name.clone(),
                version: Some(key.version.clone()),
                qualifiers: Default::default(),
            }
            .to_string();

            let input_id = Uuid::new_v5(&key.base_purl_id, key.version.as_bytes());
            for (target, purl) in targets {
                let Some(result) = verdicts.remove(&target.id) else {
                    continue;
                };
                let verdicts = Self::report_fixing_verdicts(
                    candidates
                        .vendor_fix_evidence_by_vp
                        .get(&target.id)
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                    affected_sources.get(&input_id),
                    &group.product_context,
                    &fixing_contexts,
                    result.verdicts,
                );
                if verdicts.is_empty() {
                    continue;
                }
                fixing_targets.push(ReportFixingTarget {
                    upstream_purl: upstream_purl.clone(),
                    recommended_purl: purl.to_string(),
                    verdicts,
                    found_in: group.sbom_ids.clone(),
                });
            }
        }

        if fixing_targets.is_empty() {
            let sboms = sbom_ids
                .iter()
                .map(|id| RecommendReportSbom {
                    id: *id,
                    name: sbom_name_map.get(id).cloned().unwrap_or_default(),
                    addressable_packages: 0,
                    vulnerability_count: 0,
                })
                .collect();
            return Ok(RecommendReportResponse {
                sboms,
                ..Default::default()
            });
        }

        // Per-SBOM accumulators for the sboms list.
        let mut sbom_addressable: HashMap<Uuid, HashSet<String>> = HashMap::new();
        let mut sbom_vulns: HashMap<Uuid, HashSet<String>> = HashMap::new();
        let mut package_rows = HashMap::<ReportPackageKey, ReportPackageAccumulator>::new();
        for target in &fixing_targets {
            // Reuse the resolved result from this exact provider/product context; never
            // re-extract the target or turn raw fixing metadata into addressability.
            let mut resolved_groups =
                HashMap::<(ReportVerdictStatus, Option<String>), BTreeSet<String>>::new();
            for verdict in &target.verdicts {
                let status = match verdict.status {
                    VerdictStatus::Fixed => ReportVerdictStatus::Fixed,
                    VerdictStatus::NotAffected => ReportVerdictStatus::NotAffected,
                    _ => continue,
                };
                let advisory_id = verdict.winning_advisory_id.and_then(|winning_id| {
                    verdict
                        .matches
                        .iter()
                        .find(|matched| matched.advisory_id == winning_id)
                        .map(|matched| matched.advisory_identifier.clone())
                });
                resolved_groups
                    .entry((status, advisory_id))
                    .or_default()
                    .insert(verdict.vulnerability_id.clone());
            }

            if resolved_groups.is_empty() {
                continue;
            }

            for sbom_id in &target.found_in {
                sbom_addressable
                    .entry(*sbom_id)
                    .or_default()
                    .insert(target.upstream_purl.clone());
                for vulnerabilities in resolved_groups.values() {
                    for vuln in vulnerabilities {
                        sbom_vulns.entry(*sbom_id).or_default().insert(vuln.clone());
                    }
                }
            }

            for ((status, advisory_id), vulnerabilities) in resolved_groups {
                let key = ReportPackageKey {
                    purl: target.upstream_purl.clone(),
                    recommended_purl: target.recommended_purl.clone(),
                    status,
                    advisory_id,
                    found_in: target.found_in.clone(),
                };
                let package = package_rows.entry(key).or_default();
                package.vulnerabilities.extend(vulnerabilities);
            }
        }

        let mut package_rows = package_rows.into_iter().collect::<Vec<_>>();
        package_rows.sort_by(|(a, _), (b, _)| {
            (
                &a.purl,
                &a.advisory_id,
                &a.recommended_purl,
                &a.found_in,
                a.status,
            )
                .cmp(&(
                    &b.purl,
                    &b.advisory_id,
                    &b.recommended_purl,
                    &b.found_in,
                    b.status,
                ))
        });
        let packages: Vec<RecommendReportPackage> = package_rows
            .into_iter()
            .map(|(key, package)| RecommendReportPackage {
                purl: key.purl,
                recommended_purl: key.recommended_purl,
                advisory_id: key.advisory_id,
                vulnerabilities: package.vulnerabilities.into_iter().collect(),
                found_in: key.found_in,
            })
            .collect();

        let sboms: Vec<RecommendReportSbom> = sbom_ids
            .iter()
            .map(|id| RecommendReportSbom {
                id: *id,
                name: sbom_name_map.get(id).cloned().unwrap_or_default(),
                addressable_packages: sbom_addressable.get(id).map(|s| s.len()).unwrap_or(0),
                vulnerability_count: sbom_vulns.get(id).map(|s| s.len()).unwrap_or(0),
            })
            .collect();

        let sboms_with_recommendations =
            sboms.iter().filter(|s| s.addressable_packages > 0).count();
        let addressable_packages = packages
            .iter()
            .map(|package| package.purl.as_str())
            .collect::<HashSet<_>>()
            .len();

        Ok(RecommendReportResponse {
            impact_summary: RecommendReportImpactSummary {
                sboms_with_recommendations,
                addressable_packages,
            },
            sboms,
            packages,
        })
    }

    /// Fetches the root-node name for each of the given SBOM IDs.
    async fn fetch_sbom_names<C: ConnectionTrait>(
        sbom_ids: &[Uuid],
        connection: &C,
    ) -> Result<HashMap<Uuid, String>, Error> {
        let rows = sbom::Entity::find()
            .select_only()
            .column_as(sbom::Column::SbomId, "sbom_id")
            .column_as(sbom_node::Column::Name, "name")
            .join(JoinType::InnerJoin, sbom::Relation::SbomNode.def())
            .filter(sbom::Column::SbomId.is_in(sbom_ids.iter().copied()))
            .into_model::<SbomNameRow>()
            .all(connection)
            .await?;

        Ok(rows.into_iter().map(|r| (r.sbom_id, r.name)).collect())
    }

    /// Fetches all (sbom_id, base_purl, version) associations for the given SBOM IDs.
    async fn fetch_sbom_purl_rows<C: ConnectionTrait>(
        sbom_ids: &[Uuid],
        connection: &C,
    ) -> Result<Vec<SbomPurlRow>, Error> {
        Ok(sbom_node_purl_ref::Entity::find()
            .select_only()
            .column_as(sbom_node_purl_ref::Column::SbomId, "sbom_id")
            .column_as(sbom_node_purl_ref::Column::NodeId, "node_id")
            .column_as(versioned_purl::Column::BasePurlId, "base_purl_id")
            .column_as(versioned_purl::Column::Version, "version")
            .column_as(base_purl::Column::Type, "purl_type")
            .column_as(base_purl::Column::Namespace, "purl_namespace")
            .column_as(base_purl::Column::Name, "purl_name")
            .join(
                JoinType::InnerJoin,
                sbom_node_purl_ref::Relation::Purl.def(),
            )
            .join(
                JoinType::InnerJoin,
                qualified_purl::Relation::VersionedPurl.def(),
            )
            .join(
                JoinType::InnerJoin,
                versioned_purl::Relation::BasePurl.def(),
            )
            .filter(sbom_node_purl_ref::Column::SbomId.is_in(sbom_ids.iter().copied()))
            .distinct()
            .into_model::<SbomPurlRow>()
            .all(connection)
            .await?)
    }

    /// Reuses correlation's node, ancestor, describing, ancestor-SBOM and RPM product contexts.
    async fn fetch_component_product_contexts<C: ConnectionTrait>(
        nodes: impl IntoIterator<Item = NodeRef>,
        connection: &C,
    ) -> Result<HashMap<(Uuid, String), Vec<NodeCpe>>, Error> {
        Ok(load_node_cpes(nodes, connection)
            .await?
            .into_iter()
            .map(|(node, cpes)| ((node.sbom_id, node.node_id), cpes))
            .collect())
    }

    /// Matches installed versions to current, non-default affected source statements in batches.
    /// Effective ranges retain their original `stated_id`, including exact-version fallbacks.
    /// Raw and leading-`v`-normalized versions share applicability, but retain their input IDs.
    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn fetch_report_affected_sources<'a, C: ConnectionTrait>(
        inputs: impl IntoIterator<Item = (Uuid, &'a str, Uuid)>,
        connection: &C,
    ) -> Result<HashMap<Uuid, HashSet<Uuid>>, Error> {
        let mut input_ids = HashMap::<Uuid, HashSet<Uuid>>::new();
        let mut versions = Vec::new();
        for (base_id, version, input_id) in inputs {
            for version in once(version).chain(version.strip_prefix('v')) {
                let query_id = Uuid::new_v5(&base_id, version.as_bytes());
                input_ids.entry(query_id).or_default().insert(input_id);
                versions.push((base_id, version, query_id));
            }
        }
        let mut sources = HashMap::<Uuid, HashSet<Uuid>>::new();
        for query in Self::recommendation_status_queries(versions) {
            let statuses = query
                .join(InnerJoin, purl_status::Relation::Status.def())
                .join(InnerJoin, purl_status::Relation::Advisory.def())
                .filter(purl_status::Column::IsDefault.eq(false))
                .filter(status::Column::Slug.eq("affected"))
                .filter(advisory::Column::Deprecated.eq(false))
                .into_model::<EffectivePurlStatus>()
                .all(connection)
                .instrument(info_span!("querying report affected sources"))
                .await?;
            for status in statuses {
                for input_id in input_ids
                    .get(&status.winner_versioned_purl_id)
                    .into_iter()
                    .flatten()
                {
                    sources
                        .entry(*input_id)
                        .or_default()
                        .insert(status.stated_id);
                }
            }
        }
        Ok(sources)
    }

    /// Retains positive target verdicts only when their winning evidence is applicable.
    /// VendorFix votes must reference an affected source of this installed version, not merely
    /// the same vulnerability in another advisory or target. Direct assessments remain independent.
    fn report_fixing_verdicts(
        fixing_evidence: &[Assertion],
        affected_sources: Option<&HashSet<Uuid>>,
        product_context: &[NodeCpe],
        fixing_contexts: &HashMap<Uuid, AssertionContext>,
        mut verdicts: Vec<QueryVerdict>,
    ) -> Vec<QueryVerdict> {
        let applicable = fixing_evidence
            .iter()
            .filter(|assertion| {
                assertion
                    .source_assertions
                    .iter()
                    .any(|source| match source {
                        SourceAssertionRef::Purl(id) => {
                            affected_sources.is_some_and(|sources| sources.contains(id))
                        }
                        _ => false,
                    })
            })
            .filter_map(|assertion| {
                // Reuse correlation's scope and confidence rules so a relevant source dropped in
                // this product cannot lend relevance to an otherwise identical in-scope source.
                let scoped = scope(
                    assertion.context_id.and_then(|id| fixing_contexts.get(&id)),
                    product_context,
                    &[],
                    assertion.requires_context,
                );
                if scoped == Scope::Dropped {
                    return None;
                }
                let mut assertion = assertion.clone();
                if let Some(factor) = scoped.factor() {
                    assertion.apply(factor);
                }
                Some(assertion)
            })
            .collect::<Vec<_>>();
        verdicts.retain_mut(|verdict| {
            let status = match verdict.status {
                VerdictStatus::Fixed => AssertionStatus::Fixed,
                VerdictStatus::NotAffected => AssertionStatus::NotAffected,
                _ => return false,
            };
            let Some(winning_evidence) = verdict
                .resolution
                .explanation
                .take()
                .and_then(|explanation| explanation.winning_evidence)
            else {
                return false;
            };
            verdict.matches.retain(|matched| {
                matched.extractor != VENDOR_FIX_EXTRACTOR
                    || applicable.iter().any(|assertion| {
                        assertion.advisory_id == matched.advisory_id
                            && assertion.vulnerability_id == verdict.vulnerability_id
                            && matched.status == assertion.status.into()
                            && assertion.matched_value == matched.value
                            && assertion.confidence == matched.confidence
                    })
            });
            // Never promote a losing positive assessment after removing an irrelevant vote.
            // The existing resolver's provider/context decision still controls addressability.
            verdict.matches.iter().any(|matched| {
                Some(matched.advisory_id) == verdict.winning_advisory_id
                    && matched.status == status.into()
                    && matched.confidence == verdict.resolution.confidence
                    // Advisory/status/confidence alone can confuse a losing statement provider
                    // with an authoritative removed winner; retain the resolver's exact identity.
                    && query_match_evidence_ref(matched) == winning_evidence
            })
        });
        verdicts
    }
}

#[cfg(test)]
mod test;
