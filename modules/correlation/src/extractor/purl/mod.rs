//! Correlation by PURL: `sbom_node_purl_ref` ↔ `purl_status`.
//!
//! Unlike digest/product_identifier which use exact value matching, PURL
//! matching evaluates advisory ranges with version keys. Claims that cannot be
//! evaluated can suppress an unsafe default for the same advisory and package.
//!
//! Matches are additionally scoped by the [`ecosystem`] of the package: the qualifiers of the
//! advisory's PURL (e.g. the architecture of an RPM), and the stream of the release.
//!
//! RPMs are scoped by the stream of the release (e.g. `el8_6` of `1.1.1k-9.el8_6`): the stream of
//! the SBOM version must equal the stream of the matched range, or share its major (e.g. `el8`)
//! with a lower confidence. Ranges of other streams (e.g. `el9_0` for an `el8` package) are
//! dropped. Such matches are reported as `purl_stream` evidence.
//!
//! SUSE packages (`pkg:rpm/suse/…`) carry no dist tag, but a codestream at the start of the release
//! (e.g. `150600` of `3.1.4-150600.5.39.1` for SLE 15 SP6). They only match ranges of the same
//! codestream (or both have none), see [`ecosystem::rpm::suse_stream_match`].
//!
//! All other matches (not RPM, or without a stream on either side) are reported as `purl`
//! evidence.
//!
//! A default status (CVE `defaultStatus`, stored as an unbounded range) is the status of all
//! versions no other statement of the advisory lists for the package. It is only used for a node
//! if no listed statement of the same advisory, vulnerability, and package matches it, and
//! reported as `purl_default` evidence.
//!
//! Besides the stated ranges, [`rule`]s derive implied ranges from what advisories state (e.g.
//! Red Hat's "fixed in X" implies "affected before X"), or evaluate stated ranges differently (e.g.
//! a CSAF vls range, which states no versioning scheme, with the scheme of the PURL type). Those
//! are matched the same way, but reported as evidence of the rule's own type. A rule may depend on
//! a correlation option of the advisory's publisher (e.g. versionless PURLs meaning all versions),
//! which its evidence then records (`enabled_by`).

pub mod ecosystem;
pub mod ordered;
pub mod rule;

#[cfg(test)]
mod bench;
#[cfg(test)]
mod bulk;
#[cfg(test)]
pub(crate) mod test;

use self::{
    ecosystem::{Ecosystem, StreamMatch},
    rule::{RangeRule, rules},
};
use super::{
    Assertion, CollectMatches, ComponentMatch, Extractor, MatchPart, MatchSink, NodeIdentifier,
    NodeMatch, NodeRef,
};
use crate::{
    compute::on_worker,
    error::Error,
    model::{
        AssertionOrigin, ConfidenceFactor, ConfidenceReason, EnabledBy, IdentifierKind,
        IdentifierRef, MatchedRange, MatchedValue, combine,
    },
};
use futures_util::TryStreamExt;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait, FromQueryResult,
    JoinType, QueryFilter, QuerySelect, Statement,
    sea_query::{
        Alias, CommonTableExpression, Expr, ExprTrait, Func, Order, PgFunc, PostgresQueryBuilder,
        Query, SelectStatement, SimpleExpr, UnionType, WithClause, WithQuery,
    },
};
use serde::Serialize;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    iter,
    mem::{replace, take},
    sync::Arc,
};
use tracing::{Instrument, Span, field, info_span, instrument};
use trustify_common::{db::sql, purl::Purl};
use trustify_entity::{
    advisory, base_purl, correlation_evidence::AssertionStatus, correlation_node_class,
    purl_status, qualified_purl, query::ForNodes, sbom_node_purl_ref, status, version_range,
    version_scheme::VersionScheme, versioned_purl,
};
use uuid::Uuid;

/// Extracts correlation evidence by matching SBOM PURLs against advisory
/// `purl_status` entries via base-package identity and version-range matching.
pub struct PurlExtractor;

/// ID of the extractor, and type of the evidence matched by version range only.
const PLAIN: &str = "purl";
/// Type of the evidence matched by version range and RPM stream.
const STREAM: &str = "purl_stream";
/// Type of the evidence of a default status.
const DEFAULT: &str = "purl_default";
// An internal row used by the comparator-free path to suppress an unsafe default.
const UNEVALUABLE: &str = "__unevaluable";

/// Confidence of a default status: it covers all versions not listed, which is less specific than a
/// listed version or range.
pub(crate) const DEFAULT_CONFIDENCE: f64 = 0.9;

const CONFIDENCE: f64 = 1.0;

fn map_status(slug: &str) -> Option<AssertionStatus> {
    match slug {
        "affected" => Some(AssertionStatus::Affected),
        "fixed" => Some(AssertionStatus::Fixed),
        "not_affected" => Some(AssertionStatus::NotAffected),
        "under_investigation" => Some(AssertionStatus::UnderInvestigation),
        "recommended" => Some(AssertionStatus::Recommended),
        _ => None,
    }
}

/// A rule can match a one-sided range with an indexed comparison against its source bound.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Boundary {
    From,
    Before,
    Through,
}

impl Boundary {
    fn lookup(self) -> &'static str {
        match self {
            Self::From => "purl_ordered_range.boundary_key <= input_order_keys.order_key",
            Self::Before => "purl_ordered_range.boundary_key > input_order_keys.order_key",
            Self::Through => "purl_ordered_range.boundary_key >= input_order_keys.order_key",
        }
    }
}

/// Candidate version ranges to match, as SQL over the stated `purl_status` rows (with their
/// joined `status`, `version_range`, `base_purl`, and the stated publisher namespace).
///
/// The stated candidates are the rows themselves. A [`RangeRule`] derives other candidates from
/// (some of) them.
///
/// The range (`scheme` and the bounds) must only depend on `version_range`, `base_purl`, and
/// constants. Matching can evaluate containment once per stated range and SBOM version,
/// shared by all rows (e.g. of different advisories) stating that range.
pub struct Candidates {
    pub(crate) boundary: Option<Boundary>,
    /// The stated rows to derive candidates from.
    pub condition: SimpleExpr,
    /// The status (slug) of the candidate.
    pub status: SimpleExpr,
    /// The version scheme (ID) to evaluate the candidate range with.
    pub scheme: SimpleExpr,
    /// Lower bound of the candidate range, `NULL` if unbounded.
    pub low_version: SimpleExpr,
    /// Whether the lower bound is inclusive.
    pub low_inclusive: SimpleExpr,
    /// Upper bound of the candidate range, `NULL` if unbounded.
    pub high_version: SimpleExpr,
    /// Whether the upper bound is inclusive.
    pub high_inclusive: SimpleExpr,
}

impl Candidates {
    /// The stated rows, as they are.
    fn stated() -> Self {
        Self {
            boundary: None,
            condition: Expr::value(true),
            status: Expr::col((status::Entity, status::Column::Slug)),
            scheme: stated_scheme(),
            low_version: range_col(version_range::Column::LowVersion),
            low_inclusive: range_col(version_range::Column::LowInclusive),
            high_version: range_col(version_range::Column::HighVersion),
            high_inclusive: range_col(version_range::Column::HighInclusive),
        }
    }

    /// The candidate status and range, if the stated row is a candidate: one branch of the
    /// lateral union over all sources.
    fn branch(&self, source: i32) -> SelectStatement {
        Query::select()
            .expr_as(
                Expr::cust_with_expr("$1::integer", Expr::val(source)),
                Alias::new("source"),
            )
            .expr_as(self.status.clone(), Alias::new("slug"))
            .expr_as(self.scheme.clone(), Alias::new("range_scheme"))
            .expr_as(self.low_version.clone(), Alias::new("range_low_version"))
            .expr_as(
                self.low_inclusive.clone(),
                Alias::new("range_low_inclusive"),
            )
            .expr_as(self.high_version.clone(), Alias::new("range_high_version"))
            .expr_as(
                self.high_inclusive.clone(),
                Alias::new("range_high_inclusive"),
            )
            .and_where(self.condition.clone())
            .to_owned()
    }
}

/// `version_matches()` of a version and a range (ID, scheme, low, low inclusive, high, high
/// inclusive).
#[cfg(test)]
fn version_matches(version: SimpleExpr, range: [SimpleExpr; 6]) -> SimpleExpr {
    use trustify_common::db::VersionMatches;
    let range = Expr::cust_with_exprs("ROW($1, $2, $3, $4, $5, $6)::version_range", range);
    SimpleExpr::FunctionCall(Func::cust(VersionMatches).arg(version).arg(range))
}

/// The version scheme of the stated `version_range`.
pub fn stated_scheme() -> SimpleExpr {
    range_col(version_range::Column::VersionSchemeId)
}

/// A column of the stated `version_range`.
fn range_col(column: version_range::Column) -> SimpleExpr {
    Expr::col((version_range::Entity, column))
}

/// Where candidates come from: stated (`None`), or a rule.
type Source<'a> = Option<&'a dyn RangeRule>;

/// The stated candidates, followed by the ones of all rules.
fn sources(rules: &[Box<dyn RangeRule>]) -> impl Iterator<Item = (Source<'_>, Candidates)> {
    iter::once((None, Candidates::stated())).chain(
        rules
            .iter()
            .map(|rule| (Some(rule.as_ref()), rule.candidates())),
    )
}

/// What a stated `purl_status` row says, independent of the version it matched.
///
/// Loaded and prepared once per row, as one row matches many versions and nodes (e.g. one kernel
/// advisory row matches the kernel nodes of every SBOM).
struct Stated {
    source_id: Uuid,
    advisory_id: Uuid,
    vulnerability_id: String,
    /// The base and original advisory PURL, shared by rows stating the same pair.
    package: Arc<Package>,
    /// The stated provider, serialized, distinguishing statements of different providers.
    provider_key: String,
    provider: Option<crate::model::ProviderIdentity>,
    /// The namespace of the advisory's publisher, shared by all rows of the advisory.
    publisher_namespace: Option<Arc<str>>,
    assertion_context_id: Option<Uuid>,
    is_default: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, FromQueryResult)]
struct PackageKey {
    base_purl_id: Uuid,
    qualified_purl_id: Option<Uuid>,
}

#[derive(FromQueryResult)]
struct PackageRow {
    #[sea_orm(nested)]
    key: PackageKey,
    ty: String,
    namespace: Option<String>,
    name: String,
    source_purl: Option<qualified_purl::CanonicalPurl>,
}

struct Package {
    base: Purl,
    ecosystem: Ecosystem,
    /// The original advisory PURL, or the legacy base identity.
    identifier: String,
    /// `None` means no advisory PURL was stored.
    qualifiers: Option<BTreeMap<String, String>>,
}

impl From<PackageRow> for Package {
    fn from(row: PackageRow) -> Self {
        let base = Purl {
            ty: row.ty,
            namespace: row.namespace,
            name: row.name,
            version: None,
            qualifiers: Default::default(),
        };
        let source = row.source_purl.map(Purl::from);
        Self {
            ecosystem: Ecosystem::of(&base.ty, base.namespace.as_deref()),
            identifier: source.as_ref().unwrap_or(&base).to_string(),
            qualifiers: source.map(|purl| purl.qualifiers),
            base,
        }
    }
}

/// The columns of [`Stated`], as loaded.
#[derive(FromQueryResult)]
struct StatedModel {
    source_id: Uuid,
    advisory_id: Uuid,
    vulnerability_id: String,
    #[sea_orm(nested)]
    package: PackageKey,
    source_provider: Option<serde_json::Value>,
    assertion_context_id: Option<Uuid>,
    is_default: bool,
}

impl Stated {
    fn new(
        model: StatedModel,
        package: Arc<Package>,
        publisher_namespace: Option<Arc<str>>,
    ) -> Self {
        let provider_key = model
            .source_provider
            .as_ref()
            .map(serde_json::Value::to_string)
            .unwrap_or_default();
        let provider = model.source_provider.map(|provider| {
            serde_json::from_value(provider).unwrap_or(crate::model::ProviderIdentity {
                unavailable: true,
                ..Default::default()
            })
        });
        Self {
            source_id: model.source_id,
            advisory_id: model.advisory_id,
            vulnerability_id: model.vulnerability_id,
            package,
            provider_key,
            provider,
            publisher_namespace,
            assertion_context_id: model.assertion_context_id,
            is_default: model.is_default,
        }
    }
}

/// The stated rows, by ID.
type StatedRows = HashMap<Uuid, Arc<Stated>>;

/// Stated rows of one package and range matching a version: their source's candidate status and
/// range, and the version.
#[derive(FromQueryResult)]
struct MatchRow {
    /// Index of the candidate source, see [`sources`].
    source: i32,
    /// The stated rows, which share everything else.
    status_ids: Vec<Uuid>,
    slug: String,
    unevaluable: bool,
    range_id: Uuid,
    range_scheme: VersionScheme,
    range_low_version: Option<String>,
    range_low_inclusive: Option<bool>,
    range_high_version: Option<String>,
    range_high_inclusive: Option<bool>,
    sbom_version: String,
}

impl MatchRow {
    /// One row per stated row, with the SBOM qualifiers. Stated rows which are gone are skipped.
    ///
    /// Empty if [`group`] can't use the rows for any target ([`PurlStatusRow::is_relevant`]).
    /// That only depends on what the stated rows share (the package, the range and the
    /// version), so it is decided once.
    fn into_rows(
        mut self,
        source: Source<'_>,
        stated: &StatedRows,
        sbom_qualifiers: Arc<qualified_purl::Qualifiers>,
    ) -> Vec<PurlStatusRow> {
        if self.unevaluable {
            let inferred = source
                .is_some_and(|rule| matches!(rule.id(), "purl_vls_range" | "purl_custom_range"));
            match inferred
                .then(|| ordered::inferred_contains(&self))
                .flatten()
            {
                Some(false) => return Vec::new(),
                Some(true) => {}
                None => self.slug = UNEVALUABLE.into(),
            }
        }
        let matched = Arc::new(self);
        let rows = matched
            .status_ids
            .iter()
            .filter_map(|id| stated.get(id))
            .map(|stated| PurlStatusRow {
                stated: stated.clone(),
                matched: matched.clone(),
                sbom_qualifiers: sbom_qualifiers.clone(),
            })
            .collect::<Vec<_>>();
        if rows.first().is_some_and(PurlStatusRow::is_relevant) {
            rows
        } else {
            Vec::new()
        }
    }
}

/// The advisory side of a matched `purl_status`, plus the SBOM version it matched.
#[derive(Clone)]
struct PurlStatusRow {
    stated: Arc<Stated>,
    matched: Arc<MatchRow>,
    /// Shared by the rows of a target, instead of a copy each.
    sbom_qualifiers: Arc<qualified_purl::Qualifiers>,
}

impl PurlStatusRow {
    /// If [`group`] can use the row for any target: it is of the target's stream (or unscoped),
    /// and of a known status. Rows failing this are dropped before they are copied or grouped.
    fn is_relevant(&self) -> bool {
        self.stream_match().is_some()
            && (map_status(&self.matched.slug).is_some() || self.matched.slug == UNEVALUABLE)
    }

    /// If the qualifiers of the SBOM package are compatible with the ones of the advisory PURL.
    fn qualifiers_match(&self) -> bool {
        let package = &self.stated.package;
        package.qualifiers.as_ref().is_none_or(|qualifiers| {
            package
                .ecosystem
                .qualifiers_match(&self.sbom_qualifiers.0, qualifiers)
        })
    }

    /// The package a listed status shadows the default of.
    fn package(&self) -> (Uuid, &str, &str, Option<&str>, &str) {
        let stated = &self.stated;
        let base = &stated.package.base;
        (
            stated.advisory_id,
            stated.vulnerability_id.as_str(),
            base.ty.as_str(),
            base.namespace.as_deref(),
            base.name.as_str(),
        )
    }

    /// Relation of the streams of the SBOM version and the range.
    fn stream_match(&self) -> Option<StreamMatch> {
        self.stated.package.ecosystem.stream_match(
            &self.matched.sbom_version,
            self.matched.range_low_version.as_deref(),
            self.matched.range_high_version.as_deref(),
        )
    }

    /// The matched version range.
    fn range(&self) -> MatchedRange {
        let matched = &self.matched;
        version_range::Model {
            id: matched.range_id,
            version_scheme_id: matched.range_scheme,
            low_version: matched.range_low_version.clone(),
            low_inclusive: matched.range_low_inclusive,
            high_version: matched.range_high_version.clone(),
            high_inclusive: matched.range_high_inclusive,
        }
        .into()
    }
}

#[derive(FromQueryResult)]
struct PurlStatusMatch {
    versioned_purl_id: Uuid,
    #[sea_orm(nested)]
    matched: MatchRow,
}

#[derive(FromQueryResult)]
struct AdvisoryPurlMatch {
    sbom_id: Uuid,
    node_id: String,
    sbom_qualifiers: qualified_purl::Qualifiers,
    #[sea_orm(nested)]
    matched: MatchRow,
}

/// Group the matching `purl_status` rows by target and assertion, merging their version ranges.
///
/// Several ranges (e.g. of different product streams) of the same vulnerability may match. They
/// result in the same evidence row, which therefore lists all of them, in a stable order.
///
/// Rows of a different RPM stream are dropped. Rows of another minor of the same major are only
/// used as a fallback: if the advisory states nothing about the vulnerability in the target's own
/// stream. The others are grouped by their evidence type too: the rule's for derived rows,
/// otherwise [`StreamMatch::extractor`]. The confidence of a group is the best of its ranges. This
/// is evaluated here, on the rows already matched by version, as it also determines the
/// type and confidence.
fn group<'a, K: Ord + Clone>(
    rows: impl IntoIterator<Item = (K, Source<'a>, PurlStatusRow)>,
) -> impl Iterator<Item = (K, Assertion)> {
    /// The merged rows of one assertion.
    struct Group {
        status: AssertionStatus,
        source_provider: Option<crate::model::ProviderIdentity>,
        origin: AssertionOrigin,
        confidence: f64,
        factors: Vec<ConfidenceFactor>,
        ranges: BTreeSet<MatchedRange>,
        enabled_by: Option<EnabledBy>,
        requires_context: bool,
        source_assertions: BTreeSet<super::SourceAssertionRef>,
    }

    let mut groups = BTreeMap::<
        (
            K,
            &'static str,
            Uuid,
            String,
            String,
            String,
            Option<Uuid>,
            String,
        ),
        Group,
    >::new();
    let rows = rows
        .into_iter()
        .filter_map(|(target, source, row)| {
            if !row.qualifiers_match() {
                return None;
            }
            let status = map_status(&row.matched.slug);
            if status.is_none() && row.matched.slug != UNEVALUABLE {
                return None;
            }
            let stream = row.stream_match()?;
            Some((target, source, row, status, stream))
        })
        .collect::<Vec<_>>();
    // the vulnerabilities an advisory states something about in a target's own stream
    let own_stream = rows
        .iter()
        .filter(|(.., status, stream)| {
            status.is_some() && matches!(stream, StreamMatch::Exact | StreamMatch::Major)
        })
        .map(|(target, _, row, ..)| {
            (
                target.clone(),
                row.stated.advisory_id,
                row.stated.vulnerability_id.clone(),
                row.stated.provider_key.clone(),
            )
        })
        .collect::<BTreeSet<_>>();

    // the packages of a target with a listed status, shadowing their defaults
    let mut listed = BTreeSet::new();
    let mut unevaluable = BTreeSet::new();
    for (target, source, row, status, _) in &rows {
        if row.stated.is_default
            || source.is_some_and(|rule| rule.origin() != AssertionOrigin::Stated)
        {
            continue;
        }
        let key = (
            target.clone(),
            row.package(),
            row.stated.provider_key.clone(),
        );
        if status.is_some() {
            listed.insert(key);
        } else {
            unevaluable.insert(key);
        }
    }

    let shadowed = rows
        .iter()
        .map(|(target, _, row, status, _)| {
            if !row.stated.is_default {
                return false;
            }
            let key = (
                target.clone(),
                row.package(),
                row.stated.provider_key.clone(),
            );
            listed.contains(&key)
                || (*status == Some(AssertionStatus::NotAffected) && unevaluable.contains(&key))
        })
        .collect::<Vec<_>>();

    for ((target, source, row, status, stream), shadowed) in rows.into_iter().zip(shadowed) {
        let Some(status) = status.filter(|_| !shadowed) else {
            continue;
        };
        if stream == StreamMatch::Minor
            && own_stream.contains(&(
                target.clone(),
                row.stated.advisory_id,
                row.stated.vulnerability_id.clone(),
                row.stated.provider_key.clone(),
            ))
        {
            continue;
        }
        let (extractor, factors) = match source {
            None if row.stated.is_default => (
                DEFAULT,
                vec![
                    stream.factor(),
                    ConfidenceFactor::new(ConfidenceReason::DefaultStatus, DEFAULT_CONFIDENCE),
                ],
            ),
            None => (stream.extractor(), vec![stream.factor()]),
            Some(rule) => (
                rule.id(),
                vec![
                    stream.factor(),
                    ConfidenceFactor::new(
                        ConfidenceReason::Rule {
                            rule: rule.id().to_string(),
                        },
                        rule.confidence(),
                    ),
                ],
            ),
        };
        // rounded, so that e.g. 0.8 × 0.9 is stored as 0.72
        let confidence = combine(&factors);
        let origin = match source {
            Some(rule) => rule.origin(),
            None if row.stated.is_default => AssertionOrigin::Default,
            None => AssertionOrigin::Stated,
        };
        let enabled_by =
            source.and_then(|rule| rule.enabled_by(row.stated.publisher_namespace.as_deref()));
        // an equal RPM stream puts the node into the statement's product already, another minor
        // only applies within the product
        let requires_context = match stream {
            StreamMatch::Exact => false,
            StreamMatch::Minor => true,
            StreamMatch::Major | StreamMatch::Unscoped => {
                source.is_some_and(|rule| rule.requires_context())
            }
        };
        // Without a context, any scoping drops it (see `context::scope`). That's most of the rows
        // of a package with many products (e.g. a kernel's minor stream fallbacks). It's only
        // dropped here, as it still shadows defaults and other streams.
        if requires_context && row.stated.assertion_context_id.is_none() {
            continue;
        }
        let stated = row.stated.clone();
        let slug = row.matched.slug.clone();
        let range = row.range();
        let entry = groups
            .entry((
                target,
                extractor,
                stated.advisory_id,
                stated.vulnerability_id.clone(),
                slug,
                stated.package.identifier.clone(),
                stated.assertion_context_id,
                stated.provider_key.clone(),
            ))
            .or_insert_with(|| Group {
                status,
                source_provider: stated.provider.clone(),
                origin,
                confidence,
                factors: factors.clone(),
                ranges: BTreeSet::new(),
                enabled_by,
                requires_context,
                source_assertions: BTreeSet::new(),
            });
        // the best range of the group decides its confidence, the own stream on a tie
        if confidence > entry.confidence
            || (confidence == entry.confidence && stream == StreamMatch::Exact)
        {
            entry.confidence = confidence;
            entry.factors = factors;
        }
        // a row which applies by itself is enough, regardless of the order of the rows
        entry.requires_context &= requires_context;
        entry.ranges.insert(range);
        entry
            .source_assertions
            .insert(super::SourceAssertionRef::Purl(stated.source_id));
    }

    groups.into_iter().map(
        |(
            (target, extractor, advisory_id, vulnerability_id, _, identifier, context_id, _),
            group,
        )| {
            (
                target,
                Assertion {
                    extractor,
                    advisory_id,
                    vulnerability_id,
                    status: group.status,
                    confidence: group.confidence,
                    factors: group.factors,
                    matched_value: MatchedValue {
                        source_provider: group.source_provider,
                        origin: group.origin,
                        identifier,
                        ranges: group.ranges.into_iter().collect(),
                        enabled_by: group.enabled_by,
                    },
                    context_id,
                    requires_context: group.requires_context,
                    version_range_id: None,
                    source_assertions: group.source_assertions,
                },
            )
        },
    )
}

#[async_trait::async_trait]
impl Extractor for PurlExtractor {
    fn id(&self) -> &'static str {
        PLAIN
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
        // joined instead of `load_one`, which binds one parameter per ref and exceeds the
        // parameter limit for large SBOMs
        let purl_refs = sbom_node_purl_ref::Entity::find()
            .filter(sbom_node_purl_ref::Column::SbomId.eq(sbom_id))
            .for_nodes(nodes)
            .find_also_related(qualified_purl::Entity)
            .all(tx)
            .instrument(info_span!("loading purl refs"))
            .await?;

        Ok(purl_refs
            .into_iter()
            .filter_map(|(purl_ref, qp)| {
                Some(NodeIdentifier {
                    identifier: IdentifierRef {
                        kind: IdentifierKind::Purl,
                        value: Purl::from(qp?.purl).to_string(),
                    },
                    node: NodeRef {
                        sbom_id: purl_ref.sbom_id,
                        node_id: purl_ref.node_id,
                    },
                })
            })
            .collect())
    }

    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn match_identifiers(
        &self,
        components: &[Vec<IdentifierRef>],
        tx: &DatabaseTransaction,
    ) -> Result<Vec<ComponentMatch>, Error> {
        let mut matches = CollectMatches::default();
        match_batched(components, BATCH, Cursor::after_rules(), &mut matches, tx).await?;
        Ok(matches.0)
    }

    #[instrument(skip_all, err(level = tracing::Level::INFO))]
    async fn match_parts(
        &self,
        components: &[Vec<IdentifierRef>],
        sink: &mut (dyn MatchSink + Send),
        tx: &DatabaseTransaction,
    ) -> Result<(), Error> {
        match_batched(components, BATCH, Cursor::before_rules(), sink, tx).await
    }

    #[instrument(skip(self, tx), err(level = tracing::Level::INFO))]
    async fn match_advisory(
        &self,
        advisory_id: Uuid,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<NodeMatch>, Error> {
        let stated = load_stated(purl_status::Column::AdvisoryId.eq(advisory_id), tx).await?;
        if stated.is_empty() {
            return Ok(Vec::new());
        }

        let rules = rules(tx).await?;
        let sources = sources(&rules).collect::<Vec<_>>();
        load_advisory_purl_matches(advisory_id, &sources, &stated, tx).await
    }
}

/// The source of a row, by its index in the statement's sources.
fn source_of<'a>(sources: &[(Source<'a>, Candidates)], index: i32) -> Result<Source<'a>, Error> {
    usize::try_from(index)
        .ok()
        .and_then(|i| sources.get(i))
        .map(|(source, _)| *source)
        .ok_or(Error::CandidateSource(index))
}

/// Versioned PURLs matched per statement, bounding the rows loaded at once.
const BATCH: usize = 1000;

/// What [`group`] depends on of an SBOM PURL: its versioned PURL, and the qualifiers it reads.
type Key = (Uuid, BTreeMap<String, String>);

/// The components with the same keys, which match the same.
type Targets = BTreeMap<BTreeSet<Key>, Vec<usize>>;

/// Match components in batches of about `batch_size` versioned PURLs.
///
/// [`group`] relates all rows of a component, like the ones of a node in the advisory direction,
/// and only depends on its keys. So components with the same keys are grouped once, and batches
/// can be grouped independently, as long as all versions of a component share one. All versions
/// of a package share a batch too, as the statement scans the stated rows per package. The rows
/// [`group`] drops regardless of the component (another stream, or an unknown status) are dropped
/// right after loading, before they are copied for each key of their versioned PURL.
async fn match_batched(
    components: &[Vec<IdentifierRef>],
    batch_size: usize,
    cursor: Cursor,
    sink: &mut (dyn MatchSink + Send),
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    #[cfg(test)]
    let mut cursor = cursor;
    let mut targets = Targets::new();
    let mut batches = Batches::default();
    let mut inputs = HashMap::new();
    for (component, identifiers) in components.iter().enumerate() {
        let mut keys = BTreeSet::new();
        for identifier in identifiers {
            if identifier.kind != IdentifierKind::Purl {
                continue;
            }
            let Ok(purl) = identifier.value.parse::<Purl>() else {
                continue;
            };
            if purl.version.is_none() {
                continue;
            }
            let version = purl.version_uuid();
            inputs.entry(version).or_insert_with(|| {
                let raw = purl.effective_version();
                InputVersion {
                    id: version,
                    package: purl.package_uuid(),
                    keys: ordered::keys(&purl.ty, &raw),
                    version: raw,
                }
            });
            batches.add(version, purl.package_uuid());
            keys.insert((version, Ecosystem::matched_qualifiers(&purl.qualifiers)));
        }
        let mut versions = keys.iter().map(|(version, _)| *version);
        if let Some(first) = versions.next() {
            for version in versions {
                batches.join(first, version);
            }
            targets.entry(keys).or_default().push(component);
        }
    }

    if targets.is_empty() {
        return Ok(());
    }

    // the targets of each set of versions which must share a batch
    let mut sets = BTreeMap::<Uuid, (Vec<Uuid>, Vec<(&BTreeSet<Key>, &[usize])>)>::new();
    for version in batches.versions() {
        let root = batches.root(version);
        sets.entry(root).or_default().0.push(version);
    }
    for (keys, components) in &targets {
        if let Some((version, _)) = keys.first() {
            let root = batches.root(*version);
            sets.entry(root)
                .or_default()
                .1
                .push((keys, components.as_slice()));
        }
    }

    let rules = Arc::new(rules(tx).await?);
    let sources = sources(&rules).collect::<Vec<_>>();
    let mut versions = Vec::new();
    let mut batch = Vec::new();
    let mut sets = sets.into_values().peekable();
    while let Some((set_versions, set_targets)) = sets.next() {
        versions.extend(set_versions);
        batch.extend(set_targets);
        if versions.len() < batch_size && sets.peek().is_some() {
            continue;
        }
        match_batch(
            take(&mut versions)
                .into_iter()
                .filter_map(|id| inputs.remove(&id))
                .collect(),
            take(&mut batch),
            &rules,
            &sources,
            cursor,
            sink,
            tx,
        )
        .await?;
        #[cfg(test)]
        {
            cursor.explain_plan = false;
        }
    }
    Ok(())
}

/// The versions which must share a batch, as a disjoint set forest over versions and packages.
#[derive(Default)]
struct Batches {
    parents: HashMap<Uuid, Uuid>,
    versions: BTreeSet<Uuid>,
}

impl Batches {
    /// Add a version of a package.
    fn add(&mut self, version: Uuid, package: Uuid) {
        self.versions.insert(version);
        self.join(version, package);
    }

    /// The representative of the set of a version, adding it if it's new.
    fn root(&mut self, version: Uuid) -> Uuid {
        let mut root = *self.parents.entry(version).or_insert(version);
        while let Some(&parent) = self.parents.get(&root)
            && parent != root
        {
            root = parent;
        }
        // compress the path
        let mut current = version;
        while current != root {
            let next = self.parents.get(&current).copied().unwrap_or(root);
            self.parents.insert(current, root);
            current = next;
        }
        root
    }

    /// Put two versions (or a version and its package) into the same batch.
    fn join(&mut self, a: Uuid, b: Uuid) {
        let (a, b) = (self.root(a), self.root(b));
        match a.cmp(&b) {
            Ordering::Less => self.parents.insert(b, a),
            Ordering::Greater => self.parents.insert(a, b),
            Ordering::Equal => None,
        };
    }

    /// All versions added.
    fn versions(&self) -> Vec<Uuid> {
        self.versions.iter().copied().collect()
    }
}

/// Match rows read at once from the cursor of a batch, see [`match_batch`].
const FETCH: usize = 1000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Grouping {
    BeforeRules,
    AfterRules,
}

#[derive(Clone, Copy)]
struct Cursor {
    fetch: usize,
    grouping: Grouping,
    #[cfg(test)]
    benchmark: Option<bench::Mode>,
    #[cfg(test)]
    explain_plan: bool,
}

impl Cursor {
    fn before_rules() -> Self {
        Self {
            fetch: FETCH,
            #[cfg(test)]
            benchmark: None,
            #[cfg(test)]
            explain_plan: false,
            grouping: Grouping::BeforeRules,
        }
    }

    fn after_rules() -> Self {
        Self {
            fetch: FETCH,
            #[cfg(test)]
            benchmark: None,
            #[cfg(test)]
            explain_plan: false,
            grouping: Grouping::AfterRules,
        }
    }
}

/// The cursor over the match rows of a batch, see [`match_batch`].
const CURSOR: &str = "purl_status_matches";

/// Match one batch of versioned PURLs, and group the rows per set of keys, handing the matches of
/// each set to `sink` as one part.
///
/// The rows are read through a cursor, ordered by version, so that only the rows of the versions
/// a set of keys still needs are held, not the rows of the whole batch: the versions of a kernel
/// have millions. Unlike a stream, a cursor lets the sink write in between.
#[instrument(
    skip_all,
    fields(
        versions = versions.len(),
        targets = targets.len(),
        group_before_rules = cursor.grouping == Grouping::BeforeRules,
        rows = field::Empty,
        statuses = field::Empty,
        grouped = field::Empty,
        matches = field::Empty,
    ),
    err(level = tracing::Level::INFO)
)]
async fn match_batch(
    versions: Vec<InputVersion>,
    targets: Vec<(&BTreeSet<Key>, &[usize])>,
    rules: &Arc<Vec<Box<dyn RangeRule>>>,
    sources: &[(Source<'_>, Candidates)],
    cursor: Cursor,
    sink: &mut (dyn MatchSink + Send),
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    let scope = Scope::Versions(versions, cursor.grouping);
    #[cfg(not(test))]
    let query = purl_status_matches(&scope, sources, true);
    #[cfg(test)]
    let query = match cursor.benchmark {
        Some(bench::Mode::Indexed | bench::Mode::Complete) => bulk::matches(
            &scope,
            sources,
            bulk::Projection::Benchmark {
                complete: cursor.benchmark == Some(bench::Mode::Complete),
            },
        ),
        Some(bench::Mode::Normalized | bench::Mode::Strict) => bulk::matches(
            &scope,
            sources,
            bulk::Projection::Normalized {
                strict: cursor.benchmark == Some(bench::Mode::Strict),
            },
        ),
        Some(bench::Mode::Current) => purl_status_matches(&scope, sources, false),
        Some(bench::Mode::PackageFirst) | None => purl_status_matches(&scope, sources, true),
    };
    let Some(query) = query else {
        return Ok(());
    };
    let (query, values) = query.build(PostgresQueryBuilder);
    #[cfg(test)]
    if matches!(
        cursor.benchmark,
        None | Some(bench::Mode::Strict | bench::Mode::PackageFirst)
    ) {
        assert!(
            !query.contains("version_matches"),
            "strict benchmark SQL must not call version_matches",
        );
    }
    #[cfg(test)]
    if cursor.explain_plan
        && let Some(mode) = cursor.benchmark
    {
        bench::explain(mode, &query, &values, tx).await?;
    }
    // SAFETY: `query` is built by sea-query, with all values bound as parameters. A cursor can't
    // be declared with a parameterized name or query.
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!("DECLARE {CURSOR} NO SCROLL CURSOR FOR {query}"),
        values,
    ))
    .await?;
    let result = match_cursor(targets, rules, cursor.fetch, sink, tx).await;
    let closed = tx.execute_unprepared(&format!("CLOSE {CURSOR}")).await;
    // a failed statement aborts the transaction, failing the close too
    result?;
    closed?;
    Ok(())
}

/// Read the rows of [`CURSOR`], `fetch` at a time, and hand over the matches of each set of keys
/// once all of its versions are read.
///
/// The fetching and loading run here, the grouping on a worker thread (see [`on_worker`]).
async fn match_cursor(
    targets: Vec<(&BTreeSet<Key>, &[usize])>,
    rules: &Arc<Vec<Box<dyn RangeRule>>>,
    fetch: usize,
    sink: &mut (dyn MatchSink + Send),
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    // the sets waiting for their versions, by their last version
    let mut waiting = BTreeMap::<Uuid, Vec<(&BTreeSet<Key>, &[usize])>>::new();
    let mut held = Held::default();
    for target in targets {
        let Some((last, _)) = target.0.last() else {
            continue;
        };
        for (version, _) in target.0 {
            *held.users.entry(*version).or_default() += 1;
        }
        waiting.entry(*last).or_default().push(target);
    }

    let span = Span::current();
    let (mut rows, mut statuses, mut grouped, mut matches) = (0, 0, 0, 0);
    // the rows of a version which may continue on the next page
    let mut open = Vec::<PurlStatusMatch>::new();
    loop {
        let page = PurlStatusMatch::find_by_statement(Statement::from_string(
            DbBackend::Postgres,
            format!("FETCH {fetch} FROM {CURSOR}"),
        ))
        .all(tx)
        .instrument(info_span!("fetching purl status matches"))
        .await?;
        let end = page.len() < fetch;
        rows += page.len();
        open.extend(page);

        // the versions before the last one read are complete, and all of them at the end
        let complete = match open.last() {
            Some(last) if !end => {
                let last = last.versioned_purl_id;
                open.partition_point(|row| row.versioned_purl_id < last)
            }
            _ => open.len(),
        };
        let complete = open.drain(..complete).collect::<Vec<_>>();
        let ids = complete
            .iter()
            .flat_map(|row| row.matched.status_ids.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        statuses += ids.len();
        let stated = match ids.is_empty() {
            true => StatedRows::default(),
            false => {
                load_stated(
                    Expr::col((purl_status::Entity, purl_status::Column::Id)).eq(ids_param(&ids)),
                    tx,
                )
                .await?
            }
        };

        // the sets whose versions are all complete
        let ready = match open.first() {
            Some(first) => {
                let rest = waiting.split_off(&first.versioned_purl_id);
                replace(&mut waiting, rest)
            }
            None => take(&mut waiting),
        };
        let ready = ready
            .into_values()
            .flatten()
            .map(|(keys, components)| (keys.clone(), components.to_vec()))
            .collect::<Vec<_>>();

        let page_rules = rules.clone();
        held = on_worker(move || {
            let mut held = held;
            let sources = sources(&page_rules).collect::<Vec<_>>();
            held.expand(complete, &stated, &sources)?;
            Ok(held)
        })
        .await?;

        // one set at a time, handing over its part before grouping the next one, as the
        // assertions of a set can be many (e.g. a kernel package)
        for (keys, components) in ready {
            let set_rules = rules.clone();
            let (next, assertions, set_grouped) = on_worker(move || {
                let mut held = held;
                let sources = sources(&set_rules).collect::<Vec<_>>();
                let mut grouped = 0;
                let assertions = held.group(&keys, &sources, &mut grouped);
                held.release(&keys);
                Ok((held, assertions, grouped))
            })
            .await?;
            held = next;
            grouped += set_grouped;
            if assertions.is_empty() {
                continue;
            }
            matches += assertions.len() * components.len();
            // the components share the assertions, instead of a copy each
            sink.accept(MatchPart {
                components,
                assertions,
            })
            .await?;
        }

        if end {
            break;
        }
    }
    span.record("rows", rows);
    span.record("statuses", statuses);
    span.record("grouped", grouped);
    span.record("matches", matches);
    Ok(())
}

/// What [`match_cursor`] keeps between pages, moved to its worker and back.
#[derive(Default)]
struct Held {
    /// The stated rows of each complete versioned PURL, without the qualifiers of a component, with
    /// the index of their source.
    versions: HashMap<Uuid, Vec<(usize, PurlStatusRow)>>,
    /// The sets of keys still waiting for each version.
    users: HashMap<Uuid, usize>,
}

impl Held {
    /// Add the stated rows of complete match rows to the rows of their versions.
    fn expand(
        &mut self,
        rows: Vec<PurlStatusMatch>,
        stated: &StatedRows,
        sources: &[(Source<'_>, Candidates)],
    ) -> Result<(), Error> {
        let unqualified = Arc::new(qualified_purl::Qualifiers::default());
        for row in rows {
            let source = usize::try_from(row.matched.source)
                .ok()
                .filter(|source| *source < sources.len())
                .ok_or(Error::CandidateSource(row.matched.source))?;
            let entry = self.versions.entry(row.versioned_purl_id).or_default();
            for status in row
                .matched
                .into_rows(sources[source].0, stated, unqualified.clone())
            {
                entry.push((source, status));
            }
        }
        Ok(())
    }

    /// Group the rows of one set of keys into its assertions.
    ///
    /// `group` only relates the rows of one component, and only depends on its keys: group once
    /// per distinct set of keys, and one set at a time, as copying all rows for all components at
    /// once doesn't fit into memory (e.g. 15M rows for the kernel of a RHEL SBOM).
    fn group(
        &self,
        keys: &BTreeSet<Key>,
        sources: &[(Source<'_>, Candidates)],
        grouped: &mut usize,
    ) -> Vec<Assertion> {
        let rows =
            keys.iter().flat_map(|(version, qualifiers)| {
                let qualifiers = Arc::new(qualified_purl::Qualifiers(qualifiers.clone()));
                self.versions.get(version).into_iter().flatten().filter_map(
                    move |(source, status)| {
                        let (source, _) = sources.get(*source)?;
                        let status = PurlStatusRow {
                            sbom_qualifiers: qualifiers.clone(),
                            ..status.clone()
                        };
                        Some(((), *source, status))
                    },
                )
            });
        group(rows.inspect(|_| *grouped += 1))
            .map(|((), assertion)| assertion)
            .collect()
    }

    /// A set of keys is done: drop the rows of its versions which no other set needs.
    fn release(&mut self, keys: &BTreeSet<Key>) {
        for (version, _) in keys {
            if let Some(count) = self.users.get_mut(version) {
                *count -= 1;
                if *count == 0 {
                    self.users.remove(version);
                    self.versions.remove(version);
                }
            }
        }
    }
}

/// A requested version, including versions which have no persisted row.
struct InputVersion {
    id: Uuid,
    package: Uuid,
    version: String,
    keys: Vec<trustify_entity::version_key::OrderedVersionKey>,
}

/// What a PURL match statement matches the stated rows against.
enum Scope {
    /// The given versioned PURLs (SBOM direction).
    Versions(Vec<InputVersion>, Grouping),
    /// The versioned PURLs of all SBOM nodes, for the rows of one advisory (advisory direction).
    Advisory(Uuid, bool),
}

/// The statement of [`match_batch`] and [`load_advisory_purl_matches`], `None`
/// without sources.
///
/// 1. `candidate`: evaluate each rule on the stated inputs. During SBOM extraction many rows
///    share the same inputs, so group them first. Other queries group the resulting candidates.
/// 2. `versioned_purl`: the requested versions, or the SBOM-observed versions of the advisory's
///    candidate packages.
/// 3. `matched`: evaluate version keys once per group and
///    version, skipping ranges of another RPM stream.
/// 4. The rows of the matching groups, by primary key. For an advisory, joined with the SBOM
///    nodes of each matched version.
fn purl_status_matches(
    scope: &Scope,
    sources: &[(Source<'_>, Candidates)],
    use_shared_ranges: bool,
) -> Option<WithQuery> {
    let candidate = Alias::new("candidate");
    let input_keys = Alias::new("input_order_keys");
    let matched = Alias::new("matched");
    let source = Alias::new("candidate_source");
    let range = [
        "range_scheme",
        "range_low_version",
        "range_low_inclusive",
        "range_high_version",
        "range_high_inclusive",
    ];

    // A concrete point lookup can avoid expanding all ranges of a package. For batches, the
    // package join and direct comparisons share the same candidate groups across versions.
    let point = match scope {
        Scope::Versions(versions, _) if versions.len() == 1 => versions.first(),
        _ => None,
    };
    let use_exact = point.is_some();
    let indexed_schemes = point
        .into_iter()
        .flat_map(|version| &version.keys)
        .map(|key| key.scheme().to_string())
        .collect::<Vec<_>>();
    let point_domain = point
        .into_iter()
        .flat_map(|version| &version.keys)
        .find(|key| key.scheme() == VersionScheme::Maven)
        .map_or(0, |key| key.maven_domain() as i16);
    let use_index = !indexed_schemes.is_empty();
    let union = sources
        .iter()
        .zip(0..)
        .map(|((_, candidates), index)| {
            let mut branch = candidates.branch(index);
            if use_exact && index == 0 {
                branch.and_where(Expr::cust(
                    "NOT (stated.exact_indexed AND stated.scheme = 'generic')",
                ));
            }
            if use_index {
                let routed = if index == 0 {
                    Some("stated.indexed")
                } else if candidates.boundary.is_some() {
                    Some("stated.boundary_indexed")
                } else {
                    None
                };
                if let Some(routed) = routed {
                    branch.and_where(Expr::cust_with_exprs(
                        format!("NOT ({routed} AND stated.scheme = ANY($1::text[]) AND ($2))"),
                        [
                            Expr::val(indexed_schemes.clone()),
                            Expr::cust("stated.scheme <> 'maven'").or(
                                ordered::compatible_maven_domains(
                                    Expr::cust("stated.maven_domain"),
                                    Expr::val(point_domain),
                                ),
                            ),
                        ],
                    ));
                }
            }
            branch
        })
        .reduce(|mut union, branch| {
            union.union(UnionType::All, branch);
            union
        })?;

    let stated = Alias::new("stated");
    let group_first = matches!(scope, Scope::Versions(_, Grouping::BeforeRules));
    let package = purl_status::Column::BasePurlId;
    let range_id = purl_status::Column::VersionRangeId;
    let status_id = purl_status::Column::StatusId;
    let publisher = Expr::cust_with_expr(
        "rtrim($1, '/')",
        Expr::col((advisory::Entity, advisory::Column::PublisherNamespace)),
    );
    let projection = Alias::new("purl_ordered_range");
    let projection_columns = [
        "scheme",
        "lower_key",
        "upper_key",
        "maven_domain",
        "indexed",
        "boundary_indexed",
        "exact_indexed",
    ];
    let projected = |name| Expr::col((projection.clone(), Alias::new(name)));
    let indexed = projected("affected_range").is_not_null();
    let boundary_indexed = projected("boundary_key").is_not_null();
    let exact_indexed = projected("exact_version").is_not_null();
    let status_ids = Alias::new("status_ids");
    let mut inputs = Query::select();
    inputs
        .columns([package, range_id, status_id].map(|col| (purl_status::Entity, col)))
        .expr_as(publisher.clone(), advisory::Column::PublisherNamespace)
        .columns(
            projection_columns[..4]
                .iter()
                .map(|name| (projection.clone(), Alias::new(*name))),
        )
        .expr_as(indexed.clone(), Alias::new("indexed"))
        .expr_as(boundary_indexed.clone(), Alias::new("boundary_indexed"))
        .expr_as(exact_indexed.clone(), Alias::new("exact_indexed"))
        .from(purl_status::Entity)
        .left_join(
            projection.clone(),
            projected("purl_status_id").equals((purl_status::Entity, purl_status::Column::Id)),
        )
        .inner_join(
            advisory::Entity,
            Expr::col((advisory::Entity, advisory::Column::Id))
                .equals((purl_status::Entity, purl_status::Column::AdvisoryId)),
        )
        .and_where(scope.stated());
    let id = Expr::col((purl_status::Entity, purl_status::Column::Id));
    let array_agg = |id| Func::cust(Alias::new("array_agg")).arg(id);
    if group_first {
        inputs
            .expr_as(array_agg(id), status_ids.clone())
            .add_group_by(
                [package, range_id, status_id].map(|col| Expr::col((purl_status::Entity, col))),
            )
            .add_group_by([publisher, indexed, boundary_indexed, exact_indexed])
            .add_group_by(
                projection_columns[..4]
                    .iter()
                    .map(|name| projected(*name).into()),
            );
    } else {
        inputs.expr_as(id, purl_status::Column::Id);
    }

    let bound_projection = Alias::new("shared_derived_bounds");
    let endpoint = |name| {
        if use_shared_ranges {
            format!(
                "CASE WHEN stated.scheme IS NULL THEN shared_derived_bounds.{name} ELSE stated.{name} END"
            )
        } else {
            format!("stated.{name}")
        }
    };
    let effective_key = |name| {
        let lower = endpoint("lower_key");
        let upper = endpoint("upper_key");
        Expr::cust(format!(
            "CASE candidate_source.{name}
                 WHEN version_range.low_version THEN {lower}
                 WHEN version_range.high_version THEN {upper} END"
        ))
    };
    let mut candidates = Query::select();
    candidates
        .column((stated.clone(), package))
        .expr_as(range_col(version_range::Column::Id), Alias::new("range_id"))
        .expr_as(Expr::cust(endpoint("scheme")), Alias::new("key_scheme"))
        .expr_as(effective_key("range_low_version"), Alias::new("key_low"))
        .expr_as(effective_key("range_high_version"), Alias::new("key_high"))
        .expr_as(
            Expr::cust(endpoint("maven_domain")),
            Alias::new("maven_domain"),
        )
        .column((stated.clone(), Alias::new("indexed")))
        .column((stated.clone(), Alias::new("boundary_indexed")))
        .column((stated.clone(), Alias::new("exact_indexed")))
        .columns(
            ["source", "slug"]
                .into_iter()
                .chain(range)
                .map(|column| (source.clone(), Alias::new(column))),
        )
        .from_subquery(inputs, stated.clone())
        .inner_join(
            base_purl::Entity,
            Expr::col((base_purl::Entity, base_purl::Column::Id)).equals((stated.clone(), package)),
        )
        .inner_join(
            version_range::Entity,
            Expr::col((version_range::Entity, version_range::Column::Id))
                .equals((stated.clone(), range_id)),
        )
        .inner_join(
            status::Entity,
            Expr::col((status::Entity, status::Column::Id)).equals((stated.clone(), status_id)),
        )
        .join_lateral(JoinType::InnerJoin, union, source.clone(), Expr::val(true));
    if use_shared_ranges {
        candidates.join_as(
            JoinType::LeftJoin,
            Alias::new("version_range_key"),
            bound_projection.clone(),
            Expr::cust(
                "candidate_source.source <> 0 AND shared_derived_bounds.version_range_id = version_range.id
                 AND shared_derived_bounds.scheme = candidate_source.range_scheme
                 AND shared_derived_bounds.state = 'interval'",
            ),
        );
    }
    if group_first {
        candidates.column((stated, status_ids));
    } else {
        candidates
            .expr_as(
                array_agg(Expr::col((stated.clone(), purl_status::Column::Id))),
                status_ids,
            )
            .add_group_by(
                [
                    Expr::col((stated, package)),
                    range_col(version_range::Column::Id),
                ]
                .into_iter()
                .chain(
                    projection_columns
                        .map(|name| Expr::col((Alias::new("stated"), Alias::new(name)))),
                )
                .chain(
                    ["source", "slug"]
                        .into_iter()
                        .chain(range)
                        .map(|column| Expr::col((source.clone(), Alias::new(column)))),
                ),
            );
        if use_shared_ranges {
            candidates.add_group_by([Expr::col((
                bound_projection,
                Alias::new("version_range_id"),
            ))]);
        }
    }

    let column = |table: &Alias, name: &str| Expr::col((table.clone(), Alias::new(name)));
    let fallback = Expr::cust("NULL::boolean");
    #[cfg(test)]
    let fallback = if use_shared_ranges {
        fallback
    } else {
        version_matches(
            Expr::col((versioned_purl::Entity, versioned_purl::Column::Version)),
            [
                "range_id",
                "range_scheme",
                "range_low_version",
                "range_low_inclusive",
                "range_high_version",
                "range_high_inclusive",
            ]
            .map(|name| column(&candidate, name)),
        )
    };
    // Only the stated SBOM branch can use the persisted interval index. The other branch
    // derives rule intervals at query time and also handles unsupported/legacy pairs.
    let boundary_sources = sources
        .iter()
        .enumerate()
        .filter_map(|(index, (_, candidate))| candidate.boundary.map(|_| index as i32))
        .collect::<Vec<_>>();
    // Generic matching uses either inclusive endpoint, or accepts all versions for an
    // unbounded assertion such as a versionless publisher policy or a default status.
    // Upper-bound wildcards still need the legacy evaluator's scheme-specific checks.
    let typed = Expr::cust_with_exprs(
        "CASE WHEN $6 AND candidate.source = 0 AND candidate.range_scheme IN ('custom', 'vls')
              THEN false
         WHEN candidate.range_scheme = 'generic'
                  AND (candidate.range_high_version = '*' OR right(candidate.range_high_version, 1) IS DISTINCT FROM '*')
              THEN (candidate.range_low_version IS NULL
                     AND (candidate.range_high_version IS NULL OR candidate.range_high_version = '*'))
                 OR (candidate.range_low_inclusive IS TRUE
                     AND versioned_purl.version = candidate.range_low_version)
                 OR (candidate.range_high_inclusive IS TRUE
                     AND candidate.range_high_version <> '*'
                     AND versioned_purl.version = candidate.range_high_version)
         WHEN candidate.source = 0 AND candidate.range_scheme = 'maven'
              AND (candidate.exact_indexed OR ($6
                  AND candidate.range_low_version = candidate.range_high_version
                  AND btrim(candidate.range_low_version) <> ''
                  AND right(candidate.range_low_version, 1) <> '*'
                  AND candidate.range_low_inclusive AND candidate.range_high_inclusive))
              AND versioned_purl.version = candidate.range_low_version
              THEN NOT ($4 AND candidate.exact_indexed)
         WHEN input_order_keys.order_key IS NOT NULL
            AND candidate.key_scheme = candidate.range_scheme
            AND $5
            AND (candidate.range_low_version IS NULL OR candidate.key_low IS NOT NULL)
            AND (candidate.range_high_version IS NULL OR candidate.range_high_version = '*' OR candidate.key_high IS NOT NULL)
            AND (candidate.key_low IS NULL OR candidate.key_high IS NULL
                 OR candidate.key_low COLLATE \"C\" <= candidate.key_high)
         THEN CASE WHEN $1 AND ((candidate.source = 0 AND candidate.indexed)
                                OR (candidate.boundary_indexed AND candidate.source = ANY($2::integer[])))
                   THEN false
            ELSE (candidate.key_low IS NULL OR
                  CASE WHEN candidate.range_low_inclusive
                       THEN input_order_keys.order_key COLLATE \"C\" >= candidate.key_low
                       ELSE input_order_keys.order_key COLLATE \"C\" > candidate.key_low END)
                AND (candidate.key_high IS NULL OR
                  CASE WHEN candidate.range_high_inclusive AND right(candidate.range_high_version, 1) <> '*'
                       THEN input_order_keys.order_key COLLATE \"C\" <= candidate.key_high
                       ELSE input_order_keys.order_key COLLATE \"C\" < candidate.key_high END) END
         ELSE $3 END",
        [
            Expr::val(use_index), Expr::val(boundary_sources), fallback, Expr::val(use_exact),
            ordered::compatible_maven_domains(
                Expr::cust("candidate.maven_domain"),
                Expr::cust("input_order_keys.maven_domain"),
            ),
            Expr::val(use_shared_ranges),
        ],
    );
    let shared_checks = Alias::new("shared_range_checks");
    let typed = if use_shared_ranges {
        Expr::cust_with_expr(
            "CASE WHEN candidate.source = 0 AND shared_range_checks.matches IS NOT NULL
                   THEN shared_range_checks.matches ELSE $1 END",
            typed,
        )
    } else {
        typed
    };
    let mut matches = Query::select();
    matches
        .expr_as(
            Expr::col((versioned_purl::Entity, versioned_purl::Column::Id)),
            Alias::new("versioned_purl_id"),
        )
        .expr_as(
            Expr::col((versioned_purl::Entity, versioned_purl::Column::Version)),
            Alias::new("sbom_version"),
        )
        .columns(["range_id", "source"].map(|name| (candidate.clone(), Alias::new(name))))
        .column((candidate.clone(), Alias::new("slug")))
        .columns(
            ["status_ids"]
                .into_iter()
                .chain(range)
                .map(|name| (candidate.clone(), Alias::new(name))),
        )
        .expr_as(
            if use_shared_ranges {
                Expr::cust("evaluation.matches IS NULL")
            } else {
                Expr::val(false).into()
            },
            Alias::new("unevaluable"),
        )
        .from(candidate.clone())
        .inner_join(
            versioned_purl::Entity,
            Expr::col((versioned_purl::Entity, versioned_purl::Column::BasePurlId))
                .equals((candidate.clone(), purl_status::Column::BasePurlId)),
        )
        .inner_join(
            base_purl::Entity,
            Expr::col((base_purl::Entity, base_purl::Column::Id))
                .equals((candidate.clone(), purl_status::Column::BasePurlId)),
        )
        .left_join(
            input_keys.clone(),
            column(&input_keys, "id")
                .equals((versioned_purl::Entity, versioned_purl::Column::Id))
                .and(
                    column(&input_keys, "scheme")
                        .equals((candidate.clone(), Alias::new("key_scheme"))),
                ),
        )
        .and_where(same_stream(
            column(&candidate, "range_low_version"),
            column(&candidate, "range_high_version"),
        ));
    if use_shared_ranges {
        let stated_sources = sources
            .iter()
            .enumerate()
            .filter(|(_, (rule, _))| {
                rule.is_none_or(|rule| rule.origin() == AssertionOrigin::Stated)
            })
            .map(|(index, _)| index as i32)
            .collect::<Vec<_>>();
        matches.left_join(
            shared_checks.clone(),
            Expr::cust(
                "shared_range_checks.range_id = candidate.range_id
                 AND shared_range_checks.versioned_purl_id = versioned_purl.id",
            ),
        );
        matches
            .join_lateral(
                JoinType::InnerJoin,
                Query::select()
                    .expr_as(typed, Alias::new("matches"))
                    .to_owned(),
                Alias::new("evaluation"),
                Expr::val(true),
            )
            .and_where(Expr::cust_with_expr(
                "evaluation.matches OR (
                    evaluation.matches IS NULL AND candidate.source = ANY($1::integer[])
                )",
                Expr::val(stated_sources),
            ));
    } else {
        matches.and_where(typed);
    }
    if use_exact {
        matches.union(
            UnionType::All,
            indexed_matches(&input_keys, Candidates::stated().branch(0), Lookup::Exact),
        );
    }
    if use_index {
        matches.union(
            UnionType::All,
            indexed_matches(&input_keys, Candidates::stated().branch(0), Lookup::Stated),
        );
        for boundary in [Boundary::From, Boundary::Before, Boundary::Through] {
            let rules = sources
                .iter()
                .enumerate()
                .filter(|(_, (_, candidate))| candidate.boundary == Some(boundary))
                .map(|(index, (_, candidate))| candidate.branch(index as i32))
                .reduce(|mut rules, rule| {
                    rules.union(UnionType::All, rule);
                    rules
                });
            if let Some(rules) = rules {
                matches.union(
                    UnionType::All,
                    indexed_matches(&input_keys, rules, Lookup::Boundary(boundary)),
                );
            }
        }
    }

    // One row per matched group, with its stated rows' IDs: they are expanded, and their own
    // columns loaded once per row (see [`load_stated`]), as each one matches many versions and
    // nodes.
    let mut rows = Query::select();
    rows.columns(
        [
            "source",
            "sbom_version",
            "range_id",
            "slug",
            "status_ids",
            "unevaluable",
        ]
        .into_iter()
        .chain(range)
        .map(|name| (matched.clone(), Alias::new(name))),
    )
    .from(matched.clone());
    let versions = match scope {
        // Parallel arrays keep the parameter count bounded and let ad-hoc queries match
        // versions absent from the database.
        Scope::Versions(inputs, _) => Query::select()
            .expr_as(
                Expr::cust_with_exprs(
                    "unnest($1::uuid[])",
                    [Expr::val(
                        inputs.iter().map(|input| input.id).collect::<Vec<_>>(),
                    )],
                ),
                versioned_purl::Column::Id,
            )
            .expr_as(
                Expr::cust_with_exprs(
                    "unnest($1::uuid[])",
                    [Expr::val(
                        inputs.iter().map(|input| input.package).collect::<Vec<_>>(),
                    )],
                ),
                versioned_purl::Column::BasePurlId,
            )
            .expr_as(
                Expr::cust_with_exprs(
                    "unnest($1::text[])",
                    [Expr::val(
                        inputs
                            .iter()
                            .map(|input| input.version.clone())
                            .collect::<Vec<_>>(),
                    )],
                ),
                versioned_purl::Column::Version,
            )
            .to_owned(),
        Scope::Advisory(advisory, staged) => {
            let mut observed = advisory_versions(&candidate);
            if *staged {
                observed.and_where(ordered::staged_or_generic(*advisory));
            }
            observed
        }
    };
    // Shadow the persisted versioned_purl table for the matching statement.
    let mut versions_cte = CommonTableExpression::new();
    versions_cte
        .query(versions)
        .table_name(versioned_purl::Entity);
    let mut matched_cte = CommonTableExpression::new();
    matched_cte.query(matches).table_name(matched.clone());
    if matches!(scope, Scope::Advisory(..)) {
        // Check for SBOM references once per version, before matching the ranges.
        versions_cte.materialized(true);
        // Keep range checks on the version/range pairs. Inlining this CTE lets PostgreSQL
        // move the checks past the join that expands each version to its SBOM nodes.
        matched_cte.materialized(true);
    }
    let keys = match scope {
        Scope::Versions(versions, _) => ordered::input_keys(
            versions
                .iter()
                .flat_map(|version| version.keys.iter().map(|key| (version.id, key))),
        ),
        Scope::Advisory(_, true) => Query::select()
            .columns(["id", "scheme", "maven_domain", "order_key"].map(Alias::new))
            .from((
                Alias::new("pg_temp"),
                Alias::new("correlation_advisory_version_keys"),
            ))
            .to_owned(),
        Scope::Advisory(_, false) => ordered::input_keys(std::iter::empty()),
    };
    let mut with = WithClause::new();
    with.cte(
        CommonTableExpression::new()
            .query(keys)
            .table_name(input_keys)
            .to_owned(),
    )
    .cte(
        CommonTableExpression::new()
            .query(candidates)
            .table_name(candidate)
            .to_owned(),
    )
    .cte(versions_cte);
    if use_shared_ranges {
        // Check each package/version/range once before expanding the evidence to
        // statuses and publishers. The range key is fetched by range ID.
        let checks = Query::select()
            .expr(Expr::cust(
                "p.range_id, v.id AS versioned_purl_id,
                        CASE k.state
                          WHEN 'interval' THEN coalesce(k.affected_range, public.version_key_range(k.lower_key, k.upper_key, k.bounds)) @> i.order_key
                          WHEN 'all' THEN true
                          WHEN 'empty' THEN false
                          WHEN 'exact' THEN CASE WHEN k.scheme = 'git' AND v.version ~ '^[[:xdigit:]]{40}([[:xdigit:]]{24})?$'
                                               THEN lower(v.version) = ANY(k.exact_versions) END
                        END AS matches
                 FROM (SELECT DISTINCT base_purl_id, range_id, range_scheme FROM candidate
                       WHERE source = 0 AND range_scheme <> 'generic') p
                 JOIN versioned_purl v ON v.base_purl_id = p.base_purl_id
                 JOIN version_range_key k ON k.version_range_id = p.range_id
                      AND k.scheme = p.range_scheme AND k.state <> 'unevaluable'
                 LEFT JOIN input_order_keys i ON k.state = 'interval' AND i.id = v.id AND i.scheme = k.scheme
                      AND (k.maven_domain = i.maven_domain OR k.maven_domain = 1 OR i.maven_domain = 1)",
            ))
            .to_owned();
        with.cte(
            CommonTableExpression::new()
                .table_name(shared_checks)
                .materialized(true)
                .query(checks)
                .to_owned(),
        );
    }
    with.cte(matched_cte);
    scope.targets(&mut rows, &matched, &mut with);
    Some(rows.with(with))
}

/// Drop unrelated RPM streams before expansion; the original bounds also determine evidence scope.
fn same_stream(low: SimpleExpr, high: SimpleExpr) -> SimpleExpr {
    Ecosystem::is_rpm(
        Expr::col((base_purl::Entity, base_purl::Column::Type)),
        Expr::col((base_purl::Entity, base_purl::Column::Namespace)),
    )
    .and(ecosystem::rpm::other_stream(
        Expr::col((versioned_purl::Entity, versioned_purl::Column::Version)),
        Expr::cust_with_exprs("coalesce($1, $2)", [high, low]),
    ))
    .not()
}

enum Lookup {
    Exact,
    Stated,
    Boundary(Boundary),
}

/// Look up eligible assertions by the concrete package version before grouping their evidence.
fn indexed_matches(keys: &Alias, candidates: SelectStatement, lookup: Lookup) -> SelectStatement {
    let v = |column| (versioned_purl::Entity, column);
    let status_id = Alias::new("purl_status_id");
    let hit = Alias::new("ordered_hit");
    let source = Alias::new("indexed_source");
    let mut hits = Query::select();
    hits.column(status_id.clone())
        .from(Alias::new("purl_ordered_range"))
        .and_where(Expr::cust(
            "purl_ordered_range.base_purl_id = versioned_purl.base_purl_id",
        ));
    match lookup {
        Lookup::Exact => {
            hits.and_where(Expr::cust(
                "purl_ordered_range.exact_version IS NOT NULL AND purl_ordered_range.exact_version = versioned_purl.version",
            ));
        }
        Lookup::Stated => {
            hits.and_where(Expr::cust(
                "purl_ordered_range.affected_range IS NOT NULL AND purl_ordered_range.affected_range @> input_order_keys.order_key",
            ));
        }
        Lookup::Boundary(boundary) => {
            hits.and_where(Expr::cust("purl_ordered_range.boundary_key IS NOT NULL"))
                .and_where(Expr::cust(boundary.lookup()));
        }
    }
    let mut query = Query::select();
    query.from(versioned_purl::Entity);
    if !matches!(lookup, Lookup::Exact) {
        hits.and_where(Expr::cust(
            "purl_ordered_range.scheme = input_order_keys.scheme",
        ))
        .and_where(ordered::compatible_maven_domains(
            Expr::cust("purl_ordered_range.maven_domain"),
            Expr::cust("input_order_keys.maven_domain"),
        ));
        query.inner_join(
            keys.clone(),
            Expr::col(v(versioned_purl::Column::Id)).equals((keys.clone(), Alias::new("id"))),
        );
    }
    query
        .expr_as(
            Expr::col(v(versioned_purl::Column::Id)),
            Alias::new("versioned_purl_id"),
        )
        .expr_as(
            Expr::col(v(versioned_purl::Column::Version)),
            Alias::new("sbom_version"),
        )
        .expr_as(range_col(version_range::Column::Id), Alias::new("range_id"))
        .columns(["source", "slug"].map(|column| (source.clone(), Alias::new(column))))
        .expr_as(
            Expr::cust("array_agg(purl_status.id)"),
            Alias::new("status_ids"),
        )
        .columns(
            [
                "range_scheme",
                "range_low_version",
                "range_low_inclusive",
                "range_high_version",
                "range_high_inclusive",
            ]
            .map(|column| (source.clone(), Alias::new(column))),
        )
        .expr_as(Expr::val(false), Alias::new("unevaluable"))
        .join_lateral(
            JoinType::InnerJoin,
            hits.offset(0).to_owned(),
            hit.clone(),
            Expr::val(true),
        )
        .inner_join(
            purl_status::Entity,
            Expr::col((purl_status::Entity, purl_status::Column::Id)).equals((hit, status_id)),
        )
        .inner_join(
            version_range::Entity,
            range_col(version_range::Column::Id)
                .equals((purl_status::Entity, purl_status::Column::VersionRangeId)),
        )
        .inner_join(
            status::Entity,
            Expr::col((status::Entity, status::Column::Id))
                .equals((purl_status::Entity, purl_status::Column::StatusId)),
        )
        .inner_join(
            base_purl::Entity,
            Expr::col((base_purl::Entity, base_purl::Column::Id))
                .equals(v(versioned_purl::Column::BasePurlId)),
        );
    if matches!(lookup, Lookup::Boundary(_)) {
        let publisher = Query::select()
            .expr_as(
                Expr::cust("rtrim(advisory.publisher_namespace, '/')"),
                advisory::Column::PublisherNamespace,
            )
            .from(advisory::Entity)
            .and_where(
                Expr::col((advisory::Entity, advisory::Column::Id))
                    .equals((purl_status::Entity, purl_status::Column::AdvisoryId)),
            )
            .to_owned();
        query.join_lateral(
            JoinType::InnerJoin,
            publisher,
            Alias::new("stated"),
            Expr::val(true),
        );
    }
    query
        .join_lateral(
            JoinType::InnerJoin,
            candidates,
            source.clone(),
            Expr::val(true),
        )
        .and_where(same_stream(
            Expr::col((source.clone(), Alias::new("range_low_version"))).into(),
            Expr::col((source.clone(), Alias::new("range_high_version"))).into(),
        ))
        .add_group_by([
            Expr::col(v(versioned_purl::Column::Id)),
            Expr::col(v(versioned_purl::Column::Version)),
            range_col(version_range::Column::Id),
        ])
        .add_group_by(
            [
                "source",
                "slug",
                "range_scheme",
                "range_low_version",
                "range_low_inclusive",
                "range_high_version",
                "range_high_inclusive",
            ]
            .map(|column| Expr::col((source.clone(), Alias::new(column)))),
        )
        .to_owned()
}

impl Scope {
    /// The stated rows in scope.
    fn stated(&self) -> SimpleExpr {
        match self {
            Self::Versions(inputs, _) => {
                Expr::col((purl_status::Entity, purl_status::Column::BasePurlId)).eq(ids_param(
                    &inputs.iter().map(|input| input.package).collect::<Vec<_>>(),
                ))
            }
            Self::Advisory(id, _) => {
                Expr::col((purl_status::Entity, purl_status::Column::AdvisoryId)).eq(*id)
            }
        }
    }

    /// Select the targets of the matched rows: the versioned PURL, or the SBOM nodes with their
    /// qualifiers.
    fn targets(&self, rows: &mut SelectStatement, matched: &Alias, with: &mut WithClause) {
        match self {
            Self::Versions(..) => {
                // ordered, as the rows are read per version, see `match_batch`
                rows.column((matched.clone(), Alias::new("versioned_purl_id")))
                    .order_by(
                        (matched.clone(), Alias::new("versioned_purl_id")),
                        Order::Asc,
                    );
            }
            Self::Advisory(..) => {
                let targets = Alias::new("targets");
                with.cte(
                    CommonTableExpression::new()
                        .table_name(targets.clone())
                        .query(advisory_targets(matched))
                        .materialized(true)
                        .to_owned(),
                );
                let version = qualified_purl::Column::VersionedPurlId;
                let sbom = (targets.clone(), sbom_node_purl_ref::Column::SbomId);
                let node = (targets.clone(), sbom_node_purl_ref::Column::NodeId);
                rows.inner_join(
                    targets.clone(),
                    Expr::col((targets.clone(), version)).equals((matched.clone(), version)),
                )
                .columns([sbom.clone(), node.clone()])
                .expr_as(
                    Expr::col((targets, qualified_purl::Column::Qualifiers)),
                    Alias::new("sbom_qualifiers"),
                )
                .order_by(sbom, Order::Asc)
                .order_by(node, Order::Asc);
            }
        }
    }
}

/// Find versions of the candidate packages that occur in an SBOM. The lateral lookups keep
/// PostgreSQL from scanning all versioned PURLs and SBOM references in the generic plan.
fn advisory_versions(candidate: &Alias) -> SelectStatement {
    use qualified_purl::Column as Purl;
    use sbom_node_purl_ref::Column as Ref;
    use versioned_purl::Column as Version;

    let packages = Alias::new("packages");
    let versions = Alias::new("versions");
    let candidates = Query::select()
        .distinct()
        .column(purl_status::Column::BasePurlId)
        .from(candidate.clone())
        .to_owned();
    let package_versions = Query::select()
        .columns([Version::Id, Version::Version])
        .from(versioned_purl::Entity)
        .and_where(Expr::col(Version::BasePurlId).equals((packages.clone(), Version::BasePurlId)))
        .and_where(Expr::col(Version::Version).ne(""))
        .offset(0)
        .to_owned();
    let reference = Query::select()
        .expr(Expr::cust("1"))
        .from(sbom_node_purl_ref::Entity)
        .and_where(Expr::col(Ref::QualifiedPurlId).equals((qualified_purl::Entity, Purl::Id)))
        .limit(1)
        .to_owned();
    let observed = Query::select()
        .expr(Expr::cust("1"))
        .from(qualified_purl::Entity)
        .join_lateral(
            JoinType::InnerJoin,
            reference,
            Alias::new("reference"),
            Expr::cust("TRUE"),
        )
        .and_where(Expr::col(Purl::VersionedPurlId).equals((versions.clone(), Version::Id)))
        .limit(1)
        .to_owned();

    Query::select()
        .column((packages.clone(), Version::BasePurlId))
        .columns([Version::Id, Version::Version].map(|column| (versions.clone(), column)))
        .from_subquery(candidates, packages)
        .join_lateral(
            JoinType::InnerJoin,
            package_versions,
            versions,
            Expr::cust("TRUE"),
        )
        .join_lateral(
            JoinType::InnerJoin,
            observed,
            Alias::new("observed"),
            Expr::cust("TRUE"),
        )
        .to_owned()
}

/// Expand each qualified PURL of the matched versions once, even when several rules or ranges
/// match the same version. The caller joins these nodes back to *all* of their matched groups.
fn advisory_targets(matched: &Alias) -> SelectStatement {
    use correlation_node_class::Column as Class;
    use qualified_purl::Column as Purl;
    use sbom_node_purl_ref::Column as Ref;

    let matched_versions = Alias::new("matched_versions");
    let qualified = Alias::new("qualified");
    let versions = Query::select()
        .distinct()
        .column(Purl::VersionedPurlId)
        .from(matched.clone())
        .to_owned();
    let purls = Query::select()
        .columns([Purl::Id, Purl::VersionedPurlId, Purl::Qualifiers])
        .from(qualified_purl::Entity)
        .and_where(
            Expr::col(Purl::VersionedPurlId)
                .equals((matched_versions.clone(), Purl::VersionedPurlId)),
        )
        // Look up qualified PURLs by matched version, even in a generic plan.
        .offset(0)
        .to_owned();
    let representative = Query::select()
        .expr(Expr::col(Class::NodeId).equals(Class::RepresentativeNodeId))
        .from(correlation_node_class::Entity)
        .and_where(Expr::col(Class::SbomId).equals((sbom_node_purl_ref::Entity, Ref::SbomId)))
        .and_where(Expr::col(Class::NodeId).equals((sbom_node_purl_ref::Entity, Ref::NodeId)))
        .to_owned();
    let refs = Query::select()
        .columns([Ref::SbomId, Ref::NodeId])
        .from(sbom_node_purl_ref::Entity)
        .and_where(Expr::col(Ref::QualifiedPurlId).equals((qualified.clone(), Purl::Id)))
        // An SBOM without classes still matches every node.
        .and_where(Expr::cust_with_expr(
            "$1 IS NOT FALSE",
            Expr::from(representative),
        ))
        // Keep the lookup parameterized by qualified PURL. Without this fence PostgreSQL can
        // flatten the lateral join and scan every SBOM reference in the generic plan.
        .offset(0)
        .to_owned();
    let nodes = Alias::new("nodes");
    Query::select()
        .columns([Purl::VersionedPurlId, Purl::Qualifiers].map(|col| (qualified.clone(), col)))
        .columns([Ref::SbomId, Ref::NodeId].map(|col| (nodes.clone(), col)))
        .from_subquery(versions, matched_versions)
        .join_lateral(JoinType::InnerJoin, purls, qualified, Expr::cust("TRUE"))
        .join_lateral(JoinType::InnerJoin, refs, nodes, Expr::val(true))
        .to_owned()
}

/// Load the stated rows matching a condition on `purl_status`.
///
/// Many rows share a package and publisher. Load the canonical PURL once per distinct package
/// pair alongside its base package, rather than returning and decoding its JSON for every row.
async fn load_stated(
    condition: SimpleExpr,
    connection: &impl ConnectionTrait,
) -> Result<StatedRows, Error> {
    let models = purl_status::Entity::find()
        .select_only()
        .column_as(purl_status::Column::Id, "source_id")
        .columns([
            purl_status::Column::AdvisoryId,
            purl_status::Column::VulnerabilityId,
            purl_status::Column::BasePurlId,
            purl_status::Column::QualifiedPurlId,
            purl_status::Column::IsDefault,
            purl_status::Column::SourceProvider,
            purl_status::Column::AssertionContextId,
        ])
        .filter(condition)
        .into_model::<StatedModel>()
        .all(connection)
        .instrument(info_span!("loading stated purl rows"))
        .await?;
    if models.is_empty() {
        return Ok(StatedRows::default());
    }

    let keys = models
        .iter()
        .map(|model| model.package)
        .collect::<HashSet<_>>();
    // A legacy row has no qualified ID. If a referenced PURL disappeared between reads,
    // skip its row rather than broadening a qualified assertion to an unqualified one.
    let packages = PackageRow::find_by_statement(sql(
        "SELECT k.base_purl_id, k.qualified_purl_id, b.type AS ty, b.namespace, b.name, q.purl AS source_purl \
         FROM jsonb_to_recordset($1::jsonb) AS k(base_purl_id uuid, qualified_purl_id uuid) \
         JOIN base_purl b ON b.id = k.base_purl_id \
         LEFT JOIN qualified_purl q ON q.id = k.qualified_purl_id \
         WHERE k.qualified_purl_id IS NULL OR q.id IS NOT NULL",
        [serde_json::to_value(keys).map_err(Error::MatchedValue)?.into()],
    ))
    .all(connection)
    .instrument(info_span!("loading stated packages"))
    .await?
    .into_iter()
    .map(|row| (row.key, Arc::new(Package::from(row))))
    .collect::<HashMap<_, _>>();

    let ids = models
        .iter()
        .map(|model| model.advisory_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let publishers = advisory::Entity::find()
        .select_only()
        .columns([advisory::Column::Id, advisory::Column::PublisherNamespace])
        .filter(Expr::col((advisory::Entity, advisory::Column::Id)).eq(ids_param(&ids)))
        .into_tuple::<(Uuid, Option<String>)>()
        .all(connection)
        .instrument(info_span!("loading stated publishers"))
        .await?
        .into_iter()
        .map(|(id, namespace)| (id, namespace.map(Arc::<str>::from)))
        .collect::<HashMap<_, _>>();

    // the foreign keys guarantee both, a row without them was deleted concurrently
    Ok(models
        .into_iter()
        .filter_map(|model| {
            let package = packages.get(&model.package)?.clone();
            let publisher = publishers.get(&model.advisory_id)?.clone();
            Some((
                model.source_id,
                Arc::new(Stated::new(model, package, publisher)),
            ))
        })
        .collect())
}

/// A single array parameter, as the number of IDs is unbounded.
fn ids_param(ids: &[Uuid]) -> SimpleExpr {
    SimpleExpr::FunctionCall(PgFunc::any(ids.to_vec()))
}

/// Match the candidates of all sources of an advisory's PURL-based assertions against the SBOM
/// nodes, in a single statement.
///
/// The rows are read ordered by node and grouped per node, as [`group`] only relates rows of the
/// same target. This bounds the rows held at once by those of one node: a kernel advisory matches
/// millions of (row, node) pairs across SBOMs, which collapse into far fewer assertions.
async fn load_advisory_purl_matches(
    advisory_id: Uuid,
    sources: &[(Source<'_>, Candidates)],
    stated: &StatedRows,
    tx: &DatabaseTransaction,
) -> Result<Vec<NodeMatch>, Error> {
    let staged = ordered::stage_advisory_keys(advisory_id, tx).await?;
    let Some(query) = purl_status_matches(&Scope::Advisory(advisory_id, staged), sources, true)
    else {
        return Ok(Vec::new());
    };
    let (sql, values) = query.build(PostgresQueryBuilder);
    let span = info_span!(
        "loading advisory purl matches",
        rows = field::Empty,
        largest_node = field::Empty,
        matches = field::Empty
    );
    async {
        let mut stream = AdvisoryPurlMatch::find_by_statement(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .stream(tx)
        .await?;

        let mut result = Vec::new();
        let mut node = None::<NodeRef>;
        let mut rows = Vec::new();
        let (mut total, mut largest) = (0_u64, 0_usize);
        let mut flush = |rows: &mut Vec<_>, result: &mut Vec<NodeMatch>| {
            largest = largest.max(rows.len());
            result.extend(group(take(rows)).map(|(node, assertion)| NodeMatch { node, assertion }));
        };
        while let Some(row) = stream.try_next().await? {
            total += 1;
            let target = NodeRef {
                sbom_id: row.sbom_id,
                node_id: row.node_id,
            };
            if node.as_ref() != Some(&target) {
                flush(&mut rows, &mut result);
                node = Some(target.clone());
            }
            let source = source_of(sources, row.matched.source)?;
            rows.extend(
                row.matched
                    .into_rows(source, stated, Arc::new(row.sbom_qualifiers))
                    .into_iter()
                    .map(|status| (target.clone(), source, status)),
            );
        }
        flush(&mut rows, &mut result);

        let span = Span::current();
        span.record("rows", total);
        span.record("largest_node", largest);
        span.record("matches", result.len());
        Ok(result)
    }
    .instrument(span)
    .await
}
