//! Extractors produce correlation evidence for one kind of identifier each.
//!
//! Each identifier type (digest, product identifier, ...) lives in its own
//! module, implementing [`Extractor`]. The engine parts ([`Extractors`],
//! [`writer::EvidenceWriter`], the worker and the correlation service) only
//! work against the trait. Adding a new identifier type means adding a module
//! here and registering it in [`Extractors::default`].

mod advisory_cursor;
pub mod class;
pub mod context;
pub mod cpe;
pub mod digest;
pub mod product_identifier;
pub mod purl;
pub mod registry;
pub mod version;
pub mod worker;
pub mod writer;

pub use registry::{ExtractionProgress, Extractors};
pub use trustify_entity::correlation_evidence::SourceAssertionRef;

use crate::{
    error::Error,
    model::{ConfidenceFactor, IdentifierRef, MatchedValue, combine},
};
use futures_util::stream::BoxStream;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
    QueryTrait,
    sea_query::{Expr, ExprTrait, SimpleExpr},
};
use std::collections::BTreeMap;
use trustify_entity::{advisory, correlation_evidence::AssertionStatus};
use uuid::Uuid;

/// Keep the assertions of current advisories.
///
/// A deprecated advisory was superseded by a later revision. Its statements never take part in a
/// verdict, so they aren't matched, and no evidence is stored for them. An advisory whose
/// deprecation changes is queued, to add or remove its evidence.
fn current_advisory<C: ColumnTrait>(advisory: C) -> SimpleExpr {
    Expr::exists(
        advisory::Entity::find()
            .select_only()
            .expr(Expr::val(1))
            .filter(
                Expr::col((advisory::Entity, advisory::Column::Id))
                    .equals(advisory.as_column_ref()),
            )
            .filter(advisory::Column::Deprecated.eq(false))
            .into_query(),
    )
}

/// Whether an advisory exists, and isn't deprecated.
async fn is_current(advisory: Uuid, connection: &impl ConnectionTrait) -> Result<bool, Error> {
    Ok(advisory::Entity::find_by_id(advisory)
        .select_only()
        .column(advisory::Column::Deprecated)
        .into_tuple::<bool>()
        .one(connection)
        .await?
        == Some(false))
}

/// A node (component) inside an SBOM.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeRef {
    pub sbom_id: Uuid,
    pub node_id: String,
}

/// An identifier attached to an SBOM node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentifier {
    pub node: NodeRef,
    pub identifier: IdentifierRef,
}

/// A vulnerability assertion of an advisory which matched an identifier.
#[derive(Clone, Debug, PartialEq)]
pub struct Assertion {
    /// The type of evidence, stored in `correlation_evidence.extractor`.
    ///
    /// Usually the ID of the extractor. An extractor with several matching strategies reports
    /// each under its own type (e.g. `purl` and `purl_stream`). It also seeds the namespace of the
    /// deterministic evidence IDs, so it must not change.
    pub extractor: &'static str,
    pub advisory_id: Uuid,
    pub vulnerability_id: String,
    pub status: AssertionStatus,
    /// The product of the [`Self::factors`].
    pub confidence: f64,
    /// The factors of the confidence, and why they apply.
    pub factors: Vec<ConfidenceFactor>,
    /// The advisory side value which matched (e.g. a wildcard pattern and version ranges).
    pub matched_value: MatchedValue,
    /// The product (assertion context) the assertion is stated in, if any.
    pub context_id: Option<Uuid>,
    /// Whether the assertion only applies to a node in its context, e.g. a versionless
    /// statement, which identifies the package only through its product.
    pub requires_context: bool,
    /// The versions the node's own version must be in, when the matched identifier doesn't pin a
    /// version (e.g. the model number of a firmware). See [`version::retain_in_range`].
    pub version_range_id: Option<Uuid>,
    /// The source statements which contributed this match, before evidence is merged.
    pub source_assertions: std::collections::BTreeSet<SourceAssertionRef>,
}

impl Assertion {
    /// Apply another factor to the confidence.
    pub fn apply(&mut self, factor: ConfidenceFactor) {
        self.factors.push(factor);
        self.confidence = combine(&self.factors);
    }
}

/// Assertions matching each of some components passed to [`Extractor::match_parts`]: all matches
/// of these components.
#[derive(Clone, Debug, PartialEq)]
pub struct MatchPart {
    /// Indexes into the components passed in.
    pub components: Vec<usize>,
    pub assertions: Vec<Assertion>,
}

/// Receives the matches of [`Extractor::match_parts`].
#[async_trait::async_trait]
pub trait MatchSink {
    /// Accept the matches of some components.
    async fn accept(&mut self, part: MatchPart) -> Result<(), Error>;
}

/// Collects all parts into one list, one match per component and assertion.
#[derive(Default)]
pub struct CollectMatches(pub Vec<ComponentMatch>);

#[async_trait::async_trait]
impl MatchSink for CollectMatches {
    async fn accept(&mut self, part: MatchPart) -> Result<(), Error> {
        for component in part.components {
            self.0
                .extend(part.assertions.iter().map(|assertion| ComponentMatch {
                    component,
                    assertion: assertion.clone(),
                }));
        }
        Ok(())
    }
}

/// An assertion matching one of the components passed to [`Extractor::match_identifiers`].
#[derive(Clone, Debug, PartialEq)]
pub struct ComponentMatch {
    /// Index into the components passed in.
    pub component: usize,
    pub assertion: Assertion,
}

/// The identifiers of components, with the index of their component.
pub fn indexed(components: &[Vec<IdentifierRef>]) -> impl Iterator<Item = (usize, &IdentifierRef)> {
    components
        .iter()
        .enumerate()
        .flat_map(|(component, identifiers)| identifiers.iter().map(move |id| (component, id)))
}

/// An SBOM node matching an assertion, found by [`Extractor::match_advisory`].
#[derive(Clone, Debug, PartialEq)]
pub struct NodeMatch {
    pub node: NodeRef,
    pub assertion: Assertion,
}

/// Groups of advisory matches in ascending order by SBOM and node ID.
/// A node may span groups only when no evidence key needs to be merged across them.
pub type AdvisoryMatches<'a> = BoxStream<'a, Result<Vec<NodeMatch>, Error>>;

/// One identifier type the correlation engine can match on.
///
/// Only [`Extractor::id`] and [`Extractor::sbom_identifiers`] are required.
/// The matching functions default to "no match", which allows adding a type
/// for presentation first and implementing matching later.
#[async_trait::async_trait]
pub trait Extractor: Send + Sync {
    /// Stable ID of the extractor, used for logging.
    ///
    /// The evidence itself is stored under the type of each [`Assertion::extractor`], which
    /// usually is this ID.
    fn id(&self) -> &'static str;

    /// Identifiers of this type attached to the nodes of an SBOM.
    ///
    /// Used for SBOM-direction extraction as well as for presenting components.
    /// `None` selects all nodes; `Some(nodes)` restricts the lookup to those node IDs.
    /// An empty node list selects no identifiers.
    async fn sbom_identifiers(
        &self,
        sbom_id: Uuid,
        nodes: Option<&[&str]>,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<NodeIdentifier>, Error>;

    /// Find advisory assertions matching the identifiers of the given components.
    ///
    /// Each entry holds the identifiers of one component (e.g. an SBOM node), which are judged
    /// together, like the identifiers of a node in [`Self::match_advisory`]. Identifiers of kinds
    /// this extractor does not handle must be ignored. Shared by SBOM-direction extraction and the
    /// ad-hoc query.
    async fn match_identifiers(
        &self,
        _components: &[Vec<IdentifierRef>],
        _tx: &DatabaseTransaction,
    ) -> Result<Vec<ComponentMatch>, Error> {
        Ok(Vec::new())
    }

    /// Like [`Self::match_identifiers`], handing the matches to `sink` in parts, each with all
    /// matches of its components.
    ///
    /// Lets a caller write the evidence of some components before the others are matched. The
    /// default hands over the matches of each component on their own.
    async fn match_parts(
        &self,
        components: &[Vec<IdentifierRef>],
        sink: &mut (dyn MatchSink + Send),
        tx: &DatabaseTransaction,
    ) -> Result<(), Error> {
        let mut parts = BTreeMap::<usize, Vec<Assertion>>::new();
        for ComponentMatch {
            component,
            assertion,
        } in self.match_identifiers(components, tx).await?
        {
            parts.entry(component).or_default().push(assertion);
        }
        for (component, assertions) in parts {
            sink.accept(MatchPart {
                components: vec![component],
                assertions,
            })
            .await?;
        }
        Ok(())
    }

    /// Find SBOM nodes matching the assertions of an advisory.
    async fn match_advisory<'a>(
        &'a self,
        _advisory_id: Uuid,
        _tx: &'a DatabaseTransaction,
    ) -> Result<AdvisoryMatches<'a>, Error> {
        Ok(Box::pin(futures_util::stream::empty()))
    }

    /// Find matches using the advisory worker's resource budgets.
    async fn match_advisory_configured<'a>(
        &'a self,
        advisory_id: Uuid,
        tx: &'a DatabaseTransaction,
        _config: crate::service::tuning::AdvisoryMatchConfig,
    ) -> Result<AdvisoryMatches<'a>, Error> {
        self.match_advisory(advisory_id, tx).await
    }
}
