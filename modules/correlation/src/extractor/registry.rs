use super::{
    AdvisoryMatches, Assertion, Extractor, MatchPart, MatchSink, NodeIdentifier, NodeMatch,
    NodeRef, SourceAssertionRef,
    class::{classify, members},
    context::{self, FlushScopeCache, NodeCpe, Scope, Scoper},
    cpe::CpeExtractor,
    digest::DigestExtractor,
    is_current,
    product_identifier::ProductIdentifierExtractor,
    purl::{PurlExtractor, ecosystem::Ecosystem},
    version::retain_in_range,
    writer::{AdvisoryLookup, ContextStorage, EvidenceWriter, Target},
};
use crate::{
    compute::on_worker,
    error::Error,
    model::{ConfidenceReason, IdentifierKind, IdentifierRef},
    service::{
        freshness::{DeferredVerdictInvalidation, lock_advisory_sboms, lock_revision, lock_sboms},
        tuning::{AdvisoryMatchConfig, AdvisoryWriteConfig, DEFAULT_MATCH_BATCH},
    },
};
use futures_util::TryStreamExt;
use sea_orm::{DatabaseConnection, DatabaseTransaction};
use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    mem::take,
    sync::Arc,
};
use tracing::{Span, field, info_span, instrument};
use trustify_common::purl::Purl;
use uuid::Uuid;

/// Receives the progress of extracting an SBOM.
#[async_trait::async_trait]
pub trait ExtractionProgress: Send + Sync {
    /// `done` of all `total` chunks of the SBOM are extracted, across all extractors.
    async fn chunks_done(&self, done: usize, total: usize);
}

/// Ignores the progress.
#[async_trait::async_trait]
impl ExtractionProgress for () {
    async fn chunks_done(&self, _done: usize, _total: usize) {}
}

/// The set of active extractors.
pub struct Extractors {
    extractors: Vec<Box<dyn Extractor>>,
    /// The number of identifiers an SBOM is matched with at once.
    chunk: usize,
    /// The number of matches held before writing evidence.
    match_batch: usize,
    advisory_match: AdvisoryMatchConfig,
    advisory_write: AdvisoryWriteConfig,
    /// The connection to store the details of evidence with, outside the extraction's
    /// transaction, see [`Target::details`].
    details: Option<DatabaseConnection>,
}

impl Default for Extractors {
    /// All known extractors. This is the single place to register a new one.
    fn default() -> Self {
        Self::new(vec![
            Box::new(DigestExtractor),
            Box::new(ProductIdentifierExtractor),
            Box::new(PurlExtractor),
            Box::new(CpeExtractor),
        ])
    }
}

impl Extractors {
    /// Create a registry from an explicit set of extractors.
    pub fn new(extractors: Vec<Box<dyn Extractor>>) -> Self {
        Self {
            extractors,
            chunk: CHUNK,
            match_batch: DEFAULT_MATCH_BATCH,
            advisory_match: AdvisoryMatchConfig::default(),
            advisory_write: AdvisoryWriteConfig::default(),
            details: None,
        }
    }

    /// Match SBOMs in chunks of about `chunk` identifiers instead of the default.
    #[cfg(test)]
    pub fn with_chunk(self, chunk: usize) -> Self {
        Self { chunk, ..self }
    }

    /// Set the advisory matcher and writer resource budgets.
    pub fn with_advisory_config(
        mut self,
        matching: AdvisoryMatchConfig,
        writing: AdvisoryWriteConfig,
    ) -> Self {
        self.advisory_match = matching;
        self.advisory_write = writing;
        self
    }

    /// Write evidence once about `match_batch` matches are held, see
    /// [`WorkerConfig::match_batch`](crate::service::tuning::WorkerConfig::match_batch).
    pub fn with_match_batch(self, match_batch: usize) -> Self {
        Self {
            match_batch,
            ..self
        }
    }

    /// Store the details shared by all evidence (see [`Target::details`]) with `connection`,
    /// outside the extraction's transaction, instead of in it.
    pub fn with_detail_connection(self, connection: DatabaseConnection) -> Self {
        Self {
            details: Some(connection),
            ..self
        }
    }

    /// Where the evidence of an extraction in `tx` is written to.
    fn target<'a>(&'a self, tx: &'a DatabaseTransaction) -> Target<'a> {
        Target {
            tx,
            details: self.details.as_ref(),
            contexts: ContextStorage::Individual,
        }
    }

    /// Match the identifiers of an SBOM against advisories and store evidence.
    ///
    /// Returns the number of evidence entries produced.
    pub async fn extract_for_sbom(
        &self,
        sbom_id: Uuid,
        tx: &DatabaseTransaction,
    ) -> Result<usize, Error> {
        self.extract_for_sbom_reporting(sbom_id, &(), tx).await
    }

    /// Like [`Self::extract_for_sbom`], reporting the chunks extracted to `progress`.
    pub async fn extract_for_sbom_reporting(
        &self,
        sbom_id: Uuid,
        progress: &dyn ExtractionProgress,
        tx: &DatabaseTransaction,
    ) -> Result<usize, Error> {
        self.extract_sbom(sbom_id, progress, self.target(tx)).await
    }

    /// The refresh has removed old evidence and can store complete context sets.
    pub(crate) async fn extract_for_refresh(
        &self,
        sbom_id: Uuid,
        progress: &dyn ExtractionProgress,
        tx: &DatabaseTransaction,
    ) -> Result<usize, Error> {
        let target = Target {
            contexts: ContextStorage::Refresh,
            ..self.target(tx)
        };
        self.extract_sbom(sbom_id, progress, target).await
    }

    #[instrument(name = "extract_for_sbom_reporting", skip(self, progress, target), err(level = tracing::Level::INFO))]
    async fn extract_sbom(
        &self,
        sbom_id: Uuid,
        progress: &dyn ExtractionProgress,
        target: Target<'_>,
    ) -> Result<usize, Error> {
        let tx = target.tx;
        lock_revision(tx).await?;
        lock_sboms(tx, vec![sbom_id]).await?;
        // the other members of a class have the same evidence as its representative
        let representatives = classify(sbom_id, tx).await?;

        // the chunks of all extractors up front, to know how many there are
        let mut work = Vec::with_capacity(self.extractors.len());
        for extractor in &self.extractors {
            let mut node_identifiers = extractor.sbom_identifiers(sbom_id, None, tx).await?;
            node_identifiers.retain(|id| representatives.contains(&id.node.node_id));
            if !node_identifiers.is_empty() {
                let chunk = self.chunk;
                let chunks = on_worker(move || Ok(node_chunks(node_identifiers, chunk))).await?;
                work.push((extractor, chunks));
            }
        }
        let all_chunks = work.iter().map(|(_, chunks)| chunks.len()).sum();
        progress.chunks_done(0, all_chunks).await;

        let mut total = 0;
        let mut done = 0;
        let mut scoper = Scoper::default();
        for (extractor, chunks) in work {
            let total_chunks = chunks.len();
            let mut count = 0;
            for (index, chunk) in chunks.into_iter().enumerate() {
                count += extract_chunk(
                    extractor.as_ref(),
                    chunk,
                    (index, total_chunks),
                    &mut scoper,
                    self.match_batch,
                    target,
                )
                .await?;
                done += 1;
                if all_chunks > 1 {
                    tracing::info!(extractor = extractor.id(), %sbom_id, chunk = done, chunks = all_chunks, "extracted chunk of SBOM");
                }
                progress.chunks_done(done, all_chunks).await;
            }

            tracing::info!(extractor = extractor.id(), %sbom_id, evidence_count = count, "extraction for SBOM complete");
            total += count;
        }
        Ok(total)
    }

    /// Match the assertions of an advisory against SBOMs and store evidence. A deprecated advisory
    /// has none, see [`current_advisory`](super::current_advisory).
    ///
    /// Returns the number of evidence entries produced.
    #[instrument(
        skip(self, tx),
        fields(matches = field::Empty, largest_node_matches = field::Empty,
               peak_buffered_grouped_matches = field::Empty, peak_batch_bytes = field::Empty,
               writes = field::Empty),
        err(level = tracing::Level::INFO)
    )]
    pub async fn extract_for_advisory(
        &self,
        advisory_id: Uuid,
        tx: &DatabaseTransaction,
    ) -> Result<usize, Error> {
        lock_revision(tx).await?;
        if !is_current(advisory_id, tx).await? {
            return Ok(0);
        }
        let mut streams = Vec::new();
        for extractor in &self.extractors {
            let mut stream = extractor
                .match_advisory_configured(advisory_id, tx, self.advisory_match)
                .await?;
            let next = next_advisory_node(&mut stream).await?;
            streams.push((stream, next));
        }

        if streams.iter().all(|(_, next)| next.is_none()) {
            return Ok(0);
        }
        let target = self.target(tx);
        let invalidation = DeferredVerdictInvalidation::begin(tx).await?;
        let mut lookup = AdvisoryLookup::begin(tx, advisory_id).await?;
        let mut scoper = Scoper::default();
        let mut last_locked = None;
        let mut total = 0;
        let mut matches = 0;
        let mut largest_node = 0;
        let mut peak_buffered_grouped_matches = 0;
        let mut writes = 0;
        let mut batch = Vec::new();
        let mut batch_bytes = 0usize;
        let mut peak_batch_bytes = 0;

        while let Some(node) = streams
            .iter()
            .filter_map(|(_, next)| next.as_ref().map(|group| &group[0].node))
            .min()
            .cloned()
        {
            let node_bytes = streams
                .iter()
                .filter_map(|(_, next)| next.as_ref())
                .filter(|group| group[0].node == node)
                .flatten()
                .map(advisory_match_bytes)
                .sum::<usize>();
            if !batch.is_empty()
                && batch_bytes.saturating_add(node_bytes) > self.advisory_write.batch_bytes.get()
            {
                total += write_advisory_batch(
                    take(&mut batch),
                    &mut last_locked,
                    &mut scoper,
                    target,
                    &mut lookup,
                )
                .await?;
                batch_bytes = 0;
                writes += 1;
            }
            let previous = batch.len();
            for (stream, next) in &mut streams {
                if next.as_ref().is_some_and(|group| group[0].node == node) {
                    batch.extend(next.take().into_iter().flatten());
                    *next = next_advisory_node(stream).await?;
                }
            }

            let node_matches = batch.len() - previous;
            matches += node_matches;
            largest_node = largest_node.max(node_matches);
            peak_buffered_grouped_matches = peak_buffered_grouped_matches.max(
                batch.len()
                    + streams
                        .iter()
                        .filter_map(|(_, next)| next.as_ref())
                        .map(Vec::len)
                        .sum::<usize>(),
            );
            batch_bytes += node_bytes;
            peak_batch_bytes = peak_batch_bytes.max(batch_bytes);
            if node_bytes > self.advisory_write.batch_bytes.get() {
                // Evidence identity includes the vulnerability. Preserve the order of assertions
                // within each vulnerability so evidence and context merging keep their tie order.
                let mut groups = BTreeMap::<_, Vec<_>>::new();
                for matched in take(&mut batch) {
                    groups
                        .entry(matched.assertion.vulnerability_id.clone())
                        .or_default()
                        .push(matched);
                }
                for group in groups.into_values() {
                    total += write_advisory_batch(
                        group,
                        &mut last_locked,
                        &mut scoper,
                        target,
                        &mut lookup,
                    )
                    .await?;
                    writes += 1;
                }
                batch_bytes = 0;
            } else if batch.len() >= self.match_batch {
                total += write_advisory_batch(
                    take(&mut batch),
                    &mut last_locked,
                    &mut scoper,
                    target,
                    &mut lookup,
                )
                .await?;
                batch_bytes = 0;
                writes += 1;
            }
        }
        if !batch.is_empty() {
            total +=
                write_advisory_batch(batch, &mut last_locked, &mut scoper, target, &mut lookup)
                    .await?;
            writes += 1;
        }
        lookup.finish().await?;
        invalidation.publish().await?;
        let span = Span::current();
        span.record("matches", matches);
        span.record("largest_node_matches", largest_node);
        span.record(
            "peak_buffered_grouped_matches",
            peak_buffered_grouped_matches,
        );
        span.record("writes", writes);
        span.record("peak_batch_bytes", peak_batch_bytes);
        Ok(total)
    }

    /// Identifiers of an SBOM's nodes, keyed by node ID, sorted by kind and value.
    ///
    /// `None` selects all nodes; `Some(nodes)` restricts the lookup to those node IDs.
    /// An empty node list selects no identifiers.
    pub async fn component_identifiers(
        &self,
        sbom_id: Uuid,
        nodes: Option<&[&str]>,
        tx: &DatabaseTransaction,
    ) -> Result<HashMap<String, Vec<IdentifierRef>>, Error> {
        let mut result = HashMap::<_, Vec<_>>::new();
        for extractor in &self.extractors {
            for n in extractor.sbom_identifiers(sbom_id, nodes, tx).await? {
                result.entry(n.node.node_id).or_default().push(n.identifier);
            }
        }
        for identifiers in result.values_mut() {
            identifiers.sort_by(|a, b| (a.kind, &a.value).cmp(&(b.kind, &b.value)));
        }
        Ok(result)
    }

    /// Match a single identifier against advisories, using all extractors.
    ///
    /// Extractors ignore identifiers of kinds they don't handle, so only the
    /// extractor responsible for the identifier's kind contributes matches.
    pub async fn query(
        &self,
        identifier: &IdentifierRef,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Assertion>, Error> {
        self.query_with_context(identifier, &[], tx).await
    }

    /// Queries ad-hoc identifiers, treating explicitly supplied CPEs as component-local.
    pub async fn query_with_context(
        &self,
        identifier: &IdentifierRef,
        context_identifiers: &[IdentifierRef],
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Assertion>, Error> {
        use sea_orm::TryIntoModel;
        use trustify_entity::correlation_evidence_context::ContextSource;
        let mut node = Vec::new();
        for item in context_identifiers {
            match item.kind {
                crate::model::IdentifierKind::Cpe => {
                    let cpe = item
                        .value
                        .parse::<trustify_common::cpe::Cpe>()
                        .map_err(|e| Error::BadRequest(format!("Invalid context CPE: {e}")))?;
                    node.push(NodeCpe {
                        cpe: trustify_entity::cpe::ActiveModel::from(cpe).try_into_model()?,
                        source: ContextSource::Node,
                        distance: 0,
                    });
                }
                crate::model::IdentifierKind::Purl => {
                    let purl = item
                        .value
                        .parse::<trustify_common::purl::Purl>()
                        .map_err(|e| Error::BadRequest(format!("Invalid context PURL: {e}")))?;
                    if let Some((cpe, source)) = context::rpm::rpm_context(&purl) {
                        node.push(NodeCpe {
                            cpe,
                            source,
                            distance: 0,
                        });
                    }
                }
                _ => {
                    return Err(Error::BadRequest(
                        "Product context accepts CPEs and PURLs".into(),
                    ));
                }
            }
        }
        self.query_scoped(
            identifier,
            (!context_identifiers.is_empty()).then_some(node.as_slice()),
            tx,
        )
        .await
    }

    /// Queries with original SBOM CPE sources/distances, including an empty known node context.
    pub async fn query_with_node_context(
        &self,
        identifier: &IdentifierRef,
        node_cpes: &[NodeCpe],
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Assertion>, Error> {
        self.query_scoped(identifier, Some(node_cpes), tx).await
    }

    /// Shares matching while distinguishing context-free queries from known node context.
    async fn query_scoped(
        &self,
        identifier: &IdentifierRef,
        node: Option<&[NodeCpe]>,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Assertion>, Error> {
        Ok(self
            .query_candidates(&[(identifier.clone(), Vec::new())], node, tx)
            .await?
            .into_iter()
            .next()
            .unwrap_or_default())
    }

    /// Batch-match candidates and scope both stored and transient evidence identically.
    ///
    /// Transient assertions must already apply to their exact candidate. Neither assertions nor
    /// scoped results are persisted or cached; candidate indices keep deduplication target-local.
    pub(crate) async fn query_candidates(
        &self,
        candidates: &[(IdentifierRef, Vec<Assertion>)],
        node: Option<&[NodeCpe]>,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Vec<Assertion>>, Error> {
        Self::scope_candidates(self.match_candidates(candidates, tx).await?, node, tx).await
    }

    /// Extract raw candidate evidence once, applying normal qualifier eligibility to supplements.
    pub(crate) async fn match_candidates(
        &self,
        candidates: &[(IdentifierRef, Vec<Assertion>)],
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Vec<Assertion>>, Error> {
        let identifiers = candidates
            .iter()
            .map(|(identifier, _)| vec![identifier.clone()])
            .collect::<Vec<_>>();
        let mut assertions = Vec::new();
        for (index, (identifier, supplements)) in candidates.iter().enumerate() {
            for assertion in supplements {
                if identifier.kind == IdentifierKind::Purl {
                    let (Ok(target), Ok(source)) = (
                        identifier.value.parse::<Purl>(),
                        assertion.matched_value.identifier.parse::<Purl>(),
                    ) else {
                        continue;
                    };
                    if !Ecosystem::of(&target.ty, target.namespace.as_deref())
                        .qualifiers_match(&target.qualifiers, &source.qualifiers)
                    {
                        continue;
                    }
                }
                assertions.push((index, assertion.clone()));
            }
        }
        for extractor in &self.extractors {
            assertions.extend(
                extractor
                    .match_identifiers(&identifiers, tx)
                    .await?
                    .into_iter()
                    .map(|matched| (matched.component, matched.assertion)),
            );
        }
        let mut groups = vec![Vec::new(); candidates.len()];
        for (index, assertion) in assertions {
            if let Some(group) = groups.get_mut(index) {
                group.push(assertion);
            }
        }
        Ok(groups)
    }

    /// Reapply product context independently to a prepared, unscoped batch without re-extraction.
    pub(crate) async fn scope_candidates(
        candidates: Vec<Vec<Assertion>>,
        node: Option<&[NodeCpe]>,
        tx: &DatabaseTransaction,
    ) -> Result<Vec<Vec<Assertion>>, Error> {
        let count = candidates.len();
        let assertions = candidates
            .into_iter()
            .enumerate()
            .flat_map(|(index, assertions)| {
                assertions
                    .into_iter()
                    .map(move |assertion| (index, assertion))
            })
            .collect::<Vec<_>>();
        // Preserve the existing context-free query semantics. With supplied context, apply
        // the same compatibility and confidence calculation used during SBOM extraction.
        let contexts = context::load_contexts(
            assertions
                .iter()
                .filter_map(|(_, assertion)| assertion.context_id),
            tx,
        )
        .await?;
        let mut groups = (0..count)
            .map(|_| Vec::<(Assertion, BTreeSet<SourceAssertionRef>)>::new())
            .collect::<Vec<_>>();
        for (index, mut assertion) in assertions {
            if let Some(node) = node {
                let scope = context::scope(
                    assertion.context_id.and_then(|id| contexts.get(&id)),
                    node,
                    &[],
                    assertion.requires_context,
                );
                if scope == Scope::Dropped {
                    continue;
                }
                if let Some(factor) = scope.factor() {
                    assertion.apply(factor);
                }
            } else if assertion.requires_context {
                continue;
            }
            assertion.context_id = None;
            let sources = std::mem::take(&mut assertion.source_assertions);
            let Some(group) = groups.get_mut(index) else {
                continue;
            };
            // Only one candidate's assertions can merge. Keep sources aside to compare without cloning.
            match group
                .iter_mut()
                .find(|(existing, _)| *existing == assertion)
            {
                Some((_, existing)) => existing.extend(sources),
                None => group.push((assertion, sources)),
            }
        }
        Ok(groups
            .into_iter()
            .map(|group| {
                group
                    .into_iter()
                    .map(|(mut assertion, sources)| {
                        assertion.source_assertions = sources;
                        assertion
                    })
                    .collect()
            })
            .collect())
    }
}

/// Estimate the owned payload, including variable-length provenance and version ranges.
fn advisory_match_bytes(matched: &NodeMatch) -> usize {
    let assertion = &matched.assertion;
    let value = &assertion.matched_value;
    size_of::<NodeMatch>()
        + matched.node.node_id.capacity()
        + assertion.vulnerability_id.capacity()
        + assertion.source_assertions.len() * (size_of::<SourceAssertionRef>() + 16)
        + assertion.factors.capacity() * size_of::<crate::model::ConfidenceFactor>()
        + assertion
            .factors
            .iter()
            .map(|factor| match &factor.reason {
                ConfidenceReason::Rule { rule } => rule.capacity(),
                _ => 0,
            })
            .sum::<usize>()
        + value.identifier.capacity()
        + value.ranges.capacity() * size_of::<crate::model::MatchedRange>()
        + value
            .ranges
            .iter()
            .map(|range| {
                range.scheme.capacity()
                    + range
                        .low
                        .as_ref()
                        .map_or(0, |bound| bound.version.capacity())
                    + range
                        .high
                        .as_ref()
                        .map_or(0, |bound| bound.version.capacity())
            })
            .sum::<usize>()
        + value.source_provider.as_ref().map_or(0, |provider| {
            provider.name.as_ref().map_or(0, String::capacity)
                + provider.identifiers.capacity() * size_of::<String>()
                + provider
                    .identifiers
                    .iter()
                    .map(String::capacity)
                    .sum::<usize>()
        })
}

/// The default number of identifiers an SBOM is matched with at once.
///
/// Bounds the matches held in memory: a large SBOM matches tens of millions of assertions before
/// scoping, as context-dependent and fallback assertions are only dropped by the [`Scoper`].
const CHUNK: usize = 5_000;

/// Split the identifiers of an SBOM into chunks of about `size` identifiers.
///
/// The identifiers of a node stay in one chunk, as the [`EvidenceWriter`] merges the evidence of
/// a node in memory (its confidence and ranges), and only its source assertions when writing.
/// Nodes are ordered by their identifiers, so a chunk covers few packages, and a package is
/// looked up by few chunks.
fn node_chunks(identifiers: Vec<NodeIdentifier>, size: usize) -> Vec<Vec<NodeIdentifier>> {
    let mut nodes = BTreeMap::<NodeRef, Vec<NodeIdentifier>>::new();
    for identifier in identifiers {
        nodes
            .entry(identifier.node.clone())
            .or_default()
            .push(identifier);
    }
    let mut nodes = nodes.into_values().collect::<Vec<_>>();
    for node in &mut nodes {
        node.sort_by(|a, b| a.identifier.value.cmp(&b.identifier.value));
    }
    fn first(node: &[NodeIdentifier]) -> Option<&str> {
        node.first().map(|i| i.identifier.value.as_str())
    }
    nodes.sort_by(|a, b| first(a).cmp(&first(b)));

    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    for node in nodes {
        chunk.extend(node);
        if chunk.len() >= size {
            chunks.push(take(&mut chunk));
        }
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    chunks
}

/// Match one chunk of an SBOM's identifiers, and write the evidence in range and scope.
///
/// The matches are written whenever about `match_batch` are held, after all matches of a node.
/// Returns the number of evidence entries written.
#[instrument(
    skip_all,
    fields(
        extractor = extractor.id(),
        chunk = position.0,
        chunks = position.1,
        identifiers = chunk.len(),
        matches = field::Empty,
        in_range = field::Empty,
        evidence = field::Empty,
        writes = field::Empty,
    ),
    err(level = tracing::Level::INFO)
)]
async fn extract_chunk(
    extractor: &dyn Extractor,
    chunk: Vec<NodeIdentifier>,
    position: (usize, usize),
    scoper: &mut Scoper,
    match_batch: usize,
    target: Target<'_>,
) -> Result<usize, Error> {
    let span = Span::current();
    // the identifiers of a node are next to each other, see `node_chunks`
    let mut nodes = Vec::<NodeRef>::new();
    let mut components = Vec::<Vec<IdentifierRef>>::new();
    for NodeIdentifier { node, identifier } in chunk {
        match (nodes.last(), components.last_mut()) {
            (Some(last), Some(identifiers)) if *last == node => identifiers.push(identifier),
            _ => {
                nodes.push(node);
                components.push(vec![identifier]);
            }
        }
    }
    let mut writer = StreamWriter::new(&nodes, scoper, match_batch, target);
    extractor
        .match_parts(&components, &mut writer, target.tx)
        .await?;
    writer.flush().await?;

    span.record("matches", writer.matches);
    span.record("in_range", writer.in_range);
    span.record("evidence", writer.evidence);
    span.record("writes", writer.writes);
    Ok(writer.evidence)
}

async fn next_advisory_node(
    stream: &mut AdvisoryMatches<'_>,
) -> Result<Option<Vec<NodeMatch>>, Error> {
    while let Some(group) = stream.try_next().await? {
        if !group.is_empty() {
            return Ok(Some(group));
        }
    }
    Ok(None)
}

async fn write_advisory_batch(
    mut batch: Vec<NodeMatch>,
    last_locked: &mut Option<Uuid>,
    scoper: &mut Scoper,
    target: Target<'_>,
    lookup: &mut AdvisoryLookup<'_>,
) -> Result<usize, Error> {
    // All cursors are merged in SBOM UUID order. Preserve parent-before-metadata
    // locking for each batch, and hold the locks until extraction commits.
    let previously_locked = *last_locked;
    let mut sboms = batch
        .iter()
        .map(|matched| matched.node.sbom_id)
        .filter(|id| previously_locked.is_none_or(|locked| *id > locked))
        .collect::<Vec<_>>();
    sboms.dedup();
    let locked = if sboms.is_empty() {
        Vec::new()
    } else {
        lock_advisory_sboms(target.tx, sboms, lookup.advisory).await?
    };
    if let Some(&last) = locked.last() {
        lookup.load(&locked).await?;
        *last_locked = Some(last);
    }
    // The cursors can still see an SBOM deleted before this batch acquired its locks.
    batch.retain(|matched| {
        let id = matched.node.sbom_id;
        previously_locked == Some(id) || locked.binary_search(&id).is_ok()
    });
    if batch.is_empty() {
        return Ok(0);
    }

    let members = members(
        batch.iter().map(|matched| matched.node.clone()).collect(),
        target.tx,
    )
    .await?;
    let matches = batch
        .into_iter()
        .filter(|matched| !members.contains(&matched.node))
        .map(|NodeMatch { node, assertion }| (node, Arc::new(assertion)))
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return Ok(0);
    }
    let matches = retain_in_range(matches, target.tx).await?;
    let target = Target {
        contexts: lookup.contexts(),
        ..target
    };
    let count = write_scoped(matches, scoper, target).await?;
    scoper.forget_nodes();
    Ok(count)
}

/// Writes the evidence of matches handed over in parts, whenever about `match_batch` are held,
/// and only after all matches of a node.
struct StreamWriter<'a> {
    nodes: &'a [NodeRef],
    scoper: &'a mut Scoper,
    match_batch: usize,
    target: Target<'a>,
    /// The matches not written yet, of complete nodes only: a node (index) and the assertions of
    /// its part, shared by the nodes of the part instead of a copy each.
    pending: Vec<(usize, Arc<[Arc<Assertion>]>)>,
    /// The number of pending matches.
    held: usize,
    matches: usize,
    in_range: usize,
    evidence: usize,
    writes: usize,
}

impl<'a> StreamWriter<'a> {
    fn new(
        nodes: &'a [NodeRef],
        scoper: &'a mut Scoper,
        match_batch: usize,
        target: Target<'a>,
    ) -> Self {
        Self {
            nodes,
            scoper,
            match_batch,
            target,
            pending: Vec::new(),
            held: 0,
            matches: 0,
            in_range: 0,
            evidence: 0,
            writes: 0,
        }
    }

    /// Write the evidence of the pending matches, and forget what was loaded for their nodes.
    async fn flush(&mut self) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = take(&mut self.pending);
        self.held = 0;
        let nodes = self.nodes;
        // shared: only the matches in scope are copied, into the evidence
        let matches = pending
            .into_iter()
            .filter_map(|(node, assertions)| Some((Arc::new(nodes.get(node)?.clone()), assertions)))
            .flat_map(|(node, assertions)| {
                (0..assertions.len())
                    .filter_map(move |index| Some((node.clone(), assertions.get(index)?.clone())))
            })
            .collect::<Vec<_>>();
        let matches = retain_in_range(matches, self.target.tx).await?;
        self.in_range += matches.len();
        self.evidence += write_scoped(matches, self.scoper, self.target).await?;
        self.writes += 1;
        // the matches of a node are complete, so what's loaded for it isn't needed again
        self.scoper.forget_nodes();
        Ok(())
    }
}

#[async_trait::async_trait]
impl MatchSink for StreamWriter<'_> {
    async fn accept(&mut self, part: MatchPart) -> Result<(), Error> {
        let assertions = part
            .assertions
            .into_iter()
            .map(Arc::new)
            .collect::<Arc<[_]>>();
        // a part has all matches of its components: write after any of them, not within one
        for component in part.components {
            if component >= self.nodes.len() {
                continue;
            }
            self.pending.push((component, assertions.clone()));
            self.held += assertions.len();
            self.matches += assertions.len();
            if self.held >= self.match_batch {
                self.flush().await?;
            }
        }
        Ok(())
    }
}

/// Scope matches by their contexts, and write the evidence of the remaining ones.
///
/// Returns the number of evidence entries written.
/// The assertions are shared: only the ones in scope are copied. The scoping and merging run on a
/// worker thread (see [`on_worker`]), the loading and writing here.
async fn write_scoped<N>(
    matches: Vec<(N, Arc<Assertion>)>,
    scoper: &mut Scoper,
    target: Target<'_>,
) -> Result<usize, Error>
where
    N: Borrow<NodeRef> + Send + 'static,
{
    scoper
        .prepare(
            matches
                .iter()
                .map(|(node, assertion)| (node.borrow(), assertion.as_ref())),
            target.tx,
        )
        .await?;

    let moved = take(scoper);
    let parent = Span::current();
    let (moved, writer) = on_worker(move || {
        let scope_span = info_span!(
            parent: &parent,
            "scoping and merging evidence",
            scope_calls = matches.len(),
            distinct_scope_inputs = field::Empty,
            scope_cache_hits = field::Empty,
            scope_cache_misses = field::Empty,
        );
        let _entered = scope_span.enter();
        if !scope_span.is_disabled() {
            // Borrow node IDs and release the set before constructing evidence.
            let _counting = info_span!("counting scope inputs").entered();
            let distinct = matches
                .iter()
                .map(|(node, assertion)| {
                    let node: &NodeRef = node.borrow();
                    (node, assertion.context_id, assertion.requires_context)
                })
                .collect::<HashSet<_>>()
                .len();
            scope_span.record("distinct_scope_inputs", distinct);
        }
        let scoper = moved;
        let mut cache = FlushScopeCache::new(&scoper);
        let mut writer = EvidenceWriter::new();
        for (node, assertion) in matches {
            let node = node.borrow();
            let scope = cache.scope(node, &assertion);
            if matches!(scope, Scope::Dropped) {
                continue;
            }
            let mut assertion = Arc::unwrap_or_clone(assertion);
            if let Some(factor) = scope.factor() {
                assertion.apply(factor);
            }
            match scope {
                Scope::Dropped => {}
                Scope::Unscoped { .. } => writer.add(node, assertion)?,
                Scope::Matched { links, .. } => writer.add_in_context(node, assertion, links)?,
                Scope::Unconfirmed { link, .. } => {
                    writer.add_in_context(node, assertion, vec![link])?
                }
            }
        }
        scope_span.record("scope_cache_hits", cache.hits);
        scope_span.record("scope_cache_misses", cache.misses);
        Ok((scoper, writer))
    })
    .await?;
    *scoper = moved;
    writer.write(target).await
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::model::{
        ConfidenceFactor, ConfidenceReason, IdentifierKind, MatchedRange, MatchedValue,
    };
    use sea_orm::{ActiveModelTrait, EntityTrait, FromQueryResult, Set, TransactionTrait};
    use std::time::{Duration, Instant};
    use test_context::test_context;
    use trustify_common::{cpe::Cpe, db::sql};
    use trustify_entity::{
        assertion_context::{self, AssertionContextCategory},
        assertion_context_identifier::{self, ContextIdentifierKind},
        correlation_evidence::AssertionStatus,
        correlation_evidence_context::ContextSource,
        cpe,
    };
    use trustify_test_context::TrustifyContext;

    fn identifier(node: &str, value: &str) -> NodeIdentifier {
        NodeIdentifier {
            node: NodeRef {
                sbom_id: Uuid::nil(),
                node_id: node.into(),
            },
            identifier: IdentifierRef {
                kind: IdentifierKind::Purl,
                value: value.into(),
            },
        }
    }

    fn scoped_assertion(source: u128) -> Assertion {
        Assertion {
            extractor: "purl",
            advisory_id: Uuid::nil(),
            vulnerability_id: "CVE-2099-2829".into(),
            status: AssertionStatus::Fixed,
            confidence: 1.0,
            factors: Vec::new(),
            matched_value: MatchedValue::new("pkg:generic/candidate@1.0.0"),
            context_id: None,
            requires_context: false,
            version_range_id: None,
            source_assertions: BTreeSet::from([SourceAssertionRef::Purl(Uuid::from_u128(source))]),
        }
    }

    #[test]
    fn scope_cache_keys_and_bypass() {
        let scoper = Scoper::default();
        let mut cache = FlushScopeCache::new(&scoper);
        let node = identifier("node", "pkg:cargo/sample").node;
        let mut assertion = scoped_assertion(1);
        assertion.context_id = None;
        for required in [false, true] {
            assertion.requires_context = required;
            assert_eq!(
                cache.scope(&node, &assertion),
                scoper.scope(&node, &assertion)
            );
        }
        assert_eq!((cache.hits, cache.misses), (0, 0));

        assertion.context_id = Some(Uuid::from_u128(1));
        for required in [false, true, false, true] {
            assertion.requires_context = required;
            assert_eq!(
                cache.scope(&node, &assertion),
                scoper.scope(&node, &assertion)
            );
        }
        assert_eq!((cache.hits, cache.misses), (2, 2));
        let other = NodeRef {
            sbom_id: Uuid::from_u128(2),
            ..node.clone()
        };
        cache.scope(&other, &assertion);
        assertion.context_id = Some(Uuid::from_u128(3));
        cache.scope(&node, &assertion);
        assert_eq!((cache.hits, cache.misses), (2, 4));
    }

    /// Equal assertions merge their sources within one candidate, never across candidates.
    #[test_context(TrustifyContext)]
    #[test_log::test(actix_web::test)]
    async fn scoped_candidates_preserve_sources_and_isolation(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        let tx = ctx.db.begin().await?;
        let mut merged = scoped_assertion(1);
        merged
            .source_assertions
            .extend(scoped_assertion(2).source_assertions);
        let groups = Extractors::scope_candidates(
            vec![
                vec![
                    scoped_assertion(1),
                    scoped_assertion(2),
                    scoped_assertion(1),
                ],
                vec![scoped_assertion(3)],
                Vec::new(),
            ],
            Some(&[]),
            &tx,
        )
        .await?;
        assert_eq!(
            groups,
            vec![vec![merged], vec![scoped_assertion(3)], vec![]]
        );
        Ok(())
    }

    /// Distinct matching contexts normalize before deduplication, retaining candidate-local sources.
    #[test_context(TrustifyContext)]
    #[test_log::test(actix_web::test)]
    async fn scoped_candidates_merge_after_context_normalization(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        let product = "cpe:/a:example:normalization-product:1.0".parse::<Cpe>()?;
        let tx = ctx.db.begin().await?;
        let product = cpe::ActiveModel::from(product).insert(&tx).await?;
        let context_ids = [Uuid::new_v4(), Uuid::new_v4()];
        let categories = [
            AssertionContextCategory::DefaultComponentOf,
            AssertionContextCategory::InstalledOn,
        ];
        assertion_context::Entity::insert_many(context_ids.into_iter().zip(categories).map(
            |(id, category)| assertion_context::ActiveModel {
                id: Set(id),
                category: Set(Some(category)),
                name: Set("Normalization Product".into()),
            },
        ))
        .exec(&tx)
        .await?;
        assertion_context_identifier::Entity::insert_many(context_ids.into_iter().map(
            |context_id| assertion_context_identifier::ActiveModel {
                context_id: Set(context_id),
                kind: Set(ContextIdentifierKind::Cpe),
                value: Set(product.to_string()),
                cpe_id: Set(Some(product.id)),
            },
        ))
        .exec(&tx)
        .await?;
        assert_ne!(context_ids[0], context_ids[1]);
        let node = [NodeCpe {
            cpe: product,
            source: ContextSource::Node,
            distance: 0,
        }];

        let mut first = scoped_assertion(1);
        first.context_id = Some(context_ids[0]);
        first.requires_context = true;
        let mut second = first.clone();
        second.context_id = Some(context_ids[1]);
        second.source_assertions = scoped_assertion(2).source_assertions;
        let mut other_candidate = second.clone();
        other_candidate.source_assertions = scoped_assertion(3).source_assertions;

        let mut merged = first.clone();
        merged.context_id = None;
        merged.apply(ConfidenceFactor::new(
            ConfidenceReason::ProductConfirmed {
                source: ContextSource::Node.into(),
                distance: 0,
                source_factor: Some(1.0),
                wildcard_factor: Some(1.0),
            },
            1.0,
        ));
        merged
            .source_assertions
            .extend(second.source_assertions.iter().copied());
        let mut separate = merged.clone();
        separate.source_assertions = other_candidate.source_assertions.clone();

        let groups = Extractors::scope_candidates(
            vec![vec![first, second], vec![other_candidate], Vec::new()],
            Some(&node),
            &tx,
        )
        .await?;
        assert_eq!(groups, vec![vec![merged], vec![separate], vec![]]);
        Ok(())
    }

    /// Bounds cross-candidate deduplication work; kept out of CI because it measures elapsed time.
    #[test_context(TrustifyContext)]
    #[test_log::test(actix_web::test)]
    #[ignore = "timing-sensitive scaling check; run explicitly"]
    async fn scoped_candidates_scale_across_candidates(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        let tx = ctx.db.begin().await?;
        let candidates = (0..8_000)
            .map(|_| vec![scoped_assertion(1), scoped_assertion(2)])
            .collect();
        let start = Instant::now();
        let groups = Extractors::scope_candidates(candidates, Some(&[]), &tx).await?;
        let elapsed = start.elapsed();
        assert_eq!(groups.len(), 8_000);
        assert!(
            groups
                .iter()
                .all(|group| group.len() == 1 && group[0].source_assertions.len() == 2)
        );
        eprintln!("Scoped 16,000 assertions across 8,000 candidates in {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "cross-candidate deduplication took {elapsed:?}"
        );
        Ok(())
    }

    /// A node's identifiers stay together, and nodes are ordered by their identifiers.
    #[test]
    fn chunks_keep_nodes_together() {
        let chunks = node_chunks(
            vec![
                identifier("a", "pkg:rpm/redhat/zlib@1"),
                identifier("b", "pkg:rpm/redhat/kernel@2"),
                identifier("a", "pkg:rpm/redhat/zlib@1?arch=x86_64"),
                identifier("c", "pkg:rpm/redhat/kernel@1"),
                identifier("b", "pkg:rpm/redhat/kernel@2?arch=x86_64"),
            ],
            2,
        );
        assert_eq!(
            chunks,
            vec![
                vec![
                    identifier("c", "pkg:rpm/redhat/kernel@1"),
                    identifier("b", "pkg:rpm/redhat/kernel@2"),
                    identifier("b", "pkg:rpm/redhat/kernel@2?arch=x86_64"),
                ],
                vec![
                    identifier("a", "pkg:rpm/redhat/zlib@1"),
                    identifier("a", "pkg:rpm/redhat/zlib@1?arch=x86_64"),
                ],
            ]
        );
    }

    /// A row of evidence, as written.
    #[derive(Debug, PartialEq, FromQueryResult)]
    struct EvidenceRow {
        node_id: String,
        confidence: f64,
        matched_value: Option<serde_json::Value>,
    }

    /// The evidence of an SBOM, as written.
    async fn evidence(sbom_id: Uuid, tx: &DatabaseTransaction) -> anyhow::Result<Vec<EvidenceRow>> {
        Ok(EvidenceRow::find_by_statement(sql(
            "SELECT node_id, confidence, matched_value FROM correlation_evidence_detail WHERE sbom_id = $1 ORDER BY id",
            vec![sbom_id.into()],
        ))
        .all(tx)
        .await?)
    }

    /// The matches of a node are written together, also when they exceed the batch: two matches
    /// of the same evidence are merged (all of their ranges) before writing, which writing them
    /// one by one would lose.
    #[test_context(TrustifyContext)]
    #[test_log::test(actix_web::test)]
    async fn writes_the_matches_of_a_node_together(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = Uuid::parse_str(
            &ctx.ingest_document(
                "scenarios/S5_positive_baseline_openssl_el8/sbom_openssl_el8_below-fix.cdx.json",
            )
            .await?
            .id,
        )?;
        ctx.ingest_document("scenarios/S5_positive_baseline_openssl_el8/vex/CVE-2023-0215.json.xz")
            .await?;

        let tx = ctx.db.begin().await?;
        // the identifiers of each node, judged together like `extract_chunk` does
        let mut by_node = BTreeMap::<NodeRef, Vec<IdentifierRef>>::new();
        for id in PurlExtractor.sbom_identifiers(sbom_id, None, &tx).await? {
            by_node.entry(id.node).or_default().push(id.identifier);
        }
        let (all_nodes, components): (Vec<_>, Vec<_>) = by_node.into_iter().unzip();
        let matches = PurlExtractor.match_identifiers(&components, &tx).await?;
        // a match in the scope of its node, so its evidence is written
        let mut scoper = Scoper::default();
        scoper
            .prepare(
                matches
                    .iter()
                    .map(|m| (&all_nodes[m.component], &m.assertion)),
                &tx,
            )
            .await?;
        let matched = matches
            .into_iter()
            .find(|m| {
                !matches!(
                    scoper.scope(&all_nodes[m.component], &m.assertion),
                    Scope::Dropped
                )
            })
            .ok_or_else(|| anyhow::anyhow!("no match in scope"))?;
        let nodes = vec![all_nodes[matched.component].clone()];
        // the same evidence, found once more with another range
        let found = matched.assertion.clone();
        let mut again = matched.assertion;
        let other = MatchedRange {
            scheme: "rpm".into(),
            low: None,
            high: None,
        };
        again.matched_value.ranges = vec![other.clone()];
        tx.rollback().await?;

        let mut written = Vec::new();
        for match_batch in [usize::MAX, 1] {
            let tx = ctx.db.begin().await?;
            let mut scoper = Scoper::default();
            let mut writer =
                StreamWriter::new(&nodes, &mut scoper, match_batch, Target::transaction(&tx));
            writer
                .accept(MatchPart {
                    components: vec![0],
                    assertions: vec![found.clone(), again.clone()],
                })
                .await?;
            writer.flush().await?;
            let counts = (
                writer.matches,
                writer.in_range,
                writer.evidence,
                writer.writes,
            );
            written.push((counts, evidence(sbom_id, &tx).await?));
            tx.rollback().await?;
        }

        let [(_, at_once), (counts, batched)] = written.as_slice() else {
            anyhow::bail!("two runs");
        };
        assert_eq!((*counts, batched), ((2, 2, 1, 1), at_once));
        let mut ranges = found.matched_value.ranges;
        ranges.push(other);
        ranges.sort();
        assert_eq!(
            at_once
                .iter()
                .map(|e| {
                    e.matched_value
                        .clone()
                        .map(serde_json::from_value::<MatchedValue>)
                        .transpose()
                        .map(|value| value.map(|value| value.ranges))
                })
                .collect::<Result<Vec<_>, _>>()?,
            vec![Some(ranges)]
        );
        Ok(())
    }
}
