use super::{Assertion, NodeRef, SourceAssertionRef, context::ContextLink};
use crate::{
    error::Error,
    model::{ConfidenceFactor, ConfidenceReason, ContextSource, StreamRelation},
};
use sea_orm::{
    ActiveEnum, ConnectionTrait, DatabaseConnection, DatabaseTransaction, FromQueryResult,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry},
    hash::{Hash, Hasher},
};
use tracing::{Instrument, field, info_span};
use trustify_common::db::sql;
use trustify_entity::{
    correlation_evidence, correlation_evidence_context,
    correlation_evidence_context::ContextSource as StoredContextSource,
};
use uuid::Uuid;

/// Root namespace for evidence IDs, combined with the evidence type.
const EVIDENCE_NAMESPACE: Uuid = Uuid::from_bytes([
    0xd1, 0x9e, 0x57, 0xa3, 0x2b, 0x4c, 0x6d, 0x8e, 0x9f, 0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5, 0x06,
]);

const EVIDENCE_BATCH_SIZE: usize = 5_000;

/// The wire format uses one integer slot per row. Each distinct set is
/// transferred once in BTreeSet order as parallel slot, kind and UUID arrays.
#[derive(Default)]
struct SourceBatch {
    rows: Vec<i32>,
    slots: Vec<i32>,
    kinds: Vec<i16>,
    ids: Vec<Uuid>,
}

impl SourceBatch {
    fn encode<'a>(
        sets: impl Iterator<Item = &'a BTreeSet<SourceAssertionRef>>,
    ) -> Result<Self, Error> {
        let mut batch = Self::default();
        let mut known = HashMap::new();
        for sources in sets {
            let slot = i32::try_from(known.len())?;
            match known.entry(sources) {
                Entry::Occupied(entry) => batch.rows.push(*entry.get()),
                Entry::Vacant(entry) => {
                    entry.insert(slot);
                    batch.rows.push(slot);
                    for source in sources {
                        let (kind, id) = match *source {
                            SourceAssertionRef::Purl(id) => (1, id),
                            SourceAssertionRef::Cpe(id) => (2, id),
                            SourceAssertionRef::Digest(id) => (3, id),
                            SourceAssertionRef::ProductIdentifier(id) => (4, id),
                        };
                        batch.slots.push(slot);
                        batch.kinds.push(kind);
                        batch.ids.push(id);
                    }
                }
            }
        }
        Ok(batch)
    }
}

fn source_sets(slots: usize) -> String {
    let kinds = slots + 1;
    let ids = slots + 2;
    format!(
        "WITH source_sets AS MATERIALIZED (
        SELECT slot, jsonb_agg(jsonb_build_object(
            'kind', (ARRAY['purl','cpe','digest','product_identifier'])[kind], 'id', id)
            ORDER BY pos) AS sources
        FROM unnest(${slots}::int[], ${kinds}::smallint[], ${ids}::uuid[])
             WITH ORDINALITY AS s(slot, kind, id, pos)
        GROUP BY slot
    ) "
    )
}

// Filter unchanged rows before INSERT: ON CONFLICT DO UPDATE would lock them even if its WHERE
// clause rejected the update. Compare sources as sets, since a previous merge can reorder them.
// Keep the conflict check for a row that changes between the initial lookup and the upsert.
const INSERT_EVIDENCE: &str = r#"
INSERT INTO correlation_evidence_row
    (id, sbom_id, node_id, advisory_id, vulnerability_id, status, confidence, extractor,
     matched_value_id, confidence_factors_id, context_set_id, source_assertions, created_at)
SELECT incoming.id, incoming.sbom_id, incoming.node_id, incoming.advisory_id,
       incoming.vulnerability_id, incoming.status::assertion_status, incoming.confidence,
       incoming.extractor, nullif(incoming.matched_value_id, '')::uuid,
       incoming.confidence_factors_id, nullif(incoming.context_set_id, '')::uuid,
       src.sources, incoming.created_at
FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[], $5::text[], $6::text[],
            $7::double precision[], $8::text[], $9::text[], $10::uuid[], $11::text[],
            $12::int[], $13::timestamptz[])
    AS incoming(id, sbom_id, node_id, advisory_id, vulnerability_id, status, confidence, extractor,
                matched_value_id, confidence_factors_id, context_set_id, source_slot, created_at)
LEFT JOIN source_sets src ON src.slot = incoming.source_slot
"#;

const FILTER_UNCHANGED: &str = r#"
LEFT JOIN LATERAL (
    SELECT id, source_assertions FROM correlation_evidence_row WHERE id = incoming.id OFFSET 0
) existing ON TRUE
WHERE existing.id IS NULL OR (
    existing.source_assertions <> src.sources AND EXISTS (
        SELECT jsonb_array_elements(src.sources)
        EXCEPT
        SELECT jsonb_array_elements(existing.source_assertions)
    )
)
"#;

const MERGE_EVIDENCE: &str = r#"
ORDER BY incoming.id
ON CONFLICT (id) DO UPDATE SET source_assertions = (
    SELECT COALESCE(jsonb_agg(source ORDER BY source), '[]'::jsonb)
    FROM (
        SELECT DISTINCT source
        FROM jsonb_array_elements(
            correlation_evidence_row.source_assertions || EXCLUDED.source_assertions
        ) AS sources(source)
    ) AS distinct_sources
)
WHERE correlation_evidence_row.source_assertions <> EXCLUDED.source_assertions AND EXISTS (
    SELECT jsonb_array_elements(EXCLUDED.source_assertions)
    EXCEPT
    SELECT jsonb_array_elements(correlation_evidence_row.source_assertions)
)
"#;

// Retain the previous seven-column VALUES insert's maximum rows per batch.
const CONTEXT_BATCH_SIZE: usize = 9_343;

const INSERT_CONTEXTS: &str = r#"
WITH incoming AS MATERIALIZED (
    SELECT *
    FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::integer[], $5::text[], $6::text[], $7::double precision[])
        WITH ORDINALITY AS contexts(evidence_id, context_id, source, distance, node_identifier, context_identifier, confidence, position)
), evidence_sets AS MATERIALIZED (
    SELECT ids.evidence_id, e.sbom_id, e.context_set_id
    FROM (SELECT DISTINCT evidence_id FROM incoming) ids
    CROSS JOIN LATERAL (
        SELECT sbom_id, context_set_id FROM {evidence}
        WHERE id = ids.evidence_id AND context_set_id IS NOT NULL OFFSET 0
    ) e
), shared_links AS MATERIALIZED (
    SELECT sets.sbom_id, sets.context_set_id, c.context_id, c.node_identifier, c.context_identifier
    FROM (SELECT DISTINCT sbom_id, context_set_id FROM evidence_sets) sets
    CROSS JOIN LATERAL (
        SELECT context_id, node_identifier, context_identifier
        FROM correlation_evidence_context_set_link
        WHERE sbom_id = sets.sbom_id AND set_id = sets.context_set_id OFFSET 0
    ) c
)
INSERT INTO correlation_evidence_context
    (evidence_id, context_id, source, distance, node_identifier, context_identifier, confidence)
SELECT i.evidence_id, i.context_id, i.source::correlation_context_source,
       i.distance, i.node_identifier, i.context_identifier, i.confidence
FROM incoming i
LEFT JOIN evidence_sets e ON e.evidence_id = i.evidence_id
WHERE NOT EXISTS (
    SELECT 1 FROM shared_links c WHERE c.sbom_id = e.sbom_id AND c.context_set_id = e.context_set_id
      AND c.context_id = i.context_id
      AND c.node_identifier = i.node_identifier AND c.context_identifier = i.context_identifier
)
ORDER BY i.position
ON CONFLICT (evidence_id, context_id, node_identifier, context_identifier) DO NOTHING
"#;

const INSERT_CONTEXT_SETS: &str = r#"
INSERT INTO correlation_evidence_context_set_link
    (sbom_id, set_id, context_id, source, distance, node_identifier, context_identifier, confidence)
SELECT sets.sbom_id, sets.id, (link->>0)::uuid, (link->>1)::correlation_context_source,
       (link->>2)::integer, link->>3, link->>4, (link->>5)::double precision
FROM unnest($1::uuid[], $2::uuid[], $3::text[]) AS sets(sbom_id, id, links)
CROSS JOIN LATERAL jsonb_array_elements(sets.links::jsonb) AS item(link)
ON CONFLICT (sbom_id, set_id, context_id, node_identifier, context_identifier) DO NOTHING
"#;

// The details of evidence (matched values, confidence factors), stored once per distinct value
// under the ID the database derives from it. Returns the ID of each input value. Inserted in the
// order of their IDs, as concurrent writers may insert the same values. `{table}` is one of the
// detail tables, never user input.
const STORE_DETAILS: &str = r#"
WITH input AS (
    SELECT key, key::jsonb AS value FROM unnest($1::text[]) AS t(key)
), stored AS (
    INSERT INTO {table} (id, value)
    SELECT correlation_detail_id(value), value FROM input ORDER BY 1
    ON CONFLICT (id) DO NOTHING
)
SELECT key, correlation_detail_id(value) AS id FROM input
"#;

/// The number of distinct details stored with one statement.
const DETAIL_BATCH_SIZE: usize = 10_000;

/// A table of evidence details, see [`STORE_DETAILS`].
#[derive(Clone, Copy)]
enum DetailTable {
    MatchedValue,
    ConfidenceFactors,
}

impl DetailTable {
    fn name(self) -> &'static str {
        match self {
            Self::MatchedValue => "correlation_matched_value",
            Self::ConfidenceFactors => "correlation_confidence_factors",
        }
    }
}

#[derive(FromQueryResult)]
struct StoredDetail {
    key: String,
    id: Uuid,
}

#[derive(Clone, Copy)]
pub(super) enum ContextStorage {
    Individual,
    /// A full refresh has removed the SBOM's previous evidence.
    Refresh,
    /// Share initial links within one advisory and SBOM. The extraction worker locks the
    /// advisory row against deletion, keeping that advisory's reusable sets alive.
    /// Subsequent writes may only add links to existing evidence.
    Advisory {
        id: Uuid,
        has_existing: bool,
    },
}

/// Where evidence is written to.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    /// The transaction of the extraction, for the evidence and its contexts.
    pub tx: &'a DatabaseTransaction,
    /// A connection outside the transaction, for the details shared by all evidence (see
    /// [`STORE_DETAILS`]), `None` to store them in the transaction.
    ///
    /// Stored in a transaction, a detail would hold up any other extraction storing the same
    /// value, until the transaction ends. Committed right away, a detail outlives an extraction
    /// failing later, until the unreferenced details are removed.
    pub details: Option<&'a DatabaseConnection>,
    pub(super) contexts: ContextStorage,
}

impl<'a> Target<'a> {
    /// Write all of it in the transaction.
    pub fn transaction(tx: &'a DatabaseTransaction) -> Self {
        Self {
            tx,
            details: None,
            contexts: ContextStorage::Individual,
        }
    }
}

/// A piece of evidence, with the contexts it was matched in.
struct Pending {
    node: NodeRef,
    assertion: Assertion,
    links: Vec<ContextLink>,
}

type ContextKey<'a> = (Uuid, &'a str, &'a str, StoredContextSource, u32, u64);

fn context_key(link: &ContextLink) -> ContextKey<'_> {
    (
        link.context_id,
        &link.node_identifier,
        &link.context_identifier,
        link.source,
        link.distance,
        link.confidence.to_bits(),
    )
}

fn context_identity(link: &ContextLink) -> (Uuid, &str, &str) {
    (
        link.context_id,
        &link.node_identifier,
        &link.context_identifier,
    )
}

/// Canonicalize the old conflict key first. Stable sorting keeps the first link for each
/// key, as the old `ON CONFLICT DO NOTHING` insert did. Hash the exact stored fields, not
/// the evidence ID or the wildcard multiplier (already recorded in the confidence factors).
async fn store_context_sets(
    evidence: &BTreeMap<Uuid, Pending>,
    target: Target<'_>,
    existing: &HashMap<Uuid, ExistingEvidence>,
) -> Result<HashMap<Uuid, Uuid>, Error> {
    let namespace = Uuid::from_bytes([
        0xfd, 0x35, 0x7d, 0x1d, 0xb8, 0x45, 0x4a, 0xbc, 0x92, 0xa0, 0x2b, 0xb6, 0x02, 0xef, 0xe1,
        0x31,
    ]);
    let namespace = match target.contexts {
        ContextStorage::Individual => return Ok(HashMap::new()),
        ContextStorage::Refresh => namespace,
        ContextStorage::Advisory { id, .. } => Uuid::new_v5(&namespace, id.as_bytes()),
    };
    let (by_evidence, payloads) = {
        let span = info_span!(
            "grouping evidence context sets",
            distinct_sets = field::Empty,
            evidence_with_contexts = field::Empty
        )
        .entered();
        let mut by_set = HashMap::<(Uuid, Vec<ContextKey<'_>>), Uuid>::new();
        let mut by_evidence = HashMap::new();
        let mut payloads = Vec::new();
        for (id, pending) in evidence {
            if pending.links.is_empty() || existing.contains_key(id) {
                continue;
            }
            let mut links: Vec<_> = pending.links.iter().collect();
            links.sort_by(|a, b| context_identity(a).cmp(&context_identity(b)));
            links.dedup_by(|a, b| context_identity(a) == context_identity(b));
            let key = links.iter().map(|link| context_key(link)).collect();
            let sbom = pending.node.sbom_id;
            let set = match by_set.entry((sbom, key)) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let stored = links
                        .into_iter()
                        .map(|link| {
                            Ok((
                                link.context_id,
                                link.source.to_value(),
                                i32::try_from(link.distance)?,
                                &link.node_identifier,
                                &link.context_identifier,
                                link.confidence.to_string(),
                            ))
                        })
                        .collect::<Result<Vec<_>, Error>>()?;
                    let json = serde_json::to_string(&stored).map_err(Error::MatchedValue)?;
                    let set = Uuid::new_v5(&namespace, json.as_bytes());
                    payloads.push((sbom, set, json));
                    *entry.insert(set)
                }
            };
            by_evidence.insert(*id, set);
        }
        span.record("distinct_sets", payloads.len());
        span.record("evidence_with_contexts", by_evidence.len());
        (by_evidence, payloads)
    };
    let mut payloads = payloads.into_iter().peekable();
    while payloads.peek().is_some() {
        let (sboms, ids, links): (Vec<_>, Vec<_>, Vec<_>) = payloads.by_ref().take(1000).collect();
        target
            .tx
            .execute_raw(sql(
                INSERT_CONTEXT_SETS,
                [sboms.into(), ids.into(), links.into()],
            ))
            .instrument(info_span!("inserting shared evidence contexts"))
            .await?;
    }
    Ok(by_evidence)
}

/// Existing evidence at the time each pair was locked. The advisory streams
/// finish a node (or a whole vulnerability of an oversized node) in one write,
/// so no later batch needs to see this extraction's own inserts.
pub(super) struct AdvisoryLookup<'a> {
    tx: &'a DatabaseTransaction,
    pub(super) advisory: Uuid,
    has_existing: bool,
}

impl<'a> AdvisoryLookup<'a> {
    pub(super) async fn begin(tx: &'a DatabaseTransaction, advisory: Uuid) -> Result<Self, Error> {
        tx.execute_unprepared(
            "CREATE TEMP TABLE advisory_existing_evidence (
                id uuid PRIMARY KEY,
                sbom_id uuid NOT NULL,
                context_set_id uuid,
                source_assertions jsonb NOT NULL
            ) ON COMMIT DROP",
        )
        .await?;
        Ok(Self {
            tx,
            advisory,
            has_existing: false,
        })
    }

    /// Read only newly locked pairs. An earlier snapshot could miss an SBOM
    /// refresh that committed while the advisory cursors were being drained.
    pub(super) async fn load(&mut self, sboms: &[Uuid]) -> Result<(), Error> {
        let staged = self
            .tx
            .execute_raw(sql(
                "INSERT INTO pg_temp.advisory_existing_evidence
                 SELECT id, sbom_id, context_set_id, source_assertions FROM correlation_evidence_row
                 WHERE advisory_id = $1 AND sbom_id = ANY($2::uuid[])",
                [self.advisory.into(), sboms.to_vec().into()],
            ))
            .instrument(info_span!("loading existing advisory evidence"))
            .await?;
        // A node may span batches. Only skip the source comparison if the
        // entire staging table is empty, including all earlier locked pairs.
        self.has_existing |= staged.rows_affected() != 0;
        Ok(())
    }

    pub(super) fn contexts(&self) -> ContextStorage {
        ContextStorage::Advisory {
            id: self.advisory,
            has_existing: self.has_existing,
        }
    }

    pub(super) async fn finish(self) -> Result<(), Error> {
        self.tx
            .execute_unprepared("DROP TABLE pg_temp.advisory_existing_evidence")
            .await?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ExistingEvidence {
    unchanged: bool,
    set: Option<Uuid>,
}

/// A shared set may serve thousands of evidence rows. Read its link identities
/// once per batch instead of sending every expanded link back to PostgreSQL.
/// The normal insert still checks for duplicates, including any links beyond
/// this bounded prefetch and individual links from older extractions.
async fn remove_shared_links(
    evidence: &mut BTreeMap<Uuid, Pending>,
    existing: &HashMap<Uuid, ExistingEvidence>,
    tx: &impl ConnectionTrait,
) -> Result<(), Error> {
    let sets = evidence
        .iter()
        .filter(|(_, pending)| !pending.links.is_empty())
        .filter_map(|(id, pending)| Some((pending.node.sbom_id, existing.get(id)?.set?)))
        .collect::<BTreeSet<_>>();
    if sets.is_empty() {
        return Ok(());
    }
    let (sboms, sets): (Vec<_>, Vec<_>) = sets.into_iter().unzip();
    let rows = tx
        .query_all_raw(sql(
            "SELECT l.sbom_id, l.set_id, l.context_id, l.node_identifier, l.context_identifier
         FROM unnest($1::uuid[], $2::uuid[]) AS s(sbom_id, set_id)
         JOIN correlation_evidence_context_set_link l USING (sbom_id, set_id)
         LIMIT $3",
            [
                sboms.into(),
                sets.into(),
                (CONTEXT_BATCH_SIZE as i64).into(),
            ],
        ))
        .await?;
    let mut shared = Vec::with_capacity(rows.len());
    for row in rows {
        shared.push((
            row.try_get_by_index::<Uuid>(0)?,
            row.try_get_by_index::<Uuid>(1)?,
            row.try_get_by_index::<Uuid>(2)?,
            row.try_get_by_index::<String>(3)?,
            row.try_get_by_index::<String>(4)?,
        ));
    }
    let keys = shared
        .iter()
        .map(|(sbom, set, context, node, product)| {
            (*sbom, *set, (*context, node.as_str(), product.as_str()))
        })
        .collect::<BTreeSet<_>>();
    for (id, pending) in evidence {
        if let Some(set) = existing.get(id).and_then(|row| row.set) {
            pending.links.retain(|link| {
                !keys.contains(&(pending.node.sbom_id, set, context_identity(link)))
            });
        }
    }
    Ok(())
}

/// Advisory writes hold the extraction-state locks for their SBOMs. Reuse this lookup both for
/// deciding whether an evidence row can start a context set and for skipping unchanged upserts.
async fn existing_advisory_evidence(
    ids: &[Uuid],
    assertions: &[&BTreeSet<SourceAssertionRef>],
    tx: &impl ConnectionTrait,
) -> Result<HashMap<Uuid, ExistingEvidence>, Error> {
    let mut existing = HashMap::new();
    for (ids, assertions) in ids
        .chunks(EVIDENCE_BATCH_SIZE)
        .zip(assertions.chunks(EVIDENCE_BATCH_SIZE))
    {
        let batch = SourceBatch::encode(assertions.iter().copied())?;
        let rows = tx
            .query_all_raw(sql(
                &(source_sets(3) + "SELECT array_agg(i.pos::int), CASE WHEN e.source_assertions = src.sources THEN true
                                  ELSE NOT EXISTS (
                                      SELECT jsonb_array_elements(src.sources)
                                      EXCEPT
                                      SELECT jsonb_array_elements(e.source_assertions)
                                  ) END AS unchanged, e.context_set_id
                 FROM unnest($1::uuid[], $2::int[]) WITH ORDINALITY AS i(id, slot, pos) JOIN source_sets src USING (slot)
                 CROSS JOIN LATERAL (
                    SELECT id, source_assertions, context_set_id FROM pg_temp.advisory_existing_evidence
                    WHERE id = i.id OFFSET 0
                 ) e GROUP BY 2, 3"),
                [ids.to_vec().into(), batch.rows.into(), batch.slots.into(), batch.kinds.into(), batch.ids.into()],
            ))
            .await?;
        for row in rows {
            // The input IDs are already in memory. Return their positions grouped
            // by outcome and shared context set, avoiding a UUID pair per row.
            let result = ExistingEvidence {
                unchanged: row.try_get_by_index(1)?,
                set: row.try_get_by_index(2)?,
            };
            for position in row.try_get_by_index::<Vec<i32>>(0)? {
                existing.insert(ids[usize::try_from(position - 1)?], result);
            }
        }
    }
    Ok(existing)
}

/// Serialize on the first occurrence of a value. Evidence rows retain only a slot into the
/// distinct values, not a copy of the JSON. The keys borrow from the already-merged evidence
/// and are dropped before the database writes.
fn distinct_json<'a, T: Serialize + ?Sized + 'a, K: Eq + Hash>(
    values: impl Iterator<Item = &'a T>,
    key: impl Fn(&'a T) -> K,
) -> Result<(Vec<usize>, Vec<String>), Error> {
    let mut by_value = HashMap::new();
    let mut slots = Vec::with_capacity(values.size_hint().0);
    let mut json = Vec::new();
    for value in values {
        let slot = match by_value.entry(key(value)) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let slot = json.len();
                json.push(serde_json::to_string(value).map_err(Error::MatchedValue)?);
                entry.insert(slot);
                slot
            }
        };
        slots.push(slot);
    }
    Ok((slots, json))
}

/// Factors contain floats, so their public `PartialEq` isn't a hash-map equivalence relation.
/// Compare all numbers by bits (including signed zero), preserve order and distinguish absent
/// optional factors. This is only an in-memory key: PostgreSQL still hashes the original JSON.
#[derive(PartialEq, Eq, Hash)]
enum ReasonKey<'a> {
    Digest,
    ProductIdentifier,
    CpeExactVersion,
    CpeVersionRange,
    CpeAnyVersion,
    Purl,
    RpmStream(StreamRelation),
    Rule(&'a str),
    DefaultStatus,
    ProductConfirmed(ContextSource, u32, Option<u64>, Option<u64>),
    ProductNotConfirmed,
}

fn factor_key(factor: &ConfidenceFactor) -> (u64, ReasonKey<'_>) {
    let reason = match &factor.reason {
        ConfidenceReason::Digest => ReasonKey::Digest,
        ConfidenceReason::ProductIdentifier => ReasonKey::ProductIdentifier,
        ConfidenceReason::CpeExactVersion => ReasonKey::CpeExactVersion,
        ConfidenceReason::CpeVersionRange => ReasonKey::CpeVersionRange,
        ConfidenceReason::CpeAnyVersion => ReasonKey::CpeAnyVersion,
        ConfidenceReason::Purl => ReasonKey::Purl,
        ConfidenceReason::RpmStream { stream } => ReasonKey::RpmStream(*stream),
        ConfidenceReason::Rule { rule } => ReasonKey::Rule(rule),
        ConfidenceReason::DefaultStatus => ReasonKey::DefaultStatus,
        ConfidenceReason::ProductConfirmed {
            source,
            distance,
            source_factor,
            wildcard_factor,
        } => ReasonKey::ProductConfirmed(
            *source,
            *distance,
            source_factor.map(f64::to_bits),
            wildcard_factor.map(f64::to_bits),
        ),
        ConfidenceReason::ProductNotConfirmed => ReasonKey::ProductNotConfirmed,
    };
    (factor.factor.to_bits(), reason)
}

// Borrow the slice rather than allocating a vector of keys for every cache lookup.
struct FactorSet<'a>(&'a [ConfidenceFactor]);

impl PartialEq for FactorSet<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0
            .iter()
            .map(factor_key)
            .eq(other.0.iter().map(factor_key))
    }
}

impl Eq for FactorSet<'_> {}

impl Hash for FactorSet<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
        for factor in self.0 {
            factor_key(factor).hash(state);
        }
    }
}

/// Collects evidence and writes it to `correlation_evidence`, and its contexts to
/// `correlation_evidence_context`.
///
/// Each piece of evidence is stored under the type of its [`Assertion::extractor`]. Assertions
/// resulting in the same evidence (e.g. the same statement in several products) are merged: the
/// best confidence, all version ranges, and all contexts.
#[derive(Default)]
pub struct EvidenceWriter {
    evidence: BTreeMap<Uuid, Pending>,
}

impl EvidenceWriter {
    /// Create a new, empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one piece of evidence, linking a node to an assertion, without a context.
    pub fn add(&mut self, node: &NodeRef, assertion: Assertion) -> Result<(), Error> {
        self.add_in_context(node, assertion, Vec::new())
    }

    /// Add one piece of evidence, linking a node to an assertion, matched in the given contexts.
    pub fn add_in_context(
        &mut self,
        node: &NodeRef,
        assertion: Assertion,
        links: Vec<ContextLink>,
    ) -> Result<(), Error> {
        let id = Self::evidence_id(node, &assertion);
        match self.evidence.get_mut(&id) {
            Some(pending) => {
                // the best match decides the confidence, and so its factors
                if assertion.confidence > pending.assertion.confidence {
                    pending.assertion.confidence = assertion.confidence;
                    pending.assertion.factors = assertion.factors;
                }
                let ranges = &mut pending.assertion.matched_value.ranges;
                ranges.extend(assertion.matched_value.ranges);
                ranges.sort();
                ranges.dedup();
                pending.links.extend(links);
                pending
                    .assertion
                    .source_assertions
                    .extend(assertion.source_assertions);
            }
            None => {
                self.evidence.insert(
                    id,
                    Pending {
                        node: node.clone(),
                        assertion,
                        links,
                    },
                );
            }
        }
        Ok(())
    }

    /// Deterministic ID per (evidence type, sbom, node, advisory, vulnerability, status, identifier).
    ///
    /// The status is part of it, as one evidence type may find conflicting statements (e.g. of
    /// different products) for the same node.
    fn evidence_id(node: &NodeRef, assertion: &Assertion) -> Uuid {
        let namespace = Uuid::new_v5(&EVIDENCE_NAMESPACE, assertion.extractor.as_bytes());
        let mut id = Uuid::new_v5(&namespace, node.sbom_id.as_bytes());
        id = Uuid::new_v5(&id, node.node_id.as_bytes());
        id = Uuid::new_v5(&id, assertion.advisory_id.as_bytes());
        id = Uuid::new_v5(&id, assertion.vulnerability_id.as_bytes());
        id = Uuid::new_v5(&id, assertion.status.to_value().as_bytes());
        // PURL evidence preserves each original qualified identifier. Other extractors retain
        // their existing grouping (e.g. several CPE patterns contributing to one assertion).
        if assertion.extractor.starts_with("purl") && !assertion.matched_value.identifier.is_empty()
        {
            id = Uuid::new_v5(&id, assertion.matched_value.identifier.as_bytes());
        }
        if let Some(provider) = &assertion.matched_value.source_provider {
            id = Uuid::new_v5(&id, serde_json::json!(provider).to_string().as_bytes());
        }
        id
    }

    /// Insert all collected evidence and its contexts, adding new sources to already existing
    /// evidence, and leaving it untouched otherwise.
    ///
    /// Returns the number of evidence entries produced.
    pub async fn write(mut self, target: Target<'_>) -> Result<usize, Error> {
        let count = self.evidence.len();

        let existing = match target.contexts {
            ContextStorage::Advisory {
                has_existing: true, ..
            } => {
                let ids = self.evidence.keys().copied().collect::<Vec<_>>();
                let source_assertions = self
                    .evidence
                    .values()
                    .map(|p| &p.assertion.source_assertions)
                    .collect::<Vec<_>>();
                existing_advisory_evidence(&ids, &source_assertions, target.tx).await?
            }
            _ => HashMap::new(),
        };
        if !existing.is_empty() {
            remove_shared_links(&mut self.evidence, &existing, target.tx).await?;
        }
        // A replay can match an entire batch of unchanged rows. Context links may
        // still be new, but the matched values and confidence factors are immutable.
        if existing.len() == count && existing.values().all(|row| row.unchanged) {
            let links = self
                .evidence
                .into_iter()
                .flat_map(|(id, pending)| {
                    pending
                        .links
                        .into_iter()
                        .map(move |link| context_model(id, link))
                })
                .collect::<Result<Vec<_>, _>>()?;
            insert_contexts(links, target.tx, target.contexts).await?;
            return Ok(count);
        }
        let ((matched_slots, matched_values), (factor_slots, factor_sets)) = {
            let span = info_span!(
                "serializing evidence details",
                evidence_rows = count,
                distinct_matched_values = field::Empty,
                distinct_factor_sets = field::Empty
            )
            .entered();
            let matched = distinct_json(
                self.evidence.values().map(|p| &p.assertion.matched_value),
                |value| value,
            )?;
            let factors = distinct_json(
                self.evidence
                    .values()
                    .map(|p| p.assertion.factors.as_slice()),
                FactorSet,
            )?;
            span.record("distinct_matched_values", matched.1.len());
            span.record("distinct_factor_sets", factors.1.len());
            (matched, factors)
        };
        let matched_values = store_details(DetailTable::MatchedValue, matched_values, target)
            .instrument(info_span!("storing matched values"))
            .await?;
        let factor_sets = store_details(DetailTable::ConfidenceFactors, factor_sets, target)
            .instrument(info_span!("storing confidence factors"))
            .await?;
        let context_sets = store_context_sets(&self.evidence, target, &existing).await?;

        let (models, links) = {
            let _span =
                info_span!("building evidence insert rows", evidence_rows = count).entered();
            let mut models = Vec::with_capacity(count);
            let mut links = Vec::new();
            // ordered by ID: consistent lock ordering
            for ((id, pending), (matched_slot, factor_slot)) in self
                .evidence
                .into_iter()
                .zip(matched_slots.into_iter().zip(factor_slots))
            {
                let Pending {
                    node,
                    assertion,
                    links: contexts,
                } = pending;
                let matched_value_id = matched_values[matched_slot];
                let confidence_factors_id = factor_sets[factor_slot];
                let context_set_id = context_sets.get(&id).copied();
                for link in contexts.into_iter().filter(|_| context_set_id.is_none()) {
                    links.push(context_model(id, link)?);
                }
                if existing.get(&id).is_some_and(|row| row.unchanged) {
                    continue;
                }
                models.push(EvidenceRow {
                    id,
                    sbom_id: node.sbom_id,
                    node_id: node.node_id,
                    advisory_id: assertion.advisory_id,
                    vulnerability_id: assertion.vulnerability_id,
                    status: assertion.status,
                    confidence: assertion.confidence,
                    extractor: assertion.extractor.to_string(),
                    matched_value_id: Some(matched_value_id),
                    created_at: time::OffsetDateTime::now_utc(),
                    confidence_factors_id,
                    context_set_id,
                    source_assertions: assertion.source_assertions,
                });
            }
            (models, links)
        };

        insert_evidence(models, target).await?;
        insert_contexts(links, target.tx, target.contexts).await?;

        Ok(count)
    }
}

fn context_model(
    id: Uuid,
    link: ContextLink,
) -> Result<correlation_evidence_context::Model, Error> {
    Ok(correlation_evidence_context::Model {
        evidence_id: id,
        context_id: link.context_id,
        source: link.source,
        distance: i32::try_from(link.distance)?,
        node_identifier: link.node_identifier,
        context_identifier: link.context_identifier,
        confidence: link.confidence,
    })
}

struct EvidenceRow {
    id: Uuid,
    sbom_id: Uuid,
    node_id: String,
    advisory_id: Uuid,
    vulnerability_id: String,
    status: correlation_evidence::AssertionStatus,
    confidence: f64,
    extractor: String,
    matched_value_id: Option<Uuid>,
    created_at: time::OffsetDateTime,
    confidence_factors_id: Uuid,
    context_set_id: Option<Uuid>,
    source_assertions: BTreeSet<SourceAssertionRef>,
}

/// Register each distinct key once, in a consistent order. Concurrent advisory
/// workers may propose different UUIDs. A second statement sees the winner
/// even if ON CONFLICT waited for a concurrent insert under READ COMMITTED.
async fn node_keys(
    sboms: &[Uuid],
    names: &[String],
    target: Target<'_>,
) -> Result<Vec<Uuid>, Error> {
    let keys = sboms
        .iter()
        .copied()
        .zip(names.iter())
        .collect::<BTreeSet<_>>();
    let (parents, labels): (Vec<_>, Vec<_>) =
        keys.iter().map(|(id, name)| (*id, (*name).clone())).unzip();
    let ids = keys.iter().map(|_| Uuid::now_v7()).collect::<Vec<_>>();
    let register = sql(
        r#"WITH incoming AS MATERIALIZED (
            SELECT i.*, n.id AS stored
            FROM unnest($1::uuid[], $2::uuid[], $3::text[]) WITH ORDINALITY AS i(id,sbom_id,node_id,pos)
            LEFT JOIN correlation_node n ON n.sbom_id=i.sbom_id AND n.node_id=i.node_id
        ), inserted AS (
            INSERT INTO correlation_node (id,sbom_id,node_id)
            SELECT id,sbom_id,node_id FROM incoming WHERE stored IS NULL
            ORDER BY pos ON CONFLICT (sbom_id,node_id) DO NOTHING RETURNING id
        )
        SELECT coalesce(i.stored, n.id) FROM incoming i LEFT JOIN inserted n ON n.id=i.id
        WHERE i.stored IS NOT NULL OR n.id IS NOT NULL ORDER BY i.pos"#,
        [ids.into(), parents.clone().into(), labels.clone().into()],
    );
    // Avoid holding unique-index locks across independent advisory batches.
    // Refreshes can refer to an uncommitted SBOM and own its exclusive guard.
    let mut rows = match (target.contexts, target.details) {
        (ContextStorage::Advisory { .. }, Some(db)) => db.query_all_raw(register).await?,
        _ => target.tx.query_all_raw(register).await?,
    };
    if rows.len() != keys.len() {
        // Only a concurrent insert can be invisible to the original snapshot.
        rows = target.tx.query_all_raw(sql(
            "SELECT n.id FROM unnest($1::uuid[], $2::text[]) WITH ORDINALITY i(sbom_id,node_id,pos)
             JOIN correlation_node n ON n.sbom_id=i.sbom_id AND n.node_id=i.node_id ORDER BY i.pos",
            [parents.into(), labels.into()],
        )).await?;
    }
    if rows.len() != keys.len() {
        return Err(Error::MissingDetail);
    }
    let ids = keys
        .into_iter()
        .zip(rows)
        .map(|(key, row)| Ok((key, row.try_get_by_index::<Uuid>(0)?)))
        .collect::<Result<HashMap<_, _>, Error>>()?;
    sboms
        .iter()
        .copied()
        .zip(names)
        .map(|key| ids.get(&key).copied().ok_or(Error::MissingDetail))
        .collect()
}

async fn insert_evidence(rows: Vec<EvidenceRow>, target: Target<'_>) -> Result<(), Error> {
    if rows.is_empty() {
        return Ok(());
    }
    // Advisory batches already filtered unchanged IDs under the pair guard.
    let filter = match target.contexts {
        ContextStorage::Advisory { .. } => "",
        _ => FILTER_UNCHANGED,
    };
    let statement = [&source_sets(14), INSERT_EVIDENCE, filter, MERGE_EVIDENCE].concat();
    let mut rows = rows.into_iter().peekable();
    while rows.peek().is_some() {
        let size = rows.len().min(EVIDENCE_BATCH_SIZE);
        let mut ids = Vec::with_capacity(size);
        let mut sbom_ids = Vec::with_capacity(size);
        let mut node_ids = Vec::with_capacity(size);
        let mut advisory_ids = Vec::with_capacity(size);
        let mut vulnerability_ids = Vec::with_capacity(size);
        let mut statuses = Vec::with_capacity(size);
        let mut confidences = Vec::with_capacity(size);
        let mut extractors = Vec::with_capacity(size);
        let mut matched_value_ids = Vec::with_capacity(size);
        let mut confidence_factors_ids = Vec::with_capacity(size);
        let mut context_set_ids = Vec::with_capacity(size);
        let mut source_assertions = Vec::with_capacity(size);
        let mut created_at = Vec::with_capacity(size);
        for row in rows.by_ref().take(size) {
            ids.push(row.id);
            sbom_ids.push(row.sbom_id);
            node_ids.push(row.node_id);
            advisory_ids.push(row.advisory_id);
            vulnerability_ids.push(row.vulnerability_id);
            statuses.push(row.status.to_value());
            confidences.push(row.confidence);
            extractors.push(row.extractor);
            // Bind nullable UUID columns as text arrays: the array binder does not handle NULL
            // elements. The insert maps empty strings back to NULL.
            matched_value_ids.push(
                row.matched_value_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            );
            confidence_factors_ids.push(row.confidence_factors_id);
            context_set_ids.push(
                row.context_set_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            );
            source_assertions.push(row.source_assertions);
            created_at.push(row.created_at);
        }
        let node_ids = node_keys(&sbom_ids, &node_ids, target).await?;
        let batch = SourceBatch::encode(source_assertions.iter())?;
        target
            .tx
            .execute_raw(sql(
                &statement,
                [
                    ids.into(),
                    sbom_ids.into(),
                    node_ids.into(),
                    advisory_ids.into(),
                    vulnerability_ids.into(),
                    statuses.into(),
                    confidences.into(),
                    extractors.into(),
                    matched_value_ids.into(),
                    confidence_factors_ids.into(),
                    context_set_ids.into(),
                    batch.rows.into(),
                    created_at.into(),
                    batch.slots.into(),
                    batch.kinds.into(),
                    batch.ids.into(),
                ],
            ))
            .instrument(info_span!("inserting evidence"))
            .await?;
    }
    Ok(())
}

/// Write in the same deterministic order across concurrent flushes, but return IDs in slot order.
async fn store_details(
    table: DetailTable,
    values: Vec<String>,
    target: Target<'_>,
) -> Result<Vec<Uuid>, Error> {
    // SAFETY: the table name is one of the constants of `DetailTable`, the values are bound as a
    // parameter. A table name can't be a parameter.
    let statement = STORE_DETAILS.replace("{table}", table.name());
    let sorted = values.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut ordered = sorted.into_iter().peekable();
    let mut ids = HashMap::new();
    while ordered.peek().is_some() {
        let batch = ordered
            .by_ref()
            .take(DETAIL_BATCH_SIZE)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let query = sql(&statement, vec![batch.into()]);
        let stored = match target.details {
            Some(connection) => {
                StoredDetail::find_by_statement(query)
                    .all(connection)
                    .await?
            }
            None => {
                StoredDetail::find_by_statement(query)
                    .all(target.tx)
                    .await?
            }
        };
        ids.extend(stored.into_iter().map(|detail| (detail.key, detail.id)));
    }
    values
        .iter()
        .map(|key| ids.get(key).copied().ok_or(Error::MissingDetail))
        .collect()
}

/// Bind one array per column, with bounded batches and no unused returned keys.
async fn insert_contexts(
    links: Vec<correlation_evidence_context::Model>,
    connection: &impl ConnectionTrait,
    contexts: ContextStorage,
) -> Result<(), Error> {
    if links.is_empty() {
        return Ok(());
    }
    let from = match contexts {
        ContextStorage::Advisory { .. } => "pg_temp.advisory_existing_evidence",
        _ => "correlation_evidence_row",
    };
    let statement = INSERT_CONTEXTS.replace("{evidence}", from);
    let mut links = links.into_iter();
    loop {
        let batch = links.by_ref().take(CONTEXT_BATCH_SIZE).collect::<Vec<_>>();
        if batch.is_empty() {
            return Ok(());
        }
        let mut evidence_ids = Vec::with_capacity(batch.len());
        let mut context_ids = Vec::with_capacity(batch.len());
        let mut sources = Vec::with_capacity(batch.len());
        let mut distances = Vec::with_capacity(batch.len());
        let mut node_identifiers = Vec::with_capacity(batch.len());
        let mut context_identifiers = Vec::with_capacity(batch.len());
        let mut confidences = Vec::with_capacity(batch.len());
        for link in batch {
            evidence_ids.push(link.evidence_id);
            context_ids.push(link.context_id);
            sources.push(link.source.to_value());
            distances.push(link.distance);
            node_identifiers.push(link.node_identifier);
            context_identifiers.push(link.context_identifier);
            confidences.push(link.confidence);
        }
        connection
            .execute_raw(sql(
                &statement,
                vec![
                    evidence_ids.into(),
                    context_ids.into(),
                    sources.into(),
                    distances.into(),
                    node_identifiers.into(),
                    context_identifiers.into(),
                    confidences.into(),
                ],
            ))
            .instrument(info_span!("inserting evidence contexts"))
            .await?;
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        extractor::SourceAssertionRef,
        model::{ConfidenceFactor, ConfidenceReason, MatchedRange, MatchedValue},
    };
    use sea_orm::{
        ColumnTrait, DatabaseTransaction, EntityTrait, IntoActiveModel, Iterable, QueryFilter,
        QueryOrder, TransactionTrait,
    };
    use std::time::{Duration, Instant};
    use test_context::test_context;
    use trustify_entity::{
        correlation_confidence_factors, correlation_evidence::AssertionStatus,
        correlation_evidence_context::ContextSource, correlation_evidence_detail,
        correlation_matched_value,
    };
    use trustify_test_context::TrustifyContext;

    #[test]
    fn source_slots_preserve_kinds_and_reuse_sets() -> anyhow::Result<()> {
        let id = Uuid::from_u128(42);
        let all = BTreeSet::from([
            SourceAssertionRef::ProductIdentifier(id),
            SourceAssertionRef::Digest(id),
            SourceAssertionRef::Cpe(id),
            SourceAssertionRef::Purl(id),
        ]);
        let single = BTreeSet::from([SourceAssertionRef::Purl(id)]);
        let batch = SourceBatch::encode([&all, &single, &all].into_iter())?;
        assert_eq!(batch.rows, [0, 1, 0]);
        assert_eq!(batch.slots, [0, 0, 0, 0, 1]);
        assert_eq!(batch.kinds, [1, 2, 3, 4, 1]);
        assert_eq!(batch.ids, [id; 5]);
        Ok(())
    }

    #[test]
    fn distinct_factor_json_preserves_values_and_order() -> anyhow::Result<()> {
        let factor = |wildcard_factor| {
            ConfidenceFactor::new(
                ConfidenceReason::ProductConfirmed {
                    source: crate::model::ContextSource::Node,
                    distance: 1,
                    source_factor: Some(0.9),
                    wildcard_factor,
                },
                1.0,
            )
        };
        let a = factor(Some(0.0));
        let b = factor(Some(-0.0));
        let sets = [
            vec![a.clone(), b.clone()],
            vec![b.clone(), a.clone()],
            vec![factor(None)],
            vec![a, b],
            vec![],
        ];
        let (slots, json) = distinct_json(sets.iter().map(Vec::as_slice), FactorSet)?;
        assert_eq!(slots, [0, 1, 2, 0, 3]);
        for (set, slot) in sets.iter().zip(slots) {
            assert_eq!(json[slot], serde_json::to_string(set)?);
        }
        Ok(())
    }

    /// The details of the evidence of several nodes are stored once, committed outside the
    /// extraction's transaction, and read back as written.
    #[test_context(TrustifyContext)]
    #[test_log::test(tokio::test)]
    async fn details_are_stored_once(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
        let advisory_id =
            Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
        let mut matched_value = MatchedValue::new("pkg:rpm/redhat/openssl");
        matched_value.ranges = vec![MatchedRange {
            scheme: "rpm".into(),
            low: None,
            high: None,
        }];
        let factors = vec![ConfidenceFactor::new(ConfidenceReason::Purl, 0.9)];
        let assertion = Assertion {
            source_assertions: [SourceAssertionRef::Purl(Uuid::from_u128(1))].into(),
            extractor: "purl",
            advisory_id,
            vulnerability_id: "CVE-2023-33201".into(),
            status: AssertionStatus::Affected,
            confidence: 0.9,
            factors: factors.clone(),
            matched_value: matched_value.clone(),
            context_id: None,
            requires_context: false,
            version_range_id: None,
        };
        let mut writer = EvidenceWriter::new();
        for node_id in ["a", "b", "c"] {
            let node = NodeRef {
                sbom_id,
                node_id: node_id.into(),
            };
            writer.add(&node, assertion.clone())?;
        }

        let tx = ctx.db.begin().await?;
        let target = Target {
            tx: &tx,
            details: Some(&*ctx.db),
            contexts: ContextStorage::Individual,
        };
        assert_eq!(writer.write(target).await?, 3);

        // stored once each, and visible before the extraction commits
        let matched_values = correlation_matched_value::Entity::find()
            .all(&*ctx.db)
            .await?
            .into_iter()
            .map(|row| row.value)
            .collect::<Vec<_>>();
        assert_eq!(matched_values, vec![serde_json::to_value(&matched_value)?]);
        let factor_sets = correlation_confidence_factors::Entity::find()
            .all(&*ctx.db)
            .await?
            .into_iter()
            .map(|row| row.value)
            .collect::<Vec<_>>();
        assert_eq!(factor_sets, vec![serde_json::to_value(&factors)?]);
        tx.commit().await?;

        let evidence = correlation_evidence_detail::Entity::find()
            .filter(correlation_evidence_detail::Column::SbomId.eq(sbom_id))
            .order_by_asc(correlation_evidence_detail::Column::NodeId)
            .all(&*ctx.db)
            .await?
            .into_iter()
            .map(|row| (row.node_id, row.matched_value, row.confidence_factors))
            .collect::<Vec<_>>();
        let expected = |node: &str| -> anyhow::Result<_> {
            Ok((
                node.to_string(),
                Some(serde_json::to_value(&matched_value)?),
                serde_json::to_value(&factors)?,
            ))
        };
        assert_eq!(
            evidence,
            vec![expected("a")?, expected("b")?, expected("c")?]
        );
        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test_log::test(tokio::test)]
    async fn unchanged_evidence_does_not_lock_the_row(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom_id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
        let advisory_id =
            Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
        let node = NodeRef {
            sbom_id,
            node_id: "node".into(),
        };
        let first = SourceAssertionRef::Purl(Uuid::from_u128(1));
        let second = SourceAssertionRef::Purl(Uuid::from_u128(2));
        let assertion = Assertion {
            source_assertions: [first].into(),
            extractor: "purl",
            advisory_id,
            vulnerability_id: "CVE-2023-33201".into(),
            status: AssertionStatus::Affected,
            confidence: 0.9,
            factors: vec![ConfidenceFactor::new(ConfidenceReason::Purl, 0.9)],
            matched_value: MatchedValue::new("pkg:rpm/redhat/openssl"),
            context_id: None,
            requires_context: false,
            version_range_id: None,
        };
        let id = EvidenceWriter::evidence_id(&node, &assertion);
        let tx = ctx.db.begin().await?;
        let mut writer = EvidenceWriter::new();
        writer.add(&node, assertion.clone())?;
        writer.write(Target::transaction(&tx)).await?;
        let mut writer = EvidenceWriter::new();
        writer.add(
            &node,
            Assertion {
                source_assertions: [second].into(),
                ..assertion.clone()
            },
        )?;
        writer.write(Target::transaction(&tx)).await?;
        tx.commit().await?;

        // A subset of the stored sources is still unchanged. Keep this transaction open so
        // the second transaction detects any tuple lock the writer left behind.
        let tx = ctx.db.begin().await?;
        let mut writer = EvidenceWriter::new();
        writer.add(&node, assertion)?;
        assert_eq!(writer.write(Target::transaction(&tx)).await?, 1);

        let other = ctx.db.begin().await?;
        let stored = other
            .query_one_raw(sql(
                "SELECT source_assertions FROM correlation_evidence WHERE id = $1 FOR UPDATE NOWAIT",
                [id.into()],
            ))
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing evidence"))?;
        let sources: serde_json::Value = stored.try_get("", "source_assertions")?;
        assert_eq!(
            serde_json::from_value::<BTreeSet<SourceAssertionRef>>(sources)?,
            [first, second].into(),
        );
        other.rollback().await?;
        tx.rollback().await?;
        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test_log::test(tokio::test)]
    async fn concurrent_advisories_share_node_keys(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let sbom = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
        let other = Uuid::parse_str(
            &ctx.ingest_document("cyclonedx/cpe_edge_cases.json")
                .await?
                .id,
        )?;
        let parents = [sbom, other, sbom, sbom];
        let names = ["same", "same", "same", "other"].map(String::from);
        let register = async |advisory| {
            let tx = ctx.db.begin().await?;
            let keys = node_keys(
                &parents,
                &names,
                Target {
                    contexts: ContextStorage::Advisory {
                        id: advisory,
                        has_existing: false,
                    },
                    tx: &tx,
                    details: Some(&ctx.db),
                },
            )
            .await?;
            tx.rollback().await?;
            Ok::<_, anyhow::Error>(keys)
        };
        let (first, second) =
            tokio::try_join!(register(Uuid::from_u128(1)), register(Uuid::from_u128(2)))?;
        assert_eq!(first, second);
        assert_eq!(first[0], first[2]);
        assert_ne!(first[0], first[1]);
        assert_ne!(first[0], first[3]);
        assert!(first.iter().all(|id| id.get_version_num() == 7));
        let tx = ctx.db.begin().await?;
        assert_eq!(
            node_keys(&parents, &names, Target::transaction(&tx)).await?,
            first
        );
        tx.rollback().await?;
        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test_log::test(tokio::test)]
    async fn shared_context_sets_keep_first_link_and_allow_incremental_links(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        let sbom_id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
        let other_sbom = Uuid::parse_str(
            &ctx.ingest_document("cyclonedx/cpe_edge_cases.json")
                .await?
                .id,
        )?;
        let advisory_id =
            Uuid::parse_str(&ctx.ingest_document("csaf/cve-2023-33201.json").await?.id)?;
        let tx = ctx.db.begin().await?;
        let context_id = Uuid::new_v4();
        tx.execute_raw(sql(
            "INSERT INTO assertion_context(id, name) VALUES ($1, 'test product')",
            [context_id.into()],
        ))
        .await?;
        let assertion = Assertion {
            source_assertions: [SourceAssertionRef::Purl(Uuid::from_u128(1))].into(),
            extractor: "purl",
            advisory_id,
            vulnerability_id: "CVE-2023-33201".into(),
            status: AssertionStatus::Affected,
            confidence: 0.9,
            factors: vec![ConfidenceFactor::new(ConfidenceReason::Purl, 0.9)],
            matched_value: MatchedValue::new("pkg:rpm/redhat/openssl"),
            context_id: Some(context_id),
            requires_context: false,
            version_range_id: None,
        };
        let link = ContextLink {
            context_id,
            source: ContextSource::Node,
            distance: 0,
            node_identifier: "node".into(),
            context_identifier: "product".into(),
            confidence: 0.9,
            wildcard_factor: 1.0,
        };
        let duplicate = ContextLink {
            confidence: 0.3,
            ..link.clone()
        };
        let target = Target {
            contexts: ContextStorage::Advisory {
                id: advisory_id,
                has_existing: true,
            },
            ..Target::transaction(&tx)
        };
        let nodes =
            [(sbom_id, "a"), (sbom_id, "b"), (other_sbom, "a")].map(|(sbom_id, node_id)| NodeRef {
                sbom_id,
                node_id: node_id.into(),
            });
        let legacy = NodeRef {
            sbom_id,
            node_id: "legacy".into(),
        };
        let mut old = EvidenceWriter::new();
        old.add_in_context(&legacy, assertion.clone(), vec![link.clone()])?;
        old.write(Target::transaction(&tx)).await?;

        let mut writer = EvidenceWriter::new();
        for node in nodes.iter().chain([&legacy]) {
            writer.add_in_context(
                node,
                assertion.clone(),
                vec![link.clone(), duplicate.clone()],
            )?;
        }
        let mut lookup = AdvisoryLookup::begin(&tx, advisory_id).await?;
        lookup.load(&[sbom_id, other_sbom]).await?;
        assert!(lookup.has_existing);
        writer.write(target).await?;
        lookup.finish().await?;

        let mut lookup = AdvisoryLookup::begin(&tx, advisory_id).await?;
        lookup.load(&[sbom_id]).await?;
        let mut incremental = EvidenceWriter::new();
        let addition = ContextLink {
            context_identifier: "other product identifier".into(),
            ..link
        };
        incremental.add_in_context(&nodes[0], assertion, vec![duplicate, addition])?;
        incremental.write(target).await?;
        lookup.finish().await?;

        let stored = tx
            .query_one_raw(sql(
                "SELECT count(*) FROM correlation_evidence_context_set_link",
                [],
            ))
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing set count"))?;
        assert_eq!(stored.try_get_by_index::<i64>(0)?, 2);
        let expanded = correlation_evidence_context::Model::find_by_statement(sql(
            "SELECT evidence_id, context_id, source::text AS source, distance, \
             node_identifier, context_identifier, confidence FROM correlation_evidence_context_detail",
            [],
        )).all(&tx).await?;
        assert_eq!(expanded.len(), 5);
        assert!(expanded.iter().all(|link| link.confidence == 0.9));
        assert_eq!(
            expanded
                .iter()
                .filter(|link| link.context_identifier == "product")
                .count(),
            4
        );
        assert_eq!(
            correlation_evidence_context::Entity::find()
                .all(&tx)
                .await?
                .len(),
            2
        );
        Ok(())
    }

    /// Use the real column types and indexes, isolated from evidence and its foreign keys.
    async fn context_table(ctx: &TrustifyContext) -> anyhow::Result<DatabaseTransaction> {
        let tx = ctx.db.begin().await?;
        tx.execute_unprepared(
            "CREATE TEMP TABLE correlation_evidence_context \
             (LIKE public.correlation_evidence_context INCLUDING ALL) ON COMMIT DROP",
        )
        .await?;
        Ok(tx)
    }

    fn context_rows(count: usize) -> Vec<correlation_evidence_context::Model> {
        let sources = ContextSource::iter().collect::<Vec<_>>();
        (0..count)
            .map(|index| correlation_evidence_context::Model {
                evidence_id: Uuid::from_u128(index as u128 + 1),
                context_id: Uuid::from_u128(1),
                source: sources[index % sources.len()],
                distance: (index % 5) as i32,
                node_identifier: format!("sku:{index}:'\"\\日本語"),
                context_identifier: format!("cpe:2.3:a:vendor:product:{index}:*:*:*:*:*:*:*"),
                confidence: 0.875,
            })
            .collect()
    }

    /// Preserve every column, skip conflicts without updates, and handle more than one batch.
    #[test_context(TrustifyContext)]
    #[test_log::test(actix_web::test)]
    async fn context_array_inserts(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let tx = context_table(ctx).await?;
        insert_contexts(Vec::new(), &tx, ContextStorage::Individual).await?;
        let mut expected = context_rows(CONTEXT_BATCH_SIZE + 1);
        // Each part of the composite key must distinguish a new context link.
        let mut other_context = expected[0].clone();
        other_context.context_id = Uuid::from_u128(2);
        let mut other_node = expected[0].clone();
        other_node.node_identifier.push_str("-other");
        let mut other_identifier = expected[0].clone();
        other_identifier.context_identifier.push_str("-other");
        expected.extend([other_context, other_node, other_identifier]);
        let mut input = expected.clone();
        let mut duplicate = expected[0].clone();
        duplicate.source = ContextSource::Unconfirmed;
        duplicate.distance = 99;
        duplicate.confidence = 0.25;
        input.insert(1, duplicate.clone());
        input.push(duplicate);
        insert_contexts(input, &tx, ContextStorage::Individual).await?;
        insert_contexts(expected.clone(), &tx, ContextStorage::Individual).await?;
        let actual = correlation_evidence_context::Entity::find()
            .all(&tx)
            .await?;
        let by_key = |rows: Vec<correlation_evidence_context::Model>| {
            rows.into_iter()
                .map(|row| {
                    (
                        (
                            row.evidence_id,
                            row.context_id,
                            row.node_identifier.clone(),
                            row.context_identifier.clone(),
                        ),
                        row,
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(by_key(actual), by_key(expected));
        tx.rollback().await?;
        Ok(())
    }

    /// Compare the old VALUES/RETURNING path, VALUES without RETURNING, and array insertion.
    #[test_context(TrustifyContext)]
    #[test_log::test(actix_web::test)]
    #[ignore = "manual insert benchmark in an isolated temporary table"]
    async fn context_insert_benchmark(ctx: &TrustifyContext) -> anyhow::Result<()> {
        #[derive(Clone, Copy, Debug)]
        enum InsertMode {
            ValuesReturning,
            Values,
            Arrays,
        }

        let tx = context_table(ctx).await?;
        let rows = context_rows(CONTEXT_BATCH_SIZE);
        for duplicate in [false, true] {
            for mode in [
                InsertMode::ValuesReturning,
                InsertMode::Values,
                InsertMode::Arrays,
            ] {
                let mut elapsed = Duration::ZERO;
                for _ in 0..5 {
                    tx.execute_unprepared("TRUNCATE correlation_evidence_context")
                        .await?;
                    if duplicate {
                        insert_contexts(rows.clone(), &tx, ContextStorage::Individual).await?;
                    }
                    let input = rows.clone();
                    let start = Instant::now();
                    match mode {
                        InsertMode::Arrays => {
                            insert_contexts(input, &tx, ContextStorage::Individual).await?
                        }
                        InsertMode::ValuesReturning | InsertMode::Values => {
                            let insert = correlation_evidence_context::Entity::insert_many(
                                input.into_iter().map(IntoActiveModel::into_active_model),
                            )
                            .on_conflict_do_nothing();
                            if matches!(mode, InsertMode::ValuesReturning) {
                                insert.exec(&tx).await?;
                            } else {
                                insert.exec_without_returning(&tx).await?;
                            }
                        }
                    }
                    elapsed += start.elapsed();
                }
                println!(
                    "{mode:?}, duplicate={duplicate}: {:?} mean for {} rows",
                    elapsed / 5,
                    rows.len()
                );
            }
        }
        tx.rollback().await?;
        Ok(())
    }
    /// The evidence ID must stay stable, as existing rows are de-duplicated by it.
    #[test]
    fn evidence_id_is_stable() {
        let node = NodeRef {
            sbom_id: Uuid::nil(),
            node_id: "node".into(),
        };
        let assertion = Assertion {
            source_assertions: Default::default(),
            extractor: "digest",
            advisory_id: Uuid::nil(),
            vulnerability_id: "CVE-0000-0001".into(),
            status: AssertionStatus::Affected,
            confidence: 1.0,
            factors: vec![],
            matched_value: MatchedValue::default(),
            context_id: None,
            requires_context: false,
            version_range_id: None,
        };

        assert_eq!(
            EvidenceWriter::evidence_id(&node, &assertion),
            Uuid::parse_str("370bbae1-96e7-5dc2-9688-c98f1be1c28c").unwrap()
        );

        // another status of the same evidence type is another piece of evidence
        let not_affected = Assertion {
            status: AssertionStatus::NotAffected,
            ..assertion.clone()
        };
        assert_ne!(
            EvidenceWriter::evidence_id(&node, &assertion),
            EvidenceWriter::evidence_id(&node, &not_affected)
        );

        // Distinct source identifiers must not lose their provenance by being merged.
        let mut writer = EvidenceWriter::new();
        for identifier in [
            "pkg:rpm/redhat/firefox",
            "pkg:rpm/redhat/firefox?rpmmod=firefox:flatpak",
        ] {
            writer
                .add(
                    &node,
                    Assertion {
                        extractor: "purl",
                        matched_value: MatchedValue::new(identifier),
                        ..assertion.clone()
                    },
                )
                .unwrap();
        }
        assert_eq!(writer.evidence.len(), 2);
    }

    /// The same assertion in several contexts (products) is one piece of evidence: with the best
    /// confidence, all ranges, and all contexts.
    #[test]
    fn merge_contexts() {
        use crate::{
            extractor::context::ContextLink,
            model::{MatchedRange, RangeBound},
        };
        use trustify_entity::correlation_evidence_context::ContextSource;

        let node = NodeRef {
            sbom_id: Uuid::nil(),
            node_id: "node".into(),
        };
        let range = |version: &str| MatchedRange {
            scheme: "rpm".into(),
            low: None,
            high: Some(RangeBound {
                version: version.into(),
                inclusive: false,
            }),
        };
        let assertion = |context: u128, confidence: f64, version: &str| Assertion {
            source_assertions: [super::super::SourceAssertionRef::Purl(Uuid::from_u128(
                context,
            ))]
            .into(),
            extractor: "purl",
            advisory_id: Uuid::nil(),
            vulnerability_id: "CVE-0000-0001".into(),
            status: AssertionStatus::Affected,
            confidence,
            factors: vec![],
            matched_value: MatchedValue {
                source_provider: None,
                origin: crate::model::AssertionOrigin::Stated,
                identifier: "pkg:rpm/redhat/openssl".into(),
                ranges: vec![range(version)],
                enabled_by: None,
            },
            context_id: Some(Uuid::from_u128(context)),
            requires_context: false,
            version_range_id: None,
        };
        let link = |context: u128, confidence: f64| ContextLink {
            context_id: Uuid::from_u128(context),
            source: ContextSource::Describing,
            distance: 0,
            node_identifier: format!("cpe:{context}"),
            context_identifier: format!("cpe:{context}"),
            confidence,
            wildcard_factor: 1.0,
        };

        let mut writer = EvidenceWriter::new();
        writer
            .add_in_context(&node, assertion(1, 0.8, "2"), vec![link(1, 0.8)])
            .unwrap();
        writer
            .add_in_context(&node, assertion(2, 0.9, "1"), vec![link(2, 0.9)])
            .unwrap();

        let [pending] = writer
            .evidence
            .into_values()
            .collect::<Vec<_>>()
            .try_into()
            .ok()
            .unwrap();
        assert_eq!(pending.assertion.confidence, 0.9);
        assert_eq!(
            pending.assertion.source_assertions,
            [
                super::super::SourceAssertionRef::Purl(Uuid::from_u128(1)),
                super::super::SourceAssertionRef::Purl(Uuid::from_u128(2)),
            ]
            .into()
        );
        assert_eq!(
            pending.assertion.matched_value.ranges,
            [range("1"), range("2")]
        );
        assert_eq!(pending.links, [link(1, 0.8), link(2, 0.9)]);
    }
}
