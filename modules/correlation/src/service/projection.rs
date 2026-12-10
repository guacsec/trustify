//! Durable default verdict snapshots. Reads never run the resolver.
use super::{
    CorrelationService, class, freshness,
    pagination::{self, EvidenceGroup},
    processing,
    resolution::ProviderSnapshot,
    tuning::WorkerConfig,
};
use crate::{
    compute::on_worker,
    error::Error,
    model::{
        CurrentSbom, FreshnessStatus, ResolutionRequest, SbomVerdictCounts, SbomVerdictPage,
        VerdictFreshness, VerdictLag, VerdictStatus, VerdictSummary, WorkProgress,
    },
};
use sea_orm::{
    ActiveEnum, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, ExprTrait,
    FromQueryResult, JoinType, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait, sea_query::Expr,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use tracing::{Instrument, info_span};
use trustify_common::{
    db::{self, DatabaseExt, limiter::LimiterAsModelTrait, pagination_cache::PaginationCache, sql},
    model::Pagination,
};
use trustify_entity::{
    correlation_node_class,
    correlation_verdict::{self, VerdictStatus as StoredVerdictStatus},
    correlation_verdict_count, correlation_verdict_freshness,
};
use uuid::Uuid;

mod compact;

/// Bump in a migration together with changes to the default resolver's semantics.
///
/// 1. The initial resolver (m0002610).
/// 2. Evidence of deprecated advisories no longer counts (m0002720).
/// 3. Every verdict of a vulnerability has its scores, and verdicts store their hash (m0002790).
/// 4. Verdicts read shared evidence context sets (m0002810).
/// 5. Verdicts publish compact snapshots and share frozen detail facts (m0002860).
const RESOLVER_VERSION: i32 = 5;
const BATCH_SIZE: usize = 1000;

/// Read completion and upstream freshness in a single database snapshot.
pub async fn state(
    ids: &[Uuid],
    tx: &impl ConnectionTrait,
) -> Result<HashMap<Uuid, VerdictFreshness>, Error> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(correlation_verdict_freshness::Entity::find()
        .filter(correlation_verdict_freshness::Column::SbomId.is_in(ids.iter().copied()))
        .all(tx)
        .await?
        .into_iter()
        .map(|row| (row.sbom_id, row.into()))
        .collect())
}

impl CorrelationService {
    /// Page published verdicts. Totals use the published counts when possible.
    pub async fn verdict_page(
        &self,
        sbom_id: Uuid,
        request: &ResolutionRequest,
        paginated: impl Pagination,
        cache: &PaginationCache,
        tx: &DatabaseTransaction,
    ) -> Result<SbomVerdictPage, Error> {
        self.filtered_verdict_page(sbom_id, request, None, paginated, cache, tx)
            .await
    }

    /// Select published verdicts by node, vulnerability, and resolved status before paging.
    #[allow(clippy::too_many_arguments)]
    pub async fn filtered_verdict_page(
        &self,
        sbom_id: Uuid,
        request: &ResolutionRequest,
        status: Option<VerdictStatus>,
        paginated: impl Pagination,
        cache: &PaginationCache,
        tx: &DatabaseTransaction,
    ) -> Result<SbomVerdictPage, Error> {
        cache.check_limit(paginated.limit())?;
        let status = status.map(StoredVerdictStatus::from);
        let (freshness, published_total) =
            if paginated.total() && request.node_id.is_none() && request.vulnerability_id.is_none()
            {
                page_state_with_total(sbom_id, status, tx).await?
            } else {
                (
                    state(&[sbom_id], tx)
                        .await?
                        .remove(&sbom_id)
                        .unwrap_or_default(),
                    None,
                )
            };
        let mut query = correlation_verdict::Entity::find()
            .select_only()
            .columns([
                correlation_verdict::Column::NodeId,
                correlation_verdict::Column::Snapshot,
            ])
            .filter(correlation_verdict::Column::SbomId.eq(sbom_id));
        if let Some(node) = request.node_id.as_deref() {
            // Look up the representative first so the verdict primary key can serve this page.
            query = query
                .filter(
                    Expr::col(correlation_verdict::Column::NodeId)
                        .eq(class::representative(sbom_id, node)),
                )
                .column_as(Expr::val(node), "member_node_id");
        } else {
            // A verdict of a representative is one for each member of its class.
            let member = Expr::cust(MEMBER);
            query = query
                .join(
                    JoinType::LeftJoin,
                    correlation_verdict::Entity::belongs_to(correlation_node_class::Entity)
                        .from((
                            correlation_verdict::Column::SbomId,
                            correlation_verdict::Column::NodeId,
                        ))
                        .to((
                            correlation_node_class::Column::SbomId,
                            correlation_node_class::Column::RepresentativeNodeId,
                        ))
                        .into(),
                )
                .column_as(member.clone(), "member_node_id")
                .order_by_asc(member);
        }
        if let Some(vuln) = &request.vulnerability_id {
            query = query.filter(correlation_verdict::Column::VulnerabilityId.eq(vuln));
        }
        if let Some(status) = status {
            query = query.filter(correlation_verdict::Column::Status.eq(status));
        }
        // Include the generation in the shared limiter's bound-value cache key.
        let generation = freshness.generation.unwrap_or_default();
        query = query.filter(Expr::val(generation).eq(generation));
        let selected = query
            .order_by_asc(correlation_verdict::Column::VulnerabilityId)
            .limiting_as::<VerdictRow>(tx, paginated, cache)?
            .fetch()
            .await?;
        let total = match published_total {
            Some(total) => Some(total),
            None => selected.total.requested(paginated.total()).await?,
        };
        let members = selected
            .items
            .iter()
            .filter(|row| row.member_node_id != row.node_id)
            .map(|row| row.member_node_id.clone())
            .collect::<Vec<_>>();
        let names = class::names(sbom_id, members, tx).await?;
        let mut fact_ids = HashSet::new();
        let snapshots = selected
            .items
            .into_iter()
            .map(|row| {
                let snapshot: compact::Snapshot =
                    serde_json::from_value(row.snapshot).map_err(Error::MatchedValue)?;
                fact_ids.extend(snapshot.fact_ids());
                Ok((row.member_node_id, snapshot))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let facts = compact::Facts::load(sbom_id, fact_ids, tx).await?;
        let items = snapshots
            .into_iter()
            .map(|(node_id, snapshot)| {
                let verdict = snapshot.hydrate(&facts, request.include_explanation)?;
                Ok(class::for_member(verdict, &node_id, &names))
            })
            .collect::<Result<_, Error>>()?;
        Ok(SbomVerdictPage {
            items,
            total,
            freshness,
        })
    }
}

/// Read the total alongside freshness. An SBOM refresh can change class membership before
/// a new verdict generation is published, so a stale page still counts from its live join.
async fn page_state_with_total(
    sbom_id: Uuid,
    status: Option<StoredVerdictStatus>,
    tx: &DatabaseTransaction,
) -> Result<(VerdictFreshness, Option<u64>), Error> {
    #[derive(FromQueryResult)]
    struct PageState {
        #[sea_orm(nested)]
        freshness: correlation_verdict_freshness::Model,
        published_total: Option<i64>,
    }

    use correlation_verdict_count as counts;
    use correlation_verdict_freshness as state;

    let total = match status {
        Some(status) => Expr::col((counts::Entity, counts::Column::for_status(status))),
        None => Expr::cust(
            "correlation_verdict_count.affected + correlation_verdict_count.fixed \
             + correlation_verdict_count.not_affected + correlation_verdict_count.under_investigation \
             + correlation_verdict_count.none",
        ),
    };
    let row = state::Entity::find_by_id(sbom_id)
        .join(
            JoinType::LeftJoin,
            state::Entity::belongs_to(counts::Entity)
                .from(state::Column::SbomId)
                .to(counts::Column::SbomId)
                .into(),
        )
        .column_as(total, "published_total")
        .into_model::<PageState>()
        .one(tx)
        .await?;
    let Some(row) = row else {
        return Ok((VerdictFreshness::default(), None));
    };
    let freshness = VerdictFreshness::from(row.freshness);
    let total = if freshness.status == FreshnessStatus::Current {
        row.published_total.map(u64::try_from).transpose()?
    } else {
        None
    };
    Ok((freshness, total))
}

/// The member node of a verdict row, see [`class`].
const MEMBER: &str = "coalesce(correlation_node_class.node_id, correlation_verdict.node_id)";

/// A published verdict, for one member of the class of its node.
#[derive(FromQueryResult)]
struct VerdictRow {
    node_id: String,
    member_node_id: String,
    snapshot: serde_json::Value,
}

/// Read the published counts, stored with the verdicts by [`rebuild`]. A verdict counts once per
/// member of the class of its node.
pub async fn counts(
    ids: &[Uuid],
    tx: &DatabaseTransaction,
) -> Result<Vec<SbomVerdictCounts>, Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let states = state(ids, tx).await?;
    let extraction = freshness::for_sboms(tx, ids).await?;
    let counts = correlation_verdict_count::Model::find_by_statement(sql(
        "SELECT * FROM correlation_verdict_count WHERE sbom_id = ANY($1)",
        vec![ids.to_vec().into()],
    ))
    .all(tx)
    .await?
    .into_iter()
    .map(|row| {
        (
            row.sbom_id,
            SbomVerdictCounts {
                sbom_id: row.sbom_id,
                affected: row.affected as u64,
                fixed: row.fixed as u64,
                not_affected: row.not_affected as u64,
                under_investigation: row.under_investigation as u64,
                none: row.none as u64,
                remediations: row.remediations as u64,
                ..Default::default()
            },
        )
    })
    .collect::<HashMap<_, _>>();
    Ok(ids
        .iter()
        .map(|id| SbomVerdictCounts {
            sbom_id: *id,
            freshness: extraction.get(id).cloned().unwrap_or_default(),
            verdict_freshness: states.get(id).cloned().unwrap_or_default(),
            ..counts.get(id).cloned().unwrap_or_default()
        })
        .collect())
}

/// Count SBOMs with current published verdicts, including upstream checks.
pub async fn count_current(tx: &DatabaseTransaction) -> Result<u64, Error> {
    Ok(correlation_verdict_freshness::Entity::find()
        .filter(
            correlation_verdict_freshness::Column::Status
                .eq(correlation_verdict_freshness::FreshnessStatus::Current),
        )
        .count(tx)
        .await?)
}

/// Outstanding work includes global revision mismatches, without expanding a queue first.
pub async fn lag(tx: &DatabaseTransaction) -> Result<VerdictLag, Error> {
    let lag = LagRow::find_by_statement(sql(
        "SELECT count(*) FILTER (WHERE pending) pending, count(*) FILTER (WHERE pending AND attempts > 0) failed, min(CASE WHEN completed_revision <> r.revision AND completed_input_revision = input_revision THEN r.changed_at WHEN completed_revision <> r.revision THEN least(queued_at,r.changed_at) ELSE queued_at END) FILTER (WHERE pending) oldest_pending_at FROM correlation_verdict_state s CROSS JOIN correlation_verdict_revision r CROSS JOIN LATERAL (SELECT completed_revision <> r.revision OR completed_input_revision <> input_revision AS pending) p",
        vec![],
    ))
    .one(tx)
    .await?
    .ok_or_else(|| DbErr::Custom("missing verdict backlog".into()))?;
    let current = CurrentRow::find_by_statement(sql(CURRENT_SQL, vec![]))
        .all(tx)
        .await?
        .into_iter()
        .map(|row| {
            Ok(CurrentSbom {
                progress: Some(WorkProgress {
                    done: u64::try_from(row.done)?,
                    total: u64::try_from(row.groups)?,
                }),
                ..row.sbom.into()
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(VerdictLag {
        pending: u64::try_from(lag.pending)?,
        failed: u64::try_from(lag.failed)?,
        oldest_pending_at: lag.oldest_pending_at,
        current,
    })
}

#[derive(FromQueryResult)]
struct LagRow {
    pending: i64,
    failed: i64,
    oldest_pending_at: Option<time::OffsetDateTime>,
}

/// An SBOM whose verdicts are being computed.
#[derive(FromQueryResult)]
struct CurrentRow {
    #[sea_orm(nested)]
    sbom: freshness::CurrentRow,
    groups: i64,
    done: i64,
}

/// The SBOMs whose verdicts are being computed. A row not updated for a while is left behind by a
/// crashed worker, as a batch takes seconds.
const CURRENT_SQL: &str = r#"
SELECT c.sbom_id, n.name, c.started_at, c.groups, c.done FROM correlation_verdict_current c
JOIN sbom s USING (sbom_id)
LEFT JOIN sbom_node n ON n.sbom_id = s.sbom_id AND n.node_id = s.node_id
WHERE c.updated_at > now() - interval '10 minutes'
ORDER BY c.started_at, c.sbom_id
"#;

/// Publishes the progress of a computation, outside of its transaction. Failing to do so doesn't
/// fail the computation.
struct Progress<'a> {
    db: &'a db::ReadWrite,
    sbom_id: Uuid,
}

impl<'a> Progress<'a> {
    /// Start a computation.
    async fn start(db: &'a db::ReadWrite, sbom_id: Uuid) -> Progress<'a> {
        let progress = Self { db, sbom_id };
        progress
            .publish(
                "INSERT INTO correlation_verdict_current(sbom_id, started_at, updated_at, groups, done) \
                 VALUES ($1, clock_timestamp(), clock_timestamp(), 0, 0) \
                 ON CONFLICT (sbom_id) DO UPDATE SET started_at = EXCLUDED.started_at, \
                 updated_at = EXCLUDED.updated_at, groups = 0, done = 0",
                vec![],
            )
            .await;
        progress
    }

    /// Update the number of groups, and the ones resolved.
    async fn update(&self, groups: usize, done: usize) {
        let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        self.publish(
            "UPDATE correlation_verdict_current SET updated_at = clock_timestamp(), groups = $2, done = $3 \
             WHERE sbom_id = $1",
            vec![count(groups).into(), count(done).into()],
        )
        .await;
    }

    /// The computation ended, successfully or not.
    async fn finish(self) {
        self.publish(
            "DELETE FROM correlation_verdict_current WHERE sbom_id = $1",
            vec![],
        )
        .await;
    }

    async fn publish(&self, statement: &str, values: Vec<sea_orm::Value>) {
        let mut all = vec![self.sbom_id.into()];
        all.extend(values);
        let _ = self
            .db
            .execute_raw(sql(statement, all))
            .await
            .inspect_err(|err| tracing::warn!(sbom_id = %self.sbom_id, "failed to publish the verdict progress: {err}"));
    }
}

/// Claim one SBOM across all instances; failure rolls back its replacement but retains retries.
pub async fn run_step(db: &db::ReadWrite, config: &WorkerConfig) -> Result<bool, Error> {
    let Some(tx) = processing::begin_step(db).await? else {
        return Ok(false);
    };
    config.apply(&tx).await?;
    let revision = tx
        .query_one_raw(sql(
            "SELECT revision, resolver_version FROM correlation_verdict_revision",
            vec![],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("missing verdict revision".into()))?;
    if revision.try_get::<i32>("", "resolver_version")? != RESOLVER_VERSION {
        return Ok(false);
    }
    let revision: i64 = revision.try_get("", "revision")?;
    let Some(id) = claim(revision, &tx).await? else {
        return Ok(false);
    };
    // A snapshot opened after the claim: the computation doesn't hold back changes of its inputs,
    // these make the SBOM pending again.
    let reads = db.begin_read().await?;
    config.apply(&reads).await?;
    let inputs = verdict_inputs(id, &reads).await?;
    let progress = Progress::start(db, id).await;
    let work = tx.begin().await?;
    let result = rebuild(
        id,
        revision,
        inputs,
        BATCH_SIZE,
        Some(&progress),
        &reads,
        &work,
    )
    .await;
    reads.rollback().await?;
    match result {
        Ok(()) => {
            work.commit().await?;
        }
        Err(err) => {
            work.rollback().await?;
            tracing::warn!(sbom_id=%id, error=%err, "verdict computation failed; retrying");
            tx.execute_raw(sql("UPDATE correlation_verdict_state SET attempts=attempts+1,retry_at=clock_timestamp()+interval '30 seconds' WHERE sbom_id=$1", vec![id.into()])).await?;
        }
    }
    let committed = tx.commit().await;
    progress.finish().await;
    committed?;
    Ok(true)
}

/// Claim one pending SBOM for this transaction, keeping other workers off it.
///
/// Only the SBOM stays locked, matching cascading deletion's lock order and permitting FK checks.
/// The state row stays free, as evidence writers update it. SBOMs waiting for an extraction, or
/// with an evidence writer in flight, are skipped: their inputs are about to change again.
///
/// Nothing is claimed while advisories wait for extraction: their evidence can change the
/// verdicts of any SBOM, and a backlog would otherwise recompute the same SBOMs over and over.
/// Advisories whose extraction failed don't hold back verdicts, as they may keep failing.
async fn claim(revision: i64, tx: &DatabaseTransaction) -> Result<Option<Uuid>, Error> {
    // rolled back, to release the state row
    let candidate = tx.begin().await?;
    let row = candidate.query_one_raw(sql(
        "SELECT sbom.sbom_id FROM sbom JOIN correlation_verdict_state s USING(sbom_id) JOIN correlation_extraction_state e USING(sbom_id) WHERE s.retry_at <= now() AND (s.completed_revision <> $1 OR completed_input_revision <> input_revision) AND e.completed_revision = (SELECT revision FROM correlation_extraction_revision) AND NOT EXISTS (SELECT 1 FROM correlation_extraction_queue q WHERE q.attempts = 0) ORDER BY s.retry_at,s.sbom_id LIMIT 1 FOR NO KEY UPDATE OF sbom SKIP LOCKED FOR UPDATE OF s SKIP LOCKED",
        vec![revision.into()],
    )).await?;
    candidate.rollback().await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: Uuid = row.try_get("", "sbom_id")?;

    // another worker may have computed it in the meantime
    Ok(tx.query_one_raw(sql(
        "SELECT sbom.sbom_id FROM sbom JOIN correlation_verdict_state s USING(sbom_id) WHERE sbom.sbom_id = $1 AND (s.completed_revision <> $2 OR completed_input_revision <> input_revision) FOR NO KEY UPDATE OF sbom SKIP LOCKED",
        vec![id.into(), revision.into()],
    )).await?.map(|_| id))
}

#[derive(FromQueryResult)]
struct VerdictInputRevision {
    input_revision: i64,
    completed_input_revision: i64,
    full_input_revision: i64,
    completed_revision: i64,
    generation: Option<Uuid>,
}

async fn verdict_inputs(id: Uuid, tx: &DatabaseTransaction) -> Result<VerdictInputRevision, Error> {
    VerdictInputRevision::find_by_statement(sql(
        "SELECT input_revision, completed_input_revision, full_input_revision, completed_revision, generation \
         FROM correlation_verdict_state WHERE sbom_id=$1",
        [id.into()],
    ))
    .one(tx).await?
    .ok_or_else(|| DbErr::Custom("missing verdict state".into()).into())
}

async fn delete_verdicts(
    id: Uuid,
    groups: &[EvidenceGroup],
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    if !groups.is_empty() {
        let (nodes, vulnerabilities): (Vec<_>, Vec<_>) = groups
            .iter()
            .map(|group| (group.node_id.clone(), group.vulnerability_id.clone()))
            .unzip();
        tx.execute_raw(sql(
            "DELETE FROM correlation_verdict v USING unnest($2::text[], $3::text[]) AS k(node_id, vulnerability_id) \
             WHERE v.sbom_id=$1 AND v.node_id=k.node_id AND v.vulnerability_id=k.vulnerability_id",
            [id.into(), nodes.into(), vulnerabilities.into()],
        )).await?;
    }
    Ok(())
}

/// Store only the changed snapshots. Bind one array per column rather than one parameter per value.
async fn write_verdicts(
    id: Uuid,
    verdicts: Vec<VerdictSummary>,
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    if verdicts.is_empty() {
        return Ok(());
    }
    // serializing thousands of snapshots is CPU-heavy, keep it off the async runtime
    let (nodes, vulnerabilities, statuses, snapshots, hashes, remediation_counts, fact_ids, facts) =
        on_worker(move || {
            let mut nodes = Vec::with_capacity(verdicts.len());
            let mut vulnerabilities = Vec::with_capacity(verdicts.len());
            let mut statuses = Vec::with_capacity(verdicts.len());
            let mut snapshots = Vec::with_capacity(verdicts.len());
            let mut hashes = Vec::with_capacity(verdicts.len());
            let mut remediation_counts = Vec::with_capacity(verdicts.len());
            let mut fact_ids = Vec::with_capacity(verdicts.len());
            let mut facts = compact::FactWriter::default();
            for verdict in verdicts {
                statuses.push(StoredVerdictStatus::from(verdict.status).to_value());
                nodes.push(verdict.component.node_id.clone());
                vulnerabilities.push(verdict.vulnerability.id.clone());
                let (snapshot, count) = compact::Snapshot::freeze(verdict, &mut facts)?;
                let json = serde_json::to_string(&snapshot).map_err(Error::MatchedValue)?;
                hashes.push(Sha256::digest(json.as_bytes()).to_vec());
                snapshots.push(json);
                let ids = snapshot
                    .unique_fact_ids()
                    .map(|id| id.simple().to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                fact_ids.push(format!("{{{ids}}}"));
                remediation_counts.push(count);
            }
            Ok((
                nodes,
                vulnerabilities,
                statuses,
                snapshots,
                hashes,
                remediation_counts,
                fact_ids,
                facts,
            ))
        })
        .await?;
    facts.write(id, tx).await?;

    // Unchanged verdicts are left out before the insert: `ON CONFLICT DO UPDATE` locks every
    // conflicting row, even ones its condition doesn't update. Only this computation writes the
    // SBOM's verdicts, as it holds the SBOM's claim. Compare the hash of the deterministic
    // serialized snapshot before parsing the JSON of rows being written.
    tx.execute_raw(sql(
        r#"INSERT INTO correlation_verdict (sbom_id, node_id, vulnerability_id, status, snapshot, remediation_count, snapshot_hash, fact_ids)
SELECT $1::uuid, v.node_id, v.vulnerability_id, v.status, v.snapshot::jsonb, v.remediation_count, v.snapshot_hash,
       v.fact_ids::uuid[]
FROM (
    SELECT unnest($2::text[]) AS node_id, unnest($3::text[]) AS vulnerability_id,
           unnest($4::text[])::verdict_status AS status, unnest($5::text[]) AS snapshot,
           unnest($6::bytea[]) AS snapshot_hash, unnest($7::bigint[]) AS remediation_count,
           unnest($8::text[]) AS fact_ids
) v
LEFT JOIN correlation_verdict c ON c.sbom_id = $1 AND c.node_id = v.node_id AND c.vulnerability_id = v.vulnerability_id
WHERE c.sbom_id IS NULL OR (c.snapshot_hash, c.status, c.remediation_count) <> (v.snapshot_hash, v.status, v.remediation_count)
ON CONFLICT (sbom_id, node_id, vulnerability_id) DO UPDATE SET status = excluded.status, snapshot = excluded.snapshot, remediation_count = excluded.remediation_count, snapshot_hash = excluded.snapshot_hash, fact_ids = excluded.fact_ids"#,
        vec![
            id.into(),
            nodes.into(),
            vulnerabilities.into(),
            statuses.into(),
            snapshots.into(),
            hashes.into(),
            remediation_counts.into(),
            fact_ids.into(),
        ],
    ))
    .await?;
    Ok(())
}

/// Select obsolete keys using the same read snapshot as the resolver. Running the
/// anti-join on the writer would instead see evidence committed during the rebuild.
async fn prune_obsolete_verdicts(
    id: Uuid,
    reads: &DatabaseTransaction,
    writes: &DatabaseTransaction,
) -> Result<(), Error> {
    reads
        .execute_raw(sql(
            "DECLARE obsolete_verdicts NO SCROLL CURSOR FOR \
         SELECT v.node_id, v.vulnerability_id FROM correlation_verdict v \
         WHERE v.sbom_id=$1 AND NOT EXISTS (\
             SELECT 1 FROM correlation_evidence e JOIN advisory a ON a.id=e.advisory_id \
             WHERE e.sbom_id=v.sbom_id AND e.node_id=v.node_id COLLATE \"default\" \
               AND e.vulnerability_id=v.vulnerability_id COLLATE \"default\" AND NOT a.deprecated\
         )",
            [id.into()],
        ))
        .await?;
    loop {
        let obsolete =
            EvidenceGroup::find_by_statement(sql("FETCH 1000 FROM obsolete_verdicts", []))
                .all(reads)
                .instrument(info_span!("loading obsolete verdict keys"))
                .await?;
        delete_verdicts(id, &obsolete, writes).await?;
        if obsolete.len() < 1000 {
            break;
        }
    }
    reads.execute_unprepared("CLOSE obsolete_verdicts").await?;
    Ok(())
}

async fn write_counts(id: Uuid, writes: &DatabaseTransaction) -> Result<(), Error> {
    // reading the counts must not scan the verdicts of every SBOM on a page
    writes.execute_raw(sql(
        "INSERT INTO correlation_verdict_count SELECT $1::uuid, count(*) FILTER (WHERE status='affected'), count(*) FILTER (WHERE status='fixed'), count(*) FILTER (WHERE status='not_affected'), count(*) FILTER (WHERE status='under_investigation'), count(*) FILTER (WHERE status='none'), coalesce(sum(remediation_count), 0) FROM correlation_verdict v LEFT JOIN correlation_node_class c ON c.sbom_id=v.sbom_id AND c.representative_node_id=v.node_id WHERE v.sbom_id=$1 ON CONFLICT (sbom_id) DO UPDATE SET affected=excluded.affected, fixed=excluded.fixed, not_affected=excluded.not_affected, under_investigation=excluded.under_investigation, none=excluded.none, remediations=excluded.remediations",
        vec![id.into()],
    )).await?;
    Ok(())
}

/// Keep one complete batch in flight on each connection. The writes stay ordered
/// and share a single publication transaction. Reads use the same evidence snapshot.
async fn write_full_publication(
    id: Uuid,
    batch_size: usize,
    max_groups: Option<usize>,
    progress: Option<&Progress<'_>>,
    reads: &DatabaseTransaction,
    writes: &DatabaseTransaction,
) -> Result<(usize, usize, std::time::Duration), Error> {
    let service = CorrelationService::default();
    let request = ResolutionRequest {
        include_explanation: true,
        ..Default::default()
    };
    let mut snapshot = ProviderSnapshot::load_sboms(reads, &[id]).await?;
    pagination::open_verdict_evidence(id, reads).await?;
    let mut batches = pagination::VerdictEvidence::default();
    let mut prepare = async |done| {
        let limit = max_groups.map_or(batch_size, |limit| batch_size.min(limit - done));
        let (evidence, groups) = batches.next_batch(limit, reads).await?;
        let evidence_count = evidence.len();
        let verdicts = service
            .verdicts(id, &request, evidence, &mut snapshot, reads, true)
            .await?;
        let finished = batches.finished() || max_groups == Some(done + groups);
        Ok::<_, Error>((verdicts, groups, evidence_count, finished))
    };
    let mut batch = prepare(0).await?;
    let mut done = 0;
    let mut evidence_rows = 0;
    let mut write_time = std::time::Duration::ZERO;
    loop {
        let (verdicts, groups, evidence_count, finished) = batch;
        done += groups;
        evidence_rows += evidence_count;
        let write = async {
            let start = std::time::Instant::now();
            write_verdicts(id, verdicts, writes).await?;
            Ok::<_, Error>(start.elapsed())
        };
        let next = if finished {
            write_time += write.await?;
            None
        } else {
            let (elapsed, next) = tokio::try_join!(write, prepare(done))?;
            write_time += elapsed;
            Some(next)
        };
        if let Some(progress) = progress {
            progress.update(if finished { done } else { 0 }, done).await;
        }
        let Some(next) = next else { break };
        batch = next;
    }
    reads.execute_unprepared("CLOSE verdict_evidence").await?;
    Ok((done, evidence_rows, write_time))
}

/// Replace an SBOM's snapshot in bounded groups inside the caller's publication transaction,
/// writing only the verdicts which changed.
async fn rebuild(
    id: Uuid,
    revision: i64,
    inputs: VerdictInputRevision,
    batch_size: usize,
    progress: Option<&Progress<'_>>,
    reads: &DatabaseTransaction,
    writes: &DatabaseTransaction,
) -> Result<(), Error> {
    let batch_size = batch_size.max(1);
    let mut dirty = Vec::new();
    if inputs.generation.is_some()
        && inputs.completed_revision == revision
        && inputs.full_input_revision <= inputs.completed_input_revision
    {
        dirty = EvidenceGroup::find_by_statement(sql(
            "SELECT node_id, vulnerability_id FROM correlation_verdict_dirty_group \
             WHERE sbom_id=$1 AND input_revision>$2 AND input_revision<=$3 ORDER BY node_id, vulnerability_id",
            [id.into(), inputs.completed_input_revision.into(), inputs.input_revision.into()],
        )).all(reads).instrument(info_span!("loading dirty verdict groups")).await?;
    }
    if !dirty.is_empty() {
        let service = CorrelationService::default();
        let request = ResolutionRequest {
            include_explanation: true,
            ..Default::default()
        };
        // the suppliers of the SBOM's packages are the same for every batch
        let mut snapshot = ProviderSnapshot::load_sboms(reads, &[id]).await?;
        if let Some(progress) = progress {
            progress.update(dirty.len(), 0).await;
        }
        let mut done = 0;
        for keys in dirty.chunks(batch_size) {
            let evidence = pagination::evidence_for_groups(id, keys, reads).await?;
            let verdicts = service
                .verdicts(id, &request, evidence, &mut snapshot, reads, true)
                .await?;
            let retained: HashSet<_> = verdicts
                .iter()
                .map(|v| (v.component.node_id.as_str(), v.vulnerability.id.as_str()))
                .collect();
            let obsolete = keys
                .iter()
                .filter(|k| !retained.contains(&(k.node_id.as_str(), k.vulnerability_id.as_str())))
                .cloned()
                .collect::<Vec<_>>();
            delete_verdicts(id, &obsolete, writes).await?;
            write_verdicts(id, verdicts, writes).await?;
            done += keys.len();
            if let Some(progress) = progress {
                progress.update(dirty.len(), done).await;
            }
        }
    } else {
        write_full_publication(id, batch_size, None, progress, reads, writes).await?;
        if inputs.generation.is_some() {
            prune_obsolete_verdicts(id, reads, writes).await?;
        }
    }
    writes
        .execute_raw(sql(
            "DELETE FROM correlation_verdict_fact WHERE sbom_id=$1 AND references_count=0",
            [id.into()],
        ))
        .await?;
    write_counts(id, writes).await?;
    // Publish the revision we computed, even if newer inputs are already available. The
    // revision mismatch keeps it pending without discarding work during continuous ingestion.
    let updated = writes.execute_raw(sql(
        "UPDATE correlation_verdict_state SET completed_revision=$2,completed_input_revision=$3,generation=$4,completed_at=clock_timestamp(),attempts=0 WHERE sbom_id=$1 AND EXISTS (SELECT 1 FROM correlation_verdict_revision WHERE resolver_version=$5)",
        vec![id.into(), revision.into(), inputs.input_revision.into(), Uuid::now_v7().into(), RESOLVER_VERSION.into()],
    )).await?;
    if updated.rows_affected() != 1 {
        return Err(Error::Conflict(
            "the verdict resolver version changed during computation".into(),
        ));
    }
    // Writers lock verdict state before recording keys. Follow that order and only
    // clear generations included in our read snapshot: concurrent edits stay queued.
    writes
        .execute_raw(sql(
            "DELETE FROM correlation_verdict_dirty_group WHERE sbom_id=$1 AND input_revision<=$2",
            [id.into(), inputs.input_revision.into()],
        ))
        .await?;
    writes
        .execute_raw(sql(
            "UPDATE correlation_verdict_publication SET revision=revision+1",
            vec![],
        ))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;

/// Publish explicitly inside fixture transactions; production only uses the durable worker.
#[cfg(test)]
pub(crate) async fn publish_for_test(id: Uuid, tx: &DatabaseTransaction) -> Result<(), Error> {
    publish_in_batches_for_test(id, BATCH_SIZE, tx).await
}

/// Like [`publish_for_test`], resolving the given number of groups at once.
#[cfg(test)]
pub(crate) async fn publish_in_batches_for_test(
    id: Uuid,
    batch_size: usize,
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    let row = tx
        .query_one_raw(sql("SELECT revision FROM correlation_verdict_revision", []))
        .await?
        .ok_or_else(|| DbErr::Custom("missing verdict state".into()))?;
    rebuild(
        id,
        row.try_get("", "revision")?,
        verdict_inputs(id, tx).await?,
        batch_size,
        None,
        tx,
        tx,
    )
    .await
}

#[cfg(test)]
mod benchmark;
