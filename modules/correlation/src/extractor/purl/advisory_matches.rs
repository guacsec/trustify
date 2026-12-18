use super::{
    AdvisoryMatches, Alias, AssertionStatus, ColumnTrait, ConnectionTrait, DatabaseTransaction,
    DbBackend, Ecosystem, EntityTrait, Error, FromQueryResult, MatchRow, NodeRef, Package,
    PackageRow, PostgresQueryBuilder, PurlStatusMatch, PurlStatusRow, QueryFilter, QuerySelect,
    RangeRule, Scope, Stated, StatedModel, StatedRows, Statement, StreamMatch, Uuid,
    advisory_targets, group, group_prepared, map_status, purl_status, purl_status_matches,
    qualified_purl, rules, sources, sql,
};
use crate::{
    extractor::{NodeMatch, advisory_cursor::matching_nodes},
    service::tuning::AdvisoryMatchConfig,
};
use futures_util::{
    TryStreamExt,
    stream::{self, BoxStream},
};
use spool::Spool;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    mem::size_of,
    sync::Arc,
};

#[derive(FromQueryResult)]
struct Target {
    sbom_id: Uuid,
    node_id: String,
    versioned_purl_id: Uuid,
    qualifiers: qualified_purl::Qualifiers,
}

pub(super) async fn matching(
    advisory_id: Uuid,
    config: AdvisoryMatchConfig,
    tx: &DatabaseTransaction,
) -> Result<AdvisoryMatches<'_>, Error> {
    if purl_status::Entity::find()
        .select_only()
        .column(purl_status::Column::Id)
        .filter(purl_status::Column::AdvisoryId.eq(advisory_id))
        .into_tuple::<Uuid>()
        .one(tx)
        .await?
        .is_none()
    {
        return Ok(Box::pin(stream::empty()));
    }

    let rules = rules(tx).await?;
    let sources = sources(&rules).collect::<Vec<_>>();
    let Some(query) = purl_status_matches(&Scope::AdvisoryRanges(advisory_id), &sources) else {
        return Ok(Box::pin(stream::empty()));
    };
    let (query, values) = query.build(PostgresQueryBuilder);
    // The generated name allows more than one live stream in a transaction. The relation holds
    // each matched version/range once. The cursor orders only the much narrower target rows.
    let table = format!("advisory_purl_ranges_{}", Uuid::new_v4().simple());
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!("CREATE TEMP TABLE {table} ON COMMIT DROP AS {query}"),
        values,
    ))
    .await?;
    tx.execute_unprepared(&format!(
        "CREATE INDEX ON pg_temp.{table} (versioned_purl_id)"
    ))
    .await?;
    let claims = format!("{table}_claims");
    tx.execute_raw(sql(
        &format!(
            "CREATE TEMP TABLE {claims} ON COMMIT DROP AS
             WITH claim AS MATERIALIZED (
                 SELECT DISTINCT unnest(status_ids) AS id FROM pg_temp.{table}
             ), stated AS MATERIALIZED (
                 SELECT id, advisory_id, vulnerability_id, base_purl_id, qualified_purl_id,
                        source_provider, assertion_context_id, is_default
                 FROM purl_status WHERE advisory_id = $1
             )
             {CLAIM_DETAILS}"
        ),
        [advisory_id.into()],
    ))
    .await?;
    tx.execute_unprepared(&format!(
        "CREATE UNIQUE INDEX ON pg_temp.{claims} (source_id)"
    ))
    .await?;

    let cache = VersionCache::load(advisory_id, &table, tx, config).await?;
    let targets = advisory_targets(&Alias::new(&table));
    let (query, values) = targets.build(PostgresQueryBuilder);
    let targets = matching_nodes(
        "advisory_purl",
        Statement::from_sql_and_values(DbBackend::Postgres, query, values),
        |row: &Target| (row.sbom_id, &row.node_id),
        tx,
        config.fetch_rows,
    )
    .await?;
    let initial = (targets, rules, table, cache, None);
    Ok(Box::pin(stream::try_unfold(
        initial,
        move |(mut targets, rules, table, mut cache, mut spill): (
            _,
            _,
            _,
            _,
            Option<SpilledNode<'_>>,
        )| async move {
            loop {
                if let Some(active) = &mut spill {
                    if let Some(rows) = active.rows.try_next().await? {
                        let matches = resolve_spill(&active.node, rows, &rules, &mut cache)?;
                        return Ok(Some((matches, (targets, rules, table, cache, spill))));
                    }
                    spill = None;
                }
                let Some(rows) = targets.try_next().await? else {
                    tx.execute_unprepared(&format!(
                        "DROP TABLE pg_temp.{table}, pg_temp.{table}_claims"
                    ))
                    .await?;
                    return Ok(None);
                };
                match match_node(rows, &mut cache, &table, &rules, tx).await? {
                    NodeMatches::Complete(matches) => {
                        return Ok(Some((matches, (targets, rules, table, cache, spill))));
                    }
                    NodeMatches::Spilled(node) => spill = Some(node),
                }
            }
        },
    )))
}

struct VersionCache {
    versions: BudgetCache<Arc<[PreparedClaim]>>,
    stated: BudgetCache<Arc<Stated>>,
    ranges: Spool<PurlStatusMatch>,
    claims: Spool<ClaimDetails>,
    packages: Spool<PackageRow>,
    advisory_id: Uuid,
    publisher: Option<Arc<str>>,
    config: AdvisoryMatchConfig,
}

struct BudgetCache<T> {
    entries: HashMap<Uuid, (usize, T)>,
    insertion_order: VecDeque<Uuid>,
    bytes: usize,
}

impl<T> Default for BudgetCache<T> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
            bytes: 0,
        }
    }
}

impl<T> BudgetCache<T> {
    fn insert(&mut self, id: Uuid, value: T, bytes: usize, budget: usize) {
        if bytes > budget || self.entries.contains_key(&id) {
            return;
        }
        while self.bytes > budget - bytes {
            let Some((size, _)) = self
                .insertion_order
                .pop_front()
                .and_then(|first| self.entries.remove(&first))
            else {
                // A cache miss is safe. Discard inconsistent accounting before filling again.
                *self = Self::default();
                break;
            };
            self.bytes -= size;
        }
        self.entries.insert(id, (bytes, value));
        self.insertion_order.push_back(id);
        self.bytes += bytes;
    }
}

struct PreparedClaim {
    row: PurlStatusRow,
    status: AssertionStatus,
    stream: StreamMatch,
    bytes: usize,
}

impl VersionCache {
    async fn load(
        advisory_id: Uuid,
        table: &str,
        tx: &DatabaseTransaction,
        config: AdvisoryMatchConfig,
    ) -> Result<Self, Error> {
        let mut ranges = Spool::new(config.range_index_bytes)?;
        let mut claims = Spool::new(config.claim_index_bytes)?;
        let mut packages = Spool::new(config.package_index_bytes)?;
        let query = PurlStatusMatch::find_by_statement(sql(
            &format!(
                "SELECT * FROM (
                     SELECT ranges.*, sum(cardinality(status_ids)) OVER
                         (PARTITION BY versioned_purl_id) AS expanded
                     FROM pg_temp.{table} ranges
                 ) bounded
                 WHERE expanded <= $1 ORDER BY versioned_purl_id"
            ),
            [((config.node_bytes / size_of::<PreparedClaim>()) as i64).into()],
        ));
        let mut rows = query.stream(tx).await?;
        while let Some(row) = rows.try_next().await? {
            ranges.append(row.versioned_purl_id, &row)?;
        }
        drop(rows);

        let publisher = match tx
            .query_one_raw(sql(
                "SELECT publisher_namespace FROM advisory WHERE id = $1",
                [advisory_id.into()],
            ))
            .await?
        {
            Some(row) => row.try_get_by_index::<Option<String>>(0)?.map(Arc::from),
            None => None,
        };
        let query = ClaimRow::find_by_statement(sql(
            &format!(
                "SELECT source_id, vulnerability_id, source_provider, assertion_context_id,
                        is_default, package_ref,
                        CASE WHEN source_id = package_ref THEN
                            jsonb_build_object(
                                'key', jsonb_build_object('base_purl_id', base_purl_id,
                                                          'qualified_purl_id', qualified_purl_id),
                                'ty', ty, 'namespace', namespace, 'name', name,
                                'source_purl', source_purl)
                        END AS package
                 FROM (
                     SELECT *, first_value(source_id) OVER (
                         PARTITION BY base_purl_id, qualified_purl_id ORDER BY source_id
                     ) AS package_ref
                     FROM pg_temp.{table}_claims
                 ) inputs ORDER BY source_id"
            ),
            [],
        ));
        let mut rows = query.stream(tx).await?;
        while let Some(row) = rows.try_next().await? {
            claims.append(row.claim.source_id, &row.claim)?;
            if let Some(package) = row.package {
                let package = serde_json::from_value(package).map_err(Error::MatchedValue)?;
                packages.append(row.claim.source_id, &package)?;
            }
        }
        Ok(Self {
            versions: BudgetCache::default(),
            stated: BudgetCache::default(),
            ranges,
            claims,
            packages,
            advisory_id,
            publisher,
            config,
        })
    }

    fn get(&mut self, version: Uuid) -> Result<Option<Arc<[PreparedClaim]>>, Error> {
        if let Some((_, rows)) = self.versions.entries.get(&version) {
            return Ok(Some(rows.clone()));
        }
        let matches = self.ranges.read(version)?;
        // Every target version comes from the staged ranges. An empty result here means its
        // minimum expanded size already exceeds the node budget.
        if matches.is_empty() {
            return Ok(None);
        }
        let ids = matches
            .iter()
            .flat_map(|m| m.matched.status_ids.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let stated = self.load_claims(ids)?;
        let mut rows = Vec::new();
        let mut bytes = 128;
        // The prepared rows share their claim and range allocations. Charge each shared
        // allocation once per cached version, independently of the conservative node budget.
        let mut cache_bytes = 128
            + stated
                .values()
                .map(|claim| stated_bytes(claim))
                .sum::<usize>();
        let qualifiers = Arc::new(qualified_purl::Qualifiers::default());
        for matched in matches {
            let mut matched = matched.matched;
            let Some(status) = map_status(&matched.slug) else {
                continue;
            };
            let ids = std::mem::take(&mut matched.status_ids);
            let matched = Arc::new(matched);
            let mut candidates = ids
                .iter()
                .filter_map(|id| stated.get(id))
                .map(|stated| PurlStatusRow {
                    stated: stated.clone(),
                    matched: matched.clone(),
                    sbom_qualifiers: qualifiers.clone(),
                })
                .peekable();
            if let Some(stream) = candidates.peek().and_then(PurlStatusRow::stream_match) {
                cache_bytes += range_bytes(&matched);
                for row in candidates {
                    let size = row_bytes(&row);
                    bytes += size;
                    if bytes > self.config.node_bytes {
                        return Ok(None);
                    }
                    cache_bytes += size_of::<PreparedClaim>();
                    rows.push(PreparedClaim {
                        row,
                        status,
                        stream,
                        bytes: size,
                    });
                }
            }
        }
        let rows: Arc<[PreparedClaim]> = rows.into();
        self.versions.insert(
            version,
            rows.clone(),
            cache_bytes,
            self.config.version_cache_bytes,
        );
        Ok(Some(rows))
    }

    fn load_claims(&mut self, ids: Vec<Uuid>) -> Result<StatedRows, Error> {
        let mut result = StatedRows::new();
        let mut packages = HashMap::new();
        for id in ids {
            if let Some((_, claim)) = self.stated.entries.get(&id) {
                result.insert(id, claim.clone());
                continue;
            }
            if let Some(row) = self.claims.read(id)?.pop() {
                let (package, key) = match packages.entry(row.package_ref) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let package = self
                            .packages
                            .read(row.package_ref)?
                            .pop()
                            .ok_or(Error::MissingDetail)?;
                        let key = package.key;
                        entry.insert((Arc::new(Package::from(package)), key))
                    }
                };
                let stated = StatedModel {
                    source_id: id,
                    advisory_id: self.advisory_id,
                    vulnerability_id: row.vulnerability_id,
                    package: *key,
                    source_provider: row.source_provider,
                    assertion_context_id: row.assertion_context_id,
                    is_default: row.is_default,
                };
                let claim = Arc::new(Stated::new(stated, package.clone(), self.publisher.clone()));
                self.stated.insert(
                    id,
                    claim.clone(),
                    stated_bytes(&claim) + 128,
                    self.config.claim_cache_bytes,
                );
                result.insert(id, claim);
            }
        }
        Ok(result)
    }
}

#[derive(FromQueryResult)]
struct ClaimRow {
    #[sea_orm(nested)]
    claim: ClaimDetails,
    package: Option<serde_json::Value>,
}

#[derive(FromQueryResult, serde::Serialize, serde::Deserialize)]
struct ClaimDetails {
    source_id: Uuid,
    vulnerability_id: String,
    source_provider: Option<serde_json::Value>,
    assertion_context_id: Option<Uuid>,
    is_default: bool,
    package_ref: Uuid,
}

// A missing qualified PURL must never turn a qualified claim into a legacy claim.
const CLAIM_DETAILS: &str =
    "SELECT s.id AS source_id, s.advisory_id, s.vulnerability_id, s.base_purl_id,
                s.qualified_purl_id, s.source_provider, s.assertion_context_id, s.is_default,
                b.type AS ty, b.namespace, b.name, q.purl AS source_purl
         FROM claim
         JOIN stated s ON s.id = claim.id
         JOIN base_purl b ON b.id = s.base_purl_id
         LEFT JOIN qualified_purl q ON q.id = s.qualified_purl_id
         WHERE s.qualified_purl_id IS NULL OR q.id IS NOT NULL";

fn stated_bytes(stated: &Stated) -> usize {
    let package = &stated.package;
    size_of_val(stated)
        + size_of_val(package.as_ref())
        + 64
        + stated.vulnerability_id.capacity()
        // The serialized provider bounds its text. Charge it again for the parsed representation.
        + 2 * stated.provider_key.capacity()
        + stated.publisher_namespace.as_ref().map_or(0, |s| s.len())
        + package.identifier.capacity()
        + package.base.ty.capacity()
        + package.base.name.capacity()
        + package.base.namespace.as_ref().map_or(0, String::capacity)
        + package.qualifiers.as_ref().map_or(0, |qualifiers| {
            qualifiers
                .iter()
                .map(|(key, value)| 96 + key.capacity() + value.capacity())
                .sum()
        })
}

fn range_bytes(matched: &MatchRow) -> usize {
    size_of_val(matched)
        + matched.slug.capacity()
        + matched.sbom_version.capacity()
        + matched
            .range_low_version
            .as_ref()
            .map_or(0, String::capacity)
        + matched
            .range_high_version
            .as_ref()
            .map_or(0, String::capacity)
}

fn row_bytes(row: &PurlStatusRow) -> usize {
    size_of::<PreparedClaim>() + range_bytes(&row.matched) + stated_bytes(&row.stated)
}

enum NodeMatches<'a> {
    Complete(Vec<NodeMatch>),
    Spilled(SpilledNode<'a>),
}

async fn match_node<'a>(
    rows: Vec<Target>,
    cache: &mut VersionCache,
    table: &str,
    rules: &[Box<dyn RangeRule>],
    tx: &'a DatabaseTransaction,
) -> Result<NodeMatches<'a>, Error> {
    let Some(first) = rows.first() else {
        return Ok(NodeMatches::Complete(Vec::new()));
    };
    let node = NodeRef {
        sbom_id: first.sbom_id,
        node_id: first.node_id.clone(),
    };
    let keys = rows
        .into_iter()
        .map(|row| {
            (
                row.versioned_purl_id,
                Ecosystem::matched_qualifiers(&row.qualifiers.0),
            )
        })
        .collect::<BTreeSet<_>>();
    let mut by_vulnerability = BTreeMap::<_, Vec<_>>::new();
    let mut bytes = 0usize;
    for (version, qualifiers) in &keys {
        let qualifiers = qualified_purl::Qualifiers(qualifiers.clone());
        let Some(claims) = cache.get(*version)? else {
            drop(by_vulnerability);
            return spill_node(node, &keys, table, tx, cache.config)
                .await
                .map(NodeMatches::Spilled);
        };
        for claim in claims.iter() {
            let row = &claim.row;
            if row.qualifiers_match_for(&qualifiers) {
                bytes += claim.bytes;
                if bytes > cache.config.node_bytes {
                    drop(by_vulnerability);
                    drop(claims);
                    return spill_node(node, &keys, table, tx, cache.config)
                        .await
                        .map(NodeMatches::Spilled);
                }
                let source = rule_of(rules, row.matched.source)?;
                by_vulnerability
                    .entry(row.stated.vulnerability_id.clone())
                    .or_default()
                    .push(((), source, row.clone(), claim.status, claim.stream));
            }
        }
    }
    // Stream precedence and default shadowing never cross a vulnerability boundary.
    Ok(NodeMatches::Complete(
        by_vulnerability
            .into_values()
            .flat_map(group_prepared)
            .map(|(_, assertion)| NodeMatch {
                node: node.clone(),
                assertion,
            })
            .collect(),
    ))
}

fn rule_of(rules: &[Box<dyn RangeRule>], index: i32) -> Result<Option<&dyn RangeRule>, Error> {
    match index {
        0 => Ok(None),
        1.. => rules
            .get((index - 1) as usize)
            .map(|rule| Some(rule.as_ref()))
            .ok_or(Error::CandidateSource(index)),
        _ => Err(Error::CandidateSource(index)),
    }
}

#[derive(FromQueryResult)]
struct SpillMatch {
    sbom_id: Uuid,
    node_id: String,
    qualifiers: qualified_purl::Qualifiers,
    #[sea_orm(nested)]
    matched: MatchRow,
}

struct SpilledNode<'a> {
    node: NodeRef,
    rows: BoxStream<'a, Result<Vec<SpillMatch>, Error>>,
}

/// Let PostgreSQL order an unusually large node's raw matches by vulnerability. The cursor's
/// sort can spill under work_mem. Keep all versions of a vulnerability together for precedence.
async fn spill_node<'a>(
    node: NodeRef,
    keys: &BTreeSet<super::Key>,
    table: &str,
    tx: &'a DatabaseTransaction,
    config: AdvisoryMatchConfig,
) -> Result<SpilledNode<'a>, Error> {
    let keys = keys
        .iter()
        .map(|(id, qualifiers)| serde_json::json!({ "versioned_purl_id": id, "qualifiers": qualifiers }))
        .collect::<Vec<_>>();
    // The local cursor groups by its node_id column. Here it contains the vulnerability, with a
    // fixed SBOM ID. The real target node is attached once the vulnerability has been resolved.
    let statement = sql(
        &format!(
            "SELECT $2::uuid AS sbom_id, p.vulnerability_id AS node_id, targets.qualifiers,
                    m.source, m.slug, m.range_id, m.range_scheme, m.range_low_version,
                    m.range_low_inclusive, m.range_high_version, m.range_high_inclusive,
                    m.sbom_version, array_agg(p.source_id) AS status_ids
             FROM jsonb_to_recordset($1::jsonb) AS targets(versioned_purl_id uuid, qualifiers jsonb)
             JOIN pg_temp.{table} m USING (versioned_purl_id)
             CROSS JOIN LATERAL unnest(m.status_ids) AS claims(id)
             JOIN pg_temp.{table}_claims p ON p.source_id = claims.id
             GROUP BY p.vulnerability_id, targets.qualifiers, m.versioned_purl_id,
                      m.source, m.slug, m.range_id,
                      m.range_scheme, m.range_low_version, m.range_low_inclusive,
                      m.range_high_version, m.range_high_inclusive, m.sbom_version"
        ),
        [serde_json::Value::Array(keys).into(), node.sbom_id.into()],
    );
    let rows = matching_nodes(
        "advisory_purl_spill",
        statement,
        |row: &SpillMatch| (row.sbom_id, &row.node_id),
        tx,
        config.fetch_rows,
    )
    .await?;
    Ok(SpilledNode { node, rows })
}

fn resolve_spill(
    node: &NodeRef,
    rows: Vec<SpillMatch>,
    rules: &[Box<dyn RangeRule>],
    cache: &mut VersionCache,
) -> Result<Vec<NodeMatch>, Error> {
    let ids = rows
        .iter()
        .flat_map(|row| row.matched.status_ids.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let stated = cache.load_claims(ids)?;
    let mut input = Vec::new();
    for row in rows {
        let source = rule_of(rules, row.matched.source)?;
        input.extend(
            row.matched
                .into_rows(&stated, Arc::new(row.qualifiers))
                .into_iter()
                .map(|row| ((), source, row)),
        );
    }
    Ok(group(input)
        .map(|(_, assertion)| NodeMatch {
            node: node.clone(),
            assertion,
        })
        .collect())
}
mod spool;

#[test]
fn duplicate_cache_entries_do_not_consume_the_budget_twice() {
    let mut cache = BudgetCache::default();
    let first = Uuid::from_u128(1);
    let second = Uuid::from_u128(2);
    cache.insert(first, (), 2, 4);
    cache.insert(first, (), 2, 4);
    cache.insert(second, (), 2, 4);
    assert_eq!(cache.entries.len(), 2);
    assert_eq!(cache.bytes, 4);

    cache.insert(Uuid::from_u128(3), (), 1, 4);
    assert!(!cache.entries.contains_key(&first));
    assert!(cache.entries.contains_key(&second));
    assert_eq!(cache.bytes, 3);
}
