//! Pages select complete verdict groups, never individual evidence rows.
use super::*;

use sea_orm::{
    DbBackend, ExprTrait, QueryOrder, QuerySelect, QueryTrait, Select, Value,
    sea_query::{Expr, Order},
};
use trustify_common::{
    db::{limiter::LimiterTrait, pagination_cache::PaginationCache},
    model::{PaginatedResults, Pagination},
};

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, FromQueryResult)]
pub(super) struct EvidenceGroup {
    pub(super) node_id: String,
    pub(super) vulnerability_id: String,
}

/// Read one ordered pass over eligible evidence. A cursor lets the worker load the
/// rest of the inputs using the same snapshot between fetches.
pub(super) async fn open_verdict_evidence(
    sbom_id: Uuid,
    connection: &DatabaseTransaction,
) -> Result<(), Error> {
    let mut statement = eligible_evidence(sbom_id)
        // Use the column collation so the existing evidence-group index can provide
        // the first two sort keys. Verdicts use C collation; only group equality
        // matters here, because obsolete verdicts are selected separately.
        .order_by_asc(correlation_evidence_detail::Column::NodeId)
        .order_by_asc(correlation_evidence_detail::Column::VulnerabilityId)
        .order_by_asc(correlation_evidence_detail::Column::Id)
        .build(DbBackend::Postgres);
    statement
        .sql
        .insert_str(0, "DECLARE verdict_evidence NO SCROLL CURSOR FOR ");
    connection.execute_raw(statement).await?;
    Ok(())
}

#[derive(Default)]
pub(super) struct VerdictEvidence {
    pending: std::collections::VecDeque<correlation_evidence_detail::Model>,
    exhausted: bool,
}

impl VerdictEvidence {
    /// Return up to `batch_size` complete groups. A lookahead distinguishes a
    /// group that crosses a fetch boundary from the last group of the SBOM.
    pub(super) async fn next_batch(
        &mut self,
        batch_size: usize,
        connection: &DatabaseTransaction,
    ) -> Result<(Vec<correlation_evidence_detail::Model>, usize), Error> {
        const FETCH: usize = 1000;
        let mut rows = Vec::<correlation_evidence_detail::Model>::new();
        let mut groups = 0;
        loop {
            if self.pending.is_empty() && !self.exhausted {
                let page = correlation_evidence_detail::Model::find_by_statement(
                    trustify_common::db::sql("FETCH 1000 FROM verdict_evidence", []),
                )
                .all(connection)
                .instrument(info_span!("fetching verdict evidence"))
                .await?;
                self.exhausted = page.len() < FETCH;
                self.pending = page.into();
            }
            let Some(next) = self.pending.front() else {
                break;
            };
            if rows.last().is_none_or(|previous| {
                previous.node_id != next.node_id
                    || previous.vulnerability_id != next.vulnerability_id
            }) {
                if groups == batch_size {
                    break;
                }
                groups += 1;
            }
            rows.extend(self.pending.pop_front());
        }
        Ok((rows, groups))
    }

    pub(super) fn finished(&self) -> bool {
        self.exhausted && self.pending.is_empty()
    }
}

/// Stored statements remain facts; only current advisories participate in resolution.
fn eligible_evidence(sbom_id: Uuid) -> Select<correlation_evidence_detail::Entity> {
    correlation_evidence_detail::Entity::find()
        .filter(correlation_evidence_detail::Column::SbomId.eq(sbom_id))
        .filter(Expr::exists(
            advisory::Entity::find()
                .filter(Expr::col((advisory::Entity, advisory::Column::Id)).equals((
                    correlation_evidence_detail::Entity,
                    correlation_evidence_detail::Column::AdvisoryId,
                )))
                // `IS NOT TRUE` must be literal to match partial index `not_deprecated WHERE deprecated IS NOT TRUE`; `is_not(true)` emits `IS NOT $n` which Postgres rejects
                .filter(Expr::cust("advisory.deprecated IS NOT TRUE"))
                .into_query(),
        ))
}

/// Select evidence for an SBOM, applying optional node and vulnerability filters.
///
/// The evidence of a node is the one of its class' representative.
pub(super) fn evidence_query(
    sbom_id: Uuid,
    request: &ResolutionRequest,
) -> Select<correlation_evidence_detail::Entity> {
    let mut query = eligible_evidence(sbom_id);
    if let Some(node) = &request.node_id {
        query = query.filter(
            Expr::col(correlation_evidence_detail::Column::NodeId)
                .eq(class::representative(sbom_id, node)),
        );
    }
    if let Some(vulnerability) = &request.vulnerability_id {
        query =
            query.filter(correlation_evidence_detail::Column::VulnerabilityId.eq(vulnerability));
    }
    query
}

/// Load all evidence for the selected verdict keys, ordered by evidence ID.
/// An empty selection returns no evidence without querying the database.
pub(super) async fn evidence_for_groups(
    sbom_id: Uuid,
    groups: &[EvidenceGroup],
    connection: &DatabaseTransaction,
) -> Result<Vec<correlation_evidence_detail::Model>, Error> {
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let (nodes, vulnerabilities): (Vec<_>, Vec<_>) = groups
        .iter()
        .map(|group| (group.node_id.clone(), group.vulnerability_id.clone()))
        .unzip();
    Ok(eligible_evidence(sbom_id)
        .filter(Expr::cust_with_values(
            "(node_id, vulnerability_id) IN (SELECT * FROM unnest($1::text[], $2::text[]))",
            [Value::from(nodes), Value::from(vulnerabilities)],
        ))
        .order_by_asc(correlation_evidence_detail::Column::Id)
        .all(connection)
        .await?)
}

impl CorrelationService {
    /// Page components with no evidence in the SBOM, excluding its root node.
    /// The optional node filter applies before pagination; identifiers are loaded only
    /// for selected components. Totals are optional and cached, and invalid limits fail.
    pub async fn unmatched_page(
        &self,
        sbom_id: Uuid,
        node_id: Option<&str>,
        paginated: impl Pagination,
        cache: &PaginationCache,
        connection: &DatabaseTransaction,
    ) -> Result<PaginatedResults<ComponentRef>, Error> {
        let evidence = eligible_evidence(sbom_id)
            .select_only()
            .column(correlation_evidence_detail::Column::NodeId)
            .filter(
                // the evidence of the node's class
                Expr::col((
                    correlation_evidence_detail::Entity,
                    correlation_evidence_detail::Column::NodeId,
                ))
                .eq(Expr::cust(
                    "coalesce((SELECT c.representative_node_id FROM correlation_node_class c \
                     WHERE c.sbom_id = sbom_node.sbom_id AND c.node_id = sbom_node.node_id), \
                     sbom_node.node_id)",
                )),
            );
        let root = sbom::Entity::find()
            .select_only()
            .column(sbom::Column::NodeId)
            .filter(sbom::Column::SbomId.eq(sbom_id));
        let mut query = sbom_node::Entity::find()
            .filter(sbom_node::Column::SbomId.eq(sbom_id))
            .filter(Expr::exists(evidence.into_query()).not())
            .filter(sbom_node::Column::NodeId.not_in_subquery(root.into_query()));
        if let Some(node) = node_id {
            query = query.filter(sbom_node::Column::NodeId.eq(node));
        }
        let selected = query
            .order_by(Expr::cust("sbom_node.node_id COLLATE \"C\""), Order::Asc)
            .limiting(connection, paginated, cache)?
            .fetch()
            .await?;
        let total = selected.total.requested(paginated.total()).await?;
        let items = if selected.items.is_empty() {
            Vec::new()
        } else {
            let nodes = selected
                .items
                .iter()
                .map(|n| n.node_id.as_str())
                .collect::<Vec<_>>();
            let identifiers = self
                .extractors
                .component_identifiers(sbom_id, Some(&nodes), connection)
                .await?;
            selected
                .items
                .into_iter()
                .map(|n| build_component_ref(n.node_id, n.name, &identifiers))
                .collect()
        };
        Ok(PaginatedResults { items, total })
    }
}
