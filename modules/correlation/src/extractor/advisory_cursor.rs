use crate::error::Error;
use futures_util::{stream, stream::BoxStream};
use sea_orm::{ConnectionTrait, DatabaseTransaction, FromQueryResult, Statement};
use std::{collections::VecDeque, num::NonZeroUsize};
use trustify_common::db::sql;
use uuid::Uuid;

/// Fetch complete nodes from a transaction-local cursor. Between fetches the
/// caller can run additional queries or write evidence on the same connection.
/// Exhaustion closes the cursor immediately. If the stream is dropped early,
/// PostgreSQL releases its cursor when the transaction ends.
pub(super) async fn matching_nodes<'a, Row>(
    name: &'static str,
    mut query: Statement,
    node: fn(&Row) -> (Uuid, &str),
    tx: &'a DatabaseTransaction,
    fetch_rows: NonZeroUsize,
) -> Result<BoxStream<'a, Result<Vec<Row>, Error>>, Error>
where
    Row: FromQueryResult + Send + 'a,
{
    let cursor = format!("{name}_{}", Uuid::new_v4().simple());
    // Match Rust's ordering of NodeRef across all extractor streams.
    query.sql = format!(
        "DECLARE {cursor} NO SCROLL CURSOR FOR SELECT * FROM ({}) AS matches \
         ORDER BY sbom_id, node_id COLLATE \"C\"",
        query.sql,
    );
    tx.execute_raw(query).await?;

    let fetch_size = fetch_rows.get();
    let fetch = format!("FETCH {fetch_size} FROM {cursor}");
    let close = format!("CLOSE {cursor}");
    Ok(Box::pin(stream::try_unfold(
        (VecDeque::<Row>::new(), false, fetch, close, 0usize, 0usize),
        move |(mut pending, mut exhausted, fetch, close, mut rows, mut largest)| async move {
            let mut group = Vec::new();
            loop {
                if pending.is_empty() && !exhausted {
                    let page = Row::find_by_statement(sql(&fetch, [])).all(tx).await?;
                    rows += page.len();
                    exhausted = page.len() < fetch_size;
                    if exhausted {
                        tx.execute_raw(sql(&close, [])).await?;
                    }
                    pending = page.into();
                }

                match pending.front() {
                    Some(next) if group.first().is_none_or(|first| node(first) == node(next)) => {
                        group.extend(pending.pop_front());
                    }
                    _ if group.is_empty() => {
                        tracing::debug!(
                            cursor = name,
                            rows,
                            largest_node_rows = largest,
                            "advisory cursor exhausted"
                        );
                        return Ok(None);
                    }
                    _ => {
                        largest = largest.max(group.len());
                        return Ok(Some((
                            group,
                            (pending, exhausted, fetch, close, rows, largest),
                        )));
                    }
                }
            }
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FETCH_SIZE: usize = 1000;
    use futures_util::TryStreamExt;
    use sea_orm::TransactionTrait;
    use test_context::test_context;
    use test_log::test;
    use trustify_test_context::TrustifyContext;

    #[derive(FromQueryResult)]
    struct Row {
        sbom_id: Uuid,
        node_id: String,
    }

    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn dropping_a_stream_allows_another_cursor_in_the_same_transaction(
        ctx: &TrustifyContext,
    ) -> anyhow::Result<()> {
        let tx = ctx.db.begin().await?;
        let query = sql(
            "SELECT $1::uuid AS sbom_id, lpad(n::text, 4, '0') AS node_id \
             FROM generate_series(1, $2::int) AS n",
            [Uuid::new_v4().into(), (FETCH_SIZE as i32 + 1).into()],
        );
        let node: fn(&Row) -> (Uuid, &str) = |row| (row.sbom_id, &row.node_id);
        let mut first = matching_nodes(
            "test_advisory_cursor",
            query.clone(),
            node,
            &tx,
            NonZeroUsize::new(FETCH_SIZE).unwrap(),
        )
        .await?;
        assert!(first.try_next().await?.is_some());
        drop(first);

        let second = matching_nodes(
            "test_advisory_cursor",
            query,
            node,
            &tx,
            NonZeroUsize::new(FETCH_SIZE).unwrap(),
        )
        .await?
        .try_collect::<Vec<_>>()
        .await?;
        assert_eq!(second.len(), FETCH_SIZE + 1);
        tx.commit().await?;
        Ok(())
    }

    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn yields_complete_nodes_across_fetches(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let tx = ctx.db.begin().await?;
        let sbom = Uuid::new_v4();
        let mut nodes = matching_nodes(
            "test_advisory_cursor",
            sql(
                "SELECT $1::uuid AS sbom_id, CASE WHEN n = 1 THEN 'é' ELSE 'z' END AS node_id \
                 FROM generate_series(1, $2::int) AS n",
                [sbom.into(), (2 * FETCH_SIZE as i32 + 1).into()],
            ),
            |row: &Row| (row.sbom_id, &row.node_id),
            &tx,
            NonZeroUsize::new(FETCH_SIZE).unwrap(),
        )
        .await?;
        let first = nodes.try_next().await?.expect("first node");
        assert_eq!(first.len(), 2 * FETCH_SIZE);
        assert!(
            first
                .iter()
                .all(|row| row.sbom_id == sbom && row.node_id == "z")
        );
        let second = nodes.try_next().await?.expect("second node");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].node_id, "é");
        assert!(nodes.try_next().await?.is_none());
        Ok(())
    }
}
