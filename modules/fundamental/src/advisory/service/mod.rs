use crate::{
    Error,
    advisory::model::{AdvisoryDetails, AdvisorySummary},
};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectionTrait, DatabaseBackend, DbErr, EntityTrait,
    FromQueryResult, IntoActiveModel, QueryResult, QuerySelect, QueryTrait, RelationTrait, Select,
    Statement,
};
use sea_query::{Alias, ColumnType, CommonTableExpression, Expr, ExprTrait, JoinType, WithClause};
use tracing::instrument;
use trustify_common::{
    db::{
        UpdateDeprecatedAdvisory,
        limiter::{LimitedResult, LimiterAsModelTrait},
        multi_model::{FromQueryResultMultiModel, SelectIntoMultiModel},
        pagination_cache::PaginationCache,
        query::{Columns, Filtering, Query},
    },
    id::{Id, TrySelectForId},
    model::{PaginatedResults, Pagination},
};
use trustify_entity::{advisory, labels::Labels, organization, source_document};
use trustify_module_ingestor::common::{Deprecation, DeprecationExt};
use uuid::Uuid;

pub struct AdvisoryService {
    cache: PaginationCache,
}

/// The assertion contexts referenced by an advisory's assertions.
const ADVISORY_CONTEXTS_SQL: &str = r#"
SELECT assertion_context_id FROM purl_status WHERE advisory_id = $1 AND assertion_context_id IS NOT NULL
UNION
SELECT assertion_context_id FROM advisory_vulnerability_cpe WHERE advisory_id = $1 AND assertion_context_id IS NOT NULL
UNION
SELECT assertion_context_id FROM advisory_vulnerability_hash WHERE advisory_id = $1 AND assertion_context_id IS NOT NULL
UNION
SELECT assertion_context_id FROM advisory_vulnerability_product_identifier WHERE advisory_id = $1 AND assertion_context_id IS NOT NULL
"#;

/// Delete those of the given assertion contexts which nothing references any more.
const DELETE_UNREFERENCED_CONTEXTS_SQL: &str = r#"
DELETE FROM assertion_context c
WHERE c.id = ANY($1)
  AND NOT EXISTS (SELECT 1 FROM purl_status WHERE assertion_context_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM advisory_vulnerability_cpe WHERE assertion_context_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM advisory_vulnerability_hash WHERE assertion_context_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM advisory_vulnerability_product_identifier WHERE assertion_context_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM correlation_evidence_context WHERE context_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM correlation_evidence_context_set_link WHERE context_id = c.id)
"#;

// Cascading advisory deletion removes the evidence, but an SBOM-local context set
// can outlive its last evidence row. Collect orphaned sets involving these products
// before checking the product foreign keys. Check each affected SBOM's references
// once; the evidence grouping index already starts with sbom_id.
const DELETE_UNREFERENCED_CONTEXT_SETS_SQL: &str = r#"
WITH candidates AS MATERIALIZED (
    SELECT DISTINCT sbom_id, set_id FROM correlation_evidence_context_set_link
    WHERE context_id = ANY($1)
), used AS MATERIALIZED (
    SELECT sbom_id, context_set_id FROM correlation_evidence
    WHERE sbom_id IN (SELECT sbom_id FROM candidates) AND context_set_id IS NOT NULL
    GROUP BY sbom_id, context_set_id
)
DELETE FROM correlation_evidence_context_set_link l USING candidates c
WHERE (l.sbom_id, l.set_id) = (c.sbom_id, c.set_id)
  AND NOT EXISTS (
      SELECT 1 FROM used u WHERE (u.sbom_id, u.context_set_id) = (c.sbom_id, c.set_id)
  )
"#;

impl AdvisoryService {
    /// Creates a new advisory service.
    pub fn new(cache: PaginationCache) -> Self {
        Self { cache }
    }

    #[instrument(skip(self, connection), err(level=tracing::Level::INFO))]
    pub async fn fetch_advisories<C: ConnectionTrait + Sync + Send>(
        &self,
        search: Query,
        paginated: impl Pagination,
        deprecation: Deprecation,
        connection: &C,
    ) -> Result<PaginatedResults<AdvisorySummary>, Error> {
        let page_before_joins = search.q.is_empty() && search.sort.is_empty();
        let query = advisory::Entity::find()
            .with_deprecation(deprecation)
            .join(
                JoinType::InnerJoin,
                advisory::Relation::SourceDocument.def(),
            )
            .join(JoinType::LeftJoin, advisory::Relation::Issuer.def())
            .filtering_with(
                search,
                Columns::from_entity::<advisory::Entity>()
                    .add_column(
                        source_document::Column::Ingested,
                        ColumnType::TimestampWithTimeZone,
                    )
                    .translator(|f, op, v| match f.split_once(':') {
                        Some(("label", key)) => Some(format!("labels:{key}{op}{v}")),
                        _ => None,
                    }),
            )?;
        let limiter = query
            .clone()
            .try_limiting_as_multi_model::<AdvisoryCatcher>(connection, paginated, &self.cache)?;
        let limiter = if page_before_joins {
            limiter.with_selector(
                paginate_advisories(query, paginated, deprecation)
                    .try_into_multi_model::<AdvisoryCatcher>()?,
            )
        } else {
            limiter
        };

        let LimitedResult { items, total } = limiter.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            total,
            items: AdvisorySummary::from_entities(&items, connection).await?,
        })
    }

    pub async fn fetch_advisory<C: ConnectionTrait + Sync + Send>(
        &self,
        id: Id,
        connection: &C,
    ) -> Result<Option<AdvisoryDetails>, Error> {
        let results = advisory::Entity::find()
            .left_join(source_document::Entity)
            .join(JoinType::LeftJoin, advisory::Relation::Issuer.def())
            .try_filter(id)?
            .try_into_multi_model::<AdvisoryCatcher>()?
            .one(connection)
            .await?;

        if let Some(catcher) = results {
            Ok(Some(
                AdvisoryDetails::from_entity(&catcher, connection).await?,
            ))
        } else {
            Ok(None)
        }
    }

    /// delete one advisory
    pub async fn delete_advisory<C: ConnectionTrait>(
        &self,
        id: Uuid,
        connection: &C,
    ) -> Result<bool, Error> {
        // the (shared) contexts of the advisory's assertions, which may become unreferenced
        let contexts = connection
            .query_all_raw(Statement::from_sql_and_values(
                connection.get_database_backend(),
                ADVISORY_CONTEXTS_SQL,
                [id.into()],
            ))
            .await?
            .into_iter()
            .map(|row| row.try_get_by_index::<Uuid>(0))
            .collect::<Result<Vec<_>, _>>()?;

        let stmt = Statement::from_sql_and_values(
            connection.get_database_backend(),
            r#"DELETE FROM advisory WHERE id=$1 RETURNING identifier, source_document_id"#,
            [id.into()],
        );

        let result = connection.query_all_raw(stmt).await?;
        if result.len() > 1 {
            return Err(Error::Data(format!("Too many rows deleted for {id}")));
        }

        for row in &result {
            let identifier = row.try_get_by_index::<String>(0)?;
            let source_document = row.try_get_by_index::<Option<Uuid>>(1)?;
            UpdateDeprecatedAdvisory::execute(connection, &identifier).await?;
            if let Some(doc) = source_document {
                source_document::Entity::delete_by_id(doc)
                    .exec(connection)
                    .await?;
            }
        }

        if !contexts.is_empty() {
            connection
                .execute_raw(Statement::from_sql_and_values(
                    connection.get_database_backend(),
                    DELETE_UNREFERENCED_CONTEXT_SETS_SQL,
                    [contexts.clone().into()],
                ))
                .await?;
            connection
                .execute_raw(Statement::from_sql_and_values(
                    connection.get_database_backend(),
                    DELETE_UNREFERENCED_CONTEXTS_SQL,
                    [contexts.into()],
                ))
                .await?;
        }

        Ok(result.len() == 1)
    }

    /// Set the labels of an advisory
    ///
    /// Returns `Ok(Some(()))` if a document was found and updated. If no document was found, it will
    /// return `Ok(None)`.
    pub async fn set_labels<C: ConnectionTrait>(
        &self,
        id: Id,
        labels: Labels,
        connection: &C,
    ) -> Result<Option<()>, Error> {
        let result = advisory::Entity::update_many()
            .try_filter(id)?
            .col_expr(advisory::Column::Labels, Expr::value(labels.validate()?))
            .exec(connection)
            .await?;

        Ok((result.rows_affected > 0).then_some(()))
    }

    /// Update the labels of an advisory
    ///
    /// Finds the advisory by id using `FOR UPDATE`, applies the mutator, and stores the result.
    /// The caller must provide a transaction for `FOR UPDATE` semantics.
    pub async fn update_labels<F>(
        &self,
        id: Id,
        mutator: F,
        connection: &impl ConnectionTrait,
    ) -> Result<Option<()>, Error>
    where
        F: FnOnce(Labels) -> Labels,
    {
        let mut query = advisory::Entity::find()
            .try_filter(id)
            .map_err(Error::IdKey)?
            .build(DatabaseBackend::Postgres);

        query.sql.push_str(" FOR UPDATE");

        let Some(result) = advisory::Entity::find()
            .from_raw_sql(query)
            .one(connection)
            .await
            .map_err(Error::from)?
        else {
            return Ok(None);
        };

        let labels = result.labels.clone();
        let mut result = result.into_active_model();
        result.labels = Set(mutator(labels).validate()?);

        result.update(connection).await.map_err(Error::from)?;

        Ok(Some(()))
    }
}

/// Select the advisory page before loading source documents and issuers.
fn paginate_advisories(
    mut query: Select<advisory::Entity>,
    paginated: impl Pagination,
    deprecation: Deprecation,
) -> Select<advisory::Entity> {
    let page = advisory::Entity::find()
        .with_deprecation(deprecation)
        .select_only()
        .column(advisory::Column::Id)
        .limit(paginated.limit())
        .offset(paginated.offset())
        .into_query();
    QueryTrait::query(&mut query)
        .with_cte(
            WithClause::new()
                .cte(
                    CommonTableExpression::new()
                        .table_name(Alias::new("page"))
                        .query(page)
                        .to_owned(),
                )
                .to_owned(),
        )
        .join(
            JoinType::InnerJoin,
            Alias::new("page"),
            Expr::col((advisory::Entity, advisory::Column::Id))
                .equals((Alias::new("page"), advisory::Column::Id)),
        );
    query
}

#[derive(Debug)]
pub struct AdvisoryCatcher {
    pub source_document: source_document::Model,
    pub advisory: advisory::Model,
    pub issuer: Option<organization::Model>,
}

impl FromQueryResult for AdvisoryCatcher {
    fn from_query_result(res: &QueryResult, _pre: &str) -> Result<Self, DbErr> {
        Ok(Self {
            source_document: Self::from_query_result_multi_model_optional(
                res,
                "",
                source_document::Entity,
            )?
            .ok_or_else(|| DbErr::Custom("Missing source document".to_string()))?,
            advisory: Self::from_query_result_multi_model(res, "", advisory::Entity)?,
            issuer: Self::from_query_result_multi_model_optional(res, "", organization::Entity)?,
        })
    }
}

impl FromQueryResultMultiModel for AdvisoryCatcher {
    fn try_into_multi_model<E: EntityTrait>(select: Select<E>) -> Result<Select<E>, DbErr> {
        select
            .try_model_columns(advisory::Entity)?
            .try_model_columns(organization::Entity)?
            .try_model_columns(source_document::Entity)
    }
}

#[cfg(test)]
#[allow(deprecated)]
pub mod test;
