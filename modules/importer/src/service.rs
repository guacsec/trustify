use crate::model::{Importer, ImporterConfiguration, ImporterReport};
use actix_web::{HttpResponse, ResponseError, body::BoxBody};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, TransactionTrait, prelude::Decimal, query::UpdateMany,
};
use sea_query::{Alias, Expr, ExprTrait, Func, Nullable, SimpleExpr};
use std::fmt::{Debug, Display};
use time::OffsetDateTime;
use tracing::instrument;
use trustify_common::{
    capability::{VariantDisabled, VariantFilter},
    db::{
        DatabaseErrors, ReadWrite,
        limiter::{LimitedResult, LimiterTrait},
        pagination_cache::{LimitError, PaginationCache},
        query::{Error as QueryError, Filtering, Query},
    },
    error::ErrorInformation,
    model::{PaginatedResults, Pagination, Revisioned},
};
use trustify_entity::{importer, importer_report, labels};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("importer already exists")]
    AlreadyExists,
    #[error("importer '{0}' not found")]
    NotFound(String),
    #[error("mid air collision")]
    MidAirCollision,
    #[error("unavailable")]
    Unavailable,
    #[error("database error: {0}")]
    Database(#[source] sea_orm::DbErr),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Query(#[from] QueryError),
    #[error(transparent)]
    VariantDisabled(#[from] trustify_common::capability::VariantDisabled),
    #[error(transparent)]
    Label(#[from] labels::Error),
    #[error(transparent)]
    Limit(#[from] LimitError),
}

impl From<sea_orm::DbErr> for Error {
    fn from(value: sea_orm::DbErr) -> Self {
        if value.is_duplicate() {
            Error::AlreadyExists
        } else if value.is_read_only() {
            Error::Unavailable
        } else {
            Error::Database(value)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PatchError<T>
where
    T: Debug + Display,
{
    #[error("failed to apply changes")]
    Transform(T),
    #[error(transparent)]
    Common(Error),
}

impl<T> From<Error> for PatchError<T>
where
    T: Debug + Display,
{
    fn from(value: Error) -> Self {
        Self::Common(value)
    }
}

impl ResponseError for Error {
    fn error_response(&self) -> HttpResponse<BoxBody> {
        match self {
            Self::AlreadyExists => HttpResponse::Conflict().json(ErrorInformation {
                error: "AlreadyExists".into(),
                message: self.to_string(),
                details: None,
            }),
            Self::NotFound(_) => HttpResponse::NotFound().json(ErrorInformation {
                error: "NotFound".into(),
                message: self.to_string(),
                details: None,
            }),
            Self::MidAirCollision => HttpResponse::PreconditionFailed().json(ErrorInformation {
                error: "MidAirCollision".into(),
                message: self.to_string(),
                details: None,
            }),
            Self::Unavailable => HttpResponse::ServiceUnavailable().json(ErrorInformation {
                error: "Unavailable".into(),
                message: self.to_string(),
                details: None,
            }),
            Self::VariantDisabled(err) => err.error_response(),
            Self::Limit(err) => err.error_response(),
            _ => HttpResponse::InternalServerError().json(ErrorInformation {
                error: "Internal".into(),
                message: self.to_string(),
                details: None,
            }),
        }
    }
}

impl<T> ResponseError for PatchError<T>
where
    T: Debug + Display,
{
    fn error_response(&self) -> HttpResponse<BoxBody> {
        match self {
            PatchError::Common(err) => err.error_response(),
            PatchError::Transform(err) => HttpResponse::BadRequest().json(ErrorInformation {
                error: "PatchTransform".into(),
                message: err.to_string(),
                details: None,
            }),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ImporterService {
    db: ReadWrite,
    cache: PaginationCache,
    importer_filter: VariantFilter,
}

impl ImporterService {
    /// Creates a new importer service backed by the given read-write connection.
    pub fn new(db: ReadWrite, cache: PaginationCache, importer_filter: VariantFilter) -> Self {
        Self {
            db,
            cache,
            importer_filter,
        }
    }

    pub async fn list(&self) -> Result<Vec<Importer>, Error> {
        let mut result: Vec<_> = importer::Entity::find()
            .all(&self.db)
            .await?
            .into_iter()
            .map(Importer::try_from)
            .collect::<Result<_, _>>()?;
        result.sort_unstable_by_key(|i| (i.data.configuration.disabled, i.data.last_run));
        Ok(result)
    }

    /// List a page of importers, ordered by name to keep pages stable while importers run.
    pub async fn list_paginated(
        &self,
        search: Query,
        paginated: impl Pagination,
    ) -> Result<PaginatedResults<Importer>, Error> {
        let limiting = importer::Entity::find()
            .filtering(search)?
            .order_by_asc(importer::Column::Name)
            .limiting(&self.db, paginated, &self.cache)?;

        let LimitedResult { items, total } = limiting.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            total,
            items: items
                .into_iter()
                .map(Importer::try_from)
                .collect::<Result<_, _>>()?,
        })
    }

    pub async fn create(
        &self,
        name: String,
        mut configuration: ImporterConfiguration,
    ) -> Result<(), Error> {
        self.importer_filter.try_enabled((&configuration).into())?;

        configuration.labels.validate_mut()?;

        let entity = importer::ActiveModel {
            name: Set(name.clone()),
            revision: Set(Uuid::new_v4()),

            state: Set(importer::State::Waiting),
            last_change: Set(OffsetDateTime::now_utc()),

            last_success: Set(None),
            last_run: Set(None),
            last_error: Set(None),

            progress_current: Set(None),
            progress_total: Set(None),
            progress_message: Set(None),

            continuation: Set(None),

            configuration: Set(serde_json::to_value(configuration)?),

            heartbeat: Set(None),
        };

        entity.insert(&self.db).await?;

        Ok(())
    }

    pub async fn read(&self, name: &str) -> Result<Option<Revisioned<Importer>>, Error> {
        let result = importer::Entity::find_by_id(name).one(&self.db).await?;

        Ok(result.map(Importer::from_revisioned).transpose()?)
    }

    /// Load a configuration, transform, and store it back (aka patch).
    ///
    /// The function loads the configuration, and then applies the provided transform function.
    ///
    /// If the revision of the loaded configuration does not match, an error is reported. Also,
    /// if the final update doesn't match the loaded revision, an error is reported.
    pub async fn patch_configuration<F, E>(
        &self,
        name: &str,
        expected_revision: Option<&str>,
        f: F,
    ) -> Result<(), PatchError<E>>
    where
        E: Debug + Display,
        F: FnOnce(ImporterConfiguration) -> Result<ImporterConfiguration, E>,
    {
        // fetch the current state
        let Some(current) = self.read(name).await? else {
            // not found -> don't update
            return Err(Error::NotFound(name.into()).into());
        };

        if let Some(expected) = expected_revision
            && expected != current.revision
        {
            // we expected something, but found something else -> abort
            return Err(Error::MidAirCollision.into());
        }

        // apply mutation

        let mut configuration =
            f(current.value.data.configuration).map_err(PatchError::Transform)?;

        // check variant filter, but always allow disabling an importer

        if !configuration.disabled {
            self.importer_filter
                .try_enabled((&configuration).into())
                .map_err(|err| PatchError::Common(err.into()))?;
        }

        // validate

        configuration
            .labels
            .validate_mut()
            .map_err(|err| PatchError::Common(err.into()))?;

        // store

        Ok(self
            .update(
                &self.db,
                name,
                Some(&current.revision),
                vec![(
                    importer::Column::Configuration,
                    Expr::value(
                        serde_json::to_value(configuration)
                            .map_err(|err| PatchError::Common(err.into()))?,
                    ),
                )],
            )
            .await?)
    }

    pub async fn update_configuration(
        &self,
        name: &str,
        expected_revision: Option<&str>,
        mut configuration: ImporterConfiguration,
    ) -> Result<(), Error> {
        self.importer_filter.try_enabled((&configuration).into())?;
        configuration.labels.validate_mut()?;

        self.update(
            &self.db,
            name,
            expected_revision,
            vec![(
                importer::Column::Configuration,
                Expr::value(serde_json::to_value(configuration)?),
            )],
        )
        .await
    }

    /// Record the start of a run and load the configuration and checkpoint it should use.
    #[instrument(skip(self))]
    pub async fn update_start(&self, name: &str) -> Result<Importer, Error> {
        let start = OffsetDateTime::now_utc();
        let row = importer::Entity::update_many()
            .filter(importer::Column::Name.eq(name))
            .col_expr(importer::Column::Revision, Expr::value(Uuid::new_v4()))
            .col_expr(importer::Column::LastChange, Expr::value(start))
            .col_expr(importer::Column::LastRun, Expr::value(start))
            .col_expr(
                importer::Column::State,
                Expr::value(importer::State::Running),
            )
            .exec_with_returning(&self.db)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::NotFound(name.into()))?;
        Ok(row.try_into()?)
    }

    /// Make a stale run due again while preserving its checkpoint.
    pub(crate) async fn reap_stale_run(&self, run: &Importer) -> Result<bool, Error> {
        use importer::Column;

        let heartbeat = match run.heartbeat {
            Some(value) => Column::Heartbeat.eq(Decimal::from_i128_with_scale(value, 0)),
            None => Column::Heartbeat.is_null(),
        };
        let result = importer::Entity::update_many()
            .filter(Column::Name.eq(run.name.as_str()))
            .filter(Column::State.eq(importer::State::Running))
            .filter(Column::LastChange.eq(run.data.last_change))
            .filter(heartbeat)
            .col_expr(Column::Revision, Expr::value(Uuid::new_v4()))
            .col_expr(Column::State, Expr::value(importer::State::Waiting))
            .col_expr(Column::LastChange, Expr::value(OffsetDateTime::now_utc()))
            .col_expr(Column::LastRun, Expr::value(None::<OffsetDateTime>))
            .col_expr(Column::LastError, Expr::value("Import aborted"))
            .col_expr(Column::ProgressCurrent, Expr::value(i32::null()))
            .col_expr(Column::ProgressTotal, Expr::value(i32::null()))
            .col_expr(Column::ProgressMessage, Expr::value(String::null()))
            .exec(&self.db)
            .await?;
        Ok(result.rows_affected > 0)
    }

    #[instrument(skip(self, report, continuation), err)]
    pub async fn update_finish(
        &self,
        name: &str,
        started: OffsetDateTime,
        last_error: Option<String>,
        continuation: Option<serde_json::Value>,
        report: Option<serde_json::Value>,
    ) -> Result<(), Error> {
        let tx = self.db.begin().await?;

        let now = OffsetDateTime::now_utc();
        let successful = last_error.is_none();
        let mut updates = vec![
            (importer::Column::LastError, Expr::value(last_error.clone())),
            (
                importer::Column::State,
                Expr::value(importer::State::Waiting),
            ),
            (importer::Column::ProgressCurrent, Expr::value(i32::null())),
            (importer::Column::ProgressTotal, Expr::value(i32::null())),
            (
                importer::Column::ProgressMessage,
                Expr::value(String::null()),
            ),
            (importer::Column::LastChange, Expr::value(now)),
            (
                importer::Column::Continuation,
                // A force request clears last_run. Preserve its checkpoint reset in the same update.
                Expr::case(
                    importer::Column::LastRun.is_not_null(),
                    Expr::value(continuation),
                )
                .finally(importer::Column::Continuation.into_expr())
                .into(),
            ),
        ];
        if successful {
            // Use the run's start as the next since marker unless the run was reset.
            updates.push((
                importer::Column::LastSuccess,
                Func::coalesce([
                    importer::Column::LastRun.into_expr(),
                    importer::Column::LastSuccess.into_expr(),
                ])
                .into(),
            ));
        }

        // A reaped worker can finish after a replacement starts. A force reset clears last_run
        // while leaving last_change intact, so that worker can still return the job to waiting.
        let result = Self::update_fields(name, updates)
            .filter(importer::Column::State.eq(importer::State::Running))
            .filter(
                importer::Column::LastRun
                    .eq(started)
                    .or(importer::Column::LastRun
                        .is_null()
                        .and(importer::Column::LastChange.eq(started))),
            )
            .exec(&tx)
            .await?;
        if result.rows_affected == 0 {
            return Ok(());
        }

        // add report

        if let Some(report) = report {
            let entity = importer_report::ActiveModel {
                id: Set(Uuid::new_v4()),
                importer: Set(name.to_string()),
                creation: Set(OffsetDateTime::now_utc()),
                error: Set(last_error),
                report: Set(report),
            };
            entity.insert(&tx).await?;
        }

        // commit

        tx.commit().await?;

        Ok(())
    }

    fn update_fields(
        name: &str,
        updates: Vec<(importer::Column, SimpleExpr)>,
    ) -> UpdateMany<importer::Entity> {
        let mut update = importer::Entity::update_many()
            .col_expr(importer::Column::Revision, Expr::value(Uuid::new_v4()))
            .filter(importer::Column::Name.eq(name));

        for (col, expr) in updates {
            update = update.col_expr(col, expr);
        }
        update
    }

    async fn update<C>(
        &self,
        db: &C,
        name: &str,
        expected_revision: Option<&str>,
        updates: Vec<(importer::Column, SimpleExpr)>,
    ) -> Result<(), Error>
    where
        C: ConnectionTrait,
    {
        let mut update = Self::update_fields(name, updates);

        if let Some(revision) = expected_revision {
            update = update.filter(
                importer::Column::Revision
                    .into_expr()
                    .cast_as(Alias::new("text"))
                    .eq(revision),
            );
        }

        let result = update.exec(db).await?;

        if result.rows_affected == 0 {
            // now we need to figure out if the item wasn't there or if it was modified
            if importer::Entity::find_by_id(name).count(&self.db).await? == 0 {
                Err(Error::NotFound(name.to_string()))
            } else {
                Err(Error::MidAirCollision)
            }
        } else {
            Ok(())
        }
    }

    /// Record that an importer can't run because its type is disabled.
    ///
    /// Only updates `last_error` if it isn't already set to this error, so that it gets recorded
    /// once, not on every startup. Returns `true` if this call recorded it.
    pub async fn mark_variant_disabled(
        &self,
        name: &str,
        err: &VariantDisabled,
    ) -> Result<bool, Error> {
        let message = err.to_string();
        let result = importer::Entity::update_many()
            .col_expr(importer::Column::Revision, Expr::value(Uuid::new_v4()))
            .col_expr(importer::Column::LastError, Expr::value(message.clone()))
            .col_expr(
                importer::Column::LastChange,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(importer::Column::Name.eq(name))
            .filter(
                importer::Column::LastError
                    .is_null()
                    .or(importer::Column::LastError.ne(message)),
            )
            .exec(&self.db)
            .await?;

        Ok(result.rows_affected > 0)
    }

    /// Reset the last-run timestamp and continuation token to force a new run
    #[instrument(skip(self))]
    pub async fn reset(&self, name: &str, expected_revision: Option<&str>) -> Result<(), Error> {
        let Some(current) = self.read(name).await? else {
            return Err(Error::NotFound(name.into()));
        };
        self.importer_filter
            .try_enabled((&current.value.data.configuration).into())?;

        self.update(
            &self.db,
            name,
            expected_revision,
            vec![
                (
                    importer::Column::LastRun,
                    Expr::value(None::<OffsetDateTime>),
                ),
                (importer::Column::ProgressCurrent, Expr::value(i32::null())),
                (importer::Column::ProgressTotal, Expr::value(i32::null())),
                (
                    importer::Column::ProgressMessage,
                    Expr::value(String::null()),
                ),
                (
                    importer::Column::Continuation,
                    Expr::value(None::<serde_json::Value>),
                ),
            ],
        )
        .await
    }

    #[instrument(skip(self))]
    pub async fn update_progress(
        &self,
        name: &str,
        expected_revision: Option<&str>,
        current: u32,
        total: u32,
    ) -> Result<(), Error> {
        self.update(
            &self.db,
            name,
            expected_revision,
            vec![
                (importer::Column::ProgressCurrent, Expr::value(current)),
                (importer::Column::ProgressTotal, Expr::value(total)),
                (
                    importer::Column::ProgressMessage,
                    Expr::value(String::null()),
                ),
            ],
        )
        .await
    }

    #[instrument(skip(self))]
    pub async fn set_progress_message(
        &self,
        name: &str,
        expected_revision: Option<&str>,
        message: &str,
    ) -> Result<(), Error> {
        self.update(
            &self.db,
            name,
            expected_revision,
            vec![(importer::Column::ProgressMessage, Expr::value(message))],
        )
        .await
    }

    #[instrument(skip(self))]
    pub async fn delete(&self, name: &str, expected_revision: Option<&str>) -> Result<bool, Error> {
        let mut delete = importer::Entity::delete_many().filter(importer::Column::Name.eq(name));

        if let Some(revision) = expected_revision {
            delete = delete.filter(
                importer::Column::Revision
                    .into_expr()
                    .cast_as(Alias::new("text"))
                    .eq(revision),
            );
        }

        let result = delete.exec(&self.db).await?;

        Ok(result.rows_affected > 0)
    }

    #[instrument(skip(self))]
    pub async fn get_reports(
        &self,
        name: &str,
        search: Query,
        paginated: impl Pagination,
    ) -> Result<PaginatedResults<ImporterReport>, Error> {
        let limiting = importer_report::Entity::find()
            .filter(importer_report::Column::Importer.eq(name))
            .filtering(search)?
            .order_by_desc(importer_report::Column::Creation)
            .limiting(&self.db, paginated, &self.cache)?;

        let LimitedResult { items, total } = limiting.fetch().await?;
        let total = total.requested(paginated.total()).await?;

        Ok(PaginatedResults {
            total,
            items: items.into_iter().map(ImporterReport::from).collect(),
        })
    }
}
