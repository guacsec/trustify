use actix_web::{HttpResponse, ResponseError, body::BoxBody};
use sea_orm::DbErr;
use std::num::TryFromIntError;
use tokio::task::JoinError;
use trustify_common::{
    db::{DatabaseErrors, DbError, pagination_cache::LimitError},
    error::ErrorInformation,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Database(DbErr),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("an advisory or SBOM write is already in progress")]
    AdvisoryLockBusy,
    #[error(transparent)]
    Limit(#[from] LimitError),
    #[error("unavailable")]
    Unavailable,
    #[error("failed to serialize the matched value: {0}")]
    MatchedValue(#[source] serde_json::Error),
    #[error("verdict snapshot: {0}")]
    Snapshot(#[source] anyhow::Error),
    #[error("invalid distance of a context: {0}")]
    Distance(#[from] TryFromIntError),
    #[error("unknown candidate source of a PURL match: {0}")]
    CandidateSource(i32),
    #[error("the stored ID of an evidence detail is missing")]
    MissingDetail,
    #[error("failed to access the advisory match spool: {0}")]
    AdvisorySpool(#[from] std::io::Error),
    #[error("a worker task failed: {0}")]
    Worker(#[from] JoinError),
}

impl From<DbErr> for Error {
    fn from(err: DbErr) -> Self {
        if err.is_read_only() {
            Self::Unavailable
        } else {
            match err {
                DbErr::RecordNotFound(e) => Self::NotFound(e),
                other => Self::Database(other),
            }
        }
    }
}

impl From<DbError> for Error {
    fn from(value: DbError) -> Self {
        match value {
            DbError::Database(err) => Self::Database(err),
            DbError::Unavailable => Self::Unavailable,
            DbError::ReadOnly => Self::Unavailable,
        }
    }
}

impl ResponseError for Error {
    fn error_response(&self) -> HttpResponse<BoxBody> {
        match self {
            Self::NotFound(msg) => {
                HttpResponse::NotFound().json(ErrorInformation::new("NotFound", msg))
            }
            Self::BadRequest(msg) => {
                HttpResponse::BadRequest().json(ErrorInformation::new("BadRequest", msg))
            }
            Self::Conflict(msg) => {
                HttpResponse::Conflict().json(ErrorInformation::new("Conflict", msg))
            }
            Self::AdvisoryLockBusy => {
                HttpResponse::Conflict().json(ErrorInformation::new("Conflict", self))
            }
            Self::Limit(err) => err.error_response(),
            Self::Unavailable => {
                HttpResponse::ServiceUnavailable().json(ErrorInformation::new("Unavailable", self))
            }
            err => {
                tracing::warn!("{err}");
                HttpResponse::InternalServerError().json(ErrorInformation::new("Internal", ""))
            }
        }
    }
}
