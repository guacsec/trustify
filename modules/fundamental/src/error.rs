use crate::{
    purl::service::report::ReportError, sbom::endpoints::ExternalReferenceQueryParseError,
};
use actix_web::{HttpResponse, ResponseError, body::BoxBody, http::StatusCode};
use sea_orm::DbErr;
use std::borrow::Cow;
use trustify_auth::authenticator::error::AuthorizationError;
use trustify_common::{
    db::{DatabaseErrors, DbError, limiter::LimiterError, pagination_cache::LimitError, query},
    decompress,
    error::ErrorInformation,
    id::IdError,
    purl::PurlErr,
};
use trustify_entity::labels;
use trustify_module_storage::service::StorageKeyError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Report(#[from] ReportError),
    #[error(transparent)]
    IdKey(#[from] IdError),
    #[error(transparent)]
    StorageKey(#[from] StorageKeyError),
    #[error(transparent)]
    Database(DbErr),
    #[error(transparent)]
    Query(#[from] query::Error),
    #[error(transparent)]
    Ingestor(#[from] trustify_module_ingestor::service::Error),
    #[error(transparent)]
    Purl(#[from] PurlErr),
    #[error(transparent)]
    Authorization(#[from] AuthorizationError),
    #[error(transparent)]
    ExternalReferenceQuery(Box<ExternalReferenceQueryParseError>),
    #[error("Bad request: {0}: {1:?}")]
    BadRequest(Cow<'static, str>, Option<Cow<'static, str>>),
    #[error("Conflict: {0}")]
    Conflict(Cow<'static, str>),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error(transparent)]
    Any(#[from] anyhow::Error),
    #[error("Unsupported hash algorithm")]
    UnsupportedHashAlgorithm,
    #[error(transparent)]
    Storage(anyhow::Error),
    #[error("Invalid data model {0}")]
    Data(String),
    #[error("Internal Server Error: {0}")]
    Internal(String),
    #[error(transparent)]
    Compression(#[from] decompress::Error),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
    #[error(transparent)]
    CsvError(#[from] csv::Error),
    #[error("error from csv inner error: {0}")]
    CsvIntoInnerError(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Label(#[from] labels::Error),
    #[error(transparent)]
    Limit(#[from] LimitError),
    #[error("revision not found")]
    RevisionNotFound,
    #[error("unavailable")]
    Unavailable,
    /// A report exceeded its independent expanded candidate-work budget.
    #[error("Remediation report candidate targets exceed maximum ({limit})")]
    ReportCandidateLimit { limit: u64 },
}

impl Error {
    pub fn bad_request(
        message: impl Into<Cow<'static, str>>,
        details: Option<impl Into<Cow<'static, str>>>,
    ) -> Self {
        Self::BadRequest(message.into(), details.map(|d| d.into()))
    }
}

impl From<ExternalReferenceQueryParseError> for Error {
    fn from(value: ExternalReferenceQueryParseError) -> Self {
        Self::ExternalReferenceQuery(Box::new(value))
    }
}

impl From<DbErr> for Error {
    fn from(value: DbErr) -> Self {
        if value.is_read_only() {
            Self::Unavailable
        } else {
            Self::Database(value)
        }
    }
}

impl From<LimiterError> for Error {
    fn from(value: LimiterError) -> Self {
        match value {
            LimiterError::Db(e) => e.into(),
            LimiterError::Limit(e) => e.into(),
        }
    }
}

impl From<DbError> for Error {
    fn from(value: DbError) -> Self {
        match value {
            DbError::Database(err) => Self::Database(err),
            DbError::Unavailable => Self::Unavailable,
            DbError::ReadOnly => Self::Internal(value.to_string()),
        }
    }
}

impl ResponseError for Error {
    fn error_response(&self) -> HttpResponse<BoxBody> {
        match self {
            Self::Report(err) => {
                let (status, code) = match err {
                    ReportError::Ambiguous { .. } => {
                        (StatusCode::CONFLICT, "ReportEvidenceAmbiguous")
                    }
                    ReportError::Limit { .. } => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "ReportEvidenceLimitExceeded",
                    ),
                    _ => (StatusCode::SERVICE_UNAVAILABLE, "ReportEvidenceUnavailable"),
                };
                tracing::warn!("{err:?}");
                HttpResponse::build(status).json(ErrorInformation::new(code, err))
            }
            Self::Purl(err) => {
                HttpResponse::BadRequest().json(ErrorInformation::new("InvalidPurlSyntax", err))
            }
            Self::BadRequest(message, details) => {
                HttpResponse::BadRequest().json(ErrorInformation {
                    error: "BadRequest".into(),
                    message: message.to_string(),
                    details: details.as_ref().map(|d| d.to_string()),
                })
            }
            Self::Conflict(msg) => {
                HttpResponse::Conflict().json(ErrorInformation::new("Conflict", msg))
            }
            Self::RevisionNotFound => HttpResponse::PreconditionFailed()
                .json(ErrorInformation::new("RevisionNotFound", self)),
            Self::NotFound(msg) => {
                HttpResponse::NotFound().json(ErrorInformation::new("NotFound", msg))
            }
            Self::Ingestor(inner) => inner.error_response(),
            Self::Authorization(inner) => inner.error_response(),
            Self::ExternalReferenceQuery(inner) => inner.error_response(),
            Self::Query(err) => {
                HttpResponse::BadRequest().json(ErrorInformation::new("QueryError", err))
            }
            Self::IdKey(err) => HttpResponse::NotFound().json(ErrorInformation::new("Key", err)),
            Self::StorageKey(err) => {
                HttpResponse::BadRequest().json(ErrorInformation::new("StorageKey", err))
            }
            Self::Compression(decompress::Error::UnknownType) => {
                HttpResponse::UnsupportedMediaType()
                    .json(ErrorInformation::new("UnsupportedCompression", self))
            }
            Self::Compression(decompress::Error::PayloadTooLarge) => {
                HttpResponse::PayloadTooLarge().json(ErrorInformation::new("PayloadTooLarge", self))
            }
            Self::Compression(err) => {
                HttpResponse::BadRequest().json(ErrorInformation::new("CompressionError", err))
            }
            Self::Label(err) => {
                HttpResponse::BadRequest().json(ErrorInformation::new("Label", err))
            }
            Self::Limit(err) => err.error_response(),
            Self::ReportCandidateLimit { .. } => HttpResponse::PayloadTooLarge()
                .json(ErrorInformation::new("candidate_limit_exceeded", self)),
            Self::Unavailable => {
                HttpResponse::ServiceUnavailable().json(ErrorInformation::new("Unavailable", self))
            }

            // All other cases are internal system errors that are not expected to occur.
            // They are logged and a generic error response is returned to avoid leaking
            // internal state to end users.
            err => {
                tracing::warn!("{err}");
                HttpResponse::InternalServerError().json(ErrorInformation::new("Internal", ""))
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::{Error, ReportError};
    use actix_web::{ResponseError, body::to_bytes, http::StatusCode};
    use rstest::rstest;
    use serde_json::Value;
    use uuid::Uuid;

    /// Candidate overflow is a distinct client-capacity error, not a server recovery failure.
    #[test_log::test(actix_web::test)]
    async fn report_candidate_limit_is_payload_too_large() -> anyhow::Result<()> {
        // Given a typed candidate-work failure.
        let error = Error::ReportCandidateLimit { limit: 20_000 };
        // When mapping the error through the same response implementation as the endpoint.
        let response = error.error_response();
        // Then the code/message are explicit and no partial report is emitted.
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body: Value = serde_json::from_slice(&to_bytes(response.into_body()).await.unwrap())?;
        assert_eq!(body["error"], "candidate_limit_exceeded");
        assert_eq!(
            body["message"],
            "Remediation report candidate targets exceed maximum (20000)"
        );
        assert!(body.get("packages").is_none());
        Ok(())
    }

    /// Recovery budgets are server failures, not the client's package-count limit.
    #[rstest]
    #[case::source_bytes("source byte limit")]
    #[case::metadata("projected report metadata byte limit")]
    #[case::traversal("component traversal depth")]
    #[case::recovery_deadline("source recovery deadline")]
    #[case::parsing_deadline("source parsing deadline")]
    #[test_log::test(actix_web::test)]
    async fn report_recovery_limits_are_server_errors(
        #[case] reason: &'static str,
    ) -> anyhow::Result<()> {
        // Given a report that cannot safely recover its required retained evidence.
        let error = Error::from(ReportError::Limit {
            sbom_id: Uuid::nil(),
            reason,
        });

        // When the service failure is converted into the report's HTTP error response.
        let response = error.error_response();

        // Then the release UI sees a report-generation error, not package-limit advice.
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body()).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(body["error"], "ReportEvidenceLimitExceeded");
        assert!(body["message"].as_str().unwrap().contains(reason));
        assert!(body.get("packages").is_none());
        assert!(body.get("impact_summary").is_none());
        Ok(())
    }
}
