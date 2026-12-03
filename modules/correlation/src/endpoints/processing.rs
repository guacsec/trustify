use crate::{error::Error, service::processing};
use actix_web::{get, put, web};
use serde::{Deserialize, Serialize};
use trustify_auth::{ReadCorrelationOption, UpdateCorrelationOption, authorizer::Require};
use trustify_common::{
    capability::{Correlation, RequireCapability},
    db::ReadWrite,
};
use utoipa::ToSchema;

#[derive(Deserialize, Serialize, ToSchema)]
struct CorrelationProcessing {
    /// Whether background correlation processing is enabled.
    enabled: bool,
}

/// Get the current correlation processing setting.
#[utoipa::path(
    tag = "correlation-configuration",
    operation_id = "getCorrelationProcessing",
    responses(
        (status = 200, description = "The correlation processing setting", body = CorrelationProcessing),
        (status = 401, description = "The user was not authenticated"),
        (status = 403, description = "The user authenticated, but not authorized for this operation"),
        (status = 422, description = "Correlation capability disabled"),
    ),
)]
#[get("/v3/correlation/processing")]
async fn get_processing(
    _gate: RequireCapability<Correlation>,
    db: web::Data<ReadWrite>,
    _: Require<ReadCorrelationOption>,
) -> Result<web::Json<CorrelationProcessing>, Error> {
    let enabled = processing::enabled(db.get_ref()).await?;
    Ok(web::Json(CorrelationProcessing { enabled }))
}

/// Pause or resume background correlation processing across all workers.
///
/// Pausing lets work in flight finish. Resuming schedules a full SBOM refresh that
/// covers the queued advisory changes. Setting the current value again has no effect.
#[utoipa::path(
    tag = "correlation-configuration",
    operation_id = "setCorrelationProcessing",
    request_body = CorrelationProcessing,
    responses(
        (status = 200, description = "The updated correlation processing setting", body = CorrelationProcessing),
        (status = 401, description = "The user was not authenticated"),
        (status = 403, description = "The user authenticated, but not authorized for this operation"),
        (status = 409, description = "Workers are still finishing in-flight work. Retry resuming processing."),
        (status = 422, description = "Correlation capability disabled"),
    ),
)]
#[put("/v3/correlation/processing")]
async fn set_processing(
    _gate: RequireCapability<Correlation>,
    db: web::Data<ReadWrite>,
    web::Json(settings): web::Json<CorrelationProcessing>,
    _: Require<UpdateCorrelationOption>,
) -> Result<web::Json<CorrelationProcessing>, Error> {
    processing::set_enabled(db.get_ref(), settings.enabled).await?;
    Ok(web::Json(settings))
}

pub(super) fn configure(config: &mut utoipa_actix_web::service_config::ServiceConfig) {
    config.service(get_processing).service(set_processing);
}
