use crate::{
    Error,
    endpoints::Deprecation,
    purl::{
        model::{
            RecommendReportRequest, RecommendReportResponse, RecommendRequest, RecommendResponse,
            details::purl::PurlDetails, summary::purl::PurlSummary,
        },
        service::PurlService,
    },
};
use actix_web::{HttpResponse, Responder, get, post, web};
use regex::Regex;
use sea_orm::{IsolationLevel, prelude::Uuid};
use serde_qs::actix::QsQuery;
use std::str::FromStr;
use trustify_auth::{ReadAdvisory, ReadSbom, authorizer::Require};
use trustify_common::{
    capability::{Recommendations, RequireCapability},
    db::{self, DatabaseExt, pagination_cache::PaginationCache, query::Query},
    error::ErrorInformation,
    id::IdError,
    model::{Paginated, PaginatedResults},
    purl::Purl,
};
use trustify_module_ingestor::service::IngestorService;

mod base;

#[cfg(test)]
mod test;

pub fn configure(
    config: &mut utoipa_actix_web::service_config::ServiceConfig,
    db: db::ReadOnly,
    cache: PaginationCache,
    recommend_patterns: Vec<Regex>,
    report_package_limit: u64,
    report_candidate_limit: u64,
) {
    let purl_service = PurlService::new(cache)
        .with_recommend_patterns(recommend_patterns)
        .with_report_package_limit(report_package_limit)
        .with_report_candidate_limit(report_candidate_limit);

    config
        .app_data(web::Data::new(db))
        .app_data(web::Data::new(purl_service))
        .service(base::get_base_purl)
        .service(base::all_base_purls)
        .service(v2::recommend) // Must be before `get` to avoid {key} matching "recommend"
        .service(v3::recommend) // Must be before `get` to avoid {key} matching "recommend"
        .service(v3::recommend_report)
        .service(all)
        .service(get);
}

#[utoipa::path(
    operation_id = "getPurl",
    tag = "purl",
    params(
        Deprecation,
        ("key" = String, Path, description = "opaque identifier for a fully-qualified PURL, or URL-encoded pURL itself")
    ),
    responses(
        (status = 200, description = "Details for the qualified PURL", body = PurlDetails),
    ),
)]
#[get("/v3/purl/{key}")]
/// Retrieve details of a fully-qualified pURL
pub async fn get(
    service: web::Data<PurlService>,
    db: web::Data<db::ReadOnly>,
    key: web::Path<String>,
    web::Query(Deprecation { deprecated }): web::Query<Deprecation>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    if key.starts_with("pkg") {
        let purl = Purl::from_str(&key).map_err(Error::Purl)?;
        Ok(HttpResponse::Ok().json(service.purl_by_purl(&purl, deprecated, &tx).await?))
    } else {
        let id = Uuid::from_str(&key).map_err(|e| Error::IdKey(IdError::InvalidUuid(e)))?;
        Ok(HttpResponse::Ok().json(service.purl_by_uuid(&id, deprecated, &tx).await?))
    }
}

#[derive(Clone, Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct CryptoFilterQuery {
    /// Filter by crypto asset name (algorithm, key, ...). Only packages generating any of the
    /// provided crypto asset names will be returned. Can be specified multiple times.
    #[serde(default)]
    crypto: Vec<String>,
}

#[utoipa::path(
    operation_id = "listPurl",
    tag = "purl",
    params(
        Query,
        Paginated,
        CryptoFilterQuery,
    ),
    responses(
        (status = 200, description = "All relevant matching qualified PURLs", body = PaginatedResults<PurlSummary>),
    ),
)]
#[get("/v3/purl")]
/// List fully-qualified pURLs
pub async fn all(
    service: web::Data<PurlService>,
    db: web::Data<db::ReadOnly>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    QsQuery(crypto_filter): QsQuery<CryptoFilterQuery>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    Ok(HttpResponse::Ok().json(
        service
            .purls_with_crypto(search, crypto_filter.crypto, paginated, &tx)
            .await?,
    ))
}

mod v2 {
    #![allow(deprecated)]
    use super::*;

    #[utoipa::path(
        operation_id = "v2/recommend",
        tag = "purl",
        request_body = RecommendRequest,
        responses(
            (status = 200, description = "Get recommendations and remediations for provided purls", body = RecommendResponse),
            (status = 422, description = "Endpoint disabled — TRUSTD_RECOMMEND_PATTERNS not configured"),
        )
    )]
    #[post("/v2/purl/recommend")]
    #[deprecated = "Use the v3 version of this API"]
    pub async fn recommend(
        _gate: RequireCapability<Recommendations>,
        purl_service: web::Data<PurlService>,
        db: web::Data<db::ReadOnly>,
        request: web::Json<RecommendRequest>,
        _: Require<ReadAdvisory>,
    ) -> Result<impl Responder, Error> {
        let tx = db.begin().await?;
        let recommendations = purl_service.recommend_purls(&request.purls, &tx).await?;

        let response = RecommendResponse { recommendations };

        Ok(HttpResponse::Ok().json(response))
    }
}

mod v3 {
    use super::*;

    #[utoipa::path(
        operation_id = "recommend",
        tag = "purl",
        request_body = RecommendRequest,
        responses(
            (status = 200, description = "Get recommendations and remediations for provided purls", body = RecommendResponse),
            (status = 422, description = "Endpoint disabled — TRUSTD_RECOMMEND_PATTERNS not configured"),
        )
    )]
    #[post("/v3/purl/recommend")]
    pub async fn recommend(
        _gate: RequireCapability<Recommendations>,
        purl_service: web::Data<PurlService>,
        db: web::Data<db::ReadOnly>,
        request: web::Json<RecommendRequest>,
        _: Require<ReadAdvisory>,
    ) -> Result<impl Responder, Error> {
        let tx = db
            .begin_with_config(Some(IsolationLevel::RepeatableRead), None)
            .await?;
        let recommendations = purl_service.recommend_purls(&request.purls, &tx).await?;

        let response = RecommendResponse { recommendations };

        Ok(HttpResponse::Ok().json(response))
    }

    #[utoipa::path(
        operation_id = "recommendReport",
        tag = "purl",
        request_body = RecommendReportRequest,
        responses(
            (status = 200, description = "Aggregated recommendation report for the requested SBOMs", body = RecommendReportResponse),
            (status = 409, description = "Required source supplier attribution is ambiguous", body = ErrorInformation),
            (status = 413, description = "Input PURL-to-SBOM associations or candidate evaluations across independent input-version/provider/product contexts exceed their respective report limits", body = ErrorInformation),
            (status = 422, description = "Endpoint disabled — TRUSTD_RECOMMEND_PATTERNS not configured"),
            (status = 503, description = "Required report evidence cannot be recovered or a recovery resource or time limit was exceeded", body = ErrorInformation),
        )
    )]
    #[post("/v3/purl/recommend/report")]
    /// Generate an aggregated vendor recommendation report for a set of SBOMs.
    pub async fn recommend_report(
        _gate: RequireCapability<Recommendations>,
        purl_service: web::Data<PurlService>,
        db: web::Data<db::ReadOnly>,
        ingestor: web::Data<IngestorService>,
        request: web::Json<RecommendReportRequest>,
        _: Require<ReadAdvisory>,
        _: Require<ReadSbom>,
    ) -> Result<impl Responder, Error> {
        // This release's ReadOnly factory is not a TransactionTrait implementor. Cloning
        // its shared pool handle lets the common helper enforce both snapshot and read-only mode.
        let tx = db.get_ref().clone().into_inner().begin_read().await?;
        let total = purl_service
            .count_sbom_packages(&request.sbom_ids, &tx)
            .await?;
        if total > purl_service.report_package_limit {
            return Ok(HttpResponse::PayloadTooLarge().json(serde_json::json!({
                "error": "package_limit_exceeded",
                "message": format!(
                    "Total packages ({total}) exceeds maximum ({}).",
                    purl_service.report_package_limit
                )
            })));
        }
        let report = purl_service
            .report_for_sboms(&request.sbom_ids, ingestor.storage(), &tx)
            .await?;
        Ok(HttpResponse::Ok().json(report))
    }
}
