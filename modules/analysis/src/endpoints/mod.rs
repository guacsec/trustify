mod query;

#[cfg(test)]
mod tests;

use super::service::{AnalysisService, LatestGenerationOptions, QueryOptions};
use crate::{
    endpoints::query::OwnedComponentReference,
    error::Error,
    model::{AnalysisStatus, Node},
    parse_sbom_id,
    service::render::Renderer,
};
use actix_web::{HttpResponse, Responder, get, web};
use serde_json::json;
use trustify_auth::{
    Permission, ReadSbom, ReadSystemInformation,
    authenticator::user::UserInformation,
    authorizer::{Authorizer, Require},
    utoipa::AuthResponse,
};
use trustify_common::{
    db::{self, query::Query},
    model::{Paginated, PaginatedResults},
};
use utoipa_actix_web::service_config::ServiceConfig;

pub fn configure(config: &mut ServiceConfig, db: db::ReadOnly, analysis: AnalysisService) {
    config
        .app_data(web::Data::new(analysis))
        .app_data(web::Data::new(db))
        .service(get_component)
        .service(search_component)
        .service(analysis_status)
        .service(render_sbom_graph)
        .service(search_latest_component)
        .service(get_latest_component);
}

#[derive(Clone, Debug, serde::Deserialize, utoipa::IntoParams)]
struct StatusQuery {
    #[serde(default)]
    pub details: bool,
}

#[utoipa::path(
    tag = "analysis",
    operation_id = "status",
    params(
        StatusQuery
    ),
    responses(
        AuthResponse,
        (status = 200, description = "Analysis status", body = AnalysisStatus),
    ),
)]
#[get("/v3/analysis/status")]
/// Get the status of the analysis service.
pub async fn analysis_status(
    service: web::Data<AnalysisService>,
    db: web::Data<db::ReadOnly>,
    user: UserInformation,
    authorizer: web::Data<Authorizer>,
    web::Query(StatusQuery { details }): web::Query<StatusQuery>,
    _: Require<ReadSystemInformation>,
) -> Result<impl Responder, Error> {
    authorizer.require(&user, Permission::ReadSystemInformation)?;
    let tx = db.begin().await?;
    Ok(HttpResponse::Ok().json(service.status(&tx, details).await?))
}

#[utoipa::path(
    tag = "analysis",
    operation_id = "getComponent",
    params(
        ("key" = String, Path, description = "provide component name, URL-encoded pURL, or CPE itself"),
        Paginated,
        QueryOptions,
    ),
    responses(
        AuthResponse,
        (status = 200, description = "Retrieved component(s) located by an exact match of name, pURL, or CPE", body = PaginatedResults<Node>),
    ),
)]
#[get("/v3/analysis/component/{key}")]
/// Retrieve SBOM components (packages) by name, Package URL, or CPE.
pub async fn get_component(
    service: web::Data<AnalysisService>,
    db: web::Data<db::ReadOnly>,
    key: web::Path<String>,
    web::Query(options): web::Query<QueryOptions>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let query = OwnedComponentReference::try_from(key.as_str())?;
    let tx = db.begin().await?;

    Ok(HttpResponse::Ok().json(service.retrieve(&query, options, paginated, &tx).await?))
}

#[utoipa::path(
    tag = "analysis",
    operation_id = "searchComponent",
    params(
        Query,
        Paginated,
        QueryOptions,
    ),
    responses(
        AuthResponse,
        (status = 200, description = "Retrieved component(s) located by search", body = PaginatedResults<Node>),
    ),
)]
#[get("/v3/analysis/component")]
/// Retrieve SBOM components (packages) by a complex search.
pub async fn search_component(
    service: web::Data<AnalysisService>,
    db: web::Data<db::ReadOnly>,
    web::Query(search): web::Query<Query>,
    web::Query(options): web::Query<QueryOptions>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    Ok(HttpResponse::Ok().json(service.retrieve(&search, options, paginated, &tx).await?))
}

#[utoipa::path(
    tag = "analysis",
    operation_id = "renderSbomGraph",
    params(
        ("sbom" = String, Path, description = "ID of the SBOM"),
        ("ext" = inline(Renderer), Path, description = "Renderer to use")
    ),
    responses(
        AuthResponse,
        (status = 200, description = "A rendered version of the SBOM graph in the format requested", body = String),
        (status = 404, description = "The SBOM could not be found"),
        (status = 415, description = "Unsupported rendering format"),
    ),
)]
#[get("/v3/analysis/sbom/{sbom}/render.{ext}")]
/// Render an SBOM graph
pub async fn render_sbom_graph(
    service: web::Data<AnalysisService>,
    db: web::Data<db::ReadOnly>,
    path: web::Path<(String, String)>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let (sbom, ext) = path.into_inner();

    let Ok(ext) = serde_json::from_value::<Renderer>(json!(ext)) else {
        return Ok(HttpResponse::UnsupportedMediaType().finish());
    };

    let sbom = parse_sbom_id(&sbom)?;
    let tx = db.begin().await?;

    let graph = service.load_graph(&tx, sbom).await?;

    if let Some((data, content_type)) = service.render(graph.as_ref(), ext) {
        Ok(HttpResponse::Ok().content_type(content_type).body(data))
    } else {
        Ok(HttpResponse::NotFound().finish())
    }
}

#[cfg_attr(
    feature = "latest_sbom_generation",
    utoipa::path(
        tag = "analysis",
        operation_id = "searchLatestComponent",
        params(
            Query,
            Paginated,
            QueryOptions,
            LatestGenerationOptions,
        ),
        responses(
            AuthResponse,
            (status = 200, description = "Retrieved latest component(s) located by search, or a generated SPDX document when `generate_sbom=true`",
             content(
                (PaginatedResults<Node> = "application/json"),
                (String = "application/spdx+json"),
             )),
        ),
    )
)]
#[cfg_attr(
    not(feature = "latest_sbom_generation"),
    utoipa::path(
        tag = "analysis",
        operation_id = "searchLatestComponent",
        params(
            Query,
            Paginated,
            QueryOptions,
            LatestGenerationOptions,
        ),
        responses(
            AuthResponse,
            (status = 200, description = "Retrieved latest component(s) located by search", body = PaginatedResults<Node>),
        ),
    )
)]
#[get("/v3/analysis/latest/component")]
/// Retrieve latest SBOM components (packages) by a complex search.
#[allow(clippy::too_many_arguments)]
pub async fn search_latest_component(
    service: web::Data<AnalysisService>,
    db: web::Data<db::ReadOnly>,
    web::Query(search): web::Query<Query>,
    web::Query(options): web::Query<QueryOptions>,
    web::Query(generation_options): web::Query<LatestGenerationOptions>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadSbom>,
    authorizer: web::Data<Authorizer>,
    user: UserInformation,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    #[cfg(feature = "latest_sbom_generation")]
    if generation_options.generate_sbom {
        authorizer.require(&user, Permission::GenerateSbom)?;
        let source_ids = service.latest_source_sbom_ids(&search, &tx).await?;
        let generated = crate::sbom_generation::generate_spdx(
            &source_ids,
            &crate::sbom_generation::GenerationOptions {
                source_formats: generation_options.source_format,
                document_name: generation_options.document_name,
                supplier: generation_options.supplier,
                target_cpe: None,
            },
            &tx,
        )
        .await?;
        return Ok(generated_spdx_response(generated));
    }
    #[cfg(not(feature = "latest_sbom_generation"))]
    let _ = (&authorizer, &user, &generation_options);
    Ok(HttpResponse::Ok().json(
        service
            .retrieve_latest(&search, options, paginated, &tx)
            .await?,
    ))
}

#[cfg_attr(
    feature = "latest_sbom_generation",
    utoipa::path(
        tag = "analysis",
        operation_id = "getLatestComponent",
        params(
            ("key" = String, Path, description = "provide component name, URL-encoded pURL, or CPE itself"),
            Paginated,
            QueryOptions,
            LatestGenerationOptions,
        ),
        responses(
            AuthResponse,
            (status = 200, description = "Retrieved latest component(s) located by an exact match of name, pURL, or CPE, or a generated SPDX document when `generate_sbom=true`",
             content(
                (PaginatedResults<Node> = "application/json"),
                (String = "application/spdx+json"),
             )),
        ),
    )
)]
#[cfg_attr(
    not(feature = "latest_sbom_generation"),
    utoipa::path(
        tag = "analysis",
        operation_id = "getLatestComponent",
        params(
            ("key" = String, Path, description = "provide component name, URL-encoded pURL, or CPE itself"),
            Paginated,
            QueryOptions,
            LatestGenerationOptions,
        ),
        responses(
            AuthResponse,
            (status = 200, description = "Retrieved latest component(s) located by an exact match of name, pURL, or CPE", body = PaginatedResults<Node>),
        ),
    )
)]
#[get("/v3/analysis/latest/component/{key}")]
/// Retrieve latest SBOM components (packages) by name, Package URL, or CPE.
#[allow(clippy::too_many_arguments)]
pub async fn get_latest_component(
    service: web::Data<AnalysisService>,
    db: web::Data<db::ReadOnly>,
    key: web::Path<String>,
    web::Query(options): web::Query<QueryOptions>,
    web::Query(generation_options): web::Query<LatestGenerationOptions>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadSbom>,
    authorizer: web::Data<Authorizer>,
    user: UserInformation,
) -> Result<impl Responder, Error> {
    let query = OwnedComponentReference::try_from(key.as_str())?;
    let tx = db.begin().await?;

    #[cfg(feature = "latest_sbom_generation")]
    if generation_options.generate_sbom {
        authorizer.require(&user, Permission::GenerateSbom)?;
        let source_ids = service.latest_source_sbom_ids(&query, &tx).await?;
        let target_cpe = match &query {
            OwnedComponentReference::Cpe(cpe) => Some(format!("{cpe:0}")),
            _ => None,
        };
        let generated = crate::sbom_generation::generate_spdx(
            &source_ids,
            &crate::sbom_generation::GenerationOptions {
                source_formats: generation_options.source_format,
                document_name: generation_options.document_name,
                supplier: generation_options.supplier,
                target_cpe,
            },
            &tx,
        )
        .await?;
        return Ok(generated_spdx_response(generated));
    }
    #[cfg(not(feature = "latest_sbom_generation"))]
    let _ = (&authorizer, &user, &generation_options);

    Ok(HttpResponse::Ok().json(
        service
            .retrieve_latest(&query, options, paginated, &tx)
            .await?,
    ))
}

#[cfg(feature = "latest_sbom_generation")]
fn generated_spdx_response(generated: crate::sbom_generation::GeneratedSbom) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/spdx+json")
        .insert_header((
            "Content-Disposition",
            "attachment; filename=trustify-generated.spdx.json",
        ))
        .insert_header((
            "X-Trustify-SBOM-Incomplete",
            generated.incomplete.to_string(),
        ))
        .body(generated.bytes)
}
