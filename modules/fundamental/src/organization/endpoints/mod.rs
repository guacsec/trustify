#[cfg(test)]
mod test;

use crate::{
    Error,
    advisory::model::AdvisoryHead,
    organization::{
        model::{OrganizationDetails, OrganizationHead, OrganizationSummary},
        service::OrganizationService,
    },
};
use actix_web::{HttpResponse, Responder, get, web};
use trustify_auth::{ReadMetadata, authorizer::Require};
use trustify_common::{
    db::{self, pagination_cache::PaginationCache, query::Query},
    model::{Paginated, PaginatedResults},
};
use uuid::Uuid;

pub fn configure(
    config: &mut utoipa_actix_web::service_config::ServiceConfig,
    db: db::ReadOnly,
    cache: PaginationCache,
) {
    let service = OrganizationService::new(cache);
    config
        .app_data(web::Data::new(db))
        .app_data(web::Data::new(service))
        .service(all)
        .service(v3::get)
        .service(get_v4)
        .service(list_advisories);
}

#[utoipa::path(
    tag = "organization",
    operation_id = "listOrganizations",
    params(
        Query,
        Paginated,
    ),
    responses(
        (status = 200, description = "Matching organizations", body = PaginatedResults<OrganizationSummary>),
    ),
)]
#[get("/v3/organization")]
/// List organizations
pub async fn all(
    state: web::Data<OrganizationService>,
    db: web::Data<db::ReadOnly>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadMetadata>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    Ok(HttpResponse::Ok().json(state.fetch_organizations(search, paginated, &tx).await?))
}

mod v3 {
    #![allow(deprecated)]
    use super::*;

    #[utoipa::path(
    tag = "organization",
    operation_id = "getOrganization",
    params(
        ("id", Path, description = "Opaque ID of the organization")
    ),
    responses(
        (status = 200, description = "Matching organization", body = OrganizationDetails),
        (status = 404, description = "The organization could not be found"),
    ),
)]
    #[get("/v3/organization/{id}")]
    #[deprecated = "Use GET /api/v4/organization/{id} and GET /api/v4/organization/{id}/advisory"]
    /// Retrieve organization details and all issued advisories
    ///
    /// Use the v4 organization detail and paginated issued advisories endpoints instead.
    pub async fn get(
        state: web::Data<OrganizationService>,
        db: web::Data<db::ReadOnly>,
        id: web::Path<Uuid>,
        _: Require<ReadMetadata>,
    ) -> Result<impl Responder, Error> {
        let tx = db.begin().await?;
        let fetched = state.fetch_organization(*id, &tx).await?;

        if let Some(fetched) = fetched {
            Ok(HttpResponse::Ok().json(fetched))
        } else {
            Ok(HttpResponse::NotFound().finish())
        }
    }
}

#[utoipa::path(
    tag = "organization",
    operation_id = "getOrganizationV4",
    params(("id", Path, description = "Opaque ID of the organization")),
    responses(
        (status = 200, description = "Organization metadata", body = OrganizationHead),
        (status = 404, description = "The organization could not be found"),
    ),
)]
#[get("/v4/organization/{id}")]
/// Retrieve organization metadata
async fn get_v4(
    state: web::Data<OrganizationService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<Uuid>,
    _: Require<ReadMetadata>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    Ok(match state.find_organization(*id, &tx).await? {
        Some(organization) => HttpResponse::Ok().json(OrganizationHead::from_entity(&organization)),
        None => HttpResponse::NotFound().finish(),
    })
}

#[utoipa::path(
    tag = "organization",
    operation_id = "listOrganizationAdvisories",
    params(("id", Path, description = "Opaque ID of the organization"), Paginated),
    responses(
        (status = 200, description = "Issued advisories ordered by UUID", body = PaginatedResults<AdvisoryHead>),
        (status = 404, description = "The organization could not be found"),
    ),
)]
#[get("/v4/organization/{id}/advisory")]
/// List advisories issued by an organization
async fn list_advisories(
    state: web::Data<OrganizationService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<Uuid>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadMetadata>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    Ok(match state.fetch_advisories(*id, paginated, &tx).await? {
        Some(advisories) => HttpResponse::Ok().json(advisories),
        None => HttpResponse::NotFound().finish(),
    })
}
