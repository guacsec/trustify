mod config;
#[cfg(test)]
mod download_test;
mod label;
mod query;
#[cfg(test)]
mod test;

pub use query::*;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::{
    Error,
    common::LicenseRefMapping,
    license::{
        get_sanitize_filename,
        service::{LicenseService, license_export::LicenseExporter},
    },
    sbom::{
        model::{
            SbomExternalPackageReference, SbomModel, SbomNodeReference, SbomPackage,
            SbomPackageRelation, SbomSummary, Which, details::SbomAdvisory,
        },
        service::{SbomService, sbom::FetchOptions},
    },
    sbom_group::service::SbomGroupService,
};
use actix_web::{
    HttpMessage, HttpRequest, HttpResponse, Responder, delete, get,
    http::header::{self, AcceptEncoding, Encoding, Preference, Quality},
    post, web,
};
use config::Config;
use futures_util::TryStreamExt;
use sea_orm::TransactionTrait;
use serde_qs::actix::QsQuery;
use std::str::FromStr;
use trustify_api::correlation::VerdictStatus;
use trustify_auth::{
    CreateSbom, DeleteSbom, Permission, ReadAdvisory, ReadSbom, all,
    authenticator::user::UserInformation,
    authorizer::{Authorizer, Require},
};
use trustify_common::{
    capability::{ActiveCapabilities, Capability},
    db::{self, DatabaseExt, pagination_cache::PaginationCache, query::Query},
    decompress::decompress_async,
    id::Id,
    model::{BinaryData, Paginated, PaginatedResults},
};
use trustify_entity::{labels::Labels, relationship::Relationship};
use trustify_module_ingestor::{
    model::IngestResult,
    service::{Cache, Format, IngestorService},
};
use trustify_module_storage::service::{Compression, StorageBackend, StorageKey};

#[derive(Clone, Debug, PartialEq, Eq, Default, serde::Deserialize, IntoParams)]
pub struct ModelGetParams {
    /// Include SBOM counts for each model
    #[serde(default)]
    pub counts: bool,
}

pub fn configure(
    config: &mut utoipa_actix_web::service_config::ServiceConfig,
    db_rw: db::ReadWrite,
    db_ro: db::ReadOnly,
    upload_limit: usize,
    cache: PaginationCache,
) {
    let sbom_service = SbomService::new(cache);

    config
        .app_data(web::Data::new(db_rw))
        .app_data(web::Data::new(db_ro))
        .app_data(web::Data::new(sbom_service))
        .app_data(web::Data::new(Config { upload_limit }))
        .service(v2::all)
        .service(v3::all)
        .service(all_related)
        .service(count_related)
        .service(all_models)
        .service(get)
        .service(advisory::get_sbom_advisories)
        .service(delete)
        .service(delete_many)
        .service(packages)
        .service(models)
        .service(related)
        .service(upload)
        .service(download)
        .service(label::set)
        .service(label::update)
        .service(label::all)
        .service(get_unique_licenses)
        .service(get_license_export);
}

const CONTENT_TYPE_GZIP: &str = "application/gzip";

#[utoipa::path(
    tag = "sbom",
    operation_id = "listAllLicenseIds",
    params(
        ("id", Path, description = "ID of the SBOM to get the license IDs for"),
    ),
    responses(
        (status = 200, description = "fetch all unique license id and license info id", body = Vec<LicenseRefMapping>),
        (status = 404, description = "The SBOM could not be found"),
    ),
)]
#[get("/v3/sbom/{id}/all-license-ids")]
pub async fn get_unique_licenses(
    fetcher: web::Data<LicenseService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<String>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let parsed_id = Id::from_str(&id).map_err(Error::IdKey)?;
    let tx = db.begin().await?;
    let all_licenses_info = fetcher.get_all_license_info(parsed_id, &tx).await?;
    match all_licenses_info {
        Some(all_licenses) => Ok(HttpResponse::Ok().json(all_licenses)),
        None => Ok(HttpResponse::NotFound().into()),
    }
}

#[utoipa::path(
    tag = "sbom",
    operation_id = "getLicenseExport",
    params(
        ("id" = String, Path,),
    ),
    responses(
        (status = 200, description = "license gzip files", body = Vec<u8>, content_type = CONTENT_TYPE_GZIP),
        (status = 404, description = "The document could not be found"),
    ),
)]
#[get("/v3/sbom/{id}/license-export")]
pub async fn get_license_export(
    fetcher: web::Data<LicenseService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<String>,
) -> Result<impl Responder, Error> {
    let id = Id::from_str(&id).map_err(Error::IdKey)?;
    let tx = db.begin().await?;

    let license_export_result = fetcher.license_export(id, &tx).await?;
    if let Some(name_group_version) = license_export_result.sbom_name_group_version.clone() {
        let exporter = LicenseExporter::new(
            name_group_version.sbom_id.clone(),
            name_group_version.sbom_name.clone(),
            license_export_result.sbom_package_license,
            license_export_result.extracted_licensing_infos,
        );
        let zip = exporter.generate()?;

        Ok(HttpResponse::Ok()
            .content_type(CONTENT_TYPE_GZIP)
            .append_header((
                "Content-Disposition",
                format!(
                    "attachment; filename=\"{}_licenses.tar.gz\"",
                    get_sanitize_filename(name_group_version.sbom_name)
                ),
            ))
            .body(zip))
    } else {
        Ok(HttpResponse::NotFound().into())
    }
}

#[derive(Clone, Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct GroupFilterQuery {
    /// Filter by group IDs. Only SBOMs assigned to any of the provided groups will be returned.
    /// Can be specified multiple times. Malformed IDs are silently ignored.
    #[serde(default)]
    group: Vec<String>,
}

#[derive(Clone, Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct CryptoFilterQuery {
    /// Filter by crypto asset name (algorithm, key, ...). Only SBOMs containing any of the
    /// provided crypto asset names will be returned. Can be specified multiple times.
    #[serde(default)]
    crypto: Vec<String>,
}

mod v2 {
    #![allow(deprecated)]
    use super::*;

    /// List SBOMs
    #[utoipa::path(
        tag = "sbom",
        operation_id = "v2/listSboms",
        params(
            Query,
            Paginated,
            GroupFilterQuery,
        ),
        responses(
            (status = 200, description = "Matching SBOMs", body = PaginatedResults<SbomSummary<SbomPackage>>),
        ),
    )]
    #[get("/v2/sbom")]
    #[deprecated = "Use the v3 version of this API"]
    pub async fn all(
        fetch: web::Data<SbomService>,
        db: web::Data<db::ReadOnly>,
        web::Query(search): web::Query<Query>,
        web::Query(paginated): web::Query<Paginated>,
        QsQuery(group_filter): QsQuery<GroupFilterQuery>,
        authorizer: web::Data<Authorizer>,
        user: UserInformation,
    ) -> Result<impl Responder, Error> {
        authorizer.require(&user, Permission::ReadSbom)?;

        let tx = db.begin().await?;
        let mut options = FetchOptions::default();
        if !group_filter.group.is_empty() {
            options = options.groups(group_filter.group);
        }

        let result = fetch
            .fetch_sboms::<_, SbomPackage>(search, paginated, options, &tx)
            .await?;

        Ok(HttpResponse::Ok().json(result))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default, serde::Deserialize, IntoParams)]
pub struct SbomListParams {
    /// Include advisory severity summary per SBOM
    #[serde(default)]
    pub advisories: bool,
    /// Find SBOMs containing a published verdict with this resolved status.
    pub verdict_status: Option<VerdictStatus>,
    /// Exact vulnerability ID; matches the same verdict as verdict_status.
    pub verdict_vulnerability_id: Option<String>,
    /// Return a single composed SPDX document for the complete matching source set.
    #[cfg(feature = "sbom_generation")]
    #[serde(default)]
    pub generate_sbom: bool,
    /// Restrict the input SBOM formats. Defaults provisionally to both supported formats.
    #[cfg(feature = "sbom_generation")]
    #[serde(default)]
    pub source_format: trustify_module_analysis::sbom_generation::SourceFormatFilter,
    /// Include SBOMs assigned to descendant groups when generating.
    #[cfg(feature = "sbom_generation")]
    #[serde(default)]
    pub include_group_descendants: bool,
    /// Override output document metadata when generating.
    #[cfg(feature = "sbom_generation")]
    #[serde(default)]
    pub document_name: Option<String>,
    #[cfg(feature = "sbom_generation")]
    #[serde(default)]
    pub supplier: Option<String>,
}

mod v3 {
    use super::*;
    use crate::sbom::model::SbomPackageSummary;

    /// List SBOMs
    #[cfg_attr(
        feature = "sbom_generation",
        utoipa::path(
            tag = "sbom",
            operation_id = "listSboms",
            params(
                Query,
                Paginated,
                GroupFilterQuery,
                CryptoFilterQuery,
                SbomListParams,
            ),
            responses(
                (status = 200, description = "Matching SBOMs, or a generated SPDX document when `generate_sbom=true`",
                 content(
                    (PaginatedResults<SbomSummary<SbomPackageSummary>> = "application/json"),
                    (String = "application/spdx+json"),
                 )),
            ),
        )
    )]
    #[cfg_attr(
        not(feature = "sbom_generation"),
        utoipa::path(
            tag = "sbom",
            operation_id = "listSboms",
            params(
                Query,
                Paginated,
                GroupFilterQuery,
                CryptoFilterQuery,
                SbomListParams,
            ),
            responses(
                (status = 200, description = "Matching SBOMs", body = PaginatedResults<SbomSummary<SbomPackageSummary>>),
            ),
        )
    )]
    #[get("/v3/sbom")]
    #[allow(clippy::too_many_arguments)]
    pub async fn all(
        fetch: web::Data<SbomService>,
        db: web::Data<db::ReadOnly>,
        web::Query(search): web::Query<Query>,
        web::Query(paginated): web::Query<Paginated>,
        web::Query(params): web::Query<SbomListParams>,
        capabilities: Option<web::Data<ActiveCapabilities>>,
        QsQuery(group_filter): QsQuery<GroupFilterQuery>,
        QsQuery(crypto_filter): QsQuery<CryptoFilterQuery>,
        groups: Option<web::Data<SbomGroupService>>,
        authorizer: web::Data<Authorizer>,
        user: UserInformation,
    ) -> Result<impl Responder, Error> {
        authorizer.require(&user, Permission::ReadSbom)?;

        let tx = db.begin_read().await?;
        let mut options = FetchOptions::default().advisories(params.advisories);
        if params.verdict_status.is_some() || params.verdict_vulnerability_id.is_some() {
            authorizer.require(&user, Permission::ReadAdvisory)?;
            capabilities
                .map(|c| c.get_ref().clone())
                .unwrap_or_default()
                .require(Capability::Correlation)?;
            options.verdict_status = params.verdict_status;
            options.verdict_vulnerability_id = params.verdict_vulnerability_id;
        }
        if !group_filter.group.is_empty() {
            options = options.groups(group_filter.group.clone());
        }
        if !crypto_filter.crypto.is_empty() {
            options = options.crypto(crypto_filter.crypto);
        }

        #[cfg(feature = "sbom_generation")]
        if params.generate_sbom {
            authorizer.require(&user, Permission::GenerateSbom)?;
            if params.include_group_descendants && group_filter.group.is_empty() {
                return Err(Error::bad_request(
                    "include_group_descendants requires at least one group filter",
                    None::<String>,
                ));
            }
            let options = if params.include_group_descendants {
                let groups = groups
                    .as_ref()
                    .ok_or_else(|| Error::Internal("SBOM group service is not available".into()))?;
                let expanded = groups.expand_group_ids(&group_filter.group, &tx).await?;
                options.groups(expanded)
            } else {
                options
            };
            let source_ids = fetch
                .matching_sbom_ids(search.clone(), options, params.source_format, &tx)
                .await?;
            let generated = trustify_module_analysis::sbom_generation::generate_spdx(
                &source_ids,
                &trustify_module_analysis::sbom_generation::GenerationOptions {
                    source_formats: params.source_format,
                    document_name: params.document_name,
                    supplier: params.supplier,
                    target_cpe: None,
                },
                &tx,
            )
            .await?;
            return Ok(generated_spdx_response(generated));
        }
        #[cfg(not(feature = "sbom_generation"))]
        let _ = groups;

        let result = fetch
            .fetch_sboms::<_, SbomPackageSummary>(search, paginated, options, &tx)
            .await?;

        Ok(HttpResponse::Ok().json(result))
    }
}

#[cfg(feature = "sbom_generation")]
fn generated_spdx_response(
    generated: trustify_module_analysis::sbom_generation::GeneratedSbom,
) -> HttpResponse {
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

/// Find all SBOMs containing the provided package.
///
/// The package can be provided either via a PURL or using the ID of a package as returned by
/// other APIs, but not both.
#[utoipa::path(
    tag = "sbom",
    operation_id = "listRelatedSboms",
    params(
        Query,
        Paginated,
        ExternalReferenceQuery,
    ),
    responses(
        (status = 200, description = "Matching SBOMs", body = PaginatedResults<SbomSummary>),
    ),
)]
#[get("/v3/sbom/by-package")]
pub async fn all_related(
    sbom: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    web::Query(all_related): web::Query<ExternalReferenceQuery>,
    authorizer: web::Data<Authorizer>,
    user: UserInformation,
) -> Result<impl Responder, Error> {
    authorizer.require(&user, Permission::ReadSbom)?;

    let id = (&all_related).try_into()?;
    let tx = db.begin().await?;

    let result = sbom.find_related_sboms(id, paginated, search, &tx).await?;

    Ok(HttpResponse::Ok().json(result))
}

/// Count all SBOMs containing the provided packages.
///
/// The packages can be provided either via a PURL or using the ID of a package as returned by
/// other APIs, but not both.
#[utoipa::path(
    tag = "sbom",
    operation_id = "countRelatedSboms",
    params(
        ExternalReferenceQuery,
    ),
    responses(
        (status = 200, description = "Number of matching SBOMs per package", body = Vec<i64>),
    ),
)]
#[get("/v3/sbom/count-by-package")]
pub async fn count_related(
    sbom: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    web::Json(ids): web::Json<Vec<ExternalReferenceQuery>>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let ids = ids
        .iter()
        .map(SbomExternalPackageReference::try_from)
        .collect::<Result<Vec<_>, _>>()?;

    let tx = db.begin().await?;
    let result = sbom.count_related_sboms(ids, &tx).await?;

    Ok(HttpResponse::Ok().json(result))
}

/// Get information about an SBOM
#[utoipa::path(
    tag = "sbom",
    operation_id = "getSbom",
    params(
        ("id" = Id, Path),
    ),
    responses(
        (status = 200, description = "Matching SBOM", body = SbomSummary),
        (status = 404, description = "The SBOM could not be found"),
    ),
)]
#[get("/v3/sbom/{id}")]
pub async fn get(
    fetcher: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<String>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let id = Id::from_str(&id).map_err(Error::IdKey)?;

    let tx = db.begin().await?;

    match fetcher.fetch_sbom_summary(id, &tx).await? {
        Some(v) => Ok(HttpResponse::Ok().json(v)),
        None => Ok(HttpResponse::NotFound().finish()),
    }
}

/// The advisories of an SBOM, deprecated in favor of the correlation engine.
mod advisory {
    // the handler is deprecated, its registration and implementation aren't
    #![allow(deprecated)]
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Default, serde::Deserialize, IntoParams)]
    pub struct SbomAdvisoryParams {
        /// When true, include resolved statuses (fixed, not_affected)
        /// alongside affected.
        #[serde(default)]
        pub include_resolved: bool,
    }

    /// Get advisories for an SBOM
    ///
    /// Deprecated: use the verdicts of the correlation engine, `GET /v3/correlation/sbom/{id}`.
    #[utoipa::path(
        tag = "sbom",
        operation_id = "getSbomAdvisories",
        params(
            ("id" = Id, Path),
            SbomAdvisoryParams,
        ),
        responses(
            (status = 200, description = "Matching SBOM", body = Vec<SbomAdvisory>),
            (status = 404, description = "The SBOM could not be found"),
        ),
    )]
    #[get("/v3/sbom/{id}/advisory")]
    #[deprecated = "Use the correlation engine: GET /v3/correlation/sbom/{id}"]
    pub async fn get_sbom_advisories(
        fetcher: web::Data<SbomService>,
        db: web::Data<db::ReadOnly>,
        id: web::Path<String>,
        web::Query(SbomAdvisoryParams { include_resolved }): web::Query<SbomAdvisoryParams>,
        _: Require<GetSbomAdvisories>,
    ) -> Result<impl Responder, Error> {
        let id = Id::from_str(&id).map_err(Error::IdKey)?;
        let tx = db.begin().await?;

        let statuses: Vec<String> = if include_resolved {
            vec![
                "affected".to_string(),
                "fixed".to_string(),
                "not_affected".to_string(),
            ]
        } else {
            vec!["affected".to_string()]
        };
        match fetcher.fetch_sbom_details(id, statuses, &tx).await? {
            Some(v) => Ok(HttpResponse::Ok().json(v.advisories)),
            None => Ok(HttpResponse::NotFound().finish()),
        }
    }

    all!(GetSbomAdvisories -> ReadSbom, ReadAdvisory);
}

async fn delete_blobs<T: StorageBackend>(digests: &[String], storage: &T) {
    if let Err(e) = storage
        .delete_many(
            &digests
                .iter()
                .map(|k| StorageKey::from_sha256(k))
                .collect::<Vec<_>>(),
        )
        .await
    {
        log::error!("Failed to remove SBOMs from the storage: {e:#?}");
    }
}

/// Delete an SBOM
#[utoipa::path(
    tag = "sbom",
    operation_id = "deleteSbom",
    params(
        ("id" = Id, Path),
    ),
    responses(
        (status = 204, description = "The SBOM was deleted or did not exist"),
    ),
)]
#[delete("/v3/sbom/{id}")]
pub async fn delete(
    i: web::Data<IngestorService>,
    service: web::Data<SbomService>,
    db: web::Data<db::ReadWrite>,
    id: web::Path<String>,
    _: Require<DeleteSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;

    let Ok(id) = Id::from_str(&id) else {
        return Ok(HttpResponse::NoContent().finish());
    };
    if let Some((v, _, _)) = service.fetch_sbom(id, &tx).await?
        && let digests = service.delete_sboms(vec![v.sbom_id], &tx).await?
        && !digests.is_empty()
    {
        tx.commit().await?;
        delete_blobs(&digests, i.storage()).await;
    }
    Ok(HttpResponse::NoContent().finish())
}

/// Delete multiple SBOMs
#[utoipa::path(
    tag = "sbom",
    operation_id = "deleteSboms",
    request_body(
        content = Vec<String>,
        description = "List of ids of SBOMs to be deleted",
        content_type = "application/json",
    ),
    responses(
        (status = 204, description = "Requested SBOMs were deleted or did not exist"),
    ),
)]
#[delete("/v3/sbom")]
pub async fn delete_many(
    i: web::Data<IngestorService>,
    service: web::Data<SbomService>,
    db: web::Data<db::ReadWrite>,
    web::Json(body): web::Json<Vec<String>>,
    _: Require<DeleteSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;

    let mut ids: Vec<Uuid> = Vec::new();
    for s in body {
        match Id::from_str(&s) {
            Ok(Id::Uuid(uuid)) => ids.push(uuid),
            Ok(digest_id) => {
                if let Some((v, _, _)) = service.fetch_sbom(digest_id, &tx).await? {
                    ids.push(v.sbom_id);
                }
            }
            Err(_) => {}
        }
    }

    let digests = service.delete_sboms(ids, &tx).await?;

    if !digests.is_empty() {
        tx.commit().await?;
        delete_blobs(&digests, i.storage()).await;
    }

    Ok(HttpResponse::NoContent().finish())
}

/// Search for packages of an SBOM
#[utoipa::path(
    tag = "sbom",
    operation_id = "listPackages",
    params(
        ("id" = Id, Path, description = "ID of the SBOM to get packages for"),
        Query,
        Paginated,
    ),
    responses(
        (status = 200, description = "Packages", body = PaginatedResults<SbomPackage>),
        (status = 404, description = "The SBOM could not be found"),
    ),
)]
#[get("/v3/sbom/{id}/packages")]
pub async fn packages(
    fetch: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<String>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let id = Id::from_str(&id).map_err(Error::IdKey)?;
    let tx = db.begin().await?;

    let Some((sbom, _, _)) = fetch.fetch_sbom(id, &tx).await? else {
        return Ok(HttpResponse::NotFound().finish());
    };

    let result = fetch
        .fetch_sbom_packages(sbom.sbom_id, search, paginated, &tx)
        .await?;

    Ok(HttpResponse::Ok().json(result))
}

/// Search for AI models associated with an SBOM
#[utoipa::path(
    tag = "sbom",
    operation_id = "listModels",
    params(
        ("id", Path, description = "ID of the SBOM to get models for"),
        Query,
        Paginated,
        ModelGetParams,
    ),
    responses(
        (status = 200, description = "AI Models", body = PaginatedResults<SbomModel>),
    ),
)]
#[get("/v3/sbom/{id}/models")]
pub async fn models(
    fetch: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<Uuid>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    web::Query(ModelGetParams { counts }): web::Query<ModelGetParams>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    let result = fetch
        .fetch_sbom_models(Some(id.into_inner()), search, paginated, counts, &tx)
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

/// Search for all AI models
#[utoipa::path(
    tag = "sbom",
    operation_id = "listAllModels",
    params(
        Query,
        Paginated,
        ModelGetParams,
    ),
    responses(
        (status = 200, description = "AI Models", body = PaginatedResults<SbomModel>),
    ),
)]
#[get("/v3/sbom/models")]
pub async fn all_models(
    fetch: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    web::Query(ModelGetParams { counts }): web::Query<ModelGetParams>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let tx = db.begin().await?;
    let result = fetch
        .fetch_sbom_models(None, search, paginated, counts, &tx)
        .await?;
    Ok(HttpResponse::Ok().json(result))
}

#[derive(Clone, Debug, serde::Deserialize, utoipa::IntoParams)]
struct RelatedQuery {
    /// The Package to use as reference
    pub reference: Option<String>,
    /// Which side the reference should be on
    #[serde(default)]
    #[param(inline)]
    pub which: Which,
    /// Optional relationship filter
    #[serde(default)]
    pub relationship: Option<Relationship>,
}

/// Search for related packages in an SBOM
#[utoipa::path(
    tag = "sbom",
    operation_id = "listRelatedPackages",
    params(
        ("id" = Id, Path, description = "ID of SBOM to search packages in"),
        RelatedQuery,
        Query,
        Paginated,
    ),
    responses(
        (status = 200, description = "Packages", body = PaginatedResults<SbomPackageRelation<SbomPackage>>),
        (status = 404, description = "The SBOM could not be found"),
    ),
)]
#[get("/v3/sbom/{id}/related")]
pub async fn related(
    fetch: web::Data<SbomService>,
    db: web::Data<db::ReadOnly>,
    id: web::Path<String>,
    web::Query(search): web::Query<Query>,
    web::Query(paginated): web::Query<Paginated>,
    web::Query(related): web::Query<RelatedQuery>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let id = Id::from_str(&id).map_err(Error::IdKey)?;
    let tx = db.begin().await?;

    let Some((sbom, _, _)) = fetch.fetch_sbom(id, &tx).await? else {
        return Ok(HttpResponse::NotFound().finish());
    };

    let result: PaginatedResults<SbomPackageRelation<SbomPackage>> = fetch
        .fetch_related_packages(
            sbom.sbom_id,
            search,
            paginated,
            related.which,
            match &related.reference {
                None => SbomNodeReference::All,
                Some(id) => SbomNodeReference::Package(id),
            },
            related.relationship,
            &tx,
        )
        .await?;

    Ok(HttpResponse::Ok().json(result))
}

#[derive(Clone, Debug, serde::Deserialize, utoipa::IntoParams)]
struct UploadQuery {
    /// Optional labels.
    ///
    /// Only use keys with a prefix of `labels.`
    #[serde(flatten, with = "trustify_entity::labels::prefixed")]
    labels: Labels,

    /// The format of the uploaded document.
    #[serde(default = "default_format")]
    #[param(inline)]
    format: Format,

    /// Await loading the document into the analysis graph cache
    #[serde(default)]
    #[param(inline)]
    cache: Cache,

    /// Optional group IDs to assign the SBOM to after ingestion.
    ///
    /// If one or more group IDs are invalid, the upload will fail with 400 Bad Request
    /// and the SBOM will not be ingested.
    #[serde(default)]
    group: Vec<String>,
}

const fn default_format() -> Format {
    Format::SBOM
}

#[utoipa::path(
    tag = "sbom",
    operation_id = "uploadSbom",
    request_body = Vec <u8>,
    params(
        UploadQuery,
    ),
    responses(
        (status = 201, description = "Upload an SBOM", body = IngestResult),
        (status = 400, description = "The file could not be parsed as an SBOM"),
        (status = 400, description = "One or more group IDs are invalid or do not exist"),
    )
)]
#[post("/v3/sbom")]
#[allow(clippy::too_many_arguments)]
/// Upload a new SBOM
pub async fn upload(
    ingestor: web::Data<IngestorService>,
    sbom_group: web::Data<SbomGroupService>,
    config: web::Data<Config>,
    db: web::Data<db::ReadWrite>,
    QsQuery(UploadQuery {
        labels,
        format,
        cache,
        group,
    }): QsQuery<UploadQuery>,
    content_type: Option<web::Header<header::ContentType>>,
    bytes: web::Bytes,
    _: Require<CreateSbom>,
) -> Result<impl Responder, Error> {
    let format = format
        .ensure_allowed_for(default_format())
        .map_err(Error::Ingestor)?;
    let bytes = decompress_async(bytes, content_type.map(|ct| ct.0), config.upload_limit).await??;

    let tx = db.begin().await?;

    let mut result = ingestor
        .ingest(&bytes, format, labels, None, cache, &tx)
        .await
        .map_err(Error::Ingestor)?;

    if !group.is_empty() {
        sbom_group
            .update_assignments(&result.id, None, group, &tx)
            .await?;
    }

    // Rewrite ID to have the prefix: Although the field is "id" it always carried the ID,
    // but with the `urn:uuid:` prefix. Which was used for "key" fields. Which accepted
    // for than the actual ID. The whole naming is flawed and confusing. But in order to
    // keep the API stable, we need to return the ID with the prefix.
    result.id = format!("urn:uuid:{}", result.id);

    tx.commit().await?;

    log::info!("Uploaded SBOM: {}", result.id);
    Ok(HttpResponse::Created().json(result))
}

/// Download an SBOM
#[utoipa::path(
    tag = "sbom",
    operation_id = "downloadSbom",
    params(
        ("key" = Id, Path, description = "Identifier of the SBOM, either `urn:uuid:<uuid>` or a digest e.g. `sha256:<hex>`"),
        ("Accept-Encoding" = Option<String>, Header, description = "Accepted encodings. Stored zstd content is streamed unchanged when acceptable."),
    ),
    responses(
        (status = 200, description = "Download a an SBOM", body = inline(BinaryData)),
        (status = 404, description = "The document could not be found"),
    )
)]
#[get("/v3/sbom/{key}/download")]
pub async fn download(
    request: HttpRequest,
    ingestor: web::Data<IngestorService>,
    db: web::Data<db::ReadOnly>,
    sbom: web::Data<SbomService>,
    key: web::Path<String>,
    _: Require<ReadSbom>,
) -> Result<impl Responder, Error> {
    let id = Id::from_str(&key).map_err(Error::IdKey)?;
    let tx = db.begin().await?;

    let Some(sbom) = sbom.fetch_sbom_summary(id, &tx).await? else {
        return Ok(HttpResponse::NotFound().finish());
    };

    let accepted: &[Compression] = if request
        .get_header::<AcceptEncoding>()
        .is_some_and(|accept| accepts_stored_zstd(&accept))
    {
        &[Compression::Zstd]
    } else {
        &[]
    };
    let content = ingestor
        .storage()
        .retrieve_encoded(sbom.source_document.try_into()?, accepted)
        .await
        .map_err(Error::Storage)?;

    Ok(match content {
        Some(content) => {
            let mut response = HttpResponse::Ok();
            response.insert_header((header::VARY, "Accept-Encoding"));
            if content.compression != Compression::None {
                response.insert_header((
                    header::CONTENT_ENCODING,
                    content.compression.content_encoding(),
                ));
            }
            response.streaming(content.stream.map_err(Error::Storage))
        }
        None => HttpResponse::NotFound().finish(),
    })
}

/// Storage offers zstd or identity; other codecs remain the HTTP middleware's
/// responsibility. An explicit identity preference can opt out of pass-through.
fn accepts_stored_zstd(accept: &AcceptEncoding) -> bool {
    let quality = |encoding| {
        accept
            .0
            .iter()
            .filter(|item| matches!(&item.item, Preference::Specific(value) if value == &encoding))
            .map(|item| item.quality)
            .max()
    };
    let zstd_quality = quality(Encoding::zstd()).or_else(|| {
        accept
            .0
            .iter()
            .filter(|item| matches!(item.item, Preference::Any))
            .map(|item| item.quality)
            .max()
    });
    zstd_quality.is_some_and(|zstd| {
        zstd > Quality::ZERO
            && quality(Encoding::identity()).is_none_or(|identity| zstd >= identity)
    })
}
