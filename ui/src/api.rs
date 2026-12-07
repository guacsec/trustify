use crate::{
    auth::authentication_failed,
    model::{
        AdvisoryStatement, CorrelationOption, CorrelationOptionData, Created, IdentifierKind,
        Importer, ImporterReport, IngestResult, PaginatedResults, QueryResult, SbomSummary,
        SbomVerdictCounts, StatementKind, VerdictCountsRequest, WellKnownInfo,
    },
};
use gloo_net::http::{Request, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use std::fmt;
use trustify_api::correlation::{
    ConfidenceCatalog, FreshnessDocument, FreshnessOverviewResponse, RefreshJobDetails,
    VerdictFreshness, VerdictStatus,
};
use trustify_api::ingest::IngestFromUrlRequest;
use trustify_client::api::types::{
    AdvisoryDetails, AdvisoryHead, AdvisorySummary, OrganizationHead, OrganizationSummary,
};

#[derive(Debug)]
pub enum ApiError {
    Network(String),
    Deserialize(String),
    Http { status: u16, message: String },
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(msg) => write!(f, "Network error: {msg}"),
            Self::Deserialize(msg) => write!(f, "Failed to parse response: {msg}"),
            Self::Http { status, message } => write!(f, "HTTP {status}: {message}"),
        }
    }
}

async fn fetch_json<T: DeserializeOwned>(url: &str, token: Option<&str>) -> Result<T, ApiError> {
    let response = send(Request::get(url), None, token).await?;

    response
        .json::<T>()
        .await
        .map_err(|e| ApiError::Deserialize(e.to_string()))
}

pub async fn fetch_freshness(token: Option<&str>) -> Result<FreshnessOverviewResponse, ApiError> {
    fetch_json("/api/v3/correlation/freshness", token).await
}

const CORRELATION_PROCESSING_URL: &str = "/api/v3/correlation/processing";

#[derive(serde::Deserialize, serde::Serialize)]
pub struct CorrelationProcessing {
    pub enabled: bool,
}

pub async fn fetch_correlation_processing(
    token: Option<&str>,
) -> Result<CorrelationProcessing, ApiError> {
    fetch_json(CORRELATION_PROCESSING_URL, token).await
}

pub async fn set_correlation_processing(
    enabled: bool,
    token: Option<&str>,
) -> Result<CorrelationProcessing, ApiError> {
    let body = json_body(&CorrelationProcessing { enabled })?;
    send(Request::put(CORRELATION_PROCESSING_URL), Some(body), token)
        .await?
        .json()
        .await
        .map_err(|e| ApiError::Deserialize(e.to_string()))
}

pub async fn fetch_confidence_catalog(token: Option<&str>) -> Result<ConfidenceCatalog, ApiError> {
    fetch_json("/api/v3/correlation/confidence", token).await
}

/// The documents needing a refresh: outdated or not yet checked.
pub async fn fetch_freshness_documents(
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<FreshnessDocument>, ApiError> {
    fetch_json(
        &format!("/api/v3/correlation/freshness/sbom?offset={offset}&limit={limit}&total=true"),
        token,
    )
    .await
}

pub async fn fetch_refresh_job(
    id: uuid::Uuid,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<RefreshJobDetails, ApiError> {
    fetch_json(
        &format!("/api/v3/correlation/refresh/{id}?offset={offset}&limit={limit}"),
        token,
    )
    .await
}

/// Fetch a page of SBOMs matching a query, with the total.
pub async fn fetch_sboms(
    query: &str,
    verdict_status: Option<VerdictStatus>,
    vulnerability: &str,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<SbomSummary>, ApiError> {
    let mut url = format!("/api/v3/sbom?offset={offset}&limit={limit}&total=true");
    if !query.is_empty() {
        let encoded: String = js_sys::encode_uri_component(query).into();
        url.push_str(&format!("&q={encoded}"));
    }
    if let Some(status) = verdict_status {
        url.push_str(&format!("&verdict_status={status}"));
    }
    if !vulnerability.is_empty() {
        let encoded: String = js_sys::encode_uri_component(vulnerability).into();
        url.push_str(&format!("&verdict_vulnerability_id={encoded}"));
    }
    fetch_json(&url, token).await
}

/// One independently paginated correlation collection; an empty suffix selects verdicts.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct CorrelationPage<T> {
    pub items: Vec<T>,
    pub total: Option<u64>,
    #[serde(default)]
    pub freshness: Option<VerdictFreshness>,
}

/// Read a correlation page and its generation metadata, if applicable.
pub async fn fetch_correlation_page<T: DeserializeOwned>(
    sbom_id: &str,
    collection: &str,
    offset: usize,
    limit: usize,
    total: bool,
    token: Option<&str>,
) -> Result<CorrelationPage<T>, ApiError> {
    let url = format!(
        "/api/v3/correlation/sbom/{sbom_id}{collection}?offset={offset}&limit={limit}&total={total}"
    );
    fetch_json(&url, token).await
}

/// Fetch SBOM metadata for the correlation view header.
pub async fn fetch_sbom(sbom_id: &str, token: Option<&str>) -> Result<SbomSummary, ApiError> {
    let id = if sbom_id.contains(':') {
        sbom_id.to_string()
    } else {
        format!("urn:uuid:{sbom_id}")
    };
    let encoded: String = js_sys::encode_uri_component(&id).into();
    fetch_json(&format!("/api/v3/sbom/{encoded}"), token).await
}

pub async fn count_verdicts(
    sbom_ids: Vec<uuid::Uuid>,
    token: Option<&str>,
) -> Result<Vec<SbomVerdictCounts>, ApiError> {
    post_json(
        "/api/v3/correlation/verdict-counts",
        &VerdictCountsRequest { sbom_ids },
        token,
    )
    .await
}

pub async fn query_correlation(
    kind: IdentifierKind,
    value: &str,
    token: Option<&str>,
) -> Result<QueryResult, ApiError> {
    let encoded: String = js_sys::encode_uri_component(value).into();
    let url = format!(
        "/api/v3/correlation/query?kind={}&q={encoded}",
        kind.as_str()
    );
    fetch_json(&url, token).await
}

async fn post_json<B: serde::Serialize, R: DeserializeOwned>(
    url: &str,
    body: &B,
    token: Option<&str>,
) -> Result<R, ApiError> {
    let response = send(Request::post(url), Some(json_body(body)?), token).await?;

    response
        .json::<R>()
        .await
        .map_err(|e| ApiError::Deserialize(e.to_string()))
}

pub async fn ingest_from_url(url: &str, token: Option<&str>) -> Result<IngestResult, ApiError> {
    let body = IngestFromUrlRequest {
        url: url.to_string(),
    };
    post_json("/api/v3/upload/from-url", &body, token).await
}

pub async fn upload_document(bytes: &[u8], token: Option<&str>) -> Result<IngestResult, ApiError> {
    let array = js_sys::Uint8Array::from(bytes);

    // No content type: a declared type disables the server's detection of compressed
    // content (xz, gzip, bzip2) by magic bytes.
    let mut req = Request::post("/api/v3/upload");

    if let Some(token) = token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }

    let response = req
        .body(array)
        .map_err(|e| ApiError::Network(e.to_string()))?
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;

    let response = check_response(response, token).await?;

    response
        .json::<IngestResult>()
        .await
        .map_err(|e| ApiError::Deserialize(e.to_string()))
}

/// Fetch a page of advisories matching a query, with the total, optionally sorted, e.g. by
/// `published:desc`.
pub async fn fetch_advisories(
    query: &str,
    sort: Option<&str>,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<AdvisorySummary>, ApiError> {
    let mut url = format!("/api/v3/advisory?offset={offset}&limit={limit}&total=true");
    if !query.is_empty() {
        let encoded: String = js_sys::encode_uri_component(query).into();
        url.push_str(&format!("&q={encoded}"));
    }
    if let Some(sort) = sort {
        let encoded: String = js_sys::encode_uri_component(sort).into();
        url.push_str(&format!("&sort={encoded}"));
    }
    fetch_json(&url, token).await
}

pub async fn fetch_advisory(id: &str, token: Option<&str>) -> Result<AdvisoryDetails, ApiError> {
    let url = format!("/api/v3/advisory/urn:uuid:{id}");
    fetch_json(&url, token).await
}

pub async fn fetch_organizations(
    query: &str,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<OrganizationSummary>, ApiError> {
    let mut url = format!(
        "/api/v3/organization?offset={offset}&limit={limit}&total=true&sort=name:asc,id:asc"
    );
    if !query.is_empty() {
        let encoded: String = js_sys::encode_uri_component(query).into();
        url.push_str(&format!("&q={encoded}"));
    }
    fetch_json(&url, token).await
}

pub async fn fetch_organization(
    id: uuid::Uuid,
    token: Option<&str>,
) -> Result<OrganizationHead, ApiError> {
    fetch_json(&format!("/api/v4/organization/{id}"), token).await
}

pub async fn fetch_organization_advisories(
    id: uuid::Uuid,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<AdvisoryHead>, ApiError> {
    fetch_json(
        &format!("/api/v4/organization/{id}/advisory?offset={offset}&limit={limit}&total=true"),
        token,
    )
    .await
}

/// Fetch the source document of an advisory, as stored at ingestion time.
pub async fn fetch_advisory_document(id: &str, token: Option<&str>) -> Result<String, ApiError> {
    let url = format!("/api/v3/advisory/urn:uuid:{id}/download");
    send(Request::get(&url), None, token)
        .await?
        .text()
        .await
        .map_err(|e| ApiError::Deserialize(e.to_string()))
}

/// Fetch a page of the statuses an advisory states for a vulnerability, about one kind of
/// subject, with the total.
pub async fn fetch_advisory_statements(
    advisory_id: &str,
    vulnerability: &str,
    kind: StatementKind,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<AdvisoryStatement>, ApiError> {
    let vulnerability: String = js_sys::encode_uri_component(vulnerability).into();
    let url = format!(
        "/api/v3/correlation/advisory/{advisory_id}/statement?kind={}&vulnerability={vulnerability}&offset={offset}&limit={limit}&total=true",
        kind.as_str()
    );
    fetch_json(&url, token).await
}

/// Send a request, failing on a non-success status.
async fn send(
    req: RequestBuilder,
    body: Option<String>,
    token: Option<&str>,
) -> Result<Response, ApiError> {
    let req = match token {
        Some(token) => req.header("Authorization", &format!("Bearer {token}")),
        None => req,
    };

    let response = match body {
        Some(body) => {
            req.header("Content-Type", "application/json")
                .body(body)
                .map_err(|e| ApiError::Network(e.to_string()))?
                .send()
                .await
        }
        None => req.send().await,
    }
    .map_err(|e| ApiError::Network(e.to_string()))?;

    check_response(response, token).await
}

/// Handle authentication failures consistently for JSON, downloads, uploads and mutations.
async fn check_response(response: Response, token: Option<&str>) -> Result<Response, ApiError> {
    if !response.ok() {
        let status = response.status();
        if status == 401 {
            authentication_failed(token);
        }
        let message = response.text().await.unwrap_or_default();
        return Err(ApiError::Http { status, message });
    }

    Ok(response)
}

/// Serialize a request body.
fn json_body<B: serde::Serialize>(body: &B) -> Result<String, ApiError> {
    serde_json::to_string(body).map_err(|e| ApiError::Network(e.to_string()))
}

/// Maximum number of correlation options to list.
const MAX_OPTIONS: u64 = 1000;

pub async fn fetch_options(
    token: Option<&str>,
) -> Result<PaginatedResults<CorrelationOption>, ApiError> {
    fetch_json(
        &format!("/api/v3/correlation/option?limit={MAX_OPTIONS}"),
        token,
    )
    .await
}

pub async fn create_option(
    data: &CorrelationOptionData,
    token: Option<&str>,
) -> Result<Created, ApiError> {
    post_json("/api/v3/correlation/option", data, token).await
}

pub async fn update_option(
    id: uuid::Uuid,
    data: &CorrelationOptionData,
    token: Option<&str>,
) -> Result<(), ApiError> {
    let url = format!("/api/v3/correlation/option/{id}");
    send(Request::put(&url), Some(json_body(data)?), token).await?;
    Ok(())
}

pub async fn delete_option(id: uuid::Uuid, token: Option<&str>) -> Result<(), ApiError> {
    let url = format!("/api/v3/correlation/option/{id}");
    send(Request::delete(&url), None, token).await?;
    Ok(())
}

/// Discover the instance. With a valid token, the response includes the backend's build.
pub async fn fetch_well_known(token: Option<&str>) -> Result<WellKnownInfo, ApiError> {
    fetch_json("/.well-known/trustify", token).await
}

pub async fn preview(
    body: &trustify_api::correlation::PreviewRequest,
    token: Option<&str>,
) -> Result<trustify_api::correlation::PreviewResult, ApiError> {
    post_json("/api/v3/correlation/preview", body, token).await
}
pub async fn provider_aliases(
    token: Option<&str>,
) -> Result<Vec<trustify_api::correlation::ProviderAlias>, ApiError> {
    fetch_json("/api/v3/correlation/provider-alias", token).await
}
pub async fn save_provider_alias(
    id: Option<uuid::Uuid>,
    data: &trustify_api::correlation::ProviderAliasData,
    token: Option<&str>,
) -> Result<(), ApiError> {
    match id {
        Some(id) => {
            send(
                Request::put(&format!("/api/v3/correlation/provider-alias/{id}")),
                Some(json_body(data)?),
                token,
            )
            .await?;
        }
        None => {
            let _: trustify_api::correlation::ProviderAlias =
                post_json("/api/v3/correlation/provider-alias", data, token).await?;
        }
    }
    Ok(())
}
pub async fn delete_provider_alias(id: uuid::Uuid, token: Option<&str>) -> Result<(), ApiError> {
    send(
        Request::delete(&format!("/api/v3/correlation/provider-alias/{id}")),
        None,
        token,
    )
    .await?;
    Ok(())
}

/// The URL of an importer, or of one of its sub-resources with `path` (e.g. `/force`).
fn importer_url(name: &str, path: &str) -> String {
    let name: String = js_sys::encode_uri_component(name).into();
    format!("/api/v3/importer/{name}{path}")
}

/// Fetch a page of importers, ordered by name, with the total.
pub async fn fetch_importers(
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<Importer>, ApiError> {
    fetch_json(
        &format!("/api/v4/importer?offset={offset}&limit={limit}&total=true"),
        token,
    )
    .await
}

/// Fetch an importer with its revision, to update it with.
pub async fn fetch_importer(
    name: &str,
    token: Option<&str>,
) -> Result<(Importer, Option<String>), ApiError> {
    let response = send(Request::get(&importer_url(name, "")), None, token).await?;
    let revision = response.headers().get("etag");
    let importer = response
        .json()
        .await
        .map_err(|e| ApiError::Deserialize(e.to_string()))?;
    Ok((importer, revision))
}

pub async fn fetch_importer_reports(
    name: &str,
    offset: usize,
    limit: usize,
    token: Option<&str>,
) -> Result<PaginatedResults<ImporterReport>, ApiError> {
    let url = importer_url(
        name,
        &format!("/report?offset={offset}&limit={limit}&total=true"),
    );
    fetch_json(&url, token).await
}

pub async fn create_importer(
    name: &str,
    configuration: &serde_json::Value,
    token: Option<&str>,
) -> Result<(), ApiError> {
    let req = Request::post(&importer_url(name, ""));
    send(req, Some(json_body(configuration)?), token).await?;
    Ok(())
}

/// Update the configuration of an importer, failing if it changed since reading `revision`.
pub async fn update_importer(
    name: &str,
    revision: Option<&str>,
    configuration: &serde_json::Value,
    token: Option<&str>,
) -> Result<(), ApiError> {
    let mut req = Request::put(&importer_url(name, ""));
    if let Some(revision) = revision {
        req = req.header("If-Match", revision);
    }
    send(req, Some(json_body(configuration)?), token).await?;
    Ok(())
}

pub async fn set_importer_enabled(
    name: &str,
    enabled: bool,
    token: Option<&str>,
) -> Result<(), ApiError> {
    let req = Request::put(&importer_url(name, "/enabled"));
    send(req, Some(json_body(&enabled)?), token).await?;
    Ok(())
}

/// Run an importer as soon as possible.
pub async fn force_importer(name: &str, token: Option<&str>) -> Result<(), ApiError> {
    send(Request::post(&importer_url(name, "/force")), None, token).await?;
    Ok(())
}

pub async fn delete_importer(name: &str, token: Option<&str>) -> Result<(), ApiError> {
    send(Request::delete(&importer_url(name, "")), None, token).await?;
    Ok(())
}
