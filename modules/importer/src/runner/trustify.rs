use crate::{
    model::{TrustifyDocumentType, TrustifyImporter, auth::AuthError},
    runner::{
        ImportRunner,
        context::RunContext,
        http::{DiscoveredFile, error::Error as IntegrityError, verify_integrity},
        report::{Phase, ReportBuilder, ScannerError},
    },
    server::RunOutput,
};
use reqwest::{Client, Response, StatusCode, header::ACCEPT_ENCODING, redirect::Policy};
use sea_orm::{ColumnTrait, DbErr, EntityTrait, JoinType, QueryFilter, QuerySelect, RelationTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashSet, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::{error::Elapsed, timeout};
use trustify_auth::client::{
    Error as TokenError, OpenIdTokenProvider, OpenIdTokenProviderConfig, TokenInjector,
    TokenProvider,
};
use trustify_common::model::PaginatedResults;
use trustify_entity::{advisory, sbom, source_document};
use trustify_module_ingestor::{
    graph::Graph,
    service::{Cache, Error as IngestError, Format, IngestorService},
};
use url::Url;
use uuid::Uuid;

#[cfg(test)]
mod test;

const PAGE_SIZE: usize = 100;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Checkpoint {
    source: Url,
    document_type: TrustifyDocumentType,
    #[serde(with = "time::serde::rfc3339")]
    run_start: OffsetDateTime,
}

#[derive(Deserialize)]
struct Document {
    #[serde(alias = "uuid")]
    id: Uuid,
    sha256: String,
    size: u64,
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{0} must be an HTTP(S) URL without user info, query or fragment")]
    Url(&'static str),
    #[error("overlap is zero or out of range")]
    Overlap,
    #[error("invalid Trustify importer checkpoint")]
    Checkpoint(#[from] serde_json::Error),
    #[error("failed to format the ingestion cutoff")]
    Timestamp(#[from] time::error::Format),
    #[error("failed to resolve OIDC client secret")]
    Credential(#[from] AuthError),
    #[error("failed to discover OIDC issuer")]
    Discovery(#[source] anyhow::Error),
    #[error("OIDC request timed out")]
    Timeout(#[from] Elapsed),
    #[error("failed to obtain OIDC access token")]
    Token(#[from] TokenError),
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    #[error("unexpected HTTP status {status} for {url}")]
    Status { status: StatusCode, url: Box<Url> },
    #[error("source returned an out-of-order document UUID {0}")]
    PageOrder(Uuid),
    #[error("source returned an invalid SHA-256 digest for document {0}")]
    Digest(Uuid),
    #[error("document {0} exceeds its advertised size of {1} bytes")]
    Size(Uuid, u64),
    #[error(transparent)]
    Integrity(#[from] IntegrityError),
    #[error("failed to look up destination documents: {0}")]
    Database(#[from] DbErr),
    #[error("failed to ingest document {id}: {error}")]
    Ingest {
        id: Uuid,
        #[source]
        error: Box<IngestError>,
    },
    #[error("Trustify import canceled")]
    Canceled,
}

impl ImportRunner {
    pub(super) async fn run_once_trustify(
        &self,
        context: impl RunContext,
        config: TrustifyImporter,
        continuation: Value,
    ) -> Result<RunOutput, ScannerError> {
        let run_start = OffsetDateTime::now_utc();
        let mut report = ReportBuilder::new();
        match self
            .import_trustify(&context, &config, &continuation, run_start, &mut report)
            .await
        {
            Ok(checkpoint) => Ok(RunOutput {
                report: report.build(),
                continuation: Some(checkpoint),
            }),
            Err(error) => {
                let phase = match error {
                    Error::Integrity(_) | Error::Digest(_) | Error::Size(_, _) => Phase::Validation,
                    Error::Ingest { .. } | Error::Database(_) => Phase::Upload,
                    _ => Phase::Retrieval,
                };
                report.add_error(phase, context.name(), error.to_string());
                Err(ScannerError::Normal {
                    err: error.into(),
                    output: Box::new(RunOutput {
                        report: report.build(),
                        continuation: (!continuation.is_null()).then_some(continuation),
                    }),
                })
            }
        }
    }

    async fn import_trustify(
        &self,
        context: &impl RunContext,
        config: &TrustifyImporter,
        continuation: &Value,
        run_start: OffsetDateTime,
        report: &mut ReportBuilder,
    ) -> Result<Value, Error> {
        context.check_canceled(|| Error::Canceled).await?;
        validate_url(&config.source, "source")?;
        let previous: Option<Checkpoint> = continuation
            .get("trustify")
            .map(Checkpoint::deserialize)
            .transpose()?;
        let overlap = time::Duration::try_from(config.overlap).map_err(|_| Error::Overlap)?;
        if overlap.is_zero() {
            return Err(Error::Overlap);
        }
        let lower_bound = match previous.filter(|previous| {
            previous.source == config.source && previous.document_type == config.r#type
        }) {
            Some(previous) => {
                // The source assigns ingested before commit. Reread this window for late rows.
                let cutoff = previous
                    .run_start
                    .checked_sub(overlap)
                    .ok_or(Error::Overlap)?;
                format!("ingested>={}", cutoff.format(&Rfc3339)?)
            }
            None => String::new(),
        };

        let provider = match &config.oidc {
            Some(oidc) => {
                validate_url(&oidc.issuer_url, "OIDC issuer")?;
                let client_secret = oidc.client_secret.resolve(&self.credential_config, ())?;
                Some(
                    timeout(
                        REQUEST_TIMEOUT,
                        OpenIdTokenProvider::with_config(OpenIdTokenProviderConfig {
                            client_id: oidc.client_id.clone(),
                            client_secret: client_secret.trim_end().to_string(),
                            issuer_url: oidc.issuer_url.to_string(),
                            refresh_before: Duration::from_secs(30).into(),
                            tls_insecure: false,
                            scope: None,
                        }),
                    )
                    .await?
                    .map_err(Error::Discovery)?,
                )
            }
            None => None,
        };
        let token_provider: &dyn TokenProvider = match &provider {
            Some(provider) => provider,
            None => &(),
        };
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()?;
        let (resource, id_field, format) = match config.r#type {
            TrustifyDocumentType::Sbom => ("sbom", "sbom_id", Format::SBOM),
            TrustifyDocumentType::Advisory => ("advisory", "id", Format::Advisory),
        };
        let ingestor =
            IngestorService::new(Graph::new(), self.storage.clone(), self.analysis.clone());
        let mut version = "v3";
        let mut cursor: Option<Uuid> = None;
        loop {
            context.check_canceled(|| Error::Canceled).await?;
            let mut list_url = endpoint(&config.source, version, resource)?;
            let mut query = lower_bound.clone();
            if let Some(cursor) = cursor {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&format!("{id_field}>{cursor}"));
            }
            list_url
                .query_pairs_mut()
                .append_pair("q", &query)
                .append_pair("sort", id_field)
                .append_pair("limit", &PAGE_SIZE.to_string());
            if config.r#type == TrustifyDocumentType::Advisory {
                list_url
                    .query_pairs_mut()
                    .append_pair("deprecated", "Consider");
            }
            let response = get(&client, token_provider, list_url).await?;
            if cursor.is_none() && version == "v3" && response.status() == StatusCode::NOT_FOUND {
                version = "v2";
                continue;
            }
            let page: PaginatedResults<Document> = success(response)?.json().await?;
            if page.items.is_empty() {
                break;
            }
            let mut digests = Vec::with_capacity(page.items.len());
            for entry in &page.items {
                if cursor.is_some_and(|cursor| entry.id <= cursor) {
                    return Err(Error::PageOrder(entry.id));
                }
                cursor = Some(entry.id);
                let digest = entry
                    .sha256
                    .strip_prefix("sha256:")
                    .filter(|value| {
                        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                    .ok_or(Error::Digest(entry.id))?;
                digests.push(digest.to_ascii_lowercase());
            }
            let relation = match config.r#type {
                TrustifyDocumentType::Sbom => sbom::Relation::SourceDocument.def(),
                TrustifyDocumentType::Advisory => advisory::Relation::SourceDocument.def(),
            };
            let existing: HashSet<_> = source_document::Entity::find()
                .join(JoinType::InnerJoin, relation.rev())
                .select_only()
                .column(source_document::Column::Sha256)
                .filter(source_document::Column::Sha256.is_in(digests.iter().cloned()))
                .into_tuple::<String>()
                .all(&self.db)
                .await?
                .into_iter()
                .collect();
            for (entry, digest) in page.items.into_iter().zip(digests) {
                context.check_canceled(|| Error::Canceled).await?;
                if existing.contains(&digest) {
                    continue;
                }
                let mut url = endpoint(&config.source, version, resource)?;
                url.path_segments_mut()
                    .map_err(|_| Error::Url("source"))?
                    .push(&entry.id.urn().to_string())
                    .push("download");
                let data = download(&client, token_provider, url, &entry, digest).await?;
                self.db
                    .transaction(async |tx| {
                        ingestor
                            .ingest(
                                &data,
                                format,
                                config.common.labels.clone(),
                                None,
                                Cache::Skip,
                                tx,
                            )
                            .await
                    })
                    .await
                    .map_err(|error| Error::Ingest {
                        id: entry.id,
                        error: Box::new(error),
                    })?;
                report.tick();
            }
        }
        context.check_canceled(|| Error::Canceled).await?;
        let checkpoint = serde_json::to_value(Checkpoint {
            source: config.source.clone(),
            document_type: config.r#type,
            run_start,
        })?;
        Ok(json!({ "trustify": checkpoint }))
    }
}

fn validate_url(url: &Url, field: &'static str) -> Result<(), Error> {
    if matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
    {
        Ok(())
    } else {
        Err(Error::Url(field))
    }
}

fn endpoint(source: &Url, version: &str, resource: &str) -> Result<Url, Error> {
    let mut url = source.clone();
    url.path_segments_mut()
        .map_err(|_| Error::Url("source"))?
        .pop_if_empty()
        .extend(["api", version, resource]);
    Ok(url)
}

async fn get(client: &Client, provider: &dyn TokenProvider, url: Url) -> Result<Response, Error> {
    let request = client.get(url).header(ACCEPT_ENCODING, "identity");
    let request = timeout(REQUEST_TIMEOUT, request.inject_token(provider)).await??;
    Ok(request.send().await?)
}

fn success(response: Response) -> Result<Response, Error> {
    let status = response.status();
    if status.is_success() {
        Ok(response)
    } else {
        Err(Error::Status {
            status,
            url: Box::new(response.url().clone()),
        })
    }
}

async fn download(
    client: &Client,
    provider: &dyn TokenProvider,
    url: Url,
    entry: &Document,
    digest: String,
) -> Result<Vec<u8>, Error> {
    let mut response = success(get(client, provider, url.clone()).await?)?;
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if data.len() as u64 + chunk.len() as u64 > entry.size {
            return Err(Error::Size(entry.id, entry.size));
        }
        data.extend_from_slice(&chunk);
    }
    verify_integrity(
        &data,
        &DiscoveredFile {
            url,
            sha256: Some(digest),
            size: Some(entry.size),
        },
    )?;
    Ok(data)
}
