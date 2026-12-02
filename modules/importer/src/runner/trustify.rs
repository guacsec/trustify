use crate::{
    model::{
        TrustifyImporter,
        auth::{AuthError, CredentialConfig},
        trustify::DocumentType,
    },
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
use std::{collections::HashSet, num::NonZeroU64, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::{error::Elapsed, timeout};
use trustify_auth::client::{Error as TokenError, OpenIdTokenProvider, TokenInjector};
use trustify_common::{db::chunk::chunked_with, model::PaginatedResults};
use trustify_entity::{advisory, labels::Labels, sbom, source_document};
use trustify_module_ingestor::{
    graph::Graph,
    service::{Cache, Error as IngestError, Format, IngestorService},
};
use url::Url;
use uuid::Uuid;

#[cfg(test)]
mod test;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Checkpoint {
    source: Url,
    document_type: DocumentType,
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
    #[error("ingestion cutoff is out of range")]
    Cutoff,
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
        let lower_bound = ingestion_filter(config, continuation)?;
        let mut source = Source::new(config, &self.credential_config).await?;
        let ingestor =
            IngestorService::new(Graph::new(), self.storage.clone(), self.analysis.clone());
        let mut cursor = None;

        loop {
            context.check_canceled(|| Error::Canceled).await?;
            let page = source.list(&lower_bound, cursor).await?;
            let Some(last) = page.last() else {
                break;
            };
            cursor = Some(last.id);
            self.ingest_page(
                context,
                &source,
                &ingestor,
                &config.common.labels,
                page,
                report,
            )
            .await?;
        }

        context.check_canceled(|| Error::Canceled).await?;
        let checkpoint = serde_json::to_value(Checkpoint {
            source: config.source.clone(),
            document_type: config.r#type,
            run_start,
        })?;
        Ok(json!({ "trustify": checkpoint }))
    }

    async fn ingest_page(
        &self,
        context: &impl RunContext,
        source: &Source<'_>,
        ingestor: &IngestorService,
        labels: &Labels,
        documents: Vec<Document>,
        report: &mut ReportBuilder,
    ) -> Result<(), Error> {
        let digests = documents
            .iter()
            .map(Document::digest)
            .collect::<Result<Vec<_>, _>>()?;
        let (relation, format) = match source.document_type {
            DocumentType::Sbom => (sbom::Relation::SourceDocument.def(), Format::SBOM),
            DocumentType::Advisory => (advisory::Relation::SourceDocument.def(), Format::Advisory),
        };
        let query = source_document::Entity::find()
            .join(JoinType::InnerJoin, relation.rev())
            .select_only()
            .column(source_document::Column::Sha256);
        let mut existing = HashSet::new();
        for batch in chunked_with(1, digests.iter().cloned()) {
            existing.extend(
                query
                    .clone()
                    .filter(source_document::Column::Sha256.is_in(batch))
                    .into_tuple::<String>()
                    .all(&self.db)
                    .await?,
            );
        }

        for (document, digest) in documents.into_iter().zip(digests) {
            context.check_canceled(|| Error::Canceled).await?;
            if existing.contains(&digest) {
                continue;
            }

            let data = source.download(&document, digest).await?;
            self.db
                .transaction(async |tx| {
                    ingestor
                        .ingest(&data, format, labels.clone(), None, Cache::Skip, tx)
                        .await
                })
                .await
                .map_err(|error| Error::Ingest {
                    id: document.id,
                    error: Box::new(error),
                })?;
            report.tick();
        }
        Ok(())
    }
}

fn ingestion_filter(config: &TrustifyImporter, continuation: &Value) -> Result<String, Error> {
    let previous = continuation
        .get("trustify")
        .map(Checkpoint::deserialize)
        .transpose()?;
    let Some(previous) = previous.filter(|previous| {
        previous.source == config.source && previous.document_type == config.r#type
    }) else {
        return Ok(String::new());
    };

    // The source assigns ingested before commit. Reread this window for late rows.
    let cutoff = previous
        .run_start
        .checked_sub(config.overlap())
        .ok_or(Error::Cutoff)?;
    Ok(format!("ingested>={}", cutoff.format(&Rfc3339)?))
}

impl Document {
    fn digest(&self) -> Result<String, Error> {
        self.sha256
            .strip_prefix("sha256:")
            .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .ok_or(Error::Digest(self.id))
    }
}

struct Source<'a> {
    url: &'a Url,
    document_type: DocumentType,
    page_size: NonZeroU64,
    version: &'static str,
    client: Client,
    provider: Option<OpenIdTokenProvider>,
}

impl<'a> Source<'a> {
    async fn new(
        config: &'a TrustifyImporter,
        credentials: &CredentialConfig,
    ) -> Result<Self, Error> {
        validate_url(&config.source, "source")?;
        let provider = if let Some(oidc) = &config.oidc {
            validate_url(&oidc.issuer_url, "OIDC issuer")?;
            Some(
                timeout(
                    REQUEST_TIMEOUT,
                    OpenIdTokenProvider::with_config(oidc.provider_config(credentials)?),
                )
                .await?
                .map_err(Error::Discovery)?,
            )
        } else {
            None
        };
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()?;
        Ok(Self {
            url: &config.source,
            document_type: config.r#type,
            page_size: config.page_size,
            version: "v3",
            client,
            provider,
        })
    }

    fn endpoint(&self) -> Result<Url, Error> {
        let resource = match self.document_type {
            DocumentType::Sbom => "sbom",
            DocumentType::Advisory => "advisory",
        };
        let mut url = self.url.clone();
        url.path_segments_mut()
            .map_err(|_| Error::Url("source"))?
            .pop_if_empty()
            .extend(["api", self.version, resource]);
        Ok(url)
    }

    async fn get(&self, url: Url) -> Result<Response, Error> {
        let mut request = self.client.get(url).header(ACCEPT_ENCODING, "identity");
        if let Some(provider) = &self.provider {
            request = timeout(REQUEST_TIMEOUT, request.inject_token(provider)).await??;
        }
        Ok(request.send().await?)
    }

    async fn list(
        &mut self,
        lower_bound: &str,
        cursor: Option<Uuid>,
    ) -> Result<Vec<Document>, Error> {
        let id_field = match self.document_type {
            DocumentType::Sbom => "sbom_id",
            DocumentType::Advisory => "id",
        };
        let mut query = lower_bound.to_string();
        if let Some(cursor) = cursor {
            if !query.is_empty() {
                query.push('&');
            }
            query.push_str(&format!("{id_field}>{cursor}"));
        }
        loop {
            let mut url = self.endpoint()?;
            url.query_pairs_mut()
                .append_pair("q", &query)
                .append_pair("sort", id_field)
                .append_pair("limit", &self.page_size.to_string());
            if self.document_type == DocumentType::Advisory {
                url.query_pairs_mut().append_pair("deprecated", "Consider");
            }
            let response = self.get(url).await?;
            if cursor.is_none()
                && self.version == "v3"
                && response.status() == StatusCode::NOT_FOUND
            {
                self.version = "v2";
                continue;
            }
            let page = success(response)?
                .json::<PaginatedResults<Document>>()
                .await?;
            let mut previous = cursor;
            for document in &page.items {
                if previous.is_some_and(|id| document.id <= id) {
                    return Err(Error::PageOrder(document.id));
                }
                previous = Some(document.id);
            }
            return Ok(page.items);
        }
    }

    async fn download(&self, document: &Document, digest: String) -> Result<Vec<u8>, Error> {
        let mut url = self.endpoint()?;
        url.path_segments_mut()
            .map_err(|_| Error::Url("source"))?
            .push(&document.id.urn().to_string())
            .push("download");
        let mut response = success(self.get(url.clone()).await?)?;
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if data.len() as u64 + chunk.len() as u64 > document.size {
                return Err(Error::Size(document.id, document.size));
            }
            data.extend_from_slice(&chunk);
        }
        verify_integrity(
            &data,
            &DiscoveredFile {
                url,
                sha256: Some(digest),
                size: Some(document.size),
            },
        )?;
        Ok(data)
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
