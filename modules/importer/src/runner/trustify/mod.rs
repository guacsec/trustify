//! Imports original SBOMs and advisories from another Trustify instance.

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
use reqwest::{Client, ClientBuilder, Response, StatusCode, header::ACCEPT_ENCODING};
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
#[cfg(test)]
mod tls_test;

/// Watermark for the last completed run against this source and document type.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Checkpoint {
    source: Url,
    document_type: DocumentType,
    #[serde(with = "time::serde::rfc3339")]
    run_start: OffsetDateTime,
}

/// Listing metadata needed to locate and verify the original document.
#[derive(Deserialize)]
struct Document {
    #[serde(alias = "uuid")]
    id: Uuid,
    sha256: String,
    size: u64,
}

/// A failure that stops the run and retains its previous checkpoint.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(
        "{0} must be an HTTPS URL without user info, query or fragment (HTTP is allowed for an OIDC issuer with allowHttp enabled)"
    )]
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
    #[error(
        "{0} Trustify document(s) failed. The next run will retry from the previous checkpoint."
    )]
    DocumentsFailed(usize),
    #[error("Trustify import canceled")]
    Canceled,
}

impl ImportRunner {
    /// Run one import and attach its report to either outcome.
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
                let phase = match &error {
                    Error::Ingest { id, .. } => Some((Phase::Upload, id.to_string())),
                    Error::DocumentsFailed(_) => None, // Each failure is already in the report.
                    Error::Database(_) => Some((Phase::Upload, context.name().into())),
                    _ => Some((Phase::Retrieval, context.name().into())),
                };
                if let Some((phase, subject)) = phase {
                    report.add_error(phase, subject, error.to_string());
                }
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

    /// Scan all pages and return a new checkpoint after ingestion succeeds.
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
        let labels = Labels::new()
            .add("source", config.source.as_str())
            .add("importer", context.name())
            .extend(config.common.labels.0.clone());
        let mut cursor = None;
        let mut failed = 0;

        loop {
            context.check_canceled(|| Error::Canceled).await?;
            let page = source.list(&lower_bound, cursor).await?;
            let Some(last) = page.last() else {
                break;
            };
            cursor = Some(last.id);
            failed += self
                .ingest_page(context, &source, &ingestor, &labels, page, report)
                .await?;
        }

        context.check_canceled(|| Error::Canceled).await?;
        if failed > 0 {
            return Err(Error::DocumentsFailed(failed));
        }
        let checkpoint = serde_json::to_value(Checkpoint {
            source: config.source.clone(),
            document_type: config.r#type,
            run_start,
        })?;
        Ok(json!({ "trustify": checkpoint }))
    }

    /// Download and ingest documents whose digests are absent from the destination.
    async fn ingest_page(
        &self,
        context: &impl RunContext,
        source: &Source<'_>,
        ingestor: &IngestorService,
        labels: &Labels,
        documents: Vec<Document>,
        report: &mut ReportBuilder,
    ) -> Result<usize, Error> {
        let mut failed = 0;
        let mut candidates = Vec::with_capacity(documents.len());
        for document in documents {
            match document.digest() {
                Ok(digest) => candidates.push((document, digest)),
                Err(error) => {
                    report.add_error(
                        Phase::Validation,
                        document.id.to_string(),
                        error.to_string(),
                    );
                    failed += 1;
                }
            }
        }
        let (relation, format) = match source.document_type {
            DocumentType::Sbom => (sbom::Relation::SourceDocument.def(), Format::SBOM),
            DocumentType::Advisory => (advisory::Relation::SourceDocument.def(), Format::Advisory),
        };
        let query = source_document::Entity::find()
            .join(JoinType::InnerJoin, relation.rev())
            .select_only()
            .column(source_document::Column::Sha256);
        let mut existing = HashSet::new();
        for batch in chunked_with(1, candidates.iter().map(|(_, digest)| digest.clone())) {
            existing.extend(
                query
                    .clone()
                    .filter(source_document::Column::Sha256.is_in(batch))
                    .into_tuple::<String>()
                    .all(&self.db)
                    .await?,
            );
        }

        for (document, digest) in candidates {
            context.check_canceled(|| Error::Canceled).await?;
            if existing.contains(&digest) {
                continue;
            }

            let data = match source.download(&document, digest).await {
                Ok(data) => data,
                Err(error @ (Error::Integrity(_) | Error::Size(_, _))) => {
                    report.add_error(
                        Phase::Validation,
                        document.id.to_string(),
                        error.to_string(),
                    );
                    failed += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let result = self
                .db
                .transaction(async |tx| {
                    ingestor
                        .ingest(&data, format, labels.clone(), None, Cache::Skip, tx)
                        .await
                })
                .await;
            match result {
                Ok(_) => report.tick(),
                Err(
                    error @ (IngestError::Utf8(_)
                    | IngestError::Json(_)
                    | IngestError::JsonPath(_)
                    | IngestError::Xml(_)
                    | IngestError::Yaml(_)
                    | IngestError::InvalidContent(_)
                    | IngestError::UnsupportedFormat(_)
                    | IngestError::ValidationRejected(_)),
                ) => {
                    report.add_error(Phase::Upload, document.id.to_string(), error.to_string());
                    failed += 1;
                }
                Err(error) => {
                    return Err(Error::Ingest {
                        id: document.id,
                        error: Box::new(error),
                    });
                }
            }
        }
        Ok(failed)
    }
}

/// Restrict the source listing to the overlap when the checkpoint matches this job.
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
    /// Normalize the API digest for comparison with the destination's bare SHA-256 values.
    fn digest(&self) -> Result<String, Error> {
        self.sha256
            .strip_prefix("sha256:")
            .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .ok_or(Error::Digest(self.id))
    }
}

/// HTTP client and API version selected for the source during a run.
struct Source<'a> {
    url: &'a Url,
    document_type: DocumentType,
    page_size: NonZeroU64,
    timeout: Duration,
    version: &'static str,
    client: Client,
    provider: Option<OpenIdTokenProvider>,
}

impl<'a> Source<'a> {
    /// Prepare a client and discover the OIDC issuer if the job uses authentication.
    async fn new(
        config: &'a TrustifyImporter,
        credentials: &CredentialConfig,
    ) -> Result<Self, Error> {
        validate_url(&config.source, "source", false)?;
        let request_timeout = config.timeout();
        let provider = if let Some(oidc) = &config.oidc {
            validate_url(&oidc.issuer_url, "OIDC issuer", oidc.allow_http)?;
            Some(
                timeout(
                    request_timeout,
                    OpenIdTokenProvider::with_config_and_client_builder(
                        oidc.provider_config(credentials)?,
                        http_client(),
                    ),
                )
                .await?
                .map_err(Error::Discovery)?,
            )
        } else {
            None
        };
        let client = http_client()
            .https_only(true)
            .connect_timeout(request_timeout.min(Duration::from_secs(10)))
            .read_timeout(request_timeout)
            .build()?;
        Ok(Self {
            url: &config.source,
            document_type: config.r#type,
            page_size: config.page_size,
            timeout: request_timeout,
            version: "v3",
            client,
            provider,
        })
    }

    /// Build the versioned resource URL, preserving the source deployment prefix.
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

    /// Send a request using an access token when OIDC is configured and report HTTP errors.
    async fn get(&self, url: Url) -> Result<Response, Error> {
        let mut request = self.client.get(url).header(ACCEPT_ENCODING, "identity");
        if let Some(provider) = &self.provider {
            request = timeout(self.timeout, request.inject_token(provider)).await??;
        }
        Ok(request.send().await?.error_for_status()?)
    }

    /// Fetch a page after the cursor, falling back to v2 when the v3 listing returns 404.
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
            let response = match self.get(url).await {
                Err(Error::Http(error))
                    if cursor.is_none()
                        && self.version == "v3"
                        && error.status() == Some(StatusCode::NOT_FOUND) =>
                {
                    self.version = "v2";
                    continue;
                }
                response => response?,
            };
            let page = response.json::<PaginatedResults<Document>>().await?;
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

    /// Download the original bytes and verify them against the listing metadata.
    async fn download(&self, document: &Document, digest: String) -> Result<Vec<u8>, Error> {
        let mut url = self.endpoint()?;
        url.path_segments_mut()
            .map_err(|_| Error::Url("source"))?
            .push(&document.id.urn().to_string())
            .push("download");
        let mut response = self.get(url.clone()).await?;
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

/// Create a client builder that trusts the mock server certificate in tests.
fn http_client() -> ClientBuilder {
    let client = Client::builder();
    #[cfg(test)]
    let client = tls_test::trust_test_certificate(client);
    client
}

/// Accept HTTPS base URLs, or HTTP when enabled, without embedded credentials, queries or fragments.
fn validate_url(url: &Url, field: &'static str, allow_http: bool) -> Result<(), Error> {
    if (url.scheme() == "https" || (allow_http && url.scheme() == "http"))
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
