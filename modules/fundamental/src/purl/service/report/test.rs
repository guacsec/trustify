use super::{
    FixingApplicability, MAX_FIXING_MATCHES, MAX_REQUEST_BYTES, ProviderIdentity, ReportContext,
    ReportError, context,
    source::{FixingCandidate, FixingSource, RecoveryLimits, load_fixes},
};
use crate::purl::{
    model::VexStatus,
    service::{PurlService, ReportFixingTarget, StatusInfo, VersionGroup},
};
use bytes::Bytes;
use futures_util::{
    Stream, StreamExt, TryStreamExt,
    stream::{self, BoxStream},
};
use rstest::rstest;
use sea_orm::{EntityTrait, TryIntoModel};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};
use test_context::test_context;
use tokio::{io::AsyncRead, time::Instant};
use tracing::{Instrument, Subscriber, instrument::WithSubscriber, span};
use tracing_subscriber::{
    Layer,
    layer::{Context, SubscriberExt},
    registry::LookupSpan,
};
use trustify_common::{cpe::Cpe, db::pagination_cache::PaginationCache, purl::Purl};
use trustify_entity::{
    advisory, cpe, sbom, source_document, version_range, version_scheme::VersionScheme,
};
use trustify_module_ingestor::graph::advisory::version::{Version, VersionInfo, VersionSpec};
use trustify_module_storage::service::{
    Compression, StorageBackend, StorageKey, StorageResult, StoreError,
};
use trustify_test_context::TrustifyContext;
use uuid::Uuid;

/// Builds a source with stable metadata and one arbitrary ingested component tree.
fn cdx(component: Value) -> Value {
    json!({"bomFormat":"CycloneDX","specVersion":"1.4","version":1,
        "serialNumber":"urn:uuid:00000000-0000-0000-0000-744620000001",
        "metadata":{"component":{"type":"application","name":"recovery-test","version":"1.0","bom-ref":"root"}},
        "components":[component]})
}

/// A component supplier is independent of the namespace/name encoded in its PURL.
fn library() -> Value {
    json!({"type":"library","name":"lib","version":"1.0.0","bom-ref":"lib",
        "purl":"pkg:maven/com.example/lib@1.0.0","supplier":{"name":"Red Hat"}})
}

/// Execute recovery through the same module interface used by the report, without ingestion writes.
async fn recover(ctx: &TrustifyContext, document: Value) -> anyhow::Result<(Uuid, ReportContext)> {
    let id = Uuid::parse_str(&ctx.ingest_json(document).await?.id)?;
    let before = sbom::Entity::find_by_id(id).one(&ctx.db).await?.unwrap();
    let source_before = source_document::Entity::find_by_id(before.source_document_id)
        .one(&ctx.db)
        .await?
        .unwrap();
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let result =
        ReportContext::load(&rows, &HashMap::new(), &ctx.storage.clone().into(), &ctx.db).await?;
    assert_eq!(
        sbom::Entity::find_by_id(id).one(&ctx.db).await?.unwrap(),
        before
    );
    assert_eq!(
        source_document::Entity::find_by_id(before.source_document_id)
            .one(&ctx.db)
            .await?
            .unwrap(),
        source_before
    );
    Ok((id, result))
}

/// Captures real recovery spans without replacing the database or object-storage operations.
#[derive(Clone, Default)]
struct RecoverySpans(Arc<Mutex<Vec<RecoverySpan>>>);

struct RecoverySpan {
    target: &'static str,
    name: &'static str,
    parent: Option<&'static str>,
    fields: Vec<&'static str>,
}

impl<S> Layer<S> for RecoverySpans
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, context: Context<'_, S>) {
        let metadata = attrs.metadata();
        if metadata
            .target()
            .starts_with("trustify_module_fundamental::purl::service::report")
        {
            let current = context.span(id).unwrap();
            self.0.lock().unwrap().push(RecoverySpan {
                target: metadata.target(),
                name: metadata.name(),
                parent: current.parent().map(|parent| parent.metadata().name()),
                fields: metadata.fields().iter().map(|field| field.name()).collect(),
            });
        }
    }
}

/// Recovery I/O remains attributable to its request without recording source or storage arguments.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_io_is_traced_without_arguments(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given a real stored SBOM and a subscriber scoped to one recovery request.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let spans = RecoverySpans::default();
    let subscriber = tracing_subscriber::registry().with(spans.clone());

    // When the same recovery interface used by report generation reads its inputs.
    let result = async {
        ReportContext::load(&rows, &HashMap::new(), &ctx.storage.clone().into(), &ctx.db)
            .instrument(tracing::info_span!("report_request"))
            .await
    }
    .with_subscriber(subscriber)
    .await?;

    // Then the provider and nested I/O spans are preserved, without document payloads or arguments.
    assert_eq!(
        result.key(id, "lib").provider.as_deref(),
        Some("https://www.redhat.com")
    );
    let spans = spans.0.lock().unwrap();
    for (target, name, parent) in [
        (
            "trustify_module_fundamental::purl::service::report",
            "load",
            "report_request",
        ),
        (
            "trustify_module_fundamental::purl::service::report",
            "load_sources",
            "load",
        ),
        (
            "trustify_module_fundamental::purl::service::report::source",
            "load_parsed",
            "load_sources",
        ),
        (
            "trustify_module_fundamental::purl::service::report::context",
            "load",
            "load",
        ),
    ] {
        let matching = spans
            .iter()
            .filter(|span| span.target == target && span.name == name)
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            1,
            "missing or duplicate I/O span {target}::{name}"
        );
        assert_eq!(matching[0].parent, Some(parent));
        assert!(
            matching[0].fields.is_empty(),
            "I/O arguments must not be captured"
        );
    }
    Ok(())
}

/// A stable ref or a unique anonymous identity both recover an existing component's provider.
#[test_context(TrustifyContext)]
#[rstest]
#[case::explicit(Some("lib"))]
#[case::explicit_uuid(Some("00000000-0000-0000-0000-744620000010"))]
#[case::anonymous(None)]
#[test_log::test(actix_web::test)]
async fn recover_existing_cdx_component(
    ctx: &TrustifyContext,
    #[case] reference: Option<&str>,
) -> anyhow::Result<()> {
    // Given a source ingested with either a source ref or a generated historical node ID.
    let mut component = library();
    component["bom-ref"] = json!(reference);
    let (id, result) = recover(ctx, cdx(component)).await?;
    // When inspecting the original node's recovered canonical provider.
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    // Then no manual re-ingestion or source-order assumption was necessary.
    assert_eq!(rows.len(), 1);
    assert_eq!(
        result.key(id, &rows[0].node_id).provider.as_deref(),
        Some("https://www.redhat.com")
    );
    Ok(())
}

/// Nested and pedigree components follow the same traversal paths as release ingestion.
#[test_context(TrustifyContext)]
#[rstest]
#[case::nested(json!({"type":"library","name":"outer","components":[library()]}))]
#[case::ancestor(json!({"type":"library","name":"outer","pedigree":{"ancestors":[library()]}}))]
#[case::variant(json!({"type":"library","name":"outer","pedigree":{"variants":[library()]}}))]
#[test_log::test(actix_web::test)]
async fn recover_cdx_traversal(
    ctx: &TrustifyContext,
    #[case] component: Value,
) -> anyhow::Result<()> {
    // Given the same reportable package in each supported component location.
    let (id, result) = recover(ctx, cdx(component)).await?;
    // When looking up its exact source ref.
    let key = result.key(id, "lib");
    // Then its supplier is recovered rather than inherited from the unrelated outer component.
    assert_eq!(key.provider.as_deref(), Some("https://www.redhat.com"));
    Ok(())
}

/// Confirmed absence permits product inheritance; explicit empty or unresolved suppliers do not.
#[test_context(TrustifyContext)]
#[rstest]
#[case::absent(json!(null),Some("https://www.redhat.com"))]
#[case::empty(json!({}),None)]
#[case::unknown(json!({"name":"Unknown"}),None)]
#[case::url(json!({"url":["https://vendor.example/"]}),Some("https://vendor.example"))]
#[test_log::test(actix_web::test)]
async fn recover_supplier_presence(
    ctx: &TrustifyContext,
    #[case] supplier: Value,
    #[case] expected: Option<&str>,
) -> anyhow::Result<()> {
    // Given a describing component with a known supplier and an independently attributed library.
    let mut component = library();
    component["supplier"] = supplier;
    let mut doc = cdx(component);
    doc["metadata"]["component"]["supplier"] = json!({"name":"Red Hat"});
    let (id, result) = recover(ctx, doc).await?;
    // When deriving the library's provider with canonical component-first precedence.
    let provider = result.key(id, "lib").provider;
    // Then absent and explicitly unresolved identities have different behavior.
    assert_eq!(provider.as_deref(), expected);
    Ok(())
}

/// Unique explicit refs keep duplicate PURLs' different providers independent.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recover_duplicate_purls(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given two source refs sharing a PURL but naming different providers.
    let mut doc = cdx(library());
    let mut second = library();
    second["bom-ref"] = json!("second");
    second["supplier"] = json!({"name":"SUSE"});
    doc["components"].as_array_mut().unwrap().push(second);
    let (id, result) = recover(ctx, doc).await?;
    // When resolving providers by node, not by a PURL-only index.
    let providers = [
        result.key(id, "lib").provider,
        result.key(id, "second").provider,
    ];
    // Then both shipped canonical aliases are retained independently.
    assert_eq!(
        providers,
        [
            Some("https://www.redhat.com".into()),
            Some("https://www.suse.com".into())
        ]
    );
    Ok(())
}

/// A describing file's ignored supplier must not become the product provider of other packages.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recover_nonpackage_describing_supplier(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given a library with no supplier and a describing file carrying an unpersisted supplier.
    let mut component = library();
    component["supplier"] = Value::Null;
    let mut doc = cdx(component);
    doc["metadata"]["component"]["type"] = json!("file");
    doc["metadata"]["component"]["supplier"] = json!({"name":"Red Hat"});
    // When recovering the same package-supplier evidence used by main's ProviderSnapshot.
    let (id, result) = recover(ctx, doc).await?;
    // Then the file's source field cannot invent a provider for the library.
    assert_eq!(result.key(id, "lib").provider, None);
    Ok(())
}

/// Local CPE identity can disambiguate otherwise identical anonymous historical components.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recover_anonymous_cpe_identity(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given anonymous components with the same names/PURLs, but distinct retained CPEs and suppliers.
    let mut first = library();
    first["bom-ref"] = Value::Null;
    first["cpe"] = json!("cpe:/a:example:product:1.0");
    let mut second = first.clone();
    second["cpe"] = json!("cpe:/a:example:product:2.0");
    second["supplier"] = json!({"name":"SUSE"});
    let mut doc = cdx(first);
    doc["components"].as_array_mut().unwrap().push(second);
    let (id, result) = recover(ctx, doc).await?;
    // When each random node ID is matched using its own retained references.
    let providers = result
        .suppliers
        .iter()
        .filter(|((sbom, _), _)| *sbom == id)
        .map(|(_, identity)| identity.as_ref().unwrap().resolve().provider.unwrap())
        .collect::<BTreeSet<_>>();
    // Then recovery succeeds without an unsafe array-order heuristic.
    assert_eq!(
        providers,
        BTreeSet::from([
            "https://www.redhat.com".into(),
            "https://www.suse.com".into()
        ])
    );
    Ok(())
}

/// SPDXIDs retain exact component attribution; NONE and NOASSERTION are confirmed supplier absence.
#[test_context(TrustifyContext)]
#[rstest]
#[case::named("Organization: Red Hat", Some("https://www.redhat.com"))]
#[case::none("NONE", None)]
#[case::noassertion("NOASSERTION", None)]
#[test_log::test(actix_web::test)]
async fn recover_spdx_supplier(
    ctx: &TrustifyContext,
    #[case] supplier: &str,
    #[case] expected: Option<&str>,
) -> anyhow::Result<()> {
    // Given an existing SPDX package with a stable ID, including its sentinel supplier values.
    let doc = json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
        "name":"recovery-spdx","documentNamespace":"https://example.org/spdx/recovery",
        "creationInfo":{"creators":["Tool: test"],"created":"2024-01-15T00:00:00Z"},
        "packages":[{"SPDXID":"SPDXRef-lib","name":"lib","versionInfo":"1.0.0","downloadLocation":"NOASSERTION",
            "filesAnalyzed":false,"licenseConcluded":"NOASSERTION","licenseDeclared":"NOASSERTION","copyrightText":"NOASSERTION","supplier":supplier,
            "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:maven/com.example/lib@1.0.0"}]}]});
    let (id, result) = recover(ctx, doc).await?;
    // When the report reuses the original SPDXID rather than guessing from a package version.
    let provider = result.key(id, "SPDXRef-lib").provider;
    // Then sentinel values are not treated as explicitly unresolved organizations.
    assert_eq!(provider.as_deref(), expected);
    Ok(())
}

/// Scripted storage faults are external-input adapters, not assertions about a mock's call count.
enum InputStorage {
    Interrupted,
    Pending,
    Bytes(Vec<u8>),
}

impl StorageBackend for InputStorage {
    type Error = io::Error;
    async fn store<S>(&self, _stream: S) -> Result<StorageResult, StoreError<Self::Error>>
    where
        S: AsyncRead + Unpin + Send,
    {
        Err(StoreError::Backend(io::Error::other(
            "read-only test input",
        )))
    }
    async fn retrieve(
        &self,
        _key: StorageKey,
    ) -> Result<Option<impl Stream<Item = Result<Bytes, Self::Error>> + Send + use<>>, Self::Error>
    {
        let stream: BoxStream<'static, Result<Bytes, io::Error>> = match self {
            Self::Interrupted => stream::iter([
                Ok(Bytes::from_static(b"{")),
                Err(io::Error::other("interrupted source")),
            ])
            .boxed(),
            Self::Pending => stream::pending().boxed(),
            Self::Bytes(bytes) => stream::iter([Ok(Bytes::copy_from_slice(bytes))]).boxed(),
        };
        Ok(Some(stream))
    }
    async fn delete(&self, _key: StorageKey) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[rstest]
#[case::identity(&[])]
#[case::zstd(&[Compression::Zstd])]
#[test_log::test(tokio::test)]
async fn input_storage_retrieve_encoded(#[case] accepted: &[Compression]) -> anyhow::Result<()> {
    let storage = InputStorage::Bytes(b"scripted input".to_vec());
    let content = storage
        .retrieve_encoded(StorageKey::from_sha256(&"0".repeat(64)), accepted)
        .await?
        .unwrap();
    assert_eq!(content.compression, Compression::None);
    let chunks = content.stream.try_collect::<Vec<_>>().await?;
    assert_eq!(chunks.concat(), b"scripted input");
    Ok(())
}

/// Native source metadata and exact selected-row identity for exercising bounded OSV recovery.
struct FixingFixture {
    advisory_id: Uuid,
    metadata: source_document::Model,
    document: Vec<u8>,
    statuses: HashMap<Uuid, Vec<StatusInfo>>,
}

impl FixingFixture {
    /// Rebuild a request from the actual native fixed row, not a fabricated source identifier.
    fn candidates(&self) -> Vec<FixingCandidate> {
        self.statuses
            .values()
            .flatten()
            .filter(|info| info.status() == VexStatus::Fixed)
            .map(|info| FixingCandidate {
                source_id: info.source_id,
                status_id: info.status_id,
                vuln_id: info.vuln_id.clone(),
                base_id: Purl::from_str("pkg:maven/com.example/lib")
                    .unwrap()
                    .package_uuid(),
                version: "1.0.0.rhlw-00002".into(),
                scheme: info.range.version_scheme_id,
            })
            .collect()
    }

    /// Supply the same target identity and installed version consumed by the real report path.
    fn target(&self) -> ReportFixingTarget {
        let purl = Purl::from_str("pkg:maven/com.example/lib@1.0.0.rhlw-00002").unwrap();
        ReportFixingTarget {
            upstream_purl: "pkg:maven/com.example/lib@1.0.0".into(),
            target_purl: purl.clone(),
            recommended_purl: purl.to_string(),
            base_purl_id: purl.package_uuid(),
            winner_vp_id: *self.statuses.keys().next().unwrap(),
            winner_version: "1.0.0.rhlw-00002".into(),
            upstream_version: "1.0.0".into(),
            unpublished_lightwell_build: false,
        }
    }
}

/// Ingest through the actual release pipeline so source UUID and scheme assertions are discriminating.
async fn fixing_fixture(ctx: &TrustifyContext) -> anyhow::Result<FixingFixture> {
    fixing_fixture_for_ecosystem(ctx, "Maven", "1.0.0", &["1.0.0"]).await
}

/// Exercise the native known-scheme and explicit-version fallback paths with identical fixtures.
async fn fixing_fixture_for_ecosystem(
    ctx: &TrustifyContext,
    ecosystem: &str,
    introduced: &str,
    versions: &[&str],
) -> anyhow::Result<FixingFixture> {
    let doc = json!({"schema_version": "1.7.0", "id": "GHSA-fixing-recovery", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2099-80680"], "affected": [{"package": {"ecosystem": ecosystem, "name": "com.example:lib", "purl": "pkg:maven/com.example/lib"}, "versions": versions, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": "1.0.0.rhlw-00002"}]}]}]});
    let id = Uuid::parse_str(&ctx.ingest_json(doc.clone()).await?.id)?;
    let advisory = advisory::Entity::find_by_id(id)
        .one(&ctx.db)
        .await?
        .unwrap();
    let metadata = source_document::Entity::find_by_id(advisory.source_document_id)
        .one(&ctx.db)
        .await?
        .unwrap();
    let purl = Purl::from_str("pkg:maven/com.example/lib@1.0.0.rhlw-00002")?;
    let statuses = PurlService::fetch_vulnerability_statuses(
        [(purl.package_uuid(), "1.0.0.rhlw-00002", purl.version_uuid())],
        &ctx.db,
    )
    .await?;
    Ok(FixingFixture {
        advisory_id: id,
        metadata,
        document: serde_json::to_vec(&doc)?,
        statuses,
    })
}

/// OSV recovery retains the exact fixing source and interval, without re-ingestion or row writes.
#[test_context(TrustifyContext)]
#[rstest]
#[case::known("Maven", "1.0.0", VersionInfo { scheme: VersionScheme::Maven, spec: VersionSpec::Range(Version::Inclusive("1.0.0".into()), Version::Exclusive("1.0.0.rhlw-00002".into())) })]
#[case::explicit_fallback("Red Hat Lightwell:Debian:12", "1.0.0", VersionInfo { scheme: VersionScheme::Generic, spec: VersionSpec::Exact("1.0.0".into()) })]
#[case::zero_excludes_fixed_boundary("Red Hat Lightwell:Debian:12", "0", VersionInfo { scheme: VersionScheme::Generic, spec: VersionSpec::Exact("1.0.0".into()) })]
#[test_log::test(actix_web::test)]
async fn fixing_source_origin_identity(
    ctx: &TrustifyContext,
    #[case] ecosystem: &str,
    #[case] introduced: &str,
    #[case] expected: VersionInfo,
) -> anyhow::Result<()> {
    // Given a native fixed row and an advisory listing versions before, at and after the fix.
    let fixture = fixing_fixture_for_ecosystem(
        ctx,
        ecosystem,
        introduced,
        &["1.0.0", "1.0.0.rhlw-00002", "1.0.1"],
    )
    .await?;
    let limits = RecoveryLimits::default();
    let mut bytes = 0;
    let candidates = fixture.candidates();
    let source_id = candidates[0].source_id;
    // When recovering only the lost fixed-event interval through bounded read-only parsing.
    let result = load_fixes(
        Uuid::nil(),
        &fixture.metadata,
        &ctx.storage,
        limits,
        Instant::now() + limits.duration,
        &mut bytes,
        fixture.advisory_id,
        candidates,
    )
    .await?;
    // Then its identity and bounds match the source, not an arbitrary affected status in the advisory.
    assert_eq!(
        result
            .sources
            .iter()
            .map(|source| (
                source.source_id,
                source.purl.to_string(),
                source.range.clone()
            ))
            .collect::<Vec<_>>(),
        vec![(source_id, "pkg:maven/com.example/lib".into(), expected)]
    );
    assert_eq!(bytes, fixture.metadata.size as usize);
    Ok(())
}

/// Each new fixing-source database load is separately traced without capturing source arguments.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn fixing_source_database_io_is_traced(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given actual native target evidence and already-recovered prerequisite inputs.
    let fixture = fixing_fixture(ctx).await?;
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let storage = ctx.storage.clone().into();
    let (mut context, recovery) = ReportContext::load_inputs(&rows, &storage, &ctx.db).await?;
    let spans = RecoverySpans::default();

    // When candidate-driven recovery loads the advisory and its source-document metadata.
    let applicability = context
        .prepare_evidence(
            &rows,
            &[fixture.target()],
            &fixture.statuses,
            &storage,
            &ctx.db,
            &recovery,
        )
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await?;

    // Then both I/O timings are independently visible beneath the preparation span.
    let info = fixture.statuses.values().flatten().next().unwrap();
    assert!(applicability.allows(info, &rows[0]));
    let spans = spans.0.lock().unwrap();
    for name in [
        "loading fixing source advisories",
        "loading fixing source documents",
    ] {
        let matching = spans
            .iter()
            .filter(|span| span.name == name)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "missing or duplicate I/O span {name}");
        assert_eq!(matching[0].parent, Some("prepare_evidence"));
        assert!(matching[0].fields.is_empty());
    }
    Ok(())
}

/// Actual streamed OSV bytes remain bounded even if source metadata underreports their size.
#[test_context(TrustifyContext)]
#[rstest]
#[case::document(4, 100_000)]
#[case::request(100_000, 4)]
#[test_log::test(actix_web::test)]
async fn fixing_source_stream_limits(
    ctx: &TrustifyContext,
    #[case] per_document: usize,
    #[case] per_request: usize,
) -> anyhow::Result<()> {
    // Given a real source identity with deliberately false size metadata and scripted stored bytes.
    let fixture = fixing_fixture(ctx).await?;
    let mut metadata = fixture.metadata.clone();
    metadata.size = 0;
    let limits = RecoveryLimits {
        per_document,
        per_request,
        ..RecoveryLimits::default()
    };
    let storage = InputStorage::Bytes(fixture.document.clone());
    // When the fixing-source entry point consumes more actual bytes than either budget allows.
    let result = load_fixes(
        Uuid::nil(),
        &metadata,
        &storage,
        limits,
        Instant::now() + limits.duration,
        &mut 0,
        fixture.advisory_id,
        fixture.candidates(),
    )
    .await;
    // Then no partial source proof can escape the common streamed-byte guard.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "decompressed source byte limit",
            ..
        })
    ));
    Ok(())
}

/// A different OSV document served under the retained digest cannot supply applicability.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn fixing_source_digest_verification(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given valid source metadata but a different, syntactically valid JSON object in storage.
    let fixture = fixing_fixture(ctx).await?;
    let storage = InputStorage::Bytes(br#"{"id":"different-source"}"#.to_vec());
    let limits = RecoveryLimits::default();
    // When the fixing recovery parser reads the object through the shared content verifier.
    let result = load_fixes(
        Uuid::nil(),
        &fixture.metadata,
        &storage,
        limits,
        Instant::now() + limits.duration,
        &mut 0,
        fixture.advisory_id,
        fixture.candidates(),
    )
    .await;
    // Then a digest mismatch fails closed, rather than returning an empty or guessed source.
    assert!(matches!(
        result,
        Err(ReportError::Unavailable {
            reason: "source digest mismatch",
            ..
        })
    ));
    Ok(())
}

/// SBOM input and OSV target recovery consume one shared byte budget, not independent allowances.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn fixing_source_shares_context_recovery_budget(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given recovered supplier inputs whose bytes have already consumed part of the request budget.
    let fixture = fixing_fixture(ctx).await?;
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let storage = ctx.storage.clone().into();
    let (mut context, mut recovery) = ReportContext::load_inputs(&rows, &storage, &ctx.db).await?;
    assert!(context.source_bytes > 0);
    recovery.limits.per_request = context.source_bytes + fixture.metadata.size as usize - 1;
    // When target-driven recovery would exceed the remaining capacity by exactly one byte.
    let result = context
        .prepare_evidence(
            &rows,
            &[fixture.target()],
            &fixture.statuses,
            &storage,
            &ctx.db,
            &recovery,
        )
        .await;
    // Then recovery fails as a server evidence limit, independently of candidate admission.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "source byte limit",
            ..
        })
    ));
    Ok(())
}

/// Candidate preparation cannot restart the elapsed-time allowance consumed by prerequisite recovery.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn fixing_source_shares_context_recovery_deadline(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given already recovered inputs and a deterministically expired shared deadline.
    let fixture = fixing_fixture(ctx).await?;
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let storage = ctx.storage.clone().into();
    let (mut context, mut recovery) = ReportContext::load_inputs(&rows, &storage, &ctx.db).await?;
    recovery.deadline = Instant::now() - Duration::from_secs(1);
    // When the real target preparation seam attempts its database/source work.
    let result = context
        .prepare_evidence(
            &rows,
            &[fixture.target()],
            &fixture.statuses,
            &storage,
            &ctx.db,
            &recovery,
        )
        .await;
    // Then no fresh per-phase timer bypasses the original request deadline.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "source recovery deadline",
            ..
        })
    ));
    Ok(())
}

/// Direct service callers use the same independent defaults, and builder order cannot override them.
#[test_log::test]
fn report_service_limit_defaults_and_builders() {
    // Given an unconfigured direct service caller, independent of endpoint environment parsing.
    let service = PurlService::new(PaginationCache::for_test());
    assert_eq!(
        (service.report_package_limit, service.report_candidate_limit),
        (10_000, 20_000)
    );
    // When explicitly setting one capacity and subsequently setting the other.
    let service = service
        .with_report_candidate_limit(3)
        .with_report_package_limit(2);
    // Then each protective field retains its own explicit value.
    assert_eq!(
        (service.report_package_limit, service.report_candidate_limit),
        (2, 3)
    );
}

/// Repeated targets cannot bypass metadata bounds by cloning one large shared input identity.
#[test_log::test]
fn report_target_metadata_is_bounded_before_cloning() -> anyhow::Result<()> {
    // Given a modest shared package identity and capacity just below the expanded metadata ceiling.
    let group = VersionGroup {
        purl_type: "maven".into(),
        namespace: None,
        name: "x".repeat(1024),
    };
    let mut bytes = MAX_REQUEST_BYTES - 10_000;
    // When one target fits but the next would duplicate too much identity/encoded-string storage.
    PurlService::charge_report_target_metadata(
        &mut bytes,
        Uuid::nil(),
        &group,
        "1.0.0",
        "1.0.0.rhlw-00001",
    )?;
    let result = PurlService::charge_report_target_metadata(
        &mut bytes,
        Uuid::nil(),
        &group,
        "1.0.0",
        "1.0.0.rhlw-00002",
    );
    // Then the second target fails as a recovery resource limit, never a partial/truncated report.
    assert!(matches!(
        result,
        Err(crate::Error::Report(ReportError::Limit {
            reason: "expanded report target metadata byte limit",
            ..
        }))
    ));
    Ok(())
}

/// Multiple targets share one native membership allocation instead of cloning it per target.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn report_target_groups_share_context_membership(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given one actual recovered input context and two candidate target indices.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let storage = ctx.storage.clone().into();
    let (context, _) = ReportContext::load_inputs(&rows, &storage, &ctx.db).await?;
    let base_id = rows[0].base_purl_id;
    let indices = HashMap::from([((base_id, "1.0.0"), vec![0, 1])]);
    let service = PurlService::new(PaginationCache::for_test()).with_report_candidate_limit(2);
    // When expanding target work after equivalence has been established.
    let groups = service.group_report_targets(&rows, &indices, &context)?;
    // Then both exact target identities survive while sharing the same original membership.
    assert_eq!(
        groups
            .iter()
            .map(|group| group.target_index)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(
        groups[0]
            .members
            .iter()
            .map(|row| (row.sbom_id, row.node_id.as_ref()))
            .collect::<Vec<_>>(),
        vec![(id, "lib")]
    );
    assert!(Arc::ptr_eq(&groups[0].members, &groups[1].members));
    let over_budget = service
        .with_report_candidate_limit(1)
        .group_report_targets(&rows, &indices, &context);
    assert!(matches!(
        over_budget,
        Err(crate::Error::ReportCandidateLimit { limit: 1 })
    ));
    Ok(())
}

/// Expanded row work accepts its exact metadata ceiling and fails closed on the next addition.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn report_row_metadata_expansion_is_bounded(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given real target evidence and the measured metadata charge of a small membership group.
    let fixture = fixing_fixture(ctx).await?;
    let target = fixture.target();
    let info = fixture
        .statuses
        .values()
        .flatten()
        .find(|info| info.status() == VexStatus::Fixed)
        .unwrap();
    let mut bytes = 0;
    PurlService::charge_report_row_metadata(&mut bytes, Uuid::nil(), &target, info, 2)?;
    let charge = bytes;
    bytes = MAX_REQUEST_BYTES - charge;
    // When one expansion fits exactly and a subsequent one crosses the request ceiling.
    PurlService::charge_report_row_metadata(&mut bytes, Uuid::nil(), &target, info, 2)?;
    assert_eq!(bytes, MAX_REQUEST_BYTES);
    let result = PurlService::charge_report_row_metadata(&mut bytes, Uuid::nil(), &target, info, 2);
    // Then the excess is a server evidence limit, never a client-capacity error or partial report.
    assert!(matches!(
        result,
        Err(crate::Error::Report(ReportError::Limit {
            reason: "expanded report row metadata byte limit",
            ..
        }))
    ));
    Ok(())
}

/// Byte accounting and response projection use the same record-ID/upstream-CVE policy.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn report_vulnerability_ids_share_projection_and_accounting(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given native target metadata with an empty-ID baseline to isolate the projection's byte cost.
    let fixture = fixing_fixture(ctx).await?;
    let target = fixture.target();
    let mut info = fixture.statuses.into_values().flatten().next().unwrap();
    info.vuln_id.clear();
    info.upstream.clear();
    let mut baseline = 0;
    PurlService::charge_report_row_metadata(&mut baseline, Uuid::nil(), &target, &info, 1)?;

    // When projecting a record fallback, its upstream CVEs, or a CVE-keyed record with other IDs.
    for (vuln_id, upstream, expected) in [
        ("RHLW-projection", vec![], vec!["RHLW-projection"]),
        (
            "RHLW-projection",
            vec!["CVE-2099-80681", "CVE-2099-80682"],
            vec!["CVE-2099-80681", "CVE-2099-80682"],
        ),
        (
            "CVE-2099-80680",
            vec!["CVE-2099-80681"],
            vec!["CVE-2099-80680"],
        ),
    ] {
        info.vuln_id = vuln_id.into();
        info.upstream = upstream.into_iter().map(str::to_owned).collect();
        let mut bytes = 0;
        PurlService::charge_report_row_metadata(&mut bytes, Uuid::nil(), &target, &info, 1)?;

        // Then the displayed IDs and charged ID bytes agree, without substituting a CVE's upstream.
        assert_eq!(
            info.report_vulnerability_ids().collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            bytes,
            baseline + 3 * expected.iter().map(|id| id.len()).sum::<usize>()
        );
    }
    Ok(())
}

/// Exact empty versions must not become unbounded applicability during SQL projection.
#[test_context(TrustifyContext)]
#[rstest]
#[case::empty("", &[])]
#[case::matching("1.0.0", &["pkg:maven/com.example/lib"])]
#[test_log::test(actix_web::test)]
async fn fixing_applicability_preserves_empty_exact_bounds(
    ctx: &TrustifyContext,
    #[case] version: &str,
    #[case] expected: &[&str],
) -> anyhow::Result<()> {
    // Given one real installed input and a source-proven exact-version fallback interval.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let source_id = Uuid::from_u128(80681);
    let sources = [FixingSource {
        source_id,
        purl: Purl::from_str("pkg:maven/com.example/lib")?,
        range: VersionInfo {
            scheme: VersionScheme::Generic,
            spec: VersionSpec::Exact(version.into()),
        },
    }];
    // When the native database matcher evaluates the projected interval without persistence.
    let applicability =
        FixingApplicability::load(&rows, &sources, HashSet::from([source_id]), &ctx.db).await?;
    // Then an exact empty bound matches no installed 1.0.0; a matching nonempty bound still works.
    let input_id = Uuid::new_v5(&rows[0].base_purl_id, rows[0].version.as_bytes());
    assert_eq!(
        applicability
            .allowed
            .get(&(source_id, input_id))
            .into_iter()
            .flatten()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        expected
    );
    Ok(())
}

/// The SQL match budget spans source chunks and counts matches before proof deduplication.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn fixing_applicability_enforces_request_wide_match_cap(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given distinct native intervals that all prove the same fixed row for 128 installed versions.
    const INSTALLED_VERSIONS: usize = 128;
    let normalized = format!("1.0.{INSTALLED_VERSIONS}");
    let prefixed = format!("v{normalized}");
    let purl = Purl::from_str("pkg:maven/com.example/lib")?;
    let versions = (1..INSTALLED_VERSIONS)
        .map(|index| format!("1.0.{index}"))
        .chain([prefixed.clone()])
        .collect::<Vec<_>>();
    let mut document = cdx(library());
    document["components"] = json!(
        versions
            .iter()
            .map(|version| {
                json!({"type": "library", "name": "lib", "version": version, "bom-ref": version,
            "purl": purl.with_version(version).to_string()})
            })
            .collect::<Vec<_>>()
    );
    let id = Uuid::parse_str(&ctx.ingest_json(document).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let source_id = Uuid::from_u128(80683);
    let mut sources = (0..MAX_FIXING_MATCHES / INSTALLED_VERSIONS)
        .map(|index| FixingSource {
            source_id,
            purl: purl.clone(),
            range: VersionInfo {
                scheme: VersionScheme::Semver,
                spec: VersionSpec::Range(
                    Version::Inclusive(format!("0.0.{index}")),
                    if index == 0 {
                        Version::Exclusive(normalized.clone())
                    } else {
                        Version::Unbounded
                    },
                ),
            },
        })
        .collect::<Vec<_>>();
    // The final installed version is one match short of the cap. Its normalized spelling
    // contributes one match now; admitting the original spelling too adds one raw match.
    let normalized_source = FixingSource {
        source_id,
        purl: purl.clone(),
        range: VersionInfo {
            scheme: VersionScheme::Generic,
            spec: VersionSpec::Exact(normalized.clone()),
        },
    };
    sources.push(normalized_source);

    // When the real database matcher evaluates exactly the production limit across two chunks.
    let at_limit =
        FixingApplicability::load(&rows, &sources, HashSet::from([source_id]), &ctx.db).await?;

    // Then each installed version retains one proof; adding exactly one raw match fails closed.
    let expected = versions
        .iter()
        .map(|version| {
            let input_id = Uuid::new_v5(&purl.package_uuid(), version.as_bytes());
            ((source_id, input_id), vec![purl.clone()])
        })
        .collect::<HashMap<_, _>>();
    assert_eq!(at_limit.allowed, expected);

    // Both spellings now match the same source index and input ID. SQL DISTINCT would
    // collapse those two rows and incorrectly let the exact-budget result through again.
    sources.last_mut().unwrap().range.spec =
        VersionSpec::Range(Version::Inclusive(normalized), Version::Inclusive(prefixed));
    let overflow =
        FixingApplicability::load(&rows, &sources, HashSet::from([source_id]), &ctx.db).await;
    assert!(matches!(
        overflow,
        Err(ReportError::Limit {
            sbom_id,
            reason: "expanded fixing interval match limit",
        }) if sbom_id == id
    ));
    Ok(())
}

/// A stream failure after successful chunks cannot produce confirmed supplier absence.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_stream_error(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given source metadata for an existing SBOM and an interrupted storage stream.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    // When recovery reads a prefix before the backend reports an I/O error.
    let result = ReportContext::load_with_limits(
        &rows,
        &HashMap::new(),
        &InputStorage::Interrupted,
        &ctx.db,
        RecoveryLimits::default(),
    )
    .await;
    // Then no partial provider cache is returned.
    assert!(matches!(result, Err(ReportError::Source { .. })));
    Ok(())
}

/// The total recovery deadline also covers streams that never yield another chunk.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_deadline(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given a source whose storage response remains pending.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let limits = RecoveryLimits {
        duration: Duration::from_millis(30),
        ..RecoveryLimits::default()
    };
    // When the request's recovery budget elapses.
    let result = ReportContext::load_with_limits(
        &rows,
        &HashMap::new(),
        &InputStorage::Pending,
        &ctx.db,
        limits,
    )
    .await;
    // Then timeout is explicit instead of waiting indefinitely or guessing the supplier.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "source recovery deadline",
            ..
        })
    ));
    Ok(())
}

/// Both byte limits use actual stream bytes even when stored metadata underreports size.
#[test_context(TrustifyContext)]
#[rstest]
#[case::document(4, 100)]
#[case::request(100, 4)]
#[test_log::test(actix_web::test)]
async fn recovery_stream_byte_limits(
    ctx: &TrustifyContext,
    #[case] per_document: usize,
    #[case] per_request: usize,
) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, Set};
    // Given metadata that falsely claims an empty source.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let sbom = sbom::Entity::find_by_id(id).one(&ctx.db).await?.unwrap();
    source_document::ActiveModel {
        id: Set(sbom.source_document_id),
        size: Set(0),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let limits = RecoveryLimits {
        per_document,
        per_request,
        ..RecoveryLimits::default()
    };
    // When a storage stream supplies more bytes than either allowed budget.
    let result = ReportContext::load_with_limits(
        &rows,
        &HashMap::new(),
        &InputStorage::Bytes(b"12345".to_vec()),
        &ctx.db,
        limits,
    )
    .await;
    // Then rejection occurs at streamed accumulation, not only metadata preflight.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "decompressed source byte limit",
            ..
        })
    ));
    Ok(())
}

/// A valid replacement document under the wrong content key is not trustworthy report evidence.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_source_digest_mismatch(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given an ingested document and a different valid JSON document served under its source key.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let mut changed = cdx(library());
    changed["components"][0]["supplier"] = json!({"name":"SUSE"});
    let storage = InputStorage::Bytes(serde_json::to_vec(&changed)?);
    // When parsing would otherwise accept the altered provider statement.
    let result = ReportContext::load_with_limits(
        &rows,
        &HashMap::new(),
        &storage,
        &ctx.db,
        RecoveryLimits::default(),
    )
    .await;
    // Then the immutable source digest, not successful JSON parsing, controls trust.
    assert!(matches!(
        result,
        Err(ReportError::Unavailable {
            reason: "source digest mismatch",
            ..
        })
    ));
    Ok(())
}

/// A describing component with a generated ID is mapped by its actual Describes relation.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recover_anonymous_describing_component(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given a reportable metadata component whose generated UUID is absent from stored source bytes.
    let mut doc = cdx(library());
    doc["metadata"]["component"] = library();
    doc["metadata"]["component"]["bom-ref"] = Value::Null;
    doc["components"] = json!([]);
    let (id, result) = recover(ctx, doc).await?;
    // When recovery correlates it with the stored describing node.
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    // Then the provider survives even though the original source contains no node UUID.
    assert_eq!(rows.len(), 1);
    assert_eq!(
        result.key(id, &rows[0].node_id).provider.as_deref(),
        Some("https://www.redhat.com")
    );
    Ok(())
}

/// Collapsed duplicate explicit refs with incompatible suppliers must not select the first occurrence.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_duplicate_refs_ambiguous(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given source occurrences sharing an explicit ref but disagreeing about its supplier.
    let mut doc = cdx(library());
    let mut second = library();
    second["supplier"] = json!({"name":"SUSE"});
    doc["components"].as_array_mut().unwrap().push(second);
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    // When old conflict-ignore ingestion has collapsed the source occurrences.
    let result =
        ReportContext::load(&rows, &HashMap::new(), &ctx.storage.clone().into(), &ctx.db).await;
    // Then attribution fails explicitly rather than depending on insertion order.
    assert!(matches!(result, Err(ReportError::Ambiguous { .. })));
    Ok(())
}

/// Exactly-at-limit source bytes remain accepted, without an off-by-one rejection.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_exact_byte_limit(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given limits equal to the actual stored source size.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let sbom = sbom::Entity::find_by_id(id).one(&ctx.db).await?.unwrap();
    let metadata = source_document::Entity::find_by_id(sbom.source_document_id)
        .one(&ctx.db)
        .await?
        .unwrap();
    let limit = usize::try_from(metadata.size)?;
    let limits = RecoveryLimits {
        per_document: limit,
        per_request: limit,
        ..RecoveryLimits::default()
    };
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    // When all streamed bytes exactly consume the request budget.
    let result =
        ReportContext::load_with_limits(&rows, &HashMap::new(), &ctx.storage, &ctx.db, limits)
            .await?;
    // Then the complete source is still evaluated.
    assert_eq!(
        result.key(id, "lib").provider.as_deref(),
        Some("https://www.redhat.com")
    );
    Ok(())
}

/// Multiple individually acceptable sources must also respect a shared request byte budget.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_total_byte_budget(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given two valid sources, each smaller than the per-document bound.
    let first = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let mut second = cdx(library());
    second["serialNumber"] = json!("urn:uuid:00000000-0000-0000-0000-744620000002");
    let second = Uuid::parse_str(&ctx.ingest_json(second).await?.id)?;
    let sbom = sbom::Entity::find_by_id(first).one(&ctx.db).await?.unwrap();
    let metadata = source_document::Entity::find_by_id(sbom.source_document_id)
        .one(&ctx.db)
        .await?
        .unwrap();
    let limit = usize::try_from(metadata.size)?;
    let limits = RecoveryLimits {
        per_document: limit,
        per_request: limit * 2 - 1,
        ..RecoveryLimits::default()
    };
    let rows = PurlService::fetch_sbom_purl_rows(&[first, second], &ctx.db).await?;
    // When the combined document bytes would exceed the whole-request limit by one byte.
    let result =
        ReportContext::load_with_limits(&rows, &HashMap::new(), &ctx.storage, &ctx.db, limits)
            .await;
    // Then the request does not return the provider cache for only its first source.
    assert!(matches!(result, Err(ReportError::Limit { .. })));
    Ok(())
}

/// Source component traversal is bounded independently of JSON/parser nesting limits.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recovery_traversal_depth(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given a valid, shallow source tree exceeding the deliberately reduced traversal budget.
    let doc = cdx(
        json!({"type":"library","name":"outer","components":[{"type":"library","name":"middle","components":[library()]}]}),
    );
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    let limits = RecoveryLimits {
        depth: 1,
        ..RecoveryLimits::default()
    };
    // When parsing succeeds but recursive component extraction would exceed its own bound.
    let result =
        ReportContext::load_with_limits(&rows, &HashMap::new(), &ctx.storage, &ctx.db, limits)
            .await;
    // Then extraction fails explicitly rather than recursing without limit.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "component traversal depth",
            ..
        })
    ));
    Ok(())
}

/// Canonical context scoping distinguishes wildcard matches, comparable mismatches and unrelated products.
#[test_context(TrustifyContext)]
#[rstest]
#[case::exact("cpe:/a:example:product:8.1", "cpe:/a:example:product:8.1", 100)]
#[case::any("cpe:/a:example:product", "cpe:/a:example:product:8.1", 90)]
#[case::major("cpe:/a:example:product:8", "cpe:/a:example:product:8.1", 90)]
#[case::different("cpe:/a:example:product:8.1", "cpe:/a:example:product:8.2", 0)]
#[case::unrelated("cpe:/a:other:product:8.1", "cpe:/a:example:product:8.1", 70)]
#[test_log::test(actix_web::test)]
async fn weighted_cpe_matching(
    ctx: &TrustifyContext,
    #[case] statement: &str,
    #[case] local: &str,
    #[case] expected: i32,
) -> anyhow::Result<()> {
    // Given a real component's retained local CPE.
    let mut component = library();
    component["cpe"] = json!(local);
    let (id, recovered) = recover(ctx, cdx(component)).await?;
    let statement: cpe::Model =
        cpe::ActiveModel::from_cpe(Cpe::from_str(statement)?).try_into_model()?;
    // When scoring the assertion's product against the component's own scopes.
    let confidence = context::confidence(&statement, &recovered.scopes[&(id, "lib".into())]);
    // Then the canonical confidence/eligibility distinction is preserved.
    assert_eq!(confidence, expected);
    Ok(())
}

/// Multiple graph paths retain only the nearest scope for the same ancestor CPE.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn weighted_context_nearest_path(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given both a direct and a longer dependency path from a describing product to one library.
    let mut doc = cdx(library());
    doc["metadata"]["component"]["cpe"] = json!("cpe:/a:example:product:1.0");
    doc["components"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"library","name":"middle","bom-ref":"middle"}));
    doc["dependencies"] = json!([
        {"ref":"root","dependsOn":["lib","middle"]},
        {"ref":"middle","dependsOn":["lib"]}
    ]);
    let (id, result) = recover(ctx, doc).await?;
    // When building the canonical weighted-context grouping key.
    let distances = result
        .key(id, "lib")
        .scopes
        .into_iter()
        .filter(|(_, source, _)| source == "ancestor_node")
        .map(|(_, _, distance)| distance)
        .collect::<Vec<_>>();
    // Then redundant worse paths do not prevent otherwise equivalent report groups from merging.
    assert_eq!(distances, vec![1]);
    Ok(())
}

/// A document-level issuer is not a substitute for a CSAF namespace, and fragments use the final delimiter.
#[rstest]
#[case::csaf("csaf","https://www.redhat.com/#VEX-1",vec!["namespace:https://www.redhat.com/"],false)]
#[case::fragment("csaf","https://vendor.example/#publisher#VEX-1",vec!["namespace:https://vendor.example/#publisher"],false)]
#[case::noncsaf("osv","https://unrelated.example/#ID",vec!["name:SUSE"],false)]
#[case::lost_cve("cve","CVE-2099-74462",vec![],true)]
#[test_log::test]
fn advisory_provider_identity(
    #[case] kind: &str,
    #[case] identifier: &str,
    #[case] expected: Vec<&str>,
    #[case] unavailable: bool,
) {
    // Given retained metadata with a misleading issuer or an identifier that happens to contain '#'.
    let advisory = advisory::Model {
        id: Uuid::nil(),
        identifier: identifier.into(),
        version: None,
        document_id: "test".into(),
        deprecated: false,
        issuer_id: None,
        published: None,
        modified: None,
        withdrawn: None,
        title: None,
        labels: [("type", kind)].into(),
        source_document_id: Uuid::nil(),
    };
    // When deriving the assertion's source identity, without fetching raw advisory documents.
    let identity = ProviderIdentity::from_advisory(&advisory, Some("SUSE"));
    // Then namespaces are recovered only for CSAF and unavailable attribution stays non-providerless.
    assert_eq!(
        identity.identifiers,
        expected.into_iter().map(str::to_owned).collect()
    );
    assert_eq!(identity.unavailable, unavailable);
}

/// Report evidence identity must use the current winner, not another PURL on the same component.
#[test_log::test]
fn resolve_multiple_node_identifiers() {
    // Given one node with two PURLs, and two tied assessments of its lib recommendation.
    let id = Uuid::from_u128(100);
    let purls = [
        "pkg:maven/com.example/other@1.0.0",
        "pkg:maven/com.example/lib@1.0.0",
    ]
    .map(|purl| Purl::from_str(purl).unwrap());
    let context = ReportContext {
        suppliers: HashMap::new(),
        products: HashMap::new(),
        node_purls: HashMap::from([((id, "lib".into()), purls.to_vec())]),
        scopes: HashMap::new(),
        assertion_cpes: HashMap::new(),
        derived_sources: HashSet::new(),
        source_bytes: 0,
    };
    let statuses = [(1, "A"), (2, "B")].map(|(advisory_id, name)| StatusInfo {
        vuln_id: "CVE-2099-74463".into(),
        status_slug: "fixed".into(),
        remediations: Vec::new(),
        upstream: Vec::new(),
        source_id: Uuid::from_u128(advisory_id),
        status_id: Uuid::nil(),
        advisory_pk: Uuid::from_u128(advisory_id),
        context_cpe_id: None,
        range: Arc::new(version_range::Model {
            id: Uuid::nil(),
            version_scheme_id: VersionScheme::Generic,
            low_version: Some("1.0.0.redhat-00001".into()),
            low_inclusive: Some(true),
            high_version: Some("1.0.0.redhat-00001".into()),
            high_inclusive: Some(true),
        }),
        provider: ProviderIdentity::default(),
        csaf: true,
        advisory_id: Some(name.into()),
        withdrawn: false,
    });
    // When resolving the lib assessments; canonical main reference UUIDs are 9dc9c5a2... (A), 7c089e7c... (B).
    let base = Purl::from_str("pkg:maven/com.example/lib").unwrap();
    let selected = context.resolve(id, "lib", &base, &statuses).unwrap();
    // Then B wins. The unrelated 'other' identifier would reverse the reference ordering to A.
    assert_eq!(
        selected
            .iter()
            .map(|info| info.advisory_id.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("B")]
    );
}

/// Existing ML-model references are reportable, but their supplier is not a stored package supplier.
#[test_context(TrustifyContext)]
#[rstest]
#[case::explicit(Some("lib"))]
#[case::anonymous(None)]
#[test_log::test(actix_web::test)]
async fn recover_ml_model_references(
    ctx: &TrustifyContext,
    #[case] reference: Option<&str>,
) -> anyhow::Result<()> {
    // Given a model with a persisted PURL reference and a known product supplier.
    let mut model = library();
    model["type"] = json!("machine-learning-model");
    model["bom-ref"] = json!(reference);
    model["supplier"] = json!({"name":"SUSE"});
    let mut doc = cdx(model);
    doc["specVersion"] = json!("1.6");
    doc["metadata"]["supplier"] = json!({"name":"Red Hat"});
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    assert_eq!(
        rows.len(),
        1,
        "the model must actually have a reportable reference"
    );
    // When source recovery follows the original model ref or its unique retained identity.
    let result =
        ReportContext::load(&rows, &HashMap::new(), &ctx.storage.clone().into(), &ctx.db).await;
    assert!(
        result.is_ok(),
        "readable model source must be recoverable: {:?}",
        result.as_ref().err()
    );
    // Then its ignored source supplier does not override the product fallback.
    assert_eq!(
        result?.key(id, &rows[0].node_id).provider.as_deref(),
        Some("https://www.redhat.com")
    );
    Ok(())
}

/// Per-node attributes are loaded once rather than allocating a copy per evidence PURL.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn report_input_attributes_do_not_multiply(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given one moderately large name and multiple small aliases, well below source/package limits.
    let name = "n".repeat(32 * 1024);
    let mut component = library();
    component["name"] = json!(name);
    component["evidence"] = json!({"identity":(0..32).map(|index| json!({
        "field":"purl","confidence":1.0,"concludedValue":format!("pkg:maven/com.example/alias{index}@1.0.0")
    })).collect::<Vec<_>>()});
    let mut doc = cdx(component);
    doc["specVersion"] = json!("1.6");
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;
    // When the report materializes all identifiers for this node.
    let rows = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await?;
    assert_eq!(rows.len(), 33);
    let allocated = rows
        .iter()
        .map(|row| (row.node_name.as_ptr() as usize, row.node_name.len()))
        .collect::<HashMap<_, _>>();
    // Then only one name allocation is retained, not 33 separate 32-KiB strings.
    assert_eq!(allocated.values().sum::<usize>(), name.len());
    Ok(())
}

/// Input projection is rejected before large attributes are fetched when source metadata is over budget.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn report_input_metadata_preflight(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, Set};
    // Given a source known to exceed the decompressed per-document bound.
    let id = Uuid::parse_str(&ctx.ingest_json(cdx(library())).await?.id)?;
    let sbom = sbom::Entity::find_by_id(id).one(&ctx.db).await?.unwrap();
    source_document::ActiveModel {
        id: Set(sbom.source_document_id),
        size: Set(64 * 1024 * 1024 + 1),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;
    // When preparing report inputs, before any source recovery or repeated attribute projection.
    let result = PurlService::fetch_sbom_purl_rows(&[id], &ctx.db).await;
    // Then the input gate itself enforces the resource bound.
    assert!(matches!(
        result,
        Err(crate::Error::Report(ReportError::Limit { .. }))
    ));
    Ok(())
}

/// RPM contexts retain main's qualifier precedence and supported Red Hat/SUSE release mappings.
#[rstest]
#[case::redhat_qualifier("pkg:rpm/redhat/lib@1.0-1.el8?distro=rhel-9.4",Some(("cpe:2.3:*:redhat:enterprise_linux:9:*:*:*:*:*:*:*","purl_qualifier")))]
#[case::redhat_release("pkg:rpm/redhat/lib@1.0-1.module%2Bel8.7%2B123",Some(("cpe:2.3:*:redhat:enterprise_linux:8:*:*:*:*:*:*:*","purl_release")))]
#[case::suse_qualifier("pkg:rpm/suse/lib@1.0?distro=sles-15.6",Some(("cpe:2.3:o:suse:*:15:sp6:*:*:*:*:*:*","purl_qualifier")))]
#[case::suse_release("pkg:rpm/suse/lib@1.0-150600.3.1",Some(("cpe:2.3:o:suse:*:15:sp6:*:*:*:*:*:*","purl_release")))]
#[case::suse_ga("pkg:rpm/suse/lib@1.0-150000.3.1",Some(("cpe:2.3:o:suse:*:15:*:*:*:*:*:*:*","purl_release")))]
#[case::unsupported_suse("pkg:rpm/suse/lib@1.0-160000.3.1", None)]
#[case::non_rpm("pkg:maven/com.example/lib@1.0", None)]
#[test_log::test]
fn rpm_product_contexts(
    #[case] input: &str,
    #[case] expected: Option<(&str, &str)>,
) -> anyhow::Result<()> {
    // Given only the component's stated identifier, without a graph CPE.
    let input = Purl::from_str(input)?;
    // When applying the canonical distribution/release hint mapping.
    let actual = context::rpm_context(&input).map(|scope| context::key(&[scope]));
    // Then the product and source weight class match the supported main mapping.
    assert_eq!(
        actual,
        expected.map(|(cpe, source)| vec![(cpe.to_owned(), source.to_owned(), 0)])
    );
    Ok(())
}

/// Related and unrelated release streams preserve canonical range eligibility and confidence tiers.
#[rstest]
#[case::exact(
    "pkg:rpm/redhat/lib@1.0-1.el8_6",
    Some("2.0-2.el8_6"),
    Some(context::StreamScope::Exact)
)]
#[case::major(
    "pkg:rpm/redhat/lib@1.0-1.el8",
    Some("2.0-2.el8_6"),
    Some(context::StreamScope::Major)
)]
#[case::minor(
    "pkg:rpm/redhat/lib@1.0-1.el8_6",
    Some("2.0-2.el8_7"),
    Some(context::StreamScope::Minor)
)]
#[case::different("pkg:rpm/redhat/lib@1.0-1.el8", Some("2.0-2.el9"), None)]
#[case::suse_exact(
    "pkg:rpm/suse/lib@1.0-150600.1",
    Some("2.0-150600.2"),
    Some(context::StreamScope::Exact)
)]
#[case::suse_other("pkg:rpm/suse/lib@1.0-150600.1", Some("2.0-150700.2"), None)]
#[case::suse_one_unscoped("pkg:rpm/suse/lib@1.0-13.1", Some("2.0-150600.2"), None)]
#[case::unbounded(
    "pkg:rpm/suse/lib@1.0-150600.1",
    None,
    Some(context::StreamScope::Unscoped)
)]
#[case::non_rpm(
    "pkg:maven/com.example/lib@1.0-1.el8",
    Some("2.0-2.el9"),
    Some(context::StreamScope::Unscoped)
)]
#[test_log::test]
fn rpm_range_streams(
    #[case] target: &str,
    #[case] high: Option<&str>,
    #[case] expected: Option<context::StreamScope>,
) -> anyhow::Result<()> {
    // Given the same range shape evaluated in each package ecosystem.
    let target = Purl::from_str(target)?;
    let range = version_range::Model {
        id: Uuid::nil(),
        version_scheme_id: VersionScheme::Rpm,
        low_version: None,
        low_inclusive: Some(false),
        high_version: high.map(str::to_owned),
        high_inclusive: Some(false),
    };
    // When evaluating the bound's stream against the recommended version.
    let actual = context::stream_match(&target, &range);
    // Then cross-stream evidence is dropped rather than becoming a stated affected winner.
    assert_eq!(actual, expected);
    Ok(())
}

/// Publisher-policy evidence cannot vote solely on the default unconfirmed-product confidence.
#[test_log::test]
fn required_product_context_is_confirmed() -> anyhow::Result<()> {
    // Given an assertion whose product is not confirmed by any component scope.
    let cpe: cpe::Model = cpe::ActiveModel::from_cpe(Cpe::from_str("cpe:/a:example:product:1.0")?)
        .try_into_model()?;
    // When comparing stated and context-required publisher-policy applicability.
    assert_eq!(context::confidence(&cpe, &[]), 70);
    // Then only the stated evidence can retain the unconfirmed fallback.
    assert_eq!(context::confidence_required(&cpe, &[], true), 0);
    Ok(())
}

/// A small shared allocation must not bypass the bound on expanded per-assessment report metadata.
#[test_log::test]
fn expanded_evidence_metadata_budget() -> anyhow::Result<()> {
    // Given many matched records sharing one moderate-size range, without allocating a huge fixture.
    let version = format!("1.0.0.redhat-{}", "0".repeat(32 * 1024));
    let target = Purl::from_str(&format!("pkg:maven/com.example/lib@{version}"))?;
    let id = Uuid::from_u128(100);
    let context = ReportContext {
        suppliers: HashMap::new(),
        products: HashMap::new(),
        node_purls: HashMap::from([((id, "lib".into()), vec![target.clone()])]),
        scopes: HashMap::new(),
        assertion_cpes: HashMap::new(),
        derived_sources: HashSet::new(),
        source_bytes: 0,
    };
    let range = Arc::new(version_range::Model {
        id: Uuid::nil(),
        version_scheme_id: VersionScheme::Generic,
        low_version: Some(version.clone()),
        low_inclusive: Some(true),
        high_version: Some(version),
        high_inclusive: Some(true),
    });
    let statuses = (0..10_000)
        .map(|index| StatusInfo {
            vuln_id: "CVE-2099-74506".into(),
            status_slug: "fixed".into(),
            remediations: Vec::new(),
            upstream: Vec::new(),
            source_id: Uuid::from_u128(index),
            status_id: Uuid::nil(),
            advisory_pk: Uuid::nil(),
            context_cpe_id: None,
            range: range.clone(),
            provider: ProviderIdentity::default(),
            csaf: true,
            advisory_id: Some("SHARED-RANGE".into()),
            withdrawn: false,
        })
        .collect::<Vec<_>>();
    // When expanding evidence identifiers/ranges into per-CVE resolution groups.
    let result = context.resolve(id, "lib", &target, &statuses);
    // Then shared input storage does not permit unbounded downstream copies or hashing work.
    assert!(matches!(
        result,
        Err(ReportError::Limit {
            reason: "expanded report evidence metadata byte limit",
            ..
        })
    ));
    Ok(())
}
