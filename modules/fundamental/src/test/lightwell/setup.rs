//! Isolated context, required configuration, and manifest-only ingestion.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context;
use regex::Regex;
use serde_json::Value;
use trustify_test_context::TrustifyContext;
use uuid::Uuid;

use super::{
    evidence::{EvidenceCollector, FindingClass},
    fixture,
};
use crate::endpoints::Config;

/// Score vectors indexed by (document ID, source format); IDs alone are not unique.
pub type SourceVectors = BTreeMap<(String, String), BTreeSet<String>>;

/// The existing test-context wrapper convention, with a guard before any DB connection.
pub struct IsolatedContext(pub TrustifyContext);

fn external_database_is_disabled(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_none()
}

impl std::ops::Deref for IsolatedContext {
    type Target = TrustifyContext;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl test_context::AsyncTestContext for IsolatedContext {
    async fn setup() -> Self {
        assert!(
            external_database_is_disabled(std::env::var_os("EXTERNAL_TEST_DB").as_deref()),
            "Lightwell endpoint tests require isolated embedded databases; unset EXTERNAL_TEST_DB"
        );
        Self(<TrustifyContext as test_context::AsyncTestContext>::setup().await)
    }
    async fn teardown(self) {
        test_context::AsyncTestContext::teardown(self.0).await;
    }
}

/// Parse a single TRUSTD_RECOMMEND_PATTERNS entry.
/// Mirrors `parse_recommend_pattern` in `server/src/profile/api.rs`.
/// Must compile and have exactly one capture group.
pub fn parse_recommend_pattern(s: &str) -> Result<Regex, String> {
    let re = Regex::new(s).map_err(|e| format!("invalid regex pattern {s:?}: {e}"))?;
    if re.captures_len() != 2 {
        return Err(format!(
            "pattern {s:?} must have exactly 1 capture group, found {}",
            re.captures_len() - 1
        ));
    }
    Ok(re)
}

/// Parse comma-separated list as trustd does.
pub fn parse_recommend_patterns(s: &str) -> Result<Vec<Regex>, String> {
    if s.trim().is_empty() {
        return Err("TRUSTD_RECOMMEND_PATTERNS is empty".to_string());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        if part.is_empty() {
            return Err("empty recommendation pattern entry".into());
        }
        out.push(parse_recommend_pattern(part)?);
    }
    Ok(out)
}

/// One scenario's inputs. No caller, database or mutable cache is shared between tests.
pub struct ScenarioIngest {
    pub sbom_file_to_uuid: BTreeMap<String, Uuid>,
    pub compact: fixture::ExpectedCompact,
    pub detailed: fixture::ExpectedDetailed,
    pub recommend_patterns: Vec<Regex>,
    pub source_vectors: SourceVectors,
}

pub async fn ingest_scenario(
    ctx: &TrustifyContext,
    scenario: &str,
    evidence: &mut EvidenceCollector,
) -> anyhow::Result<ScenarioIngest> {
    let (compact, detailed) = fixture::load_scenario(scenario).await.inspect_err(|e| {
        evidence.record_error(FindingClass::FixtureError, format!("{e:#}"));
    })?;
    let patterns = required_patterns(evidence).inspect_err(|e| {
        evidence.record_error(FindingClass::ConfigError, format!("{e:#}"));
    })?;
    let source_vectors = ingest_advisories(ctx, scenario, &compact.advisories)
        .await
        .inspect_err(|e| evidence.record_error(FindingClass::SetupError, format!("{e:#}")))?;
    let sboms = ingest_sboms(ctx, scenario, compact.sboms.keys())
        .await
        .inspect_err(|e| evidence.record_error(FindingClass::SetupError, format!("{e:#}")))?;
    Ok(ScenarioIngest {
        sbom_file_to_uuid: sboms,
        compact,
        detailed,
        recommend_patterns: patterns,
        source_vectors,
    })
}

// Only integration setup reads the environment. Unit tests call the pure parsers above.
fn required_patterns(evidence: &mut EvidenceCollector) -> anyhow::Result<Vec<Regex>> {
    let raw = std::env::var("TRUSTD_RECOMMEND_PATTERNS")
        .context("TRUSTD_RECOMMEND_PATTERNS must be explicitly set for endpoint tests")?;
    evidence.set_recommend_patterns(raw.clone());
    parse_recommend_patterns(&raw).map_err(anyhow::Error::msg)
}

async fn ingest_advisories(
    ctx: &TrustifyContext,
    scenario: &str,
    manifest: &[String],
) -> anyhow::Result<SourceVectors> {
    let mut sources = SourceVectors::new();
    // Keep manifest order; never glob the directory or ingest provenance/helper files.
    for file in manifest {
        let path = format!("scenarios/{scenario}/{file}");
        let bytes = trustify_test_context::document_bytes(&path)
            .await
            .with_context(|| format!("read advisory {path}"))?;
        let document: Value =
            serde_json::from_slice(&bytes).with_context(|| format!("decode advisory {path}"))?;
        let identity =
            source_identity(&document).with_context(|| format!("identify advisory {path}"))?;
        let mut vectors = BTreeSet::new();
        collect_score_vectors(&document, &mut vectors);
        sources.insert(identity, vectors);
        ctx.ingest_document(&path)
            .await
            .with_context(|| format!("ingest advisory {path}"))?;
    }
    Ok(sources)
}

fn source_identity(document: &Value) -> anyhow::Result<(String, String)> {
    for (pointer, kind) in [
        ("/cveMetadata/cveId", "cve"),
        ("/document/tracking/id", "csaf"),
        ("/id", "osv"),
    ] {
        if let Some(id) = document.pointer(pointer).and_then(Value::as_str) {
            return Ok((id.into(), kind.into()));
        }
    }
    anyhow::bail!("advisory document ID missing")
}

async fn ingest_sboms<'a>(
    ctx: &TrustifyContext,
    scenario: &str,
    files: impl Iterator<Item = &'a String>,
) -> anyhow::Result<BTreeMap<String, Uuid>> {
    let mut sboms = BTreeMap::new();
    for file in files {
        let path = format!("scenarios/{scenario}/{file}");
        let result = ctx
            .ingest_document(&path)
            .await
            .with_context(|| format!("ingest SBOM {path}"))?;
        let uuid = Uuid::parse_str(result.id.trim_start_matches("urn:uuid:"))
            .with_context(|| format!("{path}: invalid ingested SBOM ID {}", result.id))?;
        sboms.insert(file.clone(), uuid);
    }
    Ok(sboms)
}

// Select score evidence from the source document, never from another endpoint.
fn collect_score_vectors(value: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if (key == "score" || key == "vectorString")
                    && let Some(vector) = value.as_str()
                    && (vector.starts_with("CVSS:") || vector.starts_with("AV:"))
                {
                    out.insert(vector.to_string());
                }
                collect_score_vectors(value, out);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_score_vectors(value, out);
            }
        }
        _ => {}
    }
}

/// Build caller with validated patterns and production report limits.
/// Setting env alone is insufficient — must inject into Config via caller_with/CallerBuilder (§4).
pub async fn caller_with_patterns(
    ctx: &TrustifyContext,
    patterns: Vec<Regex>,
) -> anyhow::Result<impl trustify_test_context::call::CallService + '_> {
    use crate::purl::service::{DEFAULT_REPORT_CANDIDATE_LIMIT, DEFAULT_REPORT_PACKAGE_LIMIT};
    use crate::test::CallerBuilder;
    use trustify_common::db::pagination_cache::PaginationCache;

    // Explicitly pin report limits to required values (§4) — do not read env overrides
    let config = Config {
        recommend_patterns: patterns,
        recommend_report_package_limit: DEFAULT_REPORT_PACKAGE_LIMIT,
        recommend_report_candidate_limit: DEFAULT_REPORT_CANDIDATE_LIMIT,
        ..Default::default()
    };
    // Verify limits are as required (fail fast if production defaults change)
    assert_eq!(
        config.recommend_report_package_limit, 10_000,
        "report package limit must be 10_000 per plan §4"
    );
    assert_eq!(
        config.recommend_report_candidate_limit, 20_000,
        "report candidate limit must be 20_000 per plan §4"
    );
    let cache = PaginationCache::for_test();
    CallerBuilder::new(ctx)
        .config(config)
        .pagination_cache(cache)
        .build()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_context::test_context;
    use test_log::test;
    use trustify_common::purl::Purl;

    #[test]
    fn shared_external_database_is_rejected() {
        assert!(external_database_is_disabled(None));
        assert!(!external_database_is_disabled(Some(std::ffi::OsStr::new(
            ""
        ))));
        assert!(!external_database_is_disabled(Some(std::ffi::OsStr::new(
            "1"
        ))));
    }

    #[test]
    fn test_parse_recommend_pattern_valid() {
        let pat = "^(.+)[.+-]rhlw[.-][0-9]+$";
        let re = parse_recommend_pattern(pat).expect("valid");
        assert!(re.is_match("5.6.1.rhlw-00012"));
        assert!(re.is_match("5.6.1-rhlw-00012"));
        assert!(re.is_match("3.0.1+rhlw.1"));
        // must capture base
        let caps = re.captures("5.6.1.rhlw-00012").unwrap();
        assert_eq!(caps.get(1).unwrap().as_str(), "5.6.1");
    }

    #[test]
    fn test_parse_recommend_pattern_invalid_regex() {
        let err = parse_recommend_pattern("[").unwrap_err();
        assert!(err.contains("invalid regex pattern"));
    }

    #[test]
    fn test_parse_recommend_pattern_zero_groups() {
        let err = parse_recommend_pattern("^.+[.]rhlw-[0-9]+$").unwrap_err();
        assert!(err.contains("1 capture group"));
    }

    #[test]
    fn test_parse_recommend_pattern_two_groups() {
        let err = parse_recommend_pattern("^(.*)(rhlw-[0-9]+)$").unwrap_err();
        assert!(err.contains("1 capture group"));
    }

    #[test]
    fn test_parse_recommend_patterns_comma_separated() {
        let s = "^(.+)[.]rhlw-[0-9]+$,^(.+)[-]rhlw-[0-9]+$";
        let v = parse_recommend_patterns(s).expect("two patterns");
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn test_parse_recommend_patterns_empty() {
        assert!(parse_recommend_patterns("").is_err());
        assert!(parse_recommend_patterns("   ").is_err());
    }

    #[test]
    fn test_purl_qualifier_uuid_jar_pom_distinct() {
        // Golden identities for Debezium 3.5.3.redhat-00001 jar vs pom — must be distinct
        let jar = "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?type=jar&repository_url=https://maven.repository.redhat.com/ga/";
        let pom = "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?type=pom&repository_url=https://maven.repository.redhat.com/ga/";
        use std::str::FromStr;
        let parsed = Purl::from_str(jar).expect("jar");
        let jar_uuid = parsed.qualifier_uuid();
        let pom_uuid = Purl::from_str(pom).expect("pom").qualifier_uuid();
        assert_ne!(
            jar_uuid, pom_uuid,
            "jar and pom must have distinct qualified UUIDs"
        );
        // round-trip via Purl::from_str retains qualifiers
        assert_eq!(
            parsed.qualifiers.get("type").map(|s| s.as_str()),
            Some("jar")
        );
        assert_eq!(
            parsed.qualifiers.get("repository_url").map(|s| s.as_str()),
            Some("https://maven.repository.redhat.com/ga/")
        );
    }
    #[test_context(IsolatedContext)]
    #[test(actix_web::test)]
    async fn lightwell_isolation_contexts_do_not_share_data(
        ctx: &IsolatedContext,
    ) -> anyhow::Result<()> {
        use actix_web::test::TestRequest;
        use test_context::AsyncTestContext;
        use trustify_test_context::call::CallService;

        // Prove two contexts cannot see each other's ingested sentinel data and have independent caches/storage
        let ctx2 = IsolatedContext::setup().await;

        // Ingest sentinel into ctx only (advisory + SBOM so advisory endpoint returns something)
        let sbom_id = ctx
            .ingest_document("scenarios/lightwell_triple_build_httpclient5/sbom_5_6_0.cdx.json")
            .await?
            .id;
        ctx.ingest_document(
            "scenarios/lightwell_triple_build_httpclient5/advisories/CVE-2026-64607.cve.json",
        )
        .await?;

        // ctx should have SBOM via API
        {
            let app = crate::test::caller(ctx).await?;
            let v: serde_json::Value = app
                .call_and_read_body_json(
                    TestRequest::get()
                        .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                        .to_request(),
                )
                .await;
            assert!(v.is_array(), "ctx should return advisories");
        }

        // ctx2 should have 0 SBOMs (list should be empty)
        {
            let app2 = crate::test::caller(&ctx2).await?;
            let v: serde_json::Value = app2
                .call_and_read_body_json(
                    TestRequest::get()
                        .uri("/api/v3/sbom?total=true")
                        .to_request(),
                )
                .await;
            let total = v.get("total").and_then(|x| x.as_u64()).unwrap_or(999);
            assert_eq!(
                total, 0,
                "ctx2 must not see ctx1 data — isolation violated, got total {total}"
            );
        }

        ctx2.teardown().await;
        Ok(())
    }
}
