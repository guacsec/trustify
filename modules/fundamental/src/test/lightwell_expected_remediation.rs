use serde::Deserialize;
use std::collections::BTreeMap;
use test_context::test_context;
use test_log::test;
use trustify_test_context::{TrustifyContext, call::CallService, document_bytes};

#[derive(Deserialize)]
struct ExpectedRemediation {
    advisories: Vec<String>,
    sboms: BTreeMap<String, BTreeMap<String, ComponentExpected>>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct ComponentExpected {
    purl: String,
    remediation_report: RemediationReport,
    vulnerabilities: BTreeMap<String, VulnExpected>,
    #[serde(default)]
    absent_cves: Vec<String>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct RemediationReport {
    status: String,
    #[serde(default)]
    fixed_version: Option<String>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct VulnExpected {
    status: String,
    #[serde(default)]
    lw_fixed: Vec<String>,
    #[serde(default)]
    upstream_fixed: Vec<String>,
}

async fn load_expected(scenario: &str) -> ExpectedRemediation {
    let bytes = document_bytes(format!("scenarios/{scenario}/expected-remediation.json"))
        .await
        .unwrap_or_else(|_| panic!("missing expected-remediation.json for {scenario}"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("invalid JSON for {scenario}: {e}"))
}

/// Structural gate for all 10 lightwell expected-remediation.json
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn lightwell_expected_remediation_structural(_ctx: &TrustifyContext) -> anyhow::Result<()> {
    for scenario in [
        "lightwell_triple_build_httpclient5",
        "lightwell_woodstox",
        "lightwell_build_collision_jackson_core",
        "lightwell_bundled_upstream_spring-expression",
        "lightwell_crossbranch_awscli",
        "lightwell_crossbranch_per_cve_logback",
        "lightwell_jackson_databind",
        "lightwell_pep440_local_version_pypdf2",
        "lightwell_superseded_rebuild_assertj",
        "lightwell_withdrawn_logback",
    ] {
        let exp = load_expected(scenario).await;
        assert!(!exp.advisories.is_empty(), "{scenario}: advisories empty");
        assert!(!exp.sboms.is_empty(), "{scenario}: sboms empty");
        for (sbom, comps) in &exp.sboms {
            for (comp, data) in comps {
                assert!(
                    ["none", "recommended", "applied"]
                        .contains(&data.remediation_report.status.as_str()),
                    "{scenario} {sbom}/{comp} invalid remediation status {}",
                    data.remediation_report.status
                );
                for (cve, vuln) in &data.vulnerabilities {
                    assert!(
                        ["affected", "fixed"].contains(&vuln.status.as_str()),
                        "{scenario} {sbom}/{cve} invalid vuln status {}",
                        vuln.status
                    );
                }
            }
        }
    }
    Ok(())
}

/// Smoke harness for the two fully-curated scenarios (triple_build + woodstox).
/// Full validation of remediation_report.fixed_version and vulnerabilities.lw_fixed/upstream_fixed
/// via GET /sbom/{uuid}/advisory + POST /purl/recommend is the next step; for now we ensure
/// ingestion succeeds and the endpoints are reachable.
#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn lightwell_harness_template(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use crate::test::caller;
    use actix_web::test::TestRequest;

    for scenario in ["lightwell_triple_build_httpclient5", "lightwell_woodstox"] {
        let exp = load_expected(scenario).await;
        for adv in &exp.advisories {
            ctx.ingest_document(&format!("scenarios/{scenario}/{adv}"))
                .await?;
        }
        let mut sbom_ids = Vec::new();
        for sbom_file in exp.sboms.keys() {
            let id = ctx
                .ingest_document(&format!("scenarios/{scenario}/{sbom_file}"))
                .await?
                .id;
            sbom_ids.push((sbom_file.clone(), uuid::Uuid::parse_str(&id)?));
        }
        let app = caller(ctx).await?;
        for (sbom_file, sbom_id) in sbom_ids {
            let advisory: serde_json::Value = app
                .call_and_read_body_json(
                    TestRequest::get()
                        .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                        .to_request(),
                )
                .await;
            assert!(
                advisory.is_array(),
                "{scenario} {sbom_file}: advisory response not array: {advisory:#?}"
            );
        }
    }
    Ok(())
}
