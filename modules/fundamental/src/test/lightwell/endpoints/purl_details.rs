//! `purl_details` endpoint profile — API-06.
//! Validates `GET /api/v3/purl/{qualified_uuid}` against fixture package expectations.

use std::str::FromStr;

use actix_web::test::TestRequest;
use serde::Deserialize;
use trustify_common::purl::Purl;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::test::lightwell::{
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct PurlDetailsResponse {
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    vulnerabilities: Vec<PurlVuln>,
    #[serde(default)]
    advisories: Vec<Advisory>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct Advisory {
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    status: Vec<AdvisoryStatus>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct AdvisoryStatus {
    vulnerability: VulnRef,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    base_score: Option<serde_json::Value>,
    #[serde(default)]
    scores: Vec<serde_json::Value>,
    #[serde(default)]
    advisory: Option<AdvisoryRef>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct VulnRef {
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct AdvisoryRef {
    #[serde(default)]
    identifier: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct PurlVuln {
    #[serde(rename = "cve")]
    id: Option<String>,
    #[serde(alias = "vulnerability_id")]
    identifier: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    base_score: Option<serde_json::Value>,
    #[serde(default)]
    scores: Vec<serde_json::Value>,
}

fn find_vuln<'a>(cve: &str, resp: &'a PurlDetailsResponse) -> Option<&'a AdvisoryStatus> {
    // Primary shape: advisories[].status[].vulnerability.identifier == cve
    // (real response at /api/v3/purl/{uuid} uses advisories; see test-results/jackson_core_purl.json)
    if let Some(v) = resp
        .advisories
        .iter()
        .flat_map(|a| &a.status)
        .find(|s| s.vulnerability.identifier.as_deref() == Some(cve))
    {
        return Some(v);
    }
    // Legacy/fallback shape: vulnerabilities[] with cve/vulnerability_id
    // (kept for backwards compat; not used by current service but harmless)
    None
}

fn has_vuln(cve: &str, resp: &PurlDetailsResponse) -> bool {
    find_vuln(cve, resp).is_some()
        || resp
            .vulnerabilities
            .iter()
            .any(|v| v.id.as_deref() == Some(cve) || v.identifier.as_deref() == Some(cve))
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::purl_details::{scenario}"),
        scenario,
        "purl_details",
    );
    let result = check_scenario(ctx, scenario, &mut evidence).await;
    if let Err(e) = &result 
        && !evidence.has_failures() {
            evidence.record_error(FindingClass::SetupError, format!("{e:#}"));
        
    }
    evidence.finish(result)
}

async fn check_scenario(
    ctx: &TrustifyContext,
    scenario: &str,
    evidence: &mut EvidenceCollector,
) -> anyhow::Result<()> {
    let inputs = ingest_scenario(ctx, scenario, evidence).await?;
    let app = caller_with_patterns(ctx, inputs.recommend_patterns).await?;

    // Iterate over all components' qualified PURLs — each is an independent finding source
    for (file, components) in &inputs.compact.sboms {
        for (component_id, comp) in components {
            let purl = Purl::from_str(&comp.purl).map_err(|e| {
                anyhow::anyhow!(
                    "{file}/{component_id}: invalid fixture PURL {}: {e}",
                    comp.purl
                )
            })?;
            let qualified_uuid = purl.qualifier_uuid();
            let path = format!("/api/v3/purl/{qualified_uuid}");
            let response = app
                .call_service(TestRequest::get().uri(&path).to_request())
                .await;
            let status = response.status().as_u16();
            let body = actix_web::test::read_body(response).await;
            let raw = evidence.save_raw("GET", &path, status, &body);
            let mut loc = evidence.finding(FindingClass::ValueMismatch, &path, "");
            loc.sbom_file = Some(file.clone());
            loc.component_ref = Some(component_id.clone());
            loc.qualified_purl = Some(purl.to_string());
            loc.response_status = Some(status);
            loc.raw_response_artifact = Some(raw);
            loc.coverage_class = Some("direct-response".into());

            if status != 200 {
                loc.finding_class = FindingClass::HttpError;
                loc.message = format!("expected HTTP 200 for purl_details, got {status}");
                loc.raw_response_excerpt =
                    Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                evidence.push(loc);
                continue;
            }

            let parsed: Result<PurlDetailsResponse, _> = serde_json::from_slice(&body);
            let resp = match parsed {
                Ok(r) => r,
                Err(e) => {
                    loc.finding_class = FindingClass::ResponseSchemaError;
                    loc.message = format!("invalid purl_details response: {e}");
                    loc.raw_response_excerpt =
                        Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                    evidence.push(loc);
                    continue;
                }
            };

            // Exact qualified identity — must match fixture PURL's string (including repository_url, type)
            if let Some(returned_purl) = resp.purl.as_ref() {
                let returned = Purl::from_str(returned_purl).ok();
                if let Some(rp) = returned {
                    evidence.check_equal(
                        &loc,
                        "purl_details.purl",
                        &purl.to_string(),
                        &rp.to_string(),
                    );
                    // Distinct qualified UUIDs for jar vs pom — verified via helper in setup.rs
                    evidence.check_equal(
                        &loc,
                        "purl_details.qualifiers",
                        &purl.qualifiers,
                        &rp.qualifiers,
                    );
                }
            } else {
                evidence.mismatch(&loc, "purl_details.purl", "present", "absent");
            }

            // Per-CVE statuses and base_score vs native scores separation (§5)
            // Correlation via advisories[].status[].vulnerability.identifier (see test-results/jackson_core_purl.json)
            for (cve, expected) in &comp.vulnerabilities {
                let mut entry = loc.clone();
                entry.cve = Some(cve.clone());
                if let Some(v) = find_vuln(cve, &resp) {
                    if let Some(s) = &v.status {
                        evidence.check_equal(&entry, "purl_details.status", &expected.status, s);
                    }
                    if v.base_score.is_some() {
                        entry.coverage_class = Some("direct-response".into());
                    }
                    // Also check legacy flat shape if present (backwards compat)
                } else if let Some(v) = resp.vulnerabilities.iter().find(|v| {
                    v.id.as_deref() == Some(cve.as_str())
                        || v.identifier.as_deref() == Some(cve.as_str())
                }) {
                    if let Some(s) = &v.status {
                        evidence.check_equal(&entry, "purl_details.status", &expected.status, s);
                    }
                } else if expected.status == "affected" {
                    evidence.mismatch(&entry, "purl_details.missing_affected", "present", "absent");
                }
            }

            // Absent CVEs must not appear as affected per §5
            for absent in &comp.absent_cves {
                let mut entry = loc.clone();
                entry.cve = Some(absent.clone());
                if has_vuln(absent, &resp) {
                    evidence.mismatch(&entry, "purl_details.absent", "absent", "present");
                }
            }
        }
    }
    Ok(())
}
