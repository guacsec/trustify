//! `purl_list` endpoint profile — API-09.
//! Validates `GET /api/v3/purl` with complete pagination.

use actix_web::test::TestRequest;
use serde::Deserialize;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::test::lightwell::{
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

#[derive(Debug, Deserialize)]
struct PurlListResponse {
    #[serde(default)]
    items: Vec<PurlSummary>,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PurlSummary {
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::purl_list::{scenario}"),
        scenario,
        "purl_list",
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

    // Complete pagination — default limit 25, must collect all pages per §5
    let mut offset = 0u64;
    let limit = 25u64;
    let mut all = Vec::new();
    let mut total: Option<u64> = None;
    loop {
        let path = format!("/api/v3/purl?offset={offset}&limit={limit}");
        let response = app
            .call_service(TestRequest::get().uri(&path).to_request())
            .await;
        let status = response.status().as_u16();
        let body = actix_web::test::read_body(response).await;
        let raw = evidence.save_raw("GET", &path, status, &body);
        let mut loc = evidence.finding(FindingClass::ValueMismatch, &path, "");
        loc.response_status = Some(status);
        loc.raw_response_artifact = Some(raw);
        loc.coverage_class = Some("direct-response".into());

        if status != 200 {
            loc.finding_class = FindingClass::HttpError;
            loc.message = format!("expected HTTP 200 for purl_list, got {status}");
            loc.raw_response_excerpt =
                Some(String::from_utf8_lossy(&body).chars().take(500).collect());
            evidence.push(loc);
            break;
        }

        let parsed: Result<PurlListResponse, _> = serde_json::from_slice(&body);
        let resp = match parsed {
            Ok(r) => r,
            Err(e) => {
                loc.finding_class = FindingClass::ResponseSchemaError;
                loc.message = format!("invalid purl_list response: {e}");
                loc.raw_response_excerpt =
                    Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                evidence.push(loc);
                break;
            }
        };

        if total.is_none() {
            total = resp.total;
        }
        let len = resp.items.len() as u64;
        all.extend(resp.items);
        if len < limit {
            break;
        }
        offset += limit;
        if offset > 100_000 {
            evidence.mismatch(
                &loc,
                "purl_list.pagination",
                "complete",
                "loop did not terminate",
            );
            break;
        }
    }

    // Validate presence and distinct qualified identities for fixture packages
    // Do not infer vulnerability counts from PurlSummary per §3 — identity only
    let mut expected_purls = std::collections::BTreeSet::new();
    for comps in inputs.compact.sboms.values() {
        for comp in comps.values() {
            expected_purls.insert(comp.purl.clone());
        }
    }

    // Parse returned PURLs into a HashSet for exact canonical matching (including qualifiers)
    use std::str::FromStr;
    use trustify_common::purl::Purl as TrustPurl;
    let mut returned: std::collections::HashSet<TrustPurl> = std::collections::HashSet::new();
    for item in &all {
        match &item.purl {
            None => {
                let loc = evidence.finding(FindingClass::ValueMismatch, "/api/v3/purl", "");
                evidence.mismatch(&loc, "purl_list.purl_missing", "present", "absent");
            }
            Some(s) => match TrustPurl::from_str(s) {
                Ok(p) => {
                    returned.insert(p);
                }
                Err(e) => {
                    let mut loc = evidence.finding(FindingClass::ValueMismatch, "/api/v3/purl", "");
                    loc.qualified_purl = Some(s.clone());
                    evidence.mismatch(&loc, "purl_list.purl_invalid", "valid", format!("{e}"));
                }
            },
        }
    }

    for purl in &expected_purls {
        let expected_parsed = match TrustPurl::from_str(purl) {
            Ok(p) => p,
            Err(e) => {
                let mut loc = evidence.finding(FindingClass::ValueMismatch, "/api/v3/purl", "");
                loc.qualified_purl = Some(purl.clone());
                evidence.mismatch(&loc, "purl_list.expected_invalid", "valid", format!("{e}"));
                continue;
            }
        };
        if !returned.contains(&expected_parsed) {
            let mut loc = evidence.finding(FindingClass::ValueMismatch, "/api/v3/purl", "");
            loc.qualified_purl = Some(purl.clone());
            evidence.mismatch(&loc, "purl_list.identity", "present", "absent");
        }
    }

    // Additional PURLs introduced by advisories are not automatically unexpected per §3
    // So we only check that fixture packages are present, not that there are no extras
    // Distinct qualified identities: ensure no duplicate UUIDs where present
    let uuids: Vec<_> = all.iter().filter_map(|p| p.uuid.clone()).collect();
    let distinct: std::collections::BTreeSet<_> = uuids.iter().collect();
    if uuids.len() != distinct.len() {
        let loc = evidence.finding(FindingClass::ValueMismatch, "/api/v3/purl", "");
        evidence.mismatch(&loc, "purl_list.duplicate_uuid", "unique", "duplicate");
    }

    Ok(())
}
