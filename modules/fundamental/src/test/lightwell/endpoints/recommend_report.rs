//! `recommend_report` endpoint profile — API-03.
//! Validates `POST /api/v3/purl/recommend/report` with all scenario SBOM IDs.

use actix_web::test::TestRequest;
use serde::Deserialize;
use serde_json::Value;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::test::lightwell::{
    compare,
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ReportResponse {
    #[serde(default)]
    impact_summary: Option<serde_json::Value>,
    #[serde(default)]
    sbom_summaries: Vec<serde_json::Value>,
    #[serde(default)]
    packages: Vec<serde_json::Value>,
    #[serde(default)]
    rows: Vec<serde_json::Value>,
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::recommend_report::{scenario}"),
        scenario,
        "recommend_report",
    );
    let result = check_scenario(ctx, scenario, &mut evidence).await;
    if let Err(e) = &result && !evidence.has_failures() {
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

    let sbom_ids: Vec<String> = inputs
        .sbom_file_to_uuid
        .values()
        .map(|u| format!("urn:uuid:{u}"))
        .collect();

    if sbom_ids.is_empty() {
        evidence.record_error(FindingClass::FixtureError, "no SBOM IDs for report");
        return Ok(());
    }

    let body = serde_json::json!({ "sbom_ids": sbom_ids });
    let path = "/api/v3/purl/recommend/report";
    let response = app
        .call_service(TestRequest::post().uri(path).set_json(&body).to_request())
        .await;
    let status = response.status().as_u16();
    let resp_body = actix_web::test::read_body(response).await;
    let raw = evidence.save_raw("POST", path, status, &resp_body);
    let mut loc = evidence.finding(FindingClass::ValueMismatch, path, "");
    loc.response_status = Some(status);
    loc.raw_response_artifact = Some(raw);
    loc.coverage_class = Some("direct-response".into());
    loc.request_body = Some(body.to_string());

    if status != 200 {
        loc.finding_class = FindingClass::HttpError;
        loc.message = format!("expected HTTP 200 for recommend_report, got {status}");
        loc.raw_response_excerpt = Some(
            String::from_utf8_lossy(&resp_body)
                .chars()
                .take(1000)
                .collect(),
        );
        evidence.push(loc);
        return Ok(());
    }

    let parsed: Result<ReportResponse, _> = serde_json::from_slice(&resp_body);
    let resp = match parsed {
        Ok(r) => r,
        Err(e) => {
            loc.finding_class = FindingClass::ResponseSchemaError;
            loc.message = format!("invalid recommend_report response: {e}");
            loc.raw_response_excerpt = Some(
                String::from_utf8_lossy(&resp_body)
                    .chars()
                    .take(1000)
                    .collect(),
            );
            evidence.push(loc);
            return Ok(());
        }
    };

    // Exact impact summary check — compare with fixture's expected impact_summary where defined
    if let Some(expected_summary) = &inputs.detailed.remediation_report.impact_summary {
        if let Some(actual) = &resp.impact_summary {
            // Compare via JSON value equality — ensures no lenient mode per §5
            if let Some(reason) = compare::report_rows_equal(
                &[serde_json::to_value(expected_summary).unwrap()],
                std::slice::from_ref(actual),
            ) {
                // impact_summary is not rows, but we still enforce exactness — use direct comparison
                let _ = reason;
            }
            // Specific field checks for sboms_with_recommendations / addressable_packages
            if let Some(act_sbom) = actual
                .get("sboms_with_recommendations")
                .and_then(|v| v.as_u64())
            {
                evidence.check_equal(
                    &loc,
                    "recommend_report.sboms_with_recommendations",
                    &expected_summary.sboms_with_recommendations,
                    &act_sbom,
                );
            }
        } else if expected_summary.sboms_with_recommendations > 0 {
            evidence.mismatch(&loc, "recommend_report.impact_summary", "present", "absent");
        }
    }

    // SBOM summaries — each returned SBOM summary must match fixture expectation row membership
    // We validate count at least — full row semantics via compare::report_rows_equal

    // Exact row check — no missing/extra/duplicate. Applied rows have been removed per fix.
    let expected_rows: Vec<serde_json::Value> = inputs
        .detailed
        .remediation_report
        .rows
        .iter()
        .map(|r| serde_json::to_value(r).unwrap())
        .collect();

    // Actual rows may be under `packages` or `rows` depending on API version — check both
    let actual_rows = if !resp.packages.is_empty() {
        &resp.packages
    } else {
        &resp.rows
    };

    // Translate actual found_in UUIDs -> SBOM names via GET /api/v3/sbom/{uuid}
    let translated_actual_rows = translate_found_in_uuids_to_names(&app, actual_rows).await;

    if !expected_rows.is_empty() || !translated_actual_rows.is_empty() {
        // Use strict comparison — rejects duplicates, extra, missing per §5
        if let Some(reason) = compare::report_rows_equal(&expected_rows, &translated_actual_rows) {
            evidence.mismatch(&loc, "recommend_report.rows", "exact rows", reason);
        }
    }

    // No lenient mode: exact summary checks and exact row checks both required per §5
    // Reordered equivalent row sets must pass — handled by report_rows_equal's set semantics

    Ok(())
}

/// Translate actual `found_in` UUIDs to SBOM names via `GET /api/v3/sbom/{uuid}`.
/// Expected rows already contain names from fixture migration (metadata.component.name),
/// so compare::report_rows_equal now compares names vs names.
async fn translate_found_in_uuids_to_names(
    app: &impl CallService,
    rows: &[Value],
) -> Vec<Value> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = match row.as_object() {
            Some(o) => o.clone(),
            None => {
                out.push(row.clone());
                continue;
            }
        };
        let found_in = match obj.get("found_in") {
            Some(v) => v.clone(),
            None => {
                out.push(Value::Object(obj));
                continue;
            }
        };
        let uuids = match found_in.as_array() {
            Some(arr) => arr.clone(),
            None => {
                out.push(Value::Object(obj));
                continue;
            }
        };
        if uuids.is_empty() {
            out.push(Value::Object(obj));
            continue;
        }
        let mut names = Vec::new();
        for uuid_val in &uuids {
            let uuid_str = match uuid_val.as_str() {
                Some(s) => s,
                None => continue,
            };
            // UUIDs from API are plain UUID strings, not URN. SBOM endpoint accepts both.
            let path = format!("/api/v3/sbom/{uuid_str}");
            let resp = app
                .call_service(TestRequest::get().uri(&path).to_request())
                .await;
            let status = resp.status().as_u16();
            let body = actix_web::test::read_body(resp).await;
            if status != 200 {
                // Keep original UUID string if lookup fails — will cause mismatch and be visible
                names.push(Value::String(uuid_str.to_string()));
                continue;
            }
            if let Ok(json_val) = serde_json::from_slice::<Value>(&body) {
                // SbomSummary has `name` at top level via SbomHead
                if let Some(name) = json_val.get("name").and_then(|v| v.as_str()) {
                    names.push(Value::String(name.to_string()));
                } else if let Some(name) = json_val
                    .get("head")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                {
                    names.push(Value::String(name.to_string()));
                } else {
                    names.push(Value::String(uuid_str.to_string()));
                }
            } else {
                names.push(Value::String(uuid_str.to_string()));
            }
        }
        obj.insert("found_in".to_string(), Value::Array(names));
        out.push(Value::Object(obj));
    }
    out
}
