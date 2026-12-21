//! `recommend_report` endpoint profile — API-03.
//! Validates `POST /api/v3/purl/recommend/report` with all scenario SBOM IDs.

use crate::purl::model::RecommendReportResponse;
use actix_web::test::TestRequest;
use serde_json::json;
use std::collections::BTreeMap;
use trustify_test_context::{TrustifyContext, call::CallService};
use uuid::Uuid;

use crate::test::lightwell::{
    compare,
    evidence::{EvidenceCollector, FindingClass},
    fixture::CompactReport,
    setup::{caller_with_patterns, ingest_scenario},
};

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::recommend_report::{scenario}"),
        scenario,
        "recommend_report",
    );
    let result = check_scenario(ctx, scenario, &mut evidence).await;
    if let Err(e) = &result
        && !evidence.has_failures()
    {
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

    let resp: RecommendReportResponse = match serde_json::from_slice(&resp_body) {
        Ok(resp) => resp,
        Err(e) => {
            loc.finding_class = FindingClass::ResponseSchemaError;
            loc.message = e.to_string();
            evidence.push(loc);
            return Ok(());
        }
    };
    let expected = &inputs.compact.pages.remediation_report;
    let ids = &inputs.sbom_file_to_uuid;
    let (impact, sboms) = summaries(expected, ids, &resp);
    evidence.check_equal(
        &loc,
        "recommend_report.impact_summary",
        &impact.0,
        &impact.1,
    );
    evidence.check_equal(&loc, "recommend_report.sboms", &sboms.0, &sboms.1);

    // Compare IDs directly. Display names are not unique.
    let rows: Vec<_> = inputs
        .detailed
        .remediation_report
        .rows
        .iter()
        .map(|row| {
            let mut value = json!(row);
            value["found_in"] = json!(
                row.found_in
                    .iter()
                    .map(|file| ids[file])
                    .collect::<Vec<_>>()
            );
            value
        })
        .collect();
    let actual: Vec<_> = resp.packages.iter().map(|row| json!(row)).collect();
    if let Some(reason) = compare::report_rows_equal(&rows, &actual) {
        evidence.mismatch(&loc, "recommend_report.rows", "exact rows", reason);
    }
    Ok(())
}

type Counts = Vec<(Uuid, usize, usize)>;
type Pair<T> = (T, T);

fn summaries(
    expected: &CompactReport,
    ids: &BTreeMap<String, Uuid>,
    resp: &RecommendReportResponse,
) -> (Pair<serde_json::Value>, Pair<Counts>) {
    let mut wanted: Counts = expected
        .sboms
        .iter()
        .map(|(file, s)| (ids[file], s.addressable_packages, s.vulnerability_count))
        .collect();
    let mut actual: Counts = resp
        .sboms
        .iter()
        .map(|s| (s.id, s.addressable_packages, s.vulnerability_count))
        .collect();
    // Preserve duplicates and zero-count SBOMs.
    wanted.sort_unstable();
    actual.sort_unstable();
    (
        (json!(expected.impact_summary), json!(resp.impact_summary)),
        (wanted, actual),
    )
}

#[tokio::test]
async fn summary_counts_and_sbom_membership_are_exact() -> anyhow::Result<()> {
    use crate::test::lightwell::fixture::load_scenario;
    let (compact, _) = load_scenario("lightwell_build_collision_jackson_core").await?;
    let page = &compact.pages.remediation_report;
    let ids: BTreeMap<_, _> = page
        .sboms
        .keys()
        .map(|f| (f.clone(), Uuid::new_v4()))
        .collect();
    let sboms: Vec<_> = page.sboms.iter().rev().map(|(file, s)| json!({
        "id":ids[file], "name":file, "addressable_packages":s.addressable_packages, "vulnerability_count":s.vulnerability_count
    })).collect();
    let wire = json!({"impact_summary":page.impact_summary,"sboms":sboms,"packages":[]});
    let matches = |wire| {
        let resp = serde_json::from_value(wire)?;
        let ((a, b), (c, d)) = summaries(page, &ids, &resp);
        Ok::<_, serde_json::Error>(a == b && c == d)
    };
    assert!(matches(wire.clone())?);
    for path in [
        "/impact_summary/addressable_packages",
        "/impact_summary/sboms_with_recommendations",
        "/sboms/0/addressable_packages",
        "/sboms/0/vulnerability_count",
    ] {
        let mut changed = wire.clone();
        *changed.pointer_mut(path).unwrap() = json!(100);
        assert!(!matches(changed)?);
    }
    let mut changed = wire.clone();
    changed["sboms"][0] = changed["sboms"][1].clone();
    assert!(!matches(changed)?);
    let mut missing = wire;
    missing["sboms"].as_array_mut().unwrap().pop();
    assert!(!matches(missing)?);
    Ok(())
}
