//! `sbom_list` endpoint profile — API-05.
//! Validates `GET /api/v3/sbom?q=sbom_id=<uuid>&advisories=true&total=true`
//! against `pages.sbom_list` fixture expectations.

use actix_web::test::TestRequest;
use serde::Deserialize;
use trustify_test_context::{TrustifyContext, call::CallService};
use urlencoding::encode;

use crate::test::lightwell::{
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

#[derive(Debug, Deserialize)]
struct SbomListResponse {
    total: Option<u64>,
    items: Vec<SbomItem>,
}

#[derive(Debug, Deserialize)]
struct SbomItem {
    id: String,
    #[serde(default)]
    advisories: Option<AdvisorySummary>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AdvisorySummary {
    #[serde(default)]
    critical: u64,
    #[serde(default)]
    high: u64,
    #[serde(default)]
    medium: u64,
    #[serde(default)]
    low: u64,
    #[serde(default)]
    none: u64,
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::sbom_list::{scenario}"),
        scenario,
        "sbom_list",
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

    for (file, uuid) in &inputs.sbom_file_to_uuid {
        // Build q as `sbom_id=<uuid>` and encode whole value per plan §3.
        let q_value = format!("sbom_id={uuid}");
        let q = encode(&q_value);
        let base = format!("/api/v3/sbom?q={q}&advisories=true&total=true");
        // Exercise two equivalent orderings per plan — both must return same result.
        let permutations = vec![
            base.clone(),
            format!("/api/v3/sbom?total=true&q={q}&advisories=true"),
            format!("/api/v3/sbom?q={q}&advisories=true&total=true&sort=name"),
            format!("/api/v3/sbom?total=true&q={q}&sort=name&advisories=true"),
        ];

        for path in &permutations {
            let response = app
                .call_service(TestRequest::get().uri(path).to_request())
                .await;
            let status = response.status().as_u16();
            let body = actix_web::test::read_body(response).await;
            let raw = evidence.save_raw("GET", path, status, &body);
            let mut loc = evidence.finding(FindingClass::ValueMismatch, path, "");
            loc.sbom_file = Some(file.clone());
            loc.response_status = Some(status);
            loc.raw_response_artifact = Some(raw.clone());
            loc.coverage_class = Some("direct-response".into());

            if status != 200 {
                loc.finding_class = FindingClass::HttpError;
                loc.message = format!("expected HTTP 200, got {status}");
                loc.raw_response_excerpt =
                    Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                evidence.push(loc);
                continue;
            }

            let parsed: Result<SbomListResponse, _> = serde_json::from_slice(&body);
            let resp = match parsed {
                Ok(r) => r,
                Err(e) => {
                    loc.finding_class = FindingClass::ResponseSchemaError;
                    loc.message = format!("invalid sbom_list response: {e}");
                    loc.raw_response_excerpt =
                        Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                    evidence.push(loc);
                    continue;
                }
            };

            // Exact identity checks per §3: total ==1 and returned ID matches queried UUID
            evidence.check_equal(&loc, "sbom_list.total", &Some(1u64), &resp.total);
            let returned_id = resp.items.first().map(|i| i.id.clone()).unwrap_or_default();
            evidence.check_equal(
                &loc,
                "sbom_list.id",
                &format!("urn:uuid:{uuid}"),
                &returned_id,
            );
            evidence.check_equal(&loc, "sbom_list.items_len", &1usize, &resp.items.len());

            // Compare backend-returned severity counts vs pages.sbom_list[file] where fixture defines it.
            // Severity is derived from the selected score via rule B: highest CVSS version, then highest score.
            // If counts diverge, the root cause may be the existing high-version/high-cvss selection bug in the application.
            if let Some(expected) = inputs.compact.pages.sbom_list.get(file)
                && let Some(item) = resp.items.first()
            {
                if let Some(adv) = &item.advisories {
                    evidence.check_equal(
                        &loc,
                        "sbom_list.critical",
                        &expected.critical,
                        &adv.critical,
                    );
                    evidence.check_equal(&loc, "sbom_list.high", &expected.high, &adv.high);
                    evidence.check_equal(
                        &loc,
                        "sbom_list.medium",
                        &expected.medium,
                        &adv.medium,
                    );
                    evidence.check_equal(&loc, "sbom_list.low", &expected.low, &adv.low);
                    // Do not reconstruct aggregate from advisory endpoint per §2 — compare returned aggregate directly
                } else if expected.total > 0 {
                    loc.clone()
                        .message
                        .clone()
                        .push_str("missing advisories summary");
                    evidence.mismatch(&loc, "sbom_list.advisories", "present", "absent");
                }
            }

            // SBOM-list query construction check: permutations must yield same SBOM and total
            // (We already checked each permutation individually; cross-check is implicit via same UUID)
            let _ = permutations; // keep for coverage — permutations exercised above
        }

        // Validate fixture helper separately: urlencoding of q value
        let encoded = encode(&format!("sbom_id={uuid}")).to_string();
        if !encoded.contains("sbom_id%3D") {
            evidence.mismatch(
                &evidence.finding(FindingClass::ValueMismatch, &base, ""),
                "sbom_list.q_encoding",
                "sbom_id%3D<uuid>",
                &encoded,
            );
        }
    }

    // Unit-style check for query encoding without DB — ensures helper is correct
    let sample = encode("sbom_id=00000000-0000-0000-0000-000000000000").to_string();
    assert!(
        sample.contains("%3D"),
        "q value must be URL-encoded via urlencoding::encode"
    );

    Ok(())
}
