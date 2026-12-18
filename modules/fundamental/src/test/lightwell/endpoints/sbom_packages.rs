//! `sbom_packages` endpoint profile — API-08.
//! Validates `GET /api/v3/sbom/{id}/packages` with complete pagination.

use actix_web::test::TestRequest;
use serde::Deserialize;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::test::lightwell::{
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

#[derive(Debug, Deserialize)]
struct PackagesResponse {
    #[serde(default)]
    items: Vec<PackageItem>,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PackageItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    purl: Option<serde_json::Value>,
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::sbom_packages::{scenario}"),
        scenario,
        "sbom_packages",
    );
    let result = check_scenario(ctx, scenario, &mut evidence).await;
    if let Err(e) = &result {
        if !evidence.has_failures() {
            evidence.record_error(FindingClass::SetupError, format!("{e:#}"));
        }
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
        // Paginate to completeness — default limit is 25 per plan §5
        let mut offset = 0u64;
        let limit = 25u64;
        let mut all_items = Vec::new();
        let mut total: Option<u64> = None;
        loop {
            let path =
                format!("/api/v3/sbom/urn:uuid:{uuid}/packages?offset={offset}&limit={limit}");
            let response = app
                .call_service(TestRequest::get().uri(&path).to_request())
                .await;
            let status = response.status().as_u16();
            let body = actix_web::test::read_body(response).await;
            let raw = evidence.save_raw("GET", &path, status, &body);
            let mut loc = evidence.finding(FindingClass::ValueMismatch, &path, "");
            loc.sbom_file = Some(file.clone());
            loc.response_status = Some(status);
            loc.raw_response_artifact = Some(raw);
            loc.coverage_class = Some("direct-response".into());

            if status != 200 {
                loc.finding_class = FindingClass::HttpError;
                loc.message = format!("expected HTTP 200 for sbom_packages, got {status}");
                loc.raw_response_excerpt =
                    Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                evidence.push(loc);
                break;
            }

            let parsed: Result<PackagesResponse, _> = serde_json::from_slice(&body);
            let resp = match parsed {
                Ok(r) => r,
                Err(e) => {
                    loc.finding_class = FindingClass::ResponseSchemaError;
                    loc.message = format!("invalid sbom_packages response: {e}");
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
            all_items.extend(resp.items);
            if len < limit {
                break;
            }
            offset += limit;
            if offset > 100_000 {
                evidence.mismatch(
                    &loc,
                    "sbom_packages.pagination",
                    "complete",
                    "loop did not terminate",
                );
                break;
            }
        }

        // Validate completeness: all fixture component refs must be present (via packages-by-sbom)
        if let Some(components) = inputs.compact.sboms.get(file) {
            for (component_id, _comp) in components {
                // The endpoint returns identity, not vulnerability counts per §3 — check presence only
                let found = all_items.iter().any(|p| {
                    p.id.as_deref() == Some(component_id) || p.name.as_deref() == Some(component_id)
                });
                if !found {
                    // For debezium with 594 packages, we only require fixture-selected components present
                    // Do not assert only those 3 exist — input has many packages per plan §3
                    let mut entry = evidence.finding(
                        FindingClass::ValueMismatch,
                        &format!("/api/v3/sbom/urn:uuid:{uuid}/packages"),
                        "",
                    );
                    entry.sbom_file = Some(file.clone());
                    entry.component_ref = Some(component_id.clone());
                    evidence.mismatch(&entry, "sbom_packages.identity", "present", "absent");
                }
            }
        }

        // Pagination completeness check — total should match collected length where provided
        if let Some(t) = total {
            if t != all_items.len() as u64 {
                let mut loc = evidence.finding(
                    FindingClass::ValueMismatch,
                    &format!("/api/v3/sbom/urn:uuid:{uuid}/packages"),
                    "",
                );
                loc.sbom_file = Some(file.clone());
                evidence.check_equal(&loc, "sbom_packages.total", &t, &(all_items.len() as u64));
            }
        }
    }

    Ok(())
}
