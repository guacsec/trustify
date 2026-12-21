//! `recommend` endpoint profile — API-04.
//! Validates `POST /api/v3/purl/recommend` with full qualified scenario PURLs.

use std::str::FromStr;

use actix_web::test::TestRequest;
use trustify_common::purl::Purl;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::test::lightwell::{
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::recommend::{scenario}"),
        scenario,
        "recommend",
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

    // Build full qualified PURLs from fixtures — map bare keys to each applicable qualified input without merging jar/pom
    let mut qualified_purls = Vec::new();
    for comps in inputs.compact.sboms.values() {
        for comp in comps.values() {
            qualified_purls.push(comp.purl.clone());
        }
    }
    // Deduplicate by string representation but keep jar/pom distinct (they have different qualifiers)
    qualified_purls.sort();
    qualified_purls.dedup();

    // Parse via production Purl to ensure qualifier handling is exercised, then serialize for request
    let request_purls: Vec<String> = qualified_purls
        .iter()
        .filter_map(|s| Purl::from_str(s).ok().map(|p| p.to_string()))
        .collect();

    if request_purls.is_empty() {
        evidence.record_error(
            FindingClass::FixtureError,
            "no qualified PURLs to recommend",
        );
        return Ok(());
    }

    let body = serde_json::json!({ "purls": request_purls });
    let path = "/api/v3/purl/recommend";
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
        loc.message = format!("expected HTTP 200 for recommend, got {status}");
        loc.raw_response_excerpt = Some(
            String::from_utf8_lossy(&resp_body)
                .chars()
                .take(1000)
                .collect(),
        );
        evidence.push(loc);
        return Ok(());
    }

    // Deserialize the real wire type: { recommendations: { inputPurl: [ { package, vulnerabilities } ] } }
    let parsed: Result<crate::purl::model::RecommendResponse, _> =
        serde_json::from_slice(&resp_body);
    let resp = match parsed {
        Ok(r) => r,
        Err(e) => {
            loc.finding_class = FindingClass::ResponseSchemaError;
            loc.message = format!("invalid recommend response: {e}");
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

    // Build expected map: input qualified PURL -> { target PURL (without qualifiers) -> set<Fixed CVE> }
    for input_purl_str in &request_purls {
        let input_purl = match Purl::from_str(input_purl_str) {
            Ok(p) => p,
            Err(e) => {
                let mut l = evidence.finding(FindingClass::FixtureError, path, "");
                l.qualified_purl = Some(input_purl_str.clone());
                evidence.mismatch(&l, "recommend.input_parse", "valid purl", format!("{e}"));
                continue;
            }
        };
        let version = match &input_purl.version {
            Some(v) => v.clone(),
            None => {
                let mut l = evidence.finding(FindingClass::FixtureError, path, "");
                l.qualified_purl = Some(input_purl_str.clone());
                evidence.mismatch(&l, "recommend.input_version", "present", "absent");
                continue;
            }
        };
        // Base purl without version/qualifiers: pkg:type[/namespace]/name
        let base_purl = {
            let ns = input_purl
                .namespace
                .as_deref()
                .map(|ns| format!("{ns}/"))
                .unwrap_or_default();
            format!("pkg:{}/{}{}", input_purl.ty, ns, input_purl.name)
        };

        // Expected targets for this input from detailed fixture
        let mut expected_targets: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<String>,
        > = std::collections::BTreeMap::new();
        if let Some(versions) = inputs.detailed.packages.get(&base_purl)
            && let Some(pkg) = versions.get(&version)
        {
            for row in &pkg.recommend {
                // Target purl without qualifiers, as the service serializes it
                let target_purl = Purl {
                    ty: input_purl.ty.clone(),
                    namespace: input_purl.namespace.clone(),
                    name: input_purl.name.clone(),
                    version: Some(row.version.clone()),
                    qualifiers: Default::default(),
                }
                .to_string();
                let fixed_set = expected_targets.entry(target_purl).or_default();
                // DetailedRecommendRow stores Fixed CVE ids in `fixed` (alias "Fixed") or `fixes`
                for cve in row.fixed.iter().chain(row.fixes.iter()) {
                    fixed_set.insert(cve.clone());
                }
            }
        }

        let mut loc_input = evidence.finding(FindingClass::ValueMismatch, path, "");
        loc_input.qualified_purl = Some(input_purl_str.clone());
        loc_input.response_status = Some(status);

        // Actual targets for this input
        let actual_entries = resp.recommendations.get(input_purl_str);
        // If input had no version entry in fixture, expected_targets will be empty; actual should also be empty
        match actual_entries {
            None => {
                if !expected_targets.is_empty() {
                    evidence.mismatch(
                        &loc_input,
                        "recommend.missing_input_key",
                        format!("{} targets", expected_targets.len()),
                        "absent from response map",
                    );
                }
                continue;
            }
            Some(entries) => {
                // Detect empty response for non-empty expectation
                if expected_targets.is_empty() && !entries.is_empty() {
                    evidence.mismatch(
                        &loc_input,
                        "recommend.unexpected",
                        "empty",
                        format!("got {} targets", entries.len()),
                    );
                }
                if !expected_targets.is_empty() && entries.is_empty() {
                    evidence.mismatch(
                        &loc_input,
                        "recommend.empty_for_nonempty",
                        format!("{} targets", expected_targets.len()),
                        "empty",
                    );
                }

                // Build actual map: target -> Fixed CVE set
                let mut actual_targets: std::collections::BTreeMap<
                    String,
                    std::collections::BTreeSet<String>,
                > = std::collections::BTreeMap::new();
                let mut seen_targets = std::collections::BTreeSet::new();
                for entry in entries {
                    if !seen_targets.insert(entry.package.clone()) {
                        evidence.mismatch(
                            &loc_input,
                            "recommend.duplicate",
                            "unique target",
                            &entry.package,
                        );
                    }
                    // Withdrawn versions must never be recommended per §6
                    for case in &inputs.detailed.cases {
                        for assertion in &case.assertions {
                            if let crate::test::lightwell::fixture::Assertion::NeverOffered {
                                build,
                                ..
                            } = assertion
                                && entry.package.contains(build)
                            {
                                evidence.mismatch(
                                    &loc_input,
                                    "recommend.never_offered",
                                    "absent",
                                    &entry.package,
                                );
                            }
                        }
                    }
                    let fixed_set = actual_targets.entry(entry.package.clone()).or_default();
                    for vuln in &entry.vulnerabilities {
                        // Standalone RHLW assessments are advisory IDs, not Fixed CVEs.
                        if vuln.id.starts_with("CVE-")
                            && matches!(vuln.status, Some(crate::purl::model::VexStatus::Fixed))
                        {
                            fixed_set.insert(vuln.id.clone());
                        }
                    }
                }

                // Compare target keys first
                let expected_keys: std::collections::BTreeSet<_> =
                    expected_targets.keys().cloned().collect();
                let actual_keys: std::collections::BTreeSet<_> =
                    actual_targets.keys().cloned().collect();
                if expected_keys != actual_keys {
                    evidence.mismatch(
                        &loc_input,
                        "recommend.targets",
                        format!("{expected_keys:?}"),
                        format!("{actual_keys:?}"),
                    );
                }

                // Compare CVE sets per target
                for (target, expected_cves) in &expected_targets {
                    match actual_targets.get(target) {
                        None => {
                            // Already reported as key mismatch, but add explicit per-target
                            evidence.mismatch(
                                &loc_input,
                                "recommend.missing_target",
                                target,
                                "absent",
                            );
                        }
                        Some(actual_cves) => {
                            if expected_cves != actual_cves {
                                evidence.mismatch(
                                    &loc_input,
                                    "recommend.cves",
                                    format!("for {target}: {expected_cves:?}"),
                                    format!("{actual_cves:?}"),
                                );
                            }
                        }
                    }
                }
                // Extra actual targets already covered by key mismatch
            }
        }
    }

    Ok(())
}
