//! `purl_details` endpoint profile — API-06.
//! Validates `GET /api/v3/purl/{qualified_uuid}` against fixture package expectations.

use std::str::FromStr;

use actix_web::test::TestRequest;
use serde::Deserialize;
use trustify_common::purl::Purl;
use trustify_test_context::{TrustifyContext, call::CallService};
use uuid::Uuid;

use crate::test::lightwell::{
    compare::{SelectedScore, compare_selected_score},
    evidence::{EvidenceCollector, FindingClass},
    expected::{ExpectedScore, SbomAdvisoriesExpectation},
    setup::{caller_with_patterns, ingest_scenario},
};

#[derive(Debug, Deserialize)]
pub(super) struct QualifiedIdentity {
    purl: Purl,
    uuid: Uuid,
}

impl QualifiedIdentity {
    pub(super) fn matches(&self, expected: &Purl) -> bool {
        &self.purl == expected && self.uuid == expected.qualifier_uuid()
    }
}

#[derive(Debug, Deserialize)]
struct PurlDetailsResponse {
    #[serde(flatten)]
    identity: QualifiedIdentity,
    #[serde(default)]
    vulnerabilities: Vec<PurlVuln>,
    #[serde(default)]
    advisories: Vec<Advisory>,
}

#[derive(Debug, Deserialize)]
struct Advisory {
    #[serde(default)]
    status: Vec<AdvisoryStatus>,
}

#[derive(Debug, Deserialize)]
struct AdvisoryStatus {
    vulnerability: VulnRef,
    status: String,
}

#[derive(Debug, Deserialize)]
struct VulnRef {
    identifier: String,
    base_score: Option<SelectedScore>,
}

#[derive(Debug, Deserialize)]
struct PurlVuln {
    #[serde(rename = "cve")]
    id: Option<String>,
    #[serde(alias = "vulnerability_id")]
    identifier: Option<String>,
    status: String,
    base_score: Option<SelectedScore>,
}

impl PurlDetailsResponse {
    fn findings(&self, cve: &str) -> impl Iterator<Item = (&str, Option<&SelectedScore>)> {
        self.advisories
            .iter()
            .flat_map(|a| &a.status)
            .filter(move |s| s.vulnerability.identifier == cve)
            .map(|s| (s.status.as_str(), s.vulnerability.base_score.as_ref()))
            .chain(
                self.vulnerabilities
                    .iter()
                    .filter(move |v| {
                        v.id.as_deref() == Some(cve) || v.identifier.as_deref() == Some(cve)
                    })
                    .map(|v| (v.status.as_str(), v.base_score.as_ref())),
            )
    }

    fn score_mismatch(&self, cve: &str, selected: Option<&ExpectedScore>) -> Option<String> {
        self.findings(cve)
            .find_map(|(_, score)| compare_selected_score(selected, score))
    }
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::purl_details::{scenario}"),
        scenario,
        "purl_details",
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
    let expectations = SbomAdvisoriesExpectation::from_fixtures(&inputs.compact, &inputs.detailed)?;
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

            if !resp.identity.matches(&purl) {
                evidence.mismatch(
                    &loc,
                    "purl_details.identity",
                    (&purl, qualified_uuid),
                    &resp.identity,
                );
            }

            for (cve, expected) in &expectations.sboms[file][component_id].vulnerabilities {
                let mut entry = loc.clone();
                entry.cve = Some(cve.clone());
                if let Some((status, _)) = resp.findings(cve).next() {
                    evidence.check_equal(&entry, "purl_details.status", expected.status, status);
                    if let Some(reason) = resp.score_mismatch(cve, expected.selected.as_ref()) {
                        evidence.mismatch(
                            &entry,
                            "purl_details.base_score",
                            &expected.selected,
                            reason,
                        );
                    }
                } else if expected.status == "affected" {
                    evidence.mismatch(&entry, "purl_details.missing_affected", "present", "absent");
                }
            }

            // Absent CVEs must not appear as affected per §5
            for absent in &comp.absent_cves {
                let mut entry = loc.clone();
                entry.cve = Some(absent.clone());
                if resp.findings(absent).next().is_some() {
                    evidence.mismatch(&entry, "purl_details.absent", "absent", "present");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn qualified_identity_requires_valid_purl_and_matching_uuid() {
        let jar: Purl = "pkg:maven/org.example/a@1?type=jar".parse().unwrap();
        let pom: Purl = "pkg:maven/org.example/a@1?type=pom".parse().unwrap();
        assert_ne!(jar.qualifier_uuid(), pom.qualifier_uuid());
        let decode = serde_json::from_value::<QualifiedIdentity>;
        assert!(decode(json!({"purl":jar})).is_err());
        assert!(decode(json!({"purl":"invalid","uuid":jar.qualifier_uuid()})).is_err());
        assert!(
            decode(json!({"purl":jar,"uuid":jar.qualifier_uuid()}))
                .unwrap()
                .matches(&jar)
        );
        assert!(
            !decode(json!({"purl":pom,"uuid":jar.qualifier_uuid()}))
                .unwrap()
                .matches(&pom)
        );
        assert!(
            !decode(json!({"purl":jar,"uuid":pom.qualifier_uuid()}))
                .unwrap()
                .matches(&pom)
        );
    }

    #[test]
    fn selected_score_is_nested_on_every_vulnerability() {
        let cve = "CVE-2023-20863";
        let expected = ExpectedScore {
            advisory: "GHSA-wxqc-pxw9-g2p8".into(),
            version: "3.1".into(),
            score: 7.5,
            severity: "high".into(),
        };
        let score = json!({"type":"3.1","score":7.5,"severity":"high"});
        let status = json!({"status":"affected","vulnerability":{"identifier":cve,"base_score":score},"base_score":score});
        let mut wire = json!({"purl":"pkg:maven/org.springframework/spring-expression@5.3.18","uuid":Uuid::nil(),"advisories":[{"status":[status,status]}]});
        let mismatch = |wire| {
            serde_json::from_value::<PurlDetailsResponse>(wire)
                .unwrap()
                .score_mismatch(cve, Some(&expected))
        };
        assert!(mismatch(wire.clone()).is_none());
        for bad in [
            json!(null),
            json!({"type":"3.1","score":6.5,"severity":"medium"}),
            json!({"type":"3.0","score":7.5,"severity":"high"}),
        ] {
            wire["advisories"][0]["status"][1]["vulnerability"]["base_score"] = bad;
            assert!(mismatch(wire.clone()).is_some());
        }
    }
}
