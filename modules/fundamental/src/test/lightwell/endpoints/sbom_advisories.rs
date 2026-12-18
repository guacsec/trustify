//! One endpoint, two independently registered request profiles.
//! Follow `run` → `check_scenario` → `check_response` to read the complete test flow.

use std::collections::{BTreeMap, BTreeSet};

use actix_web::test::TestRequest;
use anyhow::Context;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::test::lightwell::{
    compare,
    evidence::{EvidenceCollector, Finding, FindingClass},
    expected::{ExpectedComponent, ExpectedVulnerability, SbomAdvisoriesExpectation},
    setup::{SourceVectors, caller_with_patterns, ingest_scenario},
};

mod response;
use response::{Advisory, Status, decode_response};

#[derive(Clone, Copy)]
pub enum Profile {
    Active,
    Resolved,
}

impl Profile {
    pub const ALL: [Self; 2] = [Self::Active, Self::Resolved];

    pub fn name(self) -> &'static str {
        match self {
            Self::Active => "sbom_advisories_active",
            Self::Resolved => "sbom_advisories_resolved",
        }
    }

    fn query(self) -> &'static str {
        match self {
            Self::Active => "",
            Self::Resolved => "?include_resolved=true",
        }
    }

    fn includes(self, expected: &ExpectedVulnerability) -> bool {
        matches!(self, Self::Resolved) || expected.status == "affected"
    }
}

pub async fn run(ctx: &TrustifyContext, scenario: &str, profile: Profile) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::{}::{scenario}", profile.name()),
        scenario,
        profile.name(),
    );
    let result = check_scenario(ctx, scenario, profile, &mut evidence).await;
    if let Err(error) = &result
        && !evidence.has_failures()
    {
        evidence.record_error(FindingClass::SetupError, format!("{error:#}"));
    }
    evidence.finish(result)
}

async fn check_scenario(
    ctx: &TrustifyContext,
    scenario: &str,
    profile: Profile,
    evidence: &mut EvidenceCollector,
) -> anyhow::Result<()> {
    let inputs = ingest_scenario(ctx, scenario, evidence).await?;
    let expected = SbomAdvisoriesExpectation::from_fixtures(&inputs.compact, &inputs.detailed)
        .inspect_err(|e| evidence.record_error(FindingClass::FixtureError, format!("{e:#}")))?;
    let app = caller_with_patterns(ctx, inputs.recommend_patterns).await?;
    for (file, uuid) in &inputs.sbom_file_to_uuid {
        let components = expected
            .sboms
            .get(file)
            .context("ingested SBOM missing from expectations")?;
        let path = format!("/api/v3/sbom/urn:uuid:{uuid}/advisory{}", profile.query());
        let response = app
            .call_service(TestRequest::get().uri(&path).to_request())
            .await;
        let status = response.status().as_u16();
        let body = actix_web::test::read_body(response).await;
        let Some((location, advisories)) = decode_response(evidence, file, &path, status, &body)
        else {
            continue;
        };
        check_response(
            evidence,
            &location,
            profile,
            components,
            &advisories,
            &inputs.source_vectors,
        );
    }
    Ok(())
}

/// Each step checks one contract. Actual values are never filled in from expectations.
fn check_response(
    evidence: &mut EvidenceCollector,
    location: &Finding,
    profile: Profile,
    components: &BTreeMap<String, ExpectedComponent>,
    advisories: &[Advisory],
    sources: &SourceVectors,
) {
    let findings = match_findings(evidence, location, profile, components, advisories);
    check_statuses_and_scores(evidence, &findings, sources);
    check_component_findings(evidence, location, profile, components, &findings);
    check_providers(evidence, location, components, &findings);
}

// References to a returned finding and its fixture entry; no reconstructed API result.
struct MatchedFinding<'a> {
    component_id: &'a str,
    advisory: &'a Advisory,
    status: &'a Status,
    expected: &'a ExpectedVulnerability,
    location: Finding,
}

fn match_findings<'a>(
    evidence: &mut EvidenceCollector,
    location: &Finding,
    profile: Profile,
    components: &'a BTreeMap<String, ExpectedComponent>,
    advisories: &'a [Advisory],
) -> Vec<MatchedFinding<'a>> {
    let mut matched = Vec::new();
    let mut seen = BTreeSet::new();
    for advisory in advisories {
        evidence.check_equal(
            location,
            "advisory.status",
            &false,
            &advisory.status.is_empty(),
        );
        for status in &advisory.status {
            let mut entry = location.clone();
            entry.cve = Some(status.identifier.clone());
            entry.advisory_identity = Some(format!(
                "{} [{}] context={:?}",
                advisory.identifier, advisory.uuid, status.context
            ));
            evidence.check_equal(&entry, "packages", &false, &status.packages.is_empty());
            for package in &status.packages {
                entry.component_ref = Some(package.id.clone());
                // Do not leak a previous package's PURL into an unknown-component diagnostic.
                entry.qualified_purl = None;
                let Some(component) = components.get(&package.id) else {
                    evidence.mismatch(
                        &entry,
                        "component.unexpected",
                        components.keys(),
                        &package.id,
                    );
                    continue;
                };
                entry.qualified_purl = Some(component.purl.to_string());
                let expected_identity =
                    vec![(component.purl.to_string(), component.purl.qualifier_uuid())];
                let actual_identity: Vec<_> = package
                    .purl
                    .iter()
                    .map(|p| (p.purl.to_string(), p.uuid))
                    .collect();
                evidence.check_equal(
                    &entry,
                    "component.purl",
                    &expected_identity,
                    &actual_identity,
                );
                let Some(expected) = component.vulnerabilities.get(&status.identifier) else {
                    let check = if component.absent_cves.contains(&status.identifier) {
                        "cve.absent"
                    } else {
                        "cve.unexpected"
                    };
                    evidence.mismatch(&entry, check, "absent", &status.identifier);
                    continue;
                };
                if !profile.includes(expected) {
                    evidence.mismatch(
                        &entry,
                        "finding.unexpected_active",
                        "no active finding for component",
                        &status.status,
                    );
                    continue;
                }
                let key = (
                    advisory.uuid,
                    &status.identifier,
                    &status.status,
                    &package.id,
                    status
                        .context
                        .as_ref()
                        .unwrap_or(&serde_json::Value::Null)
                        .to_string(),
                );
                if !seen.insert(key) {
                    evidence.mismatch(
                        &entry,
                        "finding.duplicate",
                        "one finding per identity/context",
                        "duplicate",
                    );
                }
                matched.push(MatchedFinding {
                    component_id: &package.id,
                    advisory,
                    status,
                    expected,
                    location: entry.clone(),
                });
            }
        }
    }
    matched
}

fn check_statuses_and_scores(
    evidence: &mut EvidenceCollector,
    findings: &[MatchedFinding<'_>],
    sources: &SourceVectors,
) {
    // Severity and status derive from the selected score via rule B: highest CVSS version, then highest score.
    // If counts/scores diverge, the root cause may be the existing high-version/high-cvss selection bug in the application.
    for finding in findings {
        let MatchedFinding {
            advisory,
            status,
            expected,
            location,
            ..
        } = finding;
        evidence.check_equal(location, "status", expected.status, status.status.as_str());
        let kind = advisory
            .labels
            .get("type")
            .map(String::as_str)
            .unwrap_or_default();
        let identity = (advisory.identifier.clone(), kind.to_string());
        if !expected.allowed_advisories.contains(&identity) {
            evidence.mismatch(
                location,
                "advisory.identity",
                &expected.allowed_advisories,
                &identity,
            );
        } else {
            // A recognized identity must not borrow another source's score evidence.
            evidence.check_equal(
                location,
                "advisory.document_id",
                &advisory.identifier,
                &advisory.document_id,
            );
        }
        let native =
            expected.native_scores_for(&advisory.identifier, &advisory.document_id, kind, sources);
        if let Some(reason) = compare::compare_native_scores(&native, &status.scores) {
            evidence.mismatch(location, "scores.native", &native, reason);
        }
        if let Some(reason) =
            compare::compare_selected_score(expected.selected.as_ref(), status.base_score.as_ref())
        {
            evidence.mismatch(location, "scores.selected", &expected.selected, reason);
        }
    }
}

fn component_location(
    location: &Finding,
    id: &str,
    component: &ExpectedComponent,
    cve: &str,
) -> Finding {
    let mut entry = location.clone();
    entry.component_ref = Some(id.into());
    entry.qualified_purl = Some(component.purl.to_string());
    entry.cve = Some(cve.into());
    entry
}

fn check_component_findings(
    evidence: &mut EvidenceCollector,
    location: &Finding,
    profile: Profile,
    components: &BTreeMap<String, ExpectedComponent>,
    findings: &[MatchedFinding<'_>],
) {
    for (id, component) in components {
        for (cve, expected) in &component.vulnerabilities {
            if !profile.includes(expected) {
                continue;
            }
            let entry = component_location(location, id, component, cve);
            let records: Vec<_> = findings
                .iter()
                .filter(|f| f.component_id == id && f.status.identifier == *cve)
                .collect();
            if records.is_empty() {
                evidence.mismatch(&entry, "finding.missing", expected.status, "absent");
                continue;
            }
            if expected.applied && !records.iter().any(|f| f.advisory.is_lightwell()) {
                evidence.mismatch(
                    &entry,
                    "applied.evidence",
                    "Lightwell advisory",
                    "no Lightwell evidence",
                );
            }
            // Resolved records may retain historical fixed bounds; those are not upgrade offers.
            if expected.status == "affected" {
                check_fix_versions(evidence, &entry, &records, false, &expected.upstream_fixes);
                check_fix_versions(evidence, &entry, &records, true, &expected.lightwell_fixes);
            }
        }
    }
}

fn check_fix_versions(
    evidence: &mut EvidenceCollector,
    location: &Finding,
    records: &[&MatchedFinding<'_>],
    lightwell: bool,
    expected: &[String],
) {
    let mut actual = BTreeSet::new();
    for finding in records
        .iter()
        .filter(|f| f.advisory.is_lightwell() == lightwell)
    {
        let versions = &finding.status.fixed_versions;
        let distinct: BTreeSet<_> = versions.iter().cloned().collect();
        if distinct.len() != versions.len() {
            evidence.mismatch(
                location,
                "fixes.duplicate",
                "unique fix versions per record",
                versions,
            );
        }
        if lightwell {
            // Check order within each returned list, not the order of advisory records.
            let ordered: Vec<_> = expected
                .iter()
                .filter(|v| distinct.contains(*v))
                .cloned()
                .collect();
            evidence.check_equal(location, "fixes.lightwell_order", &ordered, versions);
        }
        actual.extend(distinct);
    }
    let expected = expected.iter().cloned().collect();
    let check = if lightwell {
        "fixes.lightwell"
    } else {
        "fixes.upstream"
    };
    evidence.check_equal(location, check, &expected, &actual);
}

fn check_providers(
    evidence: &mut EvidenceCollector,
    location: &Finding,
    components: &BTreeMap<String, ExpectedComponent>,
    findings: &[MatchedFinding<'_>],
) {
    // Source identities in the fixture tab belong to an SBOM/CVE, not one component.
    let active: BTreeMap<_, _> = components
        .values()
        .flat_map(|c| &c.vulnerabilities)
        .filter(|(_, v)| v.status == "affected")
        .collect();
    for (cve, expected) in active {
        let mut entry = location.clone();
        entry.cve = Some(cve.clone());
        for (lightwell, providers) in [
            (false, &expected.sources),
            (true, &expected.lightwell_remediation),
        ] {
            let actual: BTreeSet<_> = findings
                .iter()
                .filter(|f| {
                    f.status.identifier == *cve
                        && f.status.status == "affected"
                        && f.advisory.is_lightwell() == lightwell
                })
                .map(|f| f.advisory.identifier.clone())
                .collect();
            evidence.check_equal(&entry, "advisory.providers", providers, &actual);
        }
    }
}

#[cfg(test)]
mod tests;
