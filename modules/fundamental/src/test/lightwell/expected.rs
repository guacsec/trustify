//! Translate fixture rules once, before comparing any response. Never repair actual data here.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use anyhow::Context;
use trustify_common::purl::Purl;

use super::{fixture, setup::SourceVectors};

pub struct SbomAdvisoriesExpectation {
    pub sboms: BTreeMap<String, BTreeMap<String, ExpectedComponent>>,
}

#[derive(Debug, Clone)]
pub struct ExpectedComponent {
    pub purl: Purl,
    pub vulnerabilities: BTreeMap<String, ExpectedVulnerability>,
    pub absent_cves: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct ExpectedVulnerability {
    pub status: &'static str,
    pub applied: bool,
    pub lightwell_fixes: Vec<String>,
    pub upstream_fixes: Vec<String>,
    // These source sets are SBOM/CVE-wide; status and fixes remain component-specific.
    pub sources: BTreeSet<String>,
    pub lightwell_remediation: BTreeSet<String>,
    pub native_scores: BTreeMap<String, Vec<fixture::Score>>,
    pub selected: Option<ExpectedScore>,
    pub allowed_advisories: BTreeSet<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct ExpectedScore {
    pub advisory: String,
    pub version: String,
    pub score: f64,
    pub severity: String,
}

impl SbomAdvisoriesExpectation {
    pub fn from_fixtures(
        compact: &fixture::ExpectedCompact,
        detailed: &fixture::ExpectedDetailed,
    ) -> anyhow::Result<Self> {
        let mut sboms = BTreeMap::new();
        for (file, components) in &compact.sboms {
            let tab = detailed
                .sboms
                .get(file)
                .with_context(|| format!("{file}: missing detailed SBOM"))?;
            let mut expected_components = BTreeMap::new();
            for (id, component) in components {
                let mut vulnerabilities = BTreeMap::new();
                for (cve, verdict) in &component.vulnerabilities {
                    let details = detailed.vulnerabilities.get(cve).with_context(|| {
                        format!("{file}/{id}/{cve}: missing detailed vulnerability")
                    })?;
                    let expected = ExpectedVulnerability::from_fixture(
                        verdict,
                        details,
                        compact.scores.get(cve),
                        tab.vulnerabilities_tab
                            .rows
                            .iter()
                            .find(|row| row.id == *cve),
                    )
                    .with_context(|| format!("{file}/{id}/{cve}: invalid expectation"))?;
                    vulnerabilities.insert(cve.clone(), expected);
                }
                expected_components.insert(
                    id.clone(),
                    ExpectedComponent {
                        purl: Purl::from_str(&component.purl)
                            .with_context(|| format!("{file}/{id}: invalid fixture PURL"))?,
                        vulnerabilities,
                        absent_cves: component.absent_cves.iter().cloned().collect(),
                    },
                );
            }
            sboms.insert(file.clone(), expected_components);
        }
        Ok(Self { sboms })
    }
}

impl ExpectedVulnerability {
    fn from_fixture(
        verdict: &fixture::VulnExpected,
        details: &fixture::DetailedVulnerability,
        scores: Option<&fixture::CveScores>,
        row: Option<&fixture::TabRow>,
    ) -> anyhow::Result<Self> {
        let native_scores = scores.map(|s| s.by_advisory.clone()).unwrap_or_default();
        let selected = details
            .scores
            .as_ref()
            .and_then(|s| s.selected.as_ref())
            .map(|selection| selected_score(selection, &native_scores))
            .transpose()?;
        let mut allowed_advisories = BTreeSet::new();
        if let Some(related) = &details.related_advisories {
            for advisory in &related.upstream {
                allowed_advisories.insert((advisory.id.clone(), advisory.advisory_type.clone()));
            }
            for id in &related.remediation {
                allowed_advisories.insert((id.clone(), "osv".into()));
            }
        }
        Ok(Self {
            status: wire_status(verdict),
            applied: verdict.display.as_deref() == Some("Applied"),
            lightwell_fixes: verdict.lw_fixed.clone(),
            upstream_fixes: verdict.upstream_fixed.clone(),
            sources: row
                .map(|r| r.sources.iter().cloned().collect())
                .unwrap_or_default(),
            lightwell_remediation: row
                .map(|r| r.lightwell_remediation.iter().cloned().collect())
                .unwrap_or_default(),
            native_scores,
            selected,
            allowed_advisories,
        })
    }

    /// A CVE document and a CSAF document can share an ID but publish different vectors.
    /// A returned identifier alias does not change which document supplied the score.
    pub fn native_scores_for(
        &self,
        identifier: &str,
        document_id: &str,
        kind: &str,
        sources: &SourceVectors,
    ) -> Vec<fixture::Score> {
        let document = (document_id.to_string(), kind.to_string());
        let identity = if sources.contains_key(&document) {
            document
        } else {
            (identifier.to_string(), kind.to_string())
        };
        let mut scores = self
            .native_scores
            .get(&identity.0)
            .cloned()
            .unwrap_or_default();
        if let Some(vectors) = sources.get(&identity) {
            scores.retain(|s| s.vector.as_ref().is_none_or(|v| vectors.contains(v)));
        }
        scores
    }
}

pub(super) fn selected_score(
    selection: &fixture::SelectedScore,
    native: &BTreeMap<String, Vec<fixture::Score>>,
) -> anyhow::Result<ExpectedScore> {
    let scores = native
        .get(&selection.advisory)
        .context("selected advisory has no score evidence")?;
    let score = scores
        .iter()
        .filter(|s| s.version == selection.version)
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .context("selected CVSS version has no evidence")?;
    Ok(ExpectedScore {
        advisory: selection.advisory.clone(),
        version: score.version.clone(),
        score: score.score,
        severity: score.severity.clone(),
    })
}

// This is the fixture's explicit wire-status contract, not a fallback for missing API findings.
fn wire_status(verdict: &fixture::VulnExpected) -> &'static str {
    match (verdict.status.as_str(), verdict.display.as_deref()) {
        ("affected", _) => "affected",
        ("fixed", Some(display)) if display.contains("Not affected") => "not_affected",
        ("fixed", _) => "fixed",
        _ => "unknown",
    }
}
