//! JSON fixture shapes. These describe expectations, not API responses.
//! Only `ExactReportAssertionRow` is an exact wire-independent row contract.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---- compact expected-remediation.json (ordinary) -------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ExpectedCompact {
    pub policy: String,
    pub advisories: Vec<String>,
    pub sboms: BTreeMap<String, BTreeMap<String, ComponentExpected>>,
    #[serde(default)]
    pub scores: BTreeMap<String, CveScores>,
    pub pages: Pages,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ComponentExpected {
    pub purl: String,
    #[serde(default)]
    pub applied_fixes: BTreeMap<String, String>,
    pub remediation_report: RemediationReport,
    #[serde(default)]
    pub vulnerabilities: BTreeMap<String, VulnExpected>,
    #[serde(default)]
    pub absent_cves: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RemediationReport {
    pub status: String,
    #[serde(default)]
    pub fixed_version: Option<String>,
    #[serde(default)]
    pub remediated_cves: Vec<String>,
    #[serde(default)]
    pub unremediated_cves: Vec<String>,
    #[serde(default)]
    pub recommendations: Vec<Recommendation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Recommendation {
    pub version: String,
    #[serde(default)]
    pub fixes: Vec<String>,
    #[serde(default)]
    pub carries: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct VulnExpected {
    pub status: String,
    #[serde(default)]
    pub lw_fixed: Vec<String>,
    #[serde(default)]
    pub upstream_fixed: Vec<String>,
    #[serde(default)]
    pub display: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CveScores {
    #[serde(default)]
    pub base_score: Option<Score>,
    #[serde(default)]
    pub by_advisory: BTreeMap<String, Vec<Score>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Score {
    pub score: f64,
    pub severity: String,
    pub version: String,
    #[serde(default)]
    pub vector: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Pages {
    #[serde(default)]
    pub sbom_list: BTreeMap<String, SeverityCounts>,
    pub remediation_report: CompactReport,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CompactReport {
    pub impact_summary: ImpactSummary,
    pub sboms: BTreeMap<String, SbomSummary>,
    pub packages: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SbomSummary {
    pub addressable_packages: usize,
    pub vulnerability_count: usize,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SeverityCounts {
    #[serde(default)]
    pub critical: u64,
    #[serde(default)]
    pub high: u64,
    #[serde(default)]
    pub medium: u64,
    #[serde(default)]
    pub low: u64,
    #[serde(default)]
    pub none: u64,
    #[serde(default)]
    pub unknown: u64,
    #[serde(default)]
    pub total: u64,
}

// ---- detailed expected-remediation-detailed.json --------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ExpectedDetailed {
    #[serde(rename = "_format")]
    pub format: Option<String>,
    pub policy: String,
    pub advisories: Vec<String>,
    pub inputs: Inputs,
    #[serde(default)]
    pub version_order: BTreeMap<String, VersionOrder>,
    pub sboms: BTreeMap<String, DetailedSbom>,
    #[serde(default)]
    pub packages: BTreeMap<String, BTreeMap<String, DetailedPackage>>,
    #[serde(default)]
    pub vulnerabilities: BTreeMap<String, DetailedVulnerability>,
    pub remediation_report: DetailedRemediationReport,
    #[serde(default)]
    pub cases: Vec<DetailedCase>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Inputs {
    pub lightwell_advisories: Vec<LightwellAdvisory>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LightwellAdvisory {
    pub id: String,
    pub file: String,
    pub purl: String,
    pub backport_base_version: String,
    pub remediated_version: String,
    pub cves: Vec<String>,
    pub withdrawn: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VersionOrder {
    pub scheme: String,
    pub ascending: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedSbom {
    #[serde(default)]
    pub sbom_list: BTreeMap<String, u64>,
    #[serde(default)]
    pub vulnerabilities_tab: VulnerabilitiesTab,
    #[serde(default)]
    pub components: BTreeMap<String, ComponentRef>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct VulnerabilitiesTab {
    #[serde(default)]
    pub donut: BTreeMap<String, u64>,
    #[serde(default)]
    pub rows: Vec<TabRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TabRow {
    pub id: String,
    pub severity: String,
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub lightwell_remediation: Vec<String>,
    #[serde(default)]
    pub affected_dependencies: u64,
    #[serde(default)]
    pub remediations: u64,
    #[serde(default)]
    pub fixes: BTreeMap<String, TabFixes>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TabFixes {
    #[serde(default)]
    pub vendor: Vec<String>,
    #[serde(default)]
    pub upstream: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ComponentRef {
    pub package: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedPackage {
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub vulnerabilities: BTreeMap<String, VulnExpected>,
    #[serde(default)]
    pub package_list: Option<PackageList>,
    #[serde(default)]
    pub package_details: Vec<PackageDetailRow>,
    #[serde(default)]
    pub recommend: Vec<DetailedRecommendRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PackageList {
    #[serde(default)]
    pub vulnerabilities: BTreeMap<String, u64>,
    #[serde(default)]
    pub remediations: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PackageDetailRow {
    pub id: String,
    pub severity: String,
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub vendor: Vec<String>,
    #[serde(default)]
    pub upstream: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedRecommendRow {
    pub version: String,
    #[serde(default, rename = "Fixed")]
    pub fixed: Vec<String>,
    #[serde(default)]
    pub fixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedVulnerability {
    #[serde(default)]
    pub scores: Option<DetailedScores>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub related_advisories: Option<RelatedAdvisories>,
    #[serde(default)]
    pub related_sboms: Vec<RelatedSbom>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedScores {
    #[serde(default)]
    pub selected: Option<SelectedScore>,
    #[serde(default)]
    pub by_advisory: BTreeMap<String, Vec<DetailedScore>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SelectedScore {
    pub advisory: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedScore {
    #[serde(default)]
    pub score: Option<f64>,
    pub version: String,
    pub severity: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RelatedAdvisories {
    #[serde(default)]
    pub upstream: Vec<RelatedAdvisoryId>,
    #[serde(default)]
    pub remediation: Vec<String>,
    #[serde(default)]
    pub withdrawn: Vec<WithdrawnReference>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawnReference {
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub withdrawn: time::OffsetDateTime,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelatedAdvisoryId {
    pub id: String,
    #[serde(rename = "type")]
    pub advisory_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelatedSbom {
    pub sbom: String,
    pub status: String,
    #[serde(default)]
    pub components: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedRemediationReport {
    pub impact_summary: ImpactSummary,
    pub rows: Vec<ReportRow>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ImpactSummary {
    pub sboms_with_recommendations: usize,
    pub addressable_packages: usize,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct ReportRow {
    pub purl: String,
    pub recommended_purl: String,
    pub status: String,
    #[serde(default)]
    pub advisory_id: Option<String>,
    #[serde(default)]
    pub vulnerabilities: Vec<String>,
    #[serde(default)]
    pub found_in: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetailedCase {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub covers: Vec<String>,
    #[serde(default)]
    pub assertions: Vec<Assertion>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind")]
pub enum Assertion {
    #[serde(rename = "absent")]
    Absent {
        purls: Vec<String>,
        cve: String,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "lw_fixed_empty")]
    LwFixedEmpty {
        purls: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "lw_fixed_excludes")]
    LwFixedExcludes {
        purls: Vec<String>,
        #[serde(default)]
        builds: Option<Vec<String>>,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "never_offered")]
    NeverOffered {
        build: String,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "no_lightwell")]
    NoLightwell {
        purls: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "not_counted")]
    NotCounted {
        pages: Vec<String>,
        sbom: String,
        cves: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "not_recommended")]
    NotRecommended {
        build: String,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "not_related")]
    NotRelated {
        cve: String,
        advisory: String,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "recommend_empty")]
    RecommendEmpty {
        purls: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "remediations")]
    Remediations {
        purl: String,
        count: u64,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "report_has_row")]
    ReportHasRow {
        purl: String,
        row: ReportAssertionRow,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "report_no_rows")]
    ReportNoRows {
        purls: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "report_rows_equal")]
    ReportRowsEqual {
        purl: String,
        rows: Vec<ExactReportAssertionRow>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "report_rows_not_only")]
    ReportRowsNotOnly {
        purl: String,
        recommended: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "report_status")]
    ReportStatus {
        purls: Vec<String>,
        status: String,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "sbom_total")]
    SbomTotal {
        sbom: String,
        total: u64,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "tab_sources")]
    TabSources {
        sbom: String,
        count: u64,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "unremediated_includes")]
    UnremediatedIncludes {
        purl: String,
        cves: Vec<String>,
        #[serde(default)]
        why: Option<String>,
    },
    #[serde(rename = "vuln")]
    Vuln {
        #[serde(default)]
        purl: Option<String>,
        #[serde(default)]
        purls: Option<Vec<String>>,
        #[serde(default)]
        cve: Option<String>,
        #[serde(default)]
        cves: Option<Vec<String>>,
        expect: VulnExpect,
        #[serde(default)]
        why: Option<String>,
    },
}

/// Complete rows for report_rows_equal; unlike report_has_row, no field is optional.
/// Supports both old (`recommended` version string) and new (`recommended_purl` full PURL) shapes.
#[derive(Debug, Clone, Serialize)]
pub struct ExactReportAssertionRow {
    pub recommended: Option<String>,
    pub recommended_purl: Option<String>,
    #[serde(default)]
    pub status: Option<ReportRowStatus>,
    pub advisory_id: String,
    pub vulnerabilities: Vec<String>,
    pub found_in: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawExactReportAssertionRow {
    #[serde(default)]
    pub recommended: Option<String>,
    #[serde(default)]
    pub recommended_purl: Option<String>,
    #[serde(default)]
    pub status: Option<ReportRowStatus>,
    pub advisory_id: String,
    pub vulnerabilities: Vec<String>,
    pub found_in: Vec<String>,
}

impl<'de> Deserialize<'de> for ExactReportAssertionRow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawExactReportAssertionRow::deserialize(deserializer)?;
        match (&raw.recommended, &raw.recommended_purl) {
            (Some(_), Some(_)) => Err(serde::de::Error::custom(
                "row must have exactly one of recommended or recommended_purl",
            )),
            (None, None) => Err(serde::de::Error::custom(
                "row missing recommended/recommended_purl",
            )),
            _ => Ok(Self {
                recommended: raw.recommended,
                recommended_purl: raw.recommended_purl,
                status: raw.status,
                advisory_id: raw.advisory_id,
                vulnerabilities: raw.vulnerabilities,
                found_in: raw.found_in,
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportRowStatus {
    Recommended,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportAssertionRow {
    pub recommended: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub advisory_id: Option<String>,
    #[serde(default)]
    pub vulnerabilities: Option<Vec<String>>,
    #[serde(default)]
    pub found_in: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VulnExpect {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub display: Option<String>,
    #[serde(default)]
    pub lw_fixed: Option<Vec<String>>,
    #[serde(default)]
    pub upstream_fixed: Option<Vec<String>>,
}
