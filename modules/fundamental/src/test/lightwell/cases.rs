//! Coverage inventory, not executable fixture assertions. Unimplemented surfaces stay explicit.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoverageClass {
    DirectResponse,
    SourceEntry,
    NotCovered,
}

use CoverageClass::{DirectResponse, NotCovered, SourceEntry};

struct CoverageEntry {
    field: &'static str,
    owner: &'static str,
    class: CoverageClass,
}

const fn entry(field: &'static str, owner: &'static str, class: CoverageClass) -> CoverageEntry {
    CoverageEntry {
        field,
        owner,
        class,
    }
}

// Keep this table about actual endpoint checks, not claims that all README cases execute.
const COVERAGE: &[CoverageEntry] = &[
    entry(
        "affected_membership",
        "sbom_advisories_active",
        DirectResponse,
    ),
    entry("scores.native", "sbom_advisories_active", SourceEntry),
    entry("scores.selected", "sbom_advisories_active", DirectResponse),
    entry("fixes.lightwell", "sbom_advisories_active", SourceEntry),
    entry("fixes.upstream", "sbom_advisories_active", SourceEntry),
    entry("absent_cves", "sbom_advisories_active", SourceEntry),
    entry(
        "resolved_membership",
        "sbom_advisories_resolved",
        DirectResponse,
    ),
    entry(
        "status_per_component",
        "sbom_advisories_resolved",
        DirectResponse,
    ),
    entry("applied.evidence", "sbom_advisories_resolved", SourceEntry),
    entry(
        "unexpected_findings",
        "sbom_advisories_resolved",
        DirectResponse,
    ),
    entry("severity_counts", "sbom_list", NotCovered),
    entry("total", "sbom_list", NotCovered),
    entry("rows", "recommend_report", NotCovered),
    entry("status", "recommend_report", NotCovered),
    entry("recommendations", "recommend", NotCovered),
    entry("vulnerability.base_score", "purl_details", NotCovered),
    entry("base_score", "vulnerability_details", NotCovered),
    entry("identity", "sbom_packages", NotCovered),
    entry("identity", "purl_list", NotCovered),
];

#[test]
fn coverage_is_explicit_and_only_claims_implemented_profiles() {
    use super::endpoints::sbom_advisories::Profile;
    use std::collections::BTreeSet;

    let implemented: BTreeSet<_> = Profile::ALL.iter().map(|p| p.name()).collect();
    let expected_pending: BTreeSet<_> = [
        "sbom_list",
        "recommend_report",
        "recommend",
        "purl_details",
        "vulnerability_details",
        "sbom_packages",
        "purl_list",
    ]
    .into();
    let mut keys = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut pending = BTreeSet::new();
    for entry in COVERAGE {
        assert!(!entry.field.is_empty());
        assert!(
            keys.insert((entry.owner, entry.field)),
            "duplicate coverage entry"
        );
        if entry.class == NotCovered {
            pending.insert(entry.owner);
        } else {
            covered.insert(entry.owner);
        }
    }
    assert_eq!(covered, implemented);
    assert_eq!(pending, expected_pending);
}
