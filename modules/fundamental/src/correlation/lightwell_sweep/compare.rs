//! Comparison of a scenario's API snapshots with its `expected-remediation-detailed.json`.
//!
//! Each scenario is read twice: a baseline snapshot with the upstream records and SBOMs only,
//! then a full snapshot after the Lightwell records are added to the same database. Every
//! difference between the full snapshot and the expected file is reported with its scenario,
//! PURL or SBOM, CVE, field, expected and actual value, and classified:
//!
//! * [`Class::InScope`]: Lightwell resolution is wrong, or the difference cannot be attributed
//!   elsewhere. Any such difference fails the scenario.
//! * [`Class::Baseline`]: the full snapshot shows the same value as the baseline, in a field the
//!   Lightwell records must not change (upstream correlation, upstream fixed versions, scores,
//!   upstream advisory references), so the difference exists without Lightwell.
//! * [`Class::OutOfScope`]: the Recommendation endpoint and the remediation report, which
//!   TC-7959 leaves unchanged.
//! * [`Class::Decision`]: an agreed rule that differs from the expected file. Each one replaces
//!   the expected value at its exact location by the agreed alternative before comparing, so the
//!   alternative is asserted (a snapshot still showing the expected file's value fails) and
//!   nothing else at that location is waived. It is recognized from the scenario's own records
//!   rather than listed by hand, and reported as a decision once the alternative holds:
//!   - a withdrawn record stays listed among the related advisories of every CVE it names
//!     (withdrawal removes it as fix evidence, not as a reference; decided 2026-12-15);
//!   - an unlisted build carries its line's fix (decided 2026-12-17): the installed version is no
//!     recorded fix but an active record's literal fix prefix followed by a terminal number at or
//!     above that record's, on the same package, and the record names the CVE. The build is then
//!     not affected by the CVE in its package details, absent from that CVE's SBOM row (the row
//!     is dropped once no other component remains), and its SBOMs are listed `fixed` under the
//!     CVE's related SBOMs; the counts derived from those rows drop the CVE.
//!
//! Assertions on the remediation report and the Recommendation endpoint (AC5) are not compared:
//! [`not_evaluated`] records each one by scenario, case and kind, apart from the differences. An
//! assertion kind the harness does not know, including an unfamiliar `report_*` one, is an
//! in-scope difference.
//!
//! Every installed Lightwell build, listed or not, is offered only later builds of its own line.
//!
//! Fixed versions are split: the baseline's fixed versions are the upstream ones, the remainder
//! of the full snapshot's are Lightwell's, so each part is classified on its own.
//!
//! Counts derived from per-CVE values (the Package and SBOM list rows, the asserted totals) are
//! classified from exactly the CVEs whose contribution differs, each by its own difference: one
//! CVE's baseline difference never explains another CVE's change. The SBOM list must also agree
//! with the SBOM's own affected rows (one count per CVE at its highest severity across the
//! advisories), independently of the expected file.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// How a difference is classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Class {
    InScope,
    Baseline,
    OutOfScope,
    Decision,
}

/// One difference between the full snapshot and the expected file.
#[derive(Clone, Debug, Serialize)]
pub(super) struct Difference {
    pub(super) scenario: String,
    pub(super) class: Class,
    pub(super) field: String,
    pub(super) purl: Option<String>,
    pub(super) sbom: Option<String>,
    pub(super) cve: Option<String>,
    pub(super) expected: Value,
    pub(super) actual: Value,
    pub(super) reason: String,
}

/// The known assertion kinds the sweep does not evaluate, with the surface each one asserts on.
/// TC-7959 leaves those surfaces unchanged (AC5), so their assertions are recorded by
/// [`not_evaluated`] instead of being compared. Any other kind, including an unfamiliar
/// `report_*` one, is unknown and fails the scenario.
const NOT_EVALUATED: &[(&str, &str)] = &[
    ("report_has_row", "remediation report"),
    ("report_no_rows", "remediation report"),
    ("report_rows_equal", "remediation report"),
    ("report_rows_not_only", "remediation report"),
    ("report_status", "remediation report"),
    ("unremediated_includes", "remediation report"),
    ("recommend_empty", "recommendation endpoint"),
    ("not_recommended", "recommendation endpoint"),
];

/// The surface of a known assertion kind that is not evaluated.
fn not_evaluated_surface(kind: &str) -> Option<&'static str> {
    NOT_EVALUATED
        .iter()
        .find_map(|(known, surface)| (*known == kind).then_some(*surface))
}

/// An expected-file assertion that was recorded but not evaluated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct NotEvaluated {
    pub(super) scenario: String,
    pub(super) case: String,
    pub(super) kind: String,
    pub(super) surface: &'static str,
}

/// Every assertion of the expected file whose kind is known but not evaluated, by scenario, case
/// and kind. These are not API differences and are counted apart from them.
pub(super) fn not_evaluated(scenario: &str, expected: &Value) -> Vec<NotEvaluated> {
    let mut found = Vec::new();
    for case in expected["cases"].as_array().into_iter().flatten() {
        for assertion in case["assertions"].as_array().into_iter().flatten() {
            let kind = assertion["kind"].as_str().unwrap_or_default();
            if let Some(surface) = not_evaluated_surface(kind) {
                found.push(NotEvaluated {
                    scenario: scenario.to_string(),
                    case: case["id"].as_str().unwrap_or_default().to_string(),
                    kind: kind.to_string(),
                    surface,
                });
            }
        }
    }
    found
}

/// The inputs of one comparison.
pub(super) struct Inputs<'a> {
    pub(super) scenario: &'a str,
    pub(super) expected: &'a Value,
    pub(super) full: &'a Value,
    pub(super) baseline: &'a Value,
    /// The Lightwell records whose document sets `withdrawn`, with the CVEs each names.
    pub(super) withdrawn: &'a BTreeMap<String, BTreeSet<String>>,
    /// The fixes of the active (not withdrawn) Lightwell records.
    pub(super) line_fixes: &'a [LineFix],
}

/// One active Lightwell record's fixed version for a package, with the CVEs it names.
#[derive(Clone, Debug)]
pub(super) struct LineFix {
    /// The package PURL, without version.
    pub(super) package: String,
    pub(super) fixed: String,
    pub(super) cves: BTreeSet<String>,
}

/// The CVEs a Lightwell record document names in its `upstream` array.
fn record_cves(record: &Value) -> BTreeSet<String> {
    strings(&record["upstream"])
        .into_iter()
        .filter(|id| id.starts_with("CVE-"))
        .collect()
}

/// The fixed versions of the active (not withdrawn) Lightwell record documents, per package.
pub(super) fn line_fixes(records: &[Value]) -> Vec<LineFix> {
    let mut result = Vec::new();
    for record in records
        .iter()
        .filter(|record| record["withdrawn"].is_null())
    {
        let cves = record_cves(record);
        for affected in record["affected"].as_array().into_iter().flatten() {
            let Some(package) = affected["package"]["purl"].as_str() else {
                continue;
            };
            for event in affected["ranges"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|range| range["events"].as_array().into_iter().flatten())
            {
                if let Some(fixed) = event["fixed"].as_str() {
                    result.push(LineFix {
                        package: package.to_string(),
                        fixed: fixed.to_string(),
                        cves: cves.clone(),
                    });
                }
            }
        }
    }
    result
}

/// The withdrawn Lightwell record documents, with the CVEs each names.
pub(super) fn withdrawn(records: &[Value]) -> BTreeMap<String, BTreeSet<String>> {
    records
        .iter()
        .filter(|record| !record["withdrawn"].is_null())
        .filter_map(|record| Some((record["id"].as_str()?.to_string(), record_cves(record))))
        .collect()
}

/// The literal prefix and terminal revision of a version ending in ASCII digits.
fn naming(version: &str) -> Option<(&str, u64)> {
    let prefix = version.trim_end_matches(|c: char| c.is_ascii_digit());
    let digits = &version[prefix.len()..];
    (!prefix.is_empty() && !digits.is_empty()).then_some(())?;
    Some((prefix, digits.parse().ok()?))
}

/// Whether the installed `package@version` is an unlisted build that carries a recorded fix of
/// `cve` on its line (the decided unlisted-build rule).
fn carries_line_fix(fixes: &[LineFix], purl: &str, cve: &str) -> bool {
    let Some((package, version)) = purl.rsplit_once('@') else {
        return false;
    };
    let recorded = fixes
        .iter()
        .any(|fix| fix.package == package && fix.fixed == version);
    !recorded
        && fixes.iter().any(|fix| {
            fix.package == package
                && fix.cves.contains(cve)
                && naming(&fix.fixed).is_some_and(|(prefix, revision)| {
                    naming(version)
                        .is_some_and(|(own, installed)| own == prefix && installed >= revision)
                })
        })
}

/// A CVE as one package's details report it.
#[derive(Clone, Debug, Default, PartialEq)]
struct PurlCve {
    affected: bool,
    statuses: BTreeSet<String>,
    fixes: BTreeSet<String>,
    severity: Option<(String, Option<f64>)>,
    advisories: BTreeSet<String>,
}

/// An affected CVE row of an SBOM's Vulnerabilities tab.
#[derive(Clone, Debug, Default, PartialEq)]
struct SbomRow {
    components: BTreeMap<String, BTreeSet<String>>,
    per_advisory: BTreeMap<String, Vec<(String, f64, String)>>,
}

fn strings(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect()
}

fn is_record(id: &str) -> bool {
    id.starts_with("RHLW-")
}

/// The CVEs of a package's `GET /purl/{uuid}` details.
fn purl_cves(details: &Value) -> BTreeMap<String, PurlCve> {
    let mut result = BTreeMap::<String, PurlCve>::new();
    for advisory in details["advisories"].as_array().into_iter().flatten() {
        for status in advisory["status"].as_array().into_iter().flatten() {
            let Some(cve) = status["vulnerability"]["identifier"].as_str() else {
                continue;
            };
            let entry = result.entry(cve.to_string()).or_default();
            let slug = status["status"].as_str().unwrap_or_default();
            entry.statuses.insert(slug.to_string());
            if let Some(id) = advisory["identifier"].as_str() {
                entry.advisories.insert(id.to_string());
            }
            if slug == "affected" {
                entry.affected = true;
                entry.fixes.extend(strings(&status["fixed_versions"]));
                let score = &status["vulnerability"]["base_score"];
                entry.severity = Some((
                    score["severity"].as_str().unwrap_or("unknown").to_string(),
                    score["score"].as_f64(),
                ));
            }
        }
    }
    result
}

/// The affected rows of an SBOM's `GET /sbom/{id}/advisory`, as the SBOM Vulnerabilities tab
/// builds them (trustify-ui TC-7959 `advisoryToModels`): rows and scores come from upstream
/// advisories only; a Lightwell record's status adds its fixes to the row of the same CVE, and
/// never creates a row or acts as a scoring source.
fn sbom_rows(sbom: &Value) -> BTreeMap<String, SbomRow> {
    let mut result = BTreeMap::<String, SbomRow>::new();
    let advisories = sbom["advisory"].as_array().cloned().unwrap_or_default();
    let (records, upstream): (Vec<_>, Vec<_>) = advisories
        .iter()
        .partition(|advisory| is_record(advisory["identifier"].as_str().unwrap_or_default()));
    // Upstream rows first, so that record fixes find their row whatever the response order.
    for advisory in upstream.iter().chain(records.iter()) {
        let advisory_id = advisory["identifier"].as_str().unwrap_or_default();
        let record = is_record(advisory_id);
        for status in advisory["status"].as_array().into_iter().flatten() {
            if status["status"] != "affected" {
                continue;
            }
            let Some(cve) = status["identifier"].as_str() else {
                continue;
            };
            if record {
                let Some(row) = result.get_mut(cve) else {
                    continue;
                };
                let fixes = strings(&status["fixed_versions"]);
                for package in status["packages"].as_array().into_iter().flatten() {
                    let id = package["id"].as_str().unwrap_or_default();
                    if let Some(component) = row.components.get_mut(id) {
                        component.extend(fixes.iter().cloned());
                    }
                }
                continue;
            }
            let row = result.entry(cve.to_string()).or_default();
            row.per_advisory
                .entry(advisory_id.to_string())
                .or_default()
                .extend(
                    status["scores"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|score| {
                            (
                                score["type"].as_str().unwrap_or_default().to_string(),
                                score["value"].as_f64().unwrap_or_default(),
                                score["severity"].as_str().unwrap_or_default().to_string(),
                            )
                        }),
                );
            let fixes = strings(&status["fixed_versions"]);
            for package in status["packages"].as_array().into_iter().flatten() {
                row.components
                    .entry(package["id"].as_str().unwrap_or_default().to_string())
                    .or_default()
                    .extend(fixes.iter().cloned());
            }
        }
    }
    result
}

/// The CVSS versions in the order the release SBOM Vulnerabilities tab prefers them.
const UI_ORDER: [&str; 4] = ["2.0", "3.1", "3.0", "4.0"];

/// The severity the release SBOM Vulnerabilities tab shows for a row: per advisory the first
/// CVSS version in [`UI_ORDER`] with its highest score, then the same choice across advisories;
/// an advisory without scores makes the row unknown.
fn ui_tab_severity(row: &SbomRow) -> (String, Option<f64>) {
    let rank = |version: &str| UI_ORDER.iter().position(|v| *v == version).unwrap_or(99);
    let best = |scores: &[(String, f64, String)]| {
        let version = scores.iter().map(|s| rank(&s.0)).min()?;
        scores
            .iter()
            .filter(|s| rank(&s.0) == version)
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .cloned()
    };
    let mut picks = Vec::new();
    for scores in row.per_advisory.values() {
        match best(scores) {
            Some(pick) => picks.push(pick),
            None => return ("unknown".to_string(), None),
        }
    }
    best(&picks).map_or(("unknown".to_string(), None), |(_, score, severity)| {
        (severity, Some(score))
    })
}

/// The non-zero buckets of an SBOM list item.
fn list_buckets(sbom: &Value) -> BTreeMap<String, u64> {
    sbom["list_item"]["advisories"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(severity, _)| *severity != "total")
        .filter_map(|(severity, count)| Some((severity.clone(), count.as_u64()?)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// Severities in increasing order.
const RANKS: [&str; 5] = ["none", "low", "medium", "high", "critical"];

/// The severity an SBOM list counts a row under: the highest severity of any score of any
/// advisory, `unknown` without one.
fn list_severity(row: &SbomRow) -> String {
    row.per_advisory
        .values()
        .flatten()
        .filter_map(|(_, _, severity)| RANKS.iter().position(|rank| rank == severity))
        .max()
        .map_or_else(|| "unknown".to_string(), |rank| RANKS[rank].to_string())
}

/// The SBOM list buckets its affected rows produce.
fn row_buckets(rows: &BTreeMap<String, SbomRow>) -> BTreeMap<String, u64> {
    let mut buckets = BTreeMap::new();
    for row in rows.values() {
        *buckets.entry(list_severity(row)).or_default() += 1;
    }
    buckets
}

/// Remove one count from a bucket map, dropping the bucket at zero. False when there is none.
fn take_one(buckets: &mut BTreeMap<String, u64>, severity: &str) -> bool {
    match buckets.get_mut(severity) {
        Some(count) if *count > 1 => {
            *count -= 1;
            true
        }
        Some(_) => {
            buckets.remove(severity);
            true
        }
        None => false,
    }
}

/// A JSON bucket object as non-zero counts, without `total`.
fn bucket_map(value: &Value) -> BTreeMap<String, u64> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(severity, _)| *severity != "total")
        .filter_map(|(severity, count)| Some((severity.clone(), count.as_u64()?)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// Severity and score as the expected file states them.
fn expected_severity(value: &Value) -> (String, Option<f64>) {
    (
        value["severity"].as_str().unwrap_or("unknown").to_string(),
        value["score"].as_f64(),
    )
}

fn same_severity(a: &(String, Option<f64>), b: &(String, Option<f64>)) -> bool {
    a.0 == b.0
        && match (a.1, b.1) {
            (Some(x), Some(y)) => (x - y).abs() < 1e-6,
            (None, None) => true,
            _ => false,
        }
}

fn severity_json(value: &Option<(String, Option<f64>)>) -> Value {
    value.as_ref().map_or(
        Value::Null,
        |(severity, score)| json!({"severity": severity, "score": score}),
    )
}

/// The comparison state of one scenario.
struct Comparison<'a> {
    inputs: &'a Inputs<'a>,
    agreed: &'a Agreed,
    differences: Vec<Difference>,
    /// The class of each SBOM's list difference, for the totals asserted from it.
    sbom_list_class: BTreeMap<String, Class>,
    /// The class of each package's list difference, for the counts asserted from it.
    package_list_class: BTreeMap<String, Class>,
}

/// Where a difference is.
#[derive(Default)]
struct At<'a> {
    purl: Option<&'a str>,
    sbom: Option<&'a str>,
    cve: Option<&'a str>,
}

impl Comparison<'_> {
    fn push(
        &mut self,
        class: Class,
        field: &str,
        at: At<'_>,
        expected: Value,
        actual: Value,
        reason: &str,
    ) {
        self.differences.push(Difference {
            scenario: self.inputs.scenario.to_string(),
            class,
            field: field.to_string(),
            purl: at.purl.map(ToString::to_string),
            sbom: at.sbom.map(ToString::to_string),
            cve: at.cve.map(ToString::to_string),
            expected,
            actual,
            reason: reason.to_string(),
        });
    }

    /// The class of a count derived from per-CVE values, from exactly the CVEs whose
    /// contribution differs: in scope when one of them has no difference of its own (in a field
    /// starting with `prefix`, at the PURL or SBOM) or an in-scope one, otherwise a decision
    /// when one has, otherwise baseline.
    fn explained(
        &self,
        prefix: &str,
        purl: Option<&str>,
        sbom: Option<&str>,
        cves: &BTreeSet<String>,
    ) -> (Class, &'static str) {
        let mut classes = BTreeSet::new();
        for cve in cves {
            let own = self
                .differences
                .iter()
                .filter(|d| {
                    d.cve.as_deref() == Some(cve.as_str())
                        && d.field.starts_with(prefix)
                        && (purl.is_some() && d.purl.as_deref() == purl
                            || sbom.is_some() && d.sbom.as_deref() == sbom)
                })
                .map(|d| d.class)
                .collect::<BTreeSet<_>>();
            if own.is_empty() {
                return (
                    Class::InScope,
                    "a CVE's contribution differs without a difference of its own",
                );
            }
            classes.extend(own);
        }
        if classes.is_empty() || classes.contains(&Class::InScope) {
            (Class::InScope, "derived from in-scope CVE differences")
        } else if classes.contains(&Class::Decision) {
            (Class::Decision, "derived from agreed CVE differences")
        } else {
            (
                Class::Baseline,
                "derived from the CVEs' baseline differences",
            )
        }
    }

    /// Compare affected-ness. `cleared_by_lightwell` says the expected file has the CVE resolved
    /// by an installed Lightwell build, which only the Lightwell records can achieve.
    #[allow(clippy::too_many_arguments)]
    fn affected(
        &mut self,
        field: &str,
        at: At<'_>,
        expected: bool,
        actual: bool,
        baseline: bool,
        cleared_by_lightwell: bool,
        expected_value: Value,
        actual_value: Value,
    ) -> bool {
        if expected == actual {
            return true;
        }
        let (class, reason) = match (expected, baseline) {
            (true, false) => (
                Class::Baseline,
                "not affected even without Lightwell records (upstream correlation)",
            ),
            (true, true) => (Class::InScope, "Lightwell records removed the finding"),
            (false, _) if cleared_by_lightwell => (
                Class::InScope,
                "the installed Lightwell build should resolve the finding",
            ),
            (false, true) => (
                Class::Baseline,
                "affected even without Lightwell records (upstream correlation)",
            ),
            (false, false) => (Class::InScope, "Lightwell records created a finding"),
        };
        self.push(class, field, at, expected_value, actual_value, reason);
        false
    }

    /// Compare a fixed-version set split into its upstream part (the baseline's) and its
    /// Lightwell part (the remainder).
    fn fixes(
        &mut self,
        field: &str,
        at: At<'_>,
        expected_lightwell: &BTreeSet<String>,
        expected_upstream: &BTreeSet<String>,
        full: &BTreeSet<String>,
        baseline: &BTreeSet<String>,
    ) {
        let lost = baseline.difference(full).cloned().collect::<BTreeSet<_>>();
        if !lost.is_empty() {
            self.push(
                Class::InScope,
                &format!("{field}.upstream"),
                At { ..at },
                json!(expected_upstream),
                json!({"lost_with_lightwell": lost}),
                "Lightwell records removed an upstream fixed version",
            );
        }
        let lightwell = full.difference(baseline).cloned().collect::<BTreeSet<_>>();
        if &lightwell != expected_lightwell {
            self.push(
                Class::InScope,
                &format!("{field}.lightwell"),
                At { ..at },
                json!(expected_lightwell),
                json!(lightwell),
                "Lightwell fixed versions differ",
            );
        }
        if baseline != expected_upstream {
            self.push(
                Class::Baseline,
                &format!("{field}.upstream"),
                At { ..at },
                json!(expected_upstream),
                json!(baseline),
                "upstream fixed versions differ without Lightwell records",
            );
        }
    }

    /// Compare a severity: baseline when the full snapshot shows the baseline's value.
    fn severity(
        &mut self,
        field: &str,
        at: At<'_>,
        expected: (String, Option<f64>),
        full: Option<(String, Option<f64>)>,
        baseline: Option<(String, Option<f64>)>,
    ) {
        if full
            .as_ref()
            .is_some_and(|full| same_severity(full, &expected))
        {
            return;
        }
        let unchanged = match (&full, &baseline) {
            (Some(a), Some(b)) => same_severity(a, b),
            (None, None) => true,
            _ => false,
        };
        let (class, reason) = if unchanged {
            (
                Class::Baseline,
                "the same severity without Lightwell records (scoring)",
            )
        } else {
            (Class::InScope, "Lightwell records changed the severity")
        };
        self.push(
            class,
            field,
            at,
            severity_json(&Some(expected)),
            severity_json(&full),
            reason,
        );
    }
}

/// Why an unlisted build's expectation is replaced.
const UNLISTED: &str = "an unlisted build carries its line's fix (decided 2026-12-17)";
/// Why a withdrawn record is expected among the related advisories.
const WITHDRAWN: &str = "a withdrawn record stays a reference (decided 2026-12-15)";

/// One expected value an agreed decision replaces.
struct Agreement {
    field: &'static str,
    purl: Option<String>,
    sbom: Option<String>,
    cve: String,
    original: Value,
    agreed: Value,
    reason: &'static str,
}

/// The expected file with the agreed decisions applied, and what they replaced.
#[derive(Default)]
struct Agreed {
    expected: Value,
    agreements: Vec<Agreement>,
    /// `(package@version, CVE)` that an unlisted build carries the fix of.
    carried: BTreeSet<(String, String)>,
    /// Per SBOM file, the CVE rows the decisions drop.
    removed_rows: BTreeMap<String, u64>,
    /// Per `package@version`, the remediated CVEs the decisions resolve.
    removed_remediations: BTreeMap<String, u64>,
}

/// Remove one count from a JSON bucket object, dropping the bucket at zero.
fn take_one_json(buckets: &mut Value, severity: &str) {
    let mut map = bucket_map(buckets);
    take_one(&mut map, severity);
    *buckets = json!(map);
}

/// Apply the agreed decisions to the expected file at their exact locations.
fn agree(inputs: &Inputs<'_>) -> Agreed {
    let mut agreed = Agreed {
        expected: inputs.expected.clone(),
        ..Default::default()
    };
    let carries = |purl: &str, cve: &str| carries_line_fix(inputs.line_fixes, purl, cve);

    // Package details: the build is not affected by a CVE whose fix its line carries.
    for (package, versions) in agreed.expected["packages"]
        .as_object_mut()
        .into_iter()
        .flatten()
    {
        for (version, entry) in versions.as_object_mut().into_iter().flatten() {
            let purl = format!("{package}@{version}");
            let resolved = entry["vulnerabilities"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(cve, v)| v["status"] == "affected" && carries(&purl, cve))
                .map(|(cve, v)| {
                    let remediated = !strings(&v["lw_fixed"]).is_empty()
                        || !strings(&v["upstream_fixed"]).is_empty();
                    (cve.clone(), remediated)
                })
                .collect::<Vec<_>>();
            for (cve, remediated) in resolved {
                entry["vulnerabilities"][cve.as_str()] = json!({"status": "fixed"});
                let severity = entry["package_details"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|row| row["id"] == cve.as_str())
                    .map_or_else(|| "unknown".to_string(), |row| expected_severity(row).0);
                if let Some(rows) = entry["package_details"].as_array_mut() {
                    rows.retain(|row| row["id"] != cve.as_str());
                }
                if entry["package_list"].is_object() {
                    take_one_json(&mut entry["package_list"]["vulnerabilities"], &severity);
                    if remediated {
                        let count = entry["package_list"]["remediations"]
                            .as_u64()
                            .unwrap_or_default();
                        entry["package_list"]["remediations"] = json!(count.saturating_sub(1));
                    }
                }
                if remediated {
                    *agreed.removed_remediations.entry(purl.clone()).or_default() += 1;
                }
                agreed.carried.insert((purl.clone(), cve.clone()));
                agreed.agreements.push(Agreement {
                    field: "packages.vulnerabilities.status",
                    purl: Some(purl.clone()),
                    sbom: None,
                    cve,
                    original: json!("affected"),
                    agreed: json!("fixed"),
                    reason: UNLISTED,
                });
            }
        }
    }

    // SBOM rows: the build leaves the CVE's row, which is dropped once no component remains.
    let mut dropped = BTreeSet::<(String, String)>::new();
    for (file, entry) in agreed.expected["sboms"]
        .as_object_mut()
        .into_iter()
        .flatten()
    {
        let components = entry["components"].clone();
        let purl_of = |component: &str| {
            let c = &components[component];
            format!(
                "{}@{}",
                c["package"].as_str().unwrap_or_default(),
                c["version"].as_str().unwrap_or_default()
            )
        };
        let mut emptied = Vec::new();
        for row in entry["vulnerabilities_tab"]["rows"]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            let Some(cve) = row["id"].as_str().map(ToString::to_string) else {
                continue;
            };
            let severity = expected_severity(row).0;
            let Some(fixes) = row["fixes"].as_object_mut() else {
                continue;
            };
            let carried = fixes
                .keys()
                .filter(|component| carries(&purl_of(component), &cve))
                .cloned()
                .collect::<Vec<_>>();
            if carried.is_empty() {
                continue;
            }
            let original = json!(fixes.keys().collect::<Vec<_>>());
            for component in &carried {
                fixes.remove(component);
            }
            let remaining = fixes.keys().cloned().collect::<Vec<_>>();
            if remaining.is_empty() {
                emptied.push((cve.clone(), severity));
            }
            agreed.agreements.push(Agreement {
                field: "sboms.vulnerabilities_tab.rows",
                purl: None,
                sbom: Some(file.clone()),
                cve,
                original,
                agreed: json!(remaining),
                reason: UNLISTED,
            });
        }
        if let Some(rows) = entry["vulnerabilities_tab"]["rows"].as_array_mut() {
            rows.retain(|row| !emptied.iter().any(|(cve, _)| row["id"] == cve.as_str()));
        }
        for (cve, severity) in emptied {
            if entry["sbom_list"].is_object() {
                take_one_json(&mut entry["sbom_list"], &severity);
            }
            *agreed.removed_rows.entry(file.clone()).or_default() += 1;
            dropped.insert((file.clone(), cve));
        }
    }

    // CVE details: those SBOMs are listed `fixed`; withdrawn records stay related advisories.
    for (cve, entry) in agreed.expected["vulnerabilities"]
        .as_object_mut()
        .into_iter()
        .flatten()
    {
        for related in entry["related_sboms"].as_array_mut().into_iter().flatten() {
            let Some(file) = related["sbom"].as_str().map(ToString::to_string) else {
                continue;
            };
            if related["status"] == "affected" && dropped.contains(&(file.clone(), cve.clone())) {
                related["status"] = json!("fixed");
                agreed.agreements.push(Agreement {
                    field: "vulnerabilities.related_sboms.affected",
                    purl: None,
                    sbom: Some(file),
                    cve: cve.clone(),
                    original: json!("affected"),
                    agreed: json!("fixed"),
                    reason: UNLISTED,
                });
            }
        }
        let listed = strings(&entry["related_advisories"]["remediation"]);
        for (record, names) in inputs.withdrawn {
            if !names.contains(cve) || listed.contains(record) {
                continue;
            }
            let remediation = &mut entry["related_advisories"]["remediation"];
            match remediation.as_array_mut() {
                Some(records) => records.push(json!(record)),
                None => *remediation = json!([record]),
            }
            agreed.agreements.push(Agreement {
                field: "vulnerabilities.related_advisories.remediation",
                purl: None,
                sbom: None,
                cve: cve.clone(),
                original: Value::Null,
                agreed: json!(record),
                reason: WITHDRAWN,
            });
        }
    }
    agreed
}

/// Report each agreed alternative that holds as a decision. One that does not hold has already
/// failed at its location.
fn report_agreements(c: &mut Comparison<'_>) {
    let agreed = c.agreed;
    for agreement in &agreed.agreements {
        let failed = c.differences.iter().any(|d| {
            d.class == Class::InScope
                && d.cve.as_deref() == Some(agreement.cve.as_str())
                && match (&agreement.purl, &agreement.sbom) {
                    (Some(_), _) => d.purl == agreement.purl,
                    (None, Some(_)) => d.sbom == agreement.sbom,
                    (None, None) => d.purl.is_none() && d.sbom.is_none(),
                }
        });
        if failed {
            continue;
        }
        c.push(
            Class::Decision,
            agreement.field,
            At {
                purl: agreement.purl.as_deref(),
                sbom: agreement.sbom.as_deref(),
                cve: Some(&agreement.cve),
            },
            agreement.original.clone(),
            agreement.agreed.clone(),
            agreement.reason,
        );
    }
}

/// The line `(prefix, revision)` of an installed Lightwell build: its literal fix prefix is one
/// an active record of the package demonstrates.
fn installed_line<'v>(
    fixes: &[LineFix],
    package: &str,
    version: &'v str,
) -> Option<(&'v str, u64)> {
    let (prefix, installed) = naming(version)?;
    fixes
        .iter()
        .any(|fix| {
            fix.package == package && naming(&fix.fixed).is_some_and(|(own, _)| own == prefix)
        })
        .then_some((prefix, installed))
}

/// The Lightwell builds offered beyond `upstream` that are not later builds of the line.
fn off_line(
    offered: &BTreeSet<String>,
    upstream: &BTreeSet<String>,
    (prefix, installed): (&str, u64),
) -> BTreeSet<String> {
    offered
        .difference(upstream)
        .filter(|offer| {
            !naming(offer).is_some_and(|(own, revision)| own == prefix && revision > installed)
        })
        .cloned()
        .collect()
}

/// Every installed Lightwell build, listed or not, is offered only later builds of its own line,
/// in its package details and in its SBOMs' rows.
fn installed_build_offers(c: &mut Comparison<'_>) {
    let inputs = c.inputs;
    let mut found = Vec::new();
    for (purl, details) in inputs.full["purls"].as_object().into_iter().flatten() {
        let Some((package, version)) = purl.rsplit_once('@') else {
            continue;
        };
        let Some(line) = installed_line(inputs.line_fixes, package, version) else {
            continue;
        };
        let base = inputs.baseline["purls"]
            .get(purl)
            .map(purl_cves)
            .unwrap_or_default();
        for (cve, value) in purl_cves(details).into_iter().filter(|(_, v)| v.affected) {
            let upstream = base.get(&cve).map(|b| b.fixes.clone()).unwrap_or_default();
            let bad = off_line(&value.fixes, &upstream, line);
            if !bad.is_empty() {
                found.push((
                    "packages",
                    purl.clone(),
                    None,
                    cve,
                    bad,
                    line.0.to_string(),
                    line.1,
                ));
            }
        }
    }
    for (file, entry) in inputs.expected["sboms"].as_object().into_iter().flatten() {
        let full_rows = sbom_rows(&inputs.full["sboms"][file]);
        let base_rows = sbom_rows(&inputs.baseline["sboms"][file]);
        for (cve, row) in &full_rows {
            for (component, offered) in &row.components {
                let c = &entry["components"][component];
                let (Some(package), Some(version)) = (c["package"].as_str(), c["version"].as_str())
                else {
                    continue;
                };
                let Some(line) = installed_line(inputs.line_fixes, package, version) else {
                    continue;
                };
                let upstream = base_rows
                    .get(cve)
                    .and_then(|b| b.components.get(component))
                    .cloned()
                    .unwrap_or_default();
                let bad = off_line(offered, &upstream, line);
                if !bad.is_empty() {
                    found.push((
                        "sboms",
                        format!("{package}@{version}"),
                        Some(file.clone()),
                        cve.clone(),
                        bad,
                        line.0.to_string(),
                        line.1,
                    ));
                }
            }
        }
    }
    for (view, purl, sbom, cve, bad, prefix, installed) in found {
        c.push(
            Class::InScope,
            &format!("{view}.installed_build.offers"),
            At {
                purl: Some(&purl),
                sbom: sbom.as_deref(),
                cve: Some(&cve),
            },
            json!(format!(
                "only {prefix}<revision> builds after revision {installed}"
            )),
            json!(bad),
            "a Lightwell build off the installed build's line, or not after it, is offered",
        );
    }
}

/// A CVE's contribution to a Package list row: its severity and whether it has a fix.
type Contribution = (String, bool);

/// The affected CVEs' contributions as the expected file states them.
fn expected_contributions(entry: &Value) -> BTreeMap<String, Contribution> {
    entry["vulnerabilities"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v["status"] == "affected")
        .map(|(cve, v)| {
            let severity = entry["package_details"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|row| row["id"] == cve.as_str())
                .map_or_else(|| "unknown".to_string(), |row| expected_severity(row).0);
            let remediated =
                !strings(&v["lw_fixed"]).is_empty() || !strings(&v["upstream_fixed"]).is_empty();
            (cve.clone(), (severity, remediated))
        })
        .collect()
}

/// The affected CVEs' contributions in a package's details.
fn actual_contributions(cves: &BTreeMap<String, PurlCve>) -> BTreeMap<String, Contribution> {
    cves.iter()
        .filter(|(_, v)| v.affected)
        .map(|(cve, v)| {
            let severity = v
                .severity
                .as_ref()
                .map_or_else(|| "unknown".to_string(), |s| s.0.clone());
            (cve.clone(), (severity, !v.fixes.is_empty()))
        })
        .collect()
}

/// The Package list row the contributions produce.
fn aggregate(contributions: &BTreeMap<String, Contribution>) -> Value {
    let mut buckets = BTreeMap::<String, u64>::new();
    let mut remediations = 0u64;
    for (severity, remediated) in contributions.values() {
        *buckets.entry(severity.clone()).or_default() += 1;
        remediations += u64::from(*remediated);
    }
    json!({"vulnerabilities": buckets, "remediations": remediations})
}

/// `(package, version)` → its details in a snapshot.
fn details<'a>(snapshot: &'a Value, package: &str, version: &str) -> Option<&'a Value> {
    snapshot["purls"]
        .get(format!("{package}@{version}"))
        .filter(|value| !value.is_null())
}

/// Compare one scenario.
pub(super) fn compare(inputs: &Inputs<'_>) -> Vec<Difference> {
    let agreed = agree(inputs);
    let mut c = Comparison {
        inputs,
        agreed: &agreed,
        differences: Vec::new(),
        sbom_list_class: BTreeMap::new(),
        package_list_class: BTreeMap::new(),
    };
    let expected = &agreed.expected;
    packages(&mut c, expected);
    sboms(&mut c, expected);
    vulnerabilities(&mut c, expected);
    assertions(&mut c, expected);
    installed_build_offers(&mut c);
    report_agreements(&mut c);
    c.differences
}

fn packages(c: &mut Comparison<'_>, expected: &Value) {
    for (package, versions) in expected["packages"].as_object().into_iter().flatten() {
        for (version, entry) in versions.as_object().into_iter().flatten() {
            let purl = format!("{package}@{version}");
            let Some(full) = details(c.inputs.full, package, version) else {
                c.push(
                    Class::InScope,
                    "packages",
                    At {
                        purl: Some(&purl),
                        ..Default::default()
                    },
                    json!("present"),
                    json!("not found in any SBOM"),
                    "the package is missing",
                );
                continue;
            };
            let full = purl_cves(full);
            let baseline = details(c.inputs.baseline, package, version)
                .map(purl_cves)
                .unwrap_or_default();
            let expected_cves = entry["vulnerabilities"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            let cves = expected_cves
                .keys()
                .cloned()
                .chain(
                    full.iter()
                        .filter(|(_, v)| v.affected)
                        .map(|(k, _)| k.clone()),
                )
                .collect::<BTreeSet<_>>();
            for cve in &cves {
                let exp = expected_cves.get(cve).cloned().unwrap_or(Value::Null);
                let exp_affected = exp["status"] == "affected";
                let act = full.get(cve).cloned().unwrap_or_default();
                let base = baseline.get(cve).cloned().unwrap_or_default();
                let at = || At {
                    purl: Some(&purl),
                    cve: Some(cve),
                    ..Default::default()
                };
                if !c.affected(
                    "packages.vulnerabilities.status",
                    at(),
                    exp_affected,
                    act.affected,
                    base.affected,
                    exp["status"] == "fixed",
                    if exp.is_null() {
                        json!("absent")
                    } else {
                        exp["status"].clone()
                    },
                    json!(act.statuses),
                ) || !exp_affected
                {
                    continue;
                }
                c.fixes(
                    "packages.vulnerabilities.fixed",
                    at(),
                    &strings(&exp["lw_fixed"]),
                    &strings(&exp["upstream_fixed"]),
                    &act.fixes,
                    &base.fixes,
                );
            }
            for row in entry["package_details"].as_array().into_iter().flatten() {
                let Some(cve) = row["id"].as_str() else {
                    continue;
                };
                let Some(act) = full.get(cve).filter(|v| v.affected) else {
                    continue;
                };
                c.severity(
                    "packages.package_details.severity",
                    At {
                        purl: Some(&purl),
                        cve: Some(cve),
                        ..Default::default()
                    },
                    expected_severity(row),
                    act.severity.clone(),
                    baseline.get(cve).and_then(|v| v.severity.clone()),
                );
            }
            // The Package list row, as the release UI derives it from the details
            let list = &entry["package_list"];
            let actual_contributions = actual_contributions(&full);
            let actual = aggregate(&actual_contributions);
            let wanted = json!({
                "vulnerabilities": bucket_map(&list["vulnerabilities"]),
                "remediations": list["remediations"].as_u64().unwrap_or_default(),
            });
            if !list.is_null() && actual != wanted {
                let expected_contributions = expected_contributions(entry);
                let (class, reason) = if aggregate(&expected_contributions) != wanted {
                    (
                        Class::InScope,
                        "the expected list disagrees with the expected file's own CVE rows",
                    )
                } else {
                    let differing = expected_contributions
                        .keys()
                        .chain(actual_contributions.keys())
                        .filter(|cve| {
                            expected_contributions.get(*cve) != actual_contributions.get(*cve)
                        })
                        .cloned()
                        .collect::<BTreeSet<_>>();
                    c.explained("packages.", Some(&purl), None, &differing)
                };
                c.package_list_class.insert(purl.clone(), class);
                c.push(
                    class,
                    "packages.package_list",
                    At {
                        purl: Some(&purl),
                        ..Default::default()
                    },
                    wanted,
                    actual,
                    reason,
                );
            }
            for (label, key) in [
                ("recommend_default", "recommend"),
                ("recommend_rhlw", "recommend"),
            ] {
                let actual = recommend_entries(&c.inputs.full[label], &purl);
                let wanted = normalize_recommend(&entry[key]);
                if actual != wanted {
                    c.push(
                        Class::OutOfScope,
                        &format!("packages.{key}({label})"),
                        At {
                            purl: Some(&purl),
                            ..Default::default()
                        },
                        wanted,
                        actual,
                        "Recommendation endpoint (AC5: unchanged)",
                    );
                }
            }
        }
    }
}

/// The recommendation entries for a PURL whose version part matches, grouped by status.
fn recommend_entries(recommend: &Value, purl: &str) -> Value {
    let mut entries = Vec::new();
    for (key, list) in recommend["recommendations"]
        .as_object()
        .into_iter()
        .flatten()
    {
        let decoded = urlencoding::decode(key)
            .map(|k| k.into_owned())
            .unwrap_or_default();
        let base = decoded.split_once('?').map_or(decoded.as_str(), |(b, _)| b);
        if base != purl {
            continue;
        }
        for item in list.as_array().into_iter().flatten() {
            let version = item["package"]
                .as_str()
                .and_then(|p| p.split_once('@'))
                .map_or("", |(_, v)| v.split_once('?').map_or(v, |(v, _)| v));
            let mut groups = BTreeMap::<String, BTreeSet<String>>::new();
            for vulnerability in item["vulnerabilities"].as_array().into_iter().flatten() {
                groups
                    .entry(
                        vulnerability["status"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                    )
                    .or_default()
                    .insert(vulnerability["id"].as_str().unwrap_or_default().to_string());
            }
            let mut entry = serde_json::Map::new();
            entry.insert("version".into(), json!(version));
            for (status, ids) in groups {
                entry.insert(status, json!(ids));
            }
            entries.push(Value::Object(entry));
        }
    }
    normalize_recommend(&Value::Array(entries))
}

/// Recommendation entries sorted by version, with sorted CVE lists.
fn normalize_recommend(value: &Value) -> Value {
    let mut entries = value
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            let mut entry = entry.clone();
            if let Some(object) = entry.as_object_mut() {
                for (key, list) in object.iter_mut() {
                    if key != "version" {
                        *list = json!(strings(list));
                    }
                }
            }
            entry
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry["version"].as_str().unwrap_or_default().to_string());
    Value::Array(entries)
}

fn sboms(c: &mut Comparison<'_>, expected: &Value) {
    for (file, entry) in expected["sboms"].as_object().into_iter().flatten() {
        let Some(full) = c.inputs.full["sboms"].get(file).filter(|v| !v.is_null()) else {
            c.push(
                Class::InScope,
                "sboms",
                At {
                    sbom: Some(file),
                    ..Default::default()
                },
                json!("present"),
                json!("not ingested"),
                "the SBOM is missing",
            );
            continue;
        };
        let baseline = &c.inputs.baseline["sboms"][file];
        let full_rows = sbom_rows(full);
        let base_rows = sbom_rows(baseline);
        let components = entry["components"].as_object().cloned().unwrap_or_default();
        // Whether an installed Lightwell build of this SBOM is expected to resolve the CVE.
        let cleared = |cve: &str| {
            components.values().any(|component| {
                let package = component["package"].as_str().unwrap_or_default();
                let version = component["version"].as_str().unwrap_or_default();
                expected["packages"][package][version]["vulnerabilities"][cve]["status"] == "fixed"
            })
        };
        let rows = entry["vulnerabilities_tab"]["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| Some((row["id"].as_str()?.to_string(), row.clone())))
            .collect::<BTreeMap<_, _>>();
        let cves = rows
            .keys()
            .chain(full_rows.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        for cve in &cves {
            let at = || At {
                sbom: Some(file),
                cve: Some(cve),
                ..Default::default()
            };
            let row = rows.get(cve);
            let act = full_rows.get(cve);
            let base = base_rows.get(cve);
            if !c.affected(
                "sboms.vulnerabilities_tab.rows",
                at(),
                row.is_some(),
                act.is_some(),
                base.is_some(),
                cleared(cve),
                json!(row.is_some()),
                json!(act.map(|r| r.components.keys().collect::<Vec<_>>())),
            ) {
                continue;
            }
            let (Some(row), Some(act)) = (row, act) else {
                continue;
            };
            c.severity(
                "sboms.vulnerabilities_tab.rows.severity",
                at(),
                expected_severity(row),
                Some(ui_tab_severity(act)),
                base.map(ui_tab_severity),
            );
            for (component, fixes) in row["fixes"].as_object().into_iter().flatten() {
                let purl = components
                    .get(component)
                    .map(|c| {
                        format!(
                            "{}@{}",
                            c["package"].as_str().unwrap_or_default(),
                            c["version"].as_str().unwrap_or_default()
                        )
                    })
                    .unwrap_or_else(|| component.clone());
                let Some(actual) = act.components.get(component) else {
                    c.push(
                        Class::InScope,
                        "sboms.vulnerabilities_tab.rows.fixes",
                        At {
                            purl: Some(&purl),
                            sbom: Some(file),
                            cve: Some(cve),
                        },
                        json!("listed"),
                        json!(act.components.keys().collect::<Vec<_>>()),
                        "the affected component is not listed",
                    );
                    continue;
                };
                let baseline_fixes = base
                    .and_then(|b| b.components.get(component))
                    .cloned()
                    .unwrap_or_default();
                c.fixes(
                    "sboms.vulnerabilities_tab.rows.fixes",
                    At {
                        purl: Some(&purl),
                        sbom: Some(file),
                        cve: Some(cve),
                    },
                    &strings(&fixes["vendor"]),
                    &strings(&fixes["upstream"]),
                    actual,
                    &baseline_fixes,
                );
            }
            // No component is affected beyond the expected ones
            let wanted_components = row["fixes"]
                .as_object()
                .map(|fixes| fixes.keys().cloned().collect::<BTreeSet<_>>())
                .unwrap_or_default();
            for component in act
                .components
                .keys()
                .filter(|component| !wanted_components.contains(*component))
            {
                let (package, version) = components.get(component).map_or(("", ""), |c| {
                    (
                        c["package"].as_str().unwrap_or_default(),
                        c["version"].as_str().unwrap_or_default(),
                    )
                });
                let purl = format!("{package}@{version}");
                let in_baseline = base.is_some_and(|b| b.components.contains_key(component));
                let cleared = expected["packages"][package][version]["vulnerabilities"]
                    [cve.as_str()]["status"]
                    == "fixed";
                let (class, reason) = if in_baseline && !cleared {
                    (
                        Class::Baseline,
                        "affected even without Lightwell records (upstream correlation)",
                    )
                } else {
                    (Class::InScope, "an unexpected component is affected")
                };
                c.push(
                    class,
                    "sboms.vulnerabilities_tab.rows.components",
                    At {
                        purl: Some(&purl),
                        sbom: Some(file),
                        cve: Some(cve),
                    },
                    json!(wanted_components),
                    json!(component),
                    reason,
                );
            }
        }
        // The SBOM list agrees with the SBOM's own rows, whatever the expected file says
        let actual = list_buckets(full);
        let from_rows = row_buckets(&full_rows);
        let parity = from_rows == actual;
        if !parity {
            c.push(
                Class::InScope,
                "sboms.sbom_list.parity",
                At {
                    sbom: Some(file),
                    ..Default::default()
                },
                json!(from_rows),
                json!(actual),
                "the SBOM list disagrees with the SBOM's own affected rows",
            );
        }
        let wanted = bucket_map(&entry["sbom_list"]);
        if actual != wanted {
            let (class, reason) = if parity {
                sbom_list_class(c, file, &wanted, &actual, &rows, &full_rows, &base_rows)
            } else {
                (
                    Class::InScope,
                    "the SBOM list disagrees with the SBOM's own affected rows",
                )
            };
            c.sbom_list_class.insert(file.clone(), class);
            c.push(
                class,
                "sboms.sbom_list",
                At {
                    sbom: Some(file),
                    ..Default::default()
                },
                json!(wanted),
                json!(actual),
                reason,
            );
        }
    }
}

/// The class of an SBOM list difference, given that the list agrees with the SBOM's rows: each
/// CVE whose row is expected but missing, or present but not expected, must account for its own
/// count by its own difference; what remains may only be severities that are the same without
/// Lightwell records (scoring).
fn sbom_list_class(
    c: &Comparison<'_>,
    file: &str,
    wanted: &BTreeMap<String, u64>,
    actual: &BTreeMap<String, u64>,
    expected_rows: &BTreeMap<String, Value>,
    full_rows: &BTreeMap<String, SbomRow>,
    base_rows: &BTreeMap<String, SbomRow>,
) -> (Class, &'static str) {
    let expected_only = expected_rows
        .keys()
        .filter(|cve| !full_rows.contains_key(*cve))
        .cloned()
        .collect::<BTreeSet<_>>();
    let actual_only = full_rows
        .keys()
        .filter(|cve| !expected_rows.contains_key(*cve))
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut adjusted = wanted.clone();
    let mut reconciled = true;
    for cve in &expected_only {
        let severity = base_rows
            .get(cve)
            .map(list_severity)
            .unwrap_or_else(|| expected_severity(&expected_rows[cve]).0);
        reconciled &= take_one(&mut adjusted, &severity);
    }
    for cve in &actual_only {
        *adjusted.entry(list_severity(&full_rows[cve])).or_default() += 1;
    }
    let presence = expected_only
        .union(&actual_only)
        .cloned()
        .collect::<BTreeSet<_>>();
    let (class, reason) = if presence.is_empty() {
        (Class::Baseline, "")
    } else {
        c.explained(
            "sboms.vulnerabilities_tab.rows",
            None,
            Some(file),
            &presence,
        )
    };
    if class == Class::InScope {
        return (class, reason);
    }
    let total = |buckets: &BTreeMap<String, u64>| buckets.values().sum::<u64>();
    if !reconciled || total(&adjusted) != total(actual) {
        return (
            Class::InScope,
            "the SBOM's CVE differences do not account for the counts",
        );
    }
    if adjusted != *actual {
        let changed = full_rows
            .iter()
            .filter(|(cve, _)| expected_rows.contains_key(*cve))
            .any(|(cve, row)| {
                base_rows
                    .get(cve)
                    .is_none_or(|base| list_severity(base) != list_severity(row))
            });
        if changed {
            return (Class::InScope, "Lightwell records changed a CVE's severity");
        }
        if class != Class::Decision {
            return (
                Class::Baseline,
                "the same severities without Lightwell records (scoring)",
            );
        }
    }
    (class, reason)
}

/// `(advisory identifiers, SBOM file → statuses, base score)` of a CVE in a snapshot.
type CveView = (
    BTreeSet<String>,
    BTreeMap<String, BTreeSet<String>>,
    Option<(String, Option<f64>)>,
);

fn cve_view(snapshot: &Value, cve: &str) -> Option<CveView> {
    let got = &snapshot["vulnerabilities"][cve];
    if got["status"] != 200 {
        return None;
    }
    let body = &got["body"];
    let files = snapshot["sbom_ids"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(file, id)| Some((format!("urn:uuid:{}", id.as_str()?), file.clone())))
        .collect::<BTreeMap<_, _>>();
    let mut advisories = BTreeSet::new();
    let mut sboms = BTreeMap::<String, BTreeSet<String>>::new();
    for advisory in body["advisories"].as_array().into_iter().flatten() {
        if let Some(id) = advisory["identifier"].as_str() {
            advisories.insert(id.to_string());
        }
        for sbom in advisory["sboms"].as_array().into_iter().flatten() {
            let id = sbom["id"].as_str().unwrap_or_default();
            sboms
                .entry(files.get(id).cloned().unwrap_or_else(|| id.to_string()))
                .or_default()
                .extend(
                    sbom["purl_statuses"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(k, _)| k.clone()),
                );
        }
    }
    let score = &body["base_score"];
    let severity = score["severity"]
        .as_str()
        .map(|severity| (severity.to_string(), score["score"].as_f64()));
    Some((advisories, sboms, severity))
}

/// The score the expected file selects for a CVE: the highest score of the selected CVSS
/// version in the selected advisory.
fn selected_score(entry: &Value) -> Option<f64> {
    let selected = &entry["scores"]["selected"];
    let advisory = selected["advisory"].as_str()?;
    let version = selected["version"].as_str()?;
    entry["scores"]["by_advisory"][advisory]
        .as_array()?
        .iter()
        .filter(|score| score["version"] == version)
        .filter_map(|score| score["score"].as_f64())
        .max_by(f64::total_cmp)
}

fn vulnerabilities(c: &mut Comparison<'_>, expected: &Value) {
    for (cve, entry) in expected["vulnerabilities"]
        .as_object()
        .into_iter()
        .flatten()
    {
        let at = || At {
            cve: Some(cve),
            ..Default::default()
        };
        let Some((advisories, sboms, severity)) = cve_view(c.inputs.full, cve) else {
            let class = if cve_view(c.inputs.baseline, cve).is_none() {
                Class::Baseline
            } else {
                Class::InScope
            };
            c.push(
                class,
                "vulnerabilities",
                at(),
                json!(200),
                c.inputs.full["vulnerabilities"][cve]["status"].clone(),
                "the CVE is not found",
            );
            continue;
        };
        let baseline = cve_view(c.inputs.baseline, cve).unwrap_or_default();
        // Related advisories: upstream references, then the records naming the CVE
        let related = &entry["related_advisories"];
        let wanted_upstream = related["upstream"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a["id"].as_str().map(ToString::to_string))
            .collect::<BTreeSet<_>>();
        let upstream = advisories
            .iter()
            .filter(|a| !is_record(a))
            .cloned()
            .collect::<BTreeSet<_>>();
        if upstream != wanted_upstream {
            let base_upstream = baseline
                .0
                .iter()
                .filter(|a| !is_record(a))
                .cloned()
                .collect::<BTreeSet<_>>();
            let class = if base_upstream == upstream {
                Class::Baseline
            } else {
                Class::InScope
            };
            c.push(
                class,
                "vulnerabilities.related_advisories.upstream",
                at(),
                json!(wanted_upstream),
                json!(upstream),
                "upstream advisory references",
            );
        }
        let wanted_records = strings(&related["remediation"]);
        let records = advisories
            .iter()
            .filter(|a| is_record(a))
            .cloned()
            .collect::<BTreeSet<_>>();
        for record in records.symmetric_difference(&wanted_records) {
            let listed = records.contains(record);
            c.push(
                Class::InScope,
                "vulnerabilities.related_advisories.remediation",
                at(),
                json!(wanted_records.contains(record).then_some(record)),
                json!(listed.then_some(record)),
                "Lightwell records naming the CVE",
            );
        }
        // Related SBOMs: the affected ones (the CVE list's count), then the others listed
        let wanted = entry["related_sboms"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                Some((
                    r["sbom"].as_str()?.to_string(),
                    r["status"].as_str()?.to_string(),
                ))
            })
            .collect::<BTreeMap<_, _>>();
        let files = wanted
            .keys()
            .chain(sboms.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        for file in &files {
            let exp = wanted.get(file).map(String::as_str);
            let act = sboms.get(file).cloned().unwrap_or_default();
            let base = baseline.1.get(file).cloned().unwrap_or_default();
            let at = || At {
                sbom: Some(file),
                cve: Some(cve),
                ..Default::default()
            };
            let affected_ok = c.affected(
                "vulnerabilities.related_sboms.affected",
                at(),
                exp == Some("affected"),
                act.contains("affected"),
                base.contains("affected"),
                exp == Some("fixed"),
                json!(exp),
                json!(act),
            );
            if !affected_ok {
                continue;
            }
            let status_ok = match exp {
                Some(status) => act.contains(status),
                None => act.is_empty(),
            };
            if !status_ok {
                let class = if act == base {
                    Class::Baseline
                } else {
                    Class::InScope
                };
                c.push(
                    class,
                    "vulnerabilities.related_sboms.status",
                    at(),
                    json!(exp),
                    json!(act),
                    "the SBOM is listed with another status, or listed unexpectedly",
                );
            }
        }
        if let Some(wanted) = entry["severity"].as_str() {
            c.severity(
                "vulnerabilities.severity",
                at(),
                (wanted.to_string(), selected_score(entry)),
                severity,
                baseline.2,
            );
        }
    }
    let records = c.inputs.full["vulnerability_list"]["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["identifier"].as_str())
        .filter(|id| is_record(id))
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if !records.is_empty() {
        c.push(
            Class::InScope,
            "vulnerability_list",
            At::default(),
            json!([]),
            json!(records),
            "a Lightwell record is listed as a vulnerability",
        );
    }
}

/// Every fixed version any view of the full snapshot offers.
fn offered(snapshot: &Value) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    for details in snapshot["purls"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, d)| d)
    {
        for cve in purl_cves(details).into_values() {
            result.extend(cve.fixes);
        }
    }
    for sbom in snapshot["sboms"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, s)| s)
    {
        for row in sbom_rows(sbom).into_values() {
            result.extend(row.components.into_values().flatten());
        }
    }
    result
}

/// The details of a full PURL (`package@version`) in a snapshot.
fn purl_details<'a>(snapshot: &'a Value, purl: &str) -> Option<&'a Value> {
    snapshot["purls"].get(purl).filter(|value| !value.is_null())
}

/// A difference location for a PURL and an optional CVE.
fn at_purl<'a>(purl: &'a str, cve: Option<&'a str>) -> At<'a> {
    At {
        purl: Some(purl),
        cve,
        ..Default::default()
    }
}

fn assertions(c: &mut Comparison<'_>, expected: &Value) {
    let offered = offered(c.inputs.full);
    for case in expected["cases"].as_array().into_iter().flatten() {
        for assertion in case["assertions"].as_array().into_iter().flatten() {
            let kind = assertion["kind"].as_str().unwrap_or_default();
            let field = format!("cases.{}.{kind}", case["id"].as_str().unwrap_or_default());
            let purls = assertion["purls"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| assertion.get("purl").cloned().into_iter().collect());
            let purls = purls.iter().filter_map(Value::as_str).collect::<Vec<_>>();
            match kind {
                // Recorded by `not_evaluated`, not compared (AC5)
                kind if not_evaluated_surface(kind).is_some() => {}
                "never_offered" => {
                    let build = assertion["build"].as_str().unwrap_or_default();
                    if offered.contains(build) {
                        c.push(
                            Class::InScope,
                            &field,
                            At::default(),
                            json!({"never_offered": build}),
                            json!("offered"),
                            "a build that must never be offered is offered",
                        );
                    }
                }
                "lw_fixed_empty" | "lw_fixed_excludes" | "no_lightwell" | "absent" | "vuln"
                | "remediations" => {
                    for purl in purls {
                        let Some(full) = purl_details(c.inputs.full, purl) else {
                            c.push(
                                Class::InScope,
                                &field,
                                At {
                                    purl: Some(purl),
                                    ..Default::default()
                                },
                                json!("present"),
                                json!("not found"),
                                "the asserted package is missing",
                            );
                            continue;
                        };
                        let full_cves = purl_cves(full);
                        let base_cves = purl_details(c.inputs.baseline, purl)
                            .map(purl_cves)
                            .unwrap_or_default();
                        let lightwell = |cve: &PurlCve, base: Option<&PurlCve>| {
                            cve.fixes
                                .difference(&base.map(|b| b.fixes.clone()).unwrap_or_default())
                                .cloned()
                                .collect::<BTreeSet<_>>()
                        };

                        match kind {
                            "lw_fixed_empty" | "lw_fixed_excludes" => {
                                let banned = (kind == "lw_fixed_excludes")
                                    .then(|| strings(&assertion["builds"]));
                                for (cve, value) in full_cves.iter().filter(|(_, v)| v.affected) {
                                    let lw = lightwell(value, base_cves.get(cve));
                                    let bad = match &banned {
                                        Some(banned) => lw
                                            .intersection(banned)
                                            .cloned()
                                            .collect::<BTreeSet<_>>(),
                                        None => lw,
                                    };
                                    if !bad.is_empty() {
                                        c.push(
                                            Class::InScope,
                                            &field,
                                            at_purl(purl, Some(cve)),
                                            json!(banned.clone().unwrap_or_default()),
                                            json!(bad),
                                            "Lightwell builds offered that must not be",
                                        );
                                    }
                                }
                            }
                            "no_lightwell" => {
                                for (cve, value) in &full_cves {
                                    let records = value
                                        .advisories
                                        .iter()
                                        .filter(|a| is_record(a))
                                        .collect::<Vec<_>>();
                                    let lw = if value.affected {
                                        lightwell(value, base_cves.get(cve))
                                    } else {
                                        BTreeSet::new()
                                    };
                                    if !records.is_empty() || !lw.is_empty() {
                                        c.push(
                                            Class::InScope,
                                            &field,
                                            at_purl(purl, Some(cve)),
                                            json!("no Lightwell source or remediation"),
                                            json!({"records": records, "fixes": lw}),
                                            "a Lightwell record reaches a package it must not",
                                        );
                                    }
                                }
                            }
                            "absent" => {
                                // The installed build must not be credited with the CVE: it is
                                // not resolved (fixed or not affected) without staying affected.
                                let cve = assertion["cve"].as_str().unwrap_or_default();
                                if let Some(value) = full_cves.get(cve) {
                                    let credited = !value.affected
                                        && (value.statuses.contains("fixed")
                                            || value.statuses.contains("not_affected"));
                                    if credited {
                                        c.push(
                                            Class::InScope,
                                            &field,
                                            at_purl(purl, Some(cve)),
                                            json!("not credited"),
                                            json!(value.statuses),
                                            "a withdrawn record is credited",
                                        );
                                    }
                                }
                            }
                            "vuln" => {
                                let expect = &assertion["expect"];
                                for cve in strings(&assertion["cves"]) {
                                    let act = full_cves.get(&cve).cloned().unwrap_or_default();
                                    let base = base_cves.get(&cve).cloned().unwrap_or_default();
                                    // An unlisted build carrying the fix: the agreed status
                                    let carried =
                                        c.agreed.carried.contains(&(purl.to_string(), cve.clone()));
                                    let status = if carried && expect["status"] == "affected" {
                                        json!("fixed")
                                    } else {
                                        expect["status"].clone()
                                    };
                                    let exp_affected = status == "affected";
                                    if expect.get("status").is_some()
                                        && !c.affected(
                                            &field,
                                            at_purl(purl, Some(&cve)),
                                            exp_affected,
                                            act.affected,
                                            base.affected,
                                            status == "fixed",
                                            status.clone(),
                                            json!(act.statuses),
                                        )
                                    {
                                        continue;
                                    }
                                    if act.affected
                                        && (expect.get("lw_fixed").is_some()
                                            || expect.get("upstream_fixed").is_some())
                                    {
                                        let lw = lightwell(&act, Some(&base));
                                        if expect.get("lw_fixed").is_some()
                                            && lw != strings(&expect["lw_fixed"])
                                        {
                                            c.push(
                                                Class::InScope,
                                                &format!("{field}.lightwell"),
                                                at_purl(purl, Some(&cve)),
                                                expect["lw_fixed"].clone(),
                                                json!(lw),
                                                "Lightwell fixed versions differ",
                                            );
                                        }
                                        if expect.get("upstream_fixed").is_some()
                                            && base.fixes != strings(&expect["upstream_fixed"])
                                        {
                                            c.push(Class::Baseline, &format!("{field}.upstream"), at_purl(purl, Some(&cve)), expect["upstream_fixed"].clone(), json!(base.fixes), "upstream fixed versions differ without Lightwell records");
                                        }
                                    }
                                }
                            }
                            "remediations" => {
                                let count = full_cves
                                    .values()
                                    .filter(|v| v.affected && !v.fixes.is_empty())
                                    .count() as u64;
                                let wanted = assertion["count"].as_u64().map(|count| {
                                    count.saturating_sub(
                                        c.agreed
                                            .removed_remediations
                                            .get(purl)
                                            .copied()
                                            .unwrap_or_default(),
                                    )
                                });
                                if Some(count) != wanted {
                                    let class = c
                                        .package_list_class
                                        .get(purl)
                                        .copied()
                                        .unwrap_or(Class::InScope);
                                    c.push(
                                        class,
                                        &field,
                                        at_purl(purl, None),
                                        json!(wanted),
                                        json!(count),
                                        "classified as the package's list difference",
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "sbom_total" | "not_counted" | "tab_sources" => {
                    let file = assertion["sbom"].as_str().unwrap_or_default();
                    let sbom = &c.inputs.full["sboms"][file];
                    let at = || At {
                        sbom: Some(file),
                        ..Default::default()
                    };
                    match kind {
                        "sbom_total" => {
                            let total = list_buckets(sbom).values().sum::<u64>();
                            let wanted = assertion["total"].as_u64().map(|total| {
                                total.saturating_sub(
                                    c.agreed.removed_rows.get(file).copied().unwrap_or_default(),
                                )
                            });
                            if Some(total) != wanted {
                                let class = c
                                    .sbom_list_class
                                    .get(file)
                                    .copied()
                                    .unwrap_or(Class::InScope);
                                c.push(
                                    class,
                                    &field,
                                    at(),
                                    json!(wanted),
                                    json!(total),
                                    "classified as the SBOM's list difference",
                                );
                            }
                        }
                        "not_counted" => {
                            let rows = sbom_rows(sbom);
                            let counted = strings(&assertion["cves"])
                                .into_iter()
                                .filter(|cve| rows.contains_key(cve))
                                .collect::<Vec<_>>();
                            if !counted.is_empty() {
                                c.push(
                                    Class::InScope,
                                    &field,
                                    at(),
                                    json!([]),
                                    json!(counted),
                                    "CVEs counted that the installed builds resolve",
                                );
                            }
                        }
                        _ => {
                            let wanted = assertion["count"].as_u64().unwrap_or_default() as usize;
                            let base_rows = sbom_rows(&c.inputs.baseline["sboms"][file]);
                            for (cve, row) in sbom_rows(sbom) {
                                let sources =
                                    row.per_advisory.keys().filter(|a| !is_record(a)).count();
                                if sources != wanted {
                                    let base = base_rows.get(&cve).map(|r| {
                                        r.per_advisory.keys().filter(|a| !is_record(a)).count()
                                    });
                                    let class = if base == Some(sources) {
                                        Class::Baseline
                                    } else {
                                        Class::InScope
                                    };
                                    c.push(
                                        class,
                                        &field,
                                        At {
                                            sbom: Some(file),
                                            cve: Some(&cve),
                                            ..Default::default()
                                        },
                                        json!(wanted),
                                        json!(sources),
                                        "upstream sources per row",
                                    );
                                }
                            }
                        }
                    }
                }
                "not_related" => {
                    let cve = assertion["cve"].as_str().unwrap_or_default();
                    let record = assertion["advisory"].as_str().unwrap_or_default();
                    let listed = cve_view(c.inputs.full, cve)
                        .is_some_and(|(advisories, ..)| advisories.contains(record));
                    // A withdrawn record naming the CVE stays a reference: the agreed alternative
                    let withdrawn = c
                        .inputs
                        .withdrawn
                        .get(record)
                        .is_some_and(|names| names.contains(cve));
                    let outcome = match (withdrawn, listed) {
                        (true, true) => Some((Class::Decision, WITHDRAWN)),
                        (true, false) => Some((Class::InScope, WITHDRAWN)),
                        (false, true) => Some((Class::InScope, "the record must not be related")),
                        (false, false) => None,
                    };
                    if let Some((class, reason)) = outcome {
                        c.push(
                            class,
                            &field,
                            At {
                                cve: Some(cve),
                                ..Default::default()
                            },
                            json!(if withdrawn { Some(record) } else { None }),
                            json!(listed.then_some(record)),
                            reason,
                        );
                    }
                }
                other => {
                    c.push(
                        Class::InScope,
                        &field,
                        At::default(),
                        json!("a known assertion kind"),
                        json!(other),
                        "the harness does not know this assertion kind",
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    /// A package details response with one affected status.
    fn details(cve: &str, fixes: &[&str]) -> Value {
        json!({"advisories": [{"identifier": cve, "status": [{
            "status": "affected",
            "vulnerability": {"identifier": cve, "base_score": {"severity": "high", "score": 7.5}},
            "fixed_versions": fixes,
        }]}]})
    }

    fn snapshot(purl: &str, details: Value) -> Value {
        json!({"purls": {purl: details}, "sboms": {}, "vulnerabilities": {}, "vulnerability_list": {"items": []}})
    }

    fn expected(status: &str, lw: &[&str], upstream: &[&str]) -> Value {
        json!({"packages": {"pkg:maven/g/a": {"1.0": {"vulnerabilities": {"CVE-1": {
            "status": status, "lw_fixed": lw, "upstream_fixed": upstream,
        }}}}}})
    }

    fn run(expected: &Value, full: &Value, baseline: &Value) -> Vec<(Class, String)> {
        let withdrawn = BTreeMap::new();
        compare(&Inputs {
            scenario: "s",
            expected,
            full,
            baseline,
            withdrawn: &withdrawn,
            line_fixes: &[],
        })
        .into_iter()
        .map(|d| (d.class, d.field))
        .collect()
    }

    /// Verifies that known report-only and Recommendation assertions are recorded as not
    /// evaluated (by scenario, case and kind) and produce no difference, while an unfamiliar
    /// `report_*` kind and any other unknown kind fail as in-scope differences.
    #[test]
    fn known_report_assertions_are_not_evaluated_and_unknown_kinds_fail() {
        // Given an expected file with known report kinds, a Recommendation kind and two unknown kinds
        let expected = json!({"cases": [
            {"id": "cross-build-report", "assertions": [
                {"kind": "report_rows_equal", "rows": []},
                {"kind": "report_status", "purls": [], "status": "none"},
            ]},
            {"id": "recommend", "assertions": [{"kind": "recommend_empty", "purls": []}]},
            {"id": "unknown", "assertions": [
                {"kind": "report_rows_superset", "rows": []},
                {"kind": "made_up"},
            ]},
        ]});
        let empty = json!({"purls": {}, "sboms": {}, "vulnerabilities": {}, "vulnerability_list": {"items": []}});

        // When the assertions are compared and the not-evaluated ones collected
        let differences = run(&expected, &empty, &empty);
        let skipped = not_evaluated("s", &expected);

        // Then only the unknown kinds are differences, both in scope
        assert_eq!(
            differences,
            [
                (
                    Class::InScope,
                    "cases.unknown.report_rows_superset".to_string()
                ),
                (Class::InScope, "cases.unknown.made_up".to_string()),
            ]
        );
        // And every known kind is recorded exactly once, at its case, with its surface
        let record = |case: &str, kind: &str, surface| NotEvaluated {
            scenario: "s".to_string(),
            case: case.to_string(),
            kind: kind.to_string(),
            surface,
        };
        assert_eq!(
            skipped,
            [
                record(
                    "cross-build-report",
                    "report_rows_equal",
                    "remediation report"
                ),
                record("cross-build-report", "report_status", "remediation report"),
                record("recommend", "recommend_empty", "recommendation endpoint"),
            ]
        );
    }

    /// Verifies that the upstream and Lightwell parts of a fix set are classified separately:
    /// a wrong Lightwell build is in scope, an upstream gap that exists without Lightwell is
    /// baseline.
    #[test]
    fn fixes_are_split_by_origin() {
        let purl = "pkg:maven/g/a@1.0";
        let baseline = snapshot(purl, details("CVE-1", &[]));
        let full = snapshot(purl, details("CVE-1", &["1.0.rhlw-2"]));
        let result = run(
            &expected("affected", &["1.0.rhlw-1"], &["1.1"]),
            &full,
            &baseline,
        );
        assert_eq!(
            result,
            [
                (
                    Class::InScope,
                    "packages.vulnerabilities.fixed.lightwell".to_string()
                ),
                (
                    Class::Baseline,
                    "packages.vulnerabilities.fixed.upstream".to_string()
                ),
            ]
        );
    }

    /// Verifies the affected-ness rule: a finding missing without Lightwell is baseline, a
    /// finding that the installed build should resolve but stays is in scope.
    #[test]
    fn affected_is_classified_by_baseline_and_expectation() {
        let purl = "pkg:maven/g/a@1.0";
        let none = snapshot(purl, json!({"advisories": []}));
        assert_eq!(
            run(&expected("affected", &[], &[]), &none, &none),
            [(
                Class::Baseline,
                "packages.vulnerabilities.status".to_string()
            )]
        );
        let affected = snapshot(purl, details("CVE-1", &[]));
        assert_eq!(
            run(&expected("fixed", &[], &[]), &affected, &affected),
            [(
                Class::InScope,
                "packages.vulnerabilities.status".to_string()
            )]
        );
    }

    /// Verifies that a Lightwell record's status, in either response order, adds its fixes to the
    /// upstream row without becoming a scoring source, and creates no row on its own.
    #[rstest::rstest]
    #[case::upstream_first(false)]
    #[case::record_first(true)]
    fn sbom_rows_keep_records_as_remediation(#[case] record_first: bool) {
        // Given the Jackson upstream status and its scoreless 00005 record status
        let status = |scores: Value, fixes: Value| {
            json!({
                "identifier": "CVE-2026-18401",
                "status": "affected",
                "packages": [{"id": "jackson-core-2.17.3"}],
                "scores": scores,
                "fixed_versions": fixes,
            })
        };
        let ghsa = json!({"identifier": "GHSA-72hv-8253-57qq", "status": [status(
            json!([{"type": "4.0", "value": 6.9, "severity": "medium"}]),
            json!(["2.18.6", "2.21.1"]),
        )]});
        let record = json!({"identifier": "RHLW-2026-7dcb1a44e2edeb0e", "status": [status(
            json!([]),
            json!(["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"]),
        )]});
        let advisories = if record_first {
            json!([record, ghsa])
        } else {
            json!([ghsa, record])
        };

        // When building the tab rows
        let rows = sbom_rows(&json!({"advisory": advisories}));

        // Then one row, scored from the GHSA, lists both upstream and Lightwell fixes
        let row = &rows["CVE-2026-18401"];
        assert_eq!(
            row.per_advisory.keys().collect::<Vec<_>>(),
            vec!["GHSA-72hv-8253-57qq"]
        );
        assert_eq!(ui_tab_severity(row), ("medium".to_string(), Some(6.9)));
        assert_eq!(
            row.components["jackson-core-2.17.3"],
            strings(&json!([
                "2.17.3.rhlw-00005",
                "2.17.3.rhlw-00006",
                "2.18.6",
                "2.21.1"
            ]))
        );
        // And the record alone makes no row
        assert!(sbom_rows(&json!({"advisory": [record]})).is_empty());
    }

    /// Verifies the release SBOM tab severity rule: the earlier CVSS version wins over a higher
    /// score, and an advisory without scores makes the row unknown.
    #[test]
    fn ui_tab_severity_follows_the_release_rule() {
        let row = |scores: &[(&str, &str, f64, &str)]| {
            let mut row = SbomRow::default();
            for (advisory, version, score, severity) in scores {
                row.per_advisory
                    .entry(advisory.to_string())
                    .or_default()
                    .push((version.to_string(), *score, severity.to_string()));
            }
            row
        };
        assert_eq!(
            ui_tab_severity(&row(&[
                ("A", "3.1", 5.3, "medium"),
                ("B", "4.0", 9.0, "critical")
            ])),
            ("medium".to_string(), Some(5.3))
        );
        let mut unscored = row(&[("A", "3.1", 5.3, "medium")]);
        unscored.per_advisory.insert("B".into(), vec![]);
        assert_eq!(ui_tab_severity(&unscored), ("unknown".to_string(), None));
    }

    /// Verifies the unlisted-build decision: a later revision on a recorded line carries the
    /// fix of the CVEs that record names; a recorded fix itself, an earlier revision, another
    /// prefix or flavor, another package and another CVE do not.
    #[test]
    fn unlisted_build_carries_only_its_line_fix() {
        let fixes = [LineFix {
            package: "pkg:maven/ch.qos.logback/logback-core".into(),
            fixed: "1.5.16.rhlw-00002".into(),
            cves: BTreeSet::from(["CVE-2026-10532".to_string()]),
        }];
        let core = |version: &str| format!("pkg:maven/ch.qos.logback/logback-core@{version}");
        assert!(carries_line_fix(
            &fixes,
            &core("1.5.16.rhlw-00022"),
            "CVE-2026-10532"
        ));
        assert!(!carries_line_fix(
            &fixes,
            &core("1.5.16.rhlw-00002"),
            "CVE-2026-10532"
        ));
        assert!(!carries_line_fix(
            &fixes,
            &core("1.5.16.rhlw-00001"),
            "CVE-2026-10532"
        ));
        assert!(!carries_line_fix(
            &fixes,
            &core("1.5.16.redhat-00022"),
            "CVE-2026-10532"
        ));
        assert!(!carries_line_fix(
            &fixes,
            &core("1.5.16.android-rhlw-00022"),
            "CVE-2026-10532"
        ));
        assert!(!carries_line_fix(
            &fixes,
            &core("1.5.16.rhlw-00022"),
            "CVE-2026-1225"
        ));
        assert!(!carries_line_fix(
            &fixes,
            "pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00022",
            "CVE-2026-10532"
        ));
    }

    // Trimmed real scenarios of PR #3030 @ 309147da: the expected file and Lightwell records of
    // the scenario, and the baseline and full snapshots a sweep recorded, for a few SBOMs and
    // CVEs (see `etc/test-data/lightwell_sweep_compare/README.md`).
    const LOGBACK: &str = include_str!(
        "../../../../../etc/test-data/lightwell_sweep_compare/lightwell_crossbranch_per_cve_logback.json"
    );
    const JACKSON: &str = include_str!(
        "../../../../../etc/test-data/lightwell_sweep_compare/lightwell_build_collision_jackson_core.json"
    );
    const DEBEZIUM: &str = include_str!(
        "../../../../../etc/test-data/lightwell_sweep_compare/lightwell_rh_csaf_agree_debezium_3_6.json"
    );

    const LOGBACK_BUILD: &str = "pkg:maven/ch.qos.logback/logback-core@1.5.16.rhlw-00022";
    const LOGBACK_SBOM: &str = "sbom_1_5_16_rhlw_00022.cdx.json";
    const JACKSON_00005: &str = "sbom_2_17_3_rhlw_00005.cdx.json";
    const JACKSON_00006: &str = "sbom_2_17_3_rhlw_00006.cdx.json";
    const DEBEZIUM_SBOM: &str = "rhint-debezium-3.6.spdx.json";
    const MARIADB_3_5_9_JAR: &str = "SPDXRef-b810703c059e3930fe72fc32674f35c28ceeb7b9467778031e5b7ad3e9044f41-pkg-maven-org.mariadb.jdbc-mariadb-java-client-3.5.9.redhat-00001-type-jar";

    /// A difference's location: field, PURL, SBOM, CVE.
    type Location = (String, Option<String>, Option<String>, Option<String>);

    fn location(field: &str, purl: Option<&str>, sbom: Option<&str>, cve: &str) -> Location {
        (
            field.to_string(),
            purl.map(ToString::to_string),
            sbom.map(ToString::to_string),
            Some(cve.to_string()),
        )
    }

    /// Compare a trimmed scenario after `regress` changed its full snapshot (given the baseline).
    fn compare_fixture(
        text: &str,
        regress: impl FnOnce(&mut Value, &Value),
    ) -> anyhow::Result<Vec<Difference>> {
        let doc: Value = serde_json::from_str(text)?;
        let records = doc["records"].as_array().cloned().unwrap_or_default();
        let withdrawn = withdrawn(&records);
        let fixes = line_fixes(&records);
        let mut full = doc["full"].clone();
        regress(&mut full, &doc["baseline"]);
        Ok(compare(&Inputs {
            scenario: doc["scenario"].as_str().unwrap_or_default(),
            expected: &doc["expected"],
            full: &full,
            baseline: &doc["baseline"],
            withdrawn: &withdrawn,
            line_fixes: &fixes,
        }))
    }

    /// The locations of the differences of a class.
    fn of_class(differences: &[Difference], class: Class) -> BTreeSet<Location> {
        differences
            .iter()
            .filter(|d| d.class == class)
            .map(|d| {
                (
                    d.field.clone(),
                    d.purl.clone(),
                    d.sbom.clone(),
                    d.cve.clone(),
                )
            })
            .collect()
    }

    /// Fail unless every location has an in-scope difference.
    fn assert_rejected(differences: &[Difference], wanted: &[Location]) {
        let in_scope = of_class(differences, Class::InScope);
        let missing = wanted
            .iter()
            .filter(|l| !in_scope.contains(*l))
            .collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "not rejected: {missing:?}; in scope: {in_scope:?}"
        );
    }

    /// The affected statuses of `cve` in a package's details or an SBOM's advisories.
    fn affected_statuses<'a>(
        advisories: &'a mut Value,
        key: &'a str,
        cve: &'a str,
    ) -> impl Iterator<Item = &'a mut Value> {
        advisories
            .as_array_mut()
            .into_iter()
            .flatten()
            .flat_map(|advisory| advisory["status"].as_array_mut().into_iter().flatten())
            .filter(move |status| {
                status["status"] == "affected"
                    && (status[key] == cve || status[key]["identifier"] == cve)
            })
    }

    /// The `urn:uuid:` id of an SBOM in a snapshot.
    fn urn(snapshot: &Value, file: &str) -> String {
        format!(
            "urn:uuid:{}",
            snapshot["sbom_ids"][file].as_str().unwrap_or_default()
        )
    }

    /// Verifies that the recorded snapshots pass, and that Logback 00022 is reported as carrying
    /// its line's fix of CVE-2026-10532 at exactly the agreed locations.
    #[test]
    fn recorded_snapshots_pass_with_their_decisions() -> anyhow::Result<()> {
        for text in [LOGBACK, JACKSON, DEBEZIUM] {
            let differences = compare_fixture(text, |_, _| {})?;
            assert_eq!(of_class(&differences, Class::InScope), BTreeSet::new());
        }
        let differences = compare_fixture(LOGBACK, |_, _| {})?;
        assert_eq!(
            of_class(&differences, Class::Decision),
            BTreeSet::from([
                location(
                    "packages.vulnerabilities.status",
                    Some(LOGBACK_BUILD),
                    None,
                    "CVE-2026-10532"
                ),
                location(
                    "sboms.vulnerabilities_tab.rows",
                    None,
                    Some(LOGBACK_SBOM),
                    "CVE-2026-10532"
                ),
                location(
                    "vulnerabilities.related_sboms.affected",
                    None,
                    Some(LOGBACK_SBOM),
                    "CVE-2026-10532"
                ),
            ])
        );
        Ok(())
    }

    /// Verifies that a resolver revert fails although it matches the uncorrected fixture: 00022
    /// affected by CVE-2026-10532 again in its details, its SBOM row and the CVE's related SBOMs.
    #[test]
    fn logback_resolver_revert_is_rejected() -> anyhow::Result<()> {
        // Given the full snapshot with 00022 back to its pre-Lightwell state
        let differences = compare_fixture(LOGBACK, |full, baseline| {
            full["purls"][LOGBACK_BUILD] = baseline["purls"][LOGBACK_BUILD].clone();
            full["sboms"][LOGBACK_SBOM] = baseline["sboms"][LOGBACK_SBOM].clone();
            let sbom = urn(full, LOGBACK_SBOM);
            let before =
                baseline["vulnerabilities"]["CVE-2026-10532"]["body"]["advisories"].clone();
            for advisory in full["vulnerabilities"]["CVE-2026-10532"]["body"]["advisories"]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                let entry = before
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|b| b["identifier"] == advisory["identifier"])
                    .flat_map(|b| b["sboms"].as_array().into_iter().flatten())
                    .find(|e| e["id"] == sbom.as_str())
                    .cloned();
                if let (Some(entry), Some(sboms)) = (entry, advisory["sboms"].as_array_mut()) {
                    sboms.retain(|e| e["id"] != sbom.as_str());
                    sboms.push(entry);
                }
            }
        })?;

        // Then each agreed location is rejected
        assert_rejected(
            &differences,
            &[
                location(
                    "packages.vulnerabilities.status",
                    Some(LOGBACK_BUILD),
                    None,
                    "CVE-2026-10532",
                ),
                location(
                    "sboms.vulnerabilities_tab.rows",
                    None,
                    Some(LOGBACK_SBOM),
                    "CVE-2026-10532",
                ),
                location(
                    "vulnerabilities.related_sboms.affected",
                    None,
                    Some(LOGBACK_SBOM),
                    "CVE-2026-10532",
                ),
            ],
        );
        Ok(())
    }

    /// Verifies that dropping 00022's SBOM from CVE-2026-10532's related SBOMs fails: the agreed
    /// status is `fixed`, not absent.
    #[test]
    fn logback_dropped_related_sbom_is_rejected() -> anyhow::Result<()> {
        let differences = compare_fixture(LOGBACK, |full, _| {
            let sbom = urn(full, LOGBACK_SBOM);
            for advisory in full["vulnerabilities"]["CVE-2026-10532"]["body"]["advisories"]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                if let Some(sboms) = advisory["sboms"].as_array_mut() {
                    sboms.retain(|e| e["id"] != sbom.as_str());
                }
            }
        })?;
        assert_rejected(
            &differences,
            &[location(
                "vulnerabilities.related_sboms.status",
                None,
                Some(LOGBACK_SBOM),
                "CVE-2026-10532",
            )],
        );
        Ok(())
    }

    /// Verifies that 00022 left affected by CVE-2026-10532 with another line's build fails, both
    /// as a finding the line's fix resolves and as an off-line offer.
    #[test]
    fn logback_wrong_fix_on_unlisted_build_is_rejected() -> anyhow::Result<()> {
        let differences = compare_fixture(LOGBACK, |full, baseline| {
            let mut details = baseline["purls"][LOGBACK_BUILD].clone();
            for status in affected_statuses(
                &mut details["advisories"],
                "vulnerability",
                "CVE-2026-10532",
            ) {
                if let Some(fixes) = status["fixed_versions"].as_array_mut() {
                    fixes.push(json!("1.5.18.rhlw-00001"));
                }
            }
            full["purls"][LOGBACK_BUILD] = details;
        })?;
        assert_rejected(
            &differences,
            &[
                location(
                    "packages.vulnerabilities.status",
                    Some(LOGBACK_BUILD),
                    None,
                    "CVE-2026-10532",
                ),
                location(
                    "packages.installed_build.offers",
                    Some(LOGBACK_BUILD),
                    None,
                    "CVE-2026-10532",
                ),
            ],
        );
        Ok(())
    }

    /// Verifies that 00022 is never offered an off-line fix: the 1.5.18 line's real fix of
    /// CVE-2026-1225 (which 00022 stays affected by) fails in its details and its SBOM row.
    #[test]
    fn logback_off_line_offer_is_rejected() -> anyhow::Result<()> {
        let differences = compare_fixture(LOGBACK, |full, _| {
            for status in affected_statuses(
                &mut full["purls"][LOGBACK_BUILD]["advisories"],
                "vulnerability",
                "CVE-2026-1225",
            ) {
                if let Some(fixes) = status["fixed_versions"].as_array_mut() {
                    fixes.push(json!("1.5.18.rhlw-00003"));
                }
            }
            for status in affected_statuses(
                &mut full["sboms"][LOGBACK_SBOM]["advisory"],
                "identifier",
                "CVE-2026-1225",
            ) {
                if let Some(fixes) = status["fixed_versions"].as_array_mut() {
                    fixes.push(json!("1.5.18.rhlw-00003"));
                }
            }
        })?;
        assert_rejected(
            &differences,
            &[
                location(
                    "packages.installed_build.offers",
                    Some(LOGBACK_BUILD),
                    None,
                    "CVE-2026-1225",
                ),
                location(
                    "sboms.installed_build.offers",
                    Some(LOGBACK_BUILD),
                    Some(LOGBACK_SBOM),
                    "CVE-2026-1225",
                ),
            ],
        );
        Ok(())
    }

    /// Verifies that SBOM list counts the SBOM's own rows do not have fail, although the SBOM has
    /// a baseline difference (CVE-2026-68498, TC-7954).
    #[test]
    fn jackson_list_counts_without_rows_are_rejected() -> anyhow::Result<()> {
        let differences = compare_fixture(JACKSON, |full, _| {
            full["sboms"][JACKSON_00005]["list_item"]["advisories"] = json!({
                "critical": 0, "high": 3, "medium": 1, "low": 0, "none": 0, "unknown": 0, "total": 4
            });
        })?;
        let in_scope = of_class(&differences, Class::InScope);
        for field in ["sboms.sbom_list.parity", "sboms.sbom_list"] {
            let at = (
                field.to_string(),
                None,
                Some(JACKSON_00005.to_string()),
                None,
            );
            assert!(in_scope.contains(&at), "{field} not rejected: {in_scope:?}");
        }
        Ok(())
    }

    /// Verifies that the baseline difference of CVE-2026-68498 does not explain another CVE's
    /// count: CVE-2026-18401 back in 00005's rows and list, consistently, fails.
    #[test]
    fn jackson_baseline_cve_does_not_excuse_another_cve() -> anyhow::Result<()> {
        let differences = compare_fixture(JACKSON, |full, baseline| {
            let mut advisory = baseline["sboms"][JACKSON_00005]["advisory"].clone();
            for item in advisory.as_array_mut().into_iter().flatten() {
                if let Some(statuses) = item["status"].as_array_mut() {
                    statuses.retain(|s| s["identifier"] == "CVE-2026-18401");
                }
            }
            full["sboms"][JACKSON_00005]["advisory"] = advisory;
            let rows = sbom_rows(&full["sboms"][JACKSON_00005]);
            full["sboms"][JACKSON_00005]["list_item"]["advisories"] = json!(row_buckets(&rows));
        })?;
        let in_scope = of_class(&differences, Class::InScope);
        assert!(
            !in_scope.contains(&(
                "sboms.sbom_list.parity".to_string(),
                None,
                Some(JACKSON_00005.to_string()),
                None
            )),
            "the injection keeps the list consistent with the rows"
        );
        assert!(
            in_scope.contains(&(
                "sboms.sbom_list".to_string(),
                None,
                Some(JACKSON_00005.to_string()),
                None
            )),
            "the list change is excused: {in_scope:?}"
        );
        Ok(())
    }

    /// Verifies that `not_affected` does not pass for an expected `fixed` related SBOM.
    #[test]
    fn jackson_not_affected_is_not_fixed() -> anyhow::Result<()> {
        let differences = compare_fixture(JACKSON, |full, _| {
            let sbom = urn(full, JACKSON_00006);
            for advisory in full["vulnerabilities"]["CVE-2026-18401"]["body"]["advisories"]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                for entry in advisory["sboms"].as_array_mut().into_iter().flatten() {
                    if entry["id"] == sbom.as_str()
                        && let Some(statuses) = entry["purl_statuses"].as_object_mut()
                        && let Some(value) = statuses.remove("fixed")
                    {
                        statuses.insert("not_affected".to_string(), value);
                    }
                }
            }
        })?;
        assert_rejected(
            &differences,
            &[location(
                "vulnerabilities.related_sboms.status",
                None,
                Some(JACKSON_00006),
                "CVE-2026-18401",
            )],
        );
        Ok(())
    }

    /// Verifies that an extra affected component fails: the Debezium SBOM's CVE-2026-55856 row
    /// also listing the 3.5.9 JAR, which upstream fixes.
    #[test]
    fn debezium_extra_affected_component_is_rejected() -> anyhow::Result<()> {
        let differences = compare_fixture(DEBEZIUM, |full, _| {
            for status in affected_statuses(
                &mut full["sboms"][DEBEZIUM_SBOM]["advisory"],
                "identifier",
                "CVE-2026-55856",
            ) {
                if let Some(packages) = status["packages"].as_array_mut() {
                    packages.push(json!({"id": MARIADB_3_5_9_JAR}));
                }
            }
        })?;
        assert_rejected(
            &differences,
            &[location(
                "sboms.vulnerabilities_tab.rows.components",
                Some("pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001"),
                Some(DEBEZIUM_SBOM),
                "CVE-2026-55856",
            )],
        );
        Ok(())
    }

    /// Verifies that in an SBOM installing both the Logback base and the unlisted build, the
    /// agreed row drops only the build: the base stays affected, so the row and the SBOM's
    /// related-SBOM status stay. The SBOM is composed from the two real SBOMs' components.
    #[test]
    fn unlisted_build_leaves_only_its_own_row_component() -> anyhow::Result<()> {
        // Given the real Logback records and an SBOM with both components affected
        let doc: Value = serde_json::from_str(LOGBACK)?;
        let records = doc["records"].as_array().cloned().unwrap_or_default();
        let fixes = line_fixes(&records);
        let expected = json!({
            "packages": {},
            "sboms": {"mixed": {
                "components": {
                    "base": {"package": "pkg:maven/ch.qos.logback/logback-core", "version": "1.5.16"},
                    "build": {"package": "pkg:maven/ch.qos.logback/logback-core", "version": "1.5.16.rhlw-00022"},
                },
                "sbom_list": {"medium": 1},
                "vulnerabilities_tab": {"rows": [{
                    "id": "CVE-2026-10532", "severity": "medium", "score": 6.3,
                    "fixes": {"base": {"upstream": ["1.5.34"]}, "build": {"upstream": ["1.5.34"]}},
                }]},
            }},
            "vulnerabilities": {"CVE-2026-10532": {"related_sboms": [{"sbom": "mixed", "status": "affected"}]}},
        });

        // When the decisions are applied
        let withdrawn = BTreeMap::new();
        let agreed = agree(&Inputs {
            scenario: "mixed",
            expected: &expected,
            full: &Value::Null,
            baseline: &Value::Null,
            withdrawn: &withdrawn,
            line_fixes: &fixes,
        });

        // Then only the build leaves the row; the row, its count and the status stay
        let sbom = &agreed.expected["sboms"]["mixed"];
        assert_eq!(
            sbom["vulnerabilities_tab"]["rows"][0]["fixes"],
            json!({"base": {"upstream": ["1.5.34"]}})
        );
        assert_eq!(sbom["sbom_list"], json!({"medium": 1}));
        assert_eq!(
            agreed.expected["vulnerabilities"]["CVE-2026-10532"]["related_sboms"][0]["status"],
            "affected"
        );
        assert_eq!(agreed.removed_rows, BTreeMap::new());
        Ok(())
    }
}
