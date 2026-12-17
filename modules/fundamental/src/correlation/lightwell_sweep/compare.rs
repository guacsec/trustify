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
//! * [`Class::Decision`]: an agreed rule that differs from the expected file, recognized from the
//!   scenario's own records rather than listed by hand:
//!   - a withdrawn record stays listed among the CVE's related advisories (withdrawal removes it
//!     as fix evidence, not as a reference; decided 2026-12-15), from the record's `withdrawn`;
//!   - an unlisted build carries its line's fix (decided 2026-12-17): the installed version is no
//!     recorded fix but an active record's literal fix prefix followed by a terminal number at or
//!     above that record's, on the same package, and the record names the CVE.
//!
//! Fixed versions are split: the baseline's fixed versions are the upstream ones, the remainder
//! of the full snapshot's are Lightwell's, so each part is classified on its own.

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

/// The inputs of one comparison.
pub(super) struct Inputs<'a> {
    pub(super) scenario: &'a str,
    pub(super) expected: &'a Value,
    pub(super) full: &'a Value,
    pub(super) baseline: &'a Value,
    /// The Lightwell records whose document sets `withdrawn`.
    pub(super) withdrawn: &'a BTreeSet<String>,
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

/// The affected rows of an SBOM's `GET /sbom/{id}/advisory`.
fn sbom_rows(sbom: &Value) -> BTreeMap<String, SbomRow> {
    let mut result = BTreeMap::<String, SbomRow>::new();
    for advisory in sbom["advisory"].as_array().into_iter().flatten() {
        let advisory_id = advisory["identifier"].as_str().unwrap_or_default();
        for status in advisory["status"].as_array().into_iter().flatten() {
            if status["status"] != "affected" {
                continue;
            }
            let Some(cve) = status["identifier"].as_str() else {
                continue;
            };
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
    differences: Vec<Difference>,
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

    /// The class of a derived field (a count or list derived from per-CVE values) of a PURL or
    /// SBOM: in scope when any per-CVE difference there is, or when there is none to explain it;
    /// otherwise a decision when any is, otherwise baseline.
    fn derived_class(&self, purl: Option<&str>, sbom: Option<&str>) -> Class {
        derived_class(&self.differences, purl, sbom)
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

/// See [`Comparison::derived_class`].
fn derived_class(differences: &[Difference], purl: Option<&str>, sbom: Option<&str>) -> Class {
    let related = differences
        .iter()
        .filter(|d| {
            d.cve.is_some()
                && (purl.is_some() && d.purl.as_deref() == purl
                    || sbom.is_some() && d.sbom.as_deref() == sbom)
        })
        .map(|d| d.class)
        .collect::<BTreeSet<_>>();
    if related.is_empty() || related.contains(&Class::InScope) {
        Class::InScope
    } else if related.contains(&Class::Decision) {
        Class::Decision
    } else {
        Class::Baseline
    }
}

/// Whether a field is derived from per-CVE values.
fn is_derived(field: &str) -> bool {
    field.ends_with("package_list")
        || field.ends_with("sbom_list")
        || field.ends_with(".remediations")
        || field.ends_with(".sbom_total")
}

/// Reclassify as decisions the in-scope differences the unlisted-build rule explains, then the
/// derived fields from their per-CVE differences.
fn apply_decisions(inputs: &Inputs<'_>, differences: &mut [Difference]) {
    for difference in differences.iter_mut() {
        if difference.class != Class::InScope {
            continue;
        }
        let Some(cve) = difference.cve.as_deref() else {
            continue;
        };
        let purls = match (&difference.purl, &difference.sbom) {
            (Some(purl), _) => vec![purl.clone()],
            (None, Some(sbom)) => inputs.expected["sboms"][sbom]["components"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(_, c)| {
                    format!(
                        "{}@{}",
                        c["package"].as_str().unwrap_or_default(),
                        c["version"].as_str().unwrap_or_default()
                    )
                })
                .collect(),
            (None, None) => vec![],
        };
        if purls
            .iter()
            .any(|purl| carries_line_fix(inputs.line_fixes, purl, cve))
        {
            difference.class = Class::Decision;
            difference.reason =
                "an unlisted build carries its line's fix (decided 2026-12-17)".to_string();
        }
    }
    let derived = differences
        .iter()
        .enumerate()
        .filter(|(_, d)| d.cve.is_none() && is_derived(&d.field) && d.class != Class::OutOfScope)
        .map(|(index, d)| {
            (
                index,
                derived_class(differences, d.purl.as_deref(), d.sbom.as_deref()),
            )
        })
        .collect::<Vec<_>>();
    for (index, class) in derived {
        differences[index].class = class;
    }
}

/// `(package, version)` → its details in a snapshot.
fn details<'a>(snapshot: &'a Value, package: &str, version: &str) -> Option<&'a Value> {
    snapshot["purls"]
        .get(format!("{package}@{version}"))
        .filter(|value| !value.is_null())
}

/// Compare one scenario.
pub(super) fn compare(inputs: &Inputs<'_>) -> Vec<Difference> {
    let mut c = Comparison {
        inputs,
        differences: Vec::new(),
    };
    let expected = inputs.expected;
    packages(&mut c, expected);
    sboms(&mut c, expected);
    vulnerabilities(&mut c, expected);
    assertions(&mut c, expected);
    let mut differences = c.differences;
    apply_decisions(inputs, &mut differences);
    differences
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
            let mut buckets = BTreeMap::<String, u64>::new();
            let mut remediations = 0;
            for cve in full.values().filter(|v| v.affected) {
                let severity = cve
                    .severity
                    .as_ref()
                    .map_or("unknown".to_string(), |s| s.0.clone());
                *buckets.entry(severity).or_default() += 1;
                remediations += usize::from(!cve.fixes.is_empty());
            }
            let list = &entry["package_list"];
            let actual = json!({"vulnerabilities": buckets, "remediations": remediations});
            let wanted = json!({
                "vulnerabilities": list["vulnerabilities"].as_object().cloned().unwrap_or_default(),
                "remediations": list["remediations"].as_u64().unwrap_or_default(),
            });
            if !list.is_null() && actual != wanted {
                let class = c.derived_class(Some(&purl), None);
                c.push(
                    class,
                    "packages.package_list",
                    At {
                        purl: Some(&purl),
                        ..Default::default()
                    },
                    wanted,
                    actual,
                    "derived from the package's CVE differences",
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
        }
        let wanted = entry["sbom_list"].as_object().cloned().unwrap_or_default();
        let actual = list_buckets(full);
        if json!(actual) != Value::Object(wanted.clone()) {
            let class = c.derived_class(None, Some(file));
            c.push(
                class,
                "sboms.sbom_list",
                At {
                    sbom: Some(file),
                    ..Default::default()
                },
                Value::Object(wanted),
                json!(actual),
                "derived from the SBOM's CVE differences",
            );
        }
    }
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
            let (class, reason) = if listed && c.inputs.withdrawn.contains(record) {
                (
                    Class::Decision,
                    "a withdrawn record stays a reference (decided 2026-12-15)",
                )
            } else {
                (Class::InScope, "Lightwell records naming the CVE")
            };
            c.push(
                class,
                "vulnerabilities.related_advisories.remediation",
                at(),
                json!(wanted_records.contains(record).then_some(record)),
                json!(listed.then_some(record)),
                reason,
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
            let listed = !act.is_empty();
            if exp.is_some() != listed {
                let class = if act == base {
                    Class::Baseline
                } else {
                    Class::InScope
                };
                c.push(
                    class,
                    "vulnerabilities.related_sboms.listed",
                    at(),
                    json!(exp),
                    json!(act),
                    "SBOMs listed with a non-affected status",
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
                // The remediation report and the Recommendation endpoint are unchanged (AC5)
                "report_has_row"
                | "report_no_rows"
                | "report_rows_not_only"
                | "report_status"
                | "unremediated_includes"
                | "recommend_empty"
                | "not_recommended" => {}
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
                                    let exp_affected = expect["status"] == "affected";
                                    if expect.get("status").is_some()
                                        && !c.affected(
                                            &field,
                                            at_purl(purl, Some(&cve)),
                                            exp_affected,
                                            act.affected,
                                            base.affected,
                                            expect["status"] == "fixed",
                                            expect["status"].clone(),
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
                                if Some(count) != assertion["count"].as_u64() {
                                    let class = c.derived_class(Some(purl), None);
                                    c.push(
                                        class,
                                        &field,
                                        at_purl(purl, None),
                                        assertion["count"].clone(),
                                        json!(count),
                                        "derived from the package's CVE differences",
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
                            if Some(total) != assertion["total"].as_u64() {
                                let class = c.derived_class(None, Some(file));
                                c.push(
                                    class,
                                    &field,
                                    at(),
                                    assertion["total"].clone(),
                                    json!(total),
                                    "derived from the SBOM's CVE differences",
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
                    if cve_view(c.inputs.full, cve)
                        .is_some_and(|(advisories, ..)| advisories.contains(record))
                    {
                        let (class, reason) = if c.inputs.withdrawn.contains(record) {
                            (
                                Class::Decision,
                                "a withdrawn record stays a reference (decided 2026-12-15)",
                            )
                        } else {
                            (Class::InScope, "the record must not be related")
                        };
                        c.push(
                            class,
                            &field,
                            At {
                                cve: Some(cve),
                                ..Default::default()
                            },
                            json!(null),
                            json!(record),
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
        let withdrawn = BTreeSet::new();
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
}
