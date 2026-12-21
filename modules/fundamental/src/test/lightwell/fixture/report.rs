use super::{Assertion, ExpectedCompact, ExpectedDetailed, ImpactSummary, ReportRow, SbomSummary};
use crate::test::lightwell::compare::report_rows_equal;
use anyhow::{Context, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use trustify_common::purl::Purl;

pub(super) fn validate(
    compact: &ExpectedCompact,
    detailed: &ExpectedDetailed,
) -> anyhow::Result<()> {
    let page = &compact.pages.remediation_report;
    let report = &detailed.remediation_report;
    let mut inputs = BTreeSet::new();
    let mut summaries = BTreeMap::new();
    let mut targets = BTreeMap::new();
    for (file, components) in &compact.sboms {
        let mut packages = BTreeSet::new();
        let mut cves = BTreeSet::new();
        for component in components.values() {
            let mut input: Purl = component.purl.parse()?;
            input.qualifiers.clear();
            let key = input.to_string();
            let version = input.version.take().context("missing input version")?;
            let package = detailed
                .packages
                .get(&input.to_string())
                .and_then(|versions| versions.get(&version))
                .with_context(|| format!("missing detailed package {key}"))?;
            ensure!(
                package.vulnerabilities == component.vulnerabilities,
                "{key}: conflicting vulnerability expectations"
            );
            input.version = Some(version);
            let mut fixes = BTreeMap::new();
            for (id, vuln) in &component.vulnerabilities {
                if let Some(version) = vuln.lw_fixed.first() {
                    ensure!(
                        vuln.status == "affected" && input.version.as_ref() != Some(version),
                        "{key}: invalid fix for {id}"
                    );
                    fixes.insert(id, version);
                }
            }
            let status = if fixes.is_empty() {
                "none"
            } else {
                "recommended"
            };
            let component_report = &component.remediation_report;
            ensure!(
                component_report.status == status,
                "{key}: expected {status}"
            );
            let mut outstanding = fixes.clone();
            for recommendation in &component_report.recommendations {
                ensure!(
                    !recommendation.fixes.is_empty(),
                    "{key}: empty report recommendation"
                );
                for id in &recommendation.fixes {
                    ensure!(
                        outstanding.remove(id) == Some(&recommendation.version),
                        "{key}: wrong report target for {id}"
                    );
                }
            }
            ensure!(
                outstanding.is_empty()
                    && component_report.fixed_version.as_ref()
                        == component_report.recommendations.last().map(|r| &r.version),
                "{key}: inconsistent report targets"
            );
            let remaining: BTreeSet<_> = component
                .vulnerabilities
                .iter()
                .filter(|(id, v)| v.status == "affected" && !fixes.contains_key(*id))
                .map(|(id, _)| id)
                .collect();
            ensure!(
                component_report
                    .remediated_cves
                    .iter()
                    .collect::<BTreeSet<_>>()
                    == fixes.keys().copied().collect()
                    && component_report
                        .unremediated_cves
                        .iter()
                        .collect::<BTreeSet<_>>()
                        == remaining,
                "{key}: inconsistent report CVEs"
            );
            inputs.insert(key.clone());
            if !fixes.is_empty() {
                packages.insert(key.clone());
            }
            for (id, version) in fixes {
                cves.insert(id);
                input.version = Some(version.clone());
                targets.insert((file, key.clone(), id), input.to_string());
            }
        }
        summaries.insert(
            file.clone(),
            SbomSummary {
                addressable_packages: packages.len(),
                vulnerability_count: cves.len(),
            },
        );
    }
    let impact = ImpactSummary {
        sboms_with_recommendations: summaries
            .values()
            .filter(|s| s.addressable_packages > 0)
            .count(),
        addressable_packages: targets
            .keys()
            .map(|(_, input, _)| input)
            .collect::<BTreeSet<_>>()
            .len(),
    };
    ensure!(
        page.sboms == summaries,
        "incorrect per-SBOM counts: expected {summaries:?}"
    );
    ensure!(
        page.impact_summary == impact && report.impact_summary == impact,
        "expected {impact:?}"
    );
    let mut rows = Vec::new();
    for row in &report.rows {
        ensure!(
            row.status == "recommended"
                && !row.found_in.is_empty()
                && !row.vulnerabilities.is_empty(),
            "invalid row {row:?}"
        );
        let input = row.purl.parse::<Purl>()?.to_string();
        let target = row.recommended_purl.parse::<Purl>()?.to_string();
        for file in &row.found_in {
            for id in &row.vulnerabilities {
                ensure!(
                    targets.remove(&(file, input.clone(), id)).as_ref() == Some(&target),
                    "{file}: unexpected {input} -> {target} for {id}"
                );
            }
        }
        rows.push(serde_json::to_value(row)?);
    }
    ensure!(targets.is_empty(), "missing fixes: {targets:?}");
    ensure!(
        page.packages.iter().all(|r| r["applied"] == false),
        "compact report contains applied or unclassified rows"
    );
    if let Some(diff) = report_rows_equal(&rows, &page.packages) {
        anyhow::bail!("compact vs detailed: {diff}");
    }
    for case in &detailed.cases {
        for assertion in &case.assertions {
            check_case(assertion, &inputs, &report.rows).with_context(|| case.id.clone())?;
        }
    }
    Ok(())
}

fn check_case(
    assertion: &Assertion,
    inputs: &BTreeSet<String>,
    rows: &[ReportRow],
) -> anyhow::Result<()> {
    let select = |purl: &str| -> anyhow::Result<Vec<&ReportRow>> {
        let key = purl.parse::<Purl>()?;
        ensure!(inputs.contains(&key.to_string()), "unknown input {purl}");
        Ok(rows
            .iter()
            .filter(|row| row.purl.parse::<Purl>().is_ok_and(|p| p == key))
            .collect())
    };
    match assertion {
        Assertion::NotRecommended { build, .. } | Assertion::NeverOffered { build, .. } => {
            ensure!(
                !rows.iter().any(|row| row
                    .recommended_purl
                    .parse::<Purl>()
                    .is_ok_and(|p| p.version.as_ref() == Some(build))),
                "{build}: excluded report target"
            );
        }
        Assertion::ReportStatus { purls, status, .. } => {
            for purl in purls {
                let expected = if select(purl)?.is_empty() {
                    "none"
                } else {
                    "recommended"
                };
                ensure!(
                    status == expected,
                    "{purl}: expected {expected}, got {status}"
                );
            }
        }
        Assertion::ReportNoRows { purls, .. } => {
            for purl in purls {
                ensure!(select(purl)?.is_empty(), "{purl}: unexpected rows");
            }
        }
        Assertion::ReportHasRow { purl, row, .. } => {
            let same = |expected: &Option<Vec<String>>, actual: &[String]| {
                expected
                    .as_ref()
                    .is_none_or(|v| v.len() == actual.len() && actual.iter().all(|x| v.contains(x)))
            };
            ensure!(
                select(purl)?.iter().any(|r| {
                    r.recommended_purl
                        .parse::<Purl>()
                        .is_ok_and(|p| p.version.as_ref() == Some(&row.recommended))
                        && row.status.as_ref().is_none_or(|s| s == &r.status)
                        && (row.advisory_id.is_none() || row.advisory_id == r.advisory_id)
                        && same(&row.vulnerabilities, &r.vulnerabilities)
                        && same(&row.found_in, &r.found_in)
                }),
                "{purl}: missing {row:?}"
            );
        }
        Assertion::ReportRowsEqual {
            purl,
            rows: expected,
            ..
        } => {
            let actual: Vec<Value> = select(purl)?.iter().map(|r| json!(r)).collect();
            let mut full = Vec::new();
            for r in expected {
                let mut target: Purl = purl.parse()?;
                target.version.clone_from(&r.recommended);
                let mut value = json!(r);
                value["purl"] = json!(purl);
                value["recommended"] = Value::Null;
                value["recommended_purl"] = json!(
                    r.recommended_purl
                        .clone()
                        .unwrap_or_else(|| target.to_string())
                );
                full.push(value);
            }
            if let Some(diff) = report_rows_equal(&full, &actual) {
                anyhow::bail!("{purl}: {diff}");
            }
        }
        Assertion::ReportRowsNotOnly {
            purl, recommended, ..
        } => {
            ensure!(
                select(purl)?.iter().any(|r| r
                    .recommended_purl
                    .parse::<Purl>()
                    .is_ok_and(|p| p.version.is_some_and(|v| !recommended.contains(&v)))),
                "{purl}: missing additional target"
            );
        }
        _ => {}
    }
    Ok(())
}

#[tokio::test]
async fn reject_contradictory_report_expectations() -> anyhow::Result<()> {
    let (mut compact, mut detailed) =
        super::load_scenario("lightwell_build_collision_jackson_core").await?;
    compact
        .pages
        .remediation_report
        .impact_summary
        .addressable_packages += 1;
    assert!(validate(&compact, &detailed).is_err());
    compact
        .pages
        .remediation_report
        .impact_summary
        .addressable_packages -= 1;
    detailed.cases[0].assertions.push(Assertion::ReportStatus {
        purls: vec![detailed.remediation_report.rows[0].purl.clone()],
        status: "applied".into(),
        why: None,
    });
    assert!(validate(&compact, &detailed).is_err());
    Ok(())
}
