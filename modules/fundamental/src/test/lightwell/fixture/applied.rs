//! Preserve the original fixing advisory even when an installed rebuild inherits its fix.
use super::{ExpectedCompact, ExpectedDetailed, SCENARIO_REGISTRY, load_scenario, read_json};
use anyhow::{Context, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use trustify_common::purl::Purl;

fn first_fixes(
    detailed: &ExpectedDetailed,
    package: &str,
    installed: &str,
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut fixes = BTreeMap::new();
    let active = detailed
        .inputs
        .lightwell_advisories
        .iter()
        .filter(|a| a.purl == package && a.withdrawn.is_none());
    let Some(build) = active.clone().find(|a| a.remediated_version == installed) else {
        // Upstream versions, unpublished builds and withdrawn builds receive no credit.
        return Ok(fixes);
    };
    let order = &detailed
        .version_order
        .get(package)
        .context("missing version order")?
        .ascending;
    let index = order
        .iter()
        .position(|v| v == installed)
        .context("installed build missing from order")?;
    for version in &order[..=index] {
        for source in active.clone().filter(|a| {
            a.backport_base_version == build.backport_base_version
                && &a.remediated_version == version
        }) {
            for cve in &source.cves {
                fixes
                    .entry(cve.clone())
                    .or_insert_with(|| source.id.clone());
            }
        }
    }
    Ok(fixes)
}

pub(super) fn validate(
    compact: &ExpectedCompact,
    detailed: &ExpectedDetailed,
) -> anyhow::Result<()> {
    for (file, components) in &compact.sboms {
        for (name, component) in components {
            let mut purl: Purl = component.purl.parse()?;
            purl.qualifiers.clear();
            let version = purl.version.take().context("missing component version")?;
            let fixes = first_fixes(detailed, &purl.to_string(), &version)?;
            ensure!(
                component.applied_fixes == fixes,
                "{file}/{name}: expected {fixes:?}, got {:?}",
                component.applied_fixes
            );
            for (id, verdict) in &component.vulnerabilities {
                ensure!(
                    (verdict.display.as_deref() == Some("Applied")) == fixes.contains_key(id),
                    "{file}/{name}/{id}: conflicting Applied status"
                );
            }
            for (id, source) in &fixes {
                ensure!(
                    component
                        .vulnerabilities
                        .get(id)
                        .is_some_and(|v| v.status == "fixed"),
                    "{file}/{name}/{id}: missing fixed verdict"
                );
                let cve = detailed
                    .vulnerabilities
                    .get(id)
                    .with_context(|| format!("missing {id}"))?;
                ensure!(
                    cve.related_advisories
                        .as_ref()
                        .is_some_and(|a| a.remediation.contains(source)),
                    "{id}: missing fixing advisory {source}"
                );
                ensure!(
                    cve.related_sboms.iter().any(|s| &s.sbom == file
                        && s.status == "fixed"
                        && s.components.contains(name)),
                    "{file}/{name}/{id}: missing fixed SBOM reference"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn fixing_advisories_match_manifest_documents() -> anyhow::Result<()> {
    for scenario in SCENARIO_REGISTRY {
        let (compact, detailed) = load_scenario(scenario).await?;
        let mut files: BTreeSet<_> = compact
            .advisories
            .iter()
            .filter(|f| f.starts_with("advisories/RHLW-"))
            .collect();
        for a in detailed.inputs.lightwell_advisories {
            ensure!(
                files.remove(&a.file),
                "{scenario}: unexpected or duplicate {}",
                a.file
            );
            let raw: Value = read_json(scenario, &a.file).await?;
            let affected = &raw["affected"][0];
            let lw = &affected["database_specific"]["lightwell"];
            let cves: BTreeSet<_> = raw["upstream"]
                .as_array()
                .context("missing upstream IDs")?
                .iter()
                .filter_map(Value::as_str)
                .filter(|id| id.starts_with("CVE-"))
                .collect();
            ensure!(
                raw["id"] == a.id
                    && raw["withdrawn"].as_str() == a.withdrawn.as_deref()
                    && affected["package"]["purl"] == a.purl
                    && lw["backport_base_version"] == a.backport_base_version
                    && lw["remediated_version"] == a.remediated_version
                    && cves == a.cves.iter().map(String::as_str).collect(),
                "{scenario}: {} disagrees with advisory inputs",
                a.file
            );
        }
        ensure!(
            files.is_empty(),
            "{scenario}: missing advisory inputs {files:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn inherited_fixes_keep_the_first_advisory() -> anyhow::Result<()> {
    let (mut compact, detailed) = load_scenario("lightwell_superseded_rebuild_assertj").await?;
    let file = "sbom_3_24_2_rhlw_00002.cdx.json";
    let component = compact
        .sboms
        .get_mut(file)
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    let cve = "CVE-2026-24400";
    assert_eq!(
        component.applied_fixes.remove(cve).as_deref(),
        Some("RHLW-2026-e6ec7dddaa32b002")
    );
    assert!(validate(&compact, &detailed).is_err());
    // The rebuild explicitly lists this CVE too, but did not introduce the fix.
    compact
        .sboms
        .get_mut(file)
        .unwrap()
        .values_mut()
        .next()
        .unwrap()
        .applied_fixes
        .insert(cve.into(), "RHLW-2026-6c476562c22a0e5c".into());
    assert!(validate(&compact, &detailed).is_err());
    Ok(())
}
