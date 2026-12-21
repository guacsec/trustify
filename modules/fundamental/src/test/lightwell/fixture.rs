//! Load the two expected JSON files and reject invalid fixtures before ingestion.

use anyhow::{Context, ensure};

mod schema;
pub use schema::*;

/// Canonical 16-scenario registry. Keep sorted for deterministic guards.
pub const SCENARIO_REGISTRY: [&str; 16] = [
    "lightwell_build_collision_jackson_core",
    "lightwell_bundled_upstream_spring-expression",
    "lightwell_crossbranch_awscli",
    "lightwell_crossbranch_per_cve_logback",
    "lightwell_flavor_qualifier_guava",
    "lightwell_jackson_databind",
    "lightwell_negative_test_build",
    "lightwell_padded_base_commons-net",
    "lightwell_pep440_local_version_pypdf2",
    "lightwell_rh_csaf_agree_debezium_3_6",
    "lightwell_suffix_final_netty-all",
    "lightwell_superseded_rebuild_assertj",
    "lightwell_triple_build_httpclient5",
    "lightwell_withdrawn_logback",
    "lightwell_withdrawn_no_replacement_zookeeper",
    "lightwell_woodstox",
];

// ---- helpers --------------------------------------------------------------

/// Load and validate the fixture contract before an endpoint can ingest any documents.
/// Checks schema, nonempty inputs, allowed statuses and matching manifests/SBOM keys;
/// this is not a full semantic comparison of every value in the two JSON forms.
pub async fn load_scenario(scenario: &str) -> anyhow::Result<(ExpectedCompact, ExpectedDetailed)> {
    let compact = read_json(scenario, "expected-remediation.json").await?;
    let detailed = read_json(scenario, "expected-remediation-detailed.json").await?;
    validate_contract(scenario, &compact, &detailed)?;
    Ok((compact, detailed))
}

fn validate_contract(
    scenario: &str,
    compact: &ExpectedCompact,
    detailed: &ExpectedDetailed,
) -> anyhow::Result<()> {
    ensure!(
        !compact.advisories.is_empty(),
        "{scenario}: advisories empty"
    );
    ensure!(!compact.sboms.is_empty(), "{scenario}: sboms empty");
    ensure!(
        compact.advisories == detailed.advisories,
        "{scenario}: advisories mismatch compact vs detailed"
    );
    ensure!(
        compact.sboms.keys().eq(detailed.sboms.keys()),
        "{scenario}: SBOM file sets differ compact={:?} detailed={:?}",
        compact.sboms.keys().collect::<Vec<_>>(),
        detailed.sboms.keys().collect::<Vec<_>>()
    );
    // Equality above also guarantees nonempty detailed manifests and SBOMs.
    let dir = trustify_test_context::absolute("scenarios")?.join(scenario);
    for file in compact.advisories.iter().chain(compact.sboms.keys()) {
        ensure!(
            dir.join(file).is_file(),
            "{scenario}: missing manifest input {file}"
        );
    }
    for (sbom, components) in &compact.sboms {
        ensure!(
            !components.is_empty(),
            "{scenario} {sbom}: components empty"
        );
        for (component, data) in components {
            ensure!(
                ["none", "recommended", "applied"]
                    .contains(&data.remediation_report.status.as_str()),
                "{scenario} {sbom}/{component}: invalid remediation status {}",
                data.remediation_report.status
            );
            for (cve, vuln) in &data.vulnerabilities {
                ensure!(
                    ["affected", "fixed"].contains(&vuln.status.as_str()),
                    "{scenario} {sbom}/{component}/{cve}: invalid vulnerability status {}",
                    vuln.status
                );
            }
        }
    }
    for case in &detailed.cases {
        ensure!(!case.id.is_empty(), "{scenario}: case missing id");
        for assertion in &case.assertions {
            match assertion {
                Assertion::Vuln { expect, .. } => {
                    if let Some(status) = &expect.status {
                        ensure!(
                            ["affected", "fixed"].contains(&status.as_str()),
                            "{scenario} case {}: invalid vulnerability status {status}",
                            case.id
                        );
                    }
                }
                Assertion::NotRelated { cve, advisory, .. } => {
                    // The endpoint compares exact sets. Reject contradictory exclusions here.
                    let related = detailed
                        .vulnerabilities
                        .get(cve)
                        .and_then(|v| v.related_advisories.as_ref())
                        .context("missing related advisory expectation")?;
                    ensure!(
                        !related.remediation.contains(advisory)
                            && !related.upstream.iter().any(|a| &a.id == advisory)
                            && !related.withdrawn.iter().any(|a| &a.id == advisory),
                        "{scenario}: {advisory} explicitly excluded for {cve}"
                    );
                }
                Assertion::ReportStatus { status, .. } => {
                    ensure!(
                        ["none", "recommended", "applied"].contains(&status.as_str()),
                        "{scenario} case {}: invalid report status {status}",
                        case.id
                    );
                }
                _ => {}
            }
        }
    }
    Ok(())
}

async fn read_json<T: serde::de::DeserializeOwned>(
    scenario: &str,
    file: &str,
) -> anyhow::Result<T> {
    let path = format!("scenarios/{scenario}/{file}");
    let bytes = trustify_test_context::document_bytes(&path)
        .await
        .with_context(|| format!("read {path}"))?;
    serde_json::from_slice(&bytes).with_context(|| format!("decode {path}"))
}

#[tokio::test]
async fn ordinary_recommendations_cover_all_fixes_on_the_highest_build() -> anyhow::Result<()> {
    for scenario in SCENARIO_REGISTRY {
        let (_, detailed) = load_scenario(scenario).await?;
        let compact: serde_json::Value = read_json(scenario, "expected-remediation.json").await?;
        for (base, versions) in detailed.packages {
            for (version, package) in versions {
                // lw_fixed is ordered lowest first. An already applied build with
                // no outstanding Lightwell fix has no upgrade to select here.
                let Some(highest) = package
                    .vulnerabilities
                    .values()
                    .find(|v| v.lw_fixed.len() > 1)
                    .and_then(|v| v.lw_fixed.last())
                else {
                    continue;
                };
                let input = format!("{base}@{version}");
                let [target] = package.recommend.as_slice() else {
                    anyhow::bail!("{input}: expected exactly one ordinary recommendation");
                };
                assert_eq!(&target.version, highest, "{input}");
                for (cve, v) in &package.vulnerabilities {
                    if !v.lw_fixed.is_empty() {
                        assert_eq!(v.lw_fixed.last(), Some(highest), "{input}: {cve}");
                        assert!(target.fixed.contains(cve), "{input}: {cve}");
                    }
                }
                let fixed: Vec<_> = target
                    .fixed
                    .iter()
                    .map(|id| serde_json::json!({"id": id, "status": "Fixed"}))
                    .collect();
                assert_eq!(
                    compact["pages"]["recommend"][&input],
                    serde_json::json!([{
                        "package": format!("{base}@{highest}"),
                        "vulnerabilities": fixed,
                    }]),
                    "{input}"
                );
            }
        }
    }
    Ok(())
}
