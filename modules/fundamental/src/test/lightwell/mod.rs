//! Start here: each named case owns its context and calls exactly one endpoint profile.
//! See README.md for the reading order, coverage boundaries, and run commands.

pub mod cases;
pub mod compare;
pub mod endpoints;
pub mod evidence;
pub mod expected;
pub mod fixture;
pub mod setup;

use rstest::rstest;
use test_context::test_context;
use test_log::test;

use endpoints::sbom_advisories::{self, Profile};
use fixture::SCENARIO_REGISTRY;
use setup::IsolatedContext;

#[test_context(IsolatedContext)]
#[rstest]
#[case::lightwell_build_collision_jackson_core("lightwell_build_collision_jackson_core")]
#[case::lightwell_bundled_upstream_spring_expression(
    "lightwell_bundled_upstream_spring-expression"
)]
#[case::lightwell_crossbranch_awscli("lightwell_crossbranch_awscli")]
#[case::lightwell_crossbranch_per_cve_logback("lightwell_crossbranch_per_cve_logback")]
#[case::lightwell_flavor_qualifier_guava("lightwell_flavor_qualifier_guava")]
#[case::lightwell_jackson_databind("lightwell_jackson_databind")]
#[case::lightwell_padded_base_commons_net("lightwell_padded_base_commons-net")]
#[case::lightwell_pep440_local_version_pypdf2("lightwell_pep440_local_version_pypdf2")]
#[case::lightwell_rh_csaf_agree_debezium_3_6("lightwell_rh_csaf_agree_debezium_3_6")]
#[case::lightwell_suffix_final_netty_all("lightwell_suffix_final_netty-all")]
#[case::lightwell_superseded_rebuild_assertj("lightwell_superseded_rebuild_assertj")]
#[case::lightwell_triple_build_httpclient5("lightwell_triple_build_httpclient5")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_sbom_advisories_active(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    sbom_advisories::run(ctx, scenario, Profile::Active).await
}

#[test_context(IsolatedContext)]
#[rstest]
#[case::lightwell_build_collision_jackson_core("lightwell_build_collision_jackson_core")]
#[case::lightwell_bundled_upstream_spring_expression(
    "lightwell_bundled_upstream_spring-expression"
)]
#[case::lightwell_crossbranch_awscli("lightwell_crossbranch_awscli")]
#[case::lightwell_crossbranch_per_cve_logback("lightwell_crossbranch_per_cve_logback")]
#[case::lightwell_flavor_qualifier_guava("lightwell_flavor_qualifier_guava")]
#[case::lightwell_jackson_databind("lightwell_jackson_databind")]
#[case::lightwell_padded_base_commons_net("lightwell_padded_base_commons-net")]
#[case::lightwell_pep440_local_version_pypdf2("lightwell_pep440_local_version_pypdf2")]
#[case::lightwell_rh_csaf_agree_debezium_3_6("lightwell_rh_csaf_agree_debezium_3_6")]
#[case::lightwell_suffix_final_netty_all("lightwell_suffix_final_netty-all")]
#[case::lightwell_superseded_rebuild_assertj("lightwell_superseded_rebuild_assertj")]
#[case::lightwell_triple_build_httpclient5("lightwell_triple_build_httpclient5")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_sbom_advisories_resolved(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    sbom_advisories::run(ctx, scenario, Profile::Resolved).await
}

// Database-free checks of fixture inputs and test registration.

#[test]
fn lightwell_scenario_inventory_guard() -> anyhow::Result<()> {
    let scenarios_dir = trustify_test_context::absolute("scenarios")?;
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&scenarios_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("lightwell_") && entry.file_type()?.is_dir() {
            found.push(name);
        }
    }
    found.sort();
    let mut registry = SCENARIO_REGISTRY.to_vec();
    registry.sort();
    assert_eq!(
        found, registry,
        "scenario inventory mismatch: filesystem vs registry. filesystem={found:?} registry={registry:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Fixture contract — database-free, also enforced by each endpoint's setup
// ---------------------------------------------------------------------------

#[test(tokio::test)]
async fn lightwell_fixture_contract() -> anyhow::Result<()> {
    for scenario in SCENARIO_REGISTRY {
        fixture::load_scenario(scenario).await?;
    }
    Ok(())
}

/// Verify actual runner discovery, not a second manually maintained registration list.
#[test]
fn lightwell_registration_manifest_guard() -> anyhow::Result<()> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .arg("--list")
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "test discovery failed: {:?}",
        output.status
    );
    let stdout = String::from_utf8(output.stdout)?;
    let names: Vec<_> = stdout
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .collect();
    for profile in Profile::ALL {
        let prefix = format!("test::lightwell::lightwell_{}::", profile.name());
        let cases: Vec<_> = names
            .iter()
            .filter(|name| name.starts_with(&prefix))
            .collect();
        assert_eq!(
            cases.len(),
            SCENARIO_REGISTRY.len(),
            "unexpected registrations for {prefix}: {cases:?}"
        );
        for scenario in SCENARIO_REGISTRY {
            let suffix = format!("_{}", scenario.replace('-', "_"));
            assert_eq!(
                cases.iter().filter(|name| name.ends_with(&suffix)).count(),
                1,
                "expected exactly one {profile_name}/{scenario} registration; found {cases:?}",
                profile_name = profile.name()
            );
        }
    }
    Ok(())
}
