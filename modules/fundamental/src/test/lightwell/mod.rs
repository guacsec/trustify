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

use endpoints::sbom_advisories::Profile;
use endpoints::{
    purl_details, purl_details_encoded, purl_list, recommend, recommend_report, sbom_advisories,
    sbom_list, sbom_packages, vulnerability_details,
};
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_sbom_list(ctx: &IsolatedContext, #[case] scenario: &str) -> anyhow::Result<()> {
    sbom_list::run(ctx, scenario).await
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_purl_details(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    purl_details::run(ctx, scenario).await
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_vulnerability_details(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    vulnerability_details::run(ctx, scenario).await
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_sbom_packages(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    sbom_packages::run(ctx, scenario).await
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_purl_list(ctx: &IsolatedContext, #[case] scenario: &str) -> anyhow::Result<()> {
    purl_list::run(ctx, scenario).await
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_recommend(ctx: &IsolatedContext, #[case] scenario: &str) -> anyhow::Result<()> {
    recommend::run(ctx, scenario).await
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
#[case::lightwell_negative_test_build("lightwell_negative_test_build")]
#[case::lightwell_withdrawn_logback("lightwell_withdrawn_logback")]
#[case::lightwell_withdrawn_no_replacement_zookeeper(
    "lightwell_withdrawn_no_replacement_zookeeper"
)]
#[case::lightwell_woodstox("lightwell_woodstox")]
#[test_log::test(actix_web::test)]
async fn lightwell_recommend_report(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    recommend_report::run(ctx, scenario).await
}

#[test_context(IsolatedContext)]
#[rstest]
#[case::lightwell_rh_csaf_agree_debezium_3_6("lightwell_rh_csaf_agree_debezium_3_6")]
#[test_log::test(actix_web::test)]
async fn lightwell_purl_details_encoded(
    ctx: &IsolatedContext,
    #[case] scenario: &str,
) -> anyhow::Result<()> {
    purl_details_encoded::run(ctx, scenario).await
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
/// Check each registered scenario for all nine profiles plus one encoded PURL case.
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

    // sbom_advisories has two profiles (active/resolved) via enum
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

    // Remaining 7 profiles + encoded — each should have 16 (encoded has 1)
    let n = SCENARIO_REGISTRY.len();
    let profiles = [
        ("sbom_list", n),
        ("purl_details", n),
        ("vulnerability_details", n),
        ("sbom_packages", n),
        ("purl_list", n),
        ("recommend", n),
        ("recommend_report", n),
        ("purl_details_encoded", 1),
    ];
    for (profile, expected) in profiles {
        let prefix = format!("test::lightwell::lightwell_{profile}::");
        let cases: Vec<_> = names
            .iter()
            .filter(|name| name.starts_with(&prefix))
            .collect();
        assert_eq!(
            cases.len(),
            expected,
            "unexpected registrations for {prefix}: {cases:?}"
        );
        if expected == 1 {
            assert!(
                cases
                    .iter()
                    .any(|n| n.ends_with("lightwell_rh_csaf_agree_debezium_3_6")),
                "encoded profile must contain debezium scenario"
            );
        } else {
            for scenario in SCENARIO_REGISTRY {
                let suffix = format!("_{}", scenario.replace('-', "_"));
                assert_eq!(
                    cases.iter().filter(|name| name.ends_with(&suffix)).count(),
                    1,
                    "expected exactly one {profile}/{scenario} registration; found {cases:?}"
                );
            }
        }
    }

    // Total registry: 144 +1 =145 planned endpoint entries per §3 — guard against silent deletion
    let total: usize = profiles.iter().map(|(_, n)| n).sum::<usize>()
        + Profile::ALL.len() * SCENARIO_REGISTRY.len();
    // Only count endpoint profiles, not guards/fixture tests which also start with lightwell_
    let endpoint_prefixes = [
        "test::lightwell::lightwell_sbom_advisories_",
        "test::lightwell::lightwell_sbom_list::",
        "test::lightwell::lightwell_purl_details::",
        "test::lightwell::lightwell_purl_details_encoded::",
        "test::lightwell::lightwell_vulnerability_details::",
        "test::lightwell::lightwell_sbom_packages::",
        "test::lightwell::lightwell_purl_list::",
        "test::lightwell::lightwell_recommend::",
        "test::lightwell::lightwell_recommend_report::",
    ];
    let lightwell_cases: Vec<_> = names
        .iter()
        .filter(|n| endpoint_prefixes.iter().any(|p| n.starts_with(p)))
        .collect();
    assert_eq!(
        lightwell_cases.len(),
        total,
        "total lightwell registrations mismatch: expected {total}, found {}",
        lightwell_cases.len()
    );

    Ok(())
}
