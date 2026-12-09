use actix_web::web;
use regex::Regex;
use std::{env, sync::Arc};
use trustify_common::{
    capability::VariantFilter,
    db::{self, pagination_cache::PaginationCache},
};
use trustify_module_analysis::service::AnalysisService;
use trustify_module_ingestor::common;
use trustify_module_ingestor::graph::Graph;
use trustify_module_ingestor::service::{IngestorService, validation::Validator};
use trustify_module_storage::service::dispatch::DispatchBackend;
use utoipa::{IntoParams, ToSchema};

use crate::{
    advisory, crypto, exploit, license, organization, product,
    purl::{
        self,
        service::{DEFAULT_REPORT_CANDIDATE_LIMIT, DEFAULT_REPORT_PACKAGE_LIMIT},
    },
    sbom, sbom_group, vulnerability, weakness,
};

#[derive(Clone, Debug)]
pub struct Config {
    pub sbom_upload_limit: usize,
    pub advisory_upload_limit: usize,
    pub max_group_name_length: usize,
    /// Regex patterns used to identify vendor-rebuilt PURL versions for recommendations.
    /// Each pattern must have exactly one capture group that extracts the upstream base version.
    pub recommend_patterns: Vec<Regex>,
    /// Maximum input PURL-to-SBOM association count (across all requested SBOMs) for a single
    /// `POST /api/v3/purl/recommend/report` request. Overrides `TRUSTD_RECOMMEND_REPORT_PACKAGE_LIMIT`
    /// when set explicitly. Default: 10 000.
    pub recommend_report_package_limit: u64,
    /// Maximum candidate evaluations across independent input-version/provider/product contexts.
    /// Overrides `TRUSTD_RECOMMEND_REPORT_CANDIDATE_LIMIT` when explicitly set. Default: 20 000.
    pub recommend_report_candidate_limit: u64,
}

impl Default for Config {
    fn default() -> Self {
        let package_limit = env::var("TRUSTD_RECOMMEND_REPORT_PACKAGE_LIMIT")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_REPORT_PACKAGE_LIMIT);
        let candidate_limit = env::var("TRUSTD_RECOMMEND_REPORT_CANDIDATE_LIMIT")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_REPORT_CANDIDATE_LIMIT);
        Self {
            sbom_upload_limit: 0,
            advisory_upload_limit: 0,
            max_group_name_length: 0,
            recommend_patterns: vec![],
            recommend_report_package_limit: package_limit,
            recommend_report_candidate_limit: candidate_limit,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn configure(
    svc: &mut utoipa_actix_web::service_config::ServiceConfig,
    config: Config,
    db_rw: db::ReadWrite,
    db_ro: db::ReadOnly,
    storage: impl Into<DispatchBackend>,
    analysis: AnalysisService,
    cache: PaginationCache,
    graph: Graph,
    validators: Vec<Arc<dyn Validator>>,
    format_filter: VariantFilter,
) {
    let ingestor_service = IngestorService::new(graph, storage, Some(analysis))
        .with_validators(validators)
        .with_format_filter(format_filter);
    svc.app_data(web::Data::new(ingestor_service.clone()));

    advisory::endpoints::configure(
        svc,
        db_rw.clone(),
        db_ro.clone(),
        config.advisory_upload_limit,
        cache.clone(),
    );
    crypto::endpoints::configure(svc, db_ro.clone(), cache.clone());
    exploit::endpoints::configure(svc, db_ro.clone(), cache.clone());
    license::endpoints::configure(svc, db_ro.clone());
    organization::endpoints::configure(svc, db_ro.clone(), cache.clone());
    purl::endpoints::configure(
        svc,
        db_ro.clone(),
        cache.clone(),
        config.recommend_patterns,
        config.recommend_report_package_limit,
        config.recommend_report_candidate_limit,
    );
    product::endpoints::configure(svc, db_rw.clone(), db_ro.clone(), cache.clone());
    sbom::endpoints::configure(
        svc,
        db_rw.clone(),
        db_ro.clone(),
        config.sbom_upload_limit,
        cache.clone(),
    );
    vulnerability::endpoints::configure(svc, db_ro.clone(), cache.clone());
    weakness::endpoints::configure(svc, db_ro.clone(), cache.clone());
    sbom_group::endpoints::configure(svc, db_rw, db_ro, config.max_group_name_length, cache);
}

#[derive(Clone, Debug, PartialEq, Eq, Default, ToSchema, serde::Deserialize, IntoParams)]
pub struct Deprecation {
    #[serde(default)]
    #[param(inline)]
    pub deprecated: common::Deprecation,
}

#[cfg(test)]
mod test {
    use super::Config;
    use std::{env, process::Command};

    /// Isolate environment configuration in child processes, without mutating parallel tests' env.
    #[rstest::rstest]
    #[case::defaults(None, None, 10_000, 20_000)]
    #[case::independent(Some("7"), Some("13"), 7, 13)]
    #[case::zero(Some("0"), Some("0"), 0, 0)]
    #[case::invalid(Some("invalid"), Some("-1"), 10_000, 20_000)]
    fn report_limits_environment(
        #[case] package: Option<&str>,
        #[case] candidate: Option<&str>,
        #[case] expected_package: u64,
        #[case] expected_candidate: u64,
    ) -> anyhow::Result<()> {
        // Given an isolated copy of this test binary with controlled configuration variables.
        let mut command = Command::new(env::current_exe()?);
        command
            .args([
                "--exact",
                "endpoints::test::report_limits_environment_child",
                "--nocapture",
            ])
            .env("TRUSTIFY_REPORT_CONFIG_CHILD", "1")
            .env(
                "TRUSTIFY_REPORT_EXPECTED_PACKAGES",
                expected_package.to_string(),
            )
            .env(
                "TRUSTIFY_REPORT_EXPECTED_CANDIDATES",
                expected_candidate.to_string(),
            )
            .env_remove("TRUSTD_RECOMMEND_REPORT_PACKAGE_LIMIT")
            .env_remove("TRUSTD_RECOMMEND_REPORT_CANDIDATE_LIMIT");
        if let Some(value) = package {
            command.env("TRUSTD_RECOMMEND_REPORT_PACKAGE_LIMIT", value);
        }
        if let Some(value) = candidate {
            command.env("TRUSTD_RECOMMEND_REPORT_CANDIDATE_LIMIT", value);
        }
        // When Config::default reads those values in its own process.
        let output = command.output()?;
        // Then both defaults/environment policies and explicit overrides are asserted by the child.
        assert!(
            output.status.success(),
            "child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        Ok(())
    }

    /// Check real configuration parsing and explicit overrides in the controlled child environment.
    #[test]
    fn report_limits_environment_child() -> anyhow::Result<()> {
        if env::var("TRUSTIFY_REPORT_CONFIG_CHILD").as_deref() != Ok("1") {
            return Ok(());
        }
        // Given independently configured package and candidate budgets.
        let config = Config::default();
        // When constructing both default and explicitly overridden configuration.
        let explicit = Config {
            recommend_report_package_limit: 3,
            recommend_report_candidate_limit: 5,
            ..Config::default()
        };
        // Then the environment controls defaults but cannot replace explicit field values.
        assert_eq!(
            config.recommend_report_package_limit,
            env::var("TRUSTIFY_REPORT_EXPECTED_PACKAGES")?.parse::<u64>()?
        );
        assert_eq!(
            config.recommend_report_candidate_limit,
            env::var("TRUSTIFY_REPORT_EXPECTED_CANDIDATES")?.parse::<u64>()?
        );
        assert_eq!(
            (
                explicit.recommend_report_package_limit,
                explicit.recommend_report_candidate_limit
            ),
            (3, 5)
        );
        Ok(())
    }
}
