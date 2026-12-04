use actix_web::web;
use regex::Regex;
use std::{env, sync::Arc};
use trustify_common::{
    capability::VariantFilter,
    db::{self, pagination_cache::PaginationCache},
};
use trustify_module_analysis::service::AnalysisService;
use trustify_module_ingestor::{
    common,
    graph::Graph,
    service::{IngestorService, validation::Validator},
};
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
    /// Maximum PURL-to-SBOM association count (across all requested SBOMs) allowed for a single
    /// `POST /api/v3/purl/recommend/report` request. Overrides `TRUSTD_RECOMMEND_REPORT_PACKAGE_LIMIT`
    /// when set explicitly. Default: 10 000.
    pub recommend_report_package_limit: u64,
    /// Maximum candidate evaluations across independent input-version/provider/product-context
    /// groups in one report, checked before candidate evidence preparation. Overrides
    /// `TRUSTD_RECOMMEND_REPORT_CANDIDATE_LIMIT` when set explicitly. Default: 20 000.
    pub recommend_report_candidate_limit: u64,
    /// HTTP client for server-side URL fetching (e.g., ingest-from-URL).
    pub http_client: reqwest::Client,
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
            http_client: reqwest::Client::new(),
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
    svc.app_data(web::Data::new(config.http_client.clone()));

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
