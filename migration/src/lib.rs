#![recursion_limit = "1024"]
use crate::data::{MigrationTraitWithData, Migrations, MigratorWithData, Options};

pub use sea_orm_migration::MigratorTraitSelf;
pub use sea_orm_migration::prelude::*;
use trustify_module_storage::service::dispatch::DispatchBackend;

pub mod data;

mod m0000010_init;
mod m0000020_add_sbom_group;
mod m0000030_perf_adv_vuln;
mod m0000040_create_license_export;
mod m0000050_perf_adv_vuln2;
mod m0000060_perf_adv_vuln3;
mod m0000070_perf_adv_vuln4;
mod m0000080_get_purl_refactor;
mod m0000090_release_perf;
mod m0000100_perf_adv_vuln5;
mod m0000970_alter_importer_add_heartbeat;
mod m0000980_get_purl_fix;
mod m0000990_sbom_add_suppliers;
mod m0001000_sbom_non_null_suppliers;
mod m0001010_alter_mavenver_cmp;
mod m0001020_alter_pythonver_cmp;
mod m0001030_perf_adv_gin_index;
mod m0001040_alter_pythonver_cmp;
mod m0001050_foreign_key_cascade;
mod m0001060_advisory_vulnerability_indexes;
mod m0001070_vulnerability_scores;
mod m0001100_remove_get_purl;
mod m0001110_sbom_node_checksum_indexes;
mod m0001120_sbom_external_node_indexes;
mod m0001130_gover_cmp;
mod m0001140_expand_spdx_licenses_function;
mod m0001150_case_license_text_sbom_id_function;
mod m0001160_improve_expand_spdx_licenses_function;
mod m0001170_non_null_source_document_id;
mod m0001180_expand_spdx_licenses_with_mappings_function;
mod m0001190_optimize_product_advisory_query;
mod m0001200_source_document_fk_indexes;
mod m0001210_csaf_remediations;
mod m0002000_add_sbom_properties;
mod m0002010_add_advisory_scores;
mod m0002020_add_sbom_group;
mod m0002030_create_ai;
mod m0002040_create_crypto;
mod m0002050_add_sbom_revision;
mod m0002060_add_sbom_group_field;
mod m0002070_alter_sbom_group_restrict_parent;
mod m0002080_add_cargo_version_scheme;
mod m0002090_vulnerability_id_sort_index;
mod m0002100_analysis_perf_indexes;
mod m0002110_license_query_performance;
mod m0002110_sbom_describing_cpe;
mod m0002120_ancestor_walk_index;
mod m0002120_normalize_expanded_license;
mod m0002130_add_csaf_product_id;
mod m0002130_sbom_ancestor;
mod m0002140_p2p_right_index;
mod m0002150_fix_advisory_labels_index;
mod m0002160_fix_ref_fk;
mod m0002170_drop_cvss_tables;
mod m0002180_advisory_fk_indexes;
mod m0002190_vulnerability_base_score_advisory;
mod m0002200_source_document_ingested_index;
mod m0002210_sbom_node_name_index;
mod m0002220_drop_qualified_purl_gist_indexes;
mod m0002230_sle_license_id_index;
mod m0002240_product_version_sbom_index;
mod m0002250_create_cpe_status;
mod m0002260_cpe_part_vendor_product_index;
mod m0002270_fix_vulnerability_base_score_type;
mod m0002280_backfill_sbom_suppliers;
mod m0002290_create_exploit_intelligence_job;
mod m0002300_create_exploit;
mod m0002310_create_change_log;
mod m0002320_fix_unbounded_version_matches;
mod m0002330_fix_rpmver_cmp;
mod m0002340_backfill_rpm_epoch;
mod m0002350_drop_purl_status_gist_index;
mod m0002360_pythonver_cmp_parallel_restricted;
mod m0002370_importer_quay_auth;
mod m0002380_version_function_parallelism;
mod m0002390_create_crypto_remediation;
mod m0002391_add_crypto_remediation_updated_at;
mod m0002400_base_purl_name_index;
mod m0002410_create_correlation_evidence;
mod m0002420_create_assertion_context;
mod m0002430_create_advisory_vulnerability_hash;
mod m0002440_create_advisory_vulnerability_product_identifier;
mod m0002450_create_sbom_node_product_identifier;
mod m0002460_create_advisory_vulnerability_cpe;
mod m0002470_advisory_publisher_namespace;
mod m0002480_drop_redhat_derived_purl_status;
mod m0002490_add_vls_version_scheme;
mod m0002500_create_correlation_option;
mod m0002510_create_correlation_evidence_context;
mod m0002520_add_csaf_statuses;
mod m0002530_purl_status_effective;
mod m0002540_add_custom_version_scheme;
mod m0002550_version_matches_wildcard;
mod m0002560_vulnerability_upstream;
mod m0002570_correlation_freshness;
mod m0002580_remediation_assertions;
mod m0002590_correlation_extraction_queue;
mod m0002600_package_describes_index;
mod m0002610_correlation_verdict;
mod m0002620_correlation_unified_refresh;
mod m0002630_correlation_refresh_current;
mod m0002640_rpm_stream_functions;
mod m0002650_correlation_node_class;
mod m0002660_correlation_verdict_current;
mod m0002670_correlation_evidence_index;
mod m0002680_correlation_verdict_dirty_distinct;
mod m0002690_correlation_refresh_parallel;
mod m0002700_correlation_extraction_current;
mod m0002710_backfill_advisory_assertions;
mod m0002720_correlation_current_advisories;
mod m0002730_cpe_vendor_product_version_index;
mod m0002740_preload_nist_crypto_remediation;
mod m0002750_legacy_context_purl;
mod m0002760_correlation_evidence_details;
mod m0002770_advisory_issuer_index;
mod m0002780_correlation_verdict_input_changes;
mod m0002790_correlation_verdict_snapshot_hash;
mod m0002791_purl_status_match_cover_index;
mod m0002800_batch_refresh_verdict_invalidation;
mod m0002810_share_evidence_context_sets;
mod m0002830_incremental_verdict_groups;
mod m0002840_evidence_detail_context_set;
mod m0002850_correlation_processing;
mod m0002860_advisory_deprecated_not_null;
mod m0002870_adv_vuln_score_vulnerability_id_index;
mod m0002870_version_key_range;
mod m0002880_purl_ordered_range;
mod m0002910_version_range_key;
mod m0002920_observed_version_keys;
mod m0002930_backfill_version_keys;
mod m0002940_refresh_semver_range_keys;
mod m0002950_refresh_semver_prefix_keys;

pub trait MigratorExt: Send {
    fn build_migrations() -> Migrations;
}

pub struct Migrator {
    pub storage: DispatchBackend,
    pub options: Options,
}

impl Migrator {
    pub fn new(storage: impl Into<DispatchBackend>, options: impl Into<Options>) -> Self {
        Self {
            storage: storage.into(),
            options: options.into(),
        }
    }
}

impl MigratorExt for Migrator {
    fn build_migrations() -> Migrations {
        Migrations::new()
            .normal(m0000010_init::Migration)
            .normal(m0000020_add_sbom_group::Migration)
            .normal(m0000030_perf_adv_vuln::Migration)
            .normal(m0000040_create_license_export::Migration)
            .normal(m0000050_perf_adv_vuln2::Migration)
            .normal(m0000060_perf_adv_vuln3::Migration)
            .normal(m0000070_perf_adv_vuln4::Migration)
            .normal(m0000080_get_purl_refactor::Migration)
            .normal(m0000090_release_perf::Migration)
            .normal(m0000100_perf_adv_vuln5::Migration)
            .normal(m0000970_alter_importer_add_heartbeat::Migration)
            .normal(m0000980_get_purl_fix::Migration)
            .normal(m0000990_sbom_add_suppliers::Migration)
            .normal(m0001000_sbom_non_null_suppliers::Migration)
            .normal(m0001010_alter_mavenver_cmp::Migration)
            .normal(m0001020_alter_pythonver_cmp::Migration)
            .normal(m0001030_perf_adv_gin_index::Migration)
            .normal(m0001040_alter_pythonver_cmp::Migration)
            .normal(m0001050_foreign_key_cascade::Migration)
            .normal(m0001060_advisory_vulnerability_indexes::Migration)
            .normal(m0001070_vulnerability_scores::Migration)
            .normal(m0001100_remove_get_purl::Migration)
            .normal(m0001110_sbom_node_checksum_indexes::Migration)
            .normal(m0001120_sbom_external_node_indexes::Migration)
            .normal(m0001130_gover_cmp::Migration)
            .normal(m0001140_expand_spdx_licenses_function::Migration)
            .normal(m0001150_case_license_text_sbom_id_function::Migration)
            .normal(m0001160_improve_expand_spdx_licenses_function::Migration)
            .normal(m0001170_non_null_source_document_id::Migration)
            .normal(m0001180_expand_spdx_licenses_with_mappings_function::Migration)
            .normal(m0001190_optimize_product_advisory_query::Migration)
            .normal(m0001200_source_document_fk_indexes::Migration)
            .normal(m0001210_csaf_remediations::Migration)
            .data(m0002000_add_sbom_properties::Migration)
            .data(m0002010_add_advisory_scores::Migration)
            .normal(m0002020_add_sbom_group::Migration)
            .normal(m0002030_create_ai::Migration)
            .normal(m0002040_create_crypto::Migration)
            .normal(m0002050_add_sbom_revision::Migration)
            .normal(m0002060_add_sbom_group_field::Migration)
            .normal(m0002070_alter_sbom_group_restrict_parent::Migration)
            .normal(m0002080_add_cargo_version_scheme::Migration)
            .normal(m0002090_vulnerability_id_sort_index::Migration)
            .normal(m0002100_analysis_perf_indexes::Migration)
            .normal(m0002110_license_query_performance::Migration)
            .normal(m0002120_normalize_expanded_license::Migration)
            .normal(m0002130_add_csaf_product_id::Migration)
            .normal(m0002140_p2p_right_index::Migration)
            .normal(m0002150_fix_advisory_labels_index::Migration)
            .normal(m0002160_fix_ref_fk::Migration)
            .normal(m0002170_drop_cvss_tables::Migration)
            .normal(m0002180_advisory_fk_indexes::Migration)
            .normal(m0002190_vulnerability_base_score_advisory::Migration)
            .normal(m0002110_sbom_describing_cpe::Migration)
            .normal(m0002120_ancestor_walk_index::Migration)
            .normal(m0002130_sbom_ancestor::Migration)
            .normal(m0002200_source_document_ingested_index::Migration)
            .normal(m0002210_sbom_node_name_index::Migration)
            .normal(m0002220_drop_qualified_purl_gist_indexes::Migration)
            .normal(m0002230_sle_license_id_index::Migration)
            .normal(m0002240_product_version_sbom_index::Migration)
            .normal(m0002250_create_cpe_status::Migration)
            .normal(m0002260_cpe_part_vendor_product_index::Migration)
            .normal(m0002270_fix_vulnerability_base_score_type::Migration)
            .data(m0002280_backfill_sbom_suppliers::Migration)
            .normal(m0002290_create_exploit_intelligence_job::Migration)
            .normal(m0002300_create_exploit::Migration)
            .normal(m0002310_create_change_log::Migration)
            .normal(m0002320_fix_unbounded_version_matches::Migration)
            .normal(m0002330_fix_rpmver_cmp::Migration)
            .normal(m0002340_backfill_rpm_epoch::Migration)
            .normal(m0002350_drop_purl_status_gist_index::Migration)
            .normal(m0002360_pythonver_cmp_parallel_restricted::Migration)
            .normal(m0002370_importer_quay_auth::Migration)
            .normal(m0002380_version_function_parallelism::Migration)
            .normal(m0002390_create_crypto_remediation::Migration)
            .normal(m0002391_add_crypto_remediation_updated_at::Migration)
            .normal(m0002400_base_purl_name_index::Migration)
            .normal(m0002410_create_correlation_evidence::Migration)
            .normal(m0002420_create_assertion_context::Migration)
            .normal(m0002430_create_advisory_vulnerability_hash::Migration)
            .normal(m0002440_create_advisory_vulnerability_product_identifier::Migration)
            .normal(m0002450_create_sbom_node_product_identifier::Migration)
            .normal(m0002460_create_advisory_vulnerability_cpe::Migration)
            .normal(m0002470_advisory_publisher_namespace::Migration)
            .data(m0002480_drop_redhat_derived_purl_status::Migration)
            .normal(m0002490_add_vls_version_scheme::Migration)
            .normal(m0002500_create_correlation_option::Migration)
            .normal(m0002510_create_correlation_evidence_context::Migration)
            .normal(m0002520_add_csaf_statuses::Migration)
            .normal(m0002530_purl_status_effective::Migration)
            .normal(m0002540_add_custom_version_scheme::Migration)
            .normal(m0002550_version_matches_wildcard::Migration)
            .normal(m0002560_vulnerability_upstream::Migration)
            .normal(m0002570_correlation_freshness::Migration)
            .normal(m0002580_remediation_assertions::Migration)
            .normal(m0002590_correlation_extraction_queue::Migration)
            .normal(m0002600_package_describes_index::Migration)
            .normal(m0002610_correlation_verdict::Migration)
            .normal(m0002620_correlation_unified_refresh::Migration)
            .normal(m0002630_correlation_refresh_current::Migration)
            .normal(m0002640_rpm_stream_functions::Migration)
            .normal(m0002650_correlation_node_class::Migration)
            .normal(m0002660_correlation_verdict_current::Migration)
            .normal(m0002670_correlation_evidence_index::Migration)
            .normal(m0002680_correlation_verdict_dirty_distinct::Migration)
            .normal(m0002690_correlation_refresh_parallel::Migration)
            .normal(m0002700_correlation_extraction_current::Migration)
            .data(m0002710_backfill_advisory_assertions::Migration)
            .normal(m0002720_correlation_current_advisories::Migration)
            .normal(m0002730_cpe_vendor_product_version_index::Migration)
            .normal(m0002740_preload_nist_crypto_remediation::Migration)
            .normal(m0002750_legacy_context_purl::Migration)
            .normal(m0002760_correlation_evidence_details::Migration)
            .normal(m0002770_advisory_issuer_index::Migration)
            .normal(m0002780_correlation_verdict_input_changes::Migration)
            .normal(m0002790_correlation_verdict_snapshot_hash::Migration)
            .normal(m0002791_purl_status_match_cover_index::Migration)
            .normal(m0002800_batch_refresh_verdict_invalidation::Migration)
            .normal(m0002810_share_evidence_context_sets::Migration)
            .normal(m0002830_incremental_verdict_groups::Migration)
            .normal(m0002840_evidence_detail_context_set::Migration)
            .normal(m0002850_correlation_processing::Migration)
            .normal(m0002860_advisory_deprecated_not_null::Migration)
            .normal(m0002870_adv_vuln_score_vulnerability_id_index::Migration)
            .normal(m0002870_version_key_range::Migration)
            .normal(m0002880_purl_ordered_range::Migration)
            .normal(m0002910_version_range_key::Migration)
            .normal(m0002920_observed_version_keys::Migration)
            .normal(m0002930_backfill_version_keys::Migration)
            .normal(m0002940_refresh_semver_range_keys::Migration)
            .normal(m0002950_refresh_semver_prefix_keys::Migration)
    }
}

impl<M: MigratorExt> MigratorWithData for M {
    fn data_migrations() -> Vec<Box<dyn MigrationTraitWithData>> {
        Self::build_migrations().only_data()
    }
}

#[async_trait::async_trait]
impl MigratorTraitSelf for Migrator {
    fn migrations(&self) -> Vec<Box<dyn MigrationTrait>> {
        Self::build_migrations().into_migration_vec(self.storage.clone(), self.options.clone())
    }
}

pub struct Now;

impl Iden for Now {
    fn unquoted(&self) -> &str {
        "now"
    }
}

pub struct UuidV4;

impl Iden for UuidV4 {
    fn unquoted(&self) -> &str {
        "gen_random_uuid"
    }
}
