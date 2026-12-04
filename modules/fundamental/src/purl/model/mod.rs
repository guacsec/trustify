use std::collections::HashMap;

use crate::{
    Error,
    purl::model::{
        details::versioned_purl::VersionedPurlStatus, summary::remediation::RemediationSummary,
    },
};
use sea_orm::prelude::Uuid;
use serde::{Deserialize, Serialize};
use trustify_common::purl::Purl;
use trustify_entity::{base_purl, qualified_purl, versioned_purl};
use utoipa::ToSchema;

pub mod details;
pub mod summary;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, ToSchema, Hash)]
pub struct BasePurlHead {
    /// The ID of the base PURL
    pub uuid: Uuid,
    /// The actual base PURL
    pub purl: Purl,
}

impl BasePurlHead {
    pub fn from_entity(entity: &base_purl::Model) -> Self {
        BasePurlHead {
            uuid: entity.id,
            purl: Purl {
                ty: entity.r#type.clone(),
                namespace: entity.namespace.clone(),
                name: entity.name.clone(),
                version: None,
                qualifiers: Default::default(),
            },
        }
    }

    pub async fn from_package_entities(
        entities: &Vec<base_purl::Model>,
    ) -> Result<Vec<Self>, Error> {
        let mut heads = Vec::new();

        for entity in entities {
            heads.push(Self::from_entity(entity))
        }

        Ok(heads)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, ToSchema, Hash)]
pub struct VersionedPurlHead {
    /// The ID of the versioned PURL
    pub uuid: Uuid,
    /// The actual, versioned PURL
    pub purl: Purl,
    /// The version from the PURL
    pub version: String,
}

impl VersionedPurlHead {
    pub fn from_entity(
        package: &base_purl::Model,
        package_version: &versioned_purl::Model,
    ) -> Self {
        Self {
            uuid: package_version.id,
            purl: Purl {
                ty: package.r#type.clone(),
                namespace: package.namespace.clone(),
                name: package.name.clone(),
                version: Some(package_version.version.clone()),
                qualifiers: Default::default(),
            },
            version: package_version.version.clone(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, ToSchema, Hash)]
pub struct PurlHead {
    /// The ID of the qualified PURL
    pub uuid: Uuid,
    /// The actual qualified PURL
    pub purl: Purl,
}

impl PurlHead {
    pub fn from_entity(
        package: &base_purl::Model,
        package_version: &versioned_purl::Model,
        qualified_package: &qualified_purl::Model,
    ) -> Self {
        Self {
            uuid: qualified_package.id,
            purl: Purl {
                ty: package.r#type.clone(),
                namespace: package.namespace.clone(),
                name: package.name.clone(),
                version: Some(package_version.version.clone()),
                qualifiers: qualified_package.qualifiers.0.clone(),
            },
        }
    }

    pub fn from_entities(
        package: &base_purl::Model,
        package_version: &versioned_purl::Model,
        qualified_packages: &Vec<qualified_purl::Model>,
    ) -> Vec<Self> {
        let mut heads = Vec::new();

        for qualified_package in qualified_packages {
            heads.push(Self::from_entity(
                &package.clone(),
                &package_version.clone(),
                qualified_package,
            ))
        }

        heads
    }
}

#[derive(Serialize, Deserialize, Debug, ToSchema)]
pub struct TypeHead {
    pub name: String,
}

#[derive(Serialize, Deserialize, Debug, ToSchema)]
pub struct RecommendRequest {
    pub purls: Vec<Purl>,
}

#[derive(Serialize, Deserialize, Default, ToSchema)]
pub struct RecommendResponse {
    pub recommendations: HashMap<String, Vec<RecommendEntry>>,
}

#[derive(Serialize, Deserialize, Default, ToSchema)]
pub struct RecommendEntry {
    pub package: String,
    pub vulnerabilities: Vec<VulnerabilityStatus>,
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct VulnerabilityStatus {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<VexStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<VexJustification>,
    pub remediations: Vec<RemediationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_id: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, ToSchema)]
pub enum VexStatus {
    Affected,
    Fixed,
    NotAffected,
    UnderInvestigation,
    Recommended,
    #[serde(untagged)]
    Other(String),
}

/// Request body for the `POST /api/v3/purl/recommend/report` endpoint.
#[derive(Serialize, Deserialize, Debug, ToSchema)]
pub struct RecommendReportRequest {
    /// SBOM IDs to include in the report.
    pub sbom_ids: Vec<Uuid>,
}

/// High-level impact summary for a recommendation report.
#[derive(Serialize, Deserialize, Debug, Default, ToSchema)]
pub struct RecommendReportImpactSummary {
    /// Number of SBOMs containing at least one package with a retained fixing target.
    pub sboms_with_recommendations: usize,
    /// Count of distinct input package PURLs with retained fixing targets, excluding self targets.
    pub addressable_packages: usize,
}

/// Per-SBOM summary in a recommendation report.
#[derive(Serialize, Deserialize, Debug, ToSchema)]
pub struct RecommendReportSbom {
    /// SBOM identifier.
    pub id: Uuid,
    /// SBOM document name.
    pub name: String,
    /// Number of distinct input package PURLs in this SBOM with retained fixing targets.
    pub addressable_packages: usize,
    /// Number of distinct vulnerabilities evidenced by retained targets in this SBOM,
    /// not a measured net reduction in the installed packages' vulnerabilities.
    pub vulnerability_count: usize,
}

/// A deduplicated package entry in a recommendation report.
///
/// Each entry pairs one upstream package with one fixing target. The same upstream `purl` can
/// therefore appear in several entries when more than one applicable fixing build exists; each
/// entry keeps the advisory and vulnerabilities that address its own `recommended_purl`.
/// For installed vendor builds, only newer targets are retained; equal/older targets contribute
/// neither rows nor summary counts. Ordinary recommendation endpoints are unchanged.
#[derive(Serialize, Deserialize, Debug, ToSchema)]
pub struct RecommendReportPackage {
    /// The upstream package PURL (type+namespace+name+version, no qualifiers).
    pub purl: String,
    /// The vendor-rebuilt PURL of this fixing target. May differ from other entries that share
    /// the same upstream `purl`.
    pub recommended_purl: String,
    /// Advisory ID that provides provenance for the recommendation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_id: Option<String>,
    /// CVE identifiers associated with this recommendation.
    pub vulnerabilities: Vec<String>,
    /// IDs of the SBOMs that contain this upstream package.
    pub found_in: Vec<Uuid>,
}

/// Aggregated recommendation report for a set of SBOMs.
#[derive(Serialize, Deserialize, Debug, Default, ToSchema)]
pub struct RecommendReportResponse {
    /// High-level impact summary.
    pub impact_summary: RecommendReportImpactSummary,
    /// Per-SBOM breakdown.
    pub sboms: Vec<RecommendReportSbom>,
    /// Deduplicated list of packages with vendor recommendations.
    pub packages: Vec<RecommendReportPackage>,
}

impl From<&VersionedPurlStatus> for VexStatus {
    fn from(value: &VersionedPurlStatus) -> Self {
        match value.status.as_str() {
            "fixed" => Self::Fixed,
            "not_affected" => Self::NotAffected,
            "affected" => Self::Affected,
            "under_investigation" => Self::UnderInvestigation,
            "recommended" => Self::Recommended,
            _ => Self::Other(value.status.clone()),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, ToSchema)]
pub enum VexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
    NotProvided,
    Other(String),
}
