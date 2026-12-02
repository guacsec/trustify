use crate::model::{CommonImporter, auth::Oidc};
use serde::{Deserialize, Deserializer, de::Error};
use std::time::Duration;
use trustify_common::time::duration_serde;
use url::Url;
use utoipa::ToSchema;

/// Import original documents from another Trustify instance.
#[derive(
    Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize, ToSchema, schemars::JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct TrustifyImporter {
    #[serde(flatten)]
    pub common: CommonImporter,

    /// URL of the source instance, including any deployment path prefix.
    pub source: Url,

    /// The kind of documents to import in this job.
    pub r#type: DocumentType,

    /// How far before the previous successful run to recheck for late commits. Defaults to one hour.
    #[serde(
        default = "default_overlap",
        serialize_with = "duration_serde::serialize",
        deserialize_with = "deserialize_overlap"
    )]
    #[schemars(with = "super::DurationString")]
    #[schema(value_type = String, default = "1h")]
    pub overlap: Duration,

    /// Client credentials for an authenticated source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize, ToSchema, schemars::JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub enum DocumentType {
    Sbom,
    Advisory,
}

fn default_overlap() -> Duration {
    Duration::from_secs(3600)
}

fn deserialize_overlap<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let duration = duration_serde::deserialize(deserializer)?;
    if duration.is_zero() {
        return Err(D::Error::custom("overlap must be positive"));
    }
    Ok(duration)
}
