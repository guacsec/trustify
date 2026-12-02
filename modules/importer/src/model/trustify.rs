use crate::model::{CommonImporter, auth::Oidc};
use serde::{Deserialize, Deserializer, Serializer, de::Error};
use std::num::NonZeroU64;
use time::Duration;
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

    /// Maximum number of documents to request per page.
    #[serde(default = "default_page_size")]
    #[schema(value_type = u64, minimum = 1, default = 100)]
    pub page_size: NonZeroU64,

    /// A positive duration to recheck before the previous successful run. Defaults to one hour.
    #[serde(
        default = "default_overlap",
        serialize_with = "serialize_overlap",
        deserialize_with = "deserialize_overlap"
    )]
    #[schemars(with = "super::DurationString")]
    #[schema(value_type = String, default = "1h")]
    overlap: Duration,

    /// Client credentials for an authenticated source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
}

impl TrustifyImporter {
    pub fn overlap(&self) -> Duration {
        self.overlap
    }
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
    Duration::hours(1)
}

fn default_page_size() -> NonZeroU64 {
    NonZeroU64::new(100).unwrap_or(NonZeroU64::MIN)
}

fn serialize_overlap<S: Serializer>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    duration_serde::serialize(&value.unsigned_abs(), serializer)
}

fn deserialize_overlap<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let duration =
        Duration::try_from(duration_serde::deserialize(deserializer)?).map_err(D::Error::custom)?;
    if duration.is_zero() {
        return Err(D::Error::custom("overlap must be positive"));
    }
    Ok(duration)
}
