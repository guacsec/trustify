use crate::model::{CommonImporter, auth::Oidc};
use serde::{Deserialize, Deserializer, Serializer, de::Error};
use std::{num::NonZeroU64, time::Duration as StdDuration};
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

    /// HTTPS URL of the source instance, including any deployment path prefix.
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

    /// A positive duration for source reads and OIDC requests. Defaults to 30 seconds.
    #[serde(
        default = "default_timeout",
        serialize_with = "duration_serde::serialize",
        deserialize_with = "deserialize_positive_duration"
    )]
    #[schemars(with = "super::DurationString")]
    #[schema(value_type = String, default = "30s")]
    timeout: StdDuration,

    /// Client credentials for an authenticated source. The issuer must use HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
}

impl TrustifyImporter {
    /// How far before the previous successful run to include in the next scan.
    pub fn overlap(&self) -> Duration {
        self.overlap
    }

    /// Maximum idle time for a source read and maximum time for an OIDC operation.
    pub fn timeout(&self) -> StdDuration {
        self.timeout
    }
}

/// The Trustify API resource a job imports.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize, ToSchema, schemars::JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub enum DocumentType {
    Sbom,
    Advisory,
}

/// Recheck the hour before the previous successful run by default.
fn default_overlap() -> Duration {
    Duration::hours(1)
}

/// Request 100 documents per page by default.
fn default_page_size() -> NonZeroU64 {
    NonZeroU64::new(100).unwrap_or(NonZeroU64::MIN)
}

/// Default to the existing 30-second budget for source reads and OIDC operations.
fn default_timeout() -> StdDuration {
    StdDuration::from_secs(30)
}

/// Keep the same duration string format as the importer's period.
fn serialize_overlap<S: Serializer>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    duration_serde::serialize(&value.unsigned_abs(), serializer)
}

/// Convert the validated overlap to the signed duration used in timestamp arithmetic.
fn deserialize_overlap<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    Duration::try_from(deserialize_positive_duration(deserializer)?).map_err(D::Error::custom)
}

/// Parse a human-readable duration and reject zero at the configuration boundary.
fn deserialize_positive_duration<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<StdDuration, D::Error> {
    let duration = duration_serde::deserialize(deserializer)?;
    if duration.is_zero() {
        return Err(D::Error::custom("duration must be positive"));
    }
    Ok(duration)
}
