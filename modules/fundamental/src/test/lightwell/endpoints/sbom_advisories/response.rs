//! Decode only the API fields we check. Unknown metadata is harmless; malformed findings are not.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;
use trustify_common::purl::Purl;
use uuid::Uuid;

use crate::test::lightwell::{
    compare::{NativeScore, SelectedScore},
    evidence::{EvidenceCollector, Finding, FindingClass},
};

#[derive(Debug, Clone, Deserialize)]
pub(super) struct Advisory {
    pub uuid: Uuid,
    pub identifier: String,
    pub document_id: String,
    pub labels: BTreeMap<String, String>,
    pub status: Vec<Status>,
}

impl Advisory {
    pub fn is_lightwell(&self) -> bool {
        self.identifier.starts_with("RHLW-")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct Status {
    pub identifier: String,
    pub status: String,
    pub context: Option<Value>,
    pub packages: Vec<Package>,
    pub scores: Vec<NativeScore>,
    pub base_score: Option<SelectedScore>,
    pub fixed_versions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct Package {
    pub id: String,
    pub purl: Vec<PackagePurl>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct PackagePurl {
    pub uuid: Uuid,
    pub purl: Purl,
}

/// Save the raw response first. An HTTP/schema failure skips only this response, not later requests.
pub(super) fn decode_response(
    evidence: &mut EvidenceCollector,
    file: &str,
    path: &str,
    status: u16,
    body: &[u8],
) -> Option<(Finding, Vec<Advisory>)> {
    let raw = evidence.save_raw("GET", path, status, body);
    let mut location = evidence.finding(FindingClass::ValueMismatch, path, "");
    location.sbom_file = Some(file.into());
    location.response_status = Some(status);
    location.raw_response_artifact = Some(raw);
    location.coverage_class = Some("source-entry".into());
    if status != 200 {
        location.finding_class = FindingClass::HttpError;
        location.message = format!("expected HTTP 200, got {status}");
    } else {
        match serde_json::from_slice(body) {
            Ok(advisories) => return Some((location, advisories)),
            Err(error) => {
                location.finding_class = FindingClass::ResponseSchemaError;
                location.message = format!("invalid advisory response: {error}");
            }
        }
    }
    location.raw_response_excerpt = Some(String::from_utf8_lossy(body).into_owned());
    evidence.push(location);
    None
}
