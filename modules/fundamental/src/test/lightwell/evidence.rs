//! Collect failures without aborting later requests; optionally write raw evidence.

use std::{
    fmt::Debug,
    path::{Path, PathBuf},
};

use serde::Serialize;
use uuid::Uuid;

/// Classification per plan §7.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingClass {
    FixtureError,
    ConfigError,
    SetupError,
    HttpError,
    ResponseSchemaError,
    ValueMismatch,
    SourceDataGap,
    NotCovered,
    NotImplemented,
}

impl std::fmt::Display for FindingClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub test_id: String,
    pub scenario: String,
    pub endpoint_profile: String,
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_class: Option<String>,
    pub finding_class: FindingClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbom_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualified_purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_response_excerpt: Option<String>,
    pub raw_response_artifact: Option<String>,
    pub recommend_patterns: String,
    pub message: String,
}

/// Standard captured test logging is always available. File artifacts are opt-in for CI.
#[derive(Debug)]
pub struct EvidenceCollector {
    pub test_id: String,
    pub scenario: String,
    pub endpoint_profile: String,
    pub recommend_patterns: String,
    pub findings: Vec<Finding>,
    pub run_id: Uuid,
    artifact_dir: Option<PathBuf>,
    raw_responses: Vec<RawResponse>,
}

#[derive(Debug, Serialize)]
struct RawResponse {
    method: String,
    path: String,
    status: u16,
    file: String,
    #[serde(skip)]
    body: Vec<u8>,
}

impl EvidenceCollector {
    pub fn new(
        test_id: impl Into<String>,
        scenario: impl Into<String>,
        profile: impl Into<String>,
    ) -> Self {
        Self::with_artifact_root(
            test_id,
            scenario,
            profile,
            std::env::var_os("LIGHTWELL_EVIDENCE_DIR")
                .map(PathBuf::from)
                .as_deref(),
        )
    }

    pub fn with_artifact_root(
        test_id: impl Into<String>,
        scenario: impl Into<String>,
        profile: impl Into<String>,
        root: Option<&Path>,
    ) -> Self {
        let run_id = Uuid::new_v4();
        Self {
            test_id: test_id.into(),
            scenario: scenario.into(),
            endpoint_profile: profile.into(),
            recommend_patterns: String::new(),
            findings: Vec::new(),
            run_id,
            artifact_dir: root.map(|root| root.join(run_id.to_string())),
            raw_responses: Vec::new(),
        }
    }

    pub fn set_recommend_patterns(&mut self, raw: String) {
        self.recommend_patterns = raw;
    }

    pub fn finding(&self, class: FindingClass, path: &str, message: impl Into<String>) -> Finding {
        Finding {
            test_id: self.test_id.clone(),
            scenario: self.scenario.clone(),
            endpoint_profile: self.endpoint_profile.clone(),
            method: "GET".into(),
            path: path.into(),
            request_body: None,
            check_id: None,
            case_id: None,
            coverage_class: None,
            finding_class: class,
            sbom_file: None,
            component_ref: None,
            qualified_purl: None,
            cve: None,
            advisory_identity: None,
            field_path: None,
            expected: None,
            actual: None,
            response_status: None,
            raw_response_excerpt: None,
            raw_response_artifact: None,
            recommend_patterns: self.recommend_patterns.clone(),
            message: message.into(),
        }
    }

    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn record_error(&mut self, class: FindingClass, message: impl Into<String>) {
        self.push(self.finding(class, "", message));
    }

    /// Ordinary equality, but collect the mismatch instead of stopping at the first assertion.
    pub fn check_equal<T: PartialEq + Debug + ?Sized>(
        &mut self,
        location: &Finding,
        check: &str,
        expected: &T,
        actual: &T,
    ) {
        if expected != actual {
            self.mismatch(location, check, expected, actual);
        }
    }

    pub fn mismatch(
        &mut self,
        location: &Finding,
        check: &str,
        expected: impl Debug,
        actual: impl Debug,
    ) {
        let mut finding = location.clone();
        finding.check_id = Some(check.into());
        finding.field_path = Some(check.into());
        finding.expected = Some(format!("{expected:?}"));
        finding.actual = Some(format!("{actual:?}"));
        finding.message = format!("{check}: expected {expected:?}, actual {actual:?}");
        self.push(finding);
    }

    /// Always save evidence, including when setup fails before the first HTTP request.
    pub fn finish(&self, result: anyhow::Result<()>) -> anyhow::Result<()> {
        self.finalize()?;
        result?;
        self.assert_findings()
    }

    pub fn save_raw(&mut self, method: &str, path: &str, status: u16, body: &[u8]) -> String {
        let file = format!("response-{:04}.bin", self.raw_responses.len());
        log::debug!(
            "{} {} HTTP {}: {}",
            method,
            path,
            status,
            String::from_utf8_lossy(body)
        );
        self.raw_responses.push(RawResponse {
            method: method.into(),
            path: path.into(),
            status,
            file: file.clone(),
            body: body.to_vec(),
        });
        file
    }

    pub fn has_failures(&self) -> bool {
        self.findings.iter().any(|f| {
            !matches!(
                f.finding_class,
                FindingClass::NotCovered | FindingClass::NotImplemented
            )
        })
    }

    pub fn finalize(&self) -> anyhow::Result<()> {
        let evidence = serde_json::to_string_pretty(&serde_json::json!({
            "run_id": self.run_id, "test_id": self.test_id, "scenario": self.scenario,
            "endpoint_profile": self.endpoint_profile, "recommend_patterns": self.recommend_patterns,
            "findings": self.findings, "responses": self.raw_responses,
        }))?;
        if let Some(dir) = &self.artifact_dir {
            std::fs::create_dir_all(dir)?;
            std::fs::write(dir.join("findings.json"), &evidence)?;
            for response in &self.raw_responses {
                std::fs::write(dir.join(&response.file), &response.body)?;
            }
        }
        log::debug!("Lightwell evidence:\n{evidence}");
        Ok(())
    }

    pub fn assert_no_failures(&self) -> anyhow::Result<()> {
        self.finish(Ok(()))
    }

    fn assert_findings(&self) -> anyhow::Result<()> {
        if self.has_failures() {
            let summary = self
                .findings
                .iter()
                .map(|f| {
                    let mut line = format!(
                        "[{}] {} sbom={:?} component={:?} cve={:?} advisory={:?} check={:?}: {}",
                        f.finding_class,
                        f.path,
                        f.sbom_file,
                        f.component_ref,
                        f.cve,
                        f.advisory_identity,
                        f.check_id,
                        f.message,
                    );
                    if matches!(
                        f.finding_class,
                        FindingClass::HttpError | FindingClass::ResponseSchemaError
                    ) {
                        if let Some(status) = f.response_status {
                            line.push_str(&format!(" status={status}"));
                        }
                        if let Some(excerpt) = &f.raw_response_excerpt {
                            let truncated: String = excerpt.chars().take(200).collect();
                            let suffix = if excerpt.len() > truncated.len() {
                                "…"
                            } else {
                                ""
                            };
                            line.push_str(&format!(" excerpt={:?}{suffix}", truncated));
                        }
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::bail!(
                "{}: {} findings\n{}\npatterns={} evidence={:?} (re-run with RUST_LOG=trustify_module_fundamental::test::lightwell=debug or LIGHTWELL_EVIDENCE_DIR=/tmp/lightwell-evidence for full evidence)",
                self.test_id,
                self.findings.len(),
                summary,
                self.recommend_patterns,
                self.artifact_dir
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_is_isolated_and_write_errors_are_not_hidden() -> anyhow::Result<()> {
        let root = std::env::temp_dir().join(format!("lightwell-evidence-test-{}", Uuid::new_v4()));
        let mut first =
            EvidenceCollector::with_artifact_root("same", "scenario", "profile", Some(&root));
        let second =
            EvidenceCollector::with_artifact_root("same", "scenario", "profile", Some(&root));
        assert_ne!(first.artifact_dir, second.artifact_dir);
        let file = first.save_raw("GET", "/endpoint", 200, b"not JSON\xff");
        first.record_error(FindingClass::FixtureError, "first failure");
        first.record_error(FindingClass::SetupError, "second failure");
        assert_eq!(first.findings.len(), 2);
        assert!(first.assert_no_failures().is_err());
        let dir = first.artifact_dir.as_ref().expect("artifact directory");
        assert_eq!(std::fs::read(dir.join(file))?, b"not JSON\xff");
        assert!(dir.join("findings.json").exists());
        let blocked = root.join("not-a-directory");
        std::fs::write(&blocked, b"file")?;
        let collector =
            EvidenceCollector::with_artifact_root("test", "scenario", "profile", Some(&blocked));
        assert!(collector.assert_no_failures().is_err());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
