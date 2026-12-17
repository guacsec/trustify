use super::*;
use crate::test::lightwell::{expected::ExpectedScore, fixture::Score};
use rstest::rstest;
use serde_json::{Value, json};
use std::str::FromStr;
use trustify_common::purl::Purl;
use uuid::Uuid;

const CVE: &str = "CVE-1";
const PURL: &str = "pkg:maven/test/library@1?repository_url=https://example.test/repo/&type=jar";

fn score(value: f64, severity: &str, vector: &str) -> Value {
    json!({"type":"3.1","value":value,"severity":severity,"vector":vector})
}

fn components() -> BTreeMap<String, ExpectedComponent> {
    let native = |value, severity: &str, vector: &str| Score {
        score: value,
        severity: severity.into(),
        version: "3.1".into(),
        vector: Some(vector.into()),
    };
    let expected = ExpectedVulnerability {
        status: "affected",
        applied: false,
        lightwell_fixes: vec!["1.rhlw-1".into(), "1.rhlw-2".into()],
        upstream_fixes: vec!["2".into(), "3".into()],
        sources: ["UP-A".into(), "UP-B".into()].into(),
        lightwell_remediation: ["RHLW-A".into(), "RHLW-B".into()].into(),
        native_scores: BTreeMap::from([
            ("UP-A".into(), vec![native(5.3, "medium", "vector-a")]),
            ("UP-B".into(), vec![native(7.5, "high", "vector-b")]),
        ]),
        selected: Some(ExpectedScore {
            advisory: "UP-B".into(),
            version: "3.1".into(),
            score: 7.5,
            severity: "high".into(),
        }),
        allowed_advisories: [
            ("UP-A".into(), "cve".into()),
            ("UP-B".into(), "osv".into()),
            ("RHLW-A".into(), "osv".into()),
            ("RHLW-B".into(), "osv".into()),
        ]
        .into(),
    };
    let mut fixed = expected.clone();
    fixed.status = "fixed";
    fixed.lightwell_fixes.clear();
    fixed.upstream_fixes.clear();
    BTreeMap::from([
        (
            "affected-ref".into(),
            ExpectedComponent {
                purl: Purl::from_str(PURL).expect("PURL"),
                vulnerabilities: BTreeMap::from([(CVE.into(), expected)]),
                absent_cves: ["CVE-ABSENT".into()].into(),
            },
        ),
        (
            "fixed-ref".into(),
            ExpectedComponent {
                purl: Purl::from_str("pkg:maven/test/library@3?type=pom").expect("PURL"),
                vulnerabilities: BTreeMap::from([(CVE.into(), fixed)]),
                absent_cves: BTreeSet::new(),
            },
        ),
    ])
}

fn package(id: &str, purl: &Purl) -> Value {
    json!({"id":id,"purl":[{"purl":purl.to_string(),"uuid":purl.qualifier_uuid()}]})
}

fn response(resolved: bool) -> Value {
    let components = components();
    let affected_package = package("affected-ref", &components["affected-ref"].purl);
    let mut result = vec![];
    for (id, kind, fixes, scores) in [
        (
            "UP-A",
            "cve",
            vec!["2"],
            vec![score(5.3, "medium", "vector-a")],
        ),
        (
            "UP-B",
            "osv",
            vec!["3"],
            vec![score(7.5, "high", "vector-b")],
        ),
        ("RHLW-A", "osv", vec!["1.rhlw-1"], vec![]),
        ("RHLW-B", "osv", vec!["1.rhlw-2"], vec![]),
    ] {
        result.push(json!({
            "uuid": Uuid::new_v4(), "identifier": id, "document_id": id,
            "labels": {"type": kind},
            "status": [{
                "identifier": CVE, "status": "affected", "context": null,
                "packages": [affected_package.clone()],
                "fixed_versions": fixes, "scores": scores,
                "base_score": {"type": "3.1", "score": 7.5, "severity": "high"},
            }],
        }));
    }
    if resolved {
        let mut fixed = result[0].clone();
        fixed["status"][0]["status"] = json!("fixed");
        fixed["status"][0]["packages"] =
            json!([package("fixed-ref", &components["fixed-ref"].purl)]);
        // Retaining the advisory's fixed bound on a resolved record is not an upgrade offer.
        result.push(fixed);
    }
    json!(result)
}

fn validate(
    body: &Value,
    resolved: bool,
    components: &BTreeMap<String, ExpectedComponent>,
    sources: &SourceVectors,
) -> EvidenceCollector {
    let mut collector = EvidenceCollector::with_artifact_root("test", "scenario", "profile", None);
    if let Some((location, advisories)) = decode_response(
        &mut collector,
        "sbom.json",
        "/api/v3/sbom/id/advisory",
        200,
        &serde_json::to_vec(body).expect("serialize"),
    ) {
        let profile = if resolved {
            Profile::Resolved
        } else {
            Profile::Active
        };
        check_response(
            &mut collector,
            &location,
            profile,
            components,
            &advisories,
            sources,
        );
    }
    collector
}

#[rstest]
#[case(false)]
#[case(true)]
fn correctly_scoped_multi_advisory_response_passes(#[case] resolved: bool) {
    let collector = validate(
        &response(resolved),
        resolved,
        &components(),
        &SourceVectors::new(),
    );
    assert!(collector.findings.is_empty(), "{:#?}", collector.findings);
}

// Single-field corruptions: the test name, changed field and expected check are all visible.
#[rstest]
#[case::native_score("/0/status/0/scores/0/value", json!(9.9), "scores.native")]
#[case::native_vector("/0/status/0/scores/0/vector", json!("wrong vector"), "scores.native")]
#[case::borrowed_document("/0/document_id", json!("UP-B"), "advisory.document_id")]
#[case::selected_score("/0/status/0/base_score/score", json!(6.5), "scores.selected")]
#[case::null_selected("/0/status/0/base_score", Value::Null, "scores.selected")]
#[case::wrong_purl("/0/status/0/packages/0/purl/0/purl", json!(PURL.replace("type=jar", "type=pom")), "component.purl")]
#[case::unknown_component("/0/status/0/packages/0/id", json!("unknown"), "component.unexpected")]
#[case::absent_cve("/0/status/0/identifier", json!("CVE-ABSENT"), "cve.absent")]
fn changed_field_fails_its_check(#[case] path: &str, #[case] value: Value, #[case] check: &str) {
    let mut body = response(false);
    *body.pointer_mut(path).expect("existing response field") = value;
    assert_check(
        &validate(&body, false, &components(), &SourceVectors::new()),
        check,
    );
}

fn assert_check(collector: &EvidenceCollector, check: &str) {
    assert!(
        collector
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some(check)),
        "missing check {check}: {:#?}",
        collector.findings
    );
}

#[test]
fn missing_selected_score_is_not_accepted() {
    let mut body = response(false);
    body[0]["status"][0]
        .as_object_mut()
        .expect("status")
        .remove("base_score");
    assert_check(
        &validate(&body, false, &components(), &SourceVectors::new()),
        "scores.selected",
    );
}

#[test]
fn an_extra_component_binding_is_not_accepted() {
    let mut body = response(false);
    body[0]["status"][0]["packages"]
        .as_array_mut()
        .expect("packages")
        .push(package("fixed-ref", &components()["fixed-ref"].purl));
    assert_check(
        &validate(&body, false, &components(), &SourceVectors::new()),
        "finding.unexpected_active",
    );
}

#[test]
fn missing_lightwell_advisory_is_not_accepted() {
    let mut body = response(false);
    body.as_array_mut().expect("advisories").remove(2);
    assert_check(
        &validate(&body, false, &components(), &SourceVectors::new()),
        "fixes.lightwell",
    );
}

#[rstest]
#[case::unexpected_version("999")]
#[case::wrong_source("1.rhlw-1")]
fn extra_upstream_fix_is_not_accepted(#[case] version: &str) {
    let mut body = response(false);
    body[0]["status"][0]["fixed_versions"]
        .as_array_mut()
        .expect("fixes")
        .push(json!(version));
    assert_check(
        &validate(&body, false, &components(), &SourceVectors::new()),
        "fixes.upstream",
    );
}

#[test]
fn duplicate_finding_is_not_accepted() {
    let mut body = response(false);
    let duplicate = body[0].clone();
    body.as_array_mut().expect("advisories").push(duplicate);
    assert_check(
        &validate(&body, false, &components(), &SourceVectors::new()),
        "finding.duplicate",
    );
}

#[test]
fn null_expectation_and_malformed_scores_are_not_accepted() {
    let mut expected = components();
    expected
        .get_mut("affected-ref")
        .expect("component")
        .vulnerabilities
        .get_mut(CVE)
        .expect("CVE")
        .selected = None;
    assert!(
        validate(&response(false), false, &expected, &SourceVectors::new())
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("scores.selected"))
    );
    let mut body = response(false);
    body[0]["status"][0]["base_score"] = json!({"severity":"high"});
    assert!(
        validate(&body, false, &components(), &SourceVectors::new())
            .findings
            .iter()
            .any(|f| f.finding_class == FindingClass::ResponseSchemaError)
    );
}

#[test]
fn resolved_status_is_checked_for_each_component() {
    let mut body = response(true);
    body[4]["status"][0]["status"] = json!("affected");
    assert!(
        validate(&body, true, &components(), &SourceVectors::new())
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("status")
                && f.component_ref.as_deref() == Some("fixed-ref"))
    );
}

#[test]
fn empty_upstream_expectation_rejects_fix_and_missing_component_is_detected() {
    let mut expected = components();
    expected
        .get_mut("affected-ref")
        .expect("component")
        .vulnerabilities
        .get_mut(CVE)
        .expect("CVE")
        .upstream_fixes
        .clear();
    assert!(
        validate(&response(false), false, &expected, &SourceVectors::new())
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("fixes.upstream"))
    );
    let mut body = response(true);
    body.as_array_mut().expect("advisories").pop();
    assert!(
        validate(&body, true, &components(), &SourceVectors::new())
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("finding.missing")
                && f.component_ref.as_deref() == Some("fixed-ref"))
    );
}

#[test]
fn source_formats_with_the_same_identifier_keep_their_score_provenance() {
    let mut expected = components();
    let expected = expected.get_mut("affected-ref").expect("component");
    let vuln = expected.vulnerabilities.get_mut(CVE).expect("CVE");
    let other = vuln
        .native_scores
        .remove("UP-B")
        .expect("other native score");
    vuln.native_scores
        .get_mut("UP-A")
        .expect("native scores")
        .extend(other);
    vuln.allowed_advisories
        .insert(("UP-A".into(), "csaf".into()));
    vuln.sources = ["UP-A".into()].into();
    let components = BTreeMap::from([("affected-ref".into(), expected.clone())]);
    let mut body = response(false);
    body[1]["identifier"] = json!("UP-A");
    body[1]["document_id"] = json!("UP-A");
    body[1]["labels"]["type"] = json!("csaf");
    let sources = BTreeMap::from([
        (("UP-A".into(), "cve".into()), ["vector-a".into()].into()),
        (("UP-A".into(), "csaf".into()), ["vector-b".into()].into()),
    ]);
    let collector = validate(&body, false, &components, &sources);
    assert!(collector.findings.is_empty(), "{:#?}", collector.findings);
}

#[rstest]
#[case::malformed_json(200, b"not JSON", FindingClass::ResponseSchemaError)]
#[case::http_error(500, b"[]", FindingClass::HttpError)]
fn bad_response_does_not_suppress_later_responses(
    #[case] status: u16,
    #[case] body: &[u8],
    #[case] expected_class: FindingClass,
) {
    let mut collector = EvidenceCollector::with_artifact_root("test", "scenario", "profile", None);
    let valid = serde_json::to_vec(&response(false)).expect("body");
    let mut decoded = 0;
    for (status, bytes) in [(status, body), (200, valid.as_slice())] {
        if let Some((location, advisories)) =
            decode_response(&mut collector, "sbom", "/advisory", status, bytes)
        {
            decoded += 1;
            check_response(
                &mut collector,
                &location,
                Profile::Active,
                &components(),
                &advisories,
                &SourceVectors::new(),
            );
        }
    }
    assert_eq!(decoded, 1);
    assert_eq!(collector.findings.len(), 1);
    assert_eq!(collector.findings[0].finding_class, expected_class);
}

#[test]
fn identifier_alias_does_not_fabricate_a_native_score_failure() {
    let mut body = response(false);
    body[0]["identifier"] = json!("https://vendor.example/#UP-A");
    let sources = BTreeMap::from([(("UP-A".into(), "cve".into()), ["vector-a".into()].into())]);
    let collector = validate(&body, false, &components(), &sources);
    assert!(
        collector
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("advisory.identity"))
    );
    assert!(
        !collector
            .findings
            .iter()
            .any(|f| f.check_id.as_deref() == Some("scores.native")),
        "{:#?}",
        collector.findings
    );
}
