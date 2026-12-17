//! Small comparisons for score tolerance and exact report-row semantics.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    expected::ExpectedScore,
    fixture::{ExactReportAssertionRow, Score},
};

/// Fields consumed from each native score, with no lossy filter_map decoding.
#[derive(Debug, Clone, Deserialize)]
pub struct NativeScore {
    #[serde(rename = "type")]
    pub version: String,
    pub value: f64,
    pub severity: String,
    pub vector: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SelectedScore {
    #[serde(rename = "type")]
    pub version: String,
    pub score: f64,
    pub severity: String,
}

pub fn compare_sets(expected: &BTreeSet<String>, actual: &BTreeSet<String>) -> Option<String> {
    (expected != actual).then(|| {
        format!(
            "missing {:?}; unexpected {:?}",
            expected.difference(actual).collect::<Vec<_>>(),
            actual.difference(expected).collect::<Vec<_>>()
        )
    })
}

/// Compare only this advisory's native evidence, not every source of the CVE.
/// Repeated identical metrics in fixture source documents describe one native score.
pub fn compare_native_scores(expected: &[Score], actual: &[NativeScore]) -> Option<String> {
    let matches = |e: &Score, a: &NativeScore| {
        e.version == a.version
            && (e.score - a.value).abs() < 0.000_001
            && e.severity == a.severity
            && e.vector.as_ref().is_none_or(|v| *v == a.vector)
    };
    let missing: Vec<_> = expected
        .iter()
        .filter(|e| !actual.iter().any(|a| matches(e, a)))
        .collect();
    let extra: Vec<_> = actual
        .iter()
        .filter(|a| !expected.iter().any(|e| matches(e, a)))
        .collect();
    let keys: BTreeSet<_> = actual
        .iter()
        .map(|a| json!([a.version, a.value, a.severity, a.vector]).to_string())
        .collect();
    (!missing.is_empty() || !extra.is_empty() || keys.len() != actual.len()).then(|| {
        format!(
            "native scores: missing {missing:?}; unexpected {extra:?}; duplicate={}",
            keys.len() != actual.len()
        )
    })
}

pub fn compare_selected_score(
    expected: Option<&ExpectedScore>,
    actual: Option<&SelectedScore>,
) -> Option<String> {
    match (expected, actual) {
        (None, None) => None,
        (Some(e), Some(a))
            if e.version == a.version
                && (e.score - a.score).abs() < 0.000_001
                && e.severity == a.severity =>
        {
            None
        }
        _ => Some(format!(
            "selected score: expected {expected:?}, actual {actual:?}"
        )),
    }
}

/// Exact scoped rows have five required fields. Full rows additionally have both package and version.
/// Both shapes are strict; there is no simplified/lenient test mode.
pub fn report_rows_equal(expected: &[Value], actual: &[Value]) -> Option<String> {
    let expected = match unique_report_rows(expected) {
        Ok(v) => v,
        Err(e) => return Some(format!("invalid expected row: {e}")),
    };
    let actual = match unique_report_rows(actual) {
        Ok(v) => v,
        Err(e) => return Some(format!("invalid actual row: {e}")),
    };
    compare_sets(&expected, &actual)
}

fn canonical_report_row(value: &Value) -> Result<String, String> {
    let mut obj = value
        .as_object()
        .ok_or("report row must be an object")?
        .clone();
    let package = obj.remove("package");
    let version = obj.remove("version");
    match (&package, &version) {
        (None, None) => {}
        (Some(Value::String(_)), Some(Value::String(_))) => {}
        _ => return Err("full rows require string package and version".into()),
    }
    let mut row: ExactReportAssertionRow =
        serde_json::from_value(Value::Object(obj)).map_err(|e| e.to_string())?;
    for values in [&mut row.vulnerabilities, &mut row.found_in] {
        values.sort();
        if values.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate CVE or containing SBOM".into());
        }
    }
    Ok(json!([package, version, row]).to_string())
}
fn unique_report_rows(values: &[Value]) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for value in values {
        let key = canonical_report_row(value)?;
        if !set.insert(key) {
            return Err("duplicate report row".into());
        }
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn row() -> Value {
        json!({
            "recommended": "1.rhlw-1", "status": "recommended", "advisory_id": "RHLW-1",
            "vulnerabilities": ["CVE-1", "CVE-2"], "found_in": ["a.json", "b.json"],
        })
    }

    #[test]
    fn exact_rows_allow_only_order_changes() {
        let expected = row();
        let mut actual = row();
        actual["vulnerabilities"] = json!(["CVE-2", "CVE-1"]);
        actual["found_in"] = json!(["b.json", "a.json"]);
        assert!(report_rows_equal(&[expected], &[actual]).is_none());
        assert!(report_rows_equal(&[row(), row()], &[row(), row()]).is_some());
        assert!(report_rows_equal(&[row()], &[]).is_some());
        assert!(report_rows_equal(&[], &[row()]).is_some());
    }

    #[rstest]
    #[case("status", json!("unknown"))]
    #[case("vulnerabilities", json!(["CVE-1", "CVE-2", 42]))]
    #[case("vulnerabilities", json!(["CVE-1", "CVE-1"]))]
    #[case("found_in", json!(["a.json", "a.json"]))]
    #[case("advisory_id", json!(null))]
    fn exact_rows_reject_malformed_content(#[case] field: &str, #[case] value: Value) {
        let mut actual = row();
        actual[field] = value;
        assert!(report_rows_equal(&[row()], &[actual]).is_some());
    }

    #[test]
    fn exact_assertion_fields_are_required() {
        for field in [
            "status",
            "recommended",
            "advisory_id",
            "vulnerabilities",
            "found_in",
        ] {
            let mut incomplete = row();
            incomplete.as_object_mut().expect("object").remove(field);
            assert!(report_rows_equal(&[incomplete.clone()], &[incomplete.clone()]).is_some());
            assert!(
                serde_json::from_value::<super::super::fixture::Assertion>(json!({
                    "kind":"report_rows_equal","purl":"pkg:maven/a/b@1","rows":[incomplete]
                }))
                .is_err()
            );
        }
    }
}
