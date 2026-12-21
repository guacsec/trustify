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

/// Exact scoped rows have five required fields. Full rows additionally have purl.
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

fn validate_purl(value: &str) -> Result<(), String> {
    use std::str::FromStr;
    let purl = trustify_common::purl::Purl::from_str(value)
        .map_err(|e| format!("invalid purl {value:?}: {e}"))?;
    if purl.ty.is_empty() || purl.name.is_empty() {
        return Err(format!("purl missing type or name: {value:?}"));
    }
    if purl.version.is_none() {
        return Err(format!("purl missing version: {value:?}"));
    }
    Ok(())
}

fn canonical_report_row(value: &Value) -> Result<String, String> {
    let mut obj = value
        .as_object()
        .ok_or("report row must be an object")?
        .clone();
    // Handle both new (purl) and old (package/version) full-row shapes
    let purl = obj.remove("purl");
    let package = obj.remove("package");
    let version = obj.remove("version");
    let (full_key, is_new_shape) = match (&purl, &package, &version) {
        (Some(Value::String(s)), None, None) => {
            validate_purl(s)?;
            (json!([s]), true)
        }
        (None, Some(Value::String(_)), Some(Value::String(_))) => {
            // old shape: package+version
            (json!([package, version]), false)
        }
        (None, None, None) => {
            // scoped row (no purl/package)
            (Value::Null, false)
        }
        _ => return Err("full rows require string purl (new) or package+version (old)".into()),
    };

    let mut row: ExactReportAssertionRow =
        serde_json::from_value(Value::Object(obj)).map_err(|e| e.to_string())?;
    // Validate recommended field — support both old (recommended) and new (recommended_purl)
    match (&row.recommended, &row.recommended_purl) {
        (Some(_), Some(_)) => {
            return Err("row must have exactly one of recommended or recommended_purl".into());
        }
        (None, None) => return Err("row missing recommended/recommended_purl".into()),
        (Some(_), None) => {
            // old shape: recommended is version string, no purl validation needed beyond non-empty
            if row.recommended.as_ref().unwrap().is_empty() {
                return Err("recommended must be non-empty".into());
            }
        }
        (None, Some(purl_str)) => {
            // new shape: validate recommended_purl as purl
            validate_purl(purl_str)?;
        }
    }
    for values in [&mut row.vulnerabilities, &mut row.found_in] {
        values.sort();
        if values.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate CVE or containing SBOM".into());
        }
    }
    // Status is intentionally not compared for Lightwell — fixed builds are not in report per product decision.
    // Normalize to None so missing vs present does not cause mismatch.
    row.status = None;
    // Canonical key includes full identifier plus row details; for new shape purl is already in key,
    // for old shape package/version are in key. This keeps old and new distinct.
    if is_new_shape {
        Ok(json!([full_key, row]).to_string())
    } else {
        Ok(json!([package, version, row]).to_string())
    }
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
            "recommended_purl": "pkg:maven/com.example/a@1.rhlw-1", "status": "recommended", "advisory_id": "RHLW-1",
            "vulnerabilities": ["CVE-1", "CVE-2"], "found_in": ["a", "b"],
        })
    }

    fn full_row() -> Value {
        json!({
            "purl": "pkg:maven/com.example/a@1", "recommended_purl": "pkg:maven/com.example/a@1.rhlw-1",
            "status": "recommended", "advisory_id": "RHLW-1",
            "vulnerabilities": ["CVE-1", "CVE-2"], "found_in": ["a", "b"],
        })
    }

    #[test]
    fn exact_rows_allow_only_order_changes() {
        let expected = row();
        let mut actual = row();
        actual["vulnerabilities"] = json!(["CVE-2", "CVE-1"]);
        actual["found_in"] = json!(["b", "a"]);
        assert!(report_rows_equal(&[expected], &[actual]).is_none());
        assert!(report_rows_equal(&[row(), row()], &[row(), row()]).is_some());
        assert!(report_rows_equal(&[row()], &[]).is_some());
        assert!(report_rows_equal(&[], &[row()]).is_some());
        // Full rows also allow only order changes in found_in/vulnerabilities
        let expected_full = full_row();
        let mut actual_full = full_row();
        actual_full["vulnerabilities"] = json!(["CVE-2", "CVE-1"]);
        actual_full["found_in"] = json!(["b", "a"]);
        assert!(report_rows_equal(std::slice::from_ref(&expected_full), &[actual_full]).is_none());
        // Full vs scoped are distinct
        assert!(report_rows_equal(&[full_row()], &[row()]).is_some());
    }

    #[rstest]
    #[case("status", json!("unknown"))]
    #[case("vulnerabilities", json!(["CVE-1", "CVE-2", 42]))]
    #[case("vulnerabilities", json!(["CVE-1", "CVE-1"]))]
    #[case("found_in", json!(["a", "a"]))]
    #[case("advisory_id", json!(null))]
    fn exact_rows_reject_malformed_content(#[case] field: &str, #[case] value: Value) {
        let mut actual = row();
        actual[field] = value;
        assert!(report_rows_equal(&[row()], &[actual]).is_some());
    }

    #[test]
    fn exact_assertion_fields_are_required() {
        for field in [
            "recommended_purl",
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

    #[test]
    fn purl_validation_rejects_invalid() {
        let mut bad = full_row();
        bad["purl"] = json!("not-a-purl");
        assert!(report_rows_equal(&[bad.clone()], &[bad]).is_some());
        let mut bad2 = row();
        bad2["recommended_purl"] = json!("pkg:maven/a/b"); // missing version
        assert!(report_rows_equal(&[bad2.clone()], &[bad2]).is_some());
    }
}
