use crate::graph::vulnerability::BaseScore;
use cvss::{Cvss, v2_0, v3, v4_0, version::VersionV3};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter, Set, Statement,
};
use std::str::FromStr;
use trustify_entity::advisory_vulnerability_score::{self, ScoreType, Severity};
use uuid::Uuid;

#[derive(Debug)]
pub struct ScoreCreator {
    advisory_id: Uuid,
    scores: Vec<ScoreInformation>,
}

/// Information required to create a new
#[derive(Clone, Debug)]
pub struct ScoreInformation {
    pub vulnerability_id: String,
    pub r#type: ScoreType,
    pub vector: String,
    pub score: f32,
    pub severity: Severity,
}

impl From<ScoreInformation> for advisory_vulnerability_score::ActiveModel {
    fn from(value: ScoreInformation) -> Self {
        let ScoreInformation {
            vulnerability_id,
            r#type,
            vector,
            score,
            severity,
        } = value;

        Self {
            vulnerability_id: Set(vulnerability_id),
            r#type: Set(r#type),
            vector: Set(vector),
            score: Set(score),
            severity: Set(severity),
            ..Default::default()
        }
    }
}

impl From<(String, v2_0::CvssV2)> for ScoreInformation {
    fn from((vulnerability_id, cvss): (String, v2_0::CvssV2)) -> Self {
        // Prefer the score computed from the vector string over the CNA-provided base_score,
        // which is only used as a fallback when the vector cannot be parsed or scored.
        let base_score = cvss
            .calculated_base_score()
            .or_else(|| {
                v2_0::CvssV2::from_str(&cvss.vector_string)
                    .ok()
                    .and_then(|p| p.calculated_base_score())
            })
            .unwrap_or(cvss.base_score);

        Self {
            vulnerability_id,
            r#type: ScoreType::V2_0,
            vector: cvss.vector_string,
            score: base_score as f32,
            severity: (base_score, ScoreType::V2_0).into(),
        }
    }
}

impl From<(String, v3::CvssV3)> for ScoreInformation {
    fn from((vulnerability_id, cvss): (String, v3::CvssV3)) -> Self {
        let base_score = cvss
            .calculated_base_score()
            .or_else(|| {
                v3::CvssV3::from_str(&cvss.vector_string)
                    .ok()
                    .and_then(|p| p.calculated_base_score())
            })
            .unwrap_or(cvss.base_score);
        let score_type = match cvss.version {
            Some(VersionV3::V3_0) => ScoreType::V3_0,
            Some(VersionV3::V3_1) => ScoreType::V3_1,
            None => ScoreType::V3_0,
        };
        Self {
            vulnerability_id,
            r#type: score_type,
            vector: cvss.vector_string,
            score: base_score as f32,
            severity: (base_score, score_type).into(),
        }
    }
}

impl From<(String, v4_0::CvssV4)> for ScoreInformation {
    fn from((vulnerability_id, cvss): (String, v4_0::CvssV4)) -> Self {
        let full_score = cvss
            .calculated_full_score()
            .or_else(|| {
                v4_0::CvssV4::from_str(&cvss.vector_string)
                    .ok()
                    .and_then(|p| p.calculated_full_score())
            })
            .unwrap_or(cvss.base_score);
        Self {
            vulnerability_id,
            r#type: ScoreType::V4_0,
            vector: cvss.vector_string,
            score: full_score as f32,
            severity: (full_score, ScoreType::V4_0).into(),
        }
    }
}

impl From<(String, Cvss)> for ScoreInformation {
    fn from((vulnerability_id, score): (String, Cvss)) -> Self {
        match score {
            Cvss::V2(score) => (vulnerability_id, score).into(),
            Cvss::V3_0(score) => (vulnerability_id, score).into(),
            Cvss::V3_1(score) => (vulnerability_id, score).into(),
            Cvss::V4(score) => (vulnerability_id, score).into(),
        }
    }
}

/// Picks the "best" base score: highest CVSS version first, then highest numeric score.
pub fn best_base_score(scores: &[ScoreInformation]) -> Option<BaseScore> {
    scores
        .iter()
        .max_by(|a, b| {
            a.r#type.cmp(&b.r#type).then(
                a.score
                    .partial_cmp(&b.score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
        })
        .map(|s| BaseScore {
            r#type: s.r#type,
            score: (s.score as f64 * 10.0).round() / 10.0,
            severity: s.severity,
        })
}

impl ScoreCreator {
    pub fn new(advisory_id: Uuid) -> Self {
        Self {
            advisory_id,
            scores: Vec::new(),
        }
    }

    pub fn scores(&self) -> &[ScoreInformation] {
        &self.scores
    }

    pub fn add(&mut self, model: impl Into<ScoreInformation>) {
        self.scores.push(model.into());
    }

    pub fn extend(&mut self, items: impl IntoIterator<Item = impl Into<ScoreInformation>>) {
        self.scores.extend(items.into_iter().map(Into::into));
    }

    pub async fn create<C>(self, db: &C) -> Result<(), DbErr>
    where
        C: ConnectionTrait,
    {
        let Self {
            advisory_id,
            scores,
        } = self;

        // delete existing entries

        advisory_vulnerability_score::Entity::delete_many()
            .filter(advisory_vulnerability_score::Column::AdvisoryId.eq(advisory_id))
            .exec(db)
            .await?;

        // if we have none, return now

        if scores.is_empty() {
            return Ok(());
        }

        // transform and set advisory

        let scores = scores.into_iter().map(|score| {
            let ScoreInformation {
                vulnerability_id,
                r#type,
                vector,
                score,
                severity,
            } = score;

            advisory_vulnerability_score::ActiveModel {
                id: Set(Uuid::now_v7()),
                advisory_id: Set(advisory_id),
                vulnerability_id: Set(vulnerability_id),
                r#type: Set(r#type),
                vector: Set(vector),
                score: Set(score),
                severity: Set(severity),
            }
        });

        // insert chunked

        advisory_vulnerability_score::Entity::insert_many(scores)
            .exec(db)
            .await?;

        // done

        Ok(())
    }

    /// Store the scores like [`Self::create`], then re-select the aggregate base score of every
    /// vulnerability whose eligible score set may have changed: the ones this advisory scores
    /// now, and the ones any version of the same advisory scored before (a new version
    /// deprecates the older ones, whose scores then stop counting).
    pub async fn create_and_select_base_scores<C>(self, db: &C) -> Result<(), DbErr>
    where
        C: ConnectionTrait,
    {
        let mut vulnerability_ids = scored_by_advisory_versions(db, self.advisory_id).await?;
        vulnerability_ids.extend(self.scores.iter().map(|s| s.vulnerability_id.clone()));

        self.create(db).await?;

        select_base_scores(db, vulnerability_ids).await
    }
}

/// The aggregate base score of a vulnerability (see ADR 00015, amended by TC-7959).
///
/// It is selected across the valid scores of all upstream advisories — CVE record, OSV/GHSA and
/// CSAF — linked to the vulnerability: the newest CVSS version present, then the highest score
/// within that version; the severity is the selected score's own. Deprecated (superseded)
/// advisory versions do not count. Lightwell records never count, whatever their format: they
/// supply remediation evidence, not severity. A Lightwell record is recognized by its document
/// ID (`RHLW-…`), which is the OSV record ID or the CSAF tracking ID. Without an eligible score,
/// the base score is null.
///
/// Each advisory keeps its own native scores in `advisory_vulnerability_score`; only the
/// vulnerability's aggregate changes. `authoritative_advisory_id` is not affected.
///
/// `$1` is the array of vulnerability IDs to re-select. Rows already holding the selected value
/// are left untouched.
pub const SELECT_BASE_SCORES_SQL: &str = r#"
UPDATE vulnerability AS v
SET base_score = best.score,
    base_severity = best.severity,
    base_type = best.type
FROM unnest($1::text[]) AS ids(id)
LEFT JOIN LATERAL (
    SELECT round(avs.score::numeric, 1)::double precision AS score,
           avs.severity,
           avs.type
    FROM advisory_vulnerability_score avs
    JOIN advisory a ON a.id = avs.advisory_id
    WHERE avs.vulnerability_id = ids.id
      AND NOT a.deprecated
      AND a.document_id NOT LIKE 'RHLW-%'
    ORDER BY avs.type DESC, avs.score DESC
    LIMIT 1
) best ON true
WHERE v.id = ids.id
  AND (v.base_score, v.base_severity, v.base_type)
      IS DISTINCT FROM (best.score, best.severity, best.type)
"#;

/// Re-select the aggregate base score of the given vulnerabilities, in one statement per chunk.
/// See [`SELECT_BASE_SCORES_SQL`] for the rule.
pub async fn select_base_scores<C>(
    db: &C,
    vulnerability_ids: impl IntoIterator<Item = String>,
) -> Result<(), DbErr>
where
    C: ConnectionTrait,
{
    let ids = vulnerability_ids
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    for chunk in ids.chunks(10_000) {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            SELECT_BASE_SCORES_SQL,
            [chunk.to_vec().into()],
        ))
        .await?;
    }

    Ok(())
}

/// The vulnerabilities scored by any stored version of an advisory (all advisories sharing its
/// identifier, including itself). Collect them before a change to that advisory's scores or
/// versions, then pass them to [`select_base_scores`] afterwards.
pub async fn scored_by_advisory_versions<C>(db: &C, advisory_id: Uuid) -> Result<Vec<String>, DbErr>
where
    C: ConnectionTrait,
{
    let rows = db
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r#"
            SELECT DISTINCT avs.vulnerability_id
            FROM advisory_vulnerability_score avs
            JOIN advisory a ON a.id = avs.advisory_id
            WHERE a.identifier = (SELECT identifier FROM advisory WHERE id = $1)
            "#,
            [advisory_id.into()],
        ))
        .await?;

    rows.iter()
        .map(|row| row.try_get_by_index::<String>(0))
        .collect()
}

#[cfg(test)]
mod test {
    use super::*;
    use rstest::rstest;
    use std::str::FromStr;
    use trustify_entity::advisory_vulnerability_score::{ScoreType, Severity};
    use uuid::Uuid;

    #[test]
    fn score_information_into_active_model() {
        // Exercises the From<ScoreInformation> for advisory_vulnerability_score::ActiveModel path.
        let info = ScoreInformation {
            vulnerability_id: "CVE-2021-1234".to_string(),
            r#type: ScoreType::V3_1,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string(),
            score: 9.8,
            severity: Severity::Critical,
        };
        let model: advisory_vulnerability_score::ActiveModel = info.into();
        assert_eq!(model.vulnerability_id.unwrap(), "CVE-2021-1234");
        assert_eq!(model.r#type.unwrap(), ScoreType::V3_1);
        assert_eq!(model.score.unwrap(), 9.8f32);
        assert_eq!(model.severity.unwrap(), Severity::Critical);
    }

    #[test]
    fn score_information_from_v2_high() {
        // Exercises the High severity branch (score >= 7.0) in From<(String, v2_0::CvssV2)>.
        // AV:N/AC:L/Au:N/C:C/I:C/A:C is a CVSS v2 vector with score 10.0 (High).
        let cvss =
            v2_0::CvssV2::from_str("AV:N/AC:L/Au:N/C:C/I:C/A:C").expect("valid CVSS v2 vector");
        let info: ScoreInformation = ("CVE-2021-9999".to_string(), cvss).into();
        assert_eq!(info.r#type, ScoreType::V2_0);
        assert_eq!(info.severity, Severity::High);
        assert!(info.score >= 7.0);
    }

    #[test]
    fn score_information_from_v3_no_version() {
        // Exercises the None version branch in From<(String, v3::CvssV3)>, which defaults to V3_0.
        // Deserialising without a "version" field leaves CvssV3::version as None.
        let cvss: v3::CvssV3 = serde_json::from_value(serde_json::json!({
            "vectorString": "",
            "baseScore": 0.0,
            "baseSeverity": "NONE"
        }))
        .expect("valid minimal CvssV3 JSON");
        assert!(cvss.version.is_none(), "precondition: version must be None");
        let info: ScoreInformation = ("CVE-2021-0000".to_string(), cvss).into();
        assert_eq!(info.r#type, ScoreType::V3_0);
    }

    #[test]
    fn score_information_from_v4_none_severity() {
        // Exercises the CvssSeverity::None branch in From<(String, v4_0::CvssV4)>.
        // With no metric fields populated calculated_base_score() returns None,
        // so unwrap_or(0.0) yields 0.0 which maps to Severity::None.
        let cvss: v4_0::CvssV4 = serde_json::from_value(serde_json::json!({
            "vectorString": "",
            "baseScore": 0.0,
            "baseSeverity": "NONE"
        }))
        .expect("valid minimal CvssV4 JSON");
        let info: ScoreInformation = ("CVE-2021-0000".to_string(), cvss).into();
        assert_eq!(info.severity, Severity::None);
    }

    /// Verifies that CVSS v4.0 with E:P (ProofOfConcept) produces score 9.3, not 10.0.
    #[test]
    fn score_information_from_v4_exploit_maturity_proof_of_concept() {
        // Given a CVSS v4.0 vector with all-high metrics and E:P
        let cvss = v4_0::CvssV4::from_str(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P",
        )
        .expect("valid CVSS v4 vector");

        // When converting to ScoreInformation
        let info: ScoreInformation = ("CVE-2026-18236".to_string(), cvss).into();

        // Then the score includes the E:P threat metric (CVSS-BT = 9.3)
        assert_eq!(info.r#type, ScoreType::V4_0);
        assert_eq!(info.score, 9.3_f32);
        assert_eq!(info.severity, Severity::Critical);
    }

    /// Verifies that CVSS v4.0 without an E metric still produces 10.0 (no regression).
    #[test]
    fn score_information_from_v4_no_exploit_maturity() {
        // Given a CVSS v4.0 vector with all-high metrics and no E metric
        let cvss = v4_0::CvssV4::from_str(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        )
        .expect("valid CVSS v4 vector");

        // When converting to ScoreInformation
        let info: ScoreInformation = ("CVE-2024-99999".to_string(), cvss).into();

        // Then the score defaults E to Attacked, giving 10.0 (unchanged behavior)
        assert_eq!(info.score, 10.0_f32);
    }

    /// Verifies that CVSS v4.0 with E:U (Unreported) lowers the score below 10.0.
    #[test]
    fn score_information_from_v4_exploit_maturity_unreported() {
        // Given a CVSS v4.0 vector with all-high metrics and E:U
        let cvss = v4_0::CvssV4::from_str(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U",
        )
        .expect("valid CVSS v4 vector");

        // When converting to ScoreInformation
        let info: ScoreInformation = ("CVE-2024-99998".to_string(), cvss).into();

        // Then the score is lower than 10.0 (E:U → EQ5=2, lookup (0,0,0,1,2,0) → 9.1)
        assert_eq!(info.score, 9.1_f32);
    }

    /// Verifies that CVSS v4.0 with E:A (Attacked) produces the maximum score of 10.0.
    #[test]
    fn score_information_from_v4_exploit_maturity_attacked() {
        // Given a CVSS v4.0 vector with all-high metrics and E:A
        let cvss = v4_0::CvssV4::from_str(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A",
        )
        .expect("valid CVSS v4 vector");

        // When converting to ScoreInformation
        let info: ScoreInformation = ("CVE-2024-99997".to_string(), cvss).into();

        // Then the score is 10.0 (E:A → EQ5=0, lookup (0,0,0,1,0,0) → 10.0)
        assert_eq!(info.score, 10.0_f32);
        assert_eq!(info.severity, Severity::Critical);
    }

    /// Vector-only JSON must still override an incorrect provider-supplied score.
    #[rstest]
    #[case::v2(
        None,
        "AV:N/AC:L/Au:N/C:C/I:C/A:C",
        ScoreType::V2_0,
        10.0,
        Severity::High
    )]
    #[case::v3_0(
        Some("3.0"),
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ScoreType::V3_0,
        9.8,
        Severity::Critical
    )]
    #[case::v3_1(
        Some("3.1"),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ScoreType::V3_1,
        9.8,
        Severity::Critical
    )]
    #[case::v4(
        None,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        ScoreType::V4_0,
        10.0,
        Severity::Critical
    )]
    #[case::v4_threat(
        None,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P",
        ScoreType::V4_0,
        9.3,
        Severity::Critical
    )]
    #[case::v4_undefined_threat(
        None,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X",
        ScoreType::V4_0,
        10.0,
        Severity::Critical
    )]
    fn score_information_from_vector_only_json(
        #[case] version: Option<&str>,
        #[case] vector: &str,
        #[case] score_type: ScoreType,
        #[case] expected_score: f32,
        #[case] expected_severity: Severity,
    ) -> anyhow::Result<()> {
        // Missing metric fields force the fallback to parsing vectorString. V2 and V4
        // intentionally omit version to exercise the library's deserialization defaults.
        let mut value = serde_json::json!({
            "vectorString": vector,
            "baseScore": 0.0,
            "baseSeverity": "NONE"
        });
        if let Some(version) = version {
            value["version"] = version.into();
        }
        let vulnerability_id = "CVE-2026-1234".to_string();
        let info: ScoreInformation = match score_type {
            ScoreType::V2_0 => {
                let cvss: v2_0::CvssV2 = serde_json::from_value(value)?;
                assert!(cvss.calculated_base_score().is_none());
                (vulnerability_id, cvss).into()
            }
            ScoreType::V3_0 | ScoreType::V3_1 => {
                let cvss: v3::CvssV3 = serde_json::from_value(value)?;
                assert!(cvss.calculated_base_score().is_none());
                (vulnerability_id, cvss).into()
            }
            ScoreType::V4_0 => {
                let cvss: v4_0::CvssV4 = serde_json::from_value(value)?;
                assert!(cvss.calculated_full_score().is_none());
                (vulnerability_id, cvss).into()
            }
        };

        assert_eq!(info.vulnerability_id, "CVE-2026-1234");
        assert_eq!(info.r#type, score_type);
        assert_eq!(info.vector, vector);
        assert_eq!(info.score, expected_score);
        assert_eq!(info.severity, expected_severity);
        Ok(())
    }

    #[test]
    fn score_creator_extend() {
        // Exercises ScoreCreator::extend() by verifying items are appended to the internal list.
        let advisory_id = Uuid::nil();
        let mut creator = ScoreCreator::new(advisory_id);
        let items = vec![
            ScoreInformation {
                vulnerability_id: "CVE-2021-0001".to_string(),
                r#type: ScoreType::V3_1,
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string(),
                score: 9.8,
                severity: Severity::Critical,
            },
            ScoreInformation {
                vulnerability_id: "CVE-2021-0002".to_string(),
                r#type: ScoreType::V4_0,
                vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
                    .to_string(),
                score: 7.5,
                severity: Severity::High,
            },
        ];
        creator.extend(items);
        assert_eq!(creator.scores.len(), 2);
    }
}
