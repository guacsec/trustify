//! Version 1 of the compact publication format. Live evidence and resolver settings are
//! intentionally absent from hydration: a result can outlive the inputs it was built from.
use crate::{
    error::Error,
    model::{
        ApiAssertionStatus, ComponentRef, ConfidenceFactor, EvidenceContext, EvidenceDetail,
        EvidenceOutcome, EvidenceRemediation, MatchedValue, ProviderMatch, ProviderRelationship,
        ProviderResolution, ResolutionEvidence, ResolutionExplanation, ResolutionSummary,
        SelectionReason, VerdictStatus, VerdictSummary, VulnerabilityRef,
    },
};
use sea_orm::{ConnectionTrait, DbErr, FromQueryResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use trustify_common::db::sql;
use uuid::Uuid;

const NAMESPACE: Uuid = Uuid::from_bytes([
    0xb0, 0x7d, 0xe9, 0x9d, 0x3e, 0xb4, 0x4c, 0x60, 0x8c, 0x9d, 0xca, 0xf2, 0x89, 0xf7, 0x5d, 0x3c,
]);

#[derive(Clone, Serialize, Deserialize)]
struct ComponentFact {
    component: ComponentRef,
    provider: ProviderResolution,
}

#[derive(Clone, Serialize, Deserialize)]
struct AdvisoryFact {
    identifier: String,
    format: Option<String>,
}

/// The same matched values, scopes and source facts commonly occur in multiple verdicts.
/// Keep the evidence identity and score on the verdict and intern its display fields.
#[derive(Clone, Serialize, Deserialize)]
struct EvidenceFact {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    matched_value: Option<MatchedValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    contexts: Vec<EvidenceContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confidence_factors: Vec<ConfidenceFactor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    remediations: Vec<EvidenceRemediation>,
    provider: ProviderResolution,
}

#[derive(Serialize, Deserialize)]
struct PublishedEvidence {
    id: Uuid,
    status: ApiAssertionStatus,
    confidence: f64,
    extractor: String,
    advisory_id: Uuid,
    advisory: Uuid,
    detail: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_match: Option<ProviderMatch>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
}

#[derive(Serialize, Deserialize)]
struct RankedEvidence {
    id: Uuid,
    provider_relationship: ProviderRelationship,
    outcome: EvidenceOutcome,
    selection_reason: SelectionReason,
}

#[derive(Serialize, Deserialize)]
struct Explanation {
    revision: Uuid,
    evidence: Vec<RankedEvidence>,
    winner: Option<String>,
    opposition: Option<String>,
    criterion: SelectionReason,
    reason: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Snapshot {
    component: Uuid,
    vulnerability: Uuid,
    status: VerdictStatus,
    confidence: f64,
    has_conflict: bool,
    evidence: Vec<PublishedEvidence>,
    explanation: Option<Explanation>,
}

#[derive(Default)]
pub(super) struct FactWriter {
    payloads: HashMap<Uuid, (&'static str, String)>,
    components: HashMap<String, Uuid>,
    advisories: HashMap<Uuid, Uuid>,
}

impl FactWriter {
    fn insert(&mut self, kind: &'static str, data: impl Serialize) -> Result<Uuid, Error> {
        let payload = serde_json::to_string(&data).map_err(Error::MatchedValue)?;
        let id = Uuid::new_v5(
            &Uuid::new_v5(&NAMESPACE, kind.as_bytes()),
            payload.as_bytes(),
        );
        self.payloads.entry(id).or_insert((kind, payload));
        Ok(id)
    }

    pub(super) async fn write(self, sbom_id: Uuid, tx: &impl ConnectionTrait) -> Result<(), Error> {
        if !self.payloads.is_empty() {
            let mut ids = Vec::with_capacity(self.payloads.len());
            let mut kinds = Vec::with_capacity(self.payloads.len());
            let mut payloads = Vec::with_capacity(self.payloads.len());
            for (id, (kind, payload)) in self.payloads {
                ids.push(id);
                kinds.push(kind.to_string());
                payloads.push(payload);
            }
            tx.execute_raw(sql(
                "INSERT INTO correlation_verdict_fact (sbom_id,id,kind,payload) \
                 SELECT $1,id,kind,payload::jsonb FROM unnest($2::uuid[],$3::text[],$4::text[]) AS f(id,kind,payload) \
                 ON CONFLICT (sbom_id,id) DO NOTHING",
                [sbom_id.into(), ids.into(), kinds.into(), payloads.into()],
            ))
            .await?;
        }
        Ok(())
    }
}

enum Fact {
    Component(ComponentFact),
    Advisory(AdvisoryFact),
    Vulnerability(VulnerabilityRef),
    Evidence(EvidenceFact),
}

#[derive(Default)]
pub(super) struct Facts(HashMap<Uuid, Fact>);

impl Facts {
    fn get(&self, id: Uuid) -> Result<&Fact, Error> {
        self.0
            .get(&id)
            .ok_or_else(|| DbErr::Custom(format!("missing published verdict fact {id}")).into())
    }

    pub(super) async fn load(
        sbom_id: Uuid,
        ids: HashSet<Uuid>,
        tx: &impl ConnectionTrait,
    ) -> Result<Self, Error> {
        if ids.is_empty() {
            return Ok(Self::default());
        }
        #[derive(FromQueryResult)]
        struct FactRow {
            id: Uuid,
            kind: String,
            payload: String,
        }
        let rows = FactRow::find_by_statement(sql(
            "SELECT id,kind,payload::text AS payload FROM correlation_verdict_fact WHERE sbom_id=$1 AND id=ANY($2::uuid[])",
            [sbom_id.into(), ids.into_iter().collect::<Vec<_>>().into()],
        ))
        .all(tx)
        .await?;
        let facts = rows
            .into_iter()
            .map(|row| {
                let fact = match row.kind.as_str() {
                    "component" => serde_json::from_str(&row.payload).map(Fact::Component),
                    "advisory" => serde_json::from_str(&row.payload).map(Fact::Advisory),
                    "vulnerability" => serde_json::from_str(&row.payload).map(Fact::Vulnerability),
                    "evidence" => serde_json::from_str(&row.payload).map(Fact::Evidence),
                    _ => return Err(unexpected_fact(row.id)),
                }
                .map_err(Error::MatchedValue)?;
                Ok((row.id, fact))
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self(facts))
    }
}

fn unexpected_fact(id: Uuid) -> Error {
    DbErr::Custom(format!("unexpected published verdict fact type for {id}")).into()
}

impl Snapshot {
    pub(super) fn freeze(
        verdict: VerdictSummary,
        facts: &mut FactWriter,
    ) -> Result<(Self, i64), Error> {
        let VerdictSummary {
            component,
            vulnerability,
            status,
            resolution,
            component_provider,
            evidence,
        } = verdict;
        let remediation_count = evidence
            .iter()
            .flat_map(|e| e.remediations.iter().map(move |r| (e.advisory_id, r)))
            .collect::<HashSet<_>>()
            .len() as i64;
        let component = match facts.components.get(&component.node_id) {
            Some(id) => *id,
            None => {
                let key = component.node_id.clone();
                let id = facts.insert(
                    "component",
                    ComponentFact {
                        component,
                        provider: component_provider,
                    },
                )?;
                facts.components.insert(key, id);
                id
            }
        };
        let vulnerability = facts.insert("vulnerability", vulnerability)?;
        let evidence = evidence
            .into_iter()
            .map(|evidence| {
                let EvidenceDetail {
                    id,
                    assertion_status: status,
                    confidence,
                    extractor,
                    advisory_id,
                    advisory_identifier,
                    advisory_type,
                    matched_value,
                    contexts,
                    confidence_factors,
                    remediations,
                    provider,
                    provider_match,
                    created_at,
                } = evidence;
                let advisory = match facts.advisories.get(&advisory_id) {
                    Some(id) => *id,
                    None => {
                        let fact = facts.insert(
                            "advisory",
                            AdvisoryFact {
                                identifier: advisory_identifier,
                                format: advisory_type,
                            },
                        )?;
                        facts.advisories.insert(advisory_id, fact);
                        fact
                    }
                };
                let detail = facts.insert(
                    "evidence",
                    EvidenceFact {
                        matched_value,
                        contexts,
                        confidence_factors,
                        remediations,
                        provider,
                    },
                )?;
                Ok(PublishedEvidence {
                    id,
                    status,
                    confidence,
                    extractor,
                    advisory_id,
                    advisory,
                    detail,
                    provider_match,
                    created_at,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok((
            Self {
                component,
                vulnerability,
                status,
                confidence: resolution.confidence,
                has_conflict: resolution.has_conflict,
                evidence,
                explanation: resolution
                    .explanation
                    .map(Explanation::freeze)
                    .transpose()?,
            },
            remediation_count,
        ))
    }

    pub(super) fn fact_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        [self.component, self.vulnerability]
            .into_iter()
            .chain(self.evidence.iter().flat_map(|e| [e.advisory, e.detail]))
    }

    pub(super) fn unique_fact_ids(&self) -> impl Iterator<Item = Uuid> {
        self.fact_ids().collect::<BTreeSet<_>>().into_iter()
    }

    pub(super) fn hydrate(
        self,
        facts: &Facts,
        include_explanation: bool,
    ) -> Result<VerdictSummary, Error> {
        let Fact::Component(ComponentFact {
            component,
            provider: component_provider,
        }) = facts.get(self.component)?
        else {
            return Err(unexpected_fact(self.component));
        };
        let Fact::Vulnerability(vulnerability) = facts.get(self.vulnerability)? else {
            return Err(unexpected_fact(self.vulnerability));
        };
        let evidence = self
            .evidence
            .into_iter()
            .map(|published| {
                let Fact::Advisory(AdvisoryFact { identifier, format }) =
                    facts.get(published.advisory)?
                else {
                    return Err(unexpected_fact(published.advisory));
                };
                let Fact::Evidence(EvidenceFact {
                    matched_value,
                    contexts,
                    confidence_factors,
                    remediations,
                    provider,
                }) = facts.get(published.detail)?
                else {
                    return Err(unexpected_fact(published.detail));
                };
                Ok(EvidenceDetail {
                    id: published.id,
                    assertion_status: published.status,
                    confidence: published.confidence,
                    extractor: published.extractor,
                    advisory_id: published.advisory_id,
                    advisory_identifier: identifier.clone(),
                    advisory_type: format.clone(),
                    matched_value: matched_value.clone(),
                    contexts: contexts.clone(),
                    confidence_factors: confidence_factors.clone(),
                    remediations: remediations.clone(),
                    provider: provider.clone(),
                    provider_match: published.provider_match,
                    created_at: published.created_at,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let explanation = if include_explanation {
            self.explanation
                .map(|explanation| {
                    explanation.hydrate(self.status, component_provider.clone(), &evidence)
                })
                .transpose()?
        } else {
            None
        };
        Ok(VerdictSummary {
            component: component.clone(),
            vulnerability: vulnerability.clone(),
            status: self.status,
            resolution: ResolutionSummary {
                confidence: self.confidence,
                has_conflict: self.has_conflict,
                explanation,
            },
            component_provider: component_provider.clone(),
            evidence,
        })
    }
}

impl Explanation {
    fn freeze(explanation: ResolutionExplanation) -> Result<Self, Error> {
        let evidence = explanation
            .evidence
            .into_iter()
            .map(|row| {
                let id = Uuid::parse_str(&row.evidence_ref)
                    .map_err(|error| DbErr::Custom(error.to_string()))?;
                Ok(RankedEvidence {
                    id,
                    provider_relationship: row.provider_relationship,
                    outcome: row.outcome,
                    selection_reason: row.selection_reason,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self {
            revision: explanation.resolution_revision,
            evidence,
            winner: explanation.winning_evidence,
            opposition: explanation.opposing_evidence,
            criterion: explanation.deciding_criterion,
            reason: explanation.reason,
        })
    }

    fn hydrate(
        self,
        status: VerdictStatus,
        component_provider: ProviderResolution,
        evidence: &[EvidenceDetail],
    ) -> Result<ResolutionExplanation, Error> {
        let details = evidence
            .iter()
            .map(|row| (row.id, row))
            .collect::<HashMap<_, _>>();
        let evidence = self
            .evidence
            .into_iter()
            .map(|rank| {
                let e = details.get(&rank.id).ok_or_else(|| {
                    DbErr::Custom(format!("missing evidence {} in published verdict", rank.id))
                })?;
                Ok(ResolutionEvidence {
                    evidence_ref: e.id.to_string(),
                    advisory_id: e.advisory_id,
                    status: e.assertion_status,
                    match_confidence: e.confidence,
                    assertion_origin: e
                        .matched_value
                        .as_ref()
                        .map(|v| v.origin)
                        .unwrap_or_default(),
                    provider: e.provider.clone(),
                    provider_relationship: rank.provider_relationship,
                    outcome: rank.outcome,
                    selection_reason: rank.selection_reason,
                    contexts: e.contexts.clone(),
                    confidence_factors: e.confidence_factors.clone(),
                    remediations: e.remediations.clone(),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(ResolutionExplanation {
            status,
            component_provider,
            resolution_revision: self.revision,
            evidence,
            winning_evidence: self.winner,
            opposing_evidence: self.opposition,
            deciding_criterion: self.criterion,
            reason: self.reason,
        })
    }
}
