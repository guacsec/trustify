pub mod advisory_vulnerability;

use crate::advisory::service::AdvisoryCatcher;
use crate::source_document::model::SourceDocument;
use crate::{Error, advisory::model::AdvisoryHead, lightwell};
use advisory_vulnerability::AdvisoryVulnerabilitySummary;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use sea_query::Expr;
use serde::{Deserialize, Serialize};
use trustify_common::memo::Memo;
use trustify_entity::{self as entity};
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, Debug, Clone, ToSchema)]
pub struct AdvisoryDetails {
    #[serde(flatten)]
    pub head: AdvisoryHead,

    #[serde(flatten)]
    pub source_document: SourceDocument,

    /// Vulnerabilities addressed within this advisory.
    pub vulnerabilities: Vec<AdvisoryVulnerabilitySummary>,
}

impl AdvisoryDetails {
    pub async fn from_entity<C: ConnectionTrait>(
        advisory: &AdvisoryCatcher,
        tx: &C,
    ) -> Result<Self, Error> {
        // A Lightwell record's own key is never a vulnerability.
        let vulnerabilities = entity::vulnerability::Entity::find()
            .right_join(entity::advisory_vulnerability::Entity)
            .column_as(
                entity::advisory_vulnerability::Column::VulnerabilityId,
                entity::vulnerability::Column::Id,
            )
            .filter(entity::advisory_vulnerability::Column::AdvisoryId.eq(advisory.advisory.id))
            .filter(Expr::cust(lightwell::not_record_key_sql(
                r#""advisory_vulnerability"."vulnerability_id""#,
            )))
            .all(tx)
            .await?;

        let mut vulnerabilities =
            AdvisoryVulnerabilitySummary::from_entities(&advisory.advisory, &vulnerabilities, tx)
                .await?;

        // A Lightwell record lists the CVEs it references instead, each with only its own data.
        let references = lightwell::references(&[advisory.advisory.id], tx)
            .await?
            .remove(&advisory.advisory.id)
            .unwrap_or_default();
        vulnerabilities
            .extend(AdvisoryVulnerabilitySummary::from_references(&references, tx).await?);

        Ok(AdvisoryDetails {
            head: AdvisoryHead::from_advisory(
                &advisory.advisory,
                Memo::Provided(advisory.issuer.clone()),
                tx,
            )
            .await?,
            source_document: SourceDocument::from_entity(&advisory.source_document),
            vulnerabilities,
        })
    }
}
