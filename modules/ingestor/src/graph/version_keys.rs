//! Shared projection for stated version ranges. PURL-specific routing still uses the assertion
//! metadata when choosing the effective scheme and interpreting its bounds.
use sea_orm::{
    ConnectionTrait, DbErr, EntityTrait, FromQueryResult, TransactionSession, TransactionTrait,
};
use serde::Serialize;
use trustify_common::db::sql;
use trustify_entity::{
    version_key::range::{RangeKey, compile},
    version_range,
};
use uuid::Uuid;

#[derive(Serialize)]
struct Projection {
    id: Uuid,
    scheme: String,
    maven_domain: Option<i16>,
    lower_key: Option<Vec<String>>,
    upper_key: Option<Vec<String>>,
    bounds: Option<String>,
    exact_versions: Option<Vec<String>>,
    state: &'static str,
    reason: Option<String>,
}

impl From<version_range::Model> for Projection {
    fn from(range: version_range::Model) -> Self {
        let mut projection = Self {
            id: range.id,
            scheme: range.version_scheme_id.to_string(),
            maven_domain: None,
            lower_key: None,
            upper_key: None,
            bounds: None,
            exact_versions: None,
            state: "all",
            reason: None,
        };
        match compile(
            range.version_scheme_id,
            range.low_version.as_deref(),
            range.low_inclusive.unwrap_or(false),
            range.high_version.as_deref(),
            range.high_inclusive.unwrap_or(false),
        ) {
            Ok(RangeKey::All) => {}
            Ok(RangeKey::Empty) => projection.state = "empty",
            Ok(RangeKey::Exact(versions)) => {
                projection.state = "exact";
                projection.exact_versions = Some(versions);
            }
            Ok(RangeKey::Interval {
                lower,
                upper,
                low_inclusive,
                high_inclusive,
                domain,
            }) => {
                projection.state = "interval";
                projection.maven_domain = Some(domain as i16);
                projection.lower_key = lower.map(|key| key.tokens().to_vec());
                projection.upper_key = upper.map(|key| key.tokens().to_vec());
                projection.bounds = Some(
                    [
                        if low_inclusive { '[' } else { '(' },
                        if high_inclusive { ']' } else { ')' },
                    ]
                    .into_iter()
                    .collect(),
                );
            }
            Err(err) => {
                projection.state = "unevaluable";
                projection.reason = Some(
                    if range
                        .high_version
                        .as_ref()
                        .is_some_and(|high| high != "*" && high.ends_with('*'))
                    {
                        "unsupported wildcard upper bound".to_string()
                    } else {
                        err.to_string()
                    },
                );
            }
        }
        projection
    }
}

pub(crate) async fn insert_ranges(
    ranges: Vec<version_range::ActiveModel>,
    db: &impl ConnectionTrait,
) -> Result<(), DbErr> {
    let ids = ranges
        .iter()
        .map(|range| *range.id.as_ref())
        .collect::<Vec<_>>();
    version_range::Entity::insert_many(ranges)
        .on_conflict_do_nothing()
        .exec_without_returning(db)
        .await?;
    project(&ids, db).await
}

async fn project(ids: &[Uuid], db: &impl ConnectionTrait) -> Result<(), DbErr> {
    let rows = version_range::Model::find_by_statement(sql(
        "SELECT r.* FROM version_range r
             WHERE r.id = ANY($1::uuid[]) AND NOT EXISTS (
                 SELECT 1 FROM version_range_key k WHERE k.version_range_id = r.id
             ) ORDER BY r.id FOR SHARE OF r",
        [ids.to_vec().into()],
    ))
    .all(db)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let data = serde_json::to_value(rows.into_iter().map(Projection::from).collect::<Vec<_>>())
        .map_err(|err| DbErr::Custom(err.to_string()))?;
    db.execute_raw(sql(
        "INSERT INTO version_range_key
            (version_range_id, scheme, maven_domain, lower_key, upper_key, bounds,
             affected_range, exact_versions, state, reason)
         SELECT p.id, p.scheme, p.maven_domain, p.lower_key, p.upper_key, p.bounds,
                CASE WHEN pg_column_size(i.value) <= 1024 THEN i.value END,
                p.exact_versions, p.state, p.reason
         FROM jsonb_to_recordset($1::jsonb) AS p(
             id uuid, scheme text, maven_domain smallint, lower_key text[], upper_key text[],
             bounds text, exact_versions text[], state text, reason text
         )
         CROSS JOIN LATERAL (
             SELECT CASE WHEN p.state = 'interval'
                         THEN public.version_key_range(p.lower_key, p.upper_key, p.bounds) END
         ) i(value)
         ON CONFLICT (version_range_id) DO NOTHING",
        [data.into()],
    ))
    .await?;
    Ok(())
}

pub async fn backfill_stated_ranges(db: &impl TransactionTrait) -> Result<u64, DbErr> {
    let mut processed = 0;
    let mut cursor: Option<Uuid> = None;
    loop {
        let tx = db.begin().await?;
        let rows = tx
            .query_all_raw(sql(
                "SELECT r.id FROM version_range r
             WHERE r.id >= coalesce($1::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
               AND r.id IS DISTINCT FROM $1 AND NOT EXISTS (
                   SELECT 1 FROM version_range_key k WHERE k.version_range_id = r.id
               )
             ORDER BY r.id LIMIT 1024",
                [cursor.into()],
            ))
            .await?;
        let ids = rows
            .into_iter()
            .map(|row| row.try_get::<Uuid>("", "id"))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(last) = ids.last().copied() else {
            tx.commit().await?;
            return Ok(processed);
        };
        project(&ids, &tx).await?;
        tx.commit().await?;
        cursor = Some(last);
        processed += ids.len() as u64;
        tracing::info!(processed, %last, "Backfilled stated range keys");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use test_context::test_context;
    use trustify_test_context::TrustifyContext;

    #[test_context(TrustifyContext)]
    #[rstest]
    #[case::writes(false)]
    #[case::backfills(true)]
    #[test_log::test(tokio::test)]
    async fn persist_and_backfill_keys(
        ctx: &TrustifyContext,
        #[case] historical: bool,
    ) -> anyhow::Result<()> {
        ctx.ingest_document("scenarios/S25_cve_package_url/cve/CVE-2026-2950.json")
            .await?;
        ctx.ingest_document("scenarios/S25_cve_package_url/sbom_lodash_4.17.23.cdx.json")
            .await?;
        if historical {
            ctx.db
                .execute_unprepared("DELETE FROM versioned_purl_key; DELETE FROM version_range_key")
                .await?;
            assert!(backfill_stated_ranges(&ctx.db).await? > 0);
            use crate::graph::purl::backfill_observed_purl_keys;
            assert!(backfill_observed_purl_keys(&ctx.db).await? > 0);
            assert_eq!(backfill_observed_purl_keys(&ctx.db).await?, 0);
            assert_eq!(backfill_stated_ranges(&ctx.db).await?, 0);
        }

        let counts = ctx.db.query_one_raw(sql(
            "SELECT count(*) FILTER (WHERE k.affected_range IS NOT NULL) AS intervals,
                    count(*) FILTER (WHERE k.version_range_id IS NULL) AS unprojected
             FROM purl_status s LEFT JOIN version_range_key k ON k.version_range_id = s.version_range_id",
            [],
        )).await?.expect("projection counts");
        assert!(counts.try_get::<i64>("", "intervals")? > 0);
        assert_eq!(counts.try_get::<i64>("", "unprojected")?, 0);
        Ok(())
    }
}
