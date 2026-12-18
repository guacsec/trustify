//! Keys shared by SBOMs and advisory assertions referring to the same versioned PURL.
use sea_orm::{ConnectionTrait, DbErr, FromQueryResult, TransactionSession, TransactionTrait};
use serde::Serialize;
use trustify_common::db::sql;
use trustify_entity::{
    version_key::{VersionKey, encode_package_version, package_schemes},
    version_scheme::VersionScheme,
};
use uuid::Uuid;

#[derive(FromQueryResult)]
struct ObservedVersion {
    id: Uuid,
    base_purl_id: Uuid,
    version: String,
    package_type: String,
}

#[derive(Serialize)]
struct Projection {
    id: Uuid,
    base_purl_id: Uuid,
    scheme: String,
    maven_domain: Option<i16>,
    order_key: Option<Vec<String>>,
    exact_value: Option<String>,
    reason: Option<String>,
}

impl ObservedVersion {
    fn keys(&self) -> impl Iterator<Item = Projection> {
        package_schemes(&self.package_type)
            .chain(std::iter::once(VersionScheme::Generic))
            .map(|scheme| {
                let mut row = Projection {
                    id: self.id,
                    base_purl_id: self.base_purl_id,
                    scheme: scheme.to_string(),
                    maven_domain: None,
                    order_key: None,
                    exact_value: None,
                    reason: None,
                };
                match encode_package_version(&self.package_type, scheme, &self.version) {
                    Ok(VersionKey::Ordered(key)) => {
                        row.maven_domain = Some(key.maven_domain() as i16);
                        row.order_key = Some(key.tokens().to_vec());
                    }
                    Ok(VersionKey::EqualityOnly(key)) => row.exact_value = Some(key.value().into()),
                    Err(err) => row.reason = Some(err.to_string()),
                }
                row
            })
    }
}

/// A generic row marks that all schemes for an observed version were attempted in one insert.
pub(super) async fn project(ids: Vec<Uuid>, db: &impl ConnectionTrait) -> Result<(), DbErr> {
    let rows = ObservedVersion::find_by_statement(sql(
        "SELECT v.id, v.base_purl_id, v.version, b.type AS package_type
         FROM versioned_purl v JOIN base_purl b ON b.id = v.base_purl_id
         WHERE v.id = ANY($1::uuid[]) AND NOT EXISTS (
             SELECT 1 FROM versioned_purl_key k
             WHERE k.versioned_purl_id = v.id AND k.scheme = 'generic'
         ) ORDER BY v.id FOR SHARE OF v",
        [ids.into()],
    ))
    .all(db)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let data = serde_json::to_value(
        rows.iter()
            .flat_map(ObservedVersion::keys)
            .collect::<Vec<_>>(),
    )
    .map_err(|err| DbErr::Custom(err.to_string()))?;
    db.execute_raw(sql(
        "INSERT INTO versioned_purl_key
            (versioned_purl_id, base_purl_id, scheme, maven_domain, order_key, order_key_indexable, exact_value, reason)
         SELECT p.id, p.base_purl_id, p.scheme, p.maven_domain, p.order_key, coalesce(pg_column_size(p.order_key) <= 1024, false),
                p.exact_value, p.reason
         FROM jsonb_to_recordset($1::jsonb) AS p(
             id uuid, base_purl_id uuid, scheme text, maven_domain smallint,
             order_key text[], exact_value text, reason text
         ) ON CONFLICT (versioned_purl_id, scheme) DO NOTHING",
        [data.into()],
    ))
    .await?;
    Ok(())
}

pub async fn backfill_observed_purl_keys(db: &impl TransactionTrait) -> Result<u64, DbErr> {
    let mut processed = 0;
    let mut cursor: Option<Uuid> = None;
    loop {
        let tx = db.begin().await?;
        let rows = tx
            .query_all_raw(sql(
                "SELECT v.id FROM versioned_purl v
             WHERE v.id >= coalesce($1::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
               AND v.id IS DISTINCT FROM $1 AND NOT EXISTS (
                   SELECT 1 FROM versioned_purl_key k
                   WHERE k.versioned_purl_id = v.id AND k.scheme = 'generic'
               )
             ORDER BY v.id LIMIT 1024",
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
        let count = ids.len() as u64;
        project(ids, &tx).await?;
        tx.commit().await?;
        cursor = Some(last);
        processed += count;
        tracing::info!(processed, %last, "Backfilled observed PURL version keys");
    }
}
