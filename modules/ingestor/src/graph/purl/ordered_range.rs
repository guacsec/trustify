use sea_orm::{ConnectionTrait, DbErr, FromQueryResult};
use serde::Serialize;
use trustify_common::db::sql;
use trustify_entity::{
    version_key::{
        MavenKeyDomain, OrderedVersionKey, VersionKey, advisory_scheme, encode_package_version,
        range::semver_prefix_limit,
    },
    version_scheme::VersionScheme,
};
use uuid::Uuid;

#[derive(FromQueryResult)]
struct SourceRange {
    id: Uuid,
    base_purl_id: Uuid,
    package_type: String,
    version_scheme_id: VersionScheme,
    low_version: Option<String>,
    high_version: Option<String>,
    cve_range_start: bool,
}

#[derive(Serialize)]
struct Projection {
    id: Uuid,
    base_purl_id: Uuid,
    scheme: String,
    maven_domain: i16,
    lower_key: Option<Vec<String>>,
    upper_key: Option<Vec<String>>,
    unbounded_start: bool,
    exclusive_upper: bool,
    stated: bool,
}

impl SourceRange {
    fn project(self) -> Option<Projection> {
        let scheme = match advisory_scheme(&self.package_type, self.version_scheme_id) {
            Ok(None)
                if self.version_scheme_id == VersionScheme::Generic
                    && self.low_version.is_some()
                    && self.low_version == self.high_version =>
            {
                VersionScheme::Generic
            }
            Ok(scheme) => scheme?,
            Err(err) => {
                tracing::trace!(%err, purl_status_id = %self.id, "Skipping ordered PURL projection");
                return None;
            }
        };
        let bound =
            |value: Option<&str>| match encode_package_version(&self.package_type, scheme, value?)
                .ok()?
            {
                VersionKey::Ordered(key) => Some(key),
                VersionKey::EqualityOnly(_) => None,
            };
        let mut lower_key = bound(self.low_version.as_deref()).or_else(|| {
            let version = self.low_version.as_deref()?;
            // Pad a numeric major.minor CVE lower bound before applying strict SemVer
            // precedence. Keep the stated version and the concrete-version parser intact.
            if self.cve_range_start
                && self.version_scheme_id == VersionScheme::Semver
                && version.split('.').count() == 2
                && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            {
                bound(Some(&format!("{version}.0")))
            } else {
                None
            }
        });
        let high = self.high_version.as_deref();
        let prefix_limit = high.and_then(|version| semver_prefix_limit(scheme, version));
        let mut upper_key = if high.is_some_and(|version| version.ends_with('*')) {
            bound(prefix_limit.as_deref())
        } else {
            bound(high)
        };
        let maven_domain = if scheme == VersionScheme::Maven {
            [lower_key.as_ref(), upper_key.as_ref()]
                .into_iter()
                .flatten()
                .try_fold(MavenKeyDomain::Shared, |domain, key| {
                    domain.intersect(key.maven_domain())
                })
        } else {
            Some(MavenKeyDomain::Qualified)
        };
        if maven_domain.is_none() {
            lower_key = None;
            upper_key = None;
        }
        let tokens = |key: OrderedVersionKey| key.tokens().to_vec();
        // A CVE 5 range can start at the literal "0" to denote the earliest version.
        let unbounded_start = self.cve_range_start
            && self.low_version.as_deref() == Some("0")
            && matches!(
                scheme,
                VersionScheme::Semver | VersionScheme::Npm | VersionScheme::Cargo
            );
        Some(Projection {
            id: self.id,
            base_purl_id: self.base_purl_id,
            scheme: scheme.to_string(),
            maven_domain: maven_domain.unwrap_or(MavenKeyDomain::Qualified) as i16,
            // Concrete SemVer keys are nonempty. An empty lower key sorts before all of them
            // for derived and batched comparisons while the stated range keeps its raw "0".
            lower_key: if unbounded_start {
                Some(Vec::new())
            } else {
                lower_key.map(tokens)
            },
            upper_key: upper_key.map(tokens),
            unbounded_start,
            exclusive_upper: prefix_limit.is_some(),
            stated: scheme == self.version_scheme_id,
        })
    }
}

/// Project the assertion-specific keys for rows inserted by this import.
pub(crate) async fn insert_ordered_ranges(
    ids: Vec<Uuid>,
    db: &impl ConnectionTrait,
) -> Result<(), DbErr> {
    for batch in ids.chunks(1024) {
        insert_ordered_keys(batch, db).await?;
    }
    Ok(())
}

pub(crate) async fn insert_ordered_keys(
    ids: &[Uuid],
    db: &impl ConnectionTrait,
) -> Result<(), DbErr> {
    let rows = SourceRange::find_by_statement(sql(
        "SELECT s.id, s.base_purl_id, b.type AS package_type,
                r.version_scheme_id, r.low_version, r.high_version,
                COALESCE(r.low_inclusive AND r.low_version <> r.high_version
                    AND (s.source_provider->'identifiers') ?| ARRAY['container:cna', 'container:adp'],
                    false) AS cve_range_start
         FROM purl_status s JOIN base_purl b ON b.id = s.base_purl_id
         JOIN version_range r ON r.id = s.version_range_id
         WHERE s.id = ANY($1::uuid[]) ORDER BY r.id FOR SHARE OF r",
        [ids.to_vec().into()],
    ))
    .all(db)
    .await?;
    let rows = rows
        .into_iter()
        .filter_map(SourceRange::project)
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return Ok(());
    }
    let rows = serde_json::to_value(rows).map_err(|err| DbErr::Custom(err.to_string()))?;
    // Leave unusually large intervals out of the GiST index to stay below its tuple limit.
    // The encoded endpoints are still available to the evidence matcher. A literal Maven
    // equality can match an identical string when a qualifier has no supported sort key.
    db.execute_raw(sql(
        r#"INSERT INTO purl_ordered_range AS old
               (purl_status_id, base_purl_id, scheme, maven_domain, lower_key, upper_key,
                affected_range, exact_version, boundary_key)
           SELECT p.id, p.base_purl_id, p.scheme, p.maven_domain, p.lower_key, p.upper_key,
                  CASE WHEN pg_column_size(encoded.interval) <= 1024 THEN encoded.interval END,
                  CASE WHEN r.low_version = r.high_version
                        AND r.low_version <> '' AND right(r.high_version, 1) <> '*'
                        AND octet_length(r.low_version) <= 1024
                       THEN CASE
                           WHEN p.scheme = 'generic'
                                AND (r.low_inclusive OR r.high_inclusive)
                           THEN r.low_version
                           WHEN p.scheme = 'maven' AND p.stated AND p.lower_key IS NULL
                                AND r.low_inclusive AND r.high_inclusive
                                AND btrim(r.low_version) <> ''
                           THEN r.low_version
                       END END,
                  CASE WHEN p.stated AND r.low_version = r.high_version
                        AND t.slug IN ('fixed', 'first_fixed', 'first_affected',
                                       'last_affected', 'recommended')
                        AND pg_column_size(p.lower_key) <= 1024
                       THEN p.lower_key END
           FROM jsonb_to_recordset($1::jsonb) AS p(
               id uuid, base_purl_id uuid, scheme text, maven_domain smallint,
               lower_key text[], upper_key text[],
               unbounded_start boolean, exclusive_upper boolean, stated boolean
           )
           JOIN purl_status s ON s.id = p.id
           JOIN version_range r ON r.id = s.version_range_id
           JOIN status t ON t.id = s.status_id
           CROSS JOIN LATERAL (SELECT CASE WHEN p.stated
               AND (r.low_version IS NULL OR p.lower_key IS NOT NULL)
               AND (r.high_version IS NULL OR r.high_version = '*' OR p.upper_key IS NOT NULL)
               AND (p.lower_key IS NULL OR p.upper_key IS NULL
                    OR p.lower_key COLLATE "C" <= p.upper_key)
               THEN public.version_key_range(
                    CASE WHEN p.unbounded_start THEN NULL ELSE p.lower_key END, p.upper_key,
                    (CASE WHEN r.low_inclusive THEN '[' ELSE '(' END) ||
                    (CASE WHEN r.high_inclusive AND NOT p.exclusive_upper THEN ']' ELSE ')' END)) END AS interval
           ) encoded
           ON CONFLICT (purl_status_id) DO UPDATE SET
               base_purl_id = EXCLUDED.base_purl_id, scheme = EXCLUDED.scheme,
               maven_domain = EXCLUDED.maven_domain, lower_key = EXCLUDED.lower_key,
               upper_key = EXCLUDED.upper_key, affected_range = EXCLUDED.affected_range,
               exact_version = EXCLUDED.exact_version, boundary_key = EXCLUDED.boundary_key
           WHERE ROW(old.base_purl_id, old.scheme, old.maven_domain, old.lower_key,
                     old.upper_key, old.affected_range, old.exact_version, old.boundary_key)
                 IS DISTINCT FROM ROW(EXCLUDED.base_purl_id, EXCLUDED.scheme, EXCLUDED.maven_domain,
                     EXCLUDED.lower_key, EXCLUDED.upper_key, EXCLUDED.affected_range,
                     EXCLUDED.exact_version, EXCLUDED.boundary_key)"#,
        [rows.into()],
    ))
    .await?;
    Ok(())
}
