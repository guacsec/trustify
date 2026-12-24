//! Ordered input keys for PURL evidence extraction. Persisted versions stay in their original
//! form. Advisory extraction stages keys for observed versions before expanding matches to nodes.
use super::{MatchRow, advisory_versions, ids_param};
use crate::error::Error;
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, FromQueryResult,
    sea_query::{
        Alias, CommonTableExpression, Expr, ExprTrait, PostgresQueryBuilder, Query,
        SelectStatement, SimpleExpr,
    },
};
use std::cmp::Ordering;
use trustify_common::db::sql;
use trustify_entity::{
    base_purl, purl_status,
    version_key::{
        MavenKeyDomain, OrderedVersionKey, VersionKey, encode, encode_package_version,
        package_schemes,
        range::{RangeKey, compile, semver_prefix_start},
    },
    version_scheme::VersionScheme,
    versioned_purl,
};
use uuid::Uuid;

/// Evaluate an inferred range whose bounds could not be taken from a stated projection.
pub(super) fn inferred_contains(row: &MatchRow) -> Option<bool> {
    let scheme = row.range_scheme;
    let range = compile(
        scheme,
        row.range_low_version.as_deref(),
        row.range_low_inclusive.unwrap_or(false),
        row.range_high_version.as_deref(),
        row.range_high_inclusive.unwrap_or(false),
    )
    .ok()?;
    let input = || {
        encode(scheme, &row.sbom_version).ok().or_else(|| {
            // A VLS interpreted with npm can refer to an abbreviated release in a PURL.
            if scheme != VersionScheme::Npm {
                return None;
            }
            encode(scheme, &semver_prefix_start(scheme, &row.sbom_version)?).ok()
        })
    };
    match range {
        RangeKey::All => Some(true),
        RangeKey::Empty => Some(false),
        RangeKey::Exact(versions) => match input()? {
            VersionKey::EqualityOnly(key) => {
                Some(versions.iter().any(|version| version == key.value()))
            }
            VersionKey::Ordered(_) => None,
        },
        RangeKey::Interval {
            lower,
            upper,
            low_inclusive,
            high_inclusive,
            ..
        } => {
            let VersionKey::Ordered(input) = input()? else {
                return None;
            };
            let lower = lower
                .as_ref()
                .map(|key| input.compare(key))
                .transpose()
                .ok()?;
            let upper = upper
                .as_ref()
                .map(|key| input.compare(key))
                .transpose()
                .ok()?;
            Some(
                lower.is_none_or(|ord| {
                    ord == Ordering::Greater || (low_inclusive && ord == Ordering::Equal)
                }) && upper.is_none_or(|ord| {
                    ord == Ordering::Less || (high_inclusive && ord == Ordering::Equal)
                }),
            )
        }
    }
}

pub(super) fn keys(package_type: &str, version: &str) -> Vec<OrderedVersionKey> {
    package_schemes(package_type)
        .filter_map(
            |scheme| match encode_package_version(package_type, scheme, version).ok()? {
                VersionKey::Ordered(key) => Some(key),
                VersionKey::EqualityOnly(_) => None,
            },
        )
        .collect()
}

/// Shared Maven keys can be compared in either domain. Other schemes use a single domain.
pub(super) fn compatible_maven_domains(range: SimpleExpr, input: SimpleExpr) -> SimpleExpr {
    Expr::cust_with_exprs(
        "($1 = $2 OR $1 = $3 OR $2 = $3)",
        [range, input, Expr::val(MavenKeyDomain::Shared as i16)],
    )
}

/// Bind ragged keys using one flat token array and a slice per input. The number of parameters
/// remains constant even when a package has too many versions for a normal extraction batch.
pub(super) fn input_keys<'a>(
    keys: impl Iterator<Item = (Uuid, &'a OrderedVersionKey)>,
) -> SelectStatement {
    let (mut ids, mut schemes, mut domains, mut starts, mut ends, mut tokens) = (
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::<String>::new(),
    );
    for (id, key) in keys {
        ids.push(id);
        schemes.push(key.scheme().to_string());
        domains.push(key.maven_domain() as i16);
        starts.push(tokens.len() as i32 + 1);
        tokens.extend_from_slice(key.tokens());
        ends.push(tokens.len() as i32);
    }
    let slices = Alias::new("key_slices");
    let inputs = Query::select()
        .expr_as(
            Expr::cust_with_expr("unnest($1::uuid[])", Expr::val(ids)),
            Alias::new("id"),
        )
        .expr_as(
            Expr::cust_with_expr("unnest($1::text[])", Expr::val(schemes)),
            Alias::new("scheme"),
        )
        .expr_as(
            Expr::cust_with_expr("unnest($1::smallint[])", Expr::val(domains)),
            Alias::new("maven_domain"),
        )
        .expr_as(
            Expr::cust_with_expr("unnest($1::integer[])", Expr::val(starts)),
            Alias::new("first"),
        )
        .expr_as(
            Expr::cust_with_expr("unnest($1::integer[])", Expr::val(ends)),
            Alias::new("last"),
        )
        .to_owned();
    Query::select()
        .columns(["id", "scheme", "maven_domain"].map(|name| (slices.clone(), Alias::new(name))))
        .expr_as(
            Expr::cust_with_expr(
                "($1::text[])[key_slices.first:key_slices.last]",
                Expr::val(tokens),
            ),
            Alias::new("order_key"),
        )
        .from_subquery(inputs, slices)
        .to_owned()
}

#[derive(FromQueryResult)]
struct ObservedVersion {
    id: Uuid,
    version: String,
    package_type: String,
    projected: bool,
}

/// Stage only versions of packages with non-generic ranges in this advisory. The same observed
/// version lookup used for matching avoids reading versions that have no SBOM references.
pub(super) async fn stage_advisory_keys(
    advisory: Uuid,
    tx: &DatabaseTransaction,
) -> Result<bool, Error> {
    let packages = tx
        .query_all_raw(sql(
            "SELECT DISTINCT s.base_purl_id FROM purl_status s
         JOIN version_range r ON r.id = s.version_range_id
         WHERE s.advisory_id = $1 AND r.version_scheme_id <> 'generic'",
            [advisory.into()],
        ))
        .await?
        .into_iter()
        .map(|row| row.try_get("", "base_purl_id"))
        .collect::<Result<Vec<Uuid>, _>>()?;
    if packages.is_empty() {
        return Ok(false);
    }
    tx.execute_unprepared(
        "CREATE TEMP TABLE IF NOT EXISTS correlation_advisory_version_keys (
             id uuid NOT NULL, scheme text NOT NULL, maven_domain smallint NOT NULL,
             order_key text[] NOT NULL,
             PRIMARY KEY (id, scheme)
         ) ON COMMIT DROP",
    )
    .await?;
    tx.execute_unprepared("TRUNCATE pg_temp.correlation_advisory_version_keys")
        .await?;

    let candidates = Alias::new("ordered_candidate_packages");
    let packages = Query::select()
        .distinct()
        .column(purl_status::Column::BasePurlId)
        .from(purl_status::Entity)
        .and_where(Expr::col(purl_status::Column::BasePurlId).eq(ids_param(&packages)))
        .to_owned();
    let observed = Alias::new("observed_versions");
    let mut query = Query::select()
        .columns(
            [versioned_purl::Column::Id, versioned_purl::Column::Version]
                .map(|column| (observed.clone(), column)),
        )
        .expr_as(
            Expr::col((base_purl::Entity, base_purl::Column::Type)),
            Alias::new("package_type"),
        )
        .expr_as(
            Expr::cust(
                "EXISTS (SELECT 1 FROM versioned_purl_key k
                WHERE k.versioned_purl_id = observed_versions.id AND k.scheme = 'generic')",
            ),
            Alias::new("projected"),
        )
        .from_subquery(advisory_versions(&candidates), observed.clone())
        .inner_join(
            base_purl::Entity,
            Expr::col((base_purl::Entity, base_purl::Column::Id))
                .equals((observed, versioned_purl::Column::BasePurlId)),
        )
        .to_owned();
    let query = query.with_cte(
        CommonTableExpression::new()
            .table_name(candidates)
            .query(packages)
            .to_owned(),
    );
    let (query, params) = query.build(PostgresQueryBuilder);
    tx.execute_raw(sql(
        &format!("DECLARE correlation_ordered_versions NO SCROLL CURSOR FOR {query}"),
        params.0,
    ))
    .await?;
    loop {
        let rows = ObservedVersion::find_by_statement(sql(
            "FETCH FORWARD 1024 FROM correlation_ordered_versions",
            [],
        ))
        .all(tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        tx.execute_raw(sql(
            "INSERT INTO pg_temp.correlation_advisory_version_keys
             SELECT id, '', 0, ARRAY[]::text[] FROM unnest($1::uuid[]) AS v(id)",
            [rows.iter().map(|row| row.id).collect::<Vec<_>>().into()],
        ))
        .await?;
        let projected = rows
            .iter()
            .filter(|row| row.projected)
            .map(|row| row.id)
            .collect::<Vec<_>>();
        if !projected.is_empty() {
            tx.execute_raw(sql(
                "INSERT INTO pg_temp.correlation_advisory_version_keys
                 SELECT versioned_purl_id, scheme, maven_domain, order_key
                 FROM versioned_purl_key
                 WHERE versioned_purl_id = ANY($1::uuid[]) AND order_key IS NOT NULL",
                [projected.into()],
            ))
            .await?;
        }
        let keys = rows
            .into_iter()
            .filter(|row| !row.projected)
            .flat_map(|row| {
                keys(&row.package_type, &row.version)
                    .into_iter()
                    .map(move |key| (row.id, key))
            })
            .collect::<Vec<_>>();
        let (select, params) =
            input_keys(keys.iter().map(|(id, key)| (*id, key))).build(PostgresQueryBuilder);
        tx.execute_raw(sql(
            &format!("INSERT INTO pg_temp.correlation_advisory_version_keys {select}"),
            params.0,
        ))
        .await?;
    }
    tx.execute_unprepared("CLOSE correlation_ordered_versions")
        .await?;
    Ok(true)
}

/// Keep the same set of observed versions for packages whose keys were staged. A concurrent
/// SBOM ingest will schedule its own extraction for versions added after the cursor opened.
pub(super) fn staged_or_generic(advisory: Uuid) -> SimpleExpr {
    Expr::cust_with_expr(
        "EXISTS (SELECT 1 FROM pg_temp.correlation_advisory_version_keys k
                 WHERE k.id = versions.id AND k.scheme = '')
         OR NOT EXISTS (SELECT 1 FROM purl_status s
                        JOIN version_range r ON r.id = s.version_range_id
                        WHERE s.advisory_id = $1 AND s.base_purl_id = packages.base_purl_id
                          AND r.version_scheme_id <> 'generic')",
        Expr::val(advisory),
    )
}
