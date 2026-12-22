//! Which upstream status statements name a version where a vulnerability is fixed (TC-7959).
//!
//! A `fixed` statement does (an OSV `fixed` event). So does an exact `not_affected` statement
//! that closes an affected range of the same advisory, package, vulnerability and product
//! context: a CVE record stating `affected` from `2.16.0` `lessThan` `2.18.10` and `unaffected`
//! at exactly `2.18.10` says the package is fixed in `2.18.10`. The fix version is read from the
//! advisory's own statements, never inferred from a range bound alone: a range without such an
//! explicit statement names no fix, and an exact `not_affected` statement anywhere else (a VEX
//! for one build, say) stays a plain `not_affected`.

use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement};
use sea_query::{Expr, SimpleExpr};
use std::collections::HashSet;
use uuid::Uuid;

/// SQL predicate over the joined `purl_status`, `status` and `version_range` rows with the given
/// aliases: whether that status row names a fix version (see the module documentation).
pub fn fix_statement_sql(purl_status: &str, status: &str, version_range: &str) -> String {
    format!(
        r#"(
    {status}."slug" = 'fixed'
    OR (
        {status}."slug" = 'not_affected'
        AND {version_range}."low_version" IS NOT NULL
        AND {version_range}."low_version" = {version_range}."high_version"
        AND EXISTS (
            SELECT 1
            FROM purl_status closed_status
            JOIN status closed_slug ON closed_slug.id = closed_status.status_id
            JOIN version_range closed_range ON closed_range.id = closed_status.version_range_id
            WHERE closed_status.advisory_id = {purl_status}."advisory_id"
              AND closed_status.base_purl_id = {purl_status}."base_purl_id"
              AND closed_status.vulnerability_id = {purl_status}."vulnerability_id"
              AND closed_status.context_cpe_id IS NOT DISTINCT FROM {purl_status}."context_cpe_id"
              AND closed_slug.slug = 'affected'
              AND closed_range.high_version = {version_range}."low_version"
              AND closed_range.high_inclusive IS NOT TRUE
        )
    )
)"#
    )
}

/// [`fix_statement_sql`] over the unaliased `purl_status`, `status` and `version_range` tables.
pub fn default_fix_statement_sql() -> String {
    fix_statement_sql(r#""purl_status""#, r#""status""#, r#""version_range""#)
}

/// [`default_fix_statement_sql`] as a query filter.
pub fn fix_statement() -> SimpleExpr {
    Expr::cust(default_fix_statement_sql())
}

/// The status of a matched statement as views report it: a statement naming a fix version is
/// `fixed`, even when it is phrased as an exact `not_affected`; any other keeps its own slug.
pub fn reported_slug_sql() -> String {
    format!(
        r#"(CASE WHEN {} THEN 'fixed' ELSE "status"."slug" END)"#,
        default_fix_statement_sql()
    )
}

/// The IDs, among `purl_status_ids`, of statements naming a fix version.
pub async fn fix_statement_ids<C: ConnectionTrait>(
    purl_status_ids: Vec<Uuid>,
    db: &C,
) -> Result<HashSet<Uuid>, DbErr> {
    if purl_status_ids.is_empty() {
        return Ok(HashSet::new());
    }

    let rows = db
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!(
                r#"
                SELECT "purl_status"."id"
                FROM "purl_status"
                JOIN "status" ON "status"."id" = "purl_status"."status_id"
                JOIN "version_range" ON "version_range"."id" = "purl_status"."version_range_id"
                WHERE "purl_status"."id" = ANY($1::uuid[])
                  AND {}
                "#,
                default_fix_statement_sql()
            ),
            [purl_status_ids.into()],
        ))
        .await?;

    rows.iter()
        .map(|row| row.try_get_by_index::<Uuid>(0))
        .collect()
}
