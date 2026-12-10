use anyhow::{Context, ensure};
use rstest::rstest;
use sea_orm::{
    ConnectionTrait, TransactionTrait, Value,
    sea_query::{Alias, Expr, PostgresQueryBuilder, Query},
};
use test_context::test_context;
use trustify_common::db::sql;
use trustify_entity::{
    version_key::{VersionKey, encode},
    version_scheme::VersionScheme::{self, *},
};
use trustify_test_context::TrustifyContext;

#[path = "version_key/ranges.rs"]
mod ranges;

fn tokens(scheme: VersionScheme, version: &str) -> anyhow::Result<Vec<String>> {
    match encode(scheme, version)? {
        VersionKey::Ordered(key) => Ok(key.tokens().to_vec()),
        VersionKey::EqualityOnly(_) => {
            anyhow::bail!("expected ordered key for {scheme}: {version}")
        }
    }
}

async fn insert_version_fixture<'a>(
    tx: &impl ConnectionTrait,
    versions: impl IntoIterator<Item = (&'a str, Vec<String>)>,
) -> anyhow::Result<()> {
    tx.execute_unprepared(
        r#"CREATE TEMP TABLE version_key_fixture (
            version text PRIMARY KEY,
            version_key text[] COLLATE "C" NOT NULL
        )"#,
    )
    .await?;
    let mut insert = Query::insert();
    insert
        .into_table((Alias::new("pg_temp"), Alias::new("version_key_fixture")))
        .columns(["version", "version_key"].map(Alias::new));
    versions.into_iter().try_for_each(|(version, key)| {
        insert
            .values([Expr::val(version), Expr::val(key)])
            .map(|_| ())
    })?;
    let (statement, values) = insert.build(PostgresQueryBuilder);
    tx.execute_raw(sql(&statement, values.0)).await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[rstest]
#[case::semver(Semver, ["1.1.0-alpha", "1.1.0-alpha.2", "1.1.0-alpha.10", "1.1.0"])]
#[case::python(Python, ["1.0.dev1", "1.0rc1", "1.0", "1.0.post1"])]
#[case::maven(Maven, ["1-alpha", "1-snapshot", "1", "1-sp"])]
#[case::rpm(Rpm, ["2.0~beta1", "2.0", "2.0^150825", "2.0.1"])]
#[case::gem(Gem, ["1.a.0.b", "1.a", "1.a.0.1", "1"])]
#[case::composer(Packagist, ["1-alpha2", "1-alpha10", "1", "1-pl"])]
#[case::pub_version(Pub, ["1.0.0-alpha", "1.0.0-alpha+1", "1.0.0-alpha.1", "1.0.0"])]
#[test_log::test(tokio::test)]
async fn postgres_order_and_range_containment(
    ctx: &TrustifyContext,
    #[case] scheme: VersionScheme,
    #[case] versions: [&str; 4],
) -> anyhow::Result<()> {
    let [below, lower, upper, above] = versions;
    let below = tokens(scheme, below)?;
    let lower = tokens(scheme, lower)?;
    let upper = tokens(scheme, upper)?;
    let above = tokens(scheme, above)?;
    ensure!(
        below < lower && lower < upper && upper < above,
        "Rust ordering"
    );

    let tx = ctx.db.begin().await?;
    let row = tx.query_one_raw(sql(
        r#"SELECT array_agg(position ORDER BY key COLLATE "C") AS ordering,
                  array_agg(public.version_key_range($2, $3, '[)') @> key ORDER BY position) AS half_open,
                  array_agg(public.version_key_range($2, $3, '(]') @> key ORDER BY position) AS opposite,
                  array_agg(public.version_key_range($2, $2, '[]') @> key ORDER BY position) AS exact,
                  array_agg(public.version_key_range(NULL, $3, '()') @> key ORDER BY position) AS unbounded
           FROM (VALUES (3, $4::text[]), (1, $2::text[]), (0, $1::text[]), (2, $3::text[])) AS input(position, key)"#,
        [below.into(), lower.into(), upper.into(), above.into()],
    )).await?.context("version key query returned no result")?;
    assert_eq!(row.try_get::<Vec<i32>>("", "ordering")?, [0, 1, 2, 3]);
    assert_eq!(
        row.try_get::<Vec<bool>>("", "half_open")?,
        [false, true, false, false]
    );
    assert_eq!(
        row.try_get::<Vec<bool>>("", "opposite")?,
        [false, false, true, false]
    );
    assert_eq!(
        row.try_get::<Vec<bool>>("", "exact")?,
        [false, true, false, false]
    );
    assert_eq!(
        row.try_get::<Vec<bool>>("", "unbounded")?,
        [true, true, false, false]
    );
    tx.rollback().await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
async fn postgres_uses_gist_to_find_advisory_ranges(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let tx = ctx.db.begin().await?;
    tx.execute_unprepared(
        "CREATE TEMP TABLE advisory_range_fixture (
            id integer PRIMARY KEY,
            package_id integer NOT NULL,
            affected_range public.version_key_range NOT NULL
        )",
    )
    .await?;

    // Give the planner enough disjoint ranges to make a selective lookup worthwhile.
    // Two overlapping ranges contain the test version for package 1, and one for package 2.
    let mut insert = Query::insert();
    insert
        .into_table((Alias::new("pg_temp"), Alias::new("advisory_range_fixture")))
        .columns(["id", "package_id", "affected_range"].map(Alias::new));
    (0..4098).try_for_each(|id| -> anyhow::Result<()> {
        let (package, low, high) = match id {
            4096 => (1, 2047, 2049),
            4097 => (2, 2047, 2049),
            _ => (1, id, id + 1),
        };
        let lower = tokens(Cargo, &format!("1.{low}.0"))?;
        let upper = tokens(Cargo, &format!("1.{high}.0"))?;
        insert.values([
            Expr::val(id),
            Expr::val(package),
            Expr::cust_with_exprs(
                "public.version_key_range($1, $2, '[)')",
                [Expr::val(lower), Expr::val(upper)],
            ),
        ])?;
        Ok(())
    })?;
    let (statement, values) = insert.build(PostgresQueryBuilder);
    tx.execute_raw(sql(&statement, values.0)).await?;
    tx.execute_unprepared(
        "CREATE INDEX advisory_range_fixture_containment_idx
         ON pg_temp.advisory_range_fixture USING gist (affected_range)",
    )
    .await?;
    tx.execute_unprepared("ANALYZE pg_temp.advisory_range_fixture")
        .await?;

    let query = "SELECT id FROM pg_temp.advisory_range_fixture
                 WHERE package_id = $1 AND affected_range @> $2::text[]
                 ORDER BY id";
    let key = tokens(Cargo, "1.2048.1")?;
    let matches = tx
        .query_all_raw(sql(query, [1.into(), key.clone().into()]))
        .await?
        .into_iter()
        .map(|row| row.try_get::<i32>("", "id"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(matches, [2048, 4096]);

    assert_index_used(
        &tx,
        query,
        [1.into(), key.into()],
        "advisory_range_fixture_containment_idx",
    )
    .await?;
    tx.rollback().await?;
    Ok(())
}

#[test_context(TrustifyContext)]
#[test_log::test(tokio::test)]
async fn postgres_uses_btree_to_find_versions_between_bounds(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let tx = ctx.db.begin().await?;
    let versions = (0..4096)
        .map(|minor| format!("1.{minor}.0"))
        .collect::<Vec<_>>();
    let keys = versions
        .iter()
        .map(|version| Ok((version.as_str(), tokens(Cargo, version)?)))
        .collect::<anyhow::Result<Vec<_>>>()?;
    insert_version_fixture(&tx, keys).await?;
    tx.execute_unprepared(
        "CREATE INDEX version_key_fixture_order_idx ON pg_temp.version_key_fixture (version_key)",
    )
    .await?;
    tx.execute_unprepared("ANALYZE pg_temp.version_key_fixture")
        .await?;

    let query = "SELECT version FROM pg_temp.version_key_fixture
                 WHERE version_key > $1::text[] AND version_key < $2::text[]
                 ORDER BY version_key";
    let bounds = [
        tokens(Cargo, "1.9.0")?.into(),
        tokens(Cargo, "1.13.0")?.into(),
    ];
    let matches = tx
        .query_all_raw(sql(query, bounds.clone()))
        .await?
        .into_iter()
        .map(|row| row.try_get::<String>("", "version"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(matches, ["1.10.0", "1.11.0", "1.12.0"]);
    assert_index_used(&tx, query, bounds, "version_key_fixture_order_idx").await?;
    tx.rollback().await?;
    Ok(())
}

async fn assert_index_used(
    tx: &impl ConnectionTrait,
    query: &str,
    params: impl IntoIterator<Item = Value>,
    index: &str,
) -> anyhow::Result<()> {
    let plan = tx
        .query_all_raw(sql(
            &format!("EXPLAIN (ANALYZE, COSTS OFF) {query}"),
            params,
        ))
        .await?
        .into_iter()
        .map(|row| row.try_get::<String>("", "QUERY PLAN"))
        .collect::<Result<Vec<_>, _>>()?
        .join("\n");
    ensure!(
        plan.contains(index) && plan.contains("Index Cond:"),
        "expected PostgreSQL to use {index}\n{plan}"
    );
    Ok(())
}
