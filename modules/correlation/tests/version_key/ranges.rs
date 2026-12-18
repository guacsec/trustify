use super::{insert_version_fixture, tokens};
use rstest::rstest;
use sea_orm::{ConnectionTrait, TransactionTrait};
use std::{
    fmt::Debug,
    ops::{Bound, Bound::*, RangeBounds},
};
use test_context::test_context;
use trustify_common::db::sql;
use trustify_entity::version_scheme::VersionScheme::{self, *};
use trustify_test_context::TrustifyContext;

#[test_context(TrustifyContext)]
#[rstest]
#[case::semver(Semver, "1.2.0-alpha.2".."1.2.0", &[
    ("1.2.0-alpha.1", false),
    ("1.2.0-alpha.2", true),
    ("1.2.0-alpha.10", true),
    ("1.2.0", false),
])]
#[case::rpm_epoch(Rpm, "1:2.0-1".."2:1.0-1", &[
    ("9.9-99", false),
    ("0:9.9-99", false),
    ("1:2.0-0", false),
    ("1:2.0-1", true),
    ("1:2.0-2", true),
    ("1:9.9-99", true),
    ("2:1.0-0", true),
    ("2:1.0-1", false),
])]
#[case::rpm_implicit_epoch_zero(Rpm, "0:2.0-1"..="2.0-1", &[
    ("2.0-0", false),
    ("0:2.0-1", true),
    ("2.0-1", true),
    ("1:2.0-1", false),
])]
#[case::rpm_prerelease_and_snapshot(Rpm, (Excluded("2.0~rc1"), Included("2.0^20260101")), &[
    ("2.0~rc1", false),
    ("2.0~rc2", true),
    ("2.0", true),
    ("2.0^20260101", true),
    ("2.0.1", false),
])]
#[case::python(Python, "1.0rc1".."1.0.post1", &[
    ("1.0rc1.dev1", false),
    ("1.0-RC1", true),
    ("1.0+build.2", true),
    ("1.0.post1.dev1", true),
    ("1.0.post1", false),
])]
#[case::maven_redhat(Maven, "2.11.0".."2.11.0.redhat-00010", &[
    ("2.10.9", false),
    ("2.11.0", true),
    ("2.11.0.redhat-00001", true),
    ("2.11.0.redhat-00002", true),
    ("2.11.0.redhat-00010", false),
    ("2.11.1", false),
])]
#[case::rpm_redhat(Rpm, "2.11.0".."2.11.0.redhat-00010", &[
    ("2.10.9", false),
    ("2.11.0", true),
    ("2.11.0.redhat-00001", true),
    ("2.11.0.redhat-00002", true),
    ("2.11.0.redhat-00010", false),
    ("2.11.1", false),
])]
#[case::maven_vendor_alias(Maven, "6.4.8.Final".."6.4.8.Final-acme-10", &[
    ("6.4.7", false),
    ("6.4.8", true),
    ("6.4.8.Final", true),
    ("6.4.8.Final-acme-2", true),
    ("6.4.8.acme-2", true),
    ("6.4.8.acme-10", false),
    ("6.4.9", false),
])]
#[case::maven_service_pack_vendor(Maven, "6.0.23.SP2-acme-2".."6.0.23.SP3", &[
    ("6.0.23.SP1-acme-99", false),
    ("6.0.23.SP2", false),
    ("6.0.23.SP2-acme-1", false),
    ("6.0.23-sp2-acme-02", true),
    ("6.0.23.SP2-acme-2", true),
    ("6.0.23.SP2-acme-10", true),
    ("6.0.23.SP3", false),
])]
#[case::maven(Maven, "1-rc1"..="1-final", &[
    ("1-beta", false),
    ("1-CR1", true),
    ("1-SNAPSHOT", true),
    ("1.0.ga", true),
    ("1-sp", false),
])]
#[case::go(Golang, "v1.2".."v1.3.0", &[
    ("v1.2.0-rc.1", false),
    ("v1.2.0+incompatible", true),
    ("v1.2.1", true),
    ("v1.3.0", false),
])]
#[case::npm(Npm, "1.2.3"..="1.2.3", &[
    ("1.2.3-rc.1", false),
    ("1.2.3+build.1", true),
    ("v1.2.3", true),
    ("1.2.4", false),
])]
#[case::composer(Packagist, "1.2-RC1".."1.2-pl1", &[
    ("1.2-beta5", false),
    ("v1.2-RC1", true),
    ("1.2.0.0", true),
    ("1.2-pl1", false),
])]
#[case::nuget(NuGet, "1.2.0-ALPHA".."1.2.0.1", &[
    ("1.1.9", false),
    ("1.2-alpha", true),
    ("1.2.0.0+git", true),
    ("1.2.0.1-rc", true),
    ("1.2.0.1", false),
])]
#[case::rubygems(Gem, (Excluded("1.2.a"), Included("1.2.0")), &[
    ("1.2.0.a.0", false),
    ("1.2.a.1", true),
    ("1.2", true),
    ("1.2.0.0", true),
    ("1.2.1", false),
])]
#[case::hex(Hex, .."2.0.0", &[
    ("0.0.0", true),
    ("2.0.0-rc.1", true),
    ("2.0.0", false),
    ("2.0.1", false),
])]
#[case::swift(Swift, (Excluded("1.2.0"), Unbounded), &[
    ("1.2.0-rc.1", false),
    ("1.2.0+git", false),
    ("1.2.1", true),
    ("2.0.0", true),
])]
#[case::pub_build_order(Pub, "1.2.3+2".."1.2.3+10", &[
    ("1.2.3", false),
    ("1.2.3+1", false),
    ("1.2.3+2", true),
    ("1.2.3+9", true),
    ("1.2.3+10", false),
])]
#[case::cargo_unbounded(Cargo, .., &[
    ("0.0.0", true),
    ("1.2.3-alpha.1", true),
    ("2.0.0", true),
])]
#[test_log::test(tokio::test)]
async fn advisory_range_membership(
    ctx: &TrustifyContext,
    #[case] scheme: VersionScheme,
    #[case] range: impl RangeBounds<&'static str> + Debug,
    #[case] versions: &[(&str, bool)],
) -> anyhow::Result<()> {
    let lower = encode_bound(scheme, range.start_bound().map(|&version| version))?;
    let upper = encode_bound(scheme, range.end_bound().map(|&version| version))?;
    let candidates = versions
        .iter()
        .map(|&(version, _)| tokens(scheme, version))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let rust_range = (
        lower.as_ref().map(Vec::as_slice),
        upper.as_ref().map(Vec::as_slice),
    );
    let expected = versions
        .iter()
        .filter_map(|&(version, included)| included.then_some(version))
        .collect::<Vec<_>>();
    let rust_matches = versions
        .iter()
        .zip(&candidates)
        .filter_map(|(&(version, _), key)| rust_range.contains(key.as_slice()).then_some(version))
        .collect::<Vec<_>>();
    assert_eq!(rust_matches, expected, "Rust {scheme} range {range:?}");

    let tx = ctx.db.begin().await?;
    let versions_and_keys = versions.iter().map(|&(version, _)| version).zip(candidates);
    insert_version_fixture(&tx, versions_and_keys).await?;

    let postgres_matches = tx
        .query_all_raw(sql(
            r#"SELECT version
           FROM pg_temp.version_key_fixture
           WHERE public.version_key_range($1::text[], $2::text[], $3::text) @> version_key
           ORDER BY version_key COLLATE "C", version COLLATE "C""#,
            [
                bound_value(lower).into(),
                bound_value(upper).into(),
                range.postgres_mode().into(),
            ],
        ))
        .await?
        .into_iter()
        .map(|row| row.try_get::<String>("", "version"))
        .collect::<Result<Vec<_>, _>>()?;
    tx.rollback().await?;
    assert_eq!(
        postgres_matches, expected,
        "PostgreSQL {scheme} range {range:?}"
    );
    Ok(())
}

// Rust's built-in range syntax uses inclusive starts. Fixtures with an exclusive start
// can use a pair of explicit Bounds, which also implements RangeBounds.
trait PostgresRange {
    fn postgres_mode(&self) -> &'static str;
}

impl<R: RangeBounds<&'static str>> PostgresRange for R {
    fn postgres_mode(&self) -> &'static str {
        match (self.start_bound(), self.end_bound()) {
            (Included(_), Included(_)) => "[]",
            (Included(_), _) => "[)",
            (_, Included(_)) => "(]",
            _ => "()",
        }
    }
}

fn encode_bound(scheme: VersionScheme, bound: Bound<&str>) -> anyhow::Result<Bound<Vec<String>>> {
    Ok(match bound {
        Included(version) => Included(tokens(scheme, version)?),
        Excluded(version) => Excluded(tokens(scheme, version)?),
        Unbounded => Unbounded,
    })
}

fn bound_value(bound: Bound<Vec<String>>) -> Option<Vec<String>> {
    match bound {
        Included(key) | Excluded(key) => Some(key),
        Unbounded => None,
    }
}
