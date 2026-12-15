//! Benchmark queries for bulk SBOM matching against shared ordered ranges.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Projection {
    Normalized { strict: bool },
    Benchmark { complete: bool },
}

impl Projection {
    fn is_strict(self) -> bool {
        matches!(self, Self::Normalized { strict: true })
    }

    fn lookups(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Normalized { .. } => (
                include_str!("index_hits.sql"),
                Some(include_str!("package_hits.sql")),
            ),
            Self::Benchmark { complete } => (
                include_str!("../bench/index_hits.sql"),
                complete.then_some(include_str!("../bench/package_hits.sql")),
            ),
        }
    }

    fn group(self) -> SelectStatement {
        let mut group = Query::select();
        group
            .expr(Expr::cust("g.*"))
            .and_where(Expr::cust("g.id = hits.group_id"))
            .offset(0);
        match self {
            Self::Normalized { .. } => {
                group
                    .from_as(Alias::new("purl_shared_match_group"), Alias::new("g"))
                    .expr(Expr::cust("members.status_ids"))
                    .join_lateral(
                        JoinType::InnerJoin,
                        Query::select()
                            .expr(Expr::cust("array_agg(purl_status_id) AS status_ids"))
                            .from(Alias::new("purl_shared_match_members"))
                            .and_where(Expr::cust("group_id = g.id"))
                            .and_having(Expr::cust("count(*) > 0"))
                            .to_owned(),
                        Alias::new("members"),
                        Expr::val(true),
                    );
            }
            Self::Benchmark { .. } => {
                group.from_as(
                    (
                        Alias::new("correlation_bench"),
                        Alias::new("shared_match_group"),
                    ),
                    Alias::new("g"),
                );
            }
        }
        group
    }
}

pub(super) fn matches(
    scope: &Scope,
    sources: &[(Source<'_>, Candidates)],
    projection: Projection,
) -> Option<WithQuery> {
    let (intervals, packages) = projection.lookups();
    let Scope::Versions(versions, _) = scope else {
        return None;
    };
    // Persisted empty generic ranges need the original query if an empty input is supplied.
    if versions.iter().any(|version| version.version.is_empty()) {
        return purl_status_matches(scope, sources, false);
    }

    let keys = ordered::input_keys(
        versions
            .iter()
            .flat_map(|version| version.keys.iter().map(|key| (version.id, key))),
    );
    let version_rows = Query::select()
        .expr_as(
            Expr::cust_with_expr(
                "unnest($1::uuid[])",
                Expr::val(versions.iter().map(|v| v.id).collect::<Vec<_>>()),
            ),
            Alias::new("id"),
        )
        .expr_as(
            Expr::cust_with_expr(
                "unnest($1::uuid[])",
                Expr::val(versions.iter().map(|v| v.package).collect::<Vec<_>>()),
            ),
            Alias::new("base_purl_id"),
        )
        .expr_as(
            Expr::cust_with_expr(
                "unnest($1::text[])",
                Expr::val(
                    versions
                        .iter()
                        .map(|v| v.version.clone())
                        .collect::<Vec<_>>(),
                ),
            ),
            Alias::new("version"),
        )
        .to_owned();
    let mut hits = Query::select().expr(Expr::cust(intervals)).to_owned();
    if let Some(packages) = packages {
        hits.union(
            UnionType::All,
            Query::select().expr(Expr::cust(packages)).to_owned(),
        );
    }

    let mut branches = sources.iter().enumerate().map(|(index, (rule, candidate))| {
        let mut branch = candidate.branch(index as i32);
        let (route, covered) = match candidate.boundary {
            Some(Boundary::From) => (1, "stated.boundary_key IS NOT NULL"),
            Some(Boundary::Before) => (2, "stated.boundary_key IS NOT NULL"),
            Some(Boundary::Through) => (3, "stated.boundary_key IS NOT NULL"),
            None if index == 0 => (0, "stated.affected_range IS NOT NULL"),
            None if rule.is_some_and(|rule| rule.id() == "purl_any_version") => (4, "false"),
            None => (-1, "false"),
        };
        branch.and_where(Expr::cust(format!(
            "(hits.route = {route} OR (hits.route = 5 AND NOT ({covered} AND k.order_key IS NOT NULL)))"
        )));
        branch
    });
    let mut rules = branches.next()?;
    for branch in branches {
        rules.union(UnionType::All, branch);
    }

    let bounds = [
        "range_low_version",
        "range_low_inclusive",
        "range_high_version",
        "range_high_inclusive",
    ];
    let strict = projection.is_strict();
    let legacy = if strict {
        Expr::cust("NULL::boolean")
    } else {
        version_matches(
            Expr::cust("versioned_purl.version"),
            [
                Expr::cust("version_range.id"),
                Expr::cust("candidate.range_scheme"),
                Expr::cust("candidate.range_low_version"),
                Expr::cust("candidate.range_low_inclusive"),
                Expr::cust("candidate.range_high_version"),
                Expr::cust("candidate.range_high_inclusive"),
            ],
        )
    };
    let residual_match = Expr::cust_with_expr(
        r#"CASE
            WHEN candidate.range_scheme = 'generic'
                 AND (candidate.range_high_version = '*' OR right(candidate.range_high_version, 1) IS DISTINCT FROM '*')
              THEN (candidate.range_low_version IS NULL
                     AND (candidate.range_high_version IS NULL OR candidate.range_high_version = '*'))
                 OR (candidate.range_low_inclusive IS TRUE
                     AND versioned_purl.version = candidate.range_low_version)
                 OR (candidate.range_high_inclusive IS TRUE
                     AND candidate.range_high_version <> '*'
                     AND versioned_purl.version = candidate.range_high_version)
            WHEN candidate.source = 0 AND candidate.range_scheme = 'maven'
                 AND stated.exact_indexed AND versioned_purl.version = candidate.range_low_version
              THEN true
            WHEN k.order_key IS NOT NULL AND stated.scheme = candidate.range_scheme
                 AND (candidate.range_low_version IS NULL OR effective.key_low IS NOT NULL)
                 AND (candidate.range_high_version IS NULL OR candidate.range_high_version = '*' OR effective.key_high IS NOT NULL)
                 AND (effective.key_low IS NULL OR effective.key_high IS NULL
                      OR effective.key_low COLLATE "C" <= effective.key_high)
              THEN (effective.key_low IS NULL OR
                    CASE WHEN candidate.range_low_inclusive
                         THEN k.order_key COLLATE "C" >= effective.key_low
                         ELSE k.order_key COLLATE "C" > effective.key_low END)
                AND (effective.key_high IS NULL OR
                    CASE WHEN candidate.range_high_inclusive AND right(candidate.range_high_version, 1) <> '*'
                         THEN k.order_key COLLATE "C" <= effective.key_high
                         ELSE k.order_key COLLATE "C" < effective.key_high END)
            ELSE $1 END"#,
        legacy,
    );
    let evaluated = Expr::cust_with_expr(
        "CASE WHEN hits.route = 5 THEN $1 ELSE true END",
        residual_match,
    );
    let status = if strict {
        Expr::cust_with_expr(
            "CASE WHEN evaluation.matches IS NULL THEN $1 ELSE candidate.slug END",
            Expr::val(UNEVALUABLE),
        )
    } else {
        Expr::col((Alias::new("candidate"), Alias::new("slug"))).into()
    };
    let mut query = Query::select();
    // FETCH uses the same prepared statement for both routes. Keep the result layout identical.
    query
        .column((Alias::new("candidate"), Alias::new("source")))
        .expr_as(Expr::cust("versioned_purl.version"), Alias::new("sbom_version"))
        .expr_as(Expr::cust("version_range.id"), Alias::new("range_id"))
        .expr_as(status, Alias::new("slug"))
        .column((Alias::new("stated"), Alias::new("status_ids")))
        .expr_as(Expr::val(false), Alias::new("unevaluable"))
        .column((Alias::new("candidate"), Alias::new("range_scheme")))
        .columns(bounds.map(|name| (Alias::new("candidate"), Alias::new(name))))
        .expr_as(Expr::cust("hits.version_id"), Alias::new("versioned_purl_id"))
        .from(Alias::new("hits"))
        .join_lateral(
            JoinType::InnerJoin,
            projection.group(),
            Alias::new("stated"),
            Expr::val(true),
        )
        .inner_join(versioned_purl::Entity, Expr::cust("versioned_purl.id = hits.version_id"))
        .inner_join(version_range::Entity, Expr::cust("version_range.id = stated.range_id"))
        .inner_join(status::Entity, Expr::cust("status.id = stated.status_id"))
        .inner_join(base_purl::Entity, Expr::cust("base_purl.id = stated.base_purl_id"))
        .join_as(
            JoinType::LeftJoin,
            Alias::new("input_order_keys"),
            Alias::new("k"),
            Expr::cust("hits.route = 5 AND k.id = hits.version_id AND k.scheme = stated.scheme
                        AND (k.maven_domain = stated.maven_domain OR k.maven_domain = 1 OR stated.maven_domain = 1)"),
        )
        .join_lateral(JoinType::InnerJoin, rules, Alias::new("candidate"), Expr::val(true))
        .join_lateral(
            JoinType::InnerJoin,
            Query::select()
                .expr(Expr::cust(
                    "CASE candidate.range_low_version
                        WHEN version_range.low_version THEN stated.lower_key
                        WHEN version_range.high_version THEN stated.upper_key END AS key_low,
                     CASE candidate.range_high_version
                        WHEN version_range.low_version THEN stated.lower_key
                        WHEN version_range.high_version THEN stated.upper_key END AS key_high",
                ))
                .to_owned(),
            Alias::new("effective"),
            Expr::val(true),
        )
        .and_where(same_stream(
            Expr::cust("candidate.range_low_version"),
            Expr::cust("candidate.range_high_version"),
        ))
        .order_by(Alias::new("versioned_purl_id"), Order::Asc);
    if strict {
        query
            .join_lateral(
                JoinType::InnerJoin,
                Query::select()
                    .expr_as(evaluated, Alias::new("matches"))
                    .to_owned(),
                Alias::new("evaluation"),
                Expr::val(true),
            )
            .and_where(Expr::cust("evaluation.matches IS NOT FALSE"));
    } else {
        query.and_where(evaluated);
    }

    let mut with = WithClause::new();
    for (name, select) in [
        ("versioned_purl", version_rows),
        ("input_order_keys", keys),
        ("hits", hits),
    ] {
        with.cte(
            CommonTableExpression::new()
                .query(select)
                .table_name(Alias::new(name))
                .to_owned(),
        );
    }
    Some(query.with(with))
}
