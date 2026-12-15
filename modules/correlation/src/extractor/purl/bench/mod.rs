//! Opt-in Compose benchmark. Run with TRUSTIFY_CORRELATION_BENCH_URL set to the existing test
//! database and pass `--ignored --nocapture` for `compose_shared_range_benchmark`.
use super::*;
use sea_orm::{Database, TransactionTrait, sea_query::Values};
use std::{
    env,
    time::{Duration, Instant},
};
use trustify_common::db::DatabaseExt;

// Reuse the production encoder and insertion SQL against the benchmark search path.
#[path = "../../../../../ingestor/src/graph/purl/ordered_range.rs"]
#[allow(dead_code)]
mod projection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    Current,
    PackageFirst,
    Indexed,
    Complete,
    Normalized,
    Strict,
}

impl Mode {
    const ALL: [Self; 4] = [
        Self::Current,
        Self::Indexed,
        Self::Complete,
        Self::Normalized,
    ];
}

pub(super) async fn explain(
    mode: Mode,
    query: &str,
    values: &Values,
    tx: &DatabaseTransaction,
) -> Result<(), Error> {
    println!("Sample plan {mode:?}");
    let rows = tx
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!("EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) {query}"),
            values.clone(),
        ))
        .await?;
    for row in rows {
        let line = row.try_get::<String>("", "QUERY PLAN")?;
        println!("{}", line.chars().take(350).collect::<String>());
    }
    Ok(())
}

#[derive(Default)]
struct Parts(Vec<MatchPart>);

#[async_trait::async_trait]
impl MatchSink for Parts {
    async fn accept(&mut self, part: MatchPart) -> Result<(), Error> {
        self.0.push(part);
        Ok(())
    }
}

type EvidenceSet = BTreeSet<(usize, Arc<str>)>;

impl Parts {
    fn evidence(self) -> anyhow::Result<EvidenceSet> {
        let mut evidence = BTreeSet::new();
        for part in self.0 {
            for assertion in part.assertions {
                let value: Arc<str> = serde_json::to_string(&serde_json::json!({
                    "extractor": assertion.extractor,
                    "advisory": assertion.advisory_id,
                    "vulnerability": assertion.vulnerability_id,
                    "status": assertion.status,
                    "confidence": assertion.confidence,
                    "factors": assertion.factors,
                    "matched_value": assertion.matched_value,
                    "context_id": assertion.context_id,
                    "requires_context": assertion.requires_context,
                    "version_range_id": assertion.version_range_id,
                    "source_assertions": assertion.source_assertions,
                }))?
                .into();
                evidence.extend(
                    part.components
                        .iter()
                        .map(|&component| (component, value.clone())),
                );
            }
        }
        Ok(evidence)
    }
}

async fn run(
    mode: Mode,
    components: &[Vec<IdentifierRef>],
    tx: &DatabaseTransaction,
) -> anyhow::Result<(Duration, EvidenceSet)> {
    run_with_plan(mode, components, tx, false).await
}

async fn run_with_plan(
    mode: Mode,
    components: &[Vec<IdentifierRef>],
    tx: &DatabaseTransaction,
    explain_plan: bool,
) -> anyhow::Result<(Duration, EvidenceSet)> {
    let cursor = Cursor {
        benchmark: Some(mode),
        explain_plan,
        ..Cursor::before_rules()
    };
    let mut sink = Parts::default();
    let start = Instant::now();
    match_batched(components, BATCH, cursor, &mut sink, tx).await?;
    Ok((start.elapsed(), sink.evidence()?))
}

/// Prefer the historical Satellite workloads, with comparable resident OpenShift builds as
/// substitutes when the Compose database has been reloaded.
async fn workloads(db: &sea_orm::DatabaseConnection) -> anyhow::Result<Vec<(String, Uuid)>> {
    let rows = db
        .query_all_raw(sql(
            "SELECT DISTINCT ON (n.name) n.name, s.sbom_id
         FROM public.sbom s
         JOIN public.sbom_node n ON n.sbom_id = s.sbom_id AND n.node_id = s.node_id
         WHERE n.name IN ('satellite_6.18', 'satellite_6.19', 'openshift-4.18', 'openshift-4.21')
         ORDER BY n.name, s.sbom_id DESC",
            [],
        ))
        .await?;
    let by_name = rows
        .into_iter()
        .map(|row| {
            Ok((
                row.try_get::<String>("", "name")?,
                row.try_get::<Uuid>("", "sbom_id")?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>, sea_orm::DbErr>>()?;
    for candidates in [
        ["satellite_6.18", "satellite_6.19"],
        ["openshift-4.18", "openshift-4.21"],
    ] {
        if let Some(result) = candidates
            .into_iter()
            .map(|name| by_name.get(name).map(|id| (name.to_owned(), *id)))
            .collect::<Option<Vec<_>>>()
        {
            return Ok(result);
        }
    }
    anyhow::bail!("Compose database needs Satellite 6.18 and 6.19 or OpenShift 4.18 and 4.21");
}

async fn prepare_groups(tx: &DatabaseTransaction, ids: Vec<Uuid>) -> Result<(), sea_orm::DbErr> {
    tx.execute_raw(sql(include_str!("group.sql"), [ids.into()]))
        .await?;
    tx.execute_unprepared(include_str!("routes.sql")).await?;
    prepare_normalized_tables(tx).await?;
    Ok(())
}

async fn prepare_fixture_projection(
    tx: &DatabaseTransaction,
    ids: Vec<Uuid>,
) -> Result<(), sea_orm::DbErr> {
    tx.execute_unprepared(include_str!("setup.sql")).await?;
    tx.execute_unprepared(
        "INSERT INTO correlation_bench.purl_ordered_range SELECT * FROM public.purl_ordered_range",
    )
    .await?;
    prepare_groups(tx, ids).await
}

/// Build the normalized shared-match shape in the benchmark schema, without modifying the
/// public assertion table or installing triggers on it.
async fn prepare_normalized_tables(tx: &DatabaseTransaction) -> Result<(), sea_orm::DbErr> {
    tx.execute_unprepared("SET LOCAL search_path = correlation_bench, public")
        .await?;
    let tables = include_str!("normalized_tables.sql")
        .replace("CREATE TABLE ", "CREATE UNLOGGED TABLE IF NOT EXISTS ")
        .replace("CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ")
        .replace("CREATE VIEW ", "CREATE OR REPLACE VIEW ")
        .replace(" REFERENCES base_purl(id) ON DELETE CASCADE", "")
        .replace(" REFERENCES version_range(id) ON DELETE CASCADE", "");
    tx.execute_unprepared(&tables).await?;
    tx.execute_unprepared(include_str!("production.sql"))
        .await?;
    Ok(())
}

async fn components(
    sbom: Uuid,
    tx: &DatabaseTransaction,
) -> Result<Vec<Vec<IdentifierRef>>, Error> {
    let mut nodes: BTreeMap<String, Vec<IdentifierRef>> = BTreeMap::new();
    for entry in PurlExtractor.sbom_identifiers(sbom, None, tx).await? {
        nodes
            .entry(entry.node.node_id)
            .or_default()
            .push(entry.identifier);
    }
    Ok(nodes.into_values().collect())
}

#[rstest::rstest]
#[case::openshift_4_18("openshift-4.18")]
#[case::openshift_4_21("openshift-4.21")]
#[ignore = "requires the existing Compose database and shared version keys"]
#[actix_web::test]
async fn compose_package_first_evidence(#[case] name: &str) -> anyhow::Result<()> {
    let db = Database::connect(env::var("TRUSTIFY_CORRELATION_BENCH_URL")?).await?;
    let tx = db.begin_read().await?;
    tx.execute_unprepared("SET LOCAL statement_timeout = '240s'")
        .await?;
    let id = tx
        .query_one_raw(sql(
            "SELECT s.sbom_id FROM sbom s
             JOIN sbom_node n ON n.sbom_id = s.sbom_id AND n.node_id = s.node_id
             WHERE n.name = $1 ORDER BY s.sbom_id DESC LIMIT 1",
            [name.into()],
        ))
        .await?
        .ok_or_else(|| anyhow::anyhow!("{name} is absent"))?
        .try_get("", "sbom_id")?;
    let inputs = components(id, &tx).await?;
    assert!(!inputs.is_empty(), "{name} is absent");
    let mut baseline = EvidenceSet::new();
    let mut projected = EvidenceSet::new();
    for round in 0..3 {
        let modes = if round % 2 == 0 {
            [Mode::Current, Mode::PackageFirst]
        } else {
            [Mode::PackageFirst, Mode::Current]
        };
        for mode in modes {
            let (elapsed, evidence) = run(mode, &inputs, &tx).await?;
            println!(
                "{name} round={round} {mode:?} seconds={:.3} evidence={}",
                elapsed.as_secs_f64(),
                evidence.len()
            );
            let expected = if mode == Mode::Current {
                &mut baseline
            } else {
                &mut projected
            };
            if round == 0 {
                *expected = evidence;
            } else {
                assert!(
                    *expected == evidence,
                    "unstable {mode:?} evidence for {name}"
                );
            }
        }
    }
    let replaced = go_status_changes(
        &baseline,
        &projected,
        &inputs,
        DEFAULT,
        "not_affected",
        "generic",
    )?;
    let stated = go_status_changes(&projected, &baseline, &inputs, PLAIN, "affected", "semver")?;
    assert_eq!(replaced, stated, "{name} has unpaired evidence changes");
    println!(
        "{name} replaced_go_defaults={} suppressed_go_defaults={}",
        replaced.len(),
        baseline.difference(&projected).count() - replaced.len(),
    );
    if env::var_os("TRUSTIFY_CORRELATION_BENCH_EXPLAIN").is_some() {
        run_with_plan(Mode::PackageFirst, &inputs, &tx, true).await?;
    }
    tx.rollback().await?;
    Ok(())
}

fn go_status_changes(
    from: &EvidenceSet,
    to: &EvidenceSet,
    inputs: &[Vec<IdentifierRef>],
    extractor: &str,
    status: &str,
    scheme: &str,
) -> anyhow::Result<BTreeSet<(usize, String)>> {
    let mut changes = BTreeSet::new();
    for (component, entry) in from.difference(to) {
        let evidence: serde_json::Value = serde_json::from_str(entry)?;
        if extractor == DEFAULT && unevaluable_go_default(&inputs[*component], &evidence) {
            continue;
        }
        let matched = &evidence["matched_value"];
        let package: Purl = matched["identifier"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("changed evidence has no package: {entry}"))?
            .parse()?;
        anyhow::ensure!(
            evidence["extractor"] == extractor
                && evidence["status"] == status
                && package.ty == "golang"
                && matched["ranges"].as_array().is_some_and(|ranges| {
                    !ranges.is_empty() && ranges.iter().all(|range| range["scheme"] == scheme)
                })
                && inputs[*component].iter().any(|id| {
                    id.value.parse::<Purl>().is_ok_and(|purl| {
                        purl.package_uuid() == package.package_uuid()
                            && purl
                                .version
                                .as_deref()
                                .is_some_and(|version| version.starts_with('v'))
                    })
                }),
            "unexpected evidence change for component {component}: {entry}"
        );
        anyhow::ensure!(
            changes.insert((
                *component,
                serde_json::to_string(&[
                    &evidence["advisory"],
                    &evidence["vulnerability"],
                    &evidence["context_id"],
                    &matched["identifier"],
                    &matched["source_provider"],
                ])?
            )),
            "duplicate evidence change for component {component}: {entry}"
        );
    }
    Ok(changes)
}

#[test_context::test_context(trustify_test_context::TrustifyContext)]
#[rstest::rstest]
#[case::projected(false)]
#[case::historical(true)]
#[test_log::test(actix_web::test)]
async fn shared_range_preserves_default_and_stated_evidence(
    ctx: &trustify_test_context::TrustifyContext,
    #[case] historical: bool,
) -> anyhow::Result<()> {
    use serde_json::json;

    ctx.ingest_document("scenarios/S25_cve_package_url/cve/CVE-2026-2950.json")
        .await?;
    let sbom = ctx.ingest_json(json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "root", "bom-ref": "root"}},
        "components": [
            {"type": "library", "name": "lodash", "bom-ref": "default", "purl": "pkg:npm/lodash@4.17.21"},
            {"type": "library", "name": "lodash", "bom-ref": "affected", "purl": "pkg:npm/lodash@4.17.23"}
        ]
    })).await?;
    let id = Uuid::parse_str(&sbom.id)?;
    let tx = ctx.db.begin().await?;
    if historical {
        tx.execute_unprepared(
            "DELETE FROM public.purl_ordered_range WHERE affected_range IS NOT NULL",
        )
        .await?;
    }
    let components = components(id, &tx).await?;
    prepare_fixture_projection(&tx, vec![id]).await?;
    let (_, current) = run(Mode::Current, &components, &tx).await?;
    let (_, indexed) = run(Mode::Indexed, &components, &tx).await?;
    let (_, complete) = run(Mode::Complete, &components, &tx).await?;
    assert_eq!(current.len(), 2);
    assert_eq!(indexed.len(), usize::from(!historical));
    assert_eq!(complete, current);
    let (_, normalized) = run(Mode::Normalized, &components, &tx).await?;
    assert_eq!(normalized, current);
    tx.rollback().await?;
    Ok(())
}

#[test_context::test_context(trustify_test_context::TrustifyContext)]
#[rstest::rstest]
#[case::nested_qualifier("1.2.3.RC1-acme-2")]
#[case::ordinary_prerelease("1.2.3-rc1")]
#[test_log::test(actix_web::test)]
async fn shared_maven_range_keeps_both_advisories(
    ctx: &trustify_test_context::TrustifyContext,
    #[case] legacy_version: &str,
) -> anyhow::Result<()> {
    use serde_json::json;

    let advisory = |id| {
        json!({
            "schema_version": "1.7.3", "id": id, "modified": "2025-01-01T00:00:00Z",
            "affected": [{
                "package": {
                    "ecosystem": "Maven", "name": "org.example:shared-fixture",
                    "purl": "pkg:maven/org.example/shared-fixture"
                },
                "ranges": [{
                    "type": "ECOSYSTEM", "events": [{"introduced": "1.0.acme-1"}, {"fixed": "2.0"}]
                }]
            }]
        })
    };
    ctx.ingest_json(advisory("GHSA-shared-first")).await?;
    ctx.ingest_json(advisory("GHSA-shared-second")).await?;

    let sbom = ctx
        .ingest_json(json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "root", "bom-ref": "root"}},
            "components": [
                {"type": "library", "name": "shared-fixture", "bom-ref": "key",
                 "purl": "pkg:maven/org.example/shared-fixture@1.2.3"},
                {"type": "library", "name": "shared-fixture", "bom-ref": "legacy",
                 "purl": format!("pkg:maven/org.example/shared-fixture@{legacy_version}")}
            ]
        }))
        .await?;
    let tx = ctx.db.begin().await?;
    let sbom = Uuid::parse_str(&sbom.id)?;
    prepare_fixture_projection(&tx, vec![sbom]).await?;
    let row = tx
        .query_one_raw(sql(
            "SELECT count(*) AS intervals FROM correlation_bench.purl_shared_match_lookup WHERE route = 0",
            [],
        ))
        .await?
        .expect("interval count");
    assert_eq!(row.try_get::<i64>("", "intervals")?, 1);

    let components = components(sbom, &tx).await?;
    let (_, current) = run(Mode::Current, &components, &tx).await?;
    let (_, normalized) = run(Mode::Normalized, &components, &tx).await?;
    assert_eq!(current.len(), 4);
    assert_eq!(normalized, current);
    let (_, strict) = run(Mode::Strict, &components, &tx).await?;
    assert_eq!(strict, normalized);
    tx.rollback().await?;
    Ok(())
}

#[test_context::test_context(trustify_test_context::TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn shared_range_preserves_versionless_and_first_fixed_evidence(
    ctx: &trustify_test_context::TrustifyContext,
) -> anyhow::Result<()> {
    ctx.ingest_document("csaf/versionless/redhat.json").await?;
    ctx.ingest_document("scenarios/S5_positive_baseline_openssl_el8/vex/CVE-2023-0215.json.xz")
        .await?;
    let versionless = ctx
        .ingest_document(
            "scenarios/S16_crossscheme_purlquery_golang/sbom_golang_rpm_storage3.cdx.json",
        )
        .await?;
    let below_fix = ctx
        .ingest_document(
            "scenarios/S5_positive_baseline_openssl_el8/sbom_openssl_el8_below-fix.cdx.json",
        )
        .await?;

    let tx = ctx.db.begin().await?;
    let versionless = Uuid::parse_str(&versionless.id)?;
    let below_fix = Uuid::parse_str(&below_fix.id)?;
    prepare_fixture_projection(&tx, vec![versionless, below_fix]).await?;
    let mut inputs = components(versionless, &tx).await?;
    inputs.extend(components(below_fix, &tx).await?);
    let (_, current) = run(Mode::Current, &inputs, &tx).await?;
    let (_, normalized) = run(Mode::Normalized, &inputs, &tx).await?;
    assert_eq!(normalized, current);
    assert!(
        normalized
            .iter()
            .any(|(_, value)| value.contains(r#""extractor":"purl_any_version""#))
    );
    assert!(
        normalized
            .iter()
            .any(|(_, value)| value.contains(r#""extractor":"purl_fixed_as_first_fixed_before""#))
    );
    tx.rollback().await?;
    Ok(())
}

#[test_context::test_context(trustify_test_context::TrustifyContext)]
#[rstest::rstest]
#[case::indexed_wildcard("4.17.23", "4.17.*", true, false)]
#[case::unevaluable_suppresses_default("unknown", "5.0.0", false, false)]
#[case::go_semver("4.17.23", "4.18.0-0", true, true)]
#[test_log::test(actix_web::test)]
async fn strict_matching_preserves_wildcards_and_suppresses_unsafe_defaults(
    ctx: &trustify_test_context::TrustifyContext,
    #[case] lower: &str,
    #[case] upper: &str,
    #[case] indexed: bool,
    #[case] golang: bool,
) -> anyhow::Result<()> {
    use serde_json::json;

    let mut advisory: serde_json::Value = serde_json::from_slice(
        &trustify_test_context::document_bytes(
            "scenarios/S25_cve_package_url/cve/CVE-2026-2950.json",
        )
        .await?,
    )?;
    advisory["containers"]["cna"]["affected"][0]["versions"][0]["version"] = json!(lower);
    advisory["containers"]["cna"]["affected"][0]["versions"][0]["lessThan"] = json!(upper);
    let (package, prefix) = if golang {
        ("pkg:golang/example.org/lodash", "v")
    } else {
        ("pkg:npm/lodash", "")
    };
    advisory["containers"]["cna"]["affected"][0]["packageURL"] = json!(package);
    ctx.ingest_json(advisory).await?;
    let sbom = ctx.ingest_json(json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "root", "bom-ref": "root"}},
        "components": [
            {"type": "library", "name": "lodash", "bom-ref": "in", "purl": format!("{package}@{prefix}4.17.99")},
            {"type": "library", "name": "lodash", "bom-ref": "out", "purl": format!("{package}@{prefix}4.18.0-rc.1")}
        ]
    })).await?;

    let tx = ctx.db.begin().await?;
    let sbom = Uuid::parse_str(&sbom.id)?;
    prepare_fixture_projection(&tx, vec![sbom]).await?;
    let inputs = components(sbom, &tx).await?;
    let (_, strict) = run(Mode::Strict, &inputs, &tx).await?;
    if indexed {
        assert_eq!(strict.len(), 2);
        assert!(
            strict
                .iter()
                .any(|(node, evidence)| *node == 0 && evidence.contains(r#""status":"affected""#))
        );
        assert!(
            strict
                .iter()
                .any(|(node, evidence)| *node == 1
                    && evidence.contains(r#""status":"not_affected""#))
        );
    } else {
        assert!(
            strict.is_empty(),
            "unevaluable matching must not imply a default not_affected"
        );
    }
    let ranges = tx.query_one_raw(sql(
        "SELECT count(*) AS ranges FROM purl_ordered_range p
         JOIN purl_status s ON s.id = p.purl_status_id JOIN version_range r ON r.id = s.version_range_id
         WHERE r.low_version = $1 AND r.high_version = $2 AND p.affected_range IS NOT NULL",
        [lower.into(), upper.into()],
    )).await?.expect("wildcard ranges");
    assert_eq!(ranges.try_get::<i64>("", "ranges")? > 0, indexed);
    if golang {
        tx.execute_unprepared(
            "DELETE FROM public.purl_ordered_range; SET LOCAL search_path = public",
        )
        .await?;
        let (_, package_first) = run(Mode::PackageFirst, &inputs, &tx).await?;
        assert_eq!(package_first, strict);
    }
    tx.rollback().await?;
    Ok(())
}

async fn prepare_compose_projection(
    db: &sea_orm::DatabaseConnection,
    sboms: &[(String, Uuid)],
    refresh: bool,
) -> anyhow::Result<()> {
    let ids = sboms.iter().map(|(_, id)| *id).collect::<Vec<_>>();
    let setup_start = Instant::now();
    let setup = db.begin().await?;
    setup
        .execute_unprepared("SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '300s'")
        .await?;
    setup.execute_unprepared(include_str!("setup.sql")).await?;
    setup
        .execute_unprepared("SET LOCAL search_path = correlation_bench, public")
        .await?;
    let missing = setup
        .query_all_raw(sql(
            "SELECT s.id FROM public.purl_status s
         WHERE s.base_purl_id IN (
             SELECT v.base_purl_id FROM public.sbom_node_purl_ref n
             JOIN public.qualified_purl q ON q.id = n.qualified_purl_id
             JOIN public.versioned_purl v ON v.id = q.versioned_purl_id
             WHERE n.sbom_id = ANY($1::uuid[])
         ) AND ($2 OR NOT EXISTS (
             SELECT 1 FROM correlation_bench.purl_ordered_range p WHERE p.purl_status_id = s.id
         )) ORDER BY s.id",
            [ids.clone().into(), refresh.into()],
        ))
        .await?
        .into_iter()
        .map(|row| row.try_get::<Uuid>("", "id"))
        .collect::<Result<Vec<_>, _>>()?;
    println!("Preparing {} assertion projections", missing.len());
    for batch in missing.chunks(1024) {
        projection::insert_ordered_keys(batch, &setup).await?;
    }
    setup
        .execute_unprepared("ANALYZE correlation_bench.purl_ordered_range")
        .await?;
    prepare_groups(&setup, ids).await?;
    setup.commit().await?;
    println!(
        "Projection setup {:.3}s",
        setup_start.elapsed().as_secs_f64()
    );

    Ok(())
}

#[actix_web::test]
#[ignore = "requires the existing Compose database and benchmark projection"]
async fn compose_shared_range_benchmark() -> anyhow::Result<()> {
    let db = Database::connect(env::var("TRUSTIFY_CORRELATION_BENCH_URL")?).await?;
    let sboms = workloads(&db).await?;
    prepare_compose_projection(&db, &sboms, false).await?;

    let tx = db.begin_read().await?;
    tx.execute_unprepared(
        "SET LOCAL search_path = correlation_bench, public;
         SET LOCAL statement_timeout = '240s'",
    )
    .await?;
    let row = tx.query_one_raw(sql(
        "SELECT (SELECT sum(cardinality(status_ids)) FROM correlation_bench.shared_match_group)::bigint AS assertions,
                (SELECT count(*) FROM correlation_bench.shared_match_group) AS groups,
                (SELECT count(*) FROM correlation_bench.shared_match_interval) AS intervals,
                (SELECT count(*) FROM correlation_bench.shared_match_boundary) AS boundaries",
        [],
    )).await?.expect("row counts");
    println!(
        "Projection assertions={} groups={} intervals={} boundaries={}",
        row.try_get::<i64>("", "assertions")?,
        row.try_get::<i64>("", "groups")?,
        row.try_get::<i64>("", "intervals")?,
        row.try_get::<i64>("", "boundaries")?,
    );

    let mut parity = true;
    for (label, id) in sboms {
        let components = components(id, &tx).await?;
        assert!(!components.is_empty(), "{label} is absent");
        println!("{label} components={}", components.len());
        let mut expected: [Option<EvidenceSet>; Mode::ALL.len()] = Default::default();
        let mut samples: [Vec<Duration>; Mode::ALL.len()] = Default::default();
        for round in 0..=3 {
            for index in (0..Mode::ALL.len()).map(|index| (index + round) % Mode::ALL.len()) {
                let mode = Mode::ALL[index];
                let (elapsed, hits) = run_with_plan(mode, &components, &tx, round == 0).await?;
                println!(
                    "{label} round={round} {mode:?} seconds={:.3} evidence={}",
                    elapsed.as_secs_f64(),
                    hits.len()
                );
                if let Some(prior) = &expected[index] {
                    assert!(prior == &hits, "unstable {mode:?} results for {label}");
                } else {
                    expected[index] = Some(hits);
                }
                if round > 0 {
                    samples[index].push(elapsed);
                }
            }
            if round == 0 {
                let baseline = expected[0].as_ref().expect("baseline");
                for index in 1..Mode::ALL.len() {
                    let actual = expected[index].as_ref().expect("benchmark results");
                    let missing = baseline.difference(actual).count();
                    let additional = actual.difference(baseline).count();
                    println!(
                        "{label} {:?} missing={missing} additional={additional}",
                        Mode::ALL[index]
                    );
                    if index >= 2 && (missing != 0 || additional != 0) {
                        println!(
                            "Complete-route example missing={:?} additional={:?}",
                            baseline.difference(actual).next(),
                            actual.difference(baseline).next(),
                        );
                        parity = false;
                    }
                }
            }
        }
        let medians = samples.map(|mut durations| {
            durations.sort_unstable();
            durations[1].as_secs_f64()
        });
        println!(
            "{label} medians current={:.3}s indexed={:.3}s complete={:.3}s normalized={:.3}s normalized_speedup={:.2}%",
            medians[0],
            medians[1],
            medians[2],
            medians[3],
            (1.0 - medians[3] / medians[0]) * 100.0,
        );
    }
    tx.rollback().await?;
    assert!(parity, "complete route differs from the current matcher");
    Ok(())
}

// A Go package can identify a checkout by its full commit hash. The hash has an
// equality key, but it does not place the checkout on either side of a SemVer bound.
fn unevaluable_go_default(component: &[IdentifierRef], evidence: &serde_json::Value) -> bool {
    use trustify_entity::version_key::{VersionKey, encode};

    if evidence["status"] != "not_affected" || evidence["extractor"] != DEFAULT {
        return false;
    }
    let Some(package) = evidence["matched_value"]["identifier"]
        .as_str()
        .and_then(|value| value.parse::<Purl>().ok())
    else {
        return false;
    };
    package.ty == "golang"
        && component.iter().any(|id| {
            let Ok(purl) = id.value.parse::<Purl>() else {
                return false;
            };
            purl.package_uuid() == package.package_uuid()
                && matches!(
                    encode(
                        VersionScheme::Git,
                        purl.version.as_deref().unwrap_or_default()
                    ),
                    Ok(VersionKey::EqualityOnly(_)),
                )
        })
}

/// Reuse the scope populated by the shared-range benchmark and compare full evidence with the
/// SQL comparator removed. Report evidence differences before checking parity.
#[actix_web::test]
#[ignore = "requires a populated Compose benchmark projection"]
async fn compose_shared_range_without_version_matches() -> anyhow::Result<()> {
    let db = Database::connect(env::var("TRUSTIFY_CORRELATION_BENCH_URL")?).await?;
    let sboms = workloads(&db).await?;
    if env::var("TRUSTIFY_CORRELATION_BENCH_REFRESH_KEYS").as_deref() == Ok("1") {
        prepare_compose_projection(&db, &sboms, true).await?;
    }
    let tx = db.begin_read().await?;
    tx.execute_unprepared(
        "SET LOCAL search_path = correlation_bench, public;
         SET LOCAL statement_timeout = '240s'",
    )
    .await?;
    let mut parity = true;
    for (name, id) in sboms {
        let row = tx
            .query_one_raw(sql(
                "SELECT count(*) AS missing FROM public.purl_status s
             WHERE s.base_purl_id IN (
                 SELECT v.base_purl_id FROM public.sbom_node_purl_ref n
                 JOIN public.qualified_purl q ON q.id=n.qualified_purl_id
                 JOIN public.versioned_purl v ON v.id=q.versioned_purl_id
                 WHERE n.sbom_id=$1
             ) AND NOT EXISTS (
                 SELECT 1 FROM correlation_bench.purl_shared_match_members m
                 WHERE m.purl_status_id=s.id AND m.group_id IS NOT NULL
             )",
                [id.into()],
            ))
            .await?
            .expect("projection coverage");
        assert_eq!(
            row.try_get::<i64>("", "missing")?,
            0,
            "populate {name} via compose_shared_range_benchmark first"
        );
        let inputs = components(id, &tx).await?;
        assert!(!inputs.is_empty());
        let (current, baseline) = run(Mode::Normalized, &inputs, &tx).await?;
        let (strict_time, strict) = run(Mode::Strict, &inputs, &tx).await?;
        println!(
            "{name}: complete={:.3}s strict={:.3}s complete_evidence={} strict_evidence={} missing={} additional={}",
            current.as_secs_f64(),
            strict_time.as_secs_f64(),
            baseline.len(),
            strict.len(),
            baseline.difference(&strict).count(),
            strict.difference(&baseline).count()
        );
        let mut unexplained = strict.difference(&baseline).count();
        let mut unevaluable_defaults = 0;
        for (component, entry) in baseline.difference(&strict) {
            let evidence = serde_json::from_str(entry)?;
            if unevaluable_go_default(&inputs[*component], &evidence) {
                unevaluable_defaults += 1;
            } else {
                unexplained += 1;
            }
        }
        println!(
            "{name}: unevaluable_go_defaults={unevaluable_defaults} unexplained={unexplained}"
        );
        parity &= unexplained == 0;
        for (change, differences) in [
            ("missing", baseline.difference(&strict)),
            ("additional", strict.difference(&baseline)),
        ] {
            let mut buckets = BTreeMap::new();
            for (_, entry) in differences {
                let value: serde_json::Value = serde_json::from_str(entry)?;
                let matched = &value["matched_value"];
                let package_type = matched["identifier"]
                    .as_str()
                    .and_then(|id| id.strip_prefix("pkg:"))
                    .and_then(|id| id.split('/').next())
                    .unwrap_or_default();
                let schemes: BTreeSet<_> = matched["ranges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|range| range["scheme"].as_str())
                    .collect();
                let bucket = (
                    package_type,
                    schemes,
                    value["status"].as_str().unwrap_or_default(),
                    value["extractor"].as_str().unwrap_or_default(),
                );
                *buckets.entry(format!("{bucket:?}")).or_insert(0) += 1;
            }
            println!("{name} {change}: {buckets:?}");
        }
    }
    tx.rollback().await?;
    anyhow::ensure!(
        parity,
        "removing version_matches caused unexplained evidence differences"
    );
    Ok(())
}
