//! TC-7959: offline acceptance sweep of the Lightwell fixture scenarios.
//!
//! Each case reads one scenario directory of an external fixture checkout (guacsec/trustify
//! PR #3030 at a pinned revision) in place. It ingests the upstream records and SBOMs and reads
//! every view (the baseline snapshot), then ingests the Lightwell records into the same database
//! and reads them again (the full snapshot). The full snapshot is compared with the scenario's
//! `expected-remediation-detailed.json` by [`compare`], which classifies every difference; a case
//! fails on any in-scope difference, and on any expected component missing from its SBOMs (so a
//! scenario cannot silently drop an artifact such as the Debezium JAR or POM). The cases are
//! ignored by default and run only on request:
//!
//! ```sh
//! LIGHTWELL_SWEEP_FIXTURES=<checkout>/etc/test-data/scenarios \
//! LIGHTWELL_SWEEP_REV=<pinned sha> \
//! cargo test -p trustify-module-fundamental --lib lightwell_sweep -- --ignored --test-threads=4
//! ```
//!
//! Each case writes `<scenario>.json` (both snapshots and every classified difference) to
//! `LIGHTWELL_SWEEP_OUT` (default: `lightwell-sweep` in the system temporary directory), and
//! prints its differences by class.

mod compare;

use crate::{endpoints::Config, test::caller_with};
use actix_web::test::TestRequest;
use anyhow::{Context, anyhow};
use compare::{Class, Inputs};
use regex::Regex;
use rstest::rstest;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::{Path, PathBuf},
};
use test_context::test_context;
use trustify_common::db::pagination_cache::PaginationCache;
use trustify_test_context::{TrustifyContext, call::CallService};

/// The fixture root, from `LIGHTWELL_SWEEP_FIXTURES`.
fn fixtures() -> anyhow::Result<PathBuf> {
    std::env::var_os("LIGHTWELL_SWEEP_FIXTURES")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("set LIGHTWELL_SWEEP_FIXTURES to the scenarios directory"))
}

/// The sorted file names in `dir` accepted by `keep`.
fn files(dir: &Path, keep: impl Fn(&str) -> bool) -> anyhow::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        if let Ok(name) = entry?.file_name().into_string()
            && keep(&name)
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Ingest one fixture file in place.
async fn ingest(ctx: &TrustifyContext, path: &Path) -> anyhow::Result<String> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(ctx.ingest_read(file).await?.id.to_string())
}

/// `POST /api/v3/purl/recommend` for the given PURLs.
async fn recommend(app: &impl CallService, purls: &[String]) -> Value {
    app.call_and_read_body_json(
        TestRequest::post()
            .uri("/api/v3/purl/recommend")
            .set_json(json!({"purls": purls}))
            .to_request(),
    )
    .await
}

/// A JSON `GET`.
async fn get(app: &impl CallService, uri: &str) -> Value {
    app.call_and_read_body_json(TestRequest::get().uri(uri).to_request())
        .await
}

/// The qualifiers of a PURL query (`a=1&b=2`), percent-decoded and order-independent.
fn qualifiers(query: &str) -> BTreeSet<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let decode = |text: &str| {
                urlencoding::decode(text)
                    .map(|text| text.into_owned())
                    .unwrap_or_else(|_| text.to_string())
            };
            (decode(key), decode(value))
        })
        .collect()
}

/// The expected component key matching an SBOM package: same package (PURL without version),
/// same version (percent-decoded, as in PEP 440 local versions) and, when the expected component
/// states them, the same qualifiers, so a JAR and a POM of one version are told apart.
fn expected_key<'a>(components: &'a Map<String, Value>, package: &Value) -> Option<&'a String> {
    let version = package["version"].as_str()?;
    components.iter().find_map(|(key, component)| {
        let base = component["package"].as_str()?;
        if component["version"].as_str() != Some(version) {
            return None;
        }
        let wanted = component["qualifiers"].as_str().map(qualifiers);
        let matches = package["purl"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|purl| {
                let Some(purl) = purl["purl"].as_str() else {
                    return false;
                };
                let (name, query) = purl.split_once('?').unwrap_or((purl, ""));
                urlencoding::decode(name).is_ok_and(|name| name == format!("{base}@{version}"))
                    && wanted
                        .as_ref()
                        .is_none_or(|wanted| *wanted == qualifiers(query))
            });
        matches.then_some(key)
    })
}

/// Reads every view of a scenario: the SBOM list, each SBOM's advisories and packages, the
/// details of each expected component (keyed `package@version`), the Recommendation endpoint
/// with and without build patterns, each expected CVE and the Vulnerability list. Returns the
/// snapshot and the expected components missing from the SBOMs.
async fn snapshot(
    app: &impl CallService,
    app_rhlw: &impl CallService,
    expected: &Value,
    ids: &Map<String, Value>,
) -> (Value, Vec<String>) {
    let list = get(app, "/api/v3/sbom?advisories=true&limit=1000").await;
    let mut sboms = Map::new();
    let mut details = Map::new();
    let mut purls = BTreeSet::new();
    let mut missing = Vec::new();
    for (file, id) in ids {
        let id = id.as_str().unwrap_or_default();
        let wanted = expected["sboms"][file]["components"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        let list_item = list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|item| item["id"] == format!("urn:uuid:{id}"))
            .cloned()
            .unwrap_or(Value::Null);
        let advisory = get(app, &format!("/api/v3/sbom/urn:uuid:{id}/advisory")).await;
        let packages = get(
            app,
            &format!("/api/v3/sbom/urn:uuid:{id}/packages?limit=10000"),
        )
        .await;
        let mut found = BTreeSet::new();
        for package in packages["items"].as_array().into_iter().flatten() {
            let Some(key) = expected_key(&wanted, package) else {
                continue;
            };
            found.insert(key.clone());
            let component = &wanted[key];
            let name = format!(
                "{}@{}",
                component["package"].as_str().unwrap_or_default(),
                component["version"].as_str().unwrap_or_default()
            );
            for purl in package["purl"].as_array().into_iter().flatten() {
                purls.insert(purl["purl"].as_str().unwrap_or_default().to_string());
                if !details.contains_key(&name) {
                    let uuid = purl["uuid"].as_str().unwrap_or_default();
                    details.insert(
                        name.clone(),
                        get(app, &format!("/api/v3/purl/{uuid}")).await,
                    );
                }
            }
        }
        missing.extend(
            wanted
                .keys()
                .filter(|key| !found.contains(*key))
                .map(|key| format!("{file}: {key}")),
        );
        sboms.insert(
            file.clone(),
            json!({"id": id, "list_item": list_item, "advisory": advisory, "packages": packages}),
        );
    }
    let purl_list = purls.into_iter().collect::<Vec<_>>();
    let mut vulnerabilities = Map::new();
    for cve in expected["vulnerabilities"]
        .as_object()
        .into_iter()
        .flat_map(|vulnerabilities| vulnerabilities.keys())
    {
        let response = app
            .call_service(
                TestRequest::get()
                    .uri(&format!("/api/v3/vulnerability/{cve}"))
                    .to_request(),
            )
            .await;
        let status = response.status().as_u16();
        let body = if status == 200 {
            serde_json::from_slice(&actix_web::test::read_body(response).await)
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        vulnerabilities.insert(cve.clone(), json!({"status": status, "body": body}));
    }
    let snapshot = json!({
        "sbom_ids": ids,
        "sboms": sboms,
        "purls": details,
        "recommend_default": recommend(app, &purl_list).await,
        "recommend_rhlw": recommend(app_rhlw, &purl_list).await,
        "vulnerabilities": vulnerabilities,
        "vulnerability_list": get(app, "/api/v3/vulnerability?limit=1000&total=true").await,
    });
    (snapshot, missing)
}

/// The fixed versions of a scenario's active (not withdrawn) Lightwell records, per package.
fn line_fixes(dir: &Path, records: &[String]) -> anyhow::Result<Vec<compare::LineFix>> {
    let mut result = Vec::new();
    for file in records {
        let record: Value = serde_json::from_slice(&std::fs::read(dir.join(file))?)?;
        if !record["withdrawn"].is_null() {
            continue;
        }
        let cves = record["upstream"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|id| id.starts_with("CVE-"))
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        for affected in record["affected"].as_array().into_iter().flatten() {
            let Some(package) = affected["package"]["purl"].as_str() else {
                continue;
            };
            for event in affected["ranges"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|range| range["events"].as_array().into_iter().flatten())
            {
                if let Some(fixed) = event["fixed"].as_str() {
                    result.push(compare::LineFix {
                        package: package.to_string(),
                        fixed: fixed.to_string(),
                        cves: cves.clone(),
                    });
                }
            }
        }
    }
    Ok(result)
}

/// The Lightwell records of a scenario whose document sets `withdrawn`.
fn withdrawn_records(dir: &Path, records: &[String]) -> anyhow::Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    for file in records {
        let record: Value = serde_json::from_slice(&std::fs::read(dir.join(file))?)?;
        if !record["withdrawn"].is_null()
            && let Some(id) = record["id"].as_str()
        {
            result.insert(id.to_string());
        }
    }
    Ok(result)
}

/// Runs one scenario against its expected file: baseline and full snapshots, then the classified
/// comparison. Fails on missing components and on in-scope differences.
#[test_context(TrustifyContext)]
#[rstest]
#[case("lightwell_build_collision_jackson_core")]
#[case("lightwell_bundled_upstream_spring-expression")]
#[case("lightwell_crossbranch_awscli")]
#[case("lightwell_crossbranch_per_cve_logback")]
#[case("lightwell_flavor_qualifier_guava")]
#[case("lightwell_jackson_databind")]
#[case("lightwell_padded_base_commons-net")]
#[case("lightwell_pep440_local_version_pypdf2")]
#[case("lightwell_rh_csaf_agree_debezium_3_6")]
#[case("lightwell_suffix_final_netty-all")]
#[case("lightwell_superseded_rebuild_assertj")]
#[case("lightwell_triple_build_httpclient5")]
#[case("lightwell_withdrawn_logback")]
#[case("lightwell_withdrawn_no_replacement_zookeeper")]
#[case("lightwell_woodstox")]
#[ignore = "offline sweep: needs LIGHTWELL_SWEEP_FIXTURES"]
#[test_log::test(actix_web::test)]
async fn sweep(ctx: &TrustifyContext, #[case] scenario: &str) -> anyhow::Result<()> {
    // Given one scenario of the pinned fixture checkout, its upstream records and SBOMs
    let dir = fixtures()?.join(scenario);
    let expected: Value = serde_json::from_slice(
        &std::fs::read(dir.join("expected-remediation-detailed.json"))
            .with_context(|| format!("reading the expected file of {scenario}"))?,
    )?;
    let advisories_dir = dir.join("advisories");
    let advisories = files(&advisories_dir, |name| name.ends_with(".json"))?;
    let (records, upstream): (Vec<_>, Vec<_>) = advisories
        .into_iter()
        .partition(|name| name.starts_with("RHLW-"));
    for file in &upstream {
        ingest(ctx, &advisories_dir.join(file)).await?;
    }
    let sbom_files = files(&dir, |name| {
        name.ends_with(".cdx.json") || name.ends_with(".spdx.json")
    })?;
    let mut ids = Map::new();
    for file in &sbom_files {
        ids.insert(file.clone(), json!(ingest(ctx, &dir.join(file)).await?));
    }
    let app = caller_with(ctx, Config::default(), PaginationCache::for_test()).await?;
    let app_rhlw = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![
                Regex::new(r"^(.+)\.rhlw-[0-9]+$")?,
                Regex::new(r"^(.+)\+rhlw\.[0-9]+$")?,
            ],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let (baseline, _) = snapshot(&app, &app_rhlw, &expected, &ids).await;

    // When the Lightwell records are added and every view is read again
    for file in &records {
        ingest(ctx, &advisories_dir.join(file)).await?;
    }
    let (full, missing) = snapshot(&app, &app_rhlw, &expected, &ids).await;
    let withdrawn = withdrawn_records(&advisories_dir, &records)?;
    let line_fixes = line_fixes(&advisories_dir, &records)?;
    let differences = compare::compare(&Inputs {
        scenario,
        expected: &expected,
        full: &full,
        baseline: &baseline,
        withdrawn: &withdrawn,
        line_fixes: &line_fixes,
    });

    // Then the snapshots and the classified differences are written
    let mut by_class = BTreeMap::<Class, usize>::new();
    for difference in &differences {
        *by_class.entry(difference.class).or_default() += 1;
    }
    let out_dir = std::env::var_os("LIGHTWELL_SWEEP_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("lightwell-sweep"));
    std::fs::create_dir_all(&out_dir)?;
    std::fs::write(
        out_dir.join(format!("{scenario}.json")),
        serde_json::to_vec_pretty(&json!({
            "scenario": scenario,
            "fixture_revision": std::env::var("LIGHTWELL_SWEEP_REV").ok(),
            "missing_components": missing,
            "summary": by_class,
            "differences": differences,
            "baseline": baseline,
            "full": full,
        }))?,
    )?;
    log::info!("{scenario}: {by_class:?}");

    // And every expected component was found, with no in-scope difference
    anyhow::ensure!(
        missing.is_empty(),
        "{scenario}: expected components not found: {missing:?}"
    );
    let in_scope = differences
        .iter()
        .filter(|difference| difference.class == Class::InScope)
        .map(|d| {
            format!(
                "{} purl={} sbom={} cve={}: expected {} actual {} ({})",
                d.field,
                d.purl.as_deref().unwrap_or("-"),
                d.sbom.as_deref().unwrap_or("-"),
                d.cve.as_deref().unwrap_or("-"),
                d.expected,
                d.actual,
                d.reason
            )
        })
        .collect::<Vec<_>>();
    anyhow::ensure!(
        in_scope.is_empty(),
        "{scenario}: {} in-scope differences:\n{}",
        in_scope.len(),
        in_scope.join("\n")
    );
    Ok(())
}
