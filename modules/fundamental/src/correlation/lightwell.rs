//! TC-7959: Lightwell remediation is resolved per installed component and CVE.
//!
//! Inputs under `etc/test-data/scenarios/lightwell_*` are copied unchanged from
//! guacsec/trustify PR #2894 at `b01c0dcf` (ZooKeeper: PR #3030 at `d51ff2cb`), except for the
//! files their `SOURCES.md` lists as release-local. Expected values come from TC-7959, not from
//! that snapshot's expected files.

use actix_web::test::TestRequest;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use test_context::test_context;
use trustify_test_context::{TrustifyContext, call::CallService};

use crate::{
    endpoints::Config,
    sbom::model::details::SbomAdvisory,
    test::{caller, caller_with},
};
use regex::Regex;
use trustify_common::db::pagination_cache::PaginationCache;

const JACKSON: &str = "scenarios/lightwell_build_collision_jackson_core";
const HTTPCLIENT5: &str = "scenarios/lightwell_triple_build_httpclient5";

/// The four Jackson CVEs whose earliest Lightwell fix is `2.17.3.rhlw-00005`.
const JACKSON_FOUR: [&str; 4] = [
    "CVE-2026-18401",
    "CVE-2026-68494",
    "CVE-2026-89407",
    "CVE-2026-89425",
];
/// The Jackson CVE whose only Lightwell fix is `2.17.3.rhlw-00006`.
const JACKSON_FIFTH: &str = "CVE-2026-68498";

/// Affected findings of one SBOM: CVE → package versions, and CVE → Lightwell fixes offered.
#[derive(Debug, Default, PartialEq, Eq)]
struct Findings {
    packages: BTreeMap<String, BTreeSet<String>>,
    lightwell_fixes: BTreeMap<String, BTreeSet<String>>,
}

impl Findings {
    /// Collect the affected statuses of `GET /sbom/{id}/advisory`, checking no record key leaks.
    fn from_advisories(advisories: &[SbomAdvisory]) -> Self {
        let mut findings = Self::default();
        for status in advisories.iter().flat_map(|advisory| &advisory.status) {
            let id = status.identifier();
            assert!(
                !id.starts_with("RHLW-"),
                "a Lightwell record must not be reported as a vulnerability: {id}"
            );
            if status.status != "affected" {
                continue;
            }
            findings.packages.entry(id.to_string()).or_default().extend(
                status
                    .packages
                    .iter()
                    .filter_map(|package| package.version.clone()),
            );
            findings
                .lightwell_fixes
                .entry(id.to_string())
                .or_default()
                .extend(
                    status
                        .fixed_versions
                        .iter()
                        .filter(|version| version.contains("rhlw"))
                        .cloned(),
                );
        }
        findings
    }

    /// The affected CVE identifiers.
    fn cves(&self) -> BTreeSet<&str> {
        self.packages.keys().map(String::as_str).collect()
    }

    /// The Lightwell fixes offered for a CVE (empty when none).
    fn fixes(&self, cve: &str) -> BTreeSet<&str> {
        self.lightwell_fixes
            .get(cve)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect()
    }

    /// The affected package versions for a CVE (empty when none).
    fn packages(&self, cve: &str) -> BTreeSet<&str> {
        self.packages
            .get(cve)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect()
    }
}

/// Ingest documents relative to a scenario directory.
async fn ingest(ctx: &TrustifyContext, scenario: &str, files: &[&str]) -> anyhow::Result<()> {
    for file in files {
        ctx.ingest_document(format!("{scenario}/{file}")).await?;
    }
    Ok(())
}

/// Ingest one SBOM and return its ID.
async fn ingest_sbom(ctx: &TrustifyContext, scenario: &str, file: &str) -> anyhow::Result<String> {
    Ok(ctx
        .ingest_document(format!("{scenario}/{file}"))
        .await?
        .id
        .to_string())
}

/// The affected findings of an SBOM, from `GET /api/v3/sbom/{id}/advisory`.
async fn sbom_findings(app: &impl CallService, sbom_id: &str) -> Findings {
    let advisories: Vec<SbomAdvisory> = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                .to_request(),
        )
        .await;
    Findings::from_advisories(&advisories)
}

/// The non-zero severity buckets the SBOM list reports for an SBOM.
async fn sbom_list_buckets(app: &impl CallService, sbom_id: &str) -> BTreeMap<String, u64> {
    let list: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri("/api/v3/sbom?advisories=true&limit=100")
                .to_request(),
        )
        .await;
    let item = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item["id"] == format!("urn:uuid:{sbom_id}"))
        .unwrap_or_else(|| panic!("SBOM {sbom_id} missing from the list: {list:#}"));
    item["advisories"]
        .as_object()
        .unwrap_or_else(|| panic!("SBOM {sbom_id} has no advisory summary: {item:#}"))
        .iter()
        .map(|(severity, count)| (severity.clone(), count.as_u64().unwrap_or_default()))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// The total number of vulnerabilities the SBOM list reports for an SBOM, over all severities.
async fn sbom_list_count(app: &impl CallService, sbom_id: &str) -> u64 {
    sbom_list_buckets(app, sbom_id).await.values().sum()
}

/// Severity buckets, for comparisons.
fn buckets<'a>(items: impl IntoIterator<Item = (&'a str, u64)>) -> BTreeMap<String, u64> {
    items
        .into_iter()
        .map(|(severity, count)| (severity.to_string(), count))
        .collect()
}

/// Every score the SBOM view attaches to an affected CVE, as (CVE, advisory, type, score,
/// severity), and the CVE's `base_score`, from `GET /api/v3/sbom/{id}/advisory`.
async fn sbom_scores(app: &impl CallService, sbom_id: &str) -> BTreeSet<String> {
    let advisories: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                .to_request(),
        )
        .await;
    let mut result = BTreeSet::new();
    for advisory in advisories.as_array().into_iter().flatten() {
        for status in advisory["status"].as_array().into_iter().flatten() {
            if status["status"] != "affected" {
                continue;
            }
            let (id, cve) = (&advisory["identifier"], &status["identifier"]);
            result.insert(format!("{cve} base {}", status["base_score"]));
            for score in status["scores"].as_array().into_iter().flatten() {
                result.insert(format!(
                    "{cve} {id} {} {} {}",
                    score["type"], score["value"], score["severity"]
                ));
            }
        }
    }
    result
}

/// A set of string slices, for comparisons.
fn set<'a>(items: impl IntoIterator<Item = &'a str>) -> BTreeSet<&'a str> {
    items.into_iter().collect()
}

/// The `base_score` of `GET /api/v3/vulnerability/{id}`.
async fn vulnerability_base_score(app: &impl CallService, id: &str) -> Value {
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/vulnerability/{id}"))
                .to_request(),
        )
        .await;
    details["base_score"].clone()
}

/// The vendored upstream Jackson documents (CVE records and GHSAs).
const JACKSON_UPSTREAM: [&str; 9] = [
    "advisories/CVE-2026-18401.cve.json",
    "advisories/CVE-2026-68494.cve.json",
    "advisories/CVE-2026-68498.cve.json",
    "advisories/CVE-2026-89407.cve.json",
    "advisories/CVE-2026-89425.cve.json",
    "advisories/GHSA-72hv-8253-57qq.json",
    "advisories/GHSA-7hhh-6rmp-j9qf.json",
    "advisories/GHSA-p6pp-m3f8-5c89.json",
    "advisories/GHSA-r7wm-3cxj-wff9.json",
];

/// Upstream provenance of one component's affected findings: CVE → upstream advisory →
/// (native scores, base score, description) of that advisory's status.
type UpstreamProvenance = BTreeMap<String, BTreeMap<String, (Vec<Value>, Value, Value)>>;

/// The upstream (non-Lightwell) affected statuses of `component` for `cves`.
async fn upstream_provenance(
    app: &impl CallService,
    sbom_id: &str,
    query: &str,
    component: &str,
    cves: &BTreeSet<&str>,
) -> UpstreamProvenance {
    let mut result = UpstreamProvenance::new();
    for cve in cves {
        for status in component_statuses(app, sbom_id, query, component, cve).await {
            if status.advisory.starts_with("RHLW-") || status.status != "affected" {
                continue;
            }
            result.entry(cve.to_string()).or_default().insert(
                status.advisory,
                (status.scores, status.base_score, status.description),
            );
        }
    }
    result
}

/// Verifies that the vendored Jackson CVE records, whose Maven `collectionURL` has no trailing
/// slash, are upstream providers of their findings on jackson-core 2.17.3 next to the GHSAs:
/// all five findings come from the vendored upstream documents alone, CVE-2026-68498 from its CVE
/// record only. The `repo1.maven.org` records (CVE-2026-89407/89425) are not a Maven Central
/// `collectionURL` and leave those findings to their GHSAs. Adding the Lightwell records to the
/// same inputs changes no upstream provider, native score, base score or description, in the
/// active and the resolved response, and leaves the severity buckets unchanged.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_cve_records_are_upstream_providers(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given only the vendored upstream documents
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    let app = caller(ctx).await?;
    let base = ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?;
    let five = set(JACKSON_FOUR.into_iter().chain([JACKSON_FIFTH]));
    let component = "jackson-core-2.17.3";

    // When reading the base build's findings upstream-only
    let upstream = upstream_provenance(&app, &base, "", component, &five).await;

    // Then all five findings are established, each by the expected upstream providers
    let providers = upstream
        .iter()
        .map(|(cve, by_advisory)| {
            let advisories = by_advisory.keys().map(String::as_str).collect::<Vec<_>>();
            (cve.as_str(), advisories)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        providers,
        BTreeMap::from([
            (
                "CVE-2026-18401",
                vec!["CVE-2026-18401", "GHSA-72hv-8253-57qq"]
            ),
            (
                "CVE-2026-68494",
                vec!["CVE-2026-68494", "GHSA-r7wm-3cxj-wff9"]
            ),
            ("CVE-2026-68498", vec!["CVE-2026-68498"]),
            ("CVE-2026-89407", vec!["GHSA-p6pp-m3f8-5c89"]),
            ("CVE-2026-89425", vec!["GHSA-7hhh-6rmp-j9qf"]),
        ])
    );
    assert_eq!(sbom_findings(&app, &base).await.cves(), five);
    let buckets = sbom_list_buckets(&app, &base).await;
    assert_eq!(
        buckets,
        BTreeMap::from([("high".into(), 4), ("medium".into(), 1)])
    );

    // When the Lightwell records are added to the same inputs
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;

    // Then the upstream provenance is unchanged in both responses
    for query in ["", RESOLVED] {
        assert_eq!(
            upstream_provenance(&app, &base, query, component, &five).await,
            upstream,
            "{query}"
        );
    }
    // And so are the base build's severity buckets
    assert_eq!(sbom_list_buckets(&app, &base).await, buckets);
    Ok(())
}

const SPRING_EXPRESSION: &str = "scenarios/lightwell_bundled_upstream_spring-expression";

/// One upstream score-provenance case: inputs, the component and CVE, and the expected upstream
/// provider with its native score `(type, value, severity, vector)` and the CVE's base score.
struct ScoreCase {
    scenario: &'static str,
    upstream: &'static [&'static str],
    lightwell: &'static str,
    sbom: &'static str,
    component: &'static str,
    cve: &'static str,
    provider: &'static str,
    native: (&'static str, f64, &'static str, &'static str),
    base_score: (&'static str, f64, &'static str),
}

/// Logback 1.5.16 / CVE-2026-10532: the GHSA's CVSS 4.0 vector carries `E:P`, so its score is
/// the CVSS-BT 2.9 low that the CVE record also publishes (6.3 is the base-only CVSS-B score).
const LOGBACK_SCORE: ScoreCase = ScoreCase {
    scenario: LOGBACK,
    upstream: &[
        "advisories/CVE-2026-10532.cve.json",
        "advisories/GHSA-jhq6-gfmj-v8fx.json",
    ],
    lightwell: "advisories/RHLW-2026-666a4e7d1066f856.json",
    sbom: "sbom_1_5_16.cdx.json",
    component: "logback-core-1_5_16",
    cve: "CVE-2026-10532",
    provider: "GHSA-jhq6-gfmj-v8fx",
    native: (
        "4.0",
        2.9,
        "low",
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N/E:P/RE:M/U:Green",
    ),
    base_score: ("4.0", 2.9, "low"),
};

/// Spring Expression / CVE-2023-20863: the GHSA (CVSS 3.1 7.5 high) is the only package
/// provider, while the base score is the authoritative CVE record's own CVSS 3.1 6.5 medium.
const fn spring_score(sbom: &'static str, component: &'static str) -> ScoreCase {
    ScoreCase {
        scenario: SPRING_EXPRESSION,
        upstream: &[
            "advisories/CVE-2023-20863.cve.json",
            "advisories/GHSA-wxqc-pxw9-g2p8.json",
        ],
        lightwell: "advisories/RHLW-2026-25544e781d50b856.json",
        sbom,
        component,
        cve: "CVE-2023-20863",
        provider: "GHSA-wxqc-pxw9-g2p8",
        native: (
            "3.1",
            7.5,
            "high",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        ),
        base_score: ("3.1", 6.5, "medium"),
    }
}

/// Verifies, upstream-only and then with the Lightwell record added to the same inputs, which
/// upstream advisory provides an affected finding, its native score, and the CVE's base score,
/// in the active and the resolved response, with unchanged severity buckets: Lightwell never
/// changes the upstream score or description provenance, also on the Lightwell base 5.3.18.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::logback_1_5_16(LOGBACK_SCORE)]
#[case::spring_5_3_17(spring_score("sbom_5_3_17.cdx.json", "spring-expression-5_3_17"))]
#[case::spring_5_3_18(spring_score("sbom_5_3_18.cdx.json", "spring-expression-5_3_18"))]
#[test_log::test(actix_web::test)]
async fn lightwell_keeps_upstream_score_provenance(
    ctx: &TrustifyContext,
    #[case] case: ScoreCase,
) -> anyhow::Result<()> {
    // Given only the upstream documents
    ingest(ctx, case.scenario, case.upstream).await?;
    let app = caller(ctx).await?;
    let sbom = ingest_sbom(ctx, case.scenario, case.sbom).await?;
    let cves = set([case.cve]);

    // When reading the component's finding upstream-only
    let upstream = upstream_provenance(&app, &sbom, "", case.component, &cves).await;

    // Then one upstream advisory provides it, with its native score and the CVE's base score
    let (r#type, value, severity, vector) = case.native;
    let (base_type, base_value, base_severity) = case.base_score;
    let provenance = upstream
        .get(case.cve)
        .and_then(|by_advisory| by_advisory.get(case.provider))
        .unwrap_or_else(|| {
            panic!(
                "{} not provided by {}: {upstream:#?}",
                case.cve, case.provider
            )
        });
    assert_eq!(upstream[case.cve].len(), 1, "{upstream:#?}");
    let (native, base_score, _) = provenance;
    assert_eq!(
        native
            .iter()
            .map(|score| (
                score["type"].as_str().unwrap_or_default(),
                score["value"].as_f64().unwrap_or_default(),
                score["severity"].as_str().unwrap_or_default(),
                score["vector"].as_str().unwrap_or_default(),
            ))
            .collect::<Vec<_>>(),
        vec![(r#type, value, severity, vector)]
    );
    assert_eq!(
        *base_score,
        serde_json::json!({"type": base_type, "score": base_value, "severity": base_severity})
    );
    let buckets = sbom_list_buckets(&app, &sbom).await;

    // When the Lightwell record is added to the same inputs
    ingest(ctx, case.scenario, &[case.lightwell]).await?;

    // Then the upstream provenance is unchanged in both responses
    for query in ["", RESOLVED] {
        assert_eq!(
            upstream_provenance(&app, &sbom, query, case.component, &cves).await,
            upstream,
            "{query}"
        );
    }
    // And so are the severity buckets
    assert_eq!(sbom_list_buckets(&app, &sbom).await, buckets);
    Ok(())
}

/// Verifies the Jackson builds: five upstream findings on every build, then after Lightwell
/// ingestion five on the base, only CVE-2026-68498 (fixed by 00006) on 00005, and none on 00006,
/// with SBOM details and SBOM list counts agreeing, also for SBOMs mixing those builds. Severity
/// buckets and scores come from the upstream evidence only: both records score 7.5 high, but
/// CVE-2026-18401 stays 6.9 medium and CVE-2026-68498 stays 7.5 high from its CVE record.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_builds_resolve_per_component_and_cve(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given independent upstream evidence for all five CVEs
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(ctx, JACKSON, &["derived/TRUSTIFY-TEST-2026-68498.osv.json"]).await?;
    let app = caller(ctx).await?;
    let five = set(JACKSON_FOUR.into_iter().chain([JACKSON_FIFTH]));

    let base = ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?;
    let b00005 = ingest_sbom(ctx, JACKSON, "sbom_2_17_3_rhlw_00005.cdx.json").await?;
    let b00006 = ingest_sbom(ctx, JACKSON, "sbom_2_17_3_rhlw_00006.cdx.json").await?;
    let mixed = ingest_sbom(ctx, JACKSON, "sbom_mixed_rhlw_00005_00006.cdx.json").await?;
    let mixed_base =
        ingest_sbom(ctx, JACKSON, "sbom_mixed_2_17_3_rhlw_00005_00006.cdx.json").await?;

    // Then (a) before Lightwell, every build has the five upstream findings and no Lightwell fix.
    // CVE-2026-18401 is medium (6.9, CVSS 4.0), the other four high (7.5, CVSS 3.1), including
    // CVE-2026-68498 now that its CVE record correlates to the package.
    let five_buckets = sbom_list_buckets(&app, &base).await;
    assert_eq!(five_buckets, buckets([("high", 4), ("medium", 1)]));
    for sbom in [&base, &b00005, &b00006] {
        let findings = sbom_findings(&app, sbom).await;
        assert_eq!(findings.cves(), five, "upstream baseline of {sbom}");
        for cve in &five {
            assert_eq!(findings.fixes(cve), set([]), "{cve} on {sbom}");
        }
        assert_eq!(sbom_list_count(&app, sbom).await, 5, "list count of {sbom}");
        assert_eq!(sbom_list_buckets(&app, sbom).await, five_buckets, "{sbom}");
    }
    let scores = sbom_scores(&app, &base).await;
    let base_scores = [
        (
            "CVE-2026-18401",
            serde_json::json!({"type": "4.0", "severity": "medium", "score": 6.9}),
        ),
        (
            JACKSON_FIFTH,
            serde_json::json!({"type": "3.1", "severity": "high", "score": 7.5}),
        ),
    ];
    for (cve, score) in &base_scores {
        assert_eq!(&vulnerability_base_score(&app, cve).await, score, "{cve}");
    }

    // When the Lightwell records are ingested
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;

    // Then (b, c) the base keeps all five, offered the same-line builds at or above each fix
    let findings = sbom_findings(&app, &base).await;
    assert_eq!(findings.cves(), five);
    for cve in JACKSON_FOUR {
        assert_eq!(
            findings.fixes(cve),
            set(["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"]),
            "{cve} on 2.17.3"
        );
    }
    assert_eq!(findings.fixes(JACKSON_FIFTH), set(["2.17.3.rhlw-00006"]));
    assert_eq!(sbom_list_count(&app, &base).await, 5);
    // And no score, bucket or base score comes from the Lightwell records
    assert_eq!(sbom_list_buckets(&app, &base).await, five_buckets);
    assert_eq!(sbom_scores(&app, &base).await, scores);
    for (cve, score) in &base_scores {
        assert_eq!(&vulnerability_base_score(&app, cve).await, score, "{cve}");
    }

    // And 00005 keeps only CVE-2026-68498, fixed by 00006
    let findings = sbom_findings(&app, &b00005).await;
    assert_eq!(findings.cves(), set([JACKSON_FIFTH]));
    assert_eq!(findings.fixes(JACKSON_FIFTH), set(["2.17.3.rhlw-00006"]));
    assert_eq!(sbom_list_count(&app, &b00005).await, 1);
    assert_eq!(
        sbom_list_buckets(&app, &b00005).await,
        buckets([("high", 1)])
    );

    // And 00006 keeps none
    let findings = sbom_findings(&app, &b00006).await;
    assert_eq!(findings.cves(), set([]));
    assert_eq!(sbom_list_count(&app, &b00006).await, 0);
    assert_eq!(sbom_list_buckets(&app, &b00006).await, buckets([]));

    // And with 00005 and 00006 in one SBOM, one finding, attributed only to 00005
    let findings = sbom_findings(&app, &mixed).await;
    assert_eq!(findings.cves(), set([JACKSON_FIFTH]));
    assert_eq!(findings.packages(JACKSON_FIFTH), set(["2.17.3.rhlw-00005"]));
    assert_eq!(sbom_list_count(&app, &mixed).await, 1);
    assert_eq!(
        sbom_list_buckets(&app, &mixed).await,
        buckets([("high", 1)])
    );

    // And adding the vulnerable base restores the other four only on that component
    let findings = sbom_findings(&app, &mixed_base).await;
    assert_eq!(findings.cves(), five);
    for cve in JACKSON_FOUR {
        assert_eq!(findings.packages(cve), set(["2.17.3"]), "{cve}");
    }
    assert_eq!(
        findings.packages(JACKSON_FIFTH),
        set(["2.17.3", "2.17.3.rhlw-00005"])
    );
    assert_eq!(sbom_list_count(&app, &mixed_base).await, 5);
    assert_eq!(sbom_list_buckets(&app, &mixed_base).await, five_buckets);

    Ok(())
}

/// One status of `GET /sbom/{id}/advisory` for a component and CVE, with its parent advisory.
#[derive(Debug)]
struct ParentedStatus {
    advisory: String,
    status: String,
    fixed_versions: Vec<String>,
    scores: Vec<Value>,
    base_score: Value,
    description: Value,
}

/// The statuses of one component and CVE in `GET /sbom/{id}/advisory{query}`.
async fn component_statuses(
    app: &impl CallService,
    sbom_id: &str,
    query: &str,
    component: &str,
    cve: &str,
) -> Vec<ParentedStatus> {
    let advisories: Vec<Value> = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory{query}"))
                .to_request(),
        )
        .await;
    let mut result = Vec::new();
    for advisory in &advisories {
        for status in advisory["status"].as_array().into_iter().flatten() {
            let on_component = status["packages"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|package| package["id"] == component);
            if status["identifier"] != cve || !on_component {
                continue;
            }
            result.push(ParentedStatus {
                advisory: advisory["identifier"].as_str().unwrap_or_default().into(),
                status: status["status"].as_str().unwrap_or_default().into(),
                fixed_versions: serde_json::from_value(status["fixed_versions"].clone())
                    .unwrap_or_default(),
                scores: status["scores"].as_array().cloned().unwrap_or_default(),
                base_score: status["base_score"].clone(),
                description: status["description"].clone(),
            });
        }
    }
    result
}

/// Verifies that for jackson-core 2.17.3 and CVE-2026-18401, with and without
/// `include_resolved`, the upstream fixes 2.18.6 and 2.21.1 stay on the upstream statuses and the
/// Lightwell builds 00005 and 00006 are listed, in build order, only under the explicitly linked
/// 00005 record: 00006 carries the fix forward but does not name the CVE, so it gets no status.
/// The finding is still one affected CVE among five, scored from upstream evidence: the Lightwell
/// status has no native scores of its own, and its base score is the CVE's selected score.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::active("")]
#[case::resolved("?include_resolved=true")]
#[test_log::test(actix_web::test)]
async fn jackson_lightwell_fixes_stay_with_their_records(
    ctx: &TrustifyContext,
    #[case] query: &str,
) -> anyhow::Result<()> {
    // Given independent upstream evidence for all five CVEs and both Lightwell records
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(ctx, JACKSON, &["derived/TRUSTIFY-TEST-2026-68498.osv.json"]).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let base = ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?;

    // When reading the advisories of the base build
    let statuses =
        component_statuses(&app, &base, query, "jackson-core-2.17.3", "CVE-2026-18401").await;

    // Then every status of the CVE is affected
    assert!(
        statuses.iter().all(|status| status.status == "affected"),
        "{statuses:#?}"
    );
    // And the fixes are attributed by parent advisory
    let fixes = |lightwell: bool| {
        statuses
            .iter()
            .filter(|status| status.advisory.starts_with("RHLW-") == lightwell)
            .flat_map(|status| status.fixed_versions.iter().map(String::as_str))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(fixes(false), set(["2.18.6", "2.21.1"]), "{statuses:#?}");
    assert_eq!(
        fixes(true),
        set(["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"]),
        "{statuses:#?}"
    );
    // And only the explicitly linked 00005 record lists them, once and in build order
    let lightwell = statuses
        .iter()
        .filter(|status| status.advisory.starts_with("RHLW-"))
        .map(|status| (status.advisory.as_str(), status.fixed_versions.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        lightwell,
        vec![(
            "RHLW-2026-7dcb1a44e2edeb0e",
            vec![
                "2.17.3.rhlw-00005".to_string(),
                "2.17.3.rhlw-00006".to_string()
            ]
        )]
    );
    // And the Lightwell status borrows no native vector, while its base score is the CVE's
    let selected = serde_json::json!({"type": "4.0", "severity": "medium", "score": 6.9});
    for status in &statuses {
        assert_eq!(status.base_score, selected, "{}", status.advisory);
        if status.advisory.starts_with("RHLW-") {
            assert_eq!(status.scores, Vec::<Value>::new());
        }
    }
    let ghsa = statuses
        .iter()
        .find(|status| status.advisory == "GHSA-72hv-8253-57qq")
        .expect("the upstream GHSA establishes the finding");
    assert_eq!(
        ghsa.scores
            .iter()
            .map(|score| score["vector"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        vec!["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N"]
    );

    // And the finding is still one of five affected CVEs, counted once
    let five = set(JACKSON_FOUR.into_iter().chain([JACKSON_FIFTH]));
    assert_eq!(sbom_findings(&app, &base).await.cves(), five);
    assert_eq!(sbom_list_count(&app, &base).await, 5);

    // And the 00006 record has not become an explicit reference of CVE-2026-18401
    let related = vulnerability_advisories(&app, "CVE-2026-18401")
        .await
        .iter()
        .filter_map(|advisory| advisory["identifier"].as_str().map(ToString::to_string))
        .collect::<BTreeSet<_>>();
    assert!(
        related.contains("RHLW-2026-7dcb1a44e2edeb0e"),
        "{related:?}"
    );
    assert!(
        !related.contains("RHLW-2026-18cc190ee66fb1ed"),
        "{related:?}"
    );

    Ok(())
}

/// The `(parent advisory, status)` entries of one component and CVE in an SBOM's advisories.
async fn entries(
    app: &impl CallService,
    sbom_id: &str,
    query: &str,
    component: &str,
    cve: &str,
) -> Vec<(String, String)> {
    component_statuses(app, sbom_id, query, component, cve)
        .await
        .into_iter()
        .map(|status| (status.advisory, status.status))
        .collect()
}

/// The `include_resolved` query.
const RESOLVED: &str = "?include_resolved=true";

/// Verifies that a finding an installed Lightwell build resolves (CVE-2026-18401 on
/// 2.17.3.rhlw-00006 and on 00005) is absent from the default affected-only view and, with
/// `include_resolved=true`, listed once as fixed under the 00005 record the fix is attributed
/// to, with no native score or description of its own and the CVE's selected base score. The SBOM
/// list counts no affected finding for it, and in an SBOM that also holds the vulnerable base each
/// component keeps its own status.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_resolved_findings_are_fixed_on_request(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given independent upstream evidence, both Lightwell records, and the 00006 and mixed SBOMs
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(ctx, JACKSON, &["derived/TRUSTIFY-TEST-2026-68498.osv.json"]).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let b00006 = ingest_sbom(ctx, JACKSON, "sbom_2_17_3_rhlw_00006.cdx.json").await?;
    let mixed = ingest_sbom(ctx, JACKSON, "sbom_mixed_2_17_3_rhlw_00005_00006.cdx.json").await?;
    let cve = "CVE-2026-18401";
    let record = "RHLW-2026-7dcb1a44e2edeb0e".to_string();
    let entry = |advisory: &str, status: &str| (advisory.to_string(), status.to_string());

    // When reading the 00006 build
    // Then the default view has no entry for the resolved finding
    let build = "jackson-core-2.17.3-rhlw-00006";
    assert_eq!(entries(&app, &b00006, "", build, cve).await, vec![]);
    // And include_resolved lists it once, as fixed under the 00005 record
    let resolved = component_statuses(&app, &b00006, RESOLVED, build, cve).await;
    assert_eq!(
        resolved
            .iter()
            .map(|status| (status.advisory.clone(), status.status.clone()))
            .collect::<Vec<_>>(),
        vec![(record.clone(), "fixed".to_string())]
    );
    // And it keeps the upstream score provenance: no native score or description of its own
    let fixed = &resolved[0];
    assert_eq!(fixed.scores, Vec::<Value>::new());
    assert_eq!(fixed.description, Value::Null);
    assert_eq!(fixed.fixed_versions, Vec::<String>::new());
    assert_eq!(
        fixed.base_score,
        serde_json::json!({"type": "4.0", "severity": "medium", "score": 6.9})
    );
    // And the SBOM list counts no affected finding
    assert_eq!(sbom_list_count(&app, &b00006).await, 0);
    assert_eq!(sbom_list_buckets(&app, &b00006).await, buckets([]));

    // When reading the SBOM holding the vulnerable base and both builds
    // Then the default view shows only the base as affected
    let base = "jackson-core-2.17.3";
    let affected_base = vec![
        entry(cve, "affected"),
        entry("GHSA-72hv-8253-57qq", "affected"),
        entry(&record, "affected"),
    ];
    let sorted = |mut entries: Vec<(String, String)>| {
        entries.sort();
        entries
    };
    assert_eq!(
        sorted(entries(&app, &mixed, "", base, cve).await),
        affected_base
    );
    for build in [
        "jackson-core-2.17.3-rhlw-00005",
        "jackson-core-2.17.3-rhlw-00006",
    ] {
        assert_eq!(
            entries(&app, &mixed, "", build, cve).await,
            vec![],
            "{build}"
        );
    }
    // And include_resolved keeps each component's own status
    assert_eq!(
        sorted(entries(&app, &mixed, RESOLVED, base, cve).await),
        affected_base
    );
    for build in [
        "jackson-core-2.17.3-rhlw-00005",
        "jackson-core-2.17.3-rhlw-00006",
    ] {
        assert_eq!(
            entries(&app, &mixed, RESOLVED, build, cve).await,
            vec![entry(&record, "fixed")],
            "{build}"
        );
    }
    // And the SBOM list still counts the base's five findings
    assert_eq!(sbom_list_count(&app, &mixed).await, 5);

    Ok(())
}

/// Verifies that Lightwell records without an independent upstream finding create no entry for
/// CVE-2026-18401 on any Jackson component, in either the default or the include_resolved view.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_lightwell_alone_creates_no_resolved_finding(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given only the Lightwell records and the SBOM holding the base and both builds
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let mixed = ingest_sbom(ctx, JACKSON, "sbom_mixed_2_17_3_rhlw_00005_00006.cdx.json").await?;

    // When reading it in both views
    for query in ["", RESOLVED] {
        for component in [
            "jackson-core-2.17.3",
            "jackson-core-2.17.3-rhlw-00005",
            "jackson-core-2.17.3-rhlw-00006",
        ] {
            // Then no component has an entry for the CVE
            assert_eq!(
                entries(&app, &mixed, query, component, "CVE-2026-18401").await,
                vec![],
                "{component} {query}"
            );
        }
    }
    assert_eq!(sbom_list_count(&app, &mixed).await, 0);

    Ok(())
}

/// Which Jackson evidence a recommendation regression ingests.
#[derive(Clone, Copy, Debug)]
enum RecommendEvidence {
    /// Upstream documents and both Lightwell records.
    Full,
    /// Upstream documents only: no applicable Lightwell fix exists.
    UpstreamOnly,
    /// Lightwell records only: no independent finding exists.
    LightwellOnly,
}

/// The `(status, advisory)` assessments of `cve` per target that `POST /api/v3/purl/recommend`
/// returns for `purl`, with the Lightwell recommendation pattern configured.
async fn recommended_assessments(
    ctx: &TrustifyContext,
    purl: &str,
    cve: &str,
) -> anyhow::Result<BTreeMap<String, BTreeSet<(String, String)>>> {
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)[.+-]rhlw[.-][0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let response: Value = app
        .call_and_read_body_json(
            TestRequest::post()
                .uri("/api/v3/purl/recommend")
                .set_json(serde_json::json!({ "purls": [purl] }))
                .to_request(),
        )
        .await;
    Ok(response["recommendations"][purl]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            let assessments = entry["vulnerabilities"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|vulnerability| vulnerability["id"] == cve)
                .map(|vulnerability| {
                    (
                        vulnerability["status"].as_str().unwrap_or_default().into(),
                        vulnerability["advisory_id"]
                            .as_str()
                            .unwrap_or_default()
                            .into(),
                    )
                })
                .collect();
            (
                entry["package"].as_str().unwrap_or_default().into(),
                assessments,
            )
        })
        .collect())
}

/// Verifies `POST /purl/recommend` for jackson-core 2.17.3: the single target stays
/// 2.17.3.rhlw-00006, and for CVE-2026-18401 the GHSA's `Affected` assessment is kept next to a
/// `Fixed` assessment credited to the 00005 record, which names the CVE (00006 only carries its
/// fix forward, so its own record is not credited). Without an applicable Lightwell fix the
/// GHSA assessment is unchanged, and Lightwell evidence alone adds no assessment of the CVE.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::full(RecommendEvidence::Full)]
#[case::upstream_only(RecommendEvidence::UpstreamOnly)]
#[case::lightwell_only(RecommendEvidence::LightwellOnly)]
#[test_log::test(actix_web::test)]
async fn jackson_recommendation_credits_the_naming_record(
    ctx: &TrustifyContext,
    #[case] evidence: RecommendEvidence,
) -> anyhow::Result<()> {
    // Given the selected Jackson evidence and the base and 00006 SBOMs
    if !matches!(evidence, RecommendEvidence::LightwellOnly) {
        ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
        ingest(ctx, JACKSON, &["derived/TRUSTIFY-TEST-2026-68498.osv.json"]).await?;
    }
    if !matches!(evidence, RecommendEvidence::UpstreamOnly) {
        ingest(
            ctx,
            JACKSON,
            &[
                "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
                "advisories/RHLW-2026-18cc190ee66fb1ed.json",
            ],
        )
        .await?;
    }
    ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?;
    ingest_sbom(ctx, JACKSON, "sbom_2_17_3_rhlw_00006.cdx.json").await?;

    // When asking for a recommendation for the base build
    let recommended = recommended_assessments(
        ctx,
        "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3",
        "CVE-2026-18401",
    )
    .await?;

    // Then the single target is 00006, with the expected assessments of CVE-2026-18401
    let assessment = |status: &str, advisory: &str| (status.to_string(), advisory.to_string());
    let expected = match evidence {
        RecommendEvidence::Full => BTreeSet::from([
            assessment("Affected", "CVE-2026-18401"),
            assessment("Affected", "GHSA-72hv-8253-57qq"),
            assessment("Fixed", "RHLW-2026-7dcb1a44e2edeb0e"),
        ]),
        RecommendEvidence::UpstreamOnly => BTreeSet::from([
            assessment("Affected", "CVE-2026-18401"),
            assessment("Affected", "GHSA-72hv-8253-57qq"),
        ]),
        RecommendEvidence::LightwellOnly => BTreeSet::new(),
    };
    assert_eq!(
        recommended,
        BTreeMap::from([(
            "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006".to_string(),
            expected
        )])
    );

    Ok(())
}

/// The HTTPClient5 SBOMs, by installed version.
const HTTPCLIENT5_SBOMS: [(&str, &str); 4] = [
    ("5.6.1", "sbom_5_6_1.cdx.json"),
    ("5.6.1.rhlw-00012", "sbom_5_6_1_rhlw_00012.cdx.json"),
    ("5.6.1.rhlw-00026", "sbom_5_6_1_rhlw_00026.cdx.json"),
    ("5.6.1.rhlw-00027", "sbom_5_6_1_rhlw_00027.cdx.json"),
];

/// The vendored upstream HTTPClient5 documents.
const HTTPCLIENT5_UPSTREAM: [&str; 3] = [
    "advisories/CVE-2026-64607.cve.json",
    "advisories/CVE-2026-71290.cve.json",
    "advisories/GHSA-hjcp-jmpx-g3qm.json",
];

/// Verifies the HTTPClient5 upstream baseline: both CVEs on the base and on every build.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn httpclient5_upstream_baseline(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given only the upstream documents
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_UPSTREAM).await?;
    let app = caller(ctx).await?;

    // Then every build has both upstream findings
    for (version, file) in HTTPCLIENT5_SBOMS {
        let sbom = ingest_sbom(ctx, HTTPCLIENT5, file).await?;
        assert_eq!(
            sbom_findings(&app, &sbom).await.cves(),
            set(["CVE-2026-64607", "CVE-2026-71290"]),
            "upstream baseline of {version}"
        );
    }
    Ok(())
}

/// Verifies that Lightwell records alone create no finding, and that upstream records loaded
/// afterwards are resolved against the already stored Lightwell evidence, without reingestion.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn httpclient5_lightwell_only_then_upstream(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given only the Lightwell records
    ingest(
        ctx,
        HTTPCLIENT5,
        &[
            "advisories/RHLW-2026-639f255bd180ae78.json",
            "advisories/RHLW-2026-8118b2499151de91.json",
            "advisories/RHLW-2026-90d30522143f301a.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let mut sboms = BTreeMap::new();
    for (version, file) in HTTPCLIENT5_SBOMS {
        sboms.insert(version, ingest_sbom(ctx, HTTPCLIENT5, file).await?);
    }

    // Then no build has any finding
    for (version, sbom) in &sboms {
        assert_eq!(
            sbom_findings(&app, sbom).await,
            Findings::default(),
            "{version}"
        );
        assert_eq!(
            sbom_list_count(&app, sbom).await,
            0,
            "list count of {version}"
        );
    }

    // And no CVE exists to relate an SBOM to, fixed or otherwise
    for cve in ["CVE-2026-64607", "CVE-2026-71290"] {
        let response = app
            .call_service(
                TestRequest::get()
                    .uri(&format!("/api/v3/vulnerability/{cve}"))
                    .to_request(),
            )
            .await;
        assert_eq!(
            response.status(),
            actix_web::http::StatusCode::NOT_FOUND,
            "{cve}"
        );
    }

    // When the upstream records are ingested afterwards
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_UPSTREAM).await?;

    // Then the base keeps both findings, offered every same-line build at or above each fix
    let findings = sbom_findings(&app, &sboms["5.6.1"]).await;
    assert_eq!(findings.cves(), set(["CVE-2026-64607", "CVE-2026-71290"]));
    assert_eq!(
        findings.fixes("CVE-2026-64607"),
        set(["5.6.1.rhlw-00012", "5.6.1.rhlw-00026", "5.6.1.rhlw-00027"])
    );
    assert_eq!(
        findings.fixes("CVE-2026-71290"),
        set(["5.6.1.rhlw-00026", "5.6.1.rhlw-00027"])
    );
    assert_eq!(sbom_list_count(&app, &sboms["5.6.1"]).await, 2);

    // And 00012 keeps only CVE-2026-71290, which its record does not name
    let findings = sbom_findings(&app, &sboms["5.6.1.rhlw-00012"]).await;
    assert_eq!(findings.cves(), set(["CVE-2026-71290"]));
    assert_eq!(
        findings.fixes("CVE-2026-71290"),
        set(["5.6.1.rhlw-00026", "5.6.1.rhlw-00027"])
    );
    assert_eq!(sbom_list_count(&app, &sboms["5.6.1.rhlw-00012"]).await, 1);

    // And the CVE details list each installed build the records resolve as fixed, and only the
    // remaining findings as affected
    let id = |version: &str| format!("urn:uuid:{}", sboms[version]);
    let related = vulnerability_sbom_statuses(&app, "CVE-2026-64607").await;
    assert_eq!(
        related[&id("5.6.1")],
        statuses([("affected", &["5.6.1"][..])])
    );
    for version in ["5.6.1.rhlw-00012", "5.6.1.rhlw-00026", "5.6.1.rhlw-00027"] {
        assert_eq!(
            related[&id(version)],
            statuses([("fixed", &[version][..])]),
            "{version}"
        );
    }
    let related = vulnerability_sbom_statuses(&app, "CVE-2026-71290").await;
    for version in ["5.6.1", "5.6.1.rhlw-00012"] {
        assert_eq!(
            related[&id(version)],
            statuses([("affected", &[version][..])]),
            "{version}"
        );
    }
    for version in ["5.6.1.rhlw-00026", "5.6.1.rhlw-00027"] {
        assert_eq!(
            related[&id(version)],
            statuses([("fixed", &[version][..])]),
            "{version}"
        );
    }

    // And 00026 and 00027 keep none
    for version in ["5.6.1.rhlw-00026", "5.6.1.rhlw-00027"] {
        assert_eq!(
            sbom_findings(&app, &sboms[version]).await.cves(),
            set([]),
            "{version}"
        );
        assert_eq!(sbom_list_count(&app, &sboms[version]).await, 0, "{version}");
    }

    Ok(())
}

/// The package PURLs an SBOM contains, from `GET /api/v3/sbom/{id}/packages`.
async fn sbom_packages(app: &impl CallService, sbom_id: &str) -> BTreeSet<String> {
    let list: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!(
                    "/api/v3/sbom/urn:uuid:{sbom_id}/packages?limit=100"
                ))
                .to_request(),
        )
        .await;
    list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|package| package["purl"].as_array().into_iter().flatten())
        .filter_map(|purl| purl["purl"].as_str())
        .map(ToString::to_string)
        .collect()
}

/// One row of the Package list as the UI renders it: the `GET /api/v3/purl/{uuid}` details,
/// reduced to the affected CVEs with all their fixed versions, their severity buckets (one per
/// CVE, from `vulnerability.base_score.severity`, `unknown` when absent) and the remediation count
/// (affected CVEs with any fixed version).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PackageRow {
    fixes: BTreeMap<String, BTreeSet<String>>,
    buckets: BTreeMap<String, u64>,
    remediations: usize,
}

/// Read one Package list row the way the UI composes it.
async fn package_row(app: &impl CallService, uuid: &str) -> PackageRow {
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/purl/{uuid}"))
                .to_request(),
        )
        .await;
    let mut fixes = BTreeMap::<String, BTreeSet<String>>::new();
    let mut severities = BTreeMap::<String, String>::new();
    for status in details["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|advisory| advisory["status"].as_array().into_iter().flatten())
        .filter(|status| status["status"] == "affected")
    {
        let id = status["vulnerability"]["identifier"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        severities.insert(
            id.clone(),
            status["vulnerability"]["base_score"]["severity"]
                .as_str()
                .unwrap_or("unknown")
                .to_string(),
        );
        fixes.entry(id).or_default().extend(
            status["fixed_versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(ToString::to_string),
        );
    }
    let mut buckets = BTreeMap::new();
    for severity in severities.into_values() {
        *buckets.entry(severity).or_default() += 1;
    }
    let remediations = fixes.values().filter(|fixed| !fixed.is_empty()).count();
    PackageRow {
        fixes,
        buckets,
        remediations,
    }
}

/// Walk a list endpoint one item per page, as a paged table does, returning each page's
/// `field` values and checking that every page reports the same total.
async fn paged(app: &impl CallService, uri: &str, field: &str) -> (Vec<Value>, u64) {
    let mut items = Vec::new();
    let mut total = None;
    let mut offset = 0;
    loop {
        let page: Value = app
            .call_and_read_body_json(
                TestRequest::get()
                    .uri(&format!("{uri}&limit=1&offset={offset}&total=true"))
                    .to_request(),
            )
            .await;
        let page_total = page["total"].as_u64().unwrap_or_default();
        assert_eq!(*total.get_or_insert(page_total), page_total, "{uri}");
        let page_items = page["items"].as_array().cloned().unwrap_or_default();
        assert!(page_items.len() <= 1, "{uri} returned more than one item");
        let Some(item) = page_items.into_iter().next() else {
            break;
        };
        items.push(item[field].clone());
        offset += 1;
    }
    let total = total.unwrap_or_default();
    assert_eq!(items.len() as u64, total, "{uri}: pages and total disagree");
    (items, total)
}

/// The Package list rows of a Search text, keyed by version, as the Packages tab binds them:
/// `listPurl` with `q=name~<text>`, paged, then one details request per row.
async fn package_rows(app: &impl CallService, text: &str) -> BTreeMap<String, PackageRow> {
    let (uuids, _) = paged(
        app,
        &format!(
            "/api/v3/purl?q={}",
            urlencoding::encode(&format!("name~{text}"))
        ),
        "uuid",
    )
    .await;
    let mut rows = BTreeMap::new();
    for uuid in uuids {
        let uuid = uuid.as_str().unwrap_or_default().to_string();
        let details: Value = app
            .call_and_read_body_json(
                TestRequest::get()
                    .uri(&format!("/api/v3/purl/{uuid}"))
                    .to_request(),
            )
            .await;
        let version = details["version"]["version"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        rows.insert(version, package_row(app, &uuid).await);
    }
    rows
}

/// The SBOM names a Search text lists on the SBOMs tab (`listSboms` with `q=name~<text>` and
/// `advisories=true`), walked page by page, each with its non-zero severity buckets.
async fn sbom_rows(app: &impl CallService, text: &str) -> BTreeMap<String, BTreeMap<String, u64>> {
    let (items, _) = paged(
        app,
        &format!(
            "/api/v3/sbom?advisories=true&q={}",
            urlencoding::encode(&format!("name~{text}"))
        ),
        "id",
    )
    .await;
    let mut rows = BTreeMap::new();
    for id in items {
        let id = id.as_str().unwrap_or_default();
        let sbom: Value = app
            .call_and_read_body_json(
                TestRequest::get()
                    .uri(&format!("/api/v3/sbom/{id}"))
                    .to_request(),
            )
            .await;
        let name = sbom["name"].as_str().unwrap_or_default().to_string();
        let uuid = id.trim_start_matches("urn:uuid:");
        rows.insert(name, sbom_list_buckets(app, uuid).await);
    }
    rows
}

/// Per affected CVE, the packages of an SBOM with every fixed version credited to them, read the
/// way the SBOM Vulnerabilities tab builds `fixedPurlsByCve`: a package is credited with the fixed
/// versions of the affected statuses that list it.
async fn sbom_tab_fixes(
    app: &impl CallService,
    sbom_id: &str,
) -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
    let advisories: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeMap<String, BTreeSet<String>>>::new();
    for status in advisories
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|advisory| advisory["status"].as_array().into_iter().flatten())
        .filter(|status| status["status"] == "affected")
    {
        let fixed: BTreeSet<String> = status["fixed_versions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
        let packages = result
            .entry(
                status["identifier"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            )
            .or_default();
        for package in status["packages"].as_array().into_iter().flatten() {
            packages
                .entry(package["version"].as_str().unwrap_or_default().to_string())
                .or_default()
                .extend(fixed.iter().cloned());
        }
    }
    result
}

/// The remediation count of an SBOM Vulnerabilities tab row: affected packages with a fix.
fn sbom_tab_remediations(packages: &BTreeMap<String, BTreeSet<String>>) -> usize {
    packages.values().filter(|fixed| !fixed.is_empty()).count()
}

/// The CVE list as a paged table shows it: each CVE with its affected-SBOM count.
async fn cve_rows(app: &impl CallService) -> BTreeMap<String, usize> {
    let (ids, _) = paged(app, "/api/v3/vulnerability?q=", "identifier").await;
    let mut rows = BTreeMap::new();
    for id in ids {
        let id = id.as_str().unwrap_or_default().to_string();
        let count = vulnerability_affected_sboms(app, &id).await.len();
        rows.insert(id, count);
    }
    rows
}

const HTTPCLIENT5_LIGHTWELL: [&str; 3] = [
    "advisories/RHLW-2026-639f255bd180ae78.json",
    "advisories/RHLW-2026-8118b2499151de91.json",
    "advisories/RHLW-2026-90d30522143f301a.json",
];

/// A fix set, for comparisons.
fn fix_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(ToString::to_string).collect()
}

/// Verifies that every list view of HTTPClient5 agrees with the per-component resolution, before
/// and after the Lightwell records: Package list rows (fix attribution, severity buckets,
/// remediation count), the SBOM Vulnerabilities tab, the SBOM list, the CVE list affected-SBOM
/// counts, and the Search SBOMs and Packages tabs with their paged totals. The scored CVEs
/// (CVE-2026-64607 medium, CVE-2026-71290 critical) prove Lightwell neither supplies nor changes
/// a score, and 5.6.1 has several valid fixes for CVE-2026-64607.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn httpclient5_views_agree(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records and every HTTPClient5 SBOM
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_UPSTREAM).await?;
    let app = caller(ctx).await?;
    let mut sboms = BTreeMap::new();
    for (version, file) in HTTPCLIENT5_SBOMS {
        sboms.insert(version, ingest_sbom(ctx, HTTPCLIENT5, file).await?);
    }
    let both = buckets([("medium", 1), ("critical", 1)]);
    let row = |pairs: &[(&str, &[&str])], buckets: BTreeMap<String, u64>| {
        let fixes: BTreeMap<String, BTreeSet<String>> = pairs
            .iter()
            .map(|(cve, fixed)| (cve.to_string(), fix_set(fixed)))
            .collect();
        let remediations = fixes.values().filter(|fixed| !fixed.is_empty()).count();
        PackageRow {
            fixes,
            buckets,
            remediations,
        }
    };
    let name = |version: &str| format!("httpclient5-{}", version.replace(['.', '-'], "_"));

    // Then, before any Lightwell record, every build is affected by both, with the upstream fix
    let upstream = row(
        &[
            ("CVE-2026-64607", &["5.6.3"][..]),
            ("CVE-2026-71290", &[][..]),
        ],
        both.clone(),
    );
    assert_eq!(
        package_rows(&app, "httpclient5").await,
        HTTPCLIENT5_SBOMS
            .iter()
            .map(|(version, _)| (version.to_string(), upstream.clone()))
            .collect()
    );
    assert_eq!(
        sbom_rows(&app, "httpclient5").await,
        HTTPCLIENT5_SBOMS
            .iter()
            .map(|(version, _)| (name(version), both.clone()))
            .collect()
    );
    assert_eq!(
        cve_rows(&app).await,
        BTreeMap::from([
            ("CVE-2026-64607".to_string(), 4),
            ("CVE-2026-71290".to_string(), 4),
        ])
    );
    let scores = (
        vulnerability_base_score(&app, "CVE-2026-64607").await,
        vulnerability_base_score(&app, "CVE-2026-71290").await,
    );

    let mut contents = BTreeMap::new();
    for (version, sbom) in &sboms {
        let packages = sbom_packages(&app, sbom).await;
        assert_eq!(
            packages,
            set_of([
                format!("pkg:maven/org.apache.httpcomponents.client5/httpclient5@{version}")
                    .as_str()
            ]),
            "{version}"
        );
        contents.insert(*version, packages);
    }

    // When the Lightwell records are ingested
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_LIGHTWELL).await?;

    // Then no SBOM gains a package from the records
    for (version, sbom) in &sboms {
        assert_eq!(
            sbom_packages(&app, sbom).await,
            contents[version],
            "{version}"
        );
    }

    // And each Package list row carries only its own component's fixes, keeping the scores
    let (b12, b26, b27) = ("5.6.1.rhlw-00012", "5.6.1.rhlw-00026", "5.6.1.rhlw-00027");
    assert_eq!(
        package_rows(&app, "httpclient5").await,
        BTreeMap::from([
            (
                "5.6.1".to_string(),
                row(
                    &[
                        ("CVE-2026-64607", &[b12, b26, b27, "5.6.3"][..]),
                        ("CVE-2026-71290", &[b26, b27][..]),
                    ],
                    both.clone(),
                )
            ),
            (
                b12.to_string(),
                row(
                    &[("CVE-2026-71290", &[b26, b27][..])],
                    buckets([("critical", 1)]),
                )
            ),
            (b26.to_string(), row(&[], buckets([]))),
            (b27.to_string(), row(&[], buckets([]))),
        ])
    );

    // And the SBOM Vulnerabilities tab credits each fix to the package that has it
    let base_tab = sbom_tab_fixes(&app, &sboms["5.6.1"]).await;
    assert_eq!(
        base_tab,
        BTreeMap::from([
            (
                "CVE-2026-64607".to_string(),
                BTreeMap::from([("5.6.1".to_string(), fix_set(&[b12, b26, b27, "5.6.3"]))])
            ),
            (
                "CVE-2026-71290".to_string(),
                BTreeMap::from([("5.6.1".to_string(), fix_set(&[b26, b27]))])
            ),
        ])
    );
    assert_eq!(
        base_tab
            .values()
            .map(sbom_tab_remediations)
            .collect::<Vec<_>>(),
        [1, 1]
    );

    // And the SBOM list and Search SBOMs tab report the remaining buckets per SBOM
    assert_eq!(
        sbom_rows(&app, "httpclient5").await,
        BTreeMap::from([
            (name("5.6.1"), both.clone()),
            (name(b12), buckets([("critical", 1)])),
            (name(b26), buckets([])),
            (name(b27), buckets([])),
        ])
    );

    // And the CVE list counts only the SBOMs still affected, never listing a record
    assert_eq!(
        cve_rows(&app).await,
        BTreeMap::from([
            ("CVE-2026-64607".to_string(), 1),
            ("CVE-2026-71290".to_string(), 2),
        ])
    );

    // And Lightwell neither supplies nor changes a score
    assert_eq!(
        (
            vulnerability_base_score(&app, "CVE-2026-64607").await,
            vulnerability_base_score(&app, "CVE-2026-71290").await,
        ),
        scores
    );

    Ok(())
}

const WOODSTOX: &str = "scenarios/lightwell_woodstox";
const WOODSTOX_CVE: &str = "CVE-2022-40152";

/// The Lightwell fixes a consumer can attribute to each affected package of a CVE, read from the
/// serialized `GET /sbom/{id}/advisory` response: a package is credited only with the fixes of
/// the statuses that list it, never with a union over sibling packages.
async fn package_lightwell_fixes(
    app: &impl CallService,
    sbom_id: &str,
    cve: &str,
) -> BTreeMap<String, BTreeSet<String>> {
    let advisories: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for status in advisories
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|advisory| advisory["status"].as_array().into_iter().flatten())
        .filter(|status| status["identifier"] == cve && status["status"] == "affected")
    {
        let fixes = status["fixed_versions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|version| version.contains("rhlw"))
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        for package in status["packages"].as_array().into_iter().flatten() {
            let version = package["version"].as_str().unwrap_or_default().to_string();
            result
                .entry(version)
                .or_default()
                .extend(fixes.iter().cloned());
        }
    }
    result
}

/// Verifies Woodstox per component: 5.0.2 (another base) is affected with no Lightwell fix,
/// 5.0.3 is affected with only `5.0.3.rhlw-00001`, the installed build is not affected, and in
/// one SBOM with 5.0.2 and 5.0.3 the response attributes that fix only to 5.0.3.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn woodstox_fix_stays_with_its_package(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records and all three Woodstox Lightwell records
    ingest(
        ctx,
        WOODSTOX,
        &[
            "advisories/CVE-2022-40152.cve.json",
            "advisories/GHSA-3f7h-mf4q-vrm4.json",
            "advisories/RHLW-2026-dd8ed0b211be109b.json",
            "advisories/RHLW-2026-403d1e66c95ef9bb.json",
            "advisories/RHLW-2026-36d9ed0bb47c794f.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let b502 = ingest_sbom(ctx, WOODSTOX, "sbom_5_0_2.cdx.json").await?;
    let b503 = ingest_sbom(ctx, WOODSTOX, "sbom_5_0_3.cdx.json").await?;
    let build = ingest_sbom(ctx, WOODSTOX, "sbom_5_0_3_rhlw_00001.cdx.json").await?;
    let mixed = ingest_sbom(ctx, WOODSTOX, "sbom_mixed_5_0_2_5_0_3.cdx.json").await?;

    // Then 5.0.2 is affected, with no Lightwell fix from another base
    let findings = sbom_findings(&app, &b502).await;
    assert_eq!(findings.cves(), set([WOODSTOX_CVE]));
    assert_eq!(findings.fixes(WOODSTOX_CVE), set([]));

    // And 5.0.3 is affected, offered only its own same-line build
    let findings = sbom_findings(&app, &b503).await;
    assert_eq!(findings.cves(), set([WOODSTOX_CVE]));
    assert_eq!(findings.fixes(WOODSTOX_CVE), set(["5.0.3.rhlw-00001"]));

    // And the installed build has no affected row
    assert_eq!(sbom_findings(&app, &build).await.cves(), set([]));
    assert_eq!(sbom_list_count(&app, &build).await, 0);

    // And one SBOM with both counts the CVE once and reports both packages as affected
    let findings = sbom_findings(&app, &mixed).await;
    assert_eq!(findings.cves(), set([WOODSTOX_CVE]));
    assert_eq!(findings.packages(WOODSTOX_CVE), set(["5.0.2", "5.0.3"]));
    assert_eq!(sbom_list_count(&app, &mixed).await, 1);

    // And the SBOM contains only its own two packages: the records' bases add none
    assert_eq!(
        sbom_packages(&app, &mixed).await,
        set_of([
            "pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.2",
            "pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.3",
        ])
    );

    // And the serialized response attributes the Lightwell fix only to 5.0.3
    assert_eq!(
        package_lightwell_fixes(&app, &mixed, WOODSTOX_CVE).await,
        BTreeMap::from([
            ("5.0.2".to_string(), BTreeSet::new()),
            (
                "5.0.3".to_string(),
                BTreeSet::from(["5.0.3.rhlw-00001".to_string()])
            ),
        ])
    );

    // And the SBOM Vulnerabilities tab credits each package with only its applicable fixes, so
    // both count as remediable without 5.0.2 borrowing the 5.0.3 build (5.4.0 and 6.4.0 are the
    // upstream fixes: the GHSA fixes 5.x in 5.4.0, the CVE record names `lessThan` 5.4.0 and 6.4.0)
    let tab = sbom_tab_fixes(&app, &mixed).await;
    assert_eq!(
        tab,
        BTreeMap::from([(
            WOODSTOX_CVE.to_string(),
            BTreeMap::from([
                ("5.0.2".to_string(), fix_set(&["5.4.0", "6.4.0"])),
                (
                    "5.0.3".to_string(),
                    fix_set(&["5.0.3.rhlw-00001", "5.4.0", "6.4.0"])
                ),
            ])
        )])
    );
    assert_eq!(sbom_tab_remediations(&tab[WOODSTOX_CVE]), 2);

    // And the Package list rows keep the same attribution. The 6.0.3 and 6.2.2 rows are the
    // exact base versions the other two records name; the upstream range makes them affected and
    // each is offered only its own build
    let rows = package_rows(&app, "woodstox-core").await;
    assert_eq!(
        rows.iter()
            .map(|(version, row)| (version.as_str(), (row.fixes.clone(), row.remediations)))
            .collect::<BTreeMap<_, _>>(),
        BTreeMap::from([
            (
                "5.0.2",
                (
                    BTreeMap::from([(WOODSTOX_CVE.to_string(), fix_set(&["5.4.0", "6.4.0"]))]),
                    1
                )
            ),
            (
                "5.0.3",
                (
                    BTreeMap::from([(
                        WOODSTOX_CVE.to_string(),
                        fix_set(&["5.0.3.rhlw-00001", "5.4.0", "6.4.0"])
                    )]),
                    1
                )
            ),
            ("5.0.3.rhlw-00001", (BTreeMap::new(), 0)),
            (
                "6.0.3",
                (
                    BTreeMap::from([(
                        WOODSTOX_CVE.to_string(),
                        fix_set(&["5.4.0", "6.0.3.rhlw-00001", "6.4.0"]),
                    )]),
                    1,
                ),
            ),
            (
                "6.2.2",
                (
                    BTreeMap::from([(
                        WOODSTOX_CVE.to_string(),
                        fix_set(&["5.4.0", "6.2.2.rhlw-00004", "6.4.0"]),
                    )]),
                    1,
                ),
            ),
        ])
    );

    Ok(())
}

/// The CVEs the Vulnerability list returns for `has_fix_versions=<value>`, walked page by page
/// (so the filter is checked against the paged total), checking no Lightwell record is listed.
async fn cves_with_fix_versions(app: &impl CallService, value: bool) -> BTreeSet<String> {
    let (ids, _) = paged(
        app,
        &format!("/api/v3/vulnerability?q=has_fix_versions%3D{value}"),
        "identifier",
    )
    .await;
    let ids = ids
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    assert!(
        !ids.iter().any(|id| lightwell_key(id)),
        "a Lightwell record must not be a catalog result: {ids:?}"
    );
    ids
}

/// Verifies that the `has_fix_versions` filter of the Vulnerability list agrees with the views:
/// CVE-2026-71290 has no upstream fix, but once the Lightwell records are loaded 5.6.1 is offered
/// `5.6.1.rhlw-00026` and `5.6.1.rhlw-00027` for it in every view, so the filter includes it,
/// in its items and paged total, for `true`, and no longer for `false`.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn httpclient5_has_fix_versions_follows_lightwell(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given the upstream records and the base SBOM
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_UPSTREAM).await?;
    ingest(ctx, HTTPCLIENT5, &["sbom_5_6_1.cdx.json"]).await?;
    let app = caller(ctx).await?;

    // Then only the CVE with an upstream fix has fix versions
    assert_eq!(
        cves_with_fix_versions(&app, true).await,
        set_of(["CVE-2026-64607"])
    );
    assert_eq!(
        cves_with_fix_versions(&app, false).await,
        set_of(["CVE-2026-71290"])
    );

    // When the Lightwell records are ingested
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_LIGHTWELL).await?;

    // Then the CVE fixed only by Lightwell builds has fix versions too, as the resolver offers
    assert_eq!(
        cves_with_fix_versions(&app, true).await,
        set_of(["CVE-2026-64607", "CVE-2026-71290"])
    );
    assert_eq!(cves_with_fix_versions(&app, false).await, set_of([]));
    let base = package_findings(
        &app,
        "pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1",
    )
    .await;
    assert_eq!(
        base["CVE-2026-71290"],
        fix_set(&["5.6.1.rhlw-00026", "5.6.1.rhlw-00027"])
    );

    Ok(())
}

/// Owned identifier sets, for comparisons.
fn set_of<'a>(items: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    items.into_iter().map(ToString::to_string).collect()
}

/// How a test derives the two HTTPClient5 records fixing CVE-2026-71290 from the real ones.
#[derive(Clone, Copy, Debug)]
enum Derivation {
    /// Unchanged: active, one base, a same-line fix, naming the CVE.
    Active,
    /// Withdrawn.
    Withdrawn,
    /// Two exact affected versions, so no single base.
    Ambiguous,
    /// No range, so the upstream link names the CVE without any fixed version.
    BareLink,
    /// A fixed version off the base's line.
    OffLine,
}

/// The records fixing CVE-2026-71290 (00026 and 00027), derived as `derivation` says.
async fn derived_71290_records(derivation: Derivation) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut result = Vec::new();
    for id in ["RHLW-2026-639f255bd180ae78", "RHLW-2026-90d30522143f301a"] {
        let mut record: Value = serde_json::from_slice(
            &trustify_test_context::document_bytes(&format!("{HTTPCLIENT5}/advisories/{id}.json"))
                .await?,
        )?;
        assert!(
            record["upstream"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|id| id == "CVE-2026-71290"),
            "{id} must name CVE-2026-71290"
        );
        let affected = &mut record["affected"][0];
        match derivation {
            Derivation::Active => {}
            Derivation::Withdrawn => record["withdrawn"] = "2026-12-01T00:00:00Z".into(),
            Derivation::Ambiguous => affected["versions"] = serde_json::json!(["5.6.0", "5.6.1"]),
            Derivation::BareLink => affected["ranges"] = serde_json::json!([]),
            Derivation::OffLine => {
                affected["ranges"][0]["events"][1]["fixed"] = "5.6.4".into();
            }
        }
        result.push(serde_json::to_vec(&record)?);
    }
    Ok(result)
}

/// Verifies that `has_fix_versions` counts a Lightwell fix only with the resolver's eligibility:
/// for CVE-2026-71290 (no upstream fix), the filter includes it exactly when the resolver offers
/// 5.6.1 a fix. Withdrawn, ambiguous, bare-link and off-line records supply none; the ordinary
/// fix of CVE-2026-64607 is unaffected and no record is ever a catalog result.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::active(Derivation::Active, true)]
#[case::withdrawn(Derivation::Withdrawn, false)]
#[case::ambiguous(Derivation::Ambiguous, false)]
#[case::bare_link(Derivation::BareLink, false)]
#[case::off_line(Derivation::OffLine, false)]
#[test_log::test(actix_web::test)]
async fn has_fix_versions_uses_resolver_eligibility(
    ctx: &TrustifyContext,
    #[case] derivation: Derivation,
    #[case] eligible: bool,
) -> anyhow::Result<()> {
    // Given the upstream records, the base SBOM and the derived records fixing CVE-2026-71290
    ingest(ctx, HTTPCLIENT5, &HTTPCLIENT5_UPSTREAM).await?;
    ingest(ctx, HTTPCLIENT5, &["sbom_5_6_1.cdx.json"]).await?;
    let app = caller(ctx).await?;
    for record in derived_71290_records(derivation).await? {
        let result: Value = app
            .call_and_read_body_json(
                TestRequest::post()
                    .uri("/api/v3/advisory")
                    .set_payload(record)
                    .to_request(),
            )
            .await;
        assert!(result["id"].is_string(), "{derivation:?}: {result:#}");
    }

    // When the filter is evaluated
    let with_fix = cves_with_fix_versions(&app, true).await;
    let without_fix = cves_with_fix_versions(&app, false).await;

    // Then it includes CVE-2026-71290 exactly for an eligible record
    let mut expected_with = set_of(["CVE-2026-64607"]);
    let mut expected_without = set_of([]);
    if eligible {
        expected_with.insert("CVE-2026-71290".to_string());
    } else {
        expected_without.insert("CVE-2026-71290".to_string());
    }
    assert_eq!(with_fix, expected_with, "{derivation:?}");
    assert_eq!(without_fix, expected_without, "{derivation:?}");

    // And it agrees with what the resolver offers the base
    let base = package_findings(
        &app,
        "pkg:maven/org.apache.httpcomponents.client5/httpclient5@5.6.1",
    )
    .await;
    assert_eq!(
        base.get("CVE-2026-71290")
            .is_some_and(|fixes| !fixes.is_empty()),
        eligible,
        "{derivation:?}: resolver offers {base:?}"
    );

    Ok(())
}

/// The affected CVEs of one package version, each with its Lightwell fixes, read from
/// `GET /api/v3/purl/{purl}`, checking that no Lightwell record is reported as a vulnerability.
async fn package_findings(
    app: &impl CallService,
    purl: &str,
) -> BTreeMap<String, BTreeSet<String>> {
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/purl/{}", urlencoding::encode(purl)))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for status in details["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|advisory| advisory["status"].as_array().into_iter().flatten())
    {
        let id = status["vulnerability"]["identifier"]
            .as_str()
            .unwrap_or_default();
        assert!(
            !id.starts_with("RHLW-"),
            "a Lightwell record must not be reported as a vulnerability of {purl}: {id}"
        );
        if status["status"] != "affected" {
            continue;
        }
        result.entry(id.to_string()).or_default().extend(
            status["fixed_versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|version| version.contains("rhlw"))
                .map(ToString::to_string),
        );
    }
    result
}

/// Expected package findings: CVE → Lightwell fixes.
fn expected<'a>(
    findings: impl IntoIterator<Item = (&'a str, &'a [&'a str])>,
) -> BTreeMap<String, BTreeSet<String>> {
    findings
        .into_iter()
        .map(|(cve, fixes)| {
            (
                cve.to_string(),
                fixes.iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

/// Verifies that the package view of each Woodstox version agrees with its SBOM view: 5.0.2
/// affected without a Lightwell fix, 5.0.3 affected with only `5.0.3.rhlw-00001`, and the
/// installed build not affected.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn woodstox_package_views(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, all three Woodstox Lightwell records, and the SBOMs
    ingest(
        ctx,
        WOODSTOX,
        &[
            "advisories/CVE-2022-40152.cve.json",
            "advisories/GHSA-3f7h-mf4q-vrm4.json",
            "advisories/RHLW-2026-dd8ed0b211be109b.json",
            "advisories/RHLW-2026-403d1e66c95ef9bb.json",
            "advisories/RHLW-2026-36d9ed0bb47c794f.json",
            "sbom_5_0_2.cdx.json",
            "sbom_5_0_3.cdx.json",
            "sbom_5_0_3_rhlw_00001.cdx.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let purl = |version: &str| format!("pkg:maven/com.fasterxml.woodstox/woodstox-core@{version}");

    // When each package version is read
    let b502 = package_findings(&app, &purl("5.0.2")).await;
    let b503 = package_findings(&app, &purl("5.0.3")).await;
    let build = package_findings(&app, &purl("5.0.3.rhlw-00001")).await;

    // Then each matches the SBOM view
    assert_eq!(b502, expected([(WOODSTOX_CVE, &[][..])]));
    assert_eq!(b503, expected([(WOODSTOX_CVE, &["5.0.3.rhlw-00001"][..])]));
    assert_eq!(build, expected([]));

    Ok(())
}

/// Verifies that the package view of each Jackson version agrees with its SBOM view: all five on
/// 2.17.3 with their same-line fixes, only CVE-2026-68498 on 00005 (fixed by 00006), none on
/// 00006.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_package_views(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, the derived fifth record, both Lightwell records and the SBOMs
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "derived/TRUSTIFY-TEST-2026-68498.osv.json",
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
            "sbom_2_17_3.cdx.json",
            "sbom_2_17_3_rhlw_00005.cdx.json",
            "sbom_2_17_3_rhlw_00006.cdx.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let purl =
        |version: &str| format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{version}");

    // When each package version is read
    let base = package_findings(&app, &purl("2.17.3")).await;
    let b00005 = package_findings(&app, &purl("2.17.3.rhlw-00005")).await;
    let b00006 = package_findings(&app, &purl("2.17.3.rhlw-00006")).await;

    // Then each matches the SBOM view
    let both = &["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"][..];
    let last = &["2.17.3.rhlw-00006"][..];
    assert_eq!(
        base,
        expected(
            JACKSON_FOUR
                .iter()
                .map(|cve| (*cve, both))
                .chain([(JACKSON_FIFTH, last)])
        )
    );
    assert_eq!(b00005, expected([(JACKSON_FIFTH, last)]));
    assert_eq!(b00006, expected([]));

    Ok(())
}

/// The SBOMs that `GET /api/v3/vulnerability/{id}` reports as affected, each with the versions
/// of its affected packages, merged over the advisories.
async fn vulnerability_affected_packages(
    app: &impl CallService,
    id: &str,
) -> BTreeMap<String, BTreeSet<String>> {
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/vulnerability/{id}"))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for sbom in details["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|advisory| advisory["sboms"].as_array().into_iter().flatten())
    {
        let Some(affected) = sbom["purl_statuses"]["affected"].as_array() else {
            continue;
        };
        let versions = result
            .entry(sbom["id"].as_str().unwrap_or_default().to_string())
            .or_default();
        for package in affected {
            let purl = package["purl"].as_str().unwrap_or_default();
            let version = purl.split_once('@').map_or("", |(_, rest)| {
                rest.split_once('?').map_or(rest, |(version, _)| version)
            });
            versions.insert(version.to_string());
        }
    }
    result
}

/// The IDs of the SBOMs that `GET /api/v3/vulnerability/{id}` reports as affected.
async fn vulnerability_affected_sboms(app: &impl CallService, id: &str) -> BTreeSet<String> {
    vulnerability_affected_packages(app, id)
        .await
        .into_keys()
        .collect()
}

/// The identifiers and total that a list endpoint returns for a search query.
async fn search(app: &impl CallService, entity: &str, query: &str) -> (BTreeSet<String>, u64) {
    let list: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!(
                    "/api/v3/{entity}?q={}&limit=100&total=true",
                    urlencoding::encode(query)
                ))
                .to_request(),
        )
        .await;
    let ids = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["identifier"].as_str())
        .map(ToString::to_string)
        .collect();
    (ids, list["total"].as_u64().unwrap_or_default())
}

/// SBOM IDs as the vulnerability view reports them.
fn sbom_ids<'a>(ids: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    ids.into_iter().map(|id| format!("urn:uuid:{id}")).collect()
}

/// Verifies the Woodstox CVE view and Search: the CVE lists 5.0.2, 5.0.3 and the mixed SBOM as
/// affected but not the installed build; Vulnerability search and detail never report a Lightwell
/// record, while Advisory search still finds all three.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn woodstox_vulnerability_views_and_search(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, all three Woodstox Lightwell records, and the SBOMs
    ingest(
        ctx,
        WOODSTOX,
        &[
            "advisories/CVE-2022-40152.cve.json",
            "advisories/GHSA-3f7h-mf4q-vrm4.json",
            "advisories/RHLW-2026-dd8ed0b211be109b.json",
            "advisories/RHLW-2026-403d1e66c95ef9bb.json",
            "advisories/RHLW-2026-36d9ed0bb47c794f.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let b502 = ingest_sbom(ctx, WOODSTOX, "sbom_5_0_2.cdx.json").await?;
    let b503 = ingest_sbom(ctx, WOODSTOX, "sbom_5_0_3.cdx.json").await?;
    ingest_sbom(ctx, WOODSTOX, "sbom_5_0_3_rhlw_00001.cdx.json").await?;
    let mixed = ingest_sbom(ctx, WOODSTOX, "sbom_mixed_5_0_2_5_0_3.cdx.json").await?;

    // When the CVE is read, then the installed build is not among its affected SBOMs
    assert_eq!(
        vulnerability_affected_sboms(&app, WOODSTOX_CVE).await,
        sbom_ids([&b502, &b503, &mixed])
    );

    // And the Vulnerability list never contains a Lightwell record, in items or total
    let records = set([
        "RHLW-2026-dd8ed0b211be109b",
        "RHLW-2026-403d1e66c95ef9bb",
        "RHLW-2026-36d9ed0bb47c794f",
    ]);
    let (ids, total) = search(&app, "vulnerability", "RHLW").await;
    assert_eq!((ids, total), (BTreeSet::new(), 0));
    let (ids, total) = search(&app, "vulnerability", "").await;
    assert_eq!(ids, BTreeSet::from([WOODSTOX_CVE.to_string()]));
    assert_eq!(total, 1);

    // And a Lightwell record is not found as a vulnerability
    for record in &records {
        let response = app
            .call_service(
                TestRequest::get()
                    .uri(&format!("/api/v3/vulnerability/{record}"))
                    .to_request(),
            )
            .await;
        assert_eq!(
            response.status(),
            actix_web::http::StatusCode::NOT_FOUND,
            "{record}"
        );
    }

    // And Advisory search still finds every Lightwell record
    let (ids, total) = search(&app, "advisory", "RHLW").await;
    assert_eq!(
        ids.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        records
    );
    assert_eq!(total, 3);

    Ok(())
}

/// Verifies the Jackson CVE views per component: a CVE whose earliest fix is 00005 lists only
/// the 2.17.3 SBOMs; CVE-2026-68498 lists 2.17.3 and 00005, never 00006. In the mixed 00005+00006
/// SBOM, CVE-2026-68498 lists it once with only 00005 affected and the other four do not list it;
/// adding upstream 2.17.3 restores those four only on that component.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_vulnerability_views(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, the derived fifth record, both Lightwell records and the SBOMs
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "derived/TRUSTIFY-TEST-2026-68498.osv.json",
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let base = ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?;
    let b00005 = ingest_sbom(ctx, JACKSON, "sbom_2_17_3_rhlw_00005.cdx.json").await?;
    ingest_sbom(ctx, JACKSON, "sbom_2_17_3_rhlw_00006.cdx.json").await?;
    let mixed = ingest_sbom(ctx, JACKSON, "sbom_mixed_rhlw_00005_00006.cdx.json").await?;
    let mixed_base =
        ingest_sbom(ctx, JACKSON, "sbom_mixed_2_17_3_rhlw_00005_00006.cdx.json").await?;
    let id = |sbom: &String| format!("urn:uuid:{sbom}");
    let versions =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(ToString::to_string).collect() };

    // When each CVE is read, then the affected SBOMs and packages match the SBOM views
    for cve in JACKSON_FOUR {
        assert_eq!(
            vulnerability_affected_packages(&app, cve).await,
            BTreeMap::from([
                (id(&base), versions(&["2.17.3"])),
                (id(&mixed_base), versions(&["2.17.3"])),
            ]),
            "{cve}"
        );
    }
    assert_eq!(
        vulnerability_affected_packages(&app, JACKSON_FIFTH).await,
        BTreeMap::from([
            (id(&base), versions(&["2.17.3"])),
            (id(&b00005), versions(&["2.17.3.rhlw-00005"])),
            (id(&mixed), versions(&["2.17.3.rhlw-00005"])),
            (id(&mixed_base), versions(&["2.17.3", "2.17.3.rhlw-00005"])),
        ])
    );

    // And the Vulnerability list holds exactly the five CVEs
    let (ids, total) = search(&app, "vulnerability", "").await;
    assert_eq!(
        ids.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        JACKSON_FOUR.into_iter().chain([JACKSON_FIFTH]).collect()
    );
    assert_eq!(total, 5);

    Ok(())
}

/// Per SBOM ID, the package versions `GET /api/v3/vulnerability/{id}` lists under each status
/// (Related SBOMs), merged over the advisories.
async fn vulnerability_sbom_statuses(
    app: &impl CallService,
    id: &str,
) -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/vulnerability/{id}"))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeMap<String, BTreeSet<String>>>::new();
    for sbom in details["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|advisory| advisory["sboms"].as_array().into_iter().flatten())
    {
        let statuses = result
            .entry(sbom["id"].as_str().unwrap_or_default().to_string())
            .or_default();
        for (status, packages) in sbom["purl_statuses"].as_object().into_iter().flatten() {
            let versions = statuses.entry(status.clone()).or_default();
            for package in packages.as_array().into_iter().flatten() {
                let purl = package["purl"].as_str().unwrap_or_default();
                let version = purl.split_once('@').map_or("", |(_, rest)| {
                    rest.split_once('?').map_or(rest, |(version, _)| version)
                });
                versions.insert(version.to_string());
            }
        }
    }
    result
}

/// Statuses → versions, for comparisons.
fn statuses<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a [&'a str])>,
) -> BTreeMap<String, BTreeSet<String>> {
    items
        .into_iter()
        .map(|(status, versions)| (status.to_string(), set_of(versions.iter().copied())))
        .collect()
}

/// Verifies Related SBOMs on the CVE details with the mixed Jackson SBOM (00005 and 00006): for
/// CVE-2026-68498 the SBOM lists 00005 as affected and 00006 as fixed, and counts as one affected
/// SBOM; for CVE-2026-18401 both builds are fixed, so the SBOM is listed as fixed but is not an
/// affected SBOM. The base SBOM, which only could install a fix, gets no fixed relationship;
/// upstream fixed relationships stay; and the 00006 record, which does not name CVE-2026-18401,
/// does not become its related advisory through the inherited fix.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_related_sboms_list_lightwell_resolutions_as_fixed(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given the upstream records, the derived fifth record, and the base and mixed SBOMs
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(ctx, JACKSON, &["derived/TRUSTIFY-TEST-2026-68498.osv.json"]).await?;
    let app = caller(ctx).await?;
    let base = format!(
        "urn:uuid:{}",
        ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?
    );
    let mixed = format!(
        "urn:uuid:{}",
        ingest_sbom(ctx, JACKSON, "sbom_mixed_rhlw_00005_00006.cdx.json").await?
    );
    let mut before = BTreeMap::new();
    for cve in ["CVE-2026-18401", JACKSON_FIFTH] {
        before.insert(cve, vulnerability_sbom_statuses(&app, cve).await);
    }
    let (b5, b6) = ("2.17.3.rhlw-00005", "2.17.3.rhlw-00006");
    assert_eq!(
        before["CVE-2026-18401"][&mixed],
        statuses([("affected", &[b5, b6][..])]),
        "upstream baseline"
    );

    // When the Lightwell records are ingested
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;

    // Then CVE-2026-68498 lists the mixed SBOM once: 00005 affected, 00006 fixed
    let fifth = vulnerability_sbom_statuses(&app, JACKSON_FIFTH).await;
    assert_eq!(
        fifth[&mixed],
        statuses([("affected", &[b5][..]), ("fixed", &[b6][..])])
    );
    assert_eq!(fifth[&base], statuses([("affected", &["2.17.3"][..])]));
    assert_eq!(
        vulnerability_affected_sboms(&app, JACKSON_FIFTH).await,
        set_of([base.as_str(), mixed.as_str()])
    );

    // And CVE-2026-18401 lists both builds as fixed, so the SBOM is not an affected one, while the
    // base, which has a fix available but not installed, stays affected only
    let first = vulnerability_sbom_statuses(&app, "CVE-2026-18401").await;
    assert_eq!(first[&mixed], statuses([("fixed", &[b5, b6][..])]));
    assert_eq!(first[&base], statuses([("affected", &["2.17.3"][..])]));
    assert_eq!(
        vulnerability_affected_sboms(&app, "CVE-2026-18401").await,
        set_of([base.as_str()])
    );

    // And every upstream fixed relationship is kept
    for (cve, before) in &before {
        let after = vulnerability_sbom_statuses(&app, cve).await;
        for (sbom, statuses) in before {
            let fixed = statuses.get("fixed").cloned().unwrap_or_default();
            let kept = after
                .get(sbom)
                .and_then(|s| s.get("fixed"))
                .cloned()
                .unwrap_or_default();
            assert!(
                fixed.is_subset(&kept),
                "{cve} {sbom}: {fixed:?} vs {kept:?}"
            );
        }
    }

    // And the inherited fix does not make the 00006 record a related advisory of CVE-2026-18401
    let related = vulnerability_advisories(&app, "CVE-2026-18401")
        .await
        .iter()
        .filter_map(|advisory| advisory["identifier"].as_str().map(ToString::to_string))
        .collect::<BTreeSet<_>>();
    assert!(
        related.contains("RHLW-2026-7dcb1a44e2edeb0e"),
        "{related:?}"
    );
    assert!(
        !related.contains("RHLW-2026-18cc190ee66fb1ed"),
        "{related:?}"
    );

    Ok(())
}

const LOGBACK: &str = "scenarios/lightwell_crossbranch_per_cve_logback";

/// Verifies the unlisted Logback build `1.5.16.rhlw-00022`: it carries the `1.5.16.rhlw-00002`
/// fix for CVE-2026-10532, so only CVE-2026-1225 (named only by a record on base 1.5.18) remains
/// affected, and the CVE-2026-10532 details list its SBOM as fixed while the base SBOM stays the
/// only affected one. Versions that look similar but whose prefix or flavor no active record
/// establishes keep both findings without Lightwell fixes.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn logback_unlisted_build_carries_the_line_fix(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, both Lightwell records and the base and 00022 SBOMs
    ingest(
        ctx,
        LOGBACK,
        &[
            "advisories/CVE-2026-10532.cve.json",
            "advisories/GHSA-jhq6-gfmj-v8fx.json",
            "advisories/CVE-2026-1225.cve.json",
            "advisories/GHSA-qqpg-mvqg-649v.json",
            "advisories/RHLW-2026-666a4e7d1066f856.json",
            "advisories/RHLW-2026-730f8211b080b586.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let base = ingest_sbom(ctx, LOGBACK, "sbom_1_5_16.cdx.json").await?;
    let build = ingest_sbom(ctx, LOGBACK, "sbom_1_5_16_rhlw_00022.cdx.json").await?;

    // Then the base keeps both, offered 00002 for CVE-2026-10532 only
    let findings = sbom_findings(&app, &base).await;
    assert_eq!(findings.cves(), set(["CVE-2026-10532", "CVE-2026-1225"]));
    assert_eq!(findings.fixes("CVE-2026-10532"), set(["1.5.16.rhlw-00002"]));
    assert_eq!(findings.fixes("CVE-2026-1225"), set([]));

    // And 00022 keeps only CVE-2026-1225, with no Lightwell fix
    let findings = sbom_findings(&app, &build).await;
    assert_eq!(findings.cves(), set(["CVE-2026-1225"]));
    assert_eq!(findings.fixes("CVE-2026-1225"), set([]));
    assert_eq!(sbom_list_count(&app, &build).await, 1);

    // And CVE-2026-10532 lists 00022 as fixed and only the base as affected
    let (base_id, build_id) = (format!("urn:uuid:{base}"), format!("urn:uuid:{build}"));
    let related = vulnerability_sbom_statuses(&app, "CVE-2026-10532").await;
    assert_eq!(related[&base_id], statuses([("affected", &["1.5.16"][..])]));
    assert_eq!(
        related[&build_id],
        statuses([("fixed", &["1.5.16.rhlw-00022"][..])])
    );
    assert_eq!(
        vulnerability_affected_sboms(&app, "CVE-2026-10532").await,
        set_of([base_id.as_str()])
    );
    assert_eq!(
        vulnerability_affected_sboms(&app, "CVE-2026-1225").await,
        set_of([base_id.as_str(), build_id.as_str()])
    );

    // And similar-looking versions on no established line keep both, without Lightwell fixes
    let purl = |version: &str| format!("pkg:maven/ch.qos.logback/logback-core@{version}");
    let both = expected([("CVE-2026-10532", &[][..]), ("CVE-2026-1225", &[][..])]);
    let requested = [
        purl("1.5.16.rhlw-00022"),
        purl("1.5.16.redhat-00022"),
        purl("1.5.16.android-rhlw-00022"),
    ];
    assert_eq!(
        analyze_v3(&app, &requested, false).await,
        BTreeMap::from([
            (requested[0].clone(), expected([("CVE-2026-1225", &[][..])])),
            (requested[1].clone(), both.clone()),
            (requested[2].clone(), both),
        ])
    );

    Ok(())
}

const AWSCLI: &str = "scenarios/lightwell_crossbranch_awscli";
const AWSCLI_CVES: [&str; 2] = ["CVE-2026-13769", "CVE-2026-18654"];

/// Verifies AWS CLI 1.42.61: both CVEs before and after Lightwell ingestion, each gaining
/// `1.42.61+rhlw.1`, in the SBOM, SBOM list and package views.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn awscli_base_gains_its_fix(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records and the SBOM
    ingest(
        ctx,
        AWSCLI,
        &[
            "advisories/CVE-2026-13769.cve.json",
            "advisories/CVE-2026-18654.cve.json",
            "advisories/GHSA-wfp6-f47h-hxc3.json",
            "advisories/GHSA-hqvf-45jj-mccq.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let sbom = ingest_sbom(ctx, AWSCLI, "sbom_1_42_61.cdx.json").await?;
    let purl = "pkg:pypi/awscli@1.42.61";

    // Then both CVEs are found, without a Lightwell fix
    let findings = sbom_findings(&app, &sbom).await;
    assert_eq!(findings.cves(), set(AWSCLI_CVES));
    for cve in AWSCLI_CVES {
        assert_eq!(findings.fixes(cve), set([]), "{cve}");
    }
    assert_eq!(sbom_list_count(&app, &sbom).await, 2);
    assert_eq!(
        package_findings(&app, purl).await,
        expected(AWSCLI_CVES.map(|cve| (cve, &[][..])))
    );

    // When the Lightwell record for base 1.42.61 is ingested
    ingest(ctx, AWSCLI, &["advisories/RHLW-2026-0312b1cf47b59afa.json"]).await?;

    // Then both CVEs remain, each gaining the same-base build
    let fix = &["1.42.61+rhlw.1"][..];
    let findings = sbom_findings(&app, &sbom).await;
    assert_eq!(findings.cves(), set(AWSCLI_CVES));
    for cve in AWSCLI_CVES {
        assert_eq!(findings.fixes(cve), set(fix.iter().copied()), "{cve}");
    }
    assert_eq!(sbom_list_count(&app, &sbom).await, 2);
    assert_eq!(
        package_findings(&app, purl).await,
        expected(AWSCLI_CVES.map(|cve| (cve, fix)))
    );

    Ok(())
}

/// The distinct test ID of the CVE-less record derived from `RHLW-2026-0312b1cf47b59afa`.
const CVE_LESS_RECORD: &str = "RHLW-TEST-2026-cveless00001";

/// A Lightwell record that names no CVE, derived in memory from the real AWS CLI record
/// `RHLW-2026-0312b1cf47b59afa`: a distinct ID and no `CVE-…` upstream entry, keeping its GHSA
/// references, base 1.42.61 and fix `1.42.61+rhlw.1`.
async fn cve_less_record() -> anyhow::Result<Vec<u8>> {
    let mut record: Value = serde_json::from_slice(
        &trustify_test_context::document_bytes(&format!(
            "{AWSCLI}/advisories/RHLW-2026-0312b1cf47b59afa.json"
        ))
        .await?,
    )?;
    record["id"] = CVE_LESS_RECORD.into();
    let upstream = record["upstream"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|id| !id.as_str().unwrap_or_default().starts_with("CVE-"))
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        upstream,
        [
            Value::from("GHSA-wfp6-f47h-hxc3"),
            Value::from("GHSA-hqvf-45jj-mccq")
        ]
    );
    record["upstream"] = upstream.into();
    Ok(serde_json::to_vec(&record)?)
}

/// Verifies that a Lightwell record naming no CVE, uploaded through `POST /api/v3/advisory`,
/// stays retrievable as an advisory but creates no vulnerability and neither adds a fix to nor
/// clears the independently established AWS CLI CVEs, on the base 1.42.61 or on its own fix
/// `1.42.61+rhlw.1`. As a control, the real record naming both CVEs does both.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn cve_less_record_is_an_advisory_without_effect(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given the upstream records and the SBOM, with both CVEs established on 1.42.61
    ingest(
        ctx,
        AWSCLI,
        &[
            "advisories/CVE-2026-13769.cve.json",
            "advisories/CVE-2026-18654.cve.json",
            "advisories/GHSA-wfp6-f47h-hxc3.json",
            "advisories/GHSA-hqvf-45jj-mccq.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let sbom = ingest_sbom(ctx, AWSCLI, "sbom_1_42_61.cdx.json").await?;
    let base = "pkg:pypi/awscli@1.42.61".to_string();
    let build = "pkg:pypi/awscli@1.42.61+rhlw.1".to_string();
    let requested = [base.clone(), build.clone()];
    let unfixed = expected(AWSCLI_CVES.map(|cve| (cve, &[][..])));
    let before = analyze_v3(&app, &requested, false).await;
    assert_eq!(
        before,
        BTreeMap::from([
            (base.clone(), unfixed.clone()),
            (build.clone(), unfixed.clone())
        ])
    );

    // When the CVE-less record is uploaded through the advisory endpoint
    let result: Value = app
        .call_and_read_body_json(
            TestRequest::post()
                .uri("/api/v3/advisory")
                .set_payload(cve_less_record().await?)
                .to_request(),
        )
        .await;
    assert_eq!(result["document_id"], CVE_LESS_RECORD);

    // Then the advisory is retrievable by search and by ID, listing no vulnerability
    let list: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/advisory?q={CVE_LESS_RECORD}"))
                .to_request(),
        )
        .await;
    assert_eq!(list["items"].as_array().map(Vec::len), Some(1), "{list:#}");
    let uuid = list["items"][0]["uuid"].as_str().unwrap_or_default();
    let advisory: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/advisory/{uuid}"))
                .to_request(),
        )
        .await;
    assert_eq!(advisory["identifier"], CVE_LESS_RECORD);
    assert_eq!(advisory["vulnerabilities"], Value::Array(vec![]));

    // And it creates no vulnerability
    let response = app
        .call_service(
            TestRequest::get()
                .uri(&format!("/api/v3/vulnerability/{CVE_LESS_RECORD}"))
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), actix_web::http::StatusCode::NOT_FOUND);
    let (ids, _) = search(&app, "vulnerability", "RHLW").await;
    assert_eq!(ids, BTreeSet::new());

    // And the CVEs are neither given a fix on the base nor cleared on the record's own fix
    let findings = sbom_findings(&app, &sbom).await;
    assert_eq!(findings.cves(), set(AWSCLI_CVES));
    for cve in AWSCLI_CVES {
        assert_eq!(findings.fixes(cve), set([]), "{cve}");
    }
    assert_eq!(sbom_list_count(&app, &sbom).await, 2);
    assert_eq!(package_findings(&app, &base).await, unfixed);
    assert_eq!(analyze_v3(&app, &requested, false).await, before);

    // When (control) the real record naming both CVEs is ingested
    ingest(ctx, AWSCLI, &["advisories/RHLW-2026-0312b1cf47b59afa.json"]).await?;

    // Then the base gains the fix and the fixing build is cleared
    let fix = &["1.42.61+rhlw.1"][..];
    assert_eq!(
        analyze_v3(&app, &requested, false).await,
        BTreeMap::from([(base, expected(AWSCLI_CVES.map(|cve| (cve, fix))))])
    );

    Ok(())
}

const DEBEZIUM: &str = "scenarios/lightwell_rh_csaf_agree_debezium_3_6";

/// Every status of `GET /sbom/{id}/advisory` as comparable text: advisory issuer and identifier,
/// vulnerability, status, context, affected package versions and fixed versions.
async fn sbom_statuses(app: &impl CallService, sbom_id: &str) -> BTreeSet<String> {
    let advisories: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                .to_request(),
        )
        .await;
    let strings = |value: &Value, field: &str| {
        let mut items = value
            .as_array()
            .into_iter()
            .flatten()
            .map(|item| match field {
                "" => item.as_str().unwrap_or_default().to_string(),
                _ => item[field].as_str().unwrap_or_default().to_string(),
            })
            .collect::<Vec<_>>();
        items.sort();
        items.join(",")
    };
    let mut result = BTreeSet::new();
    for advisory in advisories.as_array().into_iter().flatten() {
        for status in advisory["status"].as_array().into_iter().flatten() {
            result.insert(format!(
                "{} {} {} {} {} [{}] [{}]",
                advisory["issuer"]["name"].as_str().unwrap_or("-"),
                advisory["identifier"].as_str().unwrap_or_default(),
                status["identifier"].as_str().unwrap_or_default(),
                status["status"].as_str().unwrap_or_default(),
                status["context"],
                strings(&status["packages"], "version"),
                strings(&status["fixed_versions"], ""),
            ));
        }
    }
    result
}

/// The `(identifier, document_id)` of every advisory with a status for `cve` in an SBOM.
async fn advisory_identities(
    app: &impl CallService,
    sbom_id: &str,
    cve: &str,
) -> BTreeSet<(String, String)> {
    let advisories: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{sbom_id}/advisory"))
                .to_request(),
        )
        .await;
    advisories
        .as_array()
        .into_iter()
        .flatten()
        .filter(|advisory| {
            advisory["status"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|status| status["identifier"] == cve)
        })
        .map(|advisory| {
            let field = |name: &str| advisory[name].as_str().unwrap_or_default().to_string();
            (field("identifier"), field("document_id"))
        })
        .collect()
}

/// The three upstream CVEs of the Debezium MariaDB rebuild `3.5.3.redhat-00001`.
const DEBEZIUM_CVES: [&str; 3] = ["CVE-2026-55856", "CVE-2026-55857", "CVE-2026-55858"];

/// Verifies that Lightwell records on base 3.5.8 have no effect on the Red Hat MariaDB rebuilds
/// of the real Debezium 3.6 SBOM: every SBOM status (including the Red Hat CSAF assessment), the
/// SBOM list count (three distinct CVEs over the jar and pom artifacts) and the package view of
/// each exact qualified PURL are unchanged.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn debezium_rebuilds_have_no_lightwell_effects(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, the Red Hat CSAF VEX and the SBOM
    ingest(
        ctx,
        DEBEZIUM,
        &[
            "advisories/CVE-2026-55856.cve.json",
            "advisories/CVE-2026-55857.cve.json",
            "advisories/CVE-2026-55858.cve.json",
            "advisories/GHSA-g9jj-cgmh-9f38.json",
            "advisories/GHSA-qxvw-fvwx-5cp7.json",
            "advisories/GHSA-xvr9-35cr-46v9.json",
            "advisories/rhsa-cve-2026-55856.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let sbom = ingest_sbom(ctx, DEBEZIUM, "rhint-debezium-3.6.spdx.json").await?;
    let purls = [
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=jar",
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=pom",
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=jar",
    ];
    // Each PURL: the 3.5.3 jar and pom are affected by the three CVEs, without a Lightwell fix;
    // the 3.5.9 jar is not affected
    let affected = expected(DEBEZIUM_CVES.map(|cve| (cve, &[][..])));
    let per_purl = [affected.clone(), affected, BTreeMap::new()];

    let statuses = sbom_statuses(&app, &sbom).await;
    let mut packages = Vec::new();
    for purl in purls {
        packages.push(package_findings(&app, purl).await);
    }
    // The SBOM counts three distinct CVEs, not one per affected artifact
    assert_eq!(sbom_list_count(&app, &sbom).await, 3);
    for ((purl, found), wanted) in purls.iter().zip(&packages).zip(&per_purl) {
        assert_eq!(found, wanted, "{purl} before Lightwell");
    }
    // The Red Hat assessment of the rebuild is present before Lightwell ingestion
    assert!(
        statuses
            .iter()
            .any(|s| s.starts_with("Red Hat") && s.contains("CVE-2026-55856 affected")),
        "{statuses:#?}"
    );
    // And CVE-2026-55856 is provided by the GHSA and the Red Hat CSAF, whose identifier is the
    // publisher namespace and tracking ID, with the bare tracking ID as its document ID. The CVE
    // record names only a product (no `collectionURL`), so it provides no package finding.
    assert_eq!(
        advisory_identities(&app, &sbom, "CVE-2026-55856").await,
        BTreeSet::from([
            (
                "GHSA-g9jj-cgmh-9f38".to_string(),
                "GHSA-g9jj-cgmh-9f38".to_string()
            ),
            (
                "https://www.redhat.com/#CVE-2026-55856".to_string(),
                "CVE-2026-55856".to_string()
            ),
        ])
    );

    // When both Lightwell records for base 3.5.8 are ingested
    ingest(
        ctx,
        DEBEZIUM,
        &[
            "advisories/RHLW-2026-7e41b237dd570c9f.json",
            "advisories/RHLW-2026-960f6729dc0b7204.json",
        ],
    )
    .await?;

    // Then nothing changes for the rebuilds: both affected artifacts stay visible, still three CVEs
    assert_eq!(sbom_statuses(&app, &sbom).await, statuses);
    assert_eq!(sbom_list_count(&app, &sbom).await, 3);
    for (purl, wanted) in purls.iter().zip(&per_purl) {
        assert_eq!(
            &package_findings(&app, purl).await,
            wanted,
            "{purl} after Lightwell"
        );
    }

    Ok(())
}

/// The vulnerability identifiers that the Advisory list, Advisory search and Advisory detail
/// report for one advisory, checking that the record key is the advisory ID only.
async fn advisory_vulnerabilities(
    app: &impl CallService,
    identifier: &str,
) -> [BTreeSet<String>; 3] {
    let ids = |vulnerabilities: &Value| -> BTreeSet<String> {
        vulnerabilities
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v["identifier"].as_str())
            .map(ToString::to_string)
            .collect()
    };
    let find = |list: Value| -> Value {
        list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|item| item["identifier"] == identifier)
            .cloned()
            .unwrap_or_else(|| panic!("advisory {identifier} missing: {list:#}"))
    };

    let list: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri("/api/v3/advisory?limit=100")
                .to_request(),
        )
        .await;
    let listed = find(list);
    let searched = find(
        app.call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/advisory?q={identifier}&limit=100"))
                .to_request(),
        )
        .await,
    );
    let uuid = listed["uuid"].as_str().unwrap_or_default();
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/advisory/{uuid}"))
                .to_request(),
        )
        .await;
    assert_eq!(details["identifier"], identifier);

    let result = [
        ids(&listed["vulnerabilities"]),
        ids(&searched["vulnerabilities"]),
        ids(&details["vulnerabilities"]),
    ];
    for vulnerabilities in &result {
        assert!(
            !vulnerabilities.iter().any(|id| lightwell_key(id)),
            "advisory {identifier} reports a record key as a vulnerability: {vulnerabilities:?}"
        );
    }
    // Referenced CVEs carry no score from the record
    for vulnerability in details["vulnerabilities"].as_array().into_iter().flatten() {
        assert_eq!(
            vulnerability["scores"],
            Value::Array(vec![]),
            "{vulnerability:#}"
        );
    }
    result
}

/// Whether an identifier is a Lightwell record key.
fn lightwell_key(id: &str) -> bool {
    id.starts_with("RHLW-")
}

/// Verifies the Advisory views of Lightwell records: the RHLW ID stays the advisory ID, and its
/// vulnerabilities are the CVEs the record names, with no score: four for the 00005 record, only
/// CVE-2026-68498 for the 00006 record (which does not inherit the earlier references), and the
/// CVE references of a record whose upstream records are not loaded.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn lightwell_advisories_list_their_references(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the Jackson upstream records and both Lightwell records, and an HTTPClient5 record
    // without its upstream records
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    ingest(
        ctx,
        HTTPCLIENT5,
        &["advisories/RHLW-2026-639f255bd180ae78.json"],
    )
    .await?;
    let app = caller(ctx).await?;

    // When each record's advisory is read through the list, search and detail
    let b00005 = advisory_vulnerabilities(&app, "RHLW-2026-7dcb1a44e2edeb0e").await;
    let b00006 = advisory_vulnerabilities(&app, "RHLW-2026-18cc190ee66fb1ed").await;
    let httpclient5 = advisory_vulnerabilities(&app, "RHLW-2026-639f255bd180ae78").await;

    // Then each view lists exactly the CVEs the record names
    let four = JACKSON_FOUR
        .map(ToString::to_string)
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(b00005, [four.clone(), four.clone(), four]);
    let fifth = BTreeSet::from([JACKSON_FIFTH.to_string()]);
    assert_eq!(b00006, [fifth.clone(), fifth.clone(), fifth]);
    let [listed, searched, details] = httpclient5;
    assert!(
        !listed.is_empty() && listed.iter().all(|id| id.starts_with("CVE-")),
        "{listed:?}"
    );
    assert_eq!(searched, listed);
    assert_eq!(details, listed);

    Ok(())
}

/// Affected findings per requested PURL from `POST /api/v3/vulnerability/analyze`: CVE → the
/// Lightwell fixes of its affected statuses. No Lightwell record may be reported.
async fn analyze_v3(
    app: &impl CallService,
    purls: &[String],
    include_resolved: bool,
) -> BTreeMap<String, BTreeMap<String, BTreeSet<String>>> {
    let response: Value = app
        .call_and_read_body_json(
            TestRequest::post()
                .uri("/api/v3/vulnerability/analyze")
                .set_json(serde_json::json!({"purls": purls, "include_resolved": include_resolved}))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeMap<String, BTreeSet<String>>>::new();
    for (purl, entry) in response.as_object().into_iter().flatten() {
        for detail in entry["details"].as_array().into_iter().flatten() {
            let id = detail["identifier"].as_str().unwrap_or_default();
            assert!(
                !lightwell_key(id),
                "v3 reports a record key for {purl}: {id}"
            );
            for status in detail["purl_statuses"].as_array().into_iter().flatten() {
                if status["status"] != "affected" {
                    continue;
                }
                result
                    .entry(purl.clone())
                    .or_default()
                    .entry(id.to_string())
                    .or_default()
                    .extend(
                        status["fixed_versions"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .filter(|v| v.contains("rhlw"))
                            .map(ToString::to_string),
                    );
            }
        }
    }
    result
}

/// Affected CVEs per requested PURL from `POST /api/v2/vulnerability/analyze`. No Lightwell
/// record may be reported.
async fn analyze_v2(
    app: &impl CallService,
    purls: &[String],
    include_resolved: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let response: Value = app
        .call_and_read_body_json(
            TestRequest::post()
                .uri("/api/v2/vulnerability/analyze")
                .set_json(serde_json::json!({"purls": purls, "include_resolved": include_resolved}))
                .to_request(),
        )
        .await;
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for (purl, entry) in response.as_object().into_iter().flatten() {
        for detail in entry["details"].as_array().into_iter().flatten() {
            let id = detail["identifier"].as_str().unwrap_or_default();
            assert!(
                !lightwell_key(id),
                "v2 reports a record key for {purl}: {id}"
            );
            if !detail["status"]["affected"].is_null() {
                result
                    .entry(purl.clone())
                    .or_default()
                    .insert(id.to_string());
            }
        }
    }
    result
}

/// Verifies both analyze endpoints with one mixed Jackson request: 2.17.3 has five affected
/// CVEs with their same-line fixes, 00005 only CVE-2026-68498 (fixed by 00006), 00006 none.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_analyze(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records, the derived fifth record and both Lightwell records
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "derived/TRUSTIFY-TEST-2026-68498.osv.json",
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let purl =
        |version: &str| format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{version}");
    let purls = [
        purl("2.17.3"),
        purl("2.17.3.rhlw-00005"),
        purl("2.17.3.rhlw-00006"),
    ];

    // When the three versions are analyzed in one request, with either include_resolved value
    for include_resolved in [false, true] {
        let v3 = analyze_v3(&app, &purls, include_resolved).await;
        let v2 = analyze_v2(&app, &purls, include_resolved).await;

        // Then v3 reports the findings and fixes of the SBOM and package views
        let both = &["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"][..];
        let last = &["2.17.3.rhlw-00006"][..];
        assert_eq!(
            v3,
            BTreeMap::from([
                (
                    purls[0].clone(),
                    expected(
                        JACKSON_FOUR
                            .iter()
                            .map(|cve| (*cve, both))
                            .chain([(JACKSON_FIFTH, last)])
                    )
                ),
                (purls[1].clone(), expected([(JACKSON_FIFTH, last)])),
            ]),
            "v3, include_resolved={include_resolved}"
        );

        // And v2 reports the same affected CVEs
        assert_eq!(
            v2,
            v3.iter()
                .map(|(purl, cves)| (purl.clone(), cves.keys().cloned().collect()))
                .collect::<BTreeMap<_, _>>(),
            "v2, include_resolved={include_resolved}"
        );
    }

    Ok(())
}

/// Verifies that Lightwell records alone produce no findings from either analyze endpoint, with
/// either include_resolved value.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn httpclient5_lightwell_only_analyze(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given only the three HTTPClient5 Lightwell records
    ingest(
        ctx,
        HTTPCLIENT5,
        &[
            "advisories/RHLW-2026-639f255bd180ae78.json",
            "advisories/RHLW-2026-8118b2499151de91.json",
            "advisories/RHLW-2026-90d30522143f301a.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let purls = HTTPCLIENT5_SBOMS.map(|(version, _)| {
        format!("pkg:maven/org.apache.httpcomponents.client5/httpclient5@{version}")
    });

    for include_resolved in [false, true] {
        // When the base and the builds are analyzed, then nothing is reported
        assert_eq!(
            analyze_v3(&app, &purls, include_resolved).await,
            BTreeMap::new(),
            "v3, include_resolved={include_resolved}"
        );
        assert_eq!(
            analyze_v2(&app, &purls, include_resolved).await,
            BTreeMap::new(),
            "v2, include_resolved={include_resolved}"
        );
    }

    Ok(())
}

/// Every analysis status as comparable text, from both endpoints: endpoint, PURL, CVE, advisory,
/// status, context and (v3) fixed versions.
async fn analyze_statuses(
    app: &impl CallService,
    purls: &[&str],
    include_resolved: bool,
) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    for version in ["v2", "v3"] {
        let response: Value = app
            .call_and_read_body_json(
                TestRequest::post()
                    .uri(&format!("/api/{version}/vulnerability/analyze"))
                    .set_json(
                        serde_json::json!({"purls": purls, "include_resolved": include_resolved}),
                    )
                    .to_request(),
            )
            .await;
        for (purl, entry) in response.as_object().into_iter().flatten() {
            for detail in entry["details"].as_array().into_iter().flatten() {
                let id = detail["identifier"].as_str().unwrap_or_default();
                for status in detail["purl_statuses"].as_array().into_iter().flatten() {
                    let mut fixed = status["fixed_versions"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>();
                    fixed.sort();
                    result.insert(format!(
                        "{version} {purl} {id} {} {} {} [{}]",
                        status["advisory"]["identifier"],
                        status["status"],
                        status["context"],
                        fixed.join(",")
                    ));
                }
                for (status, advisories) in detail["status"].as_object().into_iter().flatten() {
                    for advisory in advisories.as_array().into_iter().flatten() {
                        result.insert(format!(
                            "{version} {purl} {id} {} {status}",
                            advisory["identifier"]
                        ));
                    }
                }
            }
        }
    }
    result
}

/// Verifies that both analyze endpoints return the same statuses and applicable fixes for the
/// Debezium Red Hat MariaDB rebuilds before and after Lightwell ingestion, per requested PURL:
/// the 3.5.3 jar and pom each keep the three CVEs without a Lightwell fix, the 3.5.9 jar none.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn debezium_rebuilds_analyze_unchanged(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the upstream records and the Red Hat CSAF VEX
    ingest(
        ctx,
        DEBEZIUM,
        &[
            "advisories/CVE-2026-55856.cve.json",
            "advisories/CVE-2026-55857.cve.json",
            "advisories/CVE-2026-55858.cve.json",
            "advisories/GHSA-g9jj-cgmh-9f38.json",
            "advisories/GHSA-qxvw-fvwx-5cp7.json",
            "advisories/GHSA-xvr9-35cr-46v9.json",
            "advisories/rhsa-cve-2026-55856.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let purls = [
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?type=jar",
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?type=pom",
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001?type=jar",
    ];
    let owned = purls.map(ToString::to_string);
    let cves = DEBEZIUM_CVES.map(ToString::to_string);
    // Per requested PURL: v3 CVE → Lightwell fixes (none), v2 affected CVEs
    let v3_expected = BTreeMap::from([&owned[0], &owned[1]].map(|purl| {
        (
            purl.clone(),
            expected(DEBEZIUM_CVES.map(|cve| (cve, &[][..]))),
        )
    }));
    let v2_expected = BTreeMap::from(
        [&owned[0], &owned[1]]
            .map(|purl| (purl.clone(), cves.iter().cloned().collect::<BTreeSet<_>>())),
    );
    for include_resolved in [false, true] {
        assert_eq!(
            analyze_v3(&app, &owned, include_resolved).await,
            v3_expected,
            "v3 before, include_resolved={include_resolved}"
        );
        assert_eq!(
            analyze_v2(&app, &owned, include_resolved).await,
            v2_expected,
            "v2 before, include_resolved={include_resolved}"
        );
    }
    let mut before = Vec::new();
    for include_resolved in [false, true] {
        before.push(analyze_statuses(&app, &purls, include_resolved).await);
    }
    assert!(
        before[0]
            .iter()
            .any(|s| s.starts_with("v3") && s.contains("CVE-2026-55856") && s.contains("affected")),
        "{:#?}",
        before[0]
    );

    // When both Lightwell records for base 3.5.8 are ingested
    ingest(
        ctx,
        DEBEZIUM,
        &[
            "advisories/RHLW-2026-7e41b237dd570c9f.json",
            "advisories/RHLW-2026-960f6729dc0b7204.json",
        ],
    )
    .await?;

    // Then both endpoints return the same statuses and fixes, per PURL
    for include_resolved in [false, true] {
        assert_eq!(
            analyze_v3(&app, &owned, include_resolved).await,
            v3_expected,
            "v3 after, include_resolved={include_resolved}"
        );
        assert_eq!(
            analyze_v2(&app, &owned, include_resolved).await,
            v2_expected,
            "v2 after, include_resolved={include_resolved}"
        );
    }
    for (include_resolved, before) in [false, true].into_iter().zip(&before) {
        assert_eq!(
            &analyze_statuses(&app, &purls, include_resolved).await,
            before,
            "include_resolved={include_resolved}"
        );
    }

    Ok(())
}

/// The advisories `GET /api/v3/vulnerability/{id}` lists, by identifier, as returned.
async fn vulnerability_advisories(app: &impl CallService, id: &str) -> Vec<Value> {
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/vulnerability/{id}"))
                .to_request(),
        )
        .await;
    details["advisories"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Verifies that a CVE lists, as related advisories only, the Lightwell records that explicitly
/// name it, with no SBOM ingested: CVE-2026-18401 lists the 00005 record and not 00006;
/// CVE-2026-68498 lists 00006 and not 00005. Each related record keeps its own advisory UUID and
/// carries no score, package or SBOM for the CVE, next to the CVE's direct advisories.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn cve_lists_lightwell_records_naming_it(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the Jackson upstream records and both Lightwell records, and no SBOM
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    ingest(
        ctx,
        JACKSON,
        &[
            "advisories/RHLW-2026-7dcb1a44e2edeb0e.json",
            "advisories/RHLW-2026-18cc190ee66fb1ed.json",
        ],
    )
    .await?;
    let app = caller(ctx).await?;
    let b00005 = "RHLW-2026-7dcb1a44e2edeb0e";
    let b00006 = "RHLW-2026-18cc190ee66fb1ed";

    // The advisory UUID of each record, from Advisory search
    let mut uuids = BTreeMap::new();
    for record in [b00005, b00006] {
        let list: Value = app
            .call_and_read_body_json(
                TestRequest::get()
                    .uri(&format!("/api/v3/advisory?q={record}"))
                    .to_request(),
            )
            .await;
        uuids.insert(record, list["items"][0]["uuid"].clone());
    }

    for (cve, listed, not_listed, named) in [
        ("CVE-2026-18401", b00005, b00006, 4),
        (JACKSON_FIFTH, b00006, b00005, 1),
    ] {
        // When the CVE is read
        let advisories = vulnerability_advisories(&app, cve).await;
        let identifiers = advisories
            .iter()
            .filter_map(|advisory| advisory["identifier"].as_str())
            .collect::<Vec<_>>();

        // Then it lists the record naming it, once, and not the other one
        assert_eq!(
            identifiers.iter().filter(|id| **id == listed).count(),
            1,
            "{cve}: {identifiers:?}"
        );
        assert!(!identifiers.contains(&not_listed), "{cve}: {identifiers:?}");
        // And keeps its direct advisories
        assert!(identifiers.contains(&cve), "{cve}: {identifiers:?}");

        // And the record is a related advisory only, linked by its own advisory UUID
        let related = advisories
            .iter()
            .find(|advisory| advisory["identifier"] == listed)
            .unwrap_or_else(|| panic!("{cve}: {listed} missing"));
        assert_eq!(related["uuid"], uuids[listed], "{cve}");
        assert_eq!(related["scores"], Value::Array(vec![]), "{cve}");
        assert_eq!(related["sboms"], Value::Array(vec![]), "{cve}");
        assert_eq!(related["purls"], serde_json::json!({}), "{cve}");
        assert_eq!(related["number_of_vulnerabilities"], named, "{cve}");
    }

    Ok(())
}

const ZOOKEEPER: &str = "scenarios/lightwell_withdrawn_no_replacement_zookeeper";
const ZOOKEEPER_CVE: &str = "CVE-2023-44981";
/// The withdrawn ZooKeeper record on base 3.4.14 (fix `3.4.14.rhlw-00001`) naming CVE-2023-44981.
const ZOOKEEPER_WITHDRAWN: &str = "RHLW-2026-94bfc0f50bbf8711";

/// Verifies both sides of one withdrawn ZooKeeper record: CVE-2023-44981 still lists it under
/// Related Advisories, marked as withdrawn, while it is no remediation evidence: the installed
/// `3.4.14.rhlw-00001` keeps CVE-2023-44981 and upstream 3.4.14 is not offered that build.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn withdrawn_record_is_referenced_but_not_a_remediation(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given the upstream records, the withdrawn Lightwell record and both SBOMs
    ingest(
        ctx,
        ZOOKEEPER,
        &[
            "advisories/CVE-2023-44981.cve.json",
            "advisories/GHSA-7286-pgfv-vxvh.json",
            &format!("advisories/{ZOOKEEPER_WITHDRAWN}.json"),
        ],
    )
    .await?;
    let base = ingest_sbom(ctx, ZOOKEEPER, "sbom_3_4_14.cdx.json").await?;
    let build = ingest_sbom(ctx, ZOOKEEPER, "sbom_3_4_14_rhlw_00001.cdx.json").await?;
    let app = caller(ctx).await?;
    let record: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/advisory?q={ZOOKEEPER_WITHDRAWN}"))
                .to_request(),
        )
        .await;

    // When CVE-2023-44981 is read
    let advisories = vulnerability_advisories(&app, ZOOKEEPER_CVE).await;
    let identifiers = advisories
        .iter()
        .filter_map(|advisory| advisory["identifier"].as_str())
        .collect::<Vec<_>>();

    // Then it still lists the withdrawn record once, next to its direct advisories
    assert_eq!(
        identifiers
            .iter()
            .filter(|id| **id == ZOOKEEPER_WITHDRAWN)
            .count(),
        1,
        "{identifiers:?}"
    );
    assert!(identifiers.contains(&ZOOKEEPER_CVE), "{identifiers:?}");
    assert!(
        identifiers.contains(&"GHSA-7286-pgfv-vxvh"),
        "{identifiers:?}"
    );
    // And the link identifies the withdrawn advisory, as a related advisory only
    let related = advisories
        .iter()
        .find(|advisory| advisory["identifier"] == ZOOKEEPER_WITHDRAWN)
        .unwrap_or_else(|| panic!("{ZOOKEEPER_WITHDRAWN} missing"));
    assert_eq!(related["uuid"], record["items"][0]["uuid"]);
    assert_eq!(related["withdrawn"], "2026-12-01T19:45:56Z");
    assert_eq!(related["scores"], Value::Array(vec![]));
    assert_eq!(related["sboms"], Value::Array(vec![]));
    assert_eq!(related["purls"], serde_json::json!({}));

    // When the installed build and the upstream base are read
    let build_findings = sbom_findings(&app, &build).await;
    let base_findings = sbom_findings(&app, &base).await;

    // Then the withdrawn record does not clear CVE-2023-44981 on the build it published
    assert_eq!(
        build_findings.packages(ZOOKEEPER_CVE),
        set(["3.4.14.rhlw-00001"])
    );
    assert_eq!(sbom_list_count(&app, &build).await, 1);
    assert_eq!(
        package_findings(
            &app,
            "pkg:maven/org.apache.zookeeper/zookeeper@3.4.14.rhlw-00001"
        )
        .await,
        expected([(ZOOKEEPER_CVE, &[][..])])
    );
    // And upstream 3.4.14 stays affected without being offered that build
    assert_eq!(base_findings.packages(ZOOKEEPER_CVE), set(["3.4.14"]));
    assert_eq!(base_findings.fixes(ZOOKEEPER_CVE), set([]));
    assert_eq!(
        package_findings(&app, "pkg:maven/org.apache.zookeeper/zookeeper@3.4.14").await,
        expected([(ZOOKEEPER_CVE, &[][..])])
    );

    // And the CVE details list the build as affected, never as fixed by the withdrawn record
    let related = vulnerability_sbom_statuses(&app, ZOOKEEPER_CVE).await;
    assert_eq!(
        related[&format!("urn:uuid:{build}")],
        statuses([("affected", &["3.4.14.rhlw-00001"][..])])
    );
    assert_eq!(
        related[&format!("urn:uuid:{base}")],
        statuses([("affected", &["3.4.14"][..])])
    );

    Ok(())
}

/// The Jackson 00005 record, which names CVE-2026-18401 and CVE-2026-89425.
const JACKSON_00005: &str = "RHLW-2026-7dcb1a44e2edeb0e";

/// A later revision of the Jackson 00005 record, derived in memory: same ID, `modified` one day
/// later, and CVE-2026-89425 (with its GHSA) no longer named.
async fn jackson_00005_revision() -> anyhow::Result<Vec<u8>> {
    let mut record: Value = serde_json::from_slice(
        &trustify_test_context::document_bytes(&format!(
            "{JACKSON}/advisories/{JACKSON_00005}.json"
        ))
        .await?,
    )?;
    assert_eq!(record["modified"], "2026-11-12T11:03:26Z");
    record["modified"] = "2026-11-13T11:03:26Z".into();
    let upstream = record["upstream"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|id| !matches!(id.as_str(), Some("CVE-2026-89425" | "GHSA-7hhh-6rmp-j9qf")))
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(upstream.len(), 6);
    record["upstream"] = upstream.into();
    Ok(serde_json::to_vec(&record)?)
}

/// The related advisories of a CVE as (document ID, type, UUID), in response order, with or
/// without deprecated revisions.
async fn related_order(
    app: &impl CallService,
    cve: &str,
    consider_deprecated: bool,
) -> Vec<(String, String, String)> {
    let query = if consider_deprecated {
        "?deprecated=Consider"
    } else {
        ""
    };
    let details: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/vulnerability/{cve}{query}"))
                .to_request(),
        )
        .await;
    details["advisories"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|advisory| {
            let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
            (
                text(&advisory["document_id"]),
                text(&advisory["labels"]["type"]),
                text(&advisory["uuid"]),
            )
        })
        .collect()
}

/// Verifies Related Advisories with an active and a deprecated revision of the Jackson 00005
/// record, whichever is ingested first: by default only the active revision is linked (and only
/// for the CVEs it still names); with deprecated documents considered, both revisions are listed.
/// Either way the entries follow the documented order: document ID, then advisory type, then
/// advisory UUID.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::older_first(false)]
#[case::newer_first(true)]
#[test_log::test(actix_web::test)]
async fn related_advisories_follow_deprecation_and_order(
    ctx: &TrustifyContext,
    #[case] newer_first: bool,
) -> anyhow::Result<()> {
    // Given the Jackson upstream records and both revisions of the 00005 record, in either order
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    let app = caller(ctx).await?;
    let upload = |payload: Vec<u8>| {
        TestRequest::post()
            .uri("/api/v3/advisory")
            .set_payload(payload)
            .to_request()
    };
    let original = trustify_test_context::document_bytes(&format!(
        "{JACKSON}/advisories/{JACKSON_00005}.json"
    ))
    .await?
    .to_vec();
    let revision = jackson_00005_revision().await?;
    let mut uuids = BTreeMap::new();
    for (name, payload) in if newer_first {
        [("newer", revision), ("older", original)]
    } else {
        [("older", original), ("newer", revision)]
    } {
        let result: Value = app.call_and_read_body_json(upload(payload)).await;
        uuids.insert(
            name,
            format!("urn:uuid:{}", result["id"].as_str().unwrap_or_default()),
        );
    }

    // When CVE-2026-18401 (named by both revisions) is read, by default
    let active = related_order(&app, "CVE-2026-18401", false).await;

    // Then it lists its direct advisories and the active (newer) revision only, in order
    assert_eq!(
        active,
        vec![
            ("CVE-2026-18401".into(), "cve".into(), active[0].2.clone()),
            (
                "GHSA-72hv-8253-57qq".into(),
                "osv".into(),
                active[1].2.clone()
            ),
            (JACKSON_00005.into(), "osv".into(), uuids["newer"].clone()),
        ]
    );

    // When deprecated revisions are considered
    let all = related_order(&app, "CVE-2026-18401", true).await;

    // Then both revisions are listed once each, ordered by UUID after the direct advisories
    let mut revisions = [uuids["older"].clone(), uuids["newer"].clone()];
    revisions.sort();
    assert_eq!(
        all,
        vec![
            active[0].clone(),
            active[1].clone(),
            (JACKSON_00005.into(), "osv".into(), revisions[0].clone()),
            (JACKSON_00005.into(), "osv".into(), revisions[1].clone()),
        ]
    );

    // And CVE-2026-89425, which only the deprecated revision names, links it only when
    // deprecated revisions are considered
    let ids = |entries: &[(String, String, String)]| {
        entries
            .iter()
            .map(|(id, _, uuid)| (id.clone(), uuid.clone()))
            .filter(|(id, _)| id.starts_with("RHLW-"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&related_order(&app, "CVE-2026-89425", false).await),
        vec![]
    );
    assert_eq!(
        ids(&related_order(&app, "CVE-2026-89425", true).await),
        vec![(JACKSON_00005.to_string(), uuids["older"].clone())]
    );

    Ok(())
}
