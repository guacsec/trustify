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

use crate::{sbom::model::details::SbomAdvisory, test::caller};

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

/// The total number of vulnerabilities the SBOM list reports for an SBOM, over all severities.
async fn sbom_list_count(app: &impl CallService, sbom_id: &str) -> u64 {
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
        .values()
        .map(|count| count.as_u64().unwrap_or_default())
        .sum()
}

/// A set of string slices, for comparisons.
fn set<'a>(items: impl IntoIterator<Item = &'a str>) -> BTreeSet<&'a str> {
    items.into_iter().collect()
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

/// Baseline defect, tracked separately from TC-7959: the vendored Jackson upstream documents
/// alone establish only four findings on 2.17.3. CVE-2026-68498's record states its Maven ranges
/// with a `collectionURL` the release CVE loader does not map to a PURL, and no vendored GHSA
/// aliases it. The fifth finding therefore needs independent upstream evidence, never Lightwell.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn jackson_vendored_upstream_misses_fifth_cve(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given only the vendored upstream documents
    ingest(ctx, JACKSON, &JACKSON_UPSTREAM).await?;
    let app = caller(ctx).await?;

    // When looking at the base build
    let base = ingest_sbom(ctx, JACKSON, "sbom_2_17_3.cdx.json").await?;

    // Then only four of the five upstream findings are established
    assert_eq!(sbom_findings(&app, &base).await.cves(), set(JACKSON_FOUR));
    Ok(())
}

/// Verifies the Jackson builds: five upstream findings on every build, then after Lightwell
/// ingestion five on the base, only CVE-2026-68498 (fixed by 00006) on 00005, and none on 00006,
/// with SBOM details and SBOM list counts agreeing, also for SBOMs mixing those builds.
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

    // Then (a) before Lightwell, every build has the five upstream findings and no Lightwell fix
    for sbom in [&base, &b00005, &b00006] {
        let findings = sbom_findings(&app, sbom).await;
        assert_eq!(findings.cves(), five, "upstream baseline of {sbom}");
        for cve in &five {
            assert_eq!(findings.fixes(cve), set([]), "{cve} on {sbom}");
        }
        assert_eq!(sbom_list_count(&app, sbom).await, 5, "list count of {sbom}");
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

    // And 00005 keeps only CVE-2026-68498, fixed by 00006
    let findings = sbom_findings(&app, &b00005).await;
    assert_eq!(findings.cves(), set([JACKSON_FIFTH]));
    assert_eq!(findings.fixes(JACKSON_FIFTH), set(["2.17.3.rhlw-00006"]));
    assert_eq!(sbom_list_count(&app, &b00005).await, 1);

    // And 00006 keeps none
    let findings = sbom_findings(&app, &b00006).await;
    assert_eq!(findings.cves(), set([]));
    assert_eq!(sbom_list_count(&app, &b00006).await, 0);

    // And with 00005 and 00006 in one SBOM, one finding, attributed only to 00005
    let findings = sbom_findings(&app, &mixed).await;
    assert_eq!(findings.cves(), set([JACKSON_FIFTH]));
    assert_eq!(findings.packages(JACKSON_FIFTH), set(["2.17.3.rhlw-00005"]));
    assert_eq!(sbom_list_count(&app, &mixed).await, 1);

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

/// Verifies that Lightwell records on base 3.5.8 have no effect on the Red Hat MariaDB rebuilds
/// of the real Debezium 3.6 SBOM: every SBOM status (including the Red Hat CSAF assessment), the
/// SBOM list count and the package views are unchanged.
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
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001?repository_url=https://maven.repository.redhat.com/ga/&type=jar",
    ];

    let statuses = sbom_statuses(&app, &sbom).await;
    let count = sbom_list_count(&app, &sbom).await;
    let mut packages = Vec::new();
    for purl in purls {
        packages.push(package_findings(&app, purl).await);
    }
    // The Red Hat assessment of the rebuild is present before Lightwell ingestion
    assert!(
        statuses
            .iter()
            .any(|s| s.starts_with("Red Hat") && s.contains("CVE-2026-55856 affected")),
        "{statuses:#?}"
    );
    assert_eq!(
        packages[0]
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        set(["CVE-2026-55856", "CVE-2026-55857", "CVE-2026-55858"])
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

    // Then nothing changes for the rebuilds
    assert_eq!(sbom_statuses(&app, &sbom).await, statuses);
    assert_eq!(sbom_list_count(&app, &sbom).await, count);
    for (purl, before) in purls.iter().zip(&packages) {
        assert_eq!(&package_findings(&app, purl).await, before, "{purl}");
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
/// Debezium Red Hat MariaDB rebuilds before and after Lightwell ingestion.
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
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001?type=jar",
    ];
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

    // Then both endpoints return the same statuses and fixes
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

    Ok(())
}
