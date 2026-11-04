use crate::{
    Config,
    purl::{
        model::{
            VexStatus,
            details::base_purl::BasePurlDetails,
            summary::{base_purl::BasePurlSummary, purl::PurlSummary},
        },
        service::PurlService,
    },
    test::{caller, caller_with},
};
use actix_web::test::TestRequest;
use regex::Regex;
use rstest::rstest;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, IntoActiveModel, JoinType,
    PaginatorTrait, QueryFilter, QuerySelect, RelationTrait, Set, TransactionTrait,
};
use sea_query::Expr;
use trustify_entity::{
    advisory, assertion_context, base_purl, purl_status, remediation, remediation_purl_status,
    status, version_range, versioned_purl,
};

/// Returns a Config with a pattern matching dot- and hyphen-separated vendor rebuilds (e.g. `3.0.3.redhat-00002`, `0.14.1-redhat-00001`).
///
/// `expect` is acceptable here: the regex is a hardcoded literal whose validity is known at
/// compile time, and in test setup code a panic is the correct failure signal.
#[allow(clippy::expect_used)]
fn vendor_config() -> Config {
    Config {
        recommend_patterns: PurlService::default_recommend_patterns(),
        ..Default::default()
    }
}
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};
use test_context::test_context;
use test_log::test;
use tokio::{task::yield_now, time::timeout, try_join};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{Layer, layer::Context, prelude::*};
use trustify_api::correlation::{ProviderAliasData, ProviderAliasIdentifier};
use trustify_common::{
    db::{Database, pagination_cache::PaginationCache, sql},
    model::PaginatedResults,
    purl::Purl,
};
use trustify_module_correlation::service::resolution::store;
use trustify_module_ingestor::{
    graph::Graph,
    service::{Cache, Format},
};
use trustify_test_context::{TrustifyContext, call::CallService, subset::ContainsSubset};
use urlencoding::encode;
use uuid::Uuid;

/// Captures span and diagnostic names so recommendation tests can check query paths and warnings.
#[derive(Clone)]
struct SpanNameRecorder(Arc<Mutex<Vec<&'static str>>>);

impl<S: tracing::Subscriber> Layer<S> for SpanNameRecorder {
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: Context<'_, S>,
    ) {
        self.0.lock().unwrap().push(attrs.metadata().name());
    }

    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        self.0.lock().unwrap().push(event.metadata().name());
    }
}

async fn recommend(app: &impl CallService, purls: &[&str]) -> Value {
    app.call_and_read_body_json(
        TestRequest::post()
            .uri("/api/v3/purl/recommend")
            .set_json(json!({ "purls": purls }))
            .to_request(),
    )
    .await
}

async fn setup(db: &Database, graph: &Graph) -> Result<(), anyhow::Error> {
    let log4j = graph
        .ingest_package(&Purl::from_str("pkg:maven/org.apache/log4j")?, db)
        .await?;

    let log4j_123 = log4j
        .ingest_package_version(&Purl::from_str("pkg:maven/org.apache/log4j@1.2.3")?, db)
        .await?;

    log4j_123
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/org.apache/log4j@1.2.3?jdk=11")?,
            db,
        )
        .await?;

    log4j_123
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/org.apache/log4j@1.2.3?jdk=17")?,
            db,
        )
        .await?;

    let log4j_345 = log4j
        .ingest_package_version(&Purl::from_str("pkg:maven/org.apache/log4j@3.4.5")?, db)
        .await?;

    log4j_345
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/org.apache/log4j@3.4.5?repository_url=http://jboss.org/")?,
            db,
        )
        .await?;

    log4j_345
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/org.apache/log4j@3.4.5?repository_url=http://jboss.org/")?,
            db,
        )
        .await?;

    let sendmail = graph
        .ingest_package(&Purl::from_str("pkg:rpm/sendmail")?, db)
        .await?;

    let _sendmail_444 = sendmail
        .ingest_package_version(&Purl::from_str("pkg:rpm/sendmail@4.4.4")?, db)
        .await?;

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn base_purls(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    setup(&ctx.db, &ctx.graph).await?;
    let app = caller(ctx).await?;

    let uri = "/api/v3/purl/base?q=log4j";
    let request = TestRequest::get().uri(uri).to_request();
    let log4j: PaginatedResults<BasePurlSummary> = app.call_and_read_body_json(request).await;

    assert_eq!(1, log4j.items.len());

    let uri = format!("/api/v3/purl/base/{}", log4j.items[0].head.uuid);
    let request = TestRequest::get().uri(&uri).to_request();
    let response: BasePurlDetails = app.call_and_read_body_json(request).await;
    assert_eq!(log4j.items[0].head.uuid, response.head.uuid);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn qualified_packages(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    setup(&ctx.db, &ctx.graph).await?;
    let app = caller(ctx).await?;

    let uri = "/api/v3/purl?q=log4j";
    let request = TestRequest::get().uri(uri).to_request();
    let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;

    assert_eq!(3, response.items.len());

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn qualified_packages_filtering(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    setup(&ctx.db, &ctx.graph).await?;
    let app = caller(ctx).await?;

    let uri = format!("/api/v3/purl?q={}", encode("type=maven"));
    let request = TestRequest::get().uri(&uri).to_request();
    let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;
    assert_eq!(3, response.items.len());

    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386")?,
            &ctx.db,
        )
        .await?;
    let uri = format!("/api/v3/purl?q={}", encode("type=rpm&arch=i386"));
    let request = TestRequest::get().uri(&uri).to_request();
    let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;
    assert_eq!(1, response.items.len());

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn package_with_status(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ctx.graph
        .ingest_qualified_package(&Purl::from_str("pkg:cargo/hyper@0.14.1")?, &ctx.db)
        .await?;

    ctx.ingest_documents(["osv/RUSTSEC-2021-0079.json", "cve/CVE-2021-32714.json"])
        .await?;

    let app = caller(ctx).await?;

    let uri = "/api/v3/purl?q=hyper";
    let request = TestRequest::get().uri(uri).to_request();
    let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;

    // The advisory's original versionless PURL is stored alongside the installed PURL.
    let mut purls = response
        .items
        .iter()
        .map(|item| item.head.purl.to_string())
        .collect::<Vec<_>>();
    purls.sort();
    assert_eq!(purls, ["pkg:cargo/hyper", "pkg:cargo/hyper@0.14.1"]);

    let uuid = response
        .items
        .iter()
        .find(|item| item.head.purl.version.as_deref() == Some("0.14.1"))
        .expect("installed hyper PURL must exist")
        .head
        .uuid;

    let uri = format!("/api/v3/purl/{uuid}");

    let request = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(request).await;
    tracing::debug!(test = "", "{response:#?}");

    assert_eq!(uuid, Uuid::parse_str(response["uuid"].as_str().unwrap())?);
    assert_eq!(
        response["advisories"][0]["status"][0]["scores"],
        json!([
            {"type": "3.1", "value": 9.1, "severity": "critical", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"},
            {"type": "3.1", "value": 5.9, "severity": "medium",   "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"},
        ])
    );
    assert_eq!(
        "CVE-2021-32714",
        response["advisories"][0]["status"][0]["vulnerability"]["identifier"]
    );
    // Deprecated average fields must not appear.
    assert_eq!(
        response["advisories"][0]["status"][0]["average_score"],
        Value::Null
    );
    assert_eq!(
        response["advisories"][0]["status"][0]["average_severity"],
        Value::Null
    );

    Ok(())
}

/// Verifies that the original RHEL 8 curl reproducer excludes the advisory's RHEL 9 fix.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn package_fixed_versions_product_context(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the original TC-6610 SBOM and Red Hat CSAF attachments.
    ctx.ingest_documents(["cyclonedx/rhel_bug.json", "csaf/CVE-2022-27774.json"])
        .await?;
    let purl = Purl::from_str("pkg:rpm/redhat/curl@7.61.1-21.el8_6.3?arch=x86_64&epoch=0")?;
    let app = caller(ctx).await?;

    // When requesting the installed qualified PURL through the public endpoint.
    let uri = format!("/api/v3/purl/{}", purl.qualifier_uuid());
    let response: Value = app
        .call_and_read_body_json(TestRequest::get().uri(&uri).to_request())
        .await;
    let affected = response["advisories"]
        .as_array()
        .expect("qualified-PURL response must include advisories")
        .iter()
        .flat_map(|advisory| advisory["status"].as_array().into_iter().flatten())
        .filter(|status| {
            status["vulnerability"]["identifier"] == "CVE-2022-27774"
                && status["status"] == "affected"
        })
        .collect::<Vec<_>>();

    // Then the vulnerability remains present, with only the applicable RHEL 8 fix.
    assert!(
        !affected.is_empty(),
        "missing affected curl status: {response}"
    );
    for status in affected {
        assert_eq!(
            status["context"],
            json!({"cpe": "cpe:/o:redhat:enterprise_linux:8:*:baseos:*"}),
        );
        assert_eq!(
            status["fixed_versions"],
            json!(["7.61.1-22.el8_6.3"]),
            "fixed versions must be scoped to this status's product context",
        );
    }
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn purl_component_queries(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let purl = Purl::from_str("pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25")?;
    let uuid = ctx
        .graph
        .ingest_qualified_package(&purl, &ctx.db)
        .await?
        .qualified_package
        .id;
    let query = async |query| {
        let app = caller(ctx).await.unwrap();
        let uri = format!("/api/v3/purl?q={}", urlencoding::encode(query));
        let request = TestRequest::get().uri(&uri).to_request();
        let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;
        tracing::debug!(test = "", "{response:#?}");
        assert_eq!(1, response.items.len(), "'q={query}'");
        assert_eq!(uuid, response.items[0].head.uuid, "'q={query}'");
        assert_eq!(purl, response.items[0].head.purl, "'q={query}'");
    };

    for each in [
        "curl",
        "fedora",
        "type=rpm",
        "namespace=fedora",
        "name=curl",
        "name~url&namespace~dora",
        "version=7.50.3-1.fc25",
        "version>=7.49",
        "version<=7.51",
        "version>6",
        "version<8",
        "distro~fedora",
        "arch=i386&name=curl",
    ] {
        query(each).await;
    }

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn purl_filter_queries(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ctx.ingest_documents(["spdx/quarkus-bom-3.2.11.Final-redhat-00001.json"])
        .await?;

    const PURL: &str = "pkg:maven/com.redhat.quarkus.platform/quarkus-bom@3.2.11.Final-redhat-00001?repository_url=https:%2F%2Fmaven.repository.redhat.com%2Fga%2F&type=pom";

    let query = async |query| {
        let app = caller(ctx).await.unwrap();
        let uri = format!("/api/v3/purl?q={}&sort=purl:qualifiers:type", encode(query));
        let request = TestRequest::get().uri(&uri).to_request();
        let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;
        tracing::debug!(test = "", "{response:#?}");
        assert_eq!(1, response.items.len(), "'q={query}'");
        assert_eq!(PURL, response.items[0].head.purl.to_string(), "'q={query}'");
    };

    for each in [
        r"purl=pkg:maven/com.redhat.quarkus.platform/quarkus-bom@3.2.11.Final-redhat-00001?repository_url=https://maven.repository.redhat.com/ga/\&type=pom",
        "purl~pkg:maven/com.redhat.quarkus.platform/quarkus-bom@3.2.11.Final-redhat-00001&qualifiers:type=pom&repository_url=https://maven.repository.redhat.com/ga/",
        "purl~pkg:maven/com.redhat.quarkus.platform/quarkus-bom@3.2.11.Final-redhat-00001&purl:qualifiers:type=pom&purl:qualifiers:repository_url=https://maven.repository.redhat.com/ga/",
        // "purl~quarkus-bom@3.2.11.Final-redhat", // cross-component query
        "qualifiers:type=pom&type=maven", // note the two types
        "quarkus-bom&qualifiers:type=pom&type=maven", // full text search filtered to match 1
        "ty=maven&purl:ty=maven&type=maven&purl:type=maven&purl:qualifiers:type=pom&qualifiers:type=pom",
    ] {
        query(each).await;
    }

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn test_purl_license_details(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    ctx.ingest_documents(["spdx/OCP-TOOLS-4.11-RHEL-8.json"])
        .await?;

    let uri = "/api/v3/purl?q=graphite2";
    let request = TestRequest::get().uri(uri).to_request();
    let response: PaginatedResults<PurlSummary> = app.call_and_read_body_json(request).await;

    assert_eq!(1, response.items.len());

    let uuid = response.items[0].head.uuid;

    let uri = format!("/api/v3/purl/{uuid}");

    let request = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(request).await;

    let expected_result = json!({
      "uuid": "7ff60cd2-d779-586e-b829-cc6d51750450",
      "purl": "pkg:rpm/redhat/graphite2@1.3.10-10.el8?arch=ppc64le",
      "version": {
        "uuid": "57664d22-7f7f-56a0-9c38-9b0dc203b322",
        "purl": "pkg:rpm/redhat/graphite2@1.3.10-10.el8",
        "version": "1.3.10-10.el8"
      },
      "base": {
        "uuid": "ba5eb886-34f6-5830-8902-a6182a6a8d7d",
        "purl": "pkg:rpm/redhat/graphite2"
      },
      "advisories": [],
      "licenses": [
        {
          "license_name": "(LGPLv2+ OR GPLv2+ OR MPL) AND (Netscape OR GPLv2+ OR LGPLv2+)",
          "license_type": "declared"
        },
        {
          "license_name": "NOASSERTION",
          "license_type": "concluded"
        }
      ],
      "licenses_ref_mapping": []
    });
    assert!(expected_result.contains_subset(response.clone()));
    Ok(())
}

/// Verifies that duplicate input PURLs are deduplicated and recommendations include the correct upgraded package and vulnerabilities.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given advisories for multiple CVEs are ingested
    ctx.ingest_documents([
        "cve/CVE-2022-45787.json",
        "cve/CVE-2023-28867.json",
        "cve/CVE-2024-29025.json",
    ])
    .await?;

    // When requesting recommendations for a duplicated PURL
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(
        &app,
        &[
            "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
        ],
    )
    .await;

    tracing::info!("{recommendations:#?}");

    // Then a single recommendation entry is returned with both CVEs
    assert_eq!(
        recommendations["recommendations"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        recommendations["recommendations"]
            .as_object()
            .unwrap()
            ["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"]
            .as_array()
            .unwrap()
            .len(),
            1
    );
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"][0]["package"],
        "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002",
    );

    // Then each CVE is reported exactly once, tied to its source advisory
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"][0]["vulnerabilities"],
        json!([
            {
                "id": "CVE-2022-45787",
                "status": "NotAffected",
                "remediations": [],
                "advisory_id": "https://www.redhat.com/#CVE-2022-45787",
            },
            {
                "id": "CVE-2023-28867",
                "status": "NotAffected",
                "remediations": [],
                "advisory_id": "https://www.redhat.com/#CVE-2023-28867",
            },
        ])
    );

    Ok(())
}

/// Verifies that /recommend returns correct per-stream recommendations when multiple
/// advisories exist for the same CVE on the same base PURL with different version streams,
/// and that each stream's vulnerability metadata reflects its own advisory status.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_multi_stream(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given two advisories for the same CVE, each fixing a different version stream
    // with distinguishable statuses so cross-contamination is detectable
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-MULTI-STREAM-001",
        "Test Product Stream 1",
        &[(
            "test-lib-1.0.0.redhat-00001",
            "pkg:maven/org.example/test-lib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-10001", "fixed", &[0])],
    ))
    .await?;
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-MULTI-STREAM-002",
        "Test Product Stream 2",
        &[(
            "test-lib-2.0.0.redhat-00001",
            "pkg:maven/org.example/test-lib@2.0.0.redhat-00001",
        )],
        &[("CVE-2099-10001", "known_affected", &[0])],
    ))
    .await?;

    // When requesting recommendations for both base versions
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(
        &app,
        &[
            "pkg:maven/org.example/test-lib@1.0.0",
            "pkg:maven/org.example/test-lib@2.0.0",
        ],
    )
    .await;

    tracing::info!("{recommendations:#?}");

    // Then each base version gets its own stream's vendor rebuild
    let rec_1 = &recommendations["recommendations"]["pkg:maven/org.example/test-lib@1.0.0"];
    assert_eq!(rec_1.as_array().unwrap().len(), 1);
    assert_eq!(
        rec_1[0]["package"],
        "pkg:maven/org.example/test-lib@1.0.0.redhat-00001"
    );

    let rec_2 = &recommendations["recommendations"]["pkg:maven/org.example/test-lib@2.0.0"];
    assert_eq!(rec_2.as_array().unwrap().len(), 1);
    assert_eq!(
        rec_2[0]["package"],
        "pkg:maven/org.example/test-lib@2.0.0.redhat-00001"
    );

    // And each recommendation carries its own stream's vulnerability status
    let vuln_1 = &rec_1[0]["vulnerabilities"].as_array().unwrap()[0];
    assert_eq!(vuln_1["id"], "CVE-2099-10001");
    assert_eq!(vuln_1["status"], "Fixed");

    let vuln_2 = &rec_2[0]["vulnerabilities"].as_array().unwrap()[0];
    assert_eq!(vuln_2["id"], "CVE-2099-10001");
    assert_eq!(vuln_2["status"], "Affected");

    Ok(())
}

/// Verifies that /recommend reports all advisory statuses per CVE with advisory_id,
/// without collapsing conflicting assessments from different sources.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_multi_advisory_statuses(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given two advisories for the same CVE: one says "fixed", the other says "known_affected"
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-VENDOR-FIX-001",
        "Vendor Product",
        &[(
            "crosslib-1.0.0.redhat-00001",
            "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-30001", "fixed", &[0])],
    ))
    .await?;
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-UPSTREAM-001",
        "Upstream Product",
        &[(
            "crosslib-1.0.0.redhat-00001-upstream",
            "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-30001", "known_affected", &[0])],
    ))
    .await?;

    // When requesting a recommendation
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:maven/com.example/crosslib@1.0.0"]).await;

    tracing::info!("{recommendations:#?}");

    // Then both advisory statuses appear for the same CVE, each tied to its own source
    let rec = &recommendations["recommendations"]["pkg:maven/com.example/crosslib@1.0.0"];
    assert_eq!(
        rec[0]["vulnerabilities"],
        json!([
            {
                "id": "CVE-2099-30001",
                "status": "Affected",
                "remediations": [],
                "advisory_id": "https://test.example.com/#TEST-UPSTREAM-001",
            },
            {
                "id": "CVE-2099-30001",
                "status": "Fixed",
                "remediations": [],
                "advisory_id": "https://test.example.com/#TEST-VENDOR-FIX-001",
            },
        ])
    );

    Ok(())
}

/// Verifies that a same-advisory derived affected status does not contradict a direct fixed
/// status for the same target, while derived statuses without a direct assessment remain visible.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_stated_fixed_not_contradicted_by_derived_affected(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given one Red Hat advisory fixing the same package at two versions. Red Hat's fixed
    // versions imply affected ranges below each fix. The first CVE is stated fixed at both
    // versions; the second is only stated fixed at the higher version.
    let mut advisory = minimal_csaf_vex(
        "TEST-RH-OVERLAPPING-FIXES-001",
        "Test Product Overlapping Fixes",
        &[
            (
                "overlaplib-1.0.0.redhat-00001",
                "pkg:maven/com.example/overlaplib@1.0.0.redhat-00001",
            ),
            (
                "overlaplib-1.0.1.redhat-00001",
                "pkg:maven/com.example/overlaplib@1.0.1.redhat-00001",
            ),
        ],
        &[
            ("CVE-2099-69081", "fixed", &[0, 1]),
            ("CVE-2099-69082", "fixed", &[1]),
        ],
    );
    advisory["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    ctx.ingest_json(advisory).await?;

    // When requesting a recommendation for the lower vendor version
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:maven/com.example/overlaplib@1.0.0"]).await;

    // Then the direct fixed assessment wins over the same advisory's derived affected status.
    // The unrelated CVE still has only the higher-version statement, so its derived affected
    // status remains visible for the lower target.
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/com.example/overlaplib@1.0.0"][0]["vulnerabilities"],
        json!([
            {
                "id": "CVE-2099-69081",
                "status": "Fixed",
                "remediations": [],
                "advisory_id": "https://www.redhat.com/#TEST-RH-OVERLAPPING-FIXES-001",
            },
            {
                "id": "CVE-2099-69082",
                "status": "Affected",
                "remediations": [],
                "advisory_id": "https://www.redhat.com/#TEST-RH-OVERLAPPING-FIXES-001",
            },
        ])
    );

    Ok(())
}

/// Verifies that statuses from superseded advisory revisions are not returned: republishing an
/// advisory (revision 1 affected, revision 2 fixed) only yields the current revision's status.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_ignores_deprecated_revisions(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given the same advisory is ingested twice for the same vendor rebuild: the older revision
    // marks it affected, the newer revision marks it fixed
    let component = "revlib-1.0.0.redhat-00001";
    let purl = "pkg:maven/com.example/revlib@1.0.0.redhat-00001";
    ctx.ingest_json(minimal_csaf_vex_at(
        "REV-1",
        "2024-01-15T00:00:00+00:00",
        "Test Product Rev 1",
        &[(component, purl)],
        &[("CVE-2099-40001", "known_affected", &[0])],
    ))
    .await?;
    ctx.ingest_json(minimal_csaf_vex_at(
        "REV-1",
        "2024-02-15T00:00:00+00:00",
        "Test Product Rev 2",
        &[(component, purl)],
        &[("CVE-2099-40001", "fixed", &[0])],
    ))
    .await?;

    // When requesting a recommendation
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:maven/com.example/revlib@1.0.0"]).await;

    tracing::info!("{recommendations:#?}");

    // Then only the current (non-deprecated) revision's status is reported
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/com.example/revlib@1.0.0"][0]["vulnerabilities"],
        json!([{
            "id": "CVE-2099-40001",
            "status": "Fixed",
            "remediations": [],
            "advisory_id": "https://test.example.com/#REV-1",
        }])
    );

    Ok(())
}

/// Verifies that /recommend returns vulnerability metadata for advisory-synthesized winners
/// (no real versioned_purl row in the database).
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_advisory_only(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given a VEX advisory that creates a vendor rebuild versioned_purl
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-ADVISORY-ONLY-001",
        "Test Product Advisory Only",
        &[(
            "advlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/advlib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-20001", "fixed", &[0])],
    ))
    .await?;

    // And a CVE record for the same package whose `defaultStatus` is `affected`: ingestion
    // stores it as an unbounded `is_default` status, which the effective view ignores, so it
    // must not reach the advisory-only winner either
    ctx.ingest_json(json!({
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {
            "cveId": "CVE-2099-30001",
            "assignerOrgId": "ce714d77-add3-4f53-aff5-83d477b104bb",
            "state": "PUBLISHED",
            "assignerShortName": "example",
            "dateReserved": "2026-02-21T20:04:35.087Z",
            "datePublished": "2026-03-31T19:18:35.796Z",
            "dateUpdated": "2026-04-01T13:43:21.491Z"
        },
        "containers": {
            "cna": {
                "providerMetadata": {
                    "orgId": "ce714d77-add3-4f53-aff5-83d477b104bb",
                    "shortName": "example",
                    "dateUpdated": "2026-03-31T19:18:35.796Z"
                },
                "title": "advlib default status",
                "descriptions": [{ "lang": "en", "value": "advlib default status" }],
                "references": [{ "url": "https://example.com/CVE-2099-30001" }],
                "affected": [{
                    "vendor": "example",
                    "product": "advlib",
                    "defaultStatus": "affected",
                    "versions": [{ "versionType": "semver", "status": "affected", "version": "0.0.1" }],
                    "packageURL": "pkg:maven/com.example/advlib"
                }]
            }
        }
    }))
    .await?;
    let default_statuses = purl_status::Entity::find()
        .join(JoinType::InnerJoin, purl_status::Relation::BasePurl.def())
        .filter(base_purl::Column::Name.eq("advlib"))
        .filter(purl_status::Column::IsDefault.eq(true))
        .count(&ctx.db)
        .await?;
    assert_eq!(
        default_statuses, 1,
        "the CVE record's defaultStatus should be stored as a default status"
    );

    // And an SBOM containing the upstream version for the report path.
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-advisory-only-report",
            "00000000-0000-0000-0000-200000000002",
            &[("advlib", "1.0.0", "pkg:maven/com.example/advlib@1.0.0")],
        ))
        .await?
        .id,
    )?;

    // Detach the assertion from its qualified PURL so deleting the versioned PURL
    // does not violate the purl_status foreign key.
    let detached_statuses = ctx
        .db
        .execute_unprepared(
            "UPDATE purl_status SET qualified_purl_id = NULL \
             WHERE qualified_purl_id IN ( \
                 SELECT qp.id FROM qualified_purl qp \
                 JOIN versioned_purl vp ON vp.id = qp.versioned_purl_id \
                 JOIN base_purl bp ON bp.id = vp.base_purl_id \
                 WHERE bp.name = 'advlib' \
                   AND vp.version = '1.0.0.redhat-00001' \
             )",
        )
        .await?;
    assert_eq!(
        detached_statuses.rows_affected(),
        1,
        "the advisory status should be detached from the qualified PURL"
    );

    // And the real versioned_purl row is removed, forcing the synthetic path
    let deleted_versioned_purls = ctx
        .db
        .execute_unprepared(
            "DELETE FROM versioned_purl WHERE version = '1.0.0.redhat-00001' \
             AND base_purl_id = (SELECT id FROM base_purl WHERE name = 'advlib')",
        )
        .await?;
    assert_eq!(
        deleted_versioned_purls.rows_affected(),
        1,
        "the real versioned PURL must be removed to force the synthetic path"
    );

    // When requesting a recommendation for the base version
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:maven/com.example/advlib@1.0.0"]).await;

    tracing::info!("{recommendations:#?}");

    // Then the recommendation includes the vendor rebuild AND vulnerability metadata
    let rec = &recommendations["recommendations"]["pkg:maven/com.example/advlib@1.0.0"];
    assert_eq!(rec.as_array().unwrap().len(), 1);
    assert_eq!(
        rec[0]["package"],
        "pkg:maven/com.example/advlib@1.0.0.redhat-00001"
    );
    let vulnerabilities = rec[0]["vulnerabilities"].as_array().unwrap();
    assert_eq!(
        vulnerabilities.len(),
        1,
        "the advisory-only winner should return exactly its fixture vulnerability"
    );
    assert_eq!(vulnerabilities[0]["id"], "CVE-2099-20001");
    assert_eq!(vulnerabilities[0]["status"], "Fixed");

    // The report must use the same effective status lookup for this synthetic winner.
    let report = recommend_report_req(&app, &[sbom_id]).await;
    let report_packages = report["packages"].as_array().unwrap();
    assert_eq!(report_packages.len(), 1);
    assert_eq!(
        report_packages[0]["purl"],
        "pkg:maven/com.example/advlib@1.0.0"
    );
    assert_eq!(
        report_packages[0]["recommended_purl"],
        "pkg:maven/com.example/advlib@1.0.0.redhat-00001"
    );
    assert_eq!(
        report_packages[0]["vulnerabilities"],
        json!(["CVE-2099-20001"])
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);

    Ok(())
}

/// Verifies that /recommend loads statuses for persisted and advisory-synthesized winners in a
/// single batched query, and that each winner only receives its own version's statuses even
/// when several winners share a base PURL.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_batches_winner_statuses(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given one base PURL with two vendor streams, each assessed for a different CVE so that a
    // status attached to the wrong stream is detectable
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-BATCH-STREAM-001",
        "Test Product Batch Stream 1",
        &[(
            "batchlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/batchlib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-70001", "fixed", &[0])],
    ))
    .await?;
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-BATCH-STREAM-002",
        "Test Product Batch Stream 2",
        &[(
            "batchlib-2.0.0.redhat-00001",
            "pkg:maven/com.example/batchlib@2.0.0.redhat-00001",
        )],
        &[("CVE-2099-70002", "known_affected", &[0])],
    ))
    .await?;

    // And an advisory-only vendor rebuild whose versioned_purl row is removed, so its winner
    // only exists as an advisory-synthesized version
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-BATCH-SYNTHETIC-001",
        "Test Product Batch Synthetic",
        &[(
            "batchsynth-1.0.0.redhat-00001",
            "pkg:maven/com.example/batchsynth@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-70003", "fixed", &[0])],
    ))
    .await?;
    ctx.db
        .execute_unprepared(
            "UPDATE purl_status SET qualified_purl_id = NULL \
             WHERE qualified_purl_id IN ( \
                 SELECT qp.id FROM qualified_purl qp \
                 JOIN versioned_purl vp ON vp.id = qp.versioned_purl_id \
                 JOIN base_purl bp ON bp.id = vp.base_purl_id \
                 WHERE bp.name = 'batchsynth' \
                   AND vp.version = '1.0.0.redhat-00001' \
             )",
        )
        .await?;
    let deleted_versioned_purls = ctx
        .db
        .execute_unprepared(
            "DELETE FROM versioned_purl WHERE version = '1.0.0.redhat-00001' \
             AND base_purl_id = (SELECT id FROM base_purl WHERE name = 'batchsynth')",
        )
        .await?;
    assert_eq!(
        deleted_versioned_purls.rows_affected(),
        1,
        "the real versioned PURL must be removed to force a synthetic winner"
    );

    // When requesting recommendations for all three winners in one call, recording query spans
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));
    let recommendations = recommend(
        &app,
        &[
            "pkg:maven/com.example/batchlib@1.0.0",
            "pkg:maven/com.example/batchlib@2.0.0",
            "pkg:maven/com.example/batchsynth@1.0.0",
        ],
    )
    .with_subscriber(subscriber)
    .await;

    // Then each winner carries only the statuses for its own version
    assert_eq!(
        recommendations["recommendations"],
        json!({
            "pkg:maven/com.example/batchlib@1.0.0": [{
                "package": "pkg:maven/com.example/batchlib@1.0.0.redhat-00001",
                "vulnerabilities": [{
                    "id": "CVE-2099-70001",
                    "status": "Fixed",
                    "remediations": [],
                    "advisory_id": "https://test.example.com/#TEST-BATCH-STREAM-001",
                }],
            }],
            "pkg:maven/com.example/batchlib@2.0.0": [{
                "package": "pkg:maven/com.example/batchlib@2.0.0.redhat-00001",
                "vulnerabilities": [{
                    "id": "CVE-2099-70002",
                    "status": "Affected",
                    "remediations": [],
                    "advisory_id": "https://test.example.com/#TEST-BATCH-STREAM-002",
                }],
            }],
            "pkg:maven/com.example/batchsynth@1.0.0": [{
                "package": "pkg:maven/com.example/batchsynth@1.0.0.redhat-00001",
                "vulnerabilities": [{
                    "id": "CVE-2099-70003",
                    "status": "Fixed",
                    "remediations": [],
                    "advisory_id": "https://test.example.com/#TEST-BATCH-SYNTHETIC-001",
                }],
            }],
        })
    );

    // And all three winners' statuses were loaded by a single status query
    let status_queries = spans
        .lock()
        .unwrap()
        .iter()
        .filter(|name| **name == "querying purl statuses")
        .count();
    assert_eq!(
        status_queries, 1,
        "winner statuses should be loaded in one batched query, not one query per winner"
    );

    Ok(())
}

/// Verifies that /recommend returns the remediations linked to each reported status, and only
/// those: a remediation scoped to one vendor rebuild must not appear on another rebuild's status.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_returns_status_remediations(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given one advisory fixing two vendor rebuilds of the same package, with a vendor_fix
    // remediation that only applies to the first rebuild
    let mut advisory = minimal_csaf_vex(
        "TEST-REMEDIATION-001",
        "Test Product Remediation",
        &[
            (
                "remlib-1.0.0.redhat-00001",
                "pkg:maven/com.example/remlib@1.0.0.redhat-00001",
            ),
            (
                "remlib-2.0.0.redhat-00001",
                "pkg:maven/com.example/remlib@2.0.0.redhat-00001",
            ),
        ],
        &[("CVE-2099-71001", "fixed", &[0, 1])],
    );
    advisory["vulnerabilities"][0]["remediations"] = json!([{
        "category": "vendor_fix",
        "details": "Upgrade to remlib 1.0.0.redhat-00001",
        "product_ids": ["Test Product Remediation:remlib-1.0.0.redhat-00001"],
    }]);
    ctx.ingest_json(advisory).await?;

    // When requesting recommendations for both upstream versions in one call
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(
        &app,
        &[
            "pkg:maven/com.example/remlib@1.0.0",
            "pkg:maven/com.example/remlib@2.0.0",
        ],
    )
    .await;

    tracing::info!("{recommendations:#?}");

    let remediations_of = |purl: &str| -> Vec<(Value, Value)> {
        recommendations["recommendations"][purl][0]["vulnerabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|v| v["remediations"].as_array().cloned().unwrap_or_default())
            .map(|r| (r["category"].clone(), r["details"].clone()))
            .collect()
    };

    // Then both rebuilds report the advisory's fixed status
    for purl in [
        "pkg:maven/com.example/remlib@1.0.0",
        "pkg:maven/com.example/remlib@2.0.0",
    ] {
        let statuses: Vec<_> = recommendations["recommendations"][purl][0]["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (v["id"].clone(), v["status"].clone()))
            .collect();
        assert_eq!(
            statuses,
            vec![(json!("CVE-2099-71001"), json!("Fixed"))],
            "unexpected statuses for {purl}"
        );
    }

    // And the first rebuild's fixed status carries its remediation
    assert_eq!(
        remediations_of("pkg:maven/com.example/remlib@1.0.0"),
        vec![(
            json!("vendor_fix"),
            json!("Upgrade to remlib 1.0.0.redhat-00001")
        )]
    );

    // And the second rebuild's fixed status carries none
    assert_eq!(
        remediations_of("pkg:maven/com.example/remlib@2.0.0"),
        Vec::<(Value, Value)>::new()
    );

    Ok(())
}

/// Ingests three fixed statuses with distinct remediation links and an upstream report SBOM.
async fn ingest_recommendation_remediations(ctx: &TrustifyContext) -> Result<Uuid, anyhow::Error> {
    let mut advisory = minimal_csaf_vex(
        "TEST-REMEDIATIONS-001",
        "Remediation Product",
        &[(
            "remediationlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/remediationlib@1.0.0.redhat-00001",
        )],
        &[
            ("CVE-2099-40001", "fixed", &[0]),
            ("CVE-2099-40002", "fixed", &[0]),
            ("CVE-2099-40003", "fixed", &[0]),
        ],
    );
    advisory["vulnerabilities"][0]["remediations"] = json!([{
        "category": "vendor_fix",
        "details": "Install the patched remediationlib build",
        "url": "https://example.com/remediationlib/fix",
        "product_ids": ["Remediation Product:remediationlib-1.0.0.redhat-00001"],
        "restart_required": { "category": "service" }
    }]);
    advisory["vulnerabilities"][1]["remediations"] = json!([{
        "category": "mitigation",
        "details": "Disable the vulnerable feature",
        "url": "https://example.com/remediationlib/mitigation",
        "product_ids": ["Remediation Product:remediationlib-1.0.0.redhat-00001"],
        "entitlements": ["support"]
    }]);
    ctx.ingest_json(advisory).await?;

    Ok(Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-remediations-report",
            "00000000-0000-0000-0000-400000000001",
            &[(
                "remediationlib",
                "1.0.0",
                "pkg:maven/com.example/remediationlib@1.0.0",
            )],
        ))
        .await?
        .id,
    )?)
}

/// Returns literal per-CVE expectations, including full CSAF remediation data and an empty case.
fn expected_recommendation_remediations() -> Value {
    json!([
        {
            "id": "CVE-2099-40001",
            "status": "Fixed",
            "remediations": [{
                "category": "vendor_fix",
                "details": "Install the patched remediationlib build",
                "url": "https://example.com/remediationlib/fix",
                "data": {
                    "category": "vendor_fix",
                    "details": "Install the patched remediationlib build",
                    "url": "https://example.com/remediationlib/fix",
                    "product_ids": ["Remediation Product:remediationlib-1.0.0.redhat-00001"],
                    "restart_required": { "category": "service" }
                }
            }]
        },
        {
            "id": "CVE-2099-40002",
            "status": "Fixed",
            "remediations": [{
                "category": "mitigation",
                "details": "Disable the vulnerable feature",
                "url": "https://example.com/remediationlib/mitigation",
                "data": {
                    "category": "mitigation",
                    "details": "Disable the vulnerable feature",
                    "url": "https://example.com/remediationlib/mitigation",
                    "product_ids": ["Remediation Product:remediationlib-1.0.0.redhat-00001"],
                    "entitlements": ["support"]
                }
            }]
        },
        { "id": "CVE-2099-40003", "status": "Fixed", "remediations": [] }
    ])
}

/// Checks raw status/link rows independently of the recommendation loader and returns status IDs.
async fn assert_recommendation_remediation_links(
    ctx: &TrustifyContext,
) -> Result<Vec<Uuid>, anyhow::Error> {
    let mut statuses = purl_status::Entity::find()
        .filter(purl_status::Column::VulnerabilityId.is_in([
            "CVE-2099-40001",
            "CVE-2099-40002",
            "CVE-2099-40003",
        ]))
        .all(&ctx.db)
        .await?;
    statuses.sort_by(|a, b| a.vulnerability_id.cmp(&b.vulnerability_id));

    let mut stored = Vec::new();
    for status in &statuses {
        assert_ne!(status.id, status.version_range_id);
        let links = remediation_purl_status::Entity::find()
            .filter(remediation_purl_status::Column::PurlStatusId.eq(status.id))
            .find_also_related(remediation::Entity)
            .all(&ctx.db)
            .await?;
        let remediations = links
            .into_iter()
            .map(|(_, remediation)| {
                let remediation = remediation.expect("linked remediation must exist");
                assert_eq!(remediation.advisory_id, status.advisory_id);
                assert_eq!(remediation.vulnerability_id, status.vulnerability_id);
                json!({
                    "category": remediation.category,
                    "details": remediation.details,
                    "url": remediation.url,
                    "data": remediation.data
                })
            })
            .collect::<Vec<_>>();
        stored.push(json!({
            "id": status.vulnerability_id,
            "status": "Fixed",
            "remediations": remediations
        }));
    }
    assert_eq!(json!(stored), expected_recommendation_remediations());
    Ok(statuses.into_iter().map(|status| status.id).collect())
}

/// Checks exact recommendation associations and the unchanged report contract for either winner mode.
async fn assert_recommendation_remediations(app: &impl CallService, sbom_id: Uuid) {
    let mut recommendations = recommend(app, &["pkg:maven/com.example/remediationlib@1.0.0"]).await;
    recommendations["recommendations"]["pkg:maven/com.example/remediationlib@1.0.0"][0]
        ["vulnerabilities"]
        .as_array_mut()
        .expect("recommendation must contain vulnerabilities")
        .sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let mut vulnerabilities = expected_recommendation_remediations();
    for vulnerability in vulnerabilities.as_array_mut().unwrap() {
        vulnerability["advisory_id"] = json!("https://test.example.com/#TEST-REMEDIATIONS-001");
    }
    assert_eq!(
        recommendations,
        json!({ "recommendations": {
            "pkg:maven/com.example/remediationlib@1.0.0": [{
                "package": "pkg:maven/com.example/remediationlib@1.0.0.redhat-00001",
                "vulnerabilities": vulnerabilities
            }]
        } })
    );

    let mut report = recommend_report_req(app, &[sbom_id]).await;
    report["packages"][0]["vulnerabilities"]
        .as_array_mut()
        .expect("report must contain addressed CVEs")
        .sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    assert_eq!(
        report["packages"],
        json!([{
            "purl": "pkg:maven/com.example/remediationlib@1.0.0",
            "recommended_purl": "pkg:maven/com.example/remediationlib@1.0.0.redhat-00001",
            "advisory_id": "https://test.example.com/#TEST-REMEDIATIONS-001",
            "vulnerabilities": ["CVE-2099-40001", "CVE-2099-40002", "CVE-2099-40003"],
            "found_in": [sbom_id]
        }])
    );
}

/// Verifies persisted winners retain exact per-status remediations, without cross-CVE leakage.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_remediations_persisted(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given distinct status/range IDs with two different remediation links and one empty status
    let sbom_id = ingest_recommendation_remediations(ctx).await?;
    assert_recommendation_remediation_links(ctx).await?;

    // When requesting recommendations and a report for the persisted vendor version
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // Then each CVE retains exactly its own remediations and report provenance is unchanged
    assert_recommendation_remediations(&app, sbom_id).await;
    Ok(())
}

/// Verifies synthesized winners retain the same remediation links after the vendor version is removed.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_remediations_advisory_only(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given advisory statuses and remediations whose vendor version is no longer persisted
    let sbom_id = ingest_recommendation_remediations(ctx).await?;
    let status_ids = assert_recommendation_remediation_links(ctx).await?;
    let detached = ctx
        .db
        .execute_unprepared(
            "UPDATE purl_status SET qualified_purl_id = NULL \
         WHERE qualified_purl_id IN ( \
             SELECT qp.id FROM qualified_purl qp \
             JOIN versioned_purl vp ON vp.id = qp.versioned_purl_id \
             JOIN base_purl bp ON bp.id = vp.base_purl_id \
             WHERE bp.type = 'maven' AND bp.namespace = 'com.example' \
               AND bp.name = 'remediationlib' AND vp.version = '1.0.0.redhat-00001' \
         )",
        )
        .await?;
    assert_eq!(detached.rows_affected(), 3);
    let vendor_version = versioned_purl::Entity::find()
        .join(
            JoinType::InnerJoin,
            versioned_purl::Relation::BasePurl.def(),
        )
        .filter(base_purl::Column::Type.eq("maven"))
        .filter(base_purl::Column::Namespace.eq("com.example"))
        .filter(base_purl::Column::Name.eq("remediationlib"))
        .filter(versioned_purl::Column::Version.eq("1.0.0.redhat-00001"))
        .one(&ctx.db)
        .await?
        .expect("fixture must persist the vendor version initially");
    let deleted = versioned_purl::Entity::delete_by_id(vendor_version.id)
        .exec(&ctx.db)
        .await?;
    assert_eq!(deleted.rows_affected, 1);
    assert!(
        versioned_purl::Entity::find_by_id(vendor_version.id)
            .one(&ctx.db)
            .await?
            .is_none(),
        "the vendor version must be absent to force advisory synthesis"
    );
    assert_eq!(
        assert_recommendation_remediation_links(ctx).await?,
        status_ids
    );

    // When requesting recommendations and a report without a persisted vendor version
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // Then synthesized statuses retain exactly their original remediations and report provenance
    assert_recommendation_remediations(&app, sbom_id).await;
    Ok(())
}

/// Verifies that PURLs without a version produce no recommendations.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_no_version(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given advisories are ingested
    ctx.ingest_documents(["cve/CVE-2022-45787.json", "cve/CVE-2023-28867.json"])
        .await?;

    // When requesting recommendations for a PURL without a version
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:maven/jakarta.el/jakarta.el-api"]).await;

    tracing::info!("{recommendations:#?}");

    // Then no recommendations are returned
    assert_eq!(
        recommendations["recommendations"]
            .as_object()
            .unwrap()
            .len(),
        0
    );

    Ok(())
}

/// Verifies that duplicate advisories for the same CVE are each reported once, keyed by their
/// advisory source rather than collapsed into a single entry.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_dedup(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given a Red Hat package and two duplicate advisories for the same CVE
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:cargo/hyper@0.14.1-redhat-00001")?,
            &ctx.db,
        )
        .await?;

    ctx.ingest_documents([
        "osv/RUSTSEC-2021-0079.json",
        "osv/RUSTSEC-2021-0079-DUPLICATE.json",
    ])
    .await?;

    // When requesting recommendations
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:cargo/hyper@0.14.1"]).await;

    tracing::info!("{recommendations:#?}");

    // Then each advisory is reported exactly once for the CVE, with its own fix remediation
    let fixed_in = json!([{
        "category": "vendor_fix",
        "details": "Fixed in 0.14.10",
        "url": null,
        "data": { "fixed": "0.14.10" },
    }]);
    let entry =
        &recommendations["recommendations"].as_object().unwrap()["pkg:cargo/hyper@0.14.1"][0];
    assert_eq!(
        entry["vulnerabilities"],
        json!([
            {
                "id": "CVE-2021-32714",
                "status": "Affected",
                "remediations": fixed_in,
                "advisory_id": "DUPLICATE",
            },
            {
                "id": "CVE-2021-32714",
                "status": "Affected",
                "remediations": fixed_in,
                "advisory_id": "RUSTSEC-2021-0079",
            },
        ])
    );

    Ok(())
}

/// Verifies that a purl listed under several product streams by the same VEX yields one entry per
/// (vulnerability, status, advisory) instead of one entry per product context.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_no_duplicates_for_multi_stream_vex(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given a VEX listing cron-utils under two product streams (each with its own CPE)
    ctx.ingest_documents(["csaf/RHSA-CVE-2024-29025.json.bz2"])
        .await?;

    // When requesting a recommendation for the upstream package
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:maven/com.cronutils/cron-utils@9.2.1"]).await;

    tracing::info!("{recommendations:#?}");

    // Then the CVE appears exactly once, not once per product context
    let vulnerabilities = recommendations["recommendations"]
        ["pkg:maven/com.cronutils/cron-utils@9.2.1"][0]["vulnerabilities"]
        .as_array()
        .unwrap();
    let summary: Vec<_> = vulnerabilities
        .iter()
        .map(|v| (&v["id"], &v["status"], &v["advisory_id"]))
        .collect();
    assert_eq!(
        summary,
        vec![(
            &json!("CVE-2024-29025"),
            &json!("NotAffected"),
            &json!("https://www.redhat.com/#CVE-2024-29025"),
        )]
    );

    // And it carries only the VEX remediation listing cron-utils among its products (the
    // workaround), not the other remediations in the document
    let remediations: Vec<_> = vulnerabilities[0]["remediations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (&r["category"], &r["details"]))
        .collect();
    assert_eq!(
        remediations,
        vec![(
            &json!("workaround"),
            &json!(
                "Mitigation for this issue is either not available or the currently available \
                 options don't meet the Red Hat Product Security criteria comprising ease of use \
                 and deployment, applicability to widespread installation base or stability."
            ),
        )]
    );

    Ok(())
}

/// Verifies collapsed product assessments retain both streams' exact remediation links.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_keeps_remediations_of_collapsed_contexts(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given identical assessments of one rebuild in two product streams.
    let purl = "pkg:maven/com.example/streamlib@1.0.0.redhat-00001";
    let mut advisory = contextual_csaf_vex(
        "TEST-REMEDIATION-STREAMS",
        MINIMAL_CSAF_RELEASE_DATE,
        "Red Hat",
        "STREAM-1",
        "cpe:/a:example:product:1.0",
        &[("stream-1-lib", purl), ("stream-2-lib", purl)],
        &[("CVE-2099-73930", "fixed", &[0, 1])],
    );
    advisory["product_tree"]["branches"][0]["branches"]
        .as_array_mut()
        .unwrap()
        .insert(
            1,
            json!({
                "category": "product_name",
                "name": "STREAM-2",
                "product": {
                    "name": "STREAM-2",
                    "product_id": "STREAM-2",
                    "product_identification_helper": {"cpe": "cpe:/a:example:product:2.0"}
                }
            }),
        );
    advisory["product_tree"]["relationships"][1]["relates_to_product_reference"] =
        json!("STREAM-2");
    advisory["product_tree"]["relationships"][1]["full_product_name"]["product_id"] =
        json!("STREAM-2:stream-2-lib");
    advisory["vulnerabilities"][0]["product_status"]["fixed"] =
        json!(["STREAM-1:stream-1-lib", "STREAM-2:stream-2-lib"]);
    advisory["vulnerabilities"][0]["remediations"] = json!([
        {
            "category": "vendor_fix", "details": "Upgrade STREAM-2",
            "url": "https://example.com/errata/STREAM-2",
            "product_ids": ["STREAM-2:stream-2-lib"]
        },
        {
            "category": "vendor_fix", "details": "Upgrade STREAM-1",
            "url": "https://example.com/errata/STREAM-1",
            "product_ids": ["STREAM-1:stream-1-lib"]
        }
    ]);
    ctx.ingest_json(advisory).await?;

    // When identical vulnerability/status/advisory tuples collapse.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = recommend(&app, &["pkg:maven/com.example/streamlib@1.0.0"]).await;

    // Then one assessment contains both distinct remediation entries in stable content order.
    let assessments =
        response["recommendations"]["pkg:maven/com.example/streamlib@1.0.0"][0]["vulnerabilities"]
            .as_array()
            .unwrap();
    assert_eq!(assessments.len(), 1);
    assert_eq!(assessments[0]["id"], "CVE-2099-73930");
    assert_eq!(assessments[0]["status"], "Fixed");
    assert_eq!(
        assessments[0]["advisory_id"],
        "https://red-hat.example.com/#TEST-REMEDIATION-STREAMS"
    );
    let remediations = assessments[0]["remediations"].as_array().unwrap();
    assert_eq!(
        remediations
            .iter()
            .map(|rem| (&rem["category"], &rem["details"], &rem["url"]))
            .collect::<Vec<_>>(),
        vec![
            (
                &json!("vendor_fix"),
                &json!("Upgrade STREAM-1"),
                &json!("https://example.com/errata/STREAM-1")
            ),
            (
                &json!("vendor_fix"),
                &json!("Upgrade STREAM-2"),
                &json!("https://example.com/errata/STREAM-2")
            ),
        ]
    );
    assert_eq!(
        remediations[0]["data"]["product_ids"],
        json!(["STREAM-1:stream-1-lib"])
    );
    assert_eq!(
        remediations[1]["data"]["product_ids"],
        json!(["STREAM-2:stream-2-lib"])
    );
    Ok(())
}

/// Verifies that a custom vulnerability status is reflected in the recommendation response.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_other_status(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
    use trustify_entity::{purl_status, status};

    // Given a package with a vulnerability whose status is overridden to a custom value
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:cargo/hyper@0.14.1-redhat-00001")?,
            &ctx.db,
        )
        .await?;

    ctx.ingest_documents(["osv/RUSTSEC-2021-0079.json"]).await?;

    let custom_status_id = Uuid::new_v4();
    let custom_status = status::ActiveModel {
        id: Set(custom_status_id),
        slug: Set("custom_status".to_string()),
        name: Set("Custom Status".to_string()),
        description: Set(Some("A custom status for testing".to_string())),
    };
    status::Entity::insert(custom_status).exec(&ctx.db).await?;

    let purl_statuses = purl_status::Entity::find()
        .filter(purl_status::Column::VulnerabilityId.eq("CVE-2021-32714"))
        .all(&ctx.db)
        .await?;

    assert!(!purl_statuses.is_empty());

    for ps in purl_statuses {
        let mut active: purl_status::ActiveModel = ps.into();
        active.status_id = Set(custom_status_id);
        active.update(&ctx.db).await?;
    }

    // When requesting recommendations
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:cargo/hyper@0.14.1"]).await;

    tracing::info!("{recommendations:#?}");

    // Then the vulnerability status reflects the custom status
    let entry =
        &recommendations["recommendations"].as_object().unwrap()["pkg:cargo/hyper@0.14.1"][0];
    let vulns = entry["vulnerabilities"].as_array().unwrap();
    let vuln = vulns
        .iter()
        .find(|v| v["id"].as_str().unwrap() == "CVE-2021-32714")
        .unwrap();

    assert_eq!(vuln["status"], "custom_status");

    Ok(())
}

/// Verifies that PURLs with no matching base package or an unparseable version produce the expected empty response.
#[test_context(TrustifyContext)]
#[rstest]
#[case::unknown_purl(
    "pkg:maven/com.example/nonexistent@1.0.0",
    json!({"pkg:maven/com.example/nonexistent@1.0.0": []})
)]
#[case::invalid_version(
    "pkg:maven/jakarta.el/jakarta.el-api@not-a-version",
    json!({})
)]
#[test_log::test(actix_web::test)]
async fn get_recommendations_no_match(
    ctx: &TrustifyContext,
    #[case] purl: &str,
    #[case] expected: Value,
) -> Result<(), anyhow::Error> {
    // Given an advisory is ingested
    ctx.ingest_documents(["cve/CVE-2022-45787.json"]).await?;

    // When requesting recommendations for a non-matching PURL
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &[purl]).await;

    // Then the response matches the expected empty result
    assert_eq!(recommendations["recommendations"], expected);

    Ok(())
}

/// Verifies a persisted winner without statuses resolves through the single batched status query.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_no_namespace(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given a Red Hat package with no namespace
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:cargo/serde@1.0.0-redhat-00001")?,
            &ctx.db,
        )
        .await?;

    // When requesting recommendations, record the service's query spans
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));
    let recommendations = recommend(&app, &["pkg:cargo/serde@1.0.0"])
        .with_subscriber(subscriber)
        .await;

    // Then the recommendation returns the Red Hat package from one status query
    assert_eq!(
        recommendations["recommendations"],
        json!({
            "pkg:cargo/serde@1.0.0": [{
                "package": "pkg:cargo/serde@1.0.0-redhat-00001",
                "vulnerabilities": []
            }]
        })
    );
    assert_eq!(
        spans
            .lock()
            .unwrap()
            .iter()
            .filter(|name| **name == "querying purl statuses")
            .count(),
        1,
        "a winner with no matching statuses should still be resolved by one status query"
    );

    Ok(())
}

/// Verifies correct handling of mixed input: a known PURL, an unknown PURL, and a versionless PURL.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_mixed(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given an advisory is ingested
    ctx.ingest_documents(["cve/CVE-2022-45787.json"]).await?;

    // When requesting recommendations for a mix of known, unknown, and versionless PURLs
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(
        &app,
        &[
            "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            "pkg:maven/com.example/nonexistent@1.0.0",
            "pkg:maven/jakarta.el/jakarta.el-api",
        ],
    )
    .await;

    // Then known PURLs get recommendations and unknown PURLs get empty arrays
    let entry = &recommendations["recommendations"]["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"];
    assert_eq!(
        entry[0]["package"],
        "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002"
    );
    // And the known PURL carries exactly its advisory's assessment
    assert_eq!(
        entry[0]["vulnerabilities"],
        json!([{
            "id": "CVE-2022-45787",
            "status": "NotAffected",
            "remediations": [],
            "advisory_id": "https://www.redhat.com/#CVE-2022-45787",
        }])
    );
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/com.example/nonexistent@1.0.0"],
        json!([])
    );

    Ok(())
}

/// Verifies that the versioned PURL (without qualifiers) is returned as the package string when no qualified PURL exists.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_fallback_package_str(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given a versioned PURL without a qualified PURL
    let base = ctx
        .graph
        .ingest_package(&Purl::from_str("pkg:cargo/tokio")?, &ctx.db)
        .await?;
    base.ingest_package_version(
        &Purl::from_str("pkg:cargo/tokio@1.0.0-redhat-00001")?,
        &ctx.db,
    )
    .await?;

    // When requesting recommendations
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:cargo/tokio@1.0.0"]).await;

    // Then the versioned PURL is returned as the package string
    let recs = recommendations["recommendations"].as_object().unwrap();
    assert_eq!(recs.len(), 1);

    let rec_list = recs["pkg:cargo/tokio@1.0.0"].as_array().unwrap();
    assert_eq!(rec_list.len(), 1);

    let package = rec_list[0]["package"].as_str().unwrap();
    assert_eq!(package, "pkg:cargo/tokio@1.0.0-redhat-00001");

    Ok(())
}

/// Verifies that a "fixed" vulnerability status maps to the Fixed VexStatus and uses the status name in the response.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_fixed_status(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
    use trustify_entity::{purl_status, status};

    // Given a package with a vulnerability whose status is set to "fixed"
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:cargo/hyper@0.14.1-redhat-00001")?,
            &ctx.db,
        )
        .await?;

    ctx.ingest_documents(["osv/RUSTSEC-2021-0079.json"]).await?;

    let fixed_status = status::Entity::find()
        .filter(status::Column::Slug.eq("fixed"))
        .one(&ctx.db)
        .await?;

    let status_id = if let Some(s) = fixed_status {
        s.id
    } else {
        let id = Uuid::new_v4();
        let new_status = status::ActiveModel {
            id: Set(id),
            slug: Set("fixed".to_string()),
            name: Set("Fixed".to_string()),
            description: Set(Some("Vulnerability has been fixed".to_string())),
        };
        status::Entity::insert(new_status).exec(&ctx.db).await?;
        id
    };

    let purl_statuses = purl_status::Entity::find()
        .filter(purl_status::Column::VulnerabilityId.eq("CVE-2021-32714"))
        .all(&ctx.db)
        .await?;

    for ps in purl_statuses {
        let mut active: purl_status::ActiveModel = ps.into();
        active.status_id = Set(status_id);
        active.update(&ctx.db).await?;
    }

    // When requesting recommendations
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:cargo/hyper@0.14.1"]).await;

    // Then the vulnerability status is reported as "Fixed"
    let entry =
        &recommendations["recommendations"].as_object().unwrap()["pkg:cargo/hyper@0.14.1"][0];
    let vuln = entry["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"].as_str().unwrap() == "CVE-2021-32714")
        .unwrap();

    assert_eq!(vuln["status"], "Fixed");

    Ok(())
}

/// Verifies that the recommend endpoint returns empty when no patterns are configured.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_no_patterns(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given the Hyper advisory and a redhat-patched version ingested
    ctx.ingest_documents(["osv/RUSTSEC-2021-0079.json", "cve/CVE-2021-32714.json"])
        .await?;
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:cargo/hyper@0.14.1.redhat-00001")?,
            &ctx.db,
        )
        .await?;

    // When requesting recommendations with no patterns configured
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let recommendations = recommend(&app, &["pkg:cargo/hyper@0.14.1"]).await;

    // Then no recommendations are returned
    let items = &recommendations["recommendations"]["pkg:cargo/hyper@0.14.1"];
    assert!(
        items.as_array().is_none_or(|v| v.is_empty()),
        "expected no recommendations when patterns are empty, got: {items}"
    );

    Ok(())
}

/// Verifies that the highest vendor rebuild number is recommended when multiple rebuilds exist.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_highest_rebuild_selected(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given two vendor rebuilds of the same upstream version
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00001")?,
            &ctx.db,
        )
        .await?;
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002")?,
            &ctx.db,
        )
        .await?;
    ctx.ingest_documents(["cve/CVE-2022-45787.json", "cve/CVE-2023-28867.json"])
        .await?;

    // When requesting recommendations
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.redhat-[0-9]+$").expect("valid pattern")],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let recommendations = recommend(&app, &["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"]).await;

    // Then the highest rebuild (redhat-00002) is returned, not an arbitrary one
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"][0]["package"],
        "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002",
    );

    Ok(())
}

/// Verifies that all patterns are evaluated and the highest vendor rebuild across all patterns is returned.
/// With find_map, only pattern 1's match is considered; filter_map+max_by evaluates both.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_best_across_patterns(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given pattern 1 matches myorg-00001 and pattern 2 matches redhat-00002.
    // "3.0.3.redhat-00002" > "3.0.3.myorg-00001" lexicographically (r > m),
    // so the correct answer is redhat-00002. With find_map only pattern 1 fires
    // and would return myorg-00001 — proving the bug.
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/jakarta.el/jakarta.el-api@3.0.3.myorg-00001")?,
            &ctx.db,
        )
        .await?;
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002")?,
            &ctx.db,
        )
        .await?;
    ctx.ingest_documents(["cve/CVE-2022-45787.json", "cve/CVE-2023-28867.json"])
        .await?;

    // When requesting recommendations with pattern 1 matching myorg and pattern 2 matching redhat
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![
                Regex::new(r"^(.+)\.myorg-[0-9]+$").expect("valid pattern 1"),
                Regex::new(r"^(.+)\.redhat-[0-9]+$").expect("valid pattern 2"),
            ],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let recommendations = recommend(&app, &["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"]).await;

    // Then the redhat-00002 rebuild wins (lexicographically greater than myorg-00001),
    // confirming all patterns were evaluated and the best result selected.
    assert_eq!(
        recommendations["recommendations"]["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"][0]["package"],
        "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002",
    );

    Ok(())
}

// ── Recommendation report tests ────────────────────────────────────────────

async fn recommend_report_req(app: &impl CallService, sbom_ids: &[Uuid]) -> Value {
    app.call_and_read_body_json(
        TestRequest::post()
            .uri("/api/v3/purl/recommend/report")
            .set_json(json!({ "sbom_ids": sbom_ids }))
            .to_request(),
    )
    .await
}

/// Builds a minimal CycloneDX 1.4 SBOM JSON with the given packages.
///
/// `serial` must be unique across ingested documents to prevent deduplication.
/// `packages` is a slice of `(name, version, purl)` tuples.
fn minimal_cdx(name: &str, serial: &str, packages: &[(&str, &str, &str)]) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "serialNumber": format!("urn:uuid:{serial}"),
        "metadata": {
            "component": {"type": "application", "name": name, "version": "1.0"}
        },
        "components": packages.iter().map(|(n, v, p)| json!({
            "type": "library",
            "name": n,
            "version": v,
            "purl": p,
        })).collect::<Vec<_>>()
    })
}

/// Builds a CycloneDX SBOM with one component carrying supplier and product CPE context.
fn contextual_cdx(name: &str, serial: &str, purl: &str, supplier: &str, cpe: &str) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "serialNumber": format!("urn:uuid:{serial}"),
        "metadata": {
            "component": {"type": "application", "name": name, "version": "1.0"}
        },
        "components": [{
            "type": "library",
            "name": "crosslib",
            "version": "1.0.0",
            "purl": purl,
            "cpe": cpe,
            "supplier": {"name": supplier}
        }]
    })
}

/// Repeated report winners share advisory metadata only within one request; new requests reload it.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_reuses_advisory_metadata_per_request(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given three winners: two share one advisory, while the third introduces another advisory.
    ctx.ingest_json(minimal_csaf_vex(
        "REPORT-LOOKUP-A",
        "Lookup Product A",
        &[
            (
                "lookup-a",
                "pkg:maven/com.example/lookup-a@1.0.0.redhat-00001",
            ),
            (
                "lookup-b",
                "pkg:maven/com.example/lookup-b@1.0.0.redhat-00001",
            ),
        ],
        &[("CVE-2099-95001", "fixed", &[0, 1])],
    ))
    .await?;
    ctx.ingest_json(minimal_csaf_vex(
        "REPORT-LOOKUP-B",
        "Lookup Product B",
        &[(
            "lookup-c",
            "pkg:maven/com.example/lookup-c@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-95002", "fixed", &[0])],
    ))
    .await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "report-lookup-reuse",
            "00000000-0000-0000-0000-950000000001",
            &[
                ("lookup-a", "1.0.0", "pkg:maven/com.example/lookup-a@1.0.0"),
                ("lookup-b", "1.0.0", "pkg:maven/com.example/lookup-b@1.0.0"),
                ("lookup-c", "1.0.0", "pkg:maven/com.example/lookup-c@1.0.0"),
            ],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));

    // When two requests use the same app, with an advisory metadata update between them.
    let (first, second) = async {
        let first = recommend_report_req(&app, &[sbom_id]).await;
        let updated = ctx.db.execute_unprepared(
            "UPDATE advisory SET identifier = 'https://test.example.com/#REPORT-LOOKUP-A-RENAMED' \
             WHERE identifier = 'https://test.example.com/#REPORT-LOOKUP-A'",
        ).await?;
        assert_eq!(updated.rows_affected(), 1);
        let second = recommend_report_req(&app, &[sbom_id]).await;
        Ok::<_, anyhow::Error>((first, second))
    }
    .with_subscriber(subscriber)
    .await?;

    // Then each package keeps its own CVE/source, and the second request sees fresh metadata.
    for (report, shared_source) in [
        (&first, "https://test.example.com/#REPORT-LOOKUP-A"),
        (&second, "https://test.example.com/#REPORT-LOOKUP-A-RENAMED"),
    ] {
        assert_eq!(report["impact_summary"]["addressable_packages"], 3);
        assert_eq!(report["sboms"][0]["vulnerability_count"], 2);
        let packages = report["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 3);
        for (name, vulnerability, source) in [
            ("lookup-a", "CVE-2099-95001", shared_source),
            ("lookup-b", "CVE-2099-95001", shared_source),
            (
                "lookup-c",
                "CVE-2099-95002",
                "https://test.example.com/#REPORT-LOOKUP-B",
            ),
        ] {
            let purl = format!("pkg:maven/com.example/{name}@1.0.0");
            let package = packages
                .iter()
                .find(|package| package["purl"] == purl)
                .unwrap();
            assert_eq!(package["recommended_purl"], format!("{purl}.redhat-00001"));
            assert_eq!(package["vulnerabilities"], json!([vulnerability]));
            assert_eq!(package["advisory_id"], source);
            assert_eq!(package["found_in"], json!([sbom_id]));
        }
    }

    // Each advisory is loaded once when first encountered in each request, not once per winner.
    // Selection no longer loads a redundant recommendation-status batch for reports.
    // Only the correlation cache loads each distinct advisory, once per request.
    assert_eq!(
        spans
            .lock()
            .unwrap()
            .iter()
            .filter(|name| **name == "loading advisories")
            .count(),
        4,
        "each request should load each distinct winner advisory once"
    );
    Ok(())
}

/// Verifies that a report for two SBOMs returns correct aggregated data.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_aggregated_data(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given CVE advisories that create both upstream and vendor versioned PURLs in the DB
    ctx.ingest_documents(["cve/CVE-2022-45787.json", "cve/CVE-2023-28867.json"])
        .await?;

    // And two SBOMs each containing the upstream jakarta.el-api@3.0.3
    let sbom1 = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-report-1",
            "00000000-0000-0000-0000-000000000001",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;
    let sbom2 = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-report-2",
            "00000000-0000-0000-0000-000000000002",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;

    // When generating the report
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom1, sbom2]).await;

    tracing::info!("{report:#?}");

    // Then provenance-specific report rows remain separate while each SBOM counts one package.
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 2);
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);

    // And each advisory winner has a row pointing to the same vendor patch.
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 2);
    for package in packages {
        assert_eq!(package["purl"], "pkg:maven/jakarta.el/jakarta.el-api@3.0.3");
        assert_eq!(
            package["recommended_purl"],
            "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002"
        );
        assert_eq!(package["found_in"].as_array().unwrap().len(), 2);
    }
    assert!(packages.iter().any(|package| {
        package["advisory_id"] == "https://www.redhat.com/#CVE-2022-45787"
            && package["vulnerabilities"] == json!(["CVE-2022-45787"])
    }));
    assert!(packages.iter().any(|package| {
        package["advisory_id"] == "https://www.redhat.com/#CVE-2023-28867"
            && package["vulnerabilities"] == json!(["CVE-2023-28867"])
    }));

    // And each SBOM shows 1 addressable package
    let sboms = report["sboms"].as_array().unwrap();
    assert_eq!(sboms.len(), 2);
    for sbom in sboms {
        assert_eq!(sbom["addressable_packages"], 1);
    }

    Ok(())
}

/// Verifies that the same package in two SBOMs appears once with both SBOM IDs in found_in.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_deduplication(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given a CVE advisory that creates the upstream and vendor versioned PURLs
    ctx.ingest_documents(["cve/CVE-2022-45787.json"]).await?;

    // And two SBOMs each containing the same upstream package
    let sbom1 = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-dedup-1",
            "00000000-0000-0000-0000-000000000003",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;
    let sbom2 = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-dedup-2",
            "00000000-0000-0000-0000-000000000004",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;

    // When generating the report for both SBOMs
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom1, sbom2]).await;

    // Then the package appears exactly once
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(
        packages.len(),
        1,
        "expected exactly one deduplicated package"
    );

    // And found_in contains both SBOM IDs
    let found_in = packages[0]["found_in"].as_array().unwrap();
    assert_eq!(found_in.len(), 2, "expected both SBOM IDs in found_in");

    let mut found_ids: Vec<String> = found_in
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    found_ids.sort();
    let mut expected = vec![sbom1.to_string(), sbom2.to_string()];
    expected.sort();
    assert_eq!(found_ids, expected);

    Ok(())
}

/// Ingests the Lightwell build-collision reproducer with independent CVEs in either advisory order.
async fn ingest_lightwell_fixing_builds(
    ctx: &TrustifyContext,
    newest_first: bool,
) -> anyhow::Result<Uuid> {
    const UPSTREAM: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";

    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "jackson-core-2.17.3",
            "00000000-0000-0000-0000-789500000001",
            &[("jackson-core", "2.17.3", UPSTREAM)],
        ))
        .await?
        .id,
    )?;
    let mut fixes = [
        (
            "RHLW-2026-18cc190ee66fb1ed",
            "CVE-2026-68498",
            "2.17.3.rhlw-00006",
        ),
        (
            "RHLW-2026-7dcb1a44e2edeb0e",
            "CVE-2026-18401",
            "2.17.3.rhlw-00005",
        ),
    ];
    if !newest_first {
        fixes.reverse();
    }
    for (advisory, cve, fixed_version) in fixes {
        ctx.ingest_json(json!({
            "schema_version": "1.7.3",
            "id": advisory,
            "modified": "2026-01-01T00:00:00Z",
            "aliases": [cve],
            "affected": [{
                "package": {
                    "ecosystem": "Maven",
                    "name": "com.fasterxml.jackson.core:jackson-core",
                    "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core"
                },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.17.3"}, {"fixed": fixed_version}]
                }],
                "versions": ["2.17.3"]
            }]
        }))
        .await?;
    }

    Ok(sbom_id)
}

/// Verifies the report keeps both Lightwell fixing builds of one upstream package with their own
/// advisory evidence instead of collapsing onto the highest build (TC-7852).
#[test_context(TrustifyContext)]
#[rstest]
#[test_log::test(actix_web::test)]
async fn recommend_report_retains_separate_fixing_builds(
    ctx: &TrustifyContext,
    #[values(false, true)] newest_first: bool,
) -> anyhow::Result<()> {
    const UPSTREAM: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    const BUILD_5: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005";
    const BUILD_6: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006";

    // Given two independent fixing builds, in either ingestion order
    let sbom_id = ingest_lightwell_fixing_builds(ctx, newest_first).await?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating the report for the upstream package
    let report = recommend_report_req(&app, &[sbom_id]).await;
    tracing::info!("{report:#?}");

    // Then both fixing builds remain as separate rows carrying their own evidence
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(
        packages.len(),
        2,
        "both fixing builds must be retained: {packages:#?}"
    );
    for (build, advisory, cve) in [
        (BUILD_5, "RHLW-2026-7dcb1a44e2edeb0e", "CVE-2026-18401"),
        (BUILD_6, "RHLW-2026-18cc190ee66fb1ed", "CVE-2026-68498"),
    ] {
        let package = packages
            .iter()
            .find(|package| package["recommended_purl"] == build)
            .unwrap_or_else(|| panic!("missing fixing build {build}: {packages:#?}"));
        assert_eq!(package["purl"], UPSTREAM);
        assert_eq!(package["advisory_id"], advisory);
        assert_eq!(package["vulnerabilities"], json!([cve]));
        assert_eq!(package["found_in"], json!([sbom_id]));
    }

    // And the extra row does not inflate distinct counts while both CVEs stay addressed
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 1);
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 2);

    Ok(())
}

/// Verifies ordinary recommendations promote an applicable fix, not the first or shipped build.
#[test_context(TrustifyContext)]
#[rstest]
#[test_log::test(actix_web::test)]
async fn get_recommendations_selects_best_of_separate_fixing_builds(
    ctx: &TrustifyContext,
    #[values(false, true)] newest_first: bool,
) -> anyhow::Result<()> {
    const UPSTREAM: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    const BUILD_5: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005";
    const BUILD_6: &str = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006";

    // Given a shipped lower build affected by the advisory fixed in BUILD_6, in either order
    ingest_lightwell_fixing_builds(ctx, newest_first).await?;
    ctx.ingest_json(minimal_cdx(
        "shipped-jackson-core",
        "00000000-0000-0000-0000-789500000006",
        &[("jackson-core", "2.17.3.rhlw-00005", BUILD_5)],
    ))
    .await?;

    // And a higher synthetic fix whose affected range does not include the shipped build.
    // Matching sorts this target first regardless of advisory ingestion order.
    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "RHLW-unrelated-higher-build",
        "modified": "2026-01-01T00:00:00Z",
        "aliases": ["CVE-2026-70003"],
        "affected": [{
            "package": {
                "ecosystem": "Maven",
                "name": "com.fasterxml.jackson.core:jackson-core",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core"
            },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "2.17.3.rhlw-00006"},
                    {"fixed": "2.17.3.rhlw-00007"}
                ]
            }]
        }]
    }))
    .await?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When requesting ordinary recommendations
    let recommendations = recommend(&app, &[UPSTREAM]).await;

    // Then neither the first sorted match (00007) nor the shipped preference (00005) wins
    let entries = recommendations["recommendations"][UPSTREAM]
        .as_array()
        .unwrap();
    assert_eq!(
        entries.len(),
        1,
        "ordinary recommendations keep a single best build"
    );
    assert_eq!(entries[0]["package"], BUILD_6);
    let fixed = entries[0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vulnerability| vulnerability["id"] == "CVE-2026-68498")
        .expect("the selected build must carry the relevant fixing evidence");
    assert_eq!(fixed["status"], "Fixed");

    Ok(())
}

/// Verifies persisted vendor builds are retained per fixing target across repeated SBOMs, even
/// when several recommend patterns match the same versions.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_retains_separate_persisted_fixing_builds(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    const UPSTREAM: &str = "pkg:maven/com.example/persisted-builds@2.0.0";
    const BUILD_1: &str = "pkg:maven/com.example/persisted-builds@2.0.0.rhlw-00001";
    const BUILD_2: &str = "pkg:maven/com.example/persisted-builds@2.0.0.rhlw-00002";

    // Given two persisted vendor builds, each fixed by its own advisory for a distinct CVE
    for (advisory, component, purl, cve) in [
        (
            "RHLW-2026-PERSISTED-00001",
            "persisted-builds-00001",
            BUILD_1,
            "CVE-2026-70001",
        ),
        (
            "RHLW-2026-PERSISTED-00002",
            "persisted-builds-00002",
            BUILD_2,
            "CVE-2026-70002",
        ),
    ] {
        ctx.ingest_json(minimal_csaf_vex(
            advisory,
            "Persisted Builds Product 2.0",
            &[(component, purl)],
            &[(cve, "fixed", &[0])],
        ))
        .await?;
    }

    // And the upstream package is repeated across two SBOMs
    let mut sboms = Vec::new();
    for (index, serial) in [
        "00000000-0000-0000-0000-789500000002",
        "00000000-0000-0000-0000-789500000003",
    ]
    .iter()
    .enumerate()
    {
        sboms.push(Uuid::parse_str(
            &ctx.ingest_json(minimal_cdx(
                &format!("persisted-builds-{index}"),
                serial,
                &[("persisted-builds", "2.0.0", UPSTREAM)],
            ))
            .await?
            .id,
        )?);
    }
    let mut expected_found_in = sboms.clone();
    expected_found_in.sort();

    // And two overlapping configured patterns both match the same builds
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![
                Regex::new(r"^(.+)\.rhlw-[0-9]+$")?,
                Regex::new(r"^(.+)[.-]rhlw-[0-9]+$")?,
            ],
            recommend_report_package_limit: 2,
            recommend_report_candidate_limit: 2,
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating the report for both SBOMs
    let report = recommend_report_req(&app, &sboms).await;
    tracing::info!("{report:#?}");

    // Then each fixing target keeps exactly one row with its own advisory and CVE
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(
        packages.len(),
        2,
        "one row per fixing target, without duplicates: {packages:#?}"
    );
    for (build, advisory, cve) in [
        (
            BUILD_1,
            "https://test.example.com/#RHLW-2026-PERSISTED-00001",
            "CVE-2026-70001",
        ),
        (
            BUILD_2,
            "https://test.example.com/#RHLW-2026-PERSISTED-00002",
            "CVE-2026-70002",
        ),
    ] {
        let package = packages
            .iter()
            .find(|package| package["recommended_purl"] == build)
            .unwrap_or_else(|| panic!("missing fixing build {build}: {packages:#?}"));
        assert_eq!(package["purl"], UPSTREAM);
        assert_eq!(package["advisory_id"], advisory);
        assert_eq!(package["vulnerabilities"], json!([cve]));
        assert_eq!(package["found_in"], json!(expected_found_in));
    }

    // And both SBOMs still count one distinct package and both addressed CVEs
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 2);
    for sbom in report["sboms"].as_array().unwrap() {
        assert_eq!(sbom["addressable_packages"], 1);
        assert_eq!(sbom["vulnerability_count"], 2);
    }

    Ok(())
}

/// Verifies reports recommend only upgrades from installed vendor builds in the original collision.
#[test_context(TrustifyContext)]
#[rstest]
#[case::base("2.17.3", &["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"])]
#[case::normalized_base("v2.17.3", &["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"])]
#[case::older_build("2.17.3.rhlw-00004", &["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"])]
#[case::normalized_older_build("v2.17.3.rhlw-00004", &["2.17.3.rhlw-00005", "2.17.3.rhlw-00006"])]
#[case::first_fix_installed("2.17.3.rhlw-00005", &["2.17.3.rhlw-00006"])]
#[case::latest_fix_installed("2.17.3.rhlw-00006", &[])]
#[case::normalized_first_fix_installed("v2.17.3.rhlw-00005", &["2.17.3.rhlw-00006"])]
#[case::normalized_latest_fix_installed("v2.17.3.rhlw-00006", &[])]
#[case::newer_build_installed("2.17.3.rhlw-00007", &[])]
#[test_log::test(actix_web::test)]
async fn recommend_report_does_not_downgrade_vendor_builds(
    ctx: &TrustifyContext,
    #[case] installed_version: &str,
    #[case] expected_versions: &[&str],
) -> anyhow::Result<()> {
    // Given the two original fixing builds and an SBOM with the selected installed version
    ingest_lightwell_fixing_builds(ctx, false).await?;
    let installed_purl =
        format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{installed_version}");
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "installed-jackson-core",
            "00000000-0000-0000-0000-789500000004",
            &[("jackson-core", installed_version, &installed_purl)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating a report for that installed package
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then only strictly newer fixing builds remain, with their exact evidence and SBOM membership
    let packages = report["packages"].as_array().unwrap();
    let actual_targets = packages
        .iter()
        .map(|row| row["recommended_purl"].as_str().unwrap().to_string())
        .collect::<BTreeSet<_>>();
    let expected_targets = expected_versions
        .iter()
        .map(|version| format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{version}"))
        .collect::<BTreeSet<_>>();
    assert_eq!(actual_targets, expected_targets);
    assert_eq!(packages.len(), expected_versions.len());
    for row in packages {
        assert_eq!(row["purl"], installed_purl);
        assert_eq!(row["found_in"], json!([sbom_id]));
        let (advisory, cve) = match row["recommended_purl"].as_str().unwrap() {
            "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005" => {
                ("RHLW-2026-7dcb1a44e2edeb0e", "CVE-2026-18401")
            }
            "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006" => {
                ("RHLW-2026-18cc190ee66fb1ed", "CVE-2026-68498")
            }
            target => panic!("unexpected fixing target {target}"),
        };
        assert_eq!(row["advisory_id"], advisory);
        assert_eq!(row["vulnerabilities"], json!([cve]));
    }
    let addressable = usize::from(!expected_versions.is_empty());
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": addressable, "addressable_packages": addressable})
    );
    assert_eq!(report["sboms"].as_array().unwrap().len(), 1);
    assert_eq!(report["sboms"][0]["id"], json!(sbom_id));
    assert_eq!(report["sboms"][0]["addressable_packages"], addressable);
    assert_eq!(
        report["sboms"][0]["vulnerability_count"],
        expected_versions.len()
    );
    Ok(())
}

/// Verifies mixed-width, zero-padded, and arbitrarily large vendor build numbers are upgrades-only.
#[test_context(TrustifyContext)]
#[rstest]
#[case::mixed_width_older_target(
    "2.17.3.rhlw-00010",
    r"^(.+)\.rhlw-[0-9]+$",
    ["0009", "00011"],
    &["00011"]
)]
#[case::mixed_width_newer_targets(
    "2.17.3.rhlw-0009",
    r"^(.+)\.rhlw-[0-9]+$",
    ["00010", "00011"],
    &["00010", "00011"]
)]
#[case::equal_with_fewer_zeroes(
    "2.17.3.rhlw-00009",
    r"^(.+)\.rhlw-[0-9]+$",
    ["0009", "00010"],
    &["00010"]
)]
#[case::equal_with_more_zeroes(
    "2.17.3.rhlw-0009",
    r"^(.+)\.rhlw-[0-9]+$",
    ["00009", "00010"],
    &["00010"]
)]
#[case::only_equal_targets(
    "2.17.3.rhlw-00009",
    r"^(.+)\.rhlw-[0-9]+$",
    ["0009", "000009"],
    &[]
)]
#[case::beyond_u64(
    "2.17.3.rhlw-99999999999999999999",
    r"^(.+)\.rhlw-[0-9]+$",
    ["99999999999999999998", "100000000000000000000"],
    &["100000000000000000000"]
)]
#[case::beyond_u64_equal_padding(
    "2.17.3.rhlw-099999999999999999999",
    r"^(.+)\.rhlw-[0-9]+$",
    ["99999999999999999999", "100000000000000000000"],
    &["100000000000000000000"]
)]
#[case::leading_v_outside_capture_older_target(
    "v2.17.3.rhlw-00010",
    r"^v?([0-9]+\.[0-9]+\.[0-9]+)\.rhlw-[0-9]+$",
    ["0009", "00011"],
    &["00011"]
)]
#[case::leading_v_outside_capture_equal_padding(
    "v2.17.3.rhlw-00009",
    r"^v?([0-9]+\.[0-9]+\.[0-9]+)\.rhlw-[0-9]+$",
    ["0009", "00010"],
    &["00010"]
)]
#[test_log::test(actix_web::test)]
async fn recommend_report_orders_vendor_build_suffixes_numerically(
    ctx: &TrustifyContext,
    #[case] installed_version: &str,
    #[case] pattern: &str,
    #[case] fixing_builds: [&str; 2],
    #[case] expected_builds: &[&str],
) -> anyhow::Result<()> {
    // Given advisory-only fixing targets and an installed build with explicit affected evidence
    let installed_purl =
        format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{installed_version}");
    let fixes = [
        (fixing_builds[0], "RHLW-ordering-first", "CVE-2026-79351"),
        (fixing_builds[1], "RHLW-ordering-second", "CVE-2026-79352"),
    ];
    for (build, advisory, cve) in fixes {
        let fixed_version = format!("2.17.3.rhlw-{build}");
        let ingested = ctx
            .ingest_json(json!({
                "schema_version": "1.7.3",
                "id": advisory,
                "modified": "2026-01-01T00:00:00Z",
                "aliases": [cve],
                "affected": [{
                    "package": {
                        "ecosystem": "Maven",
                        "name": "com.fasterxml.jackson.core:jackson-core",
                        "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core"
                    },
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.17.3"}, {"fixed": fixed_version}]
                    }],
                    "versions": [installed_version]
                }]
            }))
            .await?;

        // OSV enumerations state Affected, but only the native range receives the fix link.
        // Give this exact source its own advisory's remediation explicitly so this fixture
        // tests report build ordering independently of Maven's lexical qualifier ordering.
        let advisory_id = Uuid::parse_str(&ingested.id)?;
        let exact_status = purl_status::Entity::find()
            .join(
                JoinType::InnerJoin,
                purl_status::Relation::VersionRange.def(),
            )
            .filter(purl_status::Column::AdvisoryId.eq(advisory_id))
            .filter(purl_status::Column::VulnerabilityId.eq(cve))
            .filter(version_range::Column::LowVersion.eq(installed_version))
            .filter(version_range::Column::HighVersion.eq(installed_version))
            .filter(version_range::Column::LowInclusive.eq(true))
            .filter(version_range::Column::HighInclusive.eq(true))
            .one(&ctx.db)
            .await?
            .expect("OSV versions must create the exact installed affected status");
        let fixing_remediation = remediation::Entity::find()
            .filter(remediation::Column::AdvisoryId.eq(advisory_id))
            .filter(remediation::Column::VulnerabilityId.eq(cve))
            .one(&ctx.db)
            .await?
            .expect("the same advisory must provide its own fixing remediation");
        assert_eq!(fixing_remediation.data, json!({"fixed": fixed_version}));
        assert_eq!(
            fixing_remediation.category,
            remediation::RemediationCategory::VendorFix
        );
        remediation_purl_status::Entity::insert(remediation_purl_status::ActiveModel {
            remediation_id: Set(fixing_remediation.id),
            purl_status_id: Set(exact_status.id),
        })
        .on_conflict_do_nothing()
        .exec_without_returning(&ctx.db)
        .await?;
    }
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "installed-jackson-core-ordering",
            "00000000-0000-0000-0000-793500000001",
            &[("jackson-core", installed_version, &installed_purl)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(pattern)?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When reporting upgrades, numeric equality is not actionable, even with different padding
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then only the expected targets survive, each with its own advisory, CVE, and SBOM membership
    let packages = report["packages"].as_array().unwrap();
    let actual_targets = packages
        .iter()
        .map(|row| row["recommended_purl"].as_str().unwrap().to_string())
        .collect::<BTreeSet<_>>();
    let expected_targets = expected_builds
        .iter()
        .map(|build| {
            format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-{build}")
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual_targets, expected_targets);
    assert_eq!(packages.len(), expected_builds.len());
    for build in expected_builds {
        let target =
            format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-{build}");
        let row = packages
            .iter()
            .find(|row| row["recommended_purl"] == target)
            .unwrap();
        let (_, advisory, cve) = fixes.iter().find(|(fixed, _, _)| fixed == build).unwrap();
        assert_eq!(row["purl"], installed_purl);
        assert_eq!(row["advisory_id"], *advisory);
        assert_eq!(row["vulnerabilities"], json!([cve]));
        assert_eq!(row["found_in"], json!([sbom_id]));
    }
    let addressable = usize::from(!expected_builds.is_empty());
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": addressable, "addressable_packages": addressable})
    );
    assert_eq!(report["sboms"].as_array().unwrap().len(), 1);
    assert_eq!(report["sboms"][0]["id"], json!(sbom_id));
    assert_eq!(report["sboms"][0]["addressable_packages"], addressable);
    assert_eq!(
        report["sboms"][0]["vulnerability_count"],
        expected_builds.len()
    );

    Ok(())
}

/// Verifies over-budget reports run no candidate evidence queries; exact-budget reports do.
#[test_context(TrustifyContext)]
#[rstest]
#[case::zero_budget(0, 1, 2)]
#[case::single_group(1, 1, 2)]
#[case::multiple_groups(3, 2, 4)]
#[test_log::test(actix_web::test)]
async fn recommend_report_rejects_candidate_expansion(
    ctx: &TrustifyContext,
    #[case] limit: u64,
    #[case] input_count: usize,
    #[case] target_count: usize,
) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};

    // Given input packages at their independent input limit, with two targets per version group
    // A leading-v upstream creates an independent version group without adding a vendor candidate:
    // two input associations produce two groups times two fixing targets, exactly four evaluations.
    ingest_lightwell_fixing_builds(ctx, false).await?;
    let packages = [
        (
            "jackson-core",
            "2.17.3",
            "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3",
        ),
        (
            "jackson-core",
            "v2.17.3",
            "pkg:maven/com.fasterxml.jackson.core/jackson-core@v2.17.3",
        ),
    ];
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "candidate-expansion",
            "00000000-0000-0000-0000-789500000005",
            &packages[..input_count],
        ))
        .await?
        .id,
    )?;
    let config = Config {
        recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
        recommend_report_package_limit: input_count as u64,
        recommend_report_candidate_limit: limit,
        ..Default::default()
    };
    let app = caller_with(ctx, config.clone(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));

    // When expansion would exceed the resolution budget
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [sbom_id]}))
                .to_request(),
        )
        .with_subscriber(subscriber)
        .await;

    // Then the whole report is rejected rather than truncated or returned partially
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "candidate_limit_exceeded");
    assert_eq!(
        body["message"],
        format!("Remediation report candidate targets exceed maximum ({limit})")
    );

    // And enumeration reaches the candidate lookup, but rejects before evidence extraction/loading
    let rejection_spans = spans.lock().unwrap().clone();
    assert!(rejection_spans.contains(&"querying vendor-fix statuses"));
    assert!(
        !rejection_spans.contains(&"match_identifiers"),
        "over-budget reports must reject before extracting candidate evidence"
    );
    assert!(
        !rejection_spans.contains(&"loading eligible advisories"),
        "over-budget reports must reject before loading candidate evidence metadata"
    );

    // When the same request has exactly enough budget, the recorder must observe both operations.
    // This control prevents a missing/disabled trace from making the rejection assertions vacuous.
    spans.lock().unwrap().clear();
    let app = caller_with(
        ctx,
        Config {
            recommend_report_candidate_limit: target_count as u64,
            ..config
        },
        PaginationCache::for_test(),
    )
    .await?;
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [sbom_id]}))
                .to_request(),
        )
        .with_subscriber(subscriber)
        .await;

    // Then every target is returned and evidence-query observation is demonstrably active
    assert_eq!(response.status(), StatusCode::OK);
    let report: Value = read_body_json(response).await;
    assert_eq!(report["packages"].as_array().unwrap().len(), target_count);
    for (_, _, upstream) in &packages[..input_count] {
        for (version, advisory, cve) in [
            (
                "2.17.3.rhlw-00005",
                "RHLW-2026-7dcb1a44e2edeb0e",
                "CVE-2026-18401",
            ),
            (
                "2.17.3.rhlw-00006",
                "RHLW-2026-18cc190ee66fb1ed",
                "CVE-2026-68498",
            ),
        ] {
            assert!(report["packages"].as_array().unwrap().contains(&json!({
                "purl": upstream,
                "recommended_purl": format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{version}"),
                "advisory_id": advisory,
                "vulnerabilities": [cve],
                "found_in": [sbom_id]
            })));
        }
    }
    assert_eq!(
        report["impact_summary"]["addressable_packages"],
        input_count
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 2);
    let allowed_spans = spans.lock().unwrap();
    assert!(allowed_spans.contains(&"match_identifiers"));
    assert!(allowed_spans.contains(&"loading eligible advisories"));
    Ok(())
}

/// Verifies equivalent contexts share budget while provider and CPE-weight changes consume it anew.
#[test_context(TrustifyContext)]
#[rstest]
#[case::equivalent_contexts(false, false, 1)]
#[case::independent_providers(true, false, 2)]
#[case::independent_weighted_contexts(false, true, 2)]
#[test_log::test(actix_web::test)]
async fn recommend_report_candidate_budget_preserves_contexts(
    ctx: &TrustifyContext,
    #[case] different_provider: bool,
    #[case] swapped_context: bool,
    #[case] candidate_count: u64,
) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};

    const UPSTREAM: &str = "pkg:maven/com.example/crosslib@1.0.0";
    const TARGET: &str = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let local_cpe = "cpe:/a:example:budget-product:1.0";
    let root_cpe = "cpe:/a:example:budget-product:2.0";

    // Given one target with fixed evidence under both products and two registered suppliers
    register_report_provider_aliases(ctx).await?;
    for (advisory, cpe) in [("BUDGET-LOCAL", local_cpe), ("BUDGET-ROOT", root_cpe)] {
        ctx.ingest_json(contextual_csaf_vex(
            advisory,
            MINIMAL_CSAF_RELEASE_DATE,
            "Upstream",
            "Product",
            cpe,
            &[("crosslib", TARGET)],
            &[("CVE-2099-79320", "fixed", &[0])],
        ))
        .await?;
    }
    let mut sboms = Vec::new();
    for index in 0..2 {
        let supplier = if index == 1 && different_provider {
            "Red Hat"
        } else {
            "Upstream"
        };
        let (component_cpe, describing_cpe) = if index == 1 && swapped_context {
            (root_cpe, local_cpe)
        } else {
            (local_cpe, root_cpe)
        };
        let serial = Uuid::from_u128(793_200 + index).to_string();
        let mut document = contextual_cdx(
            "candidate-budget-context",
            &serial,
            UPSTREAM,
            supplier,
            component_cpe,
        );
        document["components"][0]["bom-ref"] = json!("crosslib");
        document["metadata"]["component"]["cpe"] = json!(describing_cpe);
        sboms.push(Uuid::parse_str(&ctx.ingest_json(document).await?.id)?);
    }
    let config = Config {
        recommend_patterns: vec![
            Regex::new(r"^(.+)\.redhat-[0-9]+$")?,
            Regex::new(r"^(.+)[.-]redhat-[0-9]+$")?,
        ],
        recommend_report_package_limit: 2,
        recommend_report_candidate_limit: candidate_count - 1,
        ..Default::default()
    };
    let app = caller_with(ctx, config.clone(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));

    // When capacity is one evaluation short, with overlapping patterns and identical target PURLs
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": sboms}))
                .to_request(),
        )
        .with_subscriber(subscriber)
        .await;

    // Then every context arrangement rejects before evidence preparation
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "candidate_limit_exceeded");
    assert_eq!(
        body["message"],
        format!(
            "Remediation report candidate targets exceed maximum ({})",
            candidate_count - 1
        )
    );
    let rejection_spans = spans.lock().unwrap().clone();
    assert!(rejection_spans.contains(&"querying vendor-fix statuses"));
    assert!(!rejection_spans.contains(&"match_identifiers"));
    assert!(!rejection_spans.contains(&"loading eligible advisories"));

    // When exactly enough capacity is provided, equivalent contexts still consume only one unit
    spans.lock().unwrap().clear();
    let app = caller_with(
        ctx,
        Config {
            recommend_report_candidate_limit: candidate_count,
            ..config
        },
        PaginationCache::for_test(),
    )
    .await?;
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": sboms}))
                .to_request(),
        )
        .with_subscriber(subscriber)
        .await;

    // Then every context keeps its own membership and evidence while extraction is shared
    assert_eq!(response.status(), StatusCode::OK);
    let report: Value = read_body_json(response).await;
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), candidate_count as usize);
    let mut together = sboms.clone();
    together.sort();
    for (index, sbom_id) in sboms.iter().enumerate() {
        let advisory = if index == 1 && swapped_context {
            "BUDGET-ROOT"
        } else {
            "BUDGET-LOCAL"
        };
        let found_in = if candidate_count == 1 {
            together.clone()
        } else {
            vec![*sbom_id]
        };
        assert!(packages.contains(&json!({
            "purl": UPSTREAM,
            "recommended_purl": TARGET,
            "advisory_id": format!("https://upstream.example.com/#{advisory}"),
            "vulnerabilities": ["CVE-2099-79320"],
            "found_in": found_in
        })));
    }
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 2);
    for sbom in report["sboms"].as_array().unwrap() {
        assert_eq!(sbom["addressable_packages"], 1);
        assert_eq!(sbom["vulnerability_count"], 1);
    }
    let allowed_spans = spans.lock().unwrap();
    assert!(allowed_spans.contains(&"match_identifiers"));
    assert_eq!(
        allowed_spans
            .iter()
            .filter(|span| **span == "loading eligible advisories")
            .count(),
        1,
        "raw evidence metadata is prepared once even for independent resolution contexts"
    );
    Ok(())
}

/// Verifies that the report returns 413 package_limit_exceeded when total packages exceed the limit.
#[test_context(TrustifyContext)]
#[rstest]
#[case::zero_budget(0)]
#[case::one_over_budget(1)]
#[test_log::test(actix_web::test)]
async fn recommend_report_package_limit_exceeded(
    ctx: &TrustifyContext,
    #[case] limit: u64,
) -> Result<(), anyhow::Error> {
    use actix_web::http::StatusCode;

    // Given an SBOM with two package associations and a generous independent candidate budget
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-limit",
            "00000000-0000-0000-0000-000000000005",
            &[
                (
                    "jakarta.el-api",
                    "3.0.3",
                    "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
                ),
                ("other", "1.0.0", "pkg:maven/com.example/other@1.0.0"),
            ],
        ))
        .await?
        .id,
    )?;

    // When the input package count exceeds its own limit
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: PurlService::default_recommend_patterns(),
            recommend_report_package_limit: limit,
            recommend_report_candidate_limit: 1_000_000,
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let resp = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({ "sbom_ids": [sbom_id] }))
                .to_request(),
        )
        .await;

    // Then 413 is returned with the package_limit_exceeded error code
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = actix_web::test::read_body_json(resp).await;
    assert_eq!(body["error"], "package_limit_exceeded");
    assert_eq!(
        body["message"],
        format!("Total packages (2) exceeds maximum ({limit}).")
    );

    Ok(())
}

/// Verifies that SBOMs with no matching recommendations return a valid empty report with zero counts.
#[test_context(TrustifyContext)]
#[rstest]
#[test_log::test(actix_web::test)]
async fn recommend_report_empty_result(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given an SBOM with a package that has no vendor recommendation in the DB
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-empty",
            "00000000-0000-0000-0000-000000000006",
            &[("some-lib", "1.0.0", "pkg:maven/com.example/some-lib@1.0.0")],
        ))
        .await?
        .id,
    )?;

    // When generating the report with zero candidate capacity and no vendor patches available
    let app = caller_with(
        ctx,
        Config {
            recommend_report_package_limit: 1,
            recommend_report_candidate_limit: 0,
            ..vendor_config()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the report has zero counts and an empty packages list
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 0);
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["packages"].as_array().unwrap().len(), 0);
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);

    Ok(())
}

/// Verifies that when no recommendation patterns are configured, the endpoint returns 422
/// because the Recommendations capability is not active.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_no_patterns(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    use actix_web::http::StatusCode;

    // Given an SBOM with a package
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-no-patterns",
            "00000000-0000-0000-0000-000000000007",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;

    // When requesting a report with no recommendation patterns configured
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    let resp = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({ "sbom_ids": [sbom_id] }))
                .to_request(),
        )
        .await;

    // Then the capability gate rejects the request
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    Ok(())
}

/// Verifies that only vulnerabilities addressed by the recommended PURL (fixed/not_affected)
/// appear in the report; affected/under_investigation CVEs are excluded.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_filters_to_addressed_vulns(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given CVE-2022-45787 has status "not_affected" for jakarta.el-api@3.0.3.redhat-00002
    // (the vendor patch found by the redhat pattern)
    ctx.ingest_documents(["cve/CVE-2022-45787.json"]).await?;

    // And an SBOM containing the upstream package
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-vuln-filter",
            "00000000-0000-0000-0000-000000000008",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;

    // When generating the report
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    tracing::info!("{report:#?}");

    // Then the vendor patch is found (package entry exists)
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(
        packages[0]["recommended_purl"],
        "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002"
    );

    // And the not_affected CVE DOES appear — it is addressed by the recommendation
    let vulns = packages[0]["vulnerabilities"].as_array().unwrap();
    assert!(
        vulns.iter().any(|v| v.as_str() == Some("CVE-2022-45787")),
        "CVE-2022-45787 (not_affected) should appear in vulnerabilities, got: {vulns:?}"
    );

    // And per-SBOM vulnerability_count reflects addressed vulnerabilities
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    assert_eq!(report["sboms"][0]["addressable_packages"], 1);

    Ok(())
}

/// The release date used by [`minimal_csaf_vex`] for single-revision test advisories.
const MINIMAL_CSAF_RELEASE_DATE: &str = "2024-01-15T00:00:00+00:00";

/// Builds a minimal CSAF VEX advisory JSON with given product and vulnerability statuses.
///
/// `tracking_id` must be unique across ingested documents.
/// `product_name` is the parent product context (e.g., "Test Product 1.0").
/// `components` is a slice of `(component_name, purl)`.
/// `vulns` is a slice of `(cve_id, csaf_status, component_indices)` where `csaf_status`
/// is one of "fixed", "known_affected", "known_not_affected", "under_investigation"
/// and `component_indices` indexes into the `components` slice.
fn minimal_csaf_vex(
    tracking_id: &str,
    product_name: &str,
    components: &[(&str, &str)],
    vulns: &[(&str, &str, &[usize])],
) -> Value {
    minimal_csaf_vex_at(
        tracking_id,
        MINIMAL_CSAF_RELEASE_DATE,
        product_name,
        components,
        vulns,
    )
}

/// Same as [`minimal_csaf_vex`], but with an explicit release date.
///
/// Republishing an advisory means ingesting the same `tracking_id` again with a newer
/// `release_date`; ingestion then marks the older revision as deprecated.
fn minimal_csaf_vex_at(
    tracking_id: &str,
    release_date: &str,
    product_name: &str,
    components: &[(&str, &str)],
    vulns: &[(&str, &str, &[usize])],
) -> Value {
    let component_branches: Vec<Value> = components
        .iter()
        .map(|(name, purl)| {
            json!({
                "category": "product_version",
                "name": name,
                "product": {
                    "name": name,
                    "product_id": name,
                    "product_identification_helper": { "purl": purl }
                }
            })
        })
        .collect();

    let relationships: Vec<Value> = components
        .iter()
        .map(|(name, _)| {
            json!({
                "category": "default_component_of",
                "full_product_name": {
                    "name": format!("{name} as a component of {product_name}"),
                    "product_id": format!("{product_name}:{name}")
                },
                "product_reference": name,
                "relates_to_product_reference": product_name
            })
        })
        .collect();

    let vulnerabilities: Vec<Value> = vulns
        .iter()
        .map(|(cve, status, indices)| {
            let product_ids: Vec<String> = indices
                .iter()
                .map(|&i| format!("{}:{}", product_name, components[i].0))
                .collect();
            let mut product_status = serde_json::Map::new();
            product_status.insert(status.to_string(), json!(product_ids));
            json!({
                "cve": *cve,
                "product_status": product_status
            })
        })
        .collect();

    json!({
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "publisher": {
                "category": "vendor",
                "name": "Test Vendor",
                "namespace": "https://test.example.com"
            },
            "title": format!("Test VEX {tracking_id}"),
            "tracking": {
                "current_release_date": release_date,
                "id": tracking_id,
                "initial_release_date": MINIMAL_CSAF_RELEASE_DATE,
                "revision_history": [{
                    "date": "2024-01-15T00:00:00+00:00",
                    "number": "1",
                    "summary": "Initial"
                }],
                "status": "final",
                "version": "1"
            }
        },
        "product_tree": {
            "branches": [{
                "category": "vendor",
                "name": "Test Vendor",
                "branches": [{
                    "category": "product_name",
                    "name": product_name,
                    "product": {
                        "name": product_name,
                        "product_id": product_name
                    }
                }, {
                    "category": "product_name",
                    "name": "Components",
                    "branches": component_branches
                }]
            }],
            "relationships": relationships
        },
        "vulnerabilities": vulnerabilities
    })
}

/// Adds an explicit advisory publisher and parent-product CPE to a minimal CSAF fixture.
fn contextual_csaf_vex(
    tracking_id: &str,
    release_date: &str,
    publisher: &str,
    product_name: &str,
    product_cpe: &str,
    components: &[(&str, &str)],
    vulns: &[(&str, &str, &[usize])],
) -> Value {
    let mut advisory =
        minimal_csaf_vex_at(tracking_id, release_date, product_name, components, vulns);
    advisory["document"]["publisher"]["name"] = json!(publisher);
    advisory["document"]["publisher"]["namespace"] = json!(format!(
        "https://{}.example.com",
        publisher.to_lowercase().replace(' ', "-")
    ));
    advisory["product_tree"]["branches"][0]["branches"][0]["product"]["product_identification_helper"] =
        json!({"cpe": product_cpe});
    advisory
}

/// Registers publisher namespaces as canonical providers for report precedence tests.
async fn register_report_provider_aliases(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let tx = ctx.db.begin().await?;
    let aliases = store::list_aliases(&tx).await?;
    for (provider, namespace) in [
        ("https://www.redhat.com", "https://red-hat.example.com"),
        ("Upstream", "https://upstream.example.com"),
    ] {
        let existing = aliases.iter().find(|alias| alias.data.provider == provider);
        let mut identifiers = existing
            .map(|alias| alias.data.aliases.clone())
            .unwrap_or_else(|| vec![ProviderAliasIdentifier::Name(provider.into())]);
        identifiers.push(ProviderAliasIdentifier::Namespace(namespace.into()));
        store::save_alias(
            existing.map(|alias| alias.id),
            ProviderAliasData {
                provider: provider.into(),
                aliases: identifiers,
            },
            &tx,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Display-name suppliers must use the shipped canonical alias, not a provider override.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_resolves_shipped_supplier_alias(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let purl = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let cpe = "cpe:/a:example:crosslib:1.0";
    let mut vendor = contextual_csaf_vex(
        "REPORT-SHIPPED-ALIAS",
        "2024-01-15T00:00:00+00:00",
        "Red Hat",
        "Product",
        cpe,
        &[("crosslib", purl)],
        &[("CVE-2099-69086", "fixed", &[0])],
    );
    vendor["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    ctx.ingest_json(vendor).await?;
    ctx.ingest_json(contextual_csaf_vex(
        "REPORT-UNRELATED-SOURCE",
        "2024-02-15T00:00:00+00:00",
        "Upstream",
        "Product",
        cpe,
        &[("crosslib", purl)],
        &[("CVE-2099-69086", "known_affected", &[0])],
    ))
    .await?;
    let sbom = ctx
        .ingest_json(contextual_cdx(
            "alias",
            "00000000-0000-0000-0000-690800000007",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            cpe,
        ))
        .await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[Uuid::parse_str(&sbom.id)?]).await;
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["packages"][0]["advisory_id"],
        "https://www.redhat.com/#REPORT-SHIPPED-ALIAS"
    );
    Ok(())
}

/// Ingests a fixing event whose vendor version is not enumerated or persisted.
async fn ingest_synthetic_report_fix(ctx: &TrustifyContext) -> anyhow::Result<Uuid> {
    Ok(Uuid::parse_str(&ctx.ingest_json(json!({
        "schema_version": "1.7.3", "id": "RHLW-synthetic-report", "aliases": ["CVE-2099-7573"],
        "modified": "2025-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "com.example:crosslib", "purl": "pkg:maven/com.example/crosslib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.0.redhat-00001"}]}],
            "versions": ["1.0.0"]
        }]
    })).await?.id)?)
}

/// Invalid provider metadata retains a conservative fixing assessment and emits a diagnostic.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn malformed_vendor_fix_provider_is_reported_conservatively(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let advisory_id = ingest_synthetic_report_fix(ctx).await?;
    purl_status::Entity::update_many()
        .col_expr(
            purl_status::Column::SourceProvider,
            Expr::value(json!({"identifiers": 42})),
        )
        .filter(purl_status::Column::AdvisoryId.eq(advisory_id))
        .exec(&ctx.db)
        .await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(events.clone()));
    let result = recommend(&app, &["pkg:maven/com.example/crosslib@1.0.0"])
        .with_subscriber(subscriber)
        .await;
    let entry = &result["recommendations"]["pkg:maven/com.example/crosslib@1.0.0"][0];
    assert_eq!(
        entry["package"],
        "pkg:maven/com.example/crosslib@1.0.0.redhat-00001"
    );
    assert_eq!(entry["vulnerabilities"][0]["id"], "CVE-2099-7573");
    assert_eq!(entry["vulnerabilities"][0]["status"], "Fixed");
    assert_eq!(
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|name| **name == "invalid vendor-fix source provider")
            .count(),
        1,
        "invalid provider metadata must not be silently discarded"
    );
    Ok(())
}

/// Verifies promotion batches matching and advisory eligibility for multiple/repeated inputs.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn promotion_batches_repeated_candidate_queries(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given two shipped builds and two non-persisted fixes in one advisory.
    ctx.ingest_json(minimal_cdx(
        "batch-promotion",
        "00000000-0000-0000-0000-757300000010",
        &[
            (
                "batch-a",
                "1.0.0.redhat-00001",
                "pkg:maven/com.example/batch-a@1.0.0.redhat-00001",
            ),
            (
                "batch-b",
                "1.0.0.redhat-00001",
                "pkg:maven/com.example/batch-b@1.0.0.redhat-00001",
            ),
        ],
    ))
    .await?;
    let affected = ["batch-a", "batch-b"].map(|name| json!({
            "package": {"ecosystem": "Maven", "name": format!("com.example:{name}"), "purl": format!("pkg:maven/com.example/{name}")},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.0.redhat-00002"}]}]
        }));
    ctx.ingest_json(json!({
        "schema_version": "1.7.3", "id": "RHLW-batch-promotion", "modified": "2025-01-01T00:00:00Z",
        "affected": affected
    }))
    .await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));

    // When the request contains multiple packages and repeats the first package.
    let result = recommend(
        &app,
        &[
            "pkg:maven/com.example/batch-a@1.0.0",
            "pkg:maven/com.example/batch-b@1.0.0",
            "pkg:maven/com.example/batch-a@1.0.0",
        ],
    )
    .with_subscriber(subscriber)
    .await;

    // Then exact fixes are returned through one matching batch, not one per input/source.
    assert_eq!(result["recommendations"].as_object().unwrap().len(), 2);
    assert_eq!(
        result["recommendations"]["pkg:maven/com.example/batch-a@1.0.0"][0]["package"],
        "pkg:maven/com.example/batch-a@1.0.0.redhat-00002"
    );
    assert_eq!(
        result["recommendations"]["pkg:maven/com.example/batch-b@1.0.0"][0]["package"],
        "pkg:maven/com.example/batch-b@1.0.0.redhat-00002"
    );
    assert_eq!(
        spans
            .lock()
            .unwrap()
            .iter()
            .filter(|span| **span == "match_batch")
            .count(),
        1
    );
    assert_eq!(
        spans
            .lock()
            .unwrap()
            .iter()
            .filter(|span| **span == "loading eligible advisories")
            .count(),
        1,
        "advisory eligibility must be loaded once for the entire candidate batch"
    );
    assert_eq!(
        versioned_purl::Entity::find()
            .filter(versioned_purl::Column::Version.eq("1.0.0.redhat-00002"))
            .count(&ctx.db)
            .await?,
        0
    );
    Ok(())
}

/// Verifies a module-restricted fixing event cannot address a persisted unqualified/different module.
#[test_context(TrustifyContext)]
#[rstest]
#[case::missing_module("")]
#[case::different_module("?rpmmod=nodejs:20:other:context")]
#[test_log::test(actix_web::test)]
async fn synthetic_report_rejects_incompatible_module_fix(
    ctx: &TrustifyContext,
    #[case] qualifiers: &str,
) -> anyhow::Result<()> {
    // Given a persisted build and a fix explicitly restricted to another RPM module.
    let upstream = format!("pkg:rpm/redhat/scoped-fix@1.0.0{qualifiers}");
    let fixed = format!("pkg:rpm/redhat/scoped-fix@1.0.0.redhat-00001{qualifiers}");
    let sbom = ctx
        .ingest_json(minimal_cdx(
            "scoped-fix",
            "00000000-0000-0000-0000-757300000011",
            &[
                ("scoped-fix", "1.0.0", &upstream),
                ("scoped-build", "1.0.0.redhat-00001", &fixed),
            ],
        ))
        .await?;
    // Unsupported ecosystem exercises the stated-PURL exact fallback; ordinary OSV ingestion
    // deliberately retains explicitly supplied PURLs independently of inferred ecosystem PURLs.
    ctx.ingest_json(json!({
        "schema_version": "1.7.3", "id": "RHLW-scoped-fix", "modified": "2025-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Debian", "name": "scoped-fix", "purl": "pkg:rpm/redhat/scoped-fix?rpmmod=nodejs:18:module:context"},
            "versions": ["1.0.0"],
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.0.redhat-00001"}]}]
        }]
    })).await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // When reporting the independently persisted candidate without the fixing source's module.
    let report = recommend_report_req(&app, &[Uuid::parse_str(&sbom.id)?]).await;

    // Then qualified source metadata is not merely copied: it is ineligible to vote Fixed.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(
        versioned_purl::Entity::find()
            .filter(versioned_purl::Column::Version.eq("1.0.0.redhat-00001"))
            .count(&ctx.db)
            .await?,
        1
    );
    Ok(())
}

/// Removes a fixture's catalog PURL while retaining its advisory status and product context.
async fn make_report_purl_synthetic(ctx: &TrustifyContext, value: &str) -> anyhow::Result<()> {
    let purl = value.parse::<Purl>()?;
    purl_status::Entity::update_many()
        .col_expr(
            purl_status::Column::QualifiedPurlId,
            Expr::value(None::<Uuid>),
        )
        .filter(purl_status::Column::QualifiedPurlId.eq(purl.qualifier_uuid()))
        .exec(&ctx.db)
        .await?;
    versioned_purl::Entity::delete_by_id(purl.version_uuid())
        .exec(&ctx.db)
        .await?;
    Ok(())
}

/// Verifies transient Fixed evidence cannot override the resolver's authoritative verdict.
#[test_context(TrustifyContext)]
#[rstest]
#[case::authoritative_fix("https://www.redhat.com", "Upstream", "known_affected", true)]
#[case::authoritative_affected("https://upstream.example.com", "Red Hat", "known_affected", false)]
#[case::authoritative_investigation(
    "https://upstream.example.com",
    "Red Hat",
    "under_investigation",
    false
)]
#[test_log::test(actix_web::test)]
async fn synthetic_report_respects_authoritative_verdict(
    ctx: &TrustifyContext,
    #[case] fixing_provider: &str,
    #[case] opposing_publisher: &str,
    #[case] opposing_status: &str,
    #[case] addressed: bool,
    #[values(false, true)] older_not_affected: bool,
) -> anyhow::Result<()> {
    const UPSTREAM: &str = "pkg:maven/com.example/crosslib@1.0.0";
    const FIXED: &str = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    const CPE: &str = "cpe:/a:example:crosslib:1.0";

    // Given a synthetic fixing source and independent assessments with explicit authority.
    register_report_provider_aliases(ctx).await?;
    let fixing_id = ingest_synthetic_report_fix(ctx).await?;
    purl_status::Entity::update_many()
        .col_expr(
            purl_status::Column::SourceProvider,
            Expr::value(json!({"identifiers": [format!("namespace:{fixing_provider}")]})),
        )
        .filter(purl_status::Column::AdvisoryId.eq(fixing_id))
        .exec(&ctx.db)
        .await?;
    ctx.ingest_json(contextual_csaf_vex(
        "SYNTHETIC-OPPOSITION",
        "2026-01-15T00:00:00+00:00",
        opposing_publisher,
        "Product",
        CPE,
        &[("crosslib", FIXED)],
        &[("CVE-2099-7573", opposing_status, &[0])],
    ))
    .await?;
    // An older independent NotAffected assessment must not override authoritative Affected.
    if older_not_affected {
        ctx.ingest_json(contextual_csaf_vex(
            "SYNTHETIC-OLDER-NOT-AFFECTED",
            "2024-01-15T00:00:00+00:00",
            "Upstream",
            "Product",
            CPE,
            &[("crosslib", FIXED)],
            &[("CVE-2099-7573", "known_not_affected", &[0])],
        ))
        .await?;
    }
    make_report_purl_synthetic(ctx, FIXED).await?;
    let sbom = ctx
        .ingest_json(contextual_cdx(
            "synthetic-authority",
            "00000000-0000-0000-0000-757300000001",
            UPSTREAM,
            "Red Hat",
            CPE,
        ))
        .await?;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let vendor_rows = versioned_purl::Entity::find_by_id(FIXED.parse::<Purl>()?.version_uuid());
    assert_eq!(vendor_rows.clone().count(&ctx.db).await?, 0);
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // When both endpoints consume the same non-persisted candidate.
    let recommendations = recommend(&app, &[UPSTREAM]).await;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then independent source assessments survive, but only the selected verdict is addressed.
    let entry = &recommendations["recommendations"][UPSTREAM][0];
    assert_eq!(entry["package"], FIXED);
    let assessments = entry["vulnerabilities"].as_array().unwrap();
    let mut expected_sources = BTreeSet::from([
        "RHLW-synthetic-report",
        if opposing_publisher == "Red Hat" {
            "https://red-hat.example.com/#SYNTHETIC-OPPOSITION"
        } else {
            "https://upstream.example.com/#SYNTHETIC-OPPOSITION"
        },
    ]);
    if older_not_affected {
        expected_sources.insert("https://upstream.example.com/#SYNTHETIC-OLDER-NOT-AFFECTED");
    }
    assert_eq!(
        assessments
            .iter()
            .map(|assessment| assessment["advisory_id"].as_str().unwrap())
            .collect::<BTreeSet<_>>(),
        expected_sources
    );
    let fixing = assessments
        .iter()
        .find(|assessment| assessment["advisory_id"] == "RHLW-synthetic-report")
        .unwrap();
    assert_eq!(fixing["id"], "CVE-2099-7573");
    assert_eq!(fixing["status"], "Fixed");
    assert_eq!(
        fixing["remediations"][0]["data"]["fixed"],
        "1.0.0.redhat-00001"
    );
    let expected = if addressed {
        json!([{
            "purl": UPSTREAM, "recommended_purl": FIXED, "advisory_id": "RHLW-synthetic-report",
            "vulnerabilities": ["CVE-2099-7573"], "found_in": [sbom_id]
        }])
    } else {
        json!([])
    };
    assert_eq!(report["packages"], expected);
    assert_eq!(
        report["impact_summary"]["addressable_packages"],
        usize::from(addressed)
    );
    assert_eq!(
        report["sboms"][0]["addressable_packages"],
        usize::from(addressed)
    );
    assert_eq!(
        report["sboms"][0]["vulnerability_count"],
        usize::from(addressed)
    );
    assert_eq!(vendor_rows.count(&ctx.db).await?, 0);
    Ok(())
}

/// Verifies transient context is resolved before grouping identical PURLs from different SBOMs.
#[test_context(TrustifyContext)]
#[rstest]
#[case::component_context(false)]
#[case::describing_context(true)]
#[test_log::test(actix_web::test)]
async fn synthetic_report_preserves_context_membership(
    ctx: &TrustifyContext,
    #[case] describing: bool,
) -> anyhow::Result<()> {
    const UPSTREAM: &str = "pkg:maven/com.example/crosslib@1.0.0";
    const FIXED: &str = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";

    // Given fixing evidence scoped to product 2 and two SBOMs with the same upstream PURL.
    let fixing_id = ingest_synthetic_report_fix(ctx).await?;
    let context_advisory = Uuid::parse_str(
        &ctx.ingest_json(contextual_csaf_vex(
            "SYNTHETIC-CONTEXT",
            "2024-01-15T00:00:00+00:00",
            "Red Hat",
            "Product 2",
            "cpe:/a:example:crosslib:2.0",
            &[("context-only", "pkg:maven/com.example/context-only@2.0.0")],
            &[("CVE-2099-75730", "known_affected", &[0])],
        ))
        .await?
        .id,
    )?;
    let context_id = purl_status::Entity::find()
        .filter(purl_status::Column::AdvisoryId.eq(context_advisory))
        .one(&ctx.db)
        .await?
        .unwrap()
        .assertion_context_id
        .unwrap();
    purl_status::Entity::update_many()
        .col_expr(
            purl_status::Column::AssertionContextId,
            Expr::value(context_id),
        )
        .filter(purl_status::Column::AdvisoryId.eq(fixing_id))
        .exec(&ctx.db)
        .await?;
    let mut sboms = Vec::new();
    for (name, serial, cpe) in [
        (
            "other-product",
            "00000000-0000-0000-0000-757300000002",
            "cpe:/a:example:crosslib:1.0",
        ),
        (
            "fixed-product",
            "00000000-0000-0000-0000-757300000003",
            "cpe:/a:example:crosslib:2.0",
        ),
    ] {
        let mut document = contextual_cdx(name, serial, UPSTREAM, "Red Hat", cpe);
        if describing {
            document["components"][0]
                .as_object_mut()
                .unwrap()
                .remove("cpe");
            document["metadata"]["component"]["cpe"] = json!(cpe);
        }
        sboms.push(Uuid::parse_str(&ctx.ingest_json(document).await?.id)?);
    }
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // When resolution sees the component or inherited describing context of each SBOM.
    let report = recommend_report_req(&app, &sboms).await;

    // Then the incompatible/unresolved SBOM is not addressed, and membership does not leak.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": UPSTREAM, "recommended_purl": FIXED, "advisory_id": "RHLW-synthetic-report",
            "vulnerabilities": ["CVE-2099-7573"], "found_in": [sboms[1]]
        }])
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    assert_eq!(report["sboms"][1]["vulnerability_count"], 1);
    assert_eq!(
        versioned_purl::Entity::find_by_id(FIXED.parse::<Purl>()?.version_uuid())
            .count(&ctx.db)
            .await?,
        0
    );
    Ok(())
}

/// A superseded affected revision cannot defeat the current fixed revision in reports.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_ignores_deprecated_revisions(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let purl = "pkg:maven/com.example/revlib@1.0.0.redhat-00001";
    for (date, status) in [
        ("2024-01-15T00:00:00+00:00", "known_affected"),
        ("2024-02-15T00:00:00+00:00", "fixed"),
    ] {
        ctx.ingest_json(minimal_csaf_vex_at(
            "REPORT-REVISIONS",
            date,
            "Product",
            &[("revlib", purl)],
            &[("CVE-2099-69087", status, &[0])],
        ))
        .await?;
    }
    let sbom = ctx
        .ingest_json(minimal_cdx(
            "revisions",
            "00000000-0000-0000-0000-690800000008",
            &[("revlib", "1.0.0", "pkg:maven/com.example/revlib@1.0.0")],
        ))
        .await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[Uuid::parse_str(&sbom.id)?]).await;
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["packages"][0]["vulnerabilities"],
        json!(["CVE-2099-69087"])
    );
    assert_eq!(
        report["packages"][0]["advisory_id"],
        "https://test.example.com/#REPORT-REVISIONS"
    );
    Ok(())
}

/// Describing-component CPEs scope the same package to its own product version only.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_inherits_describing_product_context(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let purl = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let mut sboms = Vec::new();
    for (version, status, serial) in [
        ("1.0", "fixed", "00000000-0000-0000-0000-690800000009"),
        (
            "2.0",
            "known_affected",
            "00000000-0000-0000-0000-690800000010",
        ),
    ] {
        let cpe = format!("cpe:/a:example:product:{version}");
        ctx.ingest_json(contextual_csaf_vex(
            &format!("REPORT-ROOT-{version}"),
            "2024-01-15T00:00:00+00:00",
            "Upstream",
            "Product",
            &cpe,
            &[("crosslib", purl)],
            &[("CVE-2099-69088", status, &[0])],
        ))
        .await?;
        let mut sbom = contextual_cdx(
            "root-context",
            serial,
            "pkg:maven/com.example/crosslib@1.0.0",
            "Upstream",
            &cpe,
        );
        sbom["components"][0].as_object_mut().unwrap().remove("cpe");
        sbom["metadata"]["component"]["cpe"] = json!(cpe);
        sboms.push(Uuid::parse_str(&ctx.ingest_json(sbom).await?.id)?);
    }
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &sboms).await;
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
    assert_eq!(report["packages"][0]["found_in"], json!([sboms[0]]));
    assert_eq!(
        report["packages"][0]["advisory_id"],
        "https://upstream.example.com/#REPORT-ROOT-1_0"
    );
    Ok(())
}

/// Defaults suppress only same-context derived rows, without becoming response entries.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_default_suppresses_derived_only_in_matching_context(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let mut advisory = minimal_csaf_vex(
        "REPORT-DEFAULT-DERIVED",
        "Product",
        &[
            (
                "lower",
                "pkg:maven/com.example/defaultlib@1.0.0.redhat-00001",
            ),
            (
                "higher",
                "pkg:maven/com.example/defaultlib@1.0.1.redhat-00001",
            ),
        ],
        &[
            ("CVE-2099-69089", "fixed", &[1]),
            ("CVE-2099-69090", "fixed", &[1]),
            ("CVE-2099-69091", "fixed", &[0]),
        ],
    );
    for index in [0, 1] {
        advisory["vulnerabilities"][index]["product_status"]["known_not_affected"] =
            json!(["Product:lower"]);
    }
    advisory["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    ctx.ingest_json(advisory).await?;
    // Model defaults on the same product; move the second default to a different context.
    let defaults = purl_status::Entity::find()
        .join(JoinType::InnerJoin, purl_status::Relation::Status.def())
        .filter(status::Column::Slug.eq("not_affected"))
        .all(&ctx.db)
        .await?;
    assert_eq!(defaults.len(), 2);
    for row in defaults {
        let mut range = version_range::Entity::find_by_id(row.version_range_id)
            .one(&ctx.db)
            .await?
            .unwrap()
            .into_active_model();
        let range_id = Uuid::now_v7();
        range.id = Set(range_id);
        range.low_version = Set(None);
        range.low_inclusive = Set(None);
        range.high_version = Set(None);
        range.high_inclusive = Set(None);
        range.insert(&ctx.db).await?;
        let different_context = if row.vulnerability_id == "CVE-2099-69090" {
            let mut context =
                assertion_context::Entity::find_by_id(row.assertion_context_id.unwrap())
                    .one(&ctx.db)
                    .await?
                    .unwrap()
                    .into_active_model();
            let id = Uuid::now_v7();
            context.id = Set(id);
            context.name = Set("Other Product".into());
            context.insert(&ctx.db).await?;
            Some(id)
        } else {
            None
        };
        let mut row = row.into_active_model();
        row.is_default = Set(true);
        row.version_range_id = Set(range_id);
        if let Some(id) = different_context {
            row.assertion_context_id = Set(Some(id));
            row.context_cpe_id = Set(None);
        }
        row.update(&ctx.db).await?;
    }
    let lower = "pkg:maven/com.example/defaultlib@1.0.0.redhat-00001".parse::<Purl>()?;
    purl_status::Entity::update_many()
        .col_expr(
            purl_status::Column::QualifiedPurlId,
            Expr::value(None::<Uuid>),
        )
        .filter(purl_status::Column::QualifiedPurlId.eq(lower.qualifier_uuid()))
        .exec(&ctx.db)
        .await?;
    versioned_purl::Entity::delete_by_id(lower.version_uuid())
        .exec(&ctx.db)
        .await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    // First exercise the synthetic target, then persist it and exercise the other loader.
    for persisted in [false, true] {
        if persisted {
            ctx.ingest_json(minimal_cdx(
                "default-target",
                "00000000-0000-0000-0000-690800000011",
                &[(
                    "defaultlib",
                    "1.0.0.redhat-00001",
                    "pkg:maven/com.example/defaultlib@1.0.0.redhat-00001",
                )],
            ))
            .await?;
        }
        assert_eq!(
            versioned_purl::Entity::find_by_id(lower.version_uuid())
                .one(&ctx.db)
                .await?
                .is_some(),
            persisted,
            "exercise both the synthetic and persisted recommendation loaders"
        );
        let response = recommend(
            &app,
            &[
                "pkg:maven/com.example/defaultlib@1.0.0",
                "pkg:maven/com.example/defaultlib@1.0.1",
            ],
        )
        .await;
        assert_eq!(
            response["recommendations"]["pkg:maven/com.example/defaultlib@1.0.0"][0]["vulnerabilities"],
            json!([{
                "id": "CVE-2099-69090", "status": "Affected", "remediations": [],
                "advisory_id": "https://www.redhat.com/#REPORT-DEFAULT-DERIVED"
            }, {
                "id": "CVE-2099-69091", "status": "Fixed", "remediations": [],
                "advisory_id": "https://www.redhat.com/#REPORT-DEFAULT-DERIVED"
            }]),
            "persisted={persisted}: defaults are suppression-only and context-local"
        );
        let higher = response["recommendations"]["pkg:maven/com.example/defaultlib@1.0.1"][0]["vulnerabilities"].as_array().unwrap();
        assert_eq!(higher.len(), 2);
        assert!(
            higher
                .iter()
                .all(|vulnerability| vulnerability["status"] == "Fixed"),
            "defaults must not hide direct assessments of a different target version"
        );
    }
    Ok(())
}

/// Verifies that only addressed CVEs (fixed/not_affected) appear; affected CVEs are excluded.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_mixed_vuln_statuses(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given a VEX advisory where the vendor backport fixes CVE-A but not CVE-B
    let component = "mylib-1.0.0.redhat-00001";
    let purl = "pkg:maven/com.example/mylib@1.0.0.redhat-00001";
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-MIXED-STATUS-001",
        "Test Product 1.0",
        &[(component, purl)],
        &[
            ("CVE-2024-90001", "fixed", &[0]),
            ("CVE-2024-90002", "known_affected", &[0]),
        ],
    ))
    .await?;

    // And an SBOM containing the upstream package
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-mixed-status",
            "00000000-0000-0000-0000-100000000001",
            &[("mylib", "1.0.0", "pkg:maven/com.example/mylib@1.0.0")],
        ))
        .await?
        .id,
    )?;

    // When generating the report
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    tracing::info!("{report:#?}");

    // Then the package appears with only the fixed CVE
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 1, "expected one addressable package");
    assert_eq!(
        packages[0]["recommended_purl"],
        "pkg:maven/com.example/mylib@1.0.0.redhat-00001"
    );

    let vulns: Vec<&str> = packages[0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        vulns.contains(&"CVE-2024-90001"),
        "fixed CVE should appear, got: {vulns:?}"
    );
    assert!(
        !vulns.contains(&"CVE-2024-90002"),
        "affected CVE should not appear, got: {vulns:?}"
    );

    // And counts reflect addressed vulnerabilities only
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);

    Ok(())
}

/// Verifies that the report counts a CVE as addressed when a vendor advisory fixes it, even
/// though a newer upstream advisory still reports the recommended version as affected.
/// This matches `/recommend`, which reports every advisory's assessment (TC-6908).
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_vendor_fix_with_newer_upstream_affected(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    register_report_provider_aliases(ctx).await?;
    // Given an older vendor advisory that backports a fix for the CVE
    let product_cpe = "cpe:/a:example:crosslib:1.0";
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-VENDOR-FIX-001",
        "2024-01-15T00:00:00+00:00",
        "Red Hat",
        "Vendor Product",
        product_cpe,
        &[(
            "crosslib-1.0.0.redhat-00001",
            "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-50001", "fixed", &[0])],
    ))
    .await?;

    // And a newer upstream advisory still reporting the same CVE as affected
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-UPSTREAM-AFFECTED-001",
        "2024-02-15T00:00:00+00:00",
        "Upstream",
        "Upstream Product",
        product_cpe,
        &[(
            "crosslib-1.0.0.redhat-00001-upstream",
            "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-50001", "known_affected", &[0])],
    ))
    .await?;

    // And an SBOM containing the upstream package
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-vendor-fix-newer-upstream",
            "00000000-0000-0000-0000-300000000001",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            product_cpe,
        ))
        .await?
        .id,
    )?;

    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // When requesting a recommendation, the vendor fix is reported alongside the upstream view
    let recommendations = recommend(&app, &["pkg:maven/com.example/crosslib@1.0.0"]).await;
    tracing::info!("{recommendations:#?}");

    let statuses: Vec<&str> = recommendations["recommendations"]
        ["pkg:maven/com.example/crosslib@1.0.0"][0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|vuln| vuln["status"].as_str())
        .collect();
    assert!(
        statuses.contains(&"Fixed"),
        "vendor fix should be reported, got: {statuses:?}"
    );

    // And the report counts the package as addressed despite the newer upstream assessment
    let report = recommend_report_req(&app, &[sbom_id]).await;
    tracing::info!("{report:#?}");

    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 1, "expected one addressable package");
    assert_eq!(
        packages[0]["recommended_purl"],
        "pkg:maven/com.example/crosslib@1.0.0.redhat-00001"
    );
    assert_eq!(
        packages[0]["vulnerabilities"],
        json!(["CVE-2099-50001"]),
        "the vendor-fixed CVE should be counted once"
    );
    assert_eq!(
        packages[0]["advisory_id"], "https://red-hat.example.com/#TEST-REPORT-VENDOR-FIX-001",
        "advisory id should come from the addressing assessment, not the newer upstream one"
    );

    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);

    Ok(())
}

/// Verifies that the resolver selects a Red Hat fix over a newer upstream affected assessment.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_uses_correlation_winner_vendor_fixed_over_newer_upstream_affected(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    register_report_provider_aliases(ctx).await?;
    let purl = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let product_cpe = "cpe:/a:example:crosslib:1.0";
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-REDHAT-FIX-001",
        "2024-01-15T00:00:00+00:00",
        "Red Hat",
        "Red Hat Product",
        product_cpe,
        &[("crosslib-1.0.0.redhat-00001", purl)],
        &[("CVE-2099-69081", "fixed", &[0])],
    ))
    .await?;
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-UPSTREAM-AFFECTED-001",
        "2024-02-15T00:00:00+00:00",
        "Upstream",
        "Upstream Product",
        product_cpe,
        &[("crosslib-1.0.0.redhat-00001-upstream", purl)],
        &[("CVE-2099-69081", "known_affected", &[0])],
    ))
    .await?;
    // A newer positive upstream assessment also guards provenance against latest-date selection.
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-UPSTREAM-NOT-AFFECTED-001",
        "2024-03-15T00:00:00+00:00",
        "Upstream",
        "Upstream Product",
        product_cpe,
        &[("crosslib-1.0.0.redhat-00001-upstream", purl)],
        &[("CVE-2099-69081", "known_not_affected", &[0])],
    ))
    .await?;

    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-redhat-fix-winner",
            "00000000-0000-0000-0000-690800000001",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            product_cpe,
        ))
        .await?
        .id,
    )?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 1, "the selected vendor fix is addressable");
    assert_eq!(packages[0]["vulnerabilities"], json!(["CVE-2099-69081"]));
    assert_eq!(
        packages[0]["advisory_id"],
        "https://red-hat.example.com/#TEST-REPORT-REDHAT-FIX-001"
    );

    Ok(())
}

/// Verifies that the resolver's Red Hat affected verdict defeats an older upstream not-affected verdict.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_uses_correlation_winner_vendor_affected_over_older_upstream_not_affected(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    register_report_provider_aliases(ctx).await?;
    let purl = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let product_cpe = "cpe:/a:example:crosslib:1.0";
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-UPSTREAM-NOT-AFFECTED-001",
        "2024-01-15T00:00:00+00:00",
        "Upstream",
        "Upstream Product",
        product_cpe,
        &[("crosslib-1.0.0.redhat-00001-upstream", purl)],
        &[("CVE-2099-69082", "known_not_affected", &[0])],
    ))
    .await?;
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-REDHAT-AFFECTED-001",
        "2024-02-15T00:00:00+00:00",
        "Red Hat",
        "Red Hat Product",
        product_cpe,
        &[("crosslib-1.0.0.redhat-00001", purl)],
        &[("CVE-2099-69082", "known_affected", &[0])],
    ))
    .await?;

    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-redhat-affected-winner",
            "00000000-0000-0000-0000-690800000002",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            product_cpe,
        ))
        .await?
        .id,
    )?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    assert_eq!(
        report["packages"].as_array().unwrap().len(),
        0,
        "the selected affected verdict must not count as addressed"
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);

    Ok(())
}

/// Verifies reports preserve local/root specificity and separate swapped weighted contexts.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_preserves_weighted_component_contexts(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use trustify_api::correlation::{ResolutionRequest, VerdictStatus};
    use trustify_module_correlation::{extractor::Extractors, service::CorrelationService};

    // Given equal-provider, exact-version assessments distinguished only by product specificity.
    register_report_provider_aliases(ctx).await?;
    let fixed_cpe = "cpe:/a:example:weighted-product:1.0";
    let affected_cpe = "cpe:/a:example:weighted-product:2.0";
    let recommended = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    for (id, cpe, status) in [
        ("WEIGHTED-FIXED", fixed_cpe, "fixed"),
        ("WEIGHTED-AFFECTED", affected_cpe, "known_affected"),
    ] {
        ctx.ingest_json(contextual_csaf_vex(
            id,
            MINIMAL_CSAF_RELEASE_DATE,
            "Upstream",
            "Product",
            cpe,
            &[("crosslib", recommended)],
            &[("CVE-2099-73950", status, &[0])],
        ))
        .await?;
    }
    let mut sboms = Vec::new();
    for (index, local_cpe, root_cpe, expected) in [
        (0, fixed_cpe, affected_cpe, VerdictStatus::Fixed),
        (1, affected_cpe, fixed_cpe, VerdictStatus::Affected),
    ] {
        for (patched, purl) in [
            (false, "pkg:maven/com.example/crosslib@1.0.0"),
            (true, recommended),
        ] {
            let serial = Uuid::from_u128(739_500 + index * 2 + u128::from(patched)).to_string();
            let mut document =
                contextual_cdx("weighted-context", &serial, purl, "Upstream", local_cpe);
            document["components"][0]["bom-ref"] = json!("crosslib");
            document["metadata"]["component"]["cpe"] = json!(root_cpe);
            let sbom_id = Uuid::parse_str(&ctx.ingest_json(document).await?.id)?;
            if patched {
                // Establish the expected result through the stored, weighted SBOM path too.
                let tx = ctx.db.begin().await?;
                Extractors::default().extract_for_sbom(sbom_id, &tx).await?;
                let correlation = CorrelationService::default()
                    .correlate_sbom_with(
                        sbom_id,
                        false,
                        &ResolutionRequest {
                            node_id: Some("crosslib".into()),
                            ..Default::default()
                        },
                        &tx,
                    )
                    .await?;
                assert_eq!(correlation.verdicts.len(), 1);
                assert_eq!(correlation.verdicts[0].status, expected);
                tx.commit().await?;
            } else {
                sboms.push(sbom_id);
            }
        }
    }

    // When reporting two upstream components with the same CPE values but swapped placements.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));
    let report = recommend_report_req(&app, &sboms)
        .with_subscriber(subscriber)
        .await;

    // Then only the locally fixed component is addressed, with exact advisory/SBOM provenance.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": "pkg:maven/com.example/crosslib@1.0.0",
            "recommended_purl": recommended,
            "advisory_id": "https://upstream.example.com/#WEIGHTED-FIXED",
            "vulnerabilities": ["CVE-2099-73950"],
            "found_in": [sboms[0]]
        }])
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 1);
    assert_eq!(report["sboms"][0]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    assert_eq!(report["sboms"][1]["addressable_packages"], 0);
    assert_eq!(report["sboms"][1]["vulnerability_count"], 0);
    assert_eq!(
        spans
            .lock()
            .unwrap()
            .iter()
            .filter(|span| **span == "loading eligible advisories")
            .count(),
        1,
        "prepared advisory eligibility must be reused across weighted contexts"
    );
    Ok(())
}

/// Verifies identical PURLs keep separate resolver outcomes and SBOM provenance per context.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_uses_correlation_winner_separates_component_contexts(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    register_report_provider_aliases(ctx).await?;
    let purl = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let redhat_cpe = "cpe:/a:redhat:crosslib:1.0";
    let upstream_cpe = "cpe:/a:upstream:crosslib:1.0";
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-REDHAT-CONTEXT-001",
        "2024-01-15T00:00:00+00:00",
        "Red Hat",
        "Red Hat Product",
        redhat_cpe,
        &[("crosslib-1.0.0.redhat-00001", purl)],
        &[("CVE-2099-69083", "fixed", &[0])],
    ))
    .await?;
    ctx.ingest_json(contextual_csaf_vex(
        "TEST-REPORT-UPSTREAM-CONTEXT-001",
        "2024-02-15T00:00:00+00:00",
        "Upstream",
        "Upstream Product",
        upstream_cpe,
        &[("crosslib-1.0.0.redhat-00001-upstream", purl)],
        &[("CVE-2099-69083", "known_not_affected", &[0])],
    ))
    .await?;

    let redhat_sbom = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-redhat-context",
            "00000000-0000-0000-0000-690800000003",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            redhat_cpe,
        ))
        .await?
        .id,
    )?;
    let upstream_sbom = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-upstream-context",
            "00000000-0000-0000-0000-690800000004",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Upstream",
            upstream_cpe,
        ))
        .await?
        .id,
    )?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[redhat_sbom, upstream_sbom]).await;

    tracing::info!("{report:#?}");
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 2, "each context should have its own row");
    for package in packages {
        assert_eq!(package["purl"], "pkg:maven/com.example/crosslib@1.0.0");
        assert_eq!(package["vulnerabilities"], json!(["CVE-2099-69083"]));
    }
    let redhat_package = packages
        .iter()
        .find(|package| {
            package["advisory_id"] == "https://red-hat.example.com/#TEST-REPORT-REDHAT-CONTEXT-001"
        })
        .unwrap();
    let upstream_package = packages
        .iter()
        .find(|package| {
            package["advisory_id"]
                == "https://upstream.example.com/#TEST-REPORT-UPSTREAM-CONTEXT-001"
        })
        .unwrap();
    assert_eq!(redhat_package["found_in"], json!([redhat_sbom]));
    assert_eq!(upstream_package["found_in"], json!([upstream_sbom]));

    Ok(())
}

/// Verifies equal advisory winners do not cross-associate vulnerabilities across contexts.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_keeps_vulnerability_sbom_context_and_counts_unique_purls(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    register_report_provider_aliases(ctx).await?;
    let purl = "pkg:maven/com.example/crosslib@1.0.0.redhat-00001";
    let redhat_cpe = "cpe:/a:redhat:crosslib:1.0";
    let upstream_cpe = "cpe:/a:redhat:crosslib:2.0";

    // One advisory fixes a different CVE for each product context, both for the same PURL.
    let mut advisory = contextual_csaf_vex(
        "TEST-REPORT-SHARED-ADVISORY-CONTEXTS-001",
        "2024-01-15T00:00:00+00:00",
        "Red Hat",
        "Red Hat Product",
        redhat_cpe,
        &[("crosslib-redhat", purl), ("crosslib-upstream", purl)],
        &[
            ("CVE-2099-69084", "fixed", &[0]),
            ("CVE-2099-69085", "fixed", &[1]),
        ],
    );
    advisory["product_tree"]["branches"][0]["branches"]
        .as_array_mut()
        .unwrap()
        .insert(
            1,
            json!({
            "category": "product_name",
            "name": "Upstream Product",
            "product": {
                "name": "Upstream Product",
                "product_id": "Upstream Product",
                "product_identification_helper": {"cpe": upstream_cpe}
            }
            }),
        );
    advisory["product_tree"]["relationships"][1]["relates_to_product_reference"] =
        json!("Upstream Product");
    advisory["product_tree"]["relationships"][1]["full_product_name"]["product_id"] =
        json!("Upstream Product:crosslib-upstream");
    advisory["vulnerabilities"][1]["product_status"]["fixed"] =
        json!(["Upstream Product:crosslib-upstream"]);
    ctx.ingest_json(advisory).await?;

    let redhat_sbom = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-shared-advisory-redhat-context",
            "00000000-0000-0000-0000-690800000005",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            redhat_cpe,
        ))
        .await?
        .id,
    )?;
    let upstream_sbom = Uuid::parse_str(
        &ctx.ingest_json(contextual_cdx(
            "sbom-shared-advisory-upstream-context",
            "00000000-0000-0000-0000-690800000006",
            "pkg:maven/com.example/crosslib@1.0.0",
            "Red Hat",
            upstream_cpe,
        ))
        .await?
        .id,
    )?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[redhat_sbom, upstream_sbom]).await;

    let packages = report["packages"].as_array().unwrap();
    assert_eq!(
        packages.len(),
        2,
        "each context needs its own vulnerability row"
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    let redhat_package = packages
        .iter()
        .find(|package| package["vulnerabilities"] == json!(["CVE-2099-69084"]))
        .unwrap();
    let upstream_package = packages
        .iter()
        .find(|package| package["vulnerabilities"] == json!(["CVE-2099-69085"]))
        .unwrap();
    let winning_advisory = "https://red-hat.example.com/#TEST-REPORT-SHARED-ADVISORY-CONTEXTS-001";
    assert_eq!(redhat_package["advisory_id"], winning_advisory);
    assert_eq!(upstream_package["advisory_id"], winning_advisory);
    assert_eq!(redhat_package["found_in"], json!([redhat_sbom]));
    assert_eq!(upstream_package["found_in"], json!([upstream_sbom]));

    Ok(())
}

/// Verifies that a package with zero fixed/not_affected CVEs is excluded from the report.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_excludes_unaddressed_package(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given a VEX where the vendor version is affected (not fixed) for the only CVE
    let component = "badlib-2.0.0.redhat-00001";
    let purl = "pkg:maven/com.example/badlib@2.0.0.redhat-00001";
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-ALL-AFFECTED-001",
        "Test Product 2.0",
        &[(component, purl)],
        &[("CVE-2024-90003", "known_affected", &[0])],
    ))
    .await?;

    // And an SBOM containing the upstream package
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-all-affected",
            "00000000-0000-0000-0000-200000000001",
            &[("badlib", "2.0.0", "pkg:maven/com.example/badlib@2.0.0")],
        ))
        .await?
        .id,
    )?;

    // When generating the report
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    tracing::info!("{report:#?}");

    // Then no packages appear — none are addressable
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(
        packages.len(),
        0,
        "package with zero addressed CVEs should be excluded"
    );

    // And counts reflect no addressable packages
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);

    Ok(())
}

/// Verifies that range-based and exact-version OSV fixed events synthesize recommendations and report entries.
#[test_context(TrustifyContext)]
#[rstest]
#[case::known_scheme(
    "Maven",
    "org.springframework:spring-expression",
    "pkg:maven/org.springframework/spring-expression",
    "pkg:maven/org.springframework/spring-expression@5.3.18",
    "pkg:maven/org.springframework/spring-expression@5.3.18.rhlw-00010"
)]
#[case::exact_version_fallback(
    "Debian",
    "spring-expression",
    "pkg:deb/debian/spring-expression",
    "pkg:deb/debian/spring-expression@5.3.18",
    "pkg:deb/debian/spring-expression@5.3.18.rhlw-00010"
)]
#[test_log::test(actix_web::test)]
async fn get_recommendations_osv_fixed_event_advisory_only(
    ctx: &TrustifyContext,
    #[case] ecosystem: &str,
    #[case] package_name: &str,
    #[case] base_purl: &str,
    #[case] upstream_purl: &str,
    #[case] fixed_purl: &str,
) -> Result<(), anyhow::Error> {
    const FIXED_VERSION: &str = "5.3.18.rhlw-00010";

    // Given an upstream SBOM and an OSV fixed event, without a persisted vendor PURL
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "springexpr-5.3.18-base",
            "00000000-0000-0000-0000-726300000001",
            &[("spring-expression", "5.3.18", upstream_purl)],
        ))
        .await?
        .id,
    )?;

    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "x_RHLW-CVE-2023-20861-5.3.18",
        "modified": "2025-01-01T00:00:00Z",
        "aliases": ["CVE-2023-20861"],
        "affected": [{
            "package": {
                "ecosystem": ecosystem,
                "name": package_name,
                "purl": base_purl
            },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "5.3.18"},
                    {"fixed": FIXED_VERSION}
                ]
            }],
            "versions": ["5.3.18", "5.3.18+build.1"]
        }]
    }))
    .await?;

    let persisted_vendor_purls = versioned_purl::Entity::find()
        .join(
            JoinType::InnerJoin,
            versioned_purl::Relation::BasePurl.def(),
        )
        .filter(base_purl::Column::Name.eq("spring-expression"))
        .filter(versioned_purl::Column::Version.eq(FIXED_VERSION));
    assert_eq!(
        persisted_vendor_purls.clone().count(&ctx.db).await?,
        0,
        "the fixed candidate must come from advisory metadata, not a persisted vendor PURL"
    );

    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When requesting recommendations for the upstream package
    let recommendations = recommend(&app, &[upstream_purl]).await;

    // Then the fixed-event candidate and its remediation are returned
    let entries = recommendations["recommendations"][upstream_purl]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["package"], fixed_purl);
    let vulnerabilities = entries[0]["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1);
    assert_eq!(vulnerabilities[0]["id"], "CVE-2023-20861");
    assert_eq!(vulnerabilities[0]["status"], "Fixed");
    assert_eq!(
        vulnerabilities[0]["remediations"][0]["category"],
        "vendor_fix"
    );
    assert_eq!(
        vulnerabilities[0]["remediations"][0]["details"],
        "Fixed in 5.3.18.rhlw-00010"
    );
    assert_eq!(
        vulnerabilities[0]["remediations"][0]["data"]["fixed"],
        FIXED_VERSION
    );

    // And the report marks that package and vulnerability as addressed
    let report = recommend_report_req(&app, &[sbom_id]).await;
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
    assert_eq!(report["packages"][0]["purl"], upstream_purl);
    assert_eq!(report["packages"][0]["recommended_purl"], fixed_purl);
    assert_eq!(
        report["packages"][0]["vulnerabilities"],
        json!(["CVE-2023-20861"])
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    assert_eq!(report["sboms"][0]["addressable_packages"], 1);
    assert_eq!(
        persisted_vendor_purls.count(&ctx.db).await?,
        0,
        "query-time synthesis must not persist the fixed candidate"
    );

    Ok(())
}

/// Verifies republishing removes synthetic fixes without hiding independently persisted candidates.
#[test_context(TrustifyContext)]
#[rstest]
#[case::known_scheme(
    "Maven",
    "org.example:revised-fix",
    "pkg:maven/org.example/revised-fix"
)]
#[case::exact_fallback("Debian", "revised-fix", "pkg:deb/debian/revised-fix")]
#[test_log::test(actix_web::test)]
async fn vendor_fix_uses_current_advisory_revision(
    ctx: &TrustifyContext,
    #[case] ecosystem: &str,
    #[case] package_name: &str,
    #[case] base: &str,
    #[values(false, true)] persisted: bool,
) -> anyhow::Result<()> {
    const FIXED_VERSION: &str = "1.0.0.rhlw-00001";
    const ADVISORY: &str = "RHLW-republished-fix";
    let upstream = format!("{base}@1.0.0");
    let fixed = format!("{base}@{FIXED_VERSION}");

    // Given an upstream-only SBOM and a current explicit fixed event.
    let sbom = ctx
        .ingest_json(minimal_cdx(
            "revised-fix",
            "00000000-0000-0000-0000-757200000001",
            &[("revised-fix", "1.0.0", &upstream)],
        ))
        .await?;
    let mut document = json!({
        "schema_version": "1.7.3", "id": ADVISORY, "aliases": ["CVE-2099-7572"],
        "modified": "2025-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": ecosystem, "name": package_name, "purl": base},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": FIXED_VERSION}]}],
            "versions": ["1.0.0"]
        }]
    });
    let previous = Uuid::parse_str(&ctx.ingest_json(document.clone()).await?.id)?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let vendor_rows =
        versioned_purl::Entity::find().filter(versioned_purl::Column::Version.eq(FIXED_VERSION));
    assert_eq!(vendor_rows.clone().count(&ctx.db).await?, 0);
    let before = recommend(&app, &[&upstream]).await;
    assert_eq!(before["recommendations"][&upstream][0]["package"], fixed);
    let assessment = &before["recommendations"][&upstream][0]["vulnerabilities"][0];
    assert_eq!(assessment["id"], "CVE-2099-7572");
    assert_eq!(assessment["advisory_id"], ADVISORY);
    assert_eq!(assessment["status"], "Fixed");
    assert_eq!(
        assessment["remediations"][0]["data"]["fixed"],
        FIXED_VERSION
    );
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let before_report = recommend_report_req(&app, &[sbom_id]).await;
    assert_eq!(
        before_report["packages"],
        json!([{
            "purl": upstream, "recommended_purl": fixed, "advisory_id": ADVISORY,
            "vulnerabilities": ["CVE-2099-7572"], "found_in": [sbom_id]
        }])
    );
    assert_eq!(vendor_rows.clone().count(&ctx.db).await?, 0);
    if persisted {
        ctx.ingest_json(minimal_cdx(
            "catalog",
            "00000000-0000-0000-0000-757200000002",
            &[("revised-fix", FIXED_VERSION, &fixed)],
        ))
        .await?;
    }

    // When the same advisory is republished with last_affected instead of fixed.
    document["modified"] = json!("2026-01-01T00:00:00Z");
    document["affected"][0]["ranges"][0]["events"] =
        json!([{"introduced": "1.0.0"}, {"last_affected": FIXED_VERSION}]);
    // Enumerated OSV versions are persisted by ingestion. Only the already-persisted
    // control lists the vendor version, so the other cases remain genuinely synthetic.
    document["affected"][0]["versions"] = if persisted {
        json!(["1.0.0", FIXED_VERSION])
    } else {
        json!(["1.0.0"])
    };
    let current = Uuid::parse_str(&ctx.ingest_json(document).await?.id)?;
    assert_eq!(
        vendor_rows.clone().count(&ctx.db).await?,
        u64::from(persisted)
    );
    assert_ne!(previous, current);
    assert!(
        advisory::Entity::find_by_id(previous)
            .one(&ctx.db)
            .await?
            .unwrap()
            .deprecated
    );
    assert!(
        !advisory::Entity::find_by_id(current)
            .one(&ctx.db)
            .await?
            .unwrap()
            .deprecated
    );
    let after = recommend(&app, &[&upstream]).await;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then stale synthetic candidates, assessments, remediations and addressability disappear.
    let expected = if persisted {
        json!([{
            "package": fixed, "vulnerabilities": [{"id": "CVE-2099-7572", "status": "Affected", "advisory_id": ADVISORY, "remediations": []}]
        }])
    } else {
        json!([])
    };
    assert_eq!(after["recommendations"][&upstream], expected);
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    assert_eq!(vendor_rows.count(&ctx.db).await?, u64::from(persisted));
    Ok(())
}

/// Verifies that neither range-based nor exact-version `last_affected` statuses synthesize fixed recommendations.
#[test_context(TrustifyContext)]
#[rstest]
#[case::known_scheme(
    "Maven",
    "org.example:last-affected",
    "pkg:maven/org.example/last-affected",
    "pkg:maven/org.example/last-affected@1.0.0"
)]
#[case::exact_version_fallback(
    "Debian",
    "last-affected",
    "pkg:deb/debian/last-affected",
    "pkg:deb/debian/last-affected@1.0.0"
)]
#[test_log::test(actix_web::test)]
async fn get_recommendations_osv_last_affected_is_not_candidate(
    ctx: &TrustifyContext,
    #[case] ecosystem: &str,
    #[case] package_name: &str,
    #[case] base_purl: &str,
    #[case] upstream_purl: &str,
) -> Result<(), anyhow::Error> {
    // Given an upstream SBOM and an OSV last_affected event, with no fixed event
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "last-affected-base",
            "00000000-0000-0000-0000-736400000002",
            &[("last-affected", "1.0.0", upstream_purl)],
        ))
        .await?
        .id,
    )?;
    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "GHSA-test-rhlw-last-affected",
        "modified": "2025-01-01T00:00:00Z",
        "affected": [{
            "package": {
                "ecosystem": ecosystem,
                "name": package_name,
                "purl": base_purl
            },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "0"},
                    {"last_affected": "1.0.0.rhlw-00001"}
                ]
            }],
            "versions": ["1.0.0"]
        }]
    }))
    .await?;

    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When requesting recommendations and a report for the upstream package
    let recommendations = recommend(&app, &[upstream_purl]).await;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the last_affected boundary is not presented as fixed
    assert_eq!(recommendations["recommendations"][upstream_purl], json!([]));
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);

    Ok(())
}

/// Verifies that the VendorFix lookup stays within the Postgres bind parameter limit when a
/// package has more affected statuses than the limit allows in one query.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn vendor_fix_pass_respects_bind_parameter_limit(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    const UPSTREAM_PURL: &str = "pkg:maven/org.example/huge@1.0.0";

    // Given a package with more than 65,535 affected statuses and no vendor rebuild
    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "GHSA-huge",
        "modified": "2025-01-01T00:00:00Z",
        "aliases": ["CVE-2099-0001"],
        "affected": [{
            "package": {
                "ecosystem": "Maven",
                "name": "org.example:huge",
                "purl": "pkg:maven/org.example/huge"
            },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]
            }]
        }]
    }))
    .await?;

    ctx.db
        .execute_unprepared(
            "INSERT INTO purl_status (id, advisory_id, vulnerability_id, status_id, base_purl_id, \
                 qualified_purl_id, version_range_id, context_cpe_id, assertion_context_id, \
                 is_default, source_provider) \
             SELECT gen_random_uuid(), ps.advisory_id, ps.vulnerability_id, ps.status_id, \
                 ps.base_purl_id, ps.qualified_purl_id, ps.version_range_id, ps.context_cpe_id, \
                 ps.assertion_context_id, ps.is_default, ps.source_provider \
             FROM purl_status ps JOIN base_purl bp ON bp.id = ps.base_purl_id \
             CROSS JOIN generate_series(1, 66000) WHERE bp.name = 'huge'",
        )
        .await?;

    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When requesting a recommendation, recording the service's query spans
    let spans = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameRecorder(spans.clone()));
    let resp = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend")
                .set_json(json!({ "purls": [UPSTREAM_PURL] }))
                .to_request(),
        )
        .with_subscriber(subscriber)
        .await;

    // Then the request succeeds with no recommendation, using the instrumented VendorFix query
    assert_eq!(resp.status(), actix_web::http::StatusCode::OK);
    let body: Value = actix_web::test::read_body_json(resp).await;
    assert_eq!(body["recommendations"][UPSTREAM_PURL], json!([]));
    assert!(
        spans
            .lock()
            .unwrap()
            .contains(&"querying vendor-fix statuses"),
        "the VendorFix lookup should run as its own instrumented query"
    );

    Ok(())
}

/// Verifies that a fix outside both installed versions' affected interval earns no report credit.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn unshipped_fixed_event_does_not_outrank_persisted_build(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    const UPSTREAM_PURL: &str = "pkg:maven/org.example/ghost@5.3.18";
    const SHIPPED_PURL: &str = "pkg:maven/org.example/ghost@5.3.18.rhlw-00010";

    // Given an SBOM shipping the upstream and a vendor build, and a third-party OSV record whose
    // fixed event names a higher vendor version that was never shipped
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "ghost-5.3.18",
            "00000000-0000-0000-0000-282900000004",
            &[
                ("ghost", "5.3.18", UPSTREAM_PURL),
                ("ghost", "5.3.18.rhlw-00010", SHIPPED_PURL),
            ],
        ))
        .await?
        .id,
    )?;

    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "GHSA-ghost",
        "modified": "2025-01-01T00:00:00Z",
        "aliases": ["CVE-2099-0004"],
        "affected": [{
            "package": {
                "ecosystem": "Maven",
                "name": "org.example:ghost",
                "purl": "pkg:maven/org.example/ghost"
            },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "5.3.18.rhlw-00050"}, {"fixed": "5.3.18.rhlw-00099"}]
            }]
        }]
    }))
    .await?;

    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When requesting a recommendation and a report for the upstream package
    let recommendations = recommend(&app, &[UPSTREAM_PURL]).await;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the shipped build is recommended, without the unshipped version's fixed status
    let entries = recommendations["recommendations"][UPSTREAM_PURL]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["package"], SHIPPED_PURL);
    assert_eq!(entries[0]["vulnerabilities"], json!([]));

    // And neither installed version is affected by 00050..00099: the fixed boundary alone
    // must not produce rows, vulnerability credit, or addressable packages for this SBOM.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(report["sboms"].as_array().unwrap().len(), 1);
    assert_eq!(report["sboms"][0]["id"], json!(sbom_id));
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);

    Ok(())
}

/// Verifies that only the relevant advisory-only fix is promoted and credited in the report.
#[test_context(TrustifyContext)]
#[rstest]
#[case::range(
    "Maven",
    "org.example:partial",
    "pkg:maven/org.example/partial",
    &[("5.3.18.rhlw-00010", "RHLW-partial", "CVE-2099-0021")]
)]
#[case::exact_version_fallback(
    "Debian",
    "partial",
    "pkg:deb/debian/partial",
    &[("5.3.18.rhlw-00010", "RHLW-partial", "CVE-2099-0021")]
)]
#[test_log::test(actix_web::test)]
async fn affected_persisted_build_does_not_hide_fix(
    ctx: &TrustifyContext,
    #[case] ecosystem: &str,
    #[case] package_name: &str,
    #[case] base_purl: &str,
    #[case] expected_fixes: &[(&str, &str, &str)],
) -> Result<(), anyhow::Error> {
    let upstream_purl = format!("{base_purl}@5.3.18");
    let old_build = format!("{base_purl}@5.3.18.rhlw-00001");
    let fixed_purl = format!("{base_purl}@5.3.18.rhlw-00010");
    let other_stream = format!("{base_purl}@6.0.0");
    let other_build = format!("{base_purl}@6.0.0.rhlw-00001");

    // Given persisted builds in two streams, but no persisted fixed version
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "partial-5.3.18",
            "00000000-0000-0000-0000-282900000021",
            &[
                ("partial", "5.3.18", &upstream_purl),
                ("partial", "5.3.18.rhlw-00001", &old_build),
                ("partial", "6.0.0", &other_stream),
                ("partial", "6.0.0.rhlw-00001", &other_build),
            ],
        ))
        .await?
        .id,
    )?;

    // And a real fix plus a higher, unrelated fixed event that does not affect either shipped build
    for (id, cve, introduced, fixed, versions) in [
        (
            "RHLW-partial",
            "CVE-2099-0021",
            "5.3.18",
            "5.3.18.rhlw-00010",
            vec!["5.3.18", "5.3.18.rhlw-00001"],
        ),
        (
            "GHSA-unrelated",
            "CVE-2099-0022",
            "5.3.18.rhlw-00050",
            "5.3.18.rhlw-00099",
            vec!["5.3.18+build.50"],
        ),
    ] {
        ctx.ingest_json(json!({
            "schema_version": "1.7.3",
            "id": id,
            "modified": "2025-01-01T00:00:00Z",
            "aliases": [cve],
            "affected": [{
                "package": {"ecosystem": ecosystem, "name": package_name, "purl": base_purl},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}],
                "versions": versions
            }]
        }))
        .await?;
    }

    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When recommending both streams, the first gets its relevant fix and the second stays isolated
    let recommendations = recommend(&app, &[&upstream_purl, &other_stream]).await;
    let entry = &recommendations["recommendations"][&upstream_purl][0];
    assert_eq!(entry["package"], fixed_purl);
    let vulnerabilities = entry["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1);
    assert_eq!(vulnerabilities[0]["id"], "CVE-2099-0021");
    assert_eq!(vulnerabilities[0]["status"], "Fixed");
    assert_eq!(
        vulnerabilities[0]["remediations"][0]["category"],
        "vendor_fix"
    );
    assert_eq!(
        vulnerabilities[0]["remediations"][0]["data"]["fixed"],
        "5.3.18.rhlw-00010"
    );
    assert_eq!(
        recommendations["recommendations"][&other_stream][0]["package"],
        other_build
    );
    assert_eq!(
        recommendations["recommendations"][&other_stream][0]["vulnerabilities"],
        json!([])
    );

    // And the report retains the applicable 00010 target's exact evidence for both affected
    // inputs, but excludes unrelated 00099/GHSA-unrelated/CVE-2099-0022 and the other stream.
    let report = recommend_report_req(&app, &[sbom_id]).await;
    let mut expected_packages = Vec::new();
    for purl in [&upstream_purl, &old_build] {
        for (version, advisory, cve) in expected_fixes {
            expected_packages.push(json!({
                "purl": purl,
                "recommended_purl": format!("{base_purl}@{version}"),
                "advisory_id": advisory,
                "vulnerabilities": [cve],
                "found_in": [sbom_id]
            }));
        }
    }
    assert_eq!(report["packages"], json!(expected_packages));
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 1);
    assert_eq!(report["impact_summary"]["addressable_packages"], 2);
    assert_eq!(report["sboms"][0]["addressable_packages"], 2);
    let expected_cves = expected_fixes
        .iter()
        .map(|(_, _, cve)| cve)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        report["sboms"][0]["vulnerability_count"],
        json!(expected_cves.len())
    );
    assert_eq!(
        versioned_purl::Entity::find()
            .filter(versioned_purl::Column::Version.eq("5.3.18.rhlw-00010"))
            .count(&ctx.db)
            .await?,
        0
    );

    Ok(())
}

/// Verifies fixing evidence cannot borrow applicability through a shared target or vulnerability.
#[test_context(TrustifyContext)]
#[rstest]
#[case::same_target_distinct_cves("5.3.18.rhlw-00099", "CVE-2099-79371")]
#[case::same_cve_distinct_targets("5.3.18.rhlw-00010", "CVE-2099-79370")]
#[test_log::test(actix_web::test)]
async fn recommend_report_does_not_borrow_fixing_source_relevance(
    ctx: &TrustifyContext,
    #[case] relevant_fixed: &str,
    #[case] unrelated_cve: &str,
) -> anyhow::Result<()> {
    const BASE: &str = "pkg:maven/org.example/source-relevance";
    const INSTALLED: &str = "pkg:maven/org.example/source-relevance@5.3.18.rhlw-00001";
    const RELEVANT_CVE: &str = "CVE-2099-79370";
    const UNRELATED_FIXED: &str = "5.3.18.rhlw-00099";

    // Given an installed vendor build and two advisory-only fixes. The relevant source's
    // interval contains 00001; the unrelated source's 00050..00099 interval never does.
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "source-relevance",
            "00000000-0000-0000-0000-793700000001",
            &[("source-relevance", "5.3.18.rhlw-00001", INSTALLED)],
        ))
        .await?
        .id,
    )?;
    for (advisory, cve, introduced, fixed) in [
        (
            "RHLW-relevant-source",
            RELEVANT_CVE,
            "5.3.18",
            relevant_fixed,
        ),
        (
            "GHSA-unrelated-source",
            unrelated_cve,
            "5.3.18.rhlw-00050",
            UNRELATED_FIXED,
        ),
    ] {
        ctx.ingest_json(json!({
            "schema_version": "1.7.3",
            "id": advisory,
            "modified": "2025-01-01T00:00:00Z",
            "aliases": [cve],
            "affected": [{
                "package": {
                    "ecosystem": "Maven",
                    "name": "org.example:source-relevance",
                    "purl": BASE
                },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": introduced}, {"fixed": fixed}]
                }]
            }]
        }))
        .await?;
    }
    let fixing_rows = versioned_purl::Entity::find()
        .filter(versioned_purl::Column::Version.is_in([relevant_fixed, UNRELATED_FIXED]));
    assert_eq!(fixing_rows.clone().count(&ctx.db).await?, 0);
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When reporting the installed build, either the target or the CVE is shared across sources.
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then only the applicable source's exact target, advisory, CVE and SBOM membership survive.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": INSTALLED,
            "recommended_purl": format!("{BASE}@{relevant_fixed}"),
            "advisory_id": "RHLW-relevant-source",
            "vulnerabilities": [RELEVANT_CVE],
            "found_in": [sbom_id]
        }])
    );
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 1, "addressable_packages": 1})
    );
    assert_eq!(
        report["sboms"],
        json!([{
            "id": sbom_id,
            "name": "source-relevance",
            "addressable_packages": 1,
            "vulnerability_count": 1
        }])
    );
    assert_eq!(fixing_rows.count(&ctx.db).await?, 0);
    Ok(())
}

/// Equivalent fixing statements earn one row when any source applies, regardless of range order.
/// A newer advisory revision retaining only the unrelated range must earn no rows or credit.
#[test_context(TrustifyContext)]
#[rstest]
#[test_log::test(actix_web::test)]
async fn recommend_report_retains_equivalent_fixing_sources(
    ctx: &TrustifyContext,
    #[values(false, true)] unrelated_first: bool,
) -> anyhow::Result<()> {
    const BASE: &str = "pkg:maven/org.example/equivalent-sources";
    const INSTALLED: &str = "pkg:maven/org.example/equivalent-sources@5.3.18.rhlw-00001";
    const FIXED: &str = "pkg:maven/org.example/equivalent-sources@5.3.18.rhlw-00099";
    const FIXED_VERSION: &str = "5.3.18.rhlw-00099";
    const CVE: &str = "CVE-2099-79373";
    const ADVISORY: &str = "RHLW-equivalent-sources";

    // Given one advisory whose two affected ranges supply the same target, CVE and provider.
    // Only the interval starting at 5.3.18 contains the installed build; the target is advisory-only.
    let unrelated_range = json!({
        "type": "ECOSYSTEM",
        "events": [{"introduced": "5.3.18.rhlw-00050"}, {"fixed": FIXED_VERSION}]
    });
    let mut ranges = vec![
        json!({
            "type": "ECOSYSTEM",
            "events": [{"introduced": "5.3.18"}, {"fixed": FIXED_VERSION}]
        }),
        unrelated_range.clone(),
    ];
    if unrelated_first {
        ranges.reverse();
    }
    let mut advisory = json!({
        "schema_version": "1.7.3", "id": ADVISORY, "aliases": [CVE],
        "modified": "2025-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "org.example:equivalent-sources", "purl": BASE},
            "ranges": ranges
        }]
    });
    ctx.ingest_json(advisory.clone()).await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "equivalent-sources",
            "00000000-0000-0000-0000-793700000003",
            &[("equivalent-sources", "5.3.18.rhlw-00001", INSTALLED)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating a report, equivalent evidence still has an independently applicable source.
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then that source justifies exactly one row and one CVE, without double-counting statements.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": INSTALLED, "recommended_purl": FIXED, "advisory_id": ADVISORY,
            "vulnerabilities": [CVE], "found_in": [sbom_id]
        }])
    );
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 1, "addressable_packages": 1})
    );
    assert_eq!(
        report["sboms"],
        json!([{
            "id": sbom_id, "name": "equivalent-sources",
            "addressable_packages": 1, "vulnerability_count": 1
        }])
    );

    // When the advisory is corrected to retain only 00050..00099, the target itself still exists
    // in advisory data, but neither the new source nor the superseded revision can justify a row.
    advisory["modified"] = json!("2025-02-01T00:00:00Z");
    advisory["affected"][0]["ranges"] = json!([unrelated_range]);
    ctx.ingest_json(advisory).await?;
    let corrected = recommend_report_req(&app, &[sbom_id]).await;

    // Then there are no recommendations or counts borrowed from the old applicable interval.
    assert_eq!(corrected["packages"], json!([]));
    assert_eq!(
        corrected["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(
        corrected["sboms"],
        json!([{
            "id": sbom_id, "name": "equivalent-sources",
            "addressable_packages": 0, "vulnerability_count": 0
        }])
    );
    Ok(())
}

/// An advisory revision committed during a report cannot change the snapshot of that response.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_uses_one_snapshot_during_advisory_revision(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    const BASE: &str = "pkg:maven/org.example/report-snapshot";
    const INSTALLED: &str = "pkg:maven/org.example/report-snapshot@5.3.18.rhlw-00001";
    const FIXED: &str = "pkg:maven/org.example/report-snapshot@5.3.18.rhlw-00099";
    const CVE: &str = "CVE-2099-79374";
    const ADVISORY: &str = "RHLW-report-snapshot";

    // Given an applicable advisory-only fix and a report input that establishes the read snapshot.
    let mut advisory = json!({
        "schema_version": "1.7.3", "id": ADVISORY, "aliases": [CVE],
        "modified": "2025-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "org.example:report-snapshot", "purl": BASE},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "5.3.18"}, {"fixed": "5.3.18.rhlw-00099"}]
            }]
        }]
    });
    ctx.ingest_json(advisory.clone()).await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "report-snapshot",
            "00000000-0000-0000-0000-793700000004",
            &[("report-snapshot", "5.3.18.rhlw-00001", INSTALLED)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // And an uncommitted correction removing applicability. A database lock delays the report's
    // fixing-evidence read, but not its earlier input count, without adding production test hooks.
    let writer = ctx.db.begin().await?;
    advisory["modified"] = json!("2025-02-01T00:00:00Z");
    advisory["affected"][0]["ranges"][0]["events"][0]["introduced"] = json!("5.3.18.rhlw-00050");
    ctx.ingestor
        .ingest(
            &serde_json::to_vec(&advisory)?,
            Format::OSV,
            ("source", "report-snapshot"),
            None,
            Cache::Skip,
            &writer,
        )
        .await?;
    writer
        .execute_unprepared("LOCK TABLE remediation_purl_status IN ACCESS EXCLUSIVE MODE")
        .await?;
    let writer_pid: i32 = writer
        .query_one_raw(sql("SELECT pg_backend_pid() AS pid", vec![]))
        .await?
        .expect("the writer has a backend")
        .try_get("", "pid")?;

    // When the report has reached the locked read, commit the revision on the other connection.
    // Observe the actual database barrier rather than relying on sleeps or task scheduling.
    let (report, ()) = timeout(Duration::from_secs(30), async {
        try_join!(
            async { Ok::<_, anyhow::Error>(recommend_report_req(&app, &[sbom_id]).await) },
            async {
                loop {
                    let waiting: bool = ctx
                        .db
                        .query_one_raw(sql(
                            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid))) AS waiting",
                            vec![writer_pid.into()],
                        ))
                        .await?
                        .expect("the lock observation returns one row")
                        .try_get("", "waiting")?;
                    if waiting {
                        break;
                    }
                    yield_now().await;
                }
                writer.commit().await?;
                Ok::<_, anyhow::Error>(())
            }
        )
    })
    .await??;

    // Then the in-flight response retains the fix from its initial committed snapshot.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": INSTALLED, "recommended_purl": FIXED, "advisory_id": ADVISORY,
            "vulnerabilities": [CVE], "found_in": [sbom_id]
        }])
    );
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 1, "addressable_packages": 1})
    );
    assert_eq!(
        report["sboms"],
        json!([{
            "id": sbom_id, "name": "report-snapshot",
            "addressable_packages": 1, "vulnerability_count": 1
        }])
    );

    // And a new request sees the committed correction, proving the writer actually took effect.
    let corrected = recommend_report_req(&app, &[sbom_id]).await;
    assert_eq!(corrected["packages"], json!([]));
    assert_eq!(
        corrected["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(
        corrected["sboms"],
        json!([{
            "id": sbom_id, "name": "report-snapshot",
            "addressable_packages": 0, "vulnerability_count": 0
        }])
    );
    Ok(())
}

/// Verifies a losing applicable vote cannot impersonate an irrelevant winner from the same advisory.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_preserves_winning_statement_provider(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    const BASE: &str = "pkg:maven/org.example/source-provider";
    const INSTALLED: &str = "pkg:maven/org.example/source-provider@5.3.18.rhlw-00001";
    const FIXED: &str = "pkg:maven/org.example/source-provider@5.3.18.rhlw-00099";
    const FIXED_VERSION: &str = "5.3.18.rhlw-00099";
    const CVE: &str = "CVE-2099-79372";
    const ADVISORY: &str = "GHSA-source-provider-collision";

    // Given two fixing statements with the same advisory, CVE, target and confidence.
    // The applicable statement has a different provider; the irrelevant one is authoritative.
    register_report_provider_aliases(ctx).await?;
    let advisory_id = Uuid::parse_str(
        &ctx.ingest_json(json!({
            "schema_version": "1.7.3", "id": ADVISORY, "aliases": [CVE],
            "modified": "2025-01-01T00:00:00Z",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.example:source-provider", "purl": BASE},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "5.3.18"}, {"fixed": FIXED_VERSION}]},
                    {"type": "ECOSYSTEM", "events": [{"introduced": "5.3.18.rhlw-00050"}, {"fixed": FIXED_VERSION}]}
                ]
            }]
        }))
        .await?
        .id,
    )?;
    let mut source_ids = Vec::new();
    for (introduced, provider) in [
        ("5.3.18", "https://other.example.com"),
        ("5.3.18.rhlw-00050", "https://www.redhat.com"),
    ] {
        let source = purl_status::Entity::find()
            .join(
                JoinType::InnerJoin,
                purl_status::Relation::VersionRange.def(),
            )
            .filter(purl_status::Column::AdvisoryId.eq(advisory_id))
            .filter(purl_status::Column::VulnerabilityId.eq(CVE))
            .filter(version_range::Column::LowVersion.eq(introduced))
            .one(&ctx.db)
            .await?
            .expect("each interval must retain its own fixing source");
        source_ids.push(source.id);
        let mut source = source.into_active_model();
        source.source_provider = Set(Some(json!({
            "identifiers": [format!("namespace:{provider}")]
        })));
        source.update(&ctx.db).await?;
    }
    let fixing_remediation = remediation::Entity::find()
        .filter(remediation::Column::AdvisoryId.eq(advisory_id))
        .filter(remediation::Column::VulnerabilityId.eq(CVE))
        .one(&ctx.db)
        .await?
        .expect("both statements must link to the same fixing remediation");
    assert_eq!(fixing_remediation.data, json!({"fixed": FIXED_VERSION}));
    let irrelevant_link = (fixing_remediation.id, source_ids[1]);
    assert_eq!(
        remediation_purl_status::Entity::delete_by_id(irrelevant_link)
            .exec(&ctx.db)
            .await?
            .rows_affected,
        1
    );

    // And a providerless Affected assessment of the target, ranked below the authoritative
    // irrelevant fix but above the applicable Other-provider fix, all at confidence 1.0.
    let opposing_id = Uuid::parse_str(
        &ctx.ingest_json(json!({
            "schema_version": "1.7.3", "id": "GHSA-providerless-opposition", "aliases": [CVE],
            "modified": "2025-01-01T00:00:00Z",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "org.example:source-provider", "purl": BASE},
                "versions": [FIXED_VERSION]
            }]
        }))
        .await?
        .id,
    )?;
    make_report_purl_synthetic(ctx, FIXED).await?;
    let mut document = minimal_cdx(
        "source-provider",
        "00000000-0000-0000-0000-793700000002",
        &[("source-provider", "5.3.18.rhlw-00001", INSTALLED)],
    );
    document["components"][0]["supplier"] = json!({"name": "Red Hat"});
    let sbom_id = Uuid::parse_str(&ctx.ingest_json(document).await?.id)?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let fixing_rows =
        versioned_purl::Entity::find().filter(versioned_purl::Column::Version.eq(FIXED_VERSION));
    assert_eq!(fixing_rows.clone().count(&ctx.db).await?, 0);

    // When reporting before and after adding the authoritative but inapplicable fixing vote.
    let before = recommend_report_req(&app, &[sbom_id]).await;
    remediation_purl_status::Entity::insert(remediation_purl_status::ActiveModel {
        remediation_id: Set(irrelevant_link.0),
        purl_status_id: Set(irrelevant_link.1),
    })
    .exec_without_returning(&ctx.db)
    .await?;
    let after = recommend_report_req(&app, &[sbom_id]).await;

    // Then neither report credits the losing applicable vote, even though its advisory,
    // status and confidence equal those of the irrelevant winning vote in the second report.
    for report in [&before, &after] {
        assert_eq!(report["packages"], json!([]));
        assert_eq!(
            report["impact_summary"],
            json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
        );
        assert_eq!(
            report["sboms"],
            json!([{
                "id": sbom_id, "name": "source-provider",
                "addressable_packages": 0, "vulnerability_count": 0
            }])
        );
    }

    // And a positive control removes both stronger statements: the exact same applicable
    // source must then earn its own row, proving it was present rather than silently lost.
    remediation_purl_status::Entity::delete_by_id(irrelevant_link)
        .exec(&ctx.db)
        .await?;
    purl_status::Entity::delete_many()
        .filter(purl_status::Column::AdvisoryId.eq(opposing_id))
        .exec(&ctx.db)
        .await?;
    let control = recommend_report_req(&app, &[sbom_id]).await;
    assert_eq!(
        control["packages"],
        json!([{
            "purl": INSTALLED, "recommended_purl": FIXED, "advisory_id": ADVISORY,
            "vulnerabilities": [CVE], "found_in": [sbom_id]
        }])
    );
    assert_eq!(
        control["impact_summary"],
        json!({"sboms_with_recommendations": 1, "addressable_packages": 1})
    );
    assert_eq!(
        control["sboms"],
        json!([{
            "id": sbom_id, "name": "source-provider",
            "addressable_packages": 1, "vulnerability_count": 1
        }])
    );
    assert_eq!(fixing_rows.count(&ctx.db).await?, 0);
    Ok(())
}

/// Verifies authority controls recommendation promotion and each report target's own addressability,
/// without suppressing a different fixing target or double-counting its shared CVE.
#[test_context(TrustifyContext)]
#[rstest]
#[case::fixed("fixed", VexStatus::Fixed)]
#[case::not_affected("known_not_affected", VexStatus::NotAffected)]
#[case::under_investigation("under_investigation", VexStatus::UnderInvestigation)]
#[test_log::test(actix_web::test)]
async fn authoritative_persisted_assessment_prevents_vendor_fix_promotion(
    ctx: &TrustifyContext,
    #[case] csaf_status: &str,
    #[case] expected_status: VexStatus,
    #[values("2024-01-15T00:00:00+00:00", "2026-01-01T00:00:00+00:00")] assessment_date: &str,
) -> Result<(), anyhow::Error> {
    const UPSTREAM_PURL: &str = "pkg:maven/org.example/partial@5.3.18";
    const SHIPPED_PURL: &str = "pkg:maven/org.example/partial@5.3.18.rhlw-00001";
    const FIXED_PURL: &str = "pkg:maven/org.example/partial@5.3.18.rhlw-00010";

    // Given an old affected assessment with an advisory-only fix
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "partial-assessed",
            "00000000-0000-0000-0000-282900000023",
            &[
                ("partial", "5.3.18", UPSTREAM_PURL),
                ("partial", "5.3.18.rhlw-00001", SHIPPED_PURL),
            ],
        ))
        .await?
        .id,
    )?;
    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "RHLW-partial",
        "modified": "2025-01-01T00:00:00Z",
        "aliases": ["CVE-2099-0021"],
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "org.example:partial", "purl": "pkg:maven/org.example/partial"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "5.3.18"}, {"fixed": "5.3.18.rhlw-00010"}]}]
        }]
    })).await?;

    // And an authoritative source's assessment, with a date independent of the OSV source.
    let mut assessment = minimal_csaf_vex(
        "TEST-PARTIAL-ASSESSMENT",
        "Partial Product",
        &[("partial-5.3.18.rhlw-00001", SHIPPED_PURL)],
        &[("CVE-2099-0021", csaf_status, &[0])],
    );
    assessment["document"]["tracking"]["current_release_date"] = json!(assessment_date);
    // Maven OSV has no publisher; an explicit statement provider makes the CSAF source
    // authoritative through the existing alias policy, not through its modification date.
    assessment["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    ctx.ingest_json(assessment).await?;
    let tx = ctx.db.begin().await?;
    let aliases = store::list_aliases(&tx).await?;
    let redhat = aliases
        .iter()
        .find(|alias| alias.data.provider == "https://www.redhat.com")
        .unwrap();
    let mut data = redhat.data.clone();
    data.aliases
        .push(ProviderAliasIdentifier::Purl("maven/org.example".into()));
    store::save_alias(Some(redhat.id), data, &tx).await?;
    tx.commit().await?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When recommending, the matching provider controls eligibility regardless of source dates.
    let recommendations = recommend(&app, &[UPSTREAM_PURL]).await;
    let entry = &recommendations["recommendations"][UPSTREAM_PURL][0];
    assert_eq!(entry["package"], SHIPPED_PURL);
    // Independent assessments still coexist in the recommendation response.
    let vulnerabilities = entry["vulnerabilities"].as_array().unwrap();
    let assessment = vulnerabilities
        .iter()
        .find(|vulnerability| {
            vulnerability["advisory_id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#TEST-PARTIAL-ASSESSMENT"))
        })
        .expect("authoritative assessment should be reported");
    assert_eq!(assessment["id"], "CVE-2099-0021");
    assert_eq!(assessment["status"], json!(expected_status));
    // Report addressability follows each target's own resolved verdict. The authoritative
    // assessment of 00001 must not be transferred to the independently evidenced 00010 target.
    let report = recommend_report_req(&app, &[sbom_id]).await;
    let mut expected_targets = vec![(FIXED_PURL, "RHLW-partial")];
    if expected_status != VexStatus::UnderInvestigation {
        expected_targets.push((
            SHIPPED_PURL,
            "https://www.redhat.com/#TEST-PARTIAL-ASSESSMENT",
        ));
    }
    let mut expected_packages = Vec::new();
    for purl in [UPSTREAM_PURL, SHIPPED_PURL] {
        // The authoritative target remains valid for upstream inputs, but an installed target
        // does not recommend itself under the approved report-only upgrades policy.
        for (target, advisory) in expected_targets
            .iter()
            .filter(|(target, _)| purl != *target)
        {
            expected_packages.push(json!({
                "purl": purl,
                "recommended_purl": target,
                "advisory_id": advisory,
                "vulnerabilities": ["CVE-2099-0021"],
                "found_in": [sbom_id]
            }));
        }
    }
    assert_eq!(report["packages"], json!(expected_packages));
    assert_eq!(report["impact_summary"]["addressable_packages"], 2);
    assert_eq!(report["sboms"][0]["addressable_packages"], 2);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);

    Ok(())
}

/// Verifies real Netty records promote only the applicable fix while retaining upstream assessments.
#[test_context(TrustifyContext)]
#[rstest]
#[case::advisory_only(false, false)]
#[case::shipped_and_vendor(true, false)]
#[case::shipped_vendor_and_upstream(true, true)]
#[test_log::test(actix_web::test)]
async fn netty_vendor_fix_preserves_independent_evidence(
    ctx: &TrustifyContext,
    #[case] shipped: bool,
    #[case] upstream_advisory: bool,
) -> anyhow::Result<()> {
    const UPSTREAM: &str = "pkg:maven/io.netty/netty-codec-dns@4.1.132.Final";
    const SHIPPED: &str = "pkg:maven/io.netty/netty-codec-dns@4.1.132.Final-redhat-00001";
    const FIXED: &str = "pkg:maven/io.netty/netty-codec-dns@4.1.132.Final-rhlw-00002";
    const RHLW: &str = "RHLW-2026-02416b185203289c";

    // Given the reviewer's real RHLW record and optional shipped build/upstream GHSA.
    let mut components = vec![("netty-codec-dns", "4.1.132.Final", UPSTREAM)];
    if shipped {
        components.push((
            "netty-codec-dns-shipped",
            "4.1.132.Final-redhat-00001",
            SHIPPED,
        ));
    }
    let sbom = ctx
        .ingest_json(minimal_cdx(
            "netty-codec-dns",
            "00000000-0000-0000-0000-757100000001",
            &components,
        ))
        .await?;
    ctx.ingest_document("osv/RHLW-2026-02416b185203289c.json")
        .await?;
    if upstream_advisory {
        // Relevant 4.1 branch of https://api.osv.dev/v1/vulns/GHSA-cm33-6792-r9fm,
        // fetched 2026-11-13; prose, severity and the independent 4.2 branch are omitted.
        ctx.ingest_json(json!({
            "schema_version": "1.9.0", "id": "GHSA-cm33-6792-r9fm",
            "aliases": ["CVE-2026-42579"], "modified": "2026-09-10T03:51:05.363150105Z",
            "published": "2026-05-07T00:12:47Z",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "io.netty:netty-codec-dns", "purl": "pkg:maven/io.netty/netty-codec-dns"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.1.133.Final"}]}],
                "versions": ["4.1.132.Final"]
            }]
        })).await?;
    }
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![
                Regex::new(r"^(.+)[.-]redhat-[0-9]+$")?,
                Regex::new(r"^(.+)[.-]rhlw-[0-9]+$")?,
            ],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When querying both endpoints without persisting the fixed build.
    let recommendations = recommend(&app, &[UPSTREAM]).await;
    let sbom_id = Uuid::parse_str(&sbom.id)?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the unrelated upstream identifier does not veto the RHLW target's fix.
    let entry = &recommendations["recommendations"][UPSTREAM][0];
    assert_eq!(entry["package"], FIXED);
    let assessments = entry["vulnerabilities"].as_array().unwrap();
    let fixed = assessments
        .iter()
        .find(|assessment| assessment["id"] == RHLW)
        .unwrap();
    assert_eq!(fixed["advisory_id"], RHLW);
    assert_eq!(fixed["status"], "Fixed");
    assert_eq!(
        fixed["remediations"][0]["data"]["fixed"],
        "4.1.132.Final-rhlw-00002"
    );
    let independent = assessments
        .iter()
        .filter(|assessment| assessment["id"] != RHLW)
        .cloned()
        .collect::<Vec<_>>();
    let expected = if upstream_advisory {
        vec![
            json!({"id": "CVE-2026-42579", "status": "Affected", "advisory_id": "GHSA-cm33-6792-r9fm"}),
        ]
    } else {
        vec![]
    };
    assert_eq!(independent.iter().map(|assessment| json!({"id": assessment["id"], "status": assessment["status"], "advisory_id": assessment["advisory_id"]})).collect::<Vec<_>>(), expected);
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(
        packages
            .iter()
            .map(|package| package["purl"].as_str().unwrap())
            .collect::<BTreeSet<_>>(),
        components.iter().map(|(_, _, purl)| *purl).collect()
    );
    for package in packages {
        assert_eq!(package["recommended_purl"], FIXED);
        assert_eq!(package["vulnerabilities"], json!([RHLW]));
        assert_eq!(package["advisory_id"], RHLW);
        assert_eq!(package["found_in"], json!([sbom_id]));
    }
    assert_eq!(
        report["impact_summary"]["addressable_packages"],
        components.len()
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    assert_eq!(
        versioned_purl::Entity::find()
            .filter(versioned_purl::Column::Version.eq("4.1.132.Final-rhlw-00002"))
            .count(&ctx.db)
            .await?,
        0
    );
    Ok(())
}

/// Verifies that a fixed event reintroduced at the same version cannot displace a shipped build.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn reintroduced_vendor_fix_does_not_replace_persisted_build(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    const UPSTREAM_PURL: &str = "pkg:maven/org.example/regress@5.3.18";
    const SHIPPED_PURL: &str = "pkg:maven/org.example/regress@5.3.18.rhlw-00001";

    // Given a shipped affected build and a fixed event immediately reintroducing the same CVE
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "regress-5.3.18",
            "00000000-0000-0000-0000-282900000024",
            &[
                ("regress", "5.3.18", UPSTREAM_PURL),
                ("regress", "5.3.18.rhlw-00001", SHIPPED_PURL),
            ],
        ))
        .await?
        .id,
    )?;
    ctx.ingest_json(json!({
        "schema_version": "1.7.3",
        "id": "RHLW-regress",
        "modified": "2025-01-01T00:00:00Z",
        "aliases": ["CVE-2099-0024"],
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "org.example:regress", "purl": "pkg:maven/org.example/regress"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "5.3.18"},
                {"fixed": "5.3.18.rhlw-00010"},
                {"introduced": "5.3.18.rhlw-00010"}
            ]}]
        }]
    }))
    .await?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When recommending, the still-affected synthetic version is not a genuine fix
    let recommendations = recommend(&app, &[UPSTREAM_PURL]).await;
    let entry = &recommendations["recommendations"][UPSTREAM_PURL][0];
    assert_eq!(entry["package"], SHIPPED_PURL);
    assert_eq!(entry["vulnerabilities"][0]["id"], "CVE-2099-0024");
    assert_eq!(entry["vulnerabilities"][0]["status"], "Affected");
    let report = recommend_report_req(&app, &[sbom_id]).await;
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);

    Ok(())
}

/// The `crypto` filter keeps only packages generating a crypto asset with a matching name.
/// Neither non-crypto nodes sharing the name, nor non-package nodes (e.g. machine-learning models)
/// generating the asset, are matched.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn list_purls_filtered_by_crypto(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given a CBOM where `crypto-library` provides AES, and `some-library` doesn't
    let mut cbom: Value = serde_json::from_slice(
        &trustify_test_context::document_bytes("cyclonedx/cryptographic/cbom.json").await?,
    )?;
    for component in cbom["components"].as_array_mut().unwrap() {
        let purl = match component["bom-ref"].as_str() {
            Some("crypto-library") => "pkg:maven/org.acme/crypto-library@1.0.0",
            Some("some-library") => "pkg:maven/org.acme/some-library@1.0.0",
            _ => continue,
        };
        component["purl"] = json!(purl);
    }

    // And `some-library` provides a *non-crypto* component which happens to be named like the
    // crypto asset: it must not be matched by the crypto filter.
    cbom["components"].as_array_mut().unwrap().push(json!({
        "type": "library",
        "bom-ref": "not-crypto-aes",
        "name": "AES",
        "version": "1.0.0",
    }));
    for dependency in cbom["dependencies"].as_array_mut().unwrap() {
        if dependency["ref"] == "some-library" {
            dependency["provides"] = json!(["not-crypto-aes"]);
        }
    }

    // And a machine-learning model, which carries a PURL but isn't a package, also provides the
    // crypto asset: it must not be returned by the crypto filter either.
    cbom["components"].as_array_mut().unwrap().push(json!({
        "type": "machine-learning-model",
        "bom-ref": "ml-model",
        "name": "some-model",
        "version": "1.0.0",
        "purl": "pkg:huggingface/acme/some-model@1.0.0",
    }));
    cbom["dependencies"].as_array_mut().unwrap().push(json!({
        "ref": "ml-model",
        "provides": ["aes128gcm"],
    }));
    ctx.ingest_json(cbom).await?;

    let app = caller(ctx).await?;
    let list = async |query: &str| -> Value {
        app.call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/purl?total=true{query}"))
                .to_request(),
        )
        .await
    };

    // Without filter, both packages and the machine-learning model are listed
    assert_eq!(list("").await["total"], 3);

    // With the algorithm name, only the package generating the crypto asset is returned
    let response = list("&crypto=AES").await;
    assert_eq!(response["total"], 1, "{response:#}");
    assert_eq!(
        response["items"][0]["purl"],
        "pkg:maven/org.acme/crypto-library@1.0.0"
    );

    // Multiple values and unknown names
    assert_eq!(list("&crypto=AES&crypto=unknown").await["total"], 1);
    assert_eq!(list("&crypto=unknown").await["total"], 0);

    Ok(())
}
