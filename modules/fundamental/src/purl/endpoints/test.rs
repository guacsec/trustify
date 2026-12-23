use crate::{
    Config,
    purl::{
        model::{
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
use sea_orm::ConnectionTrait;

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
use tracing::{Subscriber, instrument::WithSubscriber, span};
use tracing_subscriber::{Layer, layer::Context, prelude::*};
use trustify_common::{
    db::{Database, pagination_cache::PaginationCache},
    model::PaginatedResults,
    purl::Purl,
};
use trustify_entity::source_document;
use trustify_module_ingestor::{
    graph::Graph,
    service::{Cache, Format},
};
use trustify_test_context::{TrustifyContext, call::CallService, subset::ContainsSubset};
use urlencoding::encode;
use uuid::Uuid;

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

    assert_eq!(1, response.items.len());

    let uuid = response.items[0].head.uuid;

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

    let mut cves = recommendations["recommendations"]["pkg:maven/jakarta.el/jakarta.el-api@3.0.3"]
        [0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|val| val["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    cves.sort();
    assert_eq!(cves, vec!["CVE-2022-45787", "CVE-2023-28867"]);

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

/// Deletes the persisted versioned/qualified PURL rows so the winner is advisory-synthesized.
async fn drop_persisted_version(
    ctx: &TrustifyContext,
    name: &str,
    version: &str,
) -> Result<(), anyhow::Error> {
    ctx.db
        .execute_unprepared(&format!(
            "DELETE FROM qualified_purl WHERE versioned_purl_id IN ( \
                 SELECT vp.id FROM versioned_purl vp \
                 JOIN base_purl bp ON bp.id = vp.base_purl_id \
                 WHERE bp.name = '{name}' AND vp.version = '{version}')"
        ))
        .await?;
    let deleted = ctx
        .db
        .execute_unprepared(&format!(
            "DELETE FROM versioned_purl WHERE version = '{version}' \
             AND base_purl_id = (SELECT id FROM base_purl WHERE name = '{name}')"
        ))
        .await?;
    assert_eq!(deleted.rows_affected(), 1);
    Ok(())
}

/// Conflicting sources must both survive, with their advisory identifiers.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_multi_advisory_statuses(ctx: &TrustifyContext) -> anyhow::Result<()> {
    for (id, status) in [("VENDOR-FIX", "fixed"), ("UPSTREAM", "known_affected")] {
        ctx.ingest_json(minimal_csaf_vex(
            id,
            "Crosslib Product",
            &[(
                "crosslib",
                "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
            )],
            &[("CVE-2099-30001", status, &[0])],
        ))
        .await?;
    }
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = recommend(&app, &["pkg:maven/com.example/crosslib@1.0.0"]).await;
    assert_eq!(
        response["recommendations"]["pkg:maven/com.example/crosslib@1.0.0"][0]["vulnerabilities"],
        json!([
            {"id": "CVE-2099-30001", "status": "Affected", "remediations": [], "advisory_id": "https://test.example.com/#UPSTREAM"},
            {"id": "CVE-2099-30001", "status": "Fixed", "remediations": [], "advisory_id": "https://test.example.com/#VENDOR-FIX"}
        ])
    );
    Ok(())
}

/// Republishing an advisory must not expose the superseded assessment.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_ignores_deprecated_revisions(ctx: &TrustifyContext) -> anyhow::Result<()> {
    for (date, status) in [
        ("2024-01-15T00:00:00+00:00", "known_affected"),
        ("2024-02-15T00:00:00+00:00", "fixed"),
    ] {
        ctx.ingest_json(minimal_csaf_vex_at(
            "REV-1",
            date,
            "Revision Product",
            &[("revlib", "pkg:maven/com.example/revlib@1.0.0.redhat-00001")],
            &[("CVE-2099-40001", status, &[0])],
        ))
        .await?;
    }
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = recommend(&app, &["pkg:maven/com.example/revlib@1.0.0"]).await;
    assert_eq!(
        response["recommendations"]["pkg:maven/com.example/revlib@1.0.0"][0]["vulnerabilities"],
        json!([{"id": "CVE-2099-40001", "status": "Fixed", "remediations": [], "advisory_id": "https://test.example.com/#REV-1"}])
    );
    Ok(())
}

/// A deprecated exact-version fix must not seed the highest synthetic recommendation.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_excludes_deprecated_synthetic_candidates(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    for (date, version, status) in [
        ("2024-01-15T00:00:00+00:00", "1.0.0.redhat-00002", "fixed"),
        (
            "2024-02-15T00:00:00+00:00",
            "1.0.0.redhat-00001",
            "known_affected",
        ),
    ] {
        ctx.ingest_json(minimal_csaf_vex_at(
            "STALE-CANDIDATE",
            date,
            "Candidate Product",
            &[(
                "candidate",
                &format!("pkg:maven/com.example/candidate@{version}"),
            )],
            &[("CVE-2099-40002", status, &[0])],
        ))
        .await?;
    }
    drop_persisted_version(ctx, "candidate", "1.0.0.redhat-00002").await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = recommend(&app, &["pkg:maven/com.example/candidate@1.0.0"]).await;
    assert_eq!(
        response["recommendations"]["pkg:maven/com.example/candidate@1.0.0"][0]["package"],
        "pkg:maven/com.example/candidate@1.0.0.redhat-00001"
    );
    Ok(())
}

/// Multiple product contexts in one advisory must yield one assessment, not duplicate rows.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_no_duplicates_for_multi_stream_vex(ctx: &TrustifyContext) -> anyhow::Result<()> {
    ctx.ingest_document("csaf/RHSA-CVE-2024-29025.json.bz2")
        .await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = recommend(&app, &["pkg:maven/com.cronutils/cron-utils@9.2.1"]).await;
    let vulnerabilities = response["recommendations"]["pkg:maven/com.cronutils/cron-utils@9.2.1"]
        [0]["vulnerabilities"]
        .as_array()
        .unwrap();
    assert_eq!(vulnerabilities.len(), 1);
    assert_eq!(vulnerabilities[0]["id"], "CVE-2024-29025");
    assert_eq!(vulnerabilities[0]["status"], "NotAffected");
    assert_eq!(
        vulnerabilities[0]["advisory_id"],
        "https://www.redhat.com/#CVE-2024-29025"
    );
    assert!(
        !vulnerabilities[0]["remediations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    Ok(())
}

/// Moves the status of `cve` onto a new version range with the given bounds.
async fn set_status_range(
    ctx: &TrustifyContext,
    cve: &str,
    (low, low_inclusive): (&str, bool),
    (high, high_inclusive): (&str, bool),
) -> Result<(), anyhow::Error> {
    let range_id = Uuid::new_v4();
    let updated = ctx
        .db
        .execute_unprepared(&format!(
            "WITH new_range AS ( \
                 INSERT INTO version_range \
                     (id, version_scheme_id, low_version, low_inclusive, high_version, high_inclusive) \
                 SELECT '{range_id}', version_scheme_id, '{low}', {low_inclusive}, \
                        '{high}', {high_inclusive} \
                 FROM version_range \
                 WHERE id = (SELECT version_range_id FROM purl_status \
                             WHERE vulnerability_id = '{cve}') \
                 RETURNING id) \
             UPDATE purl_status SET version_range_id = (SELECT id FROM new_range) \
             WHERE vulnerability_id = '{cve}'"
        ))
        .await?;
    assert_eq!(updated.rows_affected(), 1);
    Ok(())
}

/// Returns `{cve -> status}` for the first recommendation of `input`, asserting the winner.
async fn recommended_statuses(
    ctx: &TrustifyContext,
    input: &str,
    expected_winner: &str,
) -> Result<BTreeSet<(String, String)>, anyhow::Error> {
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &[input]).await;
    let rec = &recommendations["recommendations"][input][0];
    assert_eq!(rec["package"], expected_winner);
    Ok(rec["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["id"].as_str().unwrap().to_string(),
                v["status"].as_str().unwrap().to_string(),
            )
        })
        .collect())
}

/// Returns the reported vulnerabilities of `input` in the report for `sbom_id`, asserting the winner.
async fn reported_vulnerabilities(
    ctx: &TrustifyContext,
    sbom_id: Uuid,
    input: &str,
    expected_winner: &str,
) -> Result<BTreeSet<String>, anyhow::Error> {
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;
    let package = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["purl"] == input)
        .unwrap();
    assert_eq!(package["recommended_purl"], expected_winner);
    Ok(package["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect())
}

/// Verifies advisory-only winners retain version-specific vulnerability metadata in recommendations and reports.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_advisory_only(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-ADVISORY-ONLY-001",
        "Test Product Advisory Only",
        &[
            (
                "advlib-1.0.0.redhat-00001",
                "pkg:maven/com.example/advlib@1.0.0.redhat-00001",
            ),
            (
                "advlib-2.0.0.redhat-00001",
                "pkg:maven/com.example/advlib@2.0.0.redhat-00001",
            ),
        ],
        &[
            ("CVE-2099-20001", "fixed", &[0]),
            ("CVE-2099-20002", "fixed", &[1]),
        ],
    ))
    .await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-advisory-only-report",
            "00000000-0000-0000-0000-200000000002",
            &[
                ("advlib", "1.0.0", "pkg:maven/com.example/advlib@1.0.0"),
                ("advlib", "2.0.0", "pkg:maven/com.example/advlib@2.0.0"),
            ],
        ))
        .await?
        .id,
    )?;
    drop_persisted_version(ctx, "advlib", "1.0.0.redhat-00001").await?;
    drop_persisted_version(ctx, "advlib", "2.0.0.redhat-00001").await?;

    for (input, winner, cve) in [
        (
            "pkg:maven/com.example/advlib@1.0.0",
            "pkg:maven/com.example/advlib@1.0.0.redhat-00001",
            "CVE-2099-20001",
        ),
        (
            "pkg:maven/com.example/advlib@2.0.0",
            "pkg:maven/com.example/advlib@2.0.0.redhat-00001",
            "CVE-2099-20002",
        ),
    ] {
        assert_eq!(
            recommended_statuses(ctx, input, winner).await?,
            [(cve.to_string(), "Fixed".to_string())].into()
        );
        assert_eq!(
            reported_vulnerabilities(ctx, sbom_id, input, winner).await?,
            [cve.to_string()].into()
        );
    }

    Ok(())
}

/// Older CSAF marks the exact rebuild "fixed" for CVE-X; newer OSV marks the Maven range
/// [1.0.0, 1.0.1), which contains 1.0.0.redhat-00001, "affected" for CVE-X and CVE-Y.
async fn setup_range_scenario(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-RANGE-EXACT-001",
        "Test Product Range",
        &[(
            "rangelib-1.0.0.redhat-00001",
            "pkg:maven/com.example/rangelib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-30001", "fixed", &[0])],
    ))
    .await?;
    for (id, cve) in [
        ("TEST-OSV-RANGE-0001", "CVE-2099-30001"),
        ("TEST-OSV-RANGE-0002", "CVE-2099-30002"),
    ] {
        ctx.ingest_json(minimal_osv_maven_range(
            id,
            cve,
            "2025-06-01T00:00:00Z",
            "com.example:rangelib",
            "1.0.0",
            "1.0.1",
        ))
        .await?;
    }
    Ok(())
}

/// Exact and range-based assessments from different advisories are both retained.
fn expected_range_statuses() -> BTreeSet<(String, String)> {
    [
        ("CVE-2099-30001".to_string(), "Affected".to_string()),
        ("CVE-2099-30001".to_string(), "Fixed".to_string()),
        ("CVE-2099-30002".to_string(), "Affected".to_string()),
    ]
    .into()
}

/// Control: persisted winner honours range-based statuses.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_range_statuses_persisted_winner(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    setup_range_scenario(ctx).await?;
    let statuses = recommended_statuses(
        ctx,
        "pkg:maven/com.example/rangelib@1.0.0",
        "pkg:maven/com.example/rangelib@1.0.0.redhat-00001",
    )
    .await?;
    assert_eq!(statuses, expected_range_statuses());
    Ok(())
}

/// Synthesized winner must see the same range-based statuses.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_range_statuses_synthesized_winner(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    setup_range_scenario(ctx).await?;
    drop_persisted_version(ctx, "rangelib", "1.0.0.redhat-00001").await?;
    let statuses = recommended_statuses(
        ctx,
        "pkg:maven/com.example/rangelib@1.0.0",
        "pkg:maven/com.example/rangelib@1.0.0.redhat-00001",
    )
    .await?;
    assert_eq!(statuses, expected_range_statuses());
    Ok(())
}

/// An exact "fixed" status whose low bound is made exclusive: the empty range (v, v].
async fn setup_exclusive_bound_scenario(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-BOUND-001",
        "Test Product Bound",
        &[(
            "boundlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/boundlib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-31001", "fixed", &[0])],
    ))
    .await?;
    let updated = ctx
        .db
        .execute_unprepared(
            "UPDATE version_range SET low_inclusive = false WHERE id IN ( \
                 SELECT ps.version_range_id FROM purl_status ps \
                 JOIN base_purl bp ON bp.id = ps.base_purl_id \
                 WHERE bp.name = 'boundlib')",
        )
        .await?;
    assert_eq!(updated.rows_affected(), 1);
    Ok(())
}

/// Control: VersionMatches rejects the empty range for a persisted winner.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_exclusive_bound_persisted_winner(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    setup_exclusive_bound_scenario(ctx).await?;
    let statuses = recommended_statuses(
        ctx,
        "pkg:maven/com.example/boundlib@1.0.0",
        "pkg:maven/com.example/boundlib@1.0.0.redhat-00001",
    )
    .await?;
    assert!(statuses.is_empty(), "unexpected statuses: {statuses:?}");
    Ok(())
}

/// Synthesized winner must not pick up the empty range's status.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_exclusive_bound_synthesized_winner(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    setup_exclusive_bound_scenario(ctx).await?;
    drop_persisted_version(ctx, "boundlib", "1.0.0.redhat-00001").await?;
    let statuses = recommended_statuses(
        ctx,
        "pkg:maven/com.example/boundlib@1.0.0",
        "pkg:maven/com.example/boundlib@1.0.0.redhat-00001",
    )
    .await?;
    assert!(statuses.is_empty(), "unexpected statuses: {statuses:?}");
    Ok(())
}

/// Verifies that reports give a synthesized winner the same ranged statuses as a persisted one.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_range_statuses_synthesized_winner(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given an exact fixed status and a fixed status over the range [1.0.0, 1.0.1)
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-RANGE-REPORT-001",
        "Test Product Range Report",
        &[(
            "rangereportlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/rangereportlib@1.0.0.redhat-00001",
        )],
        &[
            ("CVE-2099-30101", "fixed", &[0]),
            ("CVE-2099-30102", "fixed", &[0]),
        ],
    ))
    .await?;
    set_status_range(ctx, "CVE-2099-30101", ("1.0.0", true), ("1.0.1", false)).await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-range-report-synthetic",
            "00000000-0000-0000-0000-000000000431",
            &[(
                "rangereportlib",
                "1.0.0",
                "pkg:maven/com.example/rangereportlib@1.0.0",
            )],
        ))
        .await?
        .id,
    )?;
    let input = "pkg:maven/com.example/rangereportlib@1.0.0";
    let winner = "pkg:maven/com.example/rangereportlib@1.0.0.redhat-00001";

    // When reporting with the persisted winner, then with the synthesized one
    let persisted = reported_vulnerabilities(ctx, sbom_id, input, winner).await?;
    drop_persisted_version(ctx, "rangereportlib", "1.0.0.redhat-00001").await?;
    let synthesized = reported_vulnerabilities(ctx, sbom_id, input, winner).await?;

    // Then both include the ranged status
    assert_eq!(
        persisted,
        ["CVE-2099-30101".to_string(), "CVE-2099-30102".to_string()].into()
    );
    assert_eq!(synthesized, persisted);

    Ok(())
}

/// Verifies that reports reject an empty exclusive range for synthesized and persisted winners alike.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_exclusive_bound_synthesized_winner(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given an inclusive exact fixed status and one moved onto the empty range (v, v]
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-BOUND-REPORT-001",
        "Test Product Bound Report",
        &[(
            "boundreportlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/boundreportlib@1.0.0.redhat-00001",
        )],
        &[
            ("CVE-2099-31101", "fixed", &[0]),
            ("CVE-2099-31102", "fixed", &[0]),
        ],
    ))
    .await?;
    set_status_range(
        ctx,
        "CVE-2099-31102",
        ("1.0.0.redhat-00001", false),
        ("1.0.0.redhat-00001", true),
    )
    .await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-bound-report-synthetic",
            "00000000-0000-0000-0000-000000000432",
            &[(
                "boundreportlib",
                "1.0.0",
                "pkg:maven/com.example/boundreportlib@1.0.0",
            )],
        ))
        .await?
        .id,
    )?;
    let input = "pkg:maven/com.example/boundreportlib@1.0.0";
    let winner = "pkg:maven/com.example/boundreportlib@1.0.0.redhat-00001";

    // When reporting with the persisted winner, then with the synthesized one
    let persisted = reported_vulnerabilities(ctx, sbom_id, input, winner).await?;
    drop_persisted_version(ctx, "boundreportlib", "1.0.0.redhat-00001").await?;
    let synthesized = reported_vulnerabilities(ctx, sbom_id, input, winner).await?;

    // Then only the inclusive status is reported
    assert_eq!(persisted, ["CVE-2099-31101".to_string()].into());
    assert_eq!(synthesized, persisted);

    Ok(())
}

/// Verifies that high remediation fan-out is loaded without exceeding PostgreSQL's parameter limit.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_recommendations_high_remediation_fanout(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given a fixed status with more remediation links than PostgreSQL permits as bind parameters
    ctx.ingest_json(minimal_csaf_vex(
        "TEST-REMEDIATION-FANOUT-001",
        "Test Product Remediation Fanout",
        &[(
            "fanoutlib-1.0.0.redhat-00001",
            "pkg:maven/com.example/fanoutlib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-50001", "fixed", &[0])],
    ))
    .await?;
    let remediation_links = ctx
        .db
        .execute_unprepared(
            "WITH target_status AS ( \
                 SELECT id, advisory_id, vulnerability_id \
                 FROM purl_status WHERE vulnerability_id = 'CVE-2099-50001' \
             ), new_remediations AS ( \
                 INSERT INTO remediation (advisory_id, vulnerability_id, category, data) \
                  SELECT advisory_id, vulnerability_id, 'vendor_fix', \
                         jsonb_build_object('index', generated.index) \
                  FROM target_status CROSS JOIN generate_series(1, 65536) AS generated(index) \
                 RETURNING id \
             ) \
             INSERT INTO remediation_purl_status (remediation_id, purl_status_id) \
             SELECT new_remediations.id, target_status.id \
             FROM new_remediations CROSS JOIN target_status",
        )
        .await?;
    assert_eq!(remediation_links.rows_affected(), 65_536);

    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let input = "pkg:maven/com.example/fanoutlib@1.0.0";
    for synthesized in [false, true] {
        if synthesized {
            drop_persisted_version(ctx, "fanoutlib", "1.0.0.redhat-00001").await?;
        }

        // When requesting the recommendation for a persisted, then a synthesized winner
        let recommendations = recommend(&app, &[input]).await;
        let recommendation = &recommendations["recommendations"][input][0];

        // Then all remediation metadata is returned without a bind-parameter failure
        assert_eq!(
            recommendation["package"],
            "pkg:maven/com.example/fanoutlib@1.0.0.redhat-00001"
        );
        let vulnerabilities = recommendation["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulnerabilities.len(), 1, "synthesized: {synthesized}");
        assert_eq!(vulnerabilities[0]["id"], "CVE-2099-50001");
        assert_eq!(
            vulnerabilities[0]["remediations"].as_array().unwrap().len(),
            65_536,
            "synthesized: {synthesized}"
        );
    }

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

/// Distinct advisory sources for the same CVE must each be reported once.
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

    // Then both advisory assessments survive without duplicate context rows.
    let entry =
        &recommendations["recommendations"].as_object().unwrap()["pkg:cargo/hyper@0.14.1"][0];
    let vulnerabilities = entry["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 2);
    assert_eq!(vulnerabilities[0]["advisory_id"], "DUPLICATE");
    assert_eq!(vulnerabilities[1]["advisory_id"], "RUSTSEC-2021-0079");
    for vulnerability in vulnerabilities {
        assert_eq!(vulnerability["id"], "CVE-2021-32714");
        assert_eq!(vulnerability["status"], "Affected");
        // This release's OSV loader does not ingest fix remediations.
        assert_eq!(vulnerability["remediations"], json!([]));
    }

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

/// Verifies that recommendations work for PURLs without a namespace (e.g., cargo packages).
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

    // When requesting recommendations
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let recommendations = recommend(&app, &["pkg:cargo/serde@1.0.0"]).await;

    // Then the recommendation returns the Red Hat package
    assert_eq!(
        recommendations["recommendations"],
        json!({
            "pkg:cargo/serde@1.0.0": [{
                "package": "pkg:cargo/serde@1.0.0-redhat-00001",
                "vulnerabilities": []
            }]
        })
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
    assert_eq!(
        entry[0]["vulnerabilities"],
        json!([{"id": "CVE-2022-45787", "status": "NotAffected", "remediations": [], "advisory_id": "https://www.redhat.com/#CVE-2022-45787"}])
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

    // Then the impact summary reflects 2 SBOMs and 1 distinct addressable package
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 2);
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);

    // And each winning advisory has its own row, without counting the package twice.
    let packages = report["packages"].as_array().unwrap();
    let mut found_in = vec![sbom1, sbom2];
    found_in.sort();
    assert_eq!(
        json!(packages),
        json!([
            {"purl": "pkg:maven/jakarta.el/jakarta.el-api@3.0.3", "recommended_purl": "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002",
             "advisory_id": "https://www.redhat.com/#CVE-2022-45787", "vulnerabilities": ["CVE-2022-45787"], "found_in": found_in},
            {"purl": "pkg:maven/jakarta.el/jakarta.el-api@3.0.3", "recommended_purl": "pkg:maven/jakarta.el/jakarta.el-api@3.0.3.redhat-00002",
             "advisory_id": "https://www.redhat.com/#CVE-2023-28867", "vulnerabilities": ["CVE-2023-28867"], "found_in": found_in}
        ])
    );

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

/// Verifies that the report returns 413 package_limit_exceeded when total packages exceed the limit.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_package_limit_exceeded(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    use actix_web::http::StatusCode;

    // Given an SBOM with one package
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "sbom-limit",
            "00000000-0000-0000-0000-000000000005",
            &[(
                "jakarta.el-api",
                "3.0.3",
                "pkg:maven/jakarta.el/jakarta.el-api@3.0.3",
            )],
        ))
        .await?
        .id,
    )?;

    // When the package limit is 0 (always exceeded)
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: PurlService::default_recommend_patterns(),
            recommend_report_package_limit: 0,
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

    Ok(())
}

/// Verifies that SBOMs with no matching recommendations return a valid empty report with zero counts.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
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

    // When generating the report (no advisories → no vendor patches available)
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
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

const MINIMAL_CSAF_RELEASE_DATE: &str = "2024-01-15T00:00:00+00:00";

/// Builds a dated revision so ingestion can deprecate the previous advisory.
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

/// Builds a minimal OSV advisory with one Maven ecosystem version range.
fn minimal_osv_maven_range(
    id: &str,
    cve: &str,
    modified: &str,
    group_artifact: &str,
    introduced: &str,
    fixed: &str,
) -> Value {
    json!({
        "schema_version": "1.4.0",
        "id": id,
        "modified": modified,
        "published": modified,
        "aliases": [cve],
        "summary": format!("Test OSV {id}"),
        "affected": [{
            "package": { "ecosystem": "Maven", "name": group_artifact },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{ "introduced": introduced }, { "fixed": fixed }]
            }]
        }]
    })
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

/// An upstream assessment must not erase a fix from the component's actual provider.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_vendor_fix_with_newer_upstream_affected(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given an older fixing provider and newer, conflicting upstream evidence.
    for (id, date, status) in [
        ("REPORT-VENDOR", "2024-01-15T00:00:00+00:00", "fixed"),
        (
            "REPORT-ALSO-VENDOR",
            "2024-01-15T00:00:00+00:00",
            "known_not_affected",
        ),
        (
            "REPORT-UPSTREAM",
            "2024-02-15T00:00:00+00:00",
            "known_affected",
        ),
    ] {
        let mut advisory = minimal_csaf_vex_at(
            id,
            date,
            "Report Crosslib Product",
            &[(
                "crosslib",
                "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
            )],
            &[("CVE-2099-50001", status, &[0])],
        );
        let (publisher, namespace) = if id == "REPORT-VENDOR" {
            ("Red Hat", "https://www.redhat.com")
        } else {
            ("Upstream", "https://upstream.example.org")
        };
        advisory["document"]["publisher"]["name"] = json!(publisher);
        advisory["document"]["publisher"]["namespace"] = json!(namespace);
        ctx.ingest_json(advisory).await?;
    }
    let mut sbom = minimal_cdx(
        "report-cross-source",
        "00000000-0000-0000-0000-300000000001",
        &[("crosslib", "1.0.0", "pkg:maven/com.example/crosslib@1.0.0")],
    );
    sbom["components"][0]["supplier"] = json!({"name": "Red Hat"});
    let sbom_id = Uuid::parse_str(&ctx.ingest_json(sbom).await?.id)?;

    // When resolving the recommendation in that component's provider context.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the actual provider's fix supplies the exact addressed CVE and provenance.
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(
        packages[0]["recommended_purl"],
        "pkg:maven/com.example/crosslib@1.0.0.redhat-00001"
    );
    assert_eq!(packages[0]["vulnerabilities"], json!(["CVE-2099-50001"]));
    assert_eq!(
        packages[0]["advisory_id"],
        "https://www.redhat.com/#REPORT-VENDOR"
    );
    assert_eq!(report["impact_summary"]["addressable_packages"], 1);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    Ok(())
}

/// A non-addressing winner must defeat a conflicting positive assessment before counting CVEs.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_newer_affected_vs_older_not_affected(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given the reviewer's exact older-not-affected/newer-affected assessments.
    for (id, date, status) in [
        (
            "F1-UPSTREAM-NA",
            "2024-01-15T00:00:00+00:00",
            "known_not_affected",
        ),
        (
            "F1-VENDOR-AFFECTED",
            "2024-02-15T00:00:00+00:00",
            "known_affected",
        ),
    ] {
        ctx.ingest_json(minimal_csaf_vex_at(
            id,
            date,
            "F1 Product",
            &[("f1lib", "pkg:maven/com.example/f1lib@1.0.0.redhat-00002")],
            &[("CVE-2099-81001", status, &[0])],
        ))
        .await?;
    }
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "review-f1",
            "00000000-0000-0000-0000-f10000000001",
            &[("f1lib", "1.0.0", "pkg:maven/com.example/f1lib@1.0.0")],
        ))
        .await?
        .id,
    )?;

    // When generating a report for the upstream package.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the selected affected assessment addresses nothing, matching merged main.
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);
    assert_eq!(report["packages"], json!([]));
    assert_eq!(
        report["impact_summary"],
        json!({
            "sboms_with_recommendations": 0, "addressable_packages": 0
        })
    );
    Ok(())
}

/// Separate winning advisories retain their own CVEs while duplicate components count once.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_advisory_attribution(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given the reviewer's two sources addressing different CVEs for the same build.
    for (id, date, cve, status) in [
        (
            "F3-VENDOR-A",
            "2024-01-15T00:00:00+00:00",
            "CVE-2099-83001",
            "fixed",
        ),
        (
            "F3-UPSTREAM-B",
            "2024-03-15T00:00:00+00:00",
            "CVE-2099-83002",
            "known_not_affected",
        ),
    ] {
        ctx.ingest_json(minimal_csaf_vex_at(
            id,
            date,
            "F3 Product",
            &[("f3lib", "pkg:maven/com.example/f3lib@1.0.0.redhat-00001")],
            &[(cve, status, &[0])],
        ))
        .await?;
    }
    let mut sbom_ids = Vec::new();
    for (name, serial) in [
        ("review-f3-a", "00000000-0000-0000-0000-f30000000001"),
        ("review-f3-b", "00000000-0000-0000-0000-f30000000002"),
    ] {
        sbom_ids.push(Uuid::parse_str(
            &ctx.ingest_json(minimal_cdx(
                name,
                serial,
                &[
                    ("f3lib", "1.0.0", "pkg:maven/com.example/f3lib@1.0.0"),
                    ("f3lib", "1.0.0", "pkg:maven/com.example/f3lib@1.0.0"),
                ],
            ))
            .await?
            .id,
        )?);
    }
    let mut found_in = sbom_ids.clone();
    found_in.sort();

    // When resolving identical components across both SBOMs.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &sbom_ids).await;

    // Then each source is credited only with its own CVE and exact SBOM membership.
    assert_eq!(
        report["packages"],
        json!([
            {
                "purl": "pkg:maven/com.example/f3lib@1.0.0",
                "recommended_purl": "pkg:maven/com.example/f3lib@1.0.0.redhat-00001",
                "advisory_id": "https://test.example.com/#F3-UPSTREAM-B",
                "vulnerabilities": ["CVE-2099-83002"], "found_in": found_in
            },
            {
                "purl": "pkg:maven/com.example/f3lib@1.0.0",
                "recommended_purl": "pkg:maven/com.example/f3lib@1.0.0.redhat-00001",
                "advisory_id": "https://test.example.com/#F3-VENDOR-A",
                "vulnerabilities": ["CVE-2099-83001"], "found_in": found_in
            }
        ])
    );
    assert_eq!(
        report["impact_summary"],
        json!({
            "sboms_with_recommendations": 2, "addressable_packages": 1
        })
    );
    assert_eq!(
        report["sboms"],
        json!([
            {"id": sbom_ids[0], "name": "review-f3-a", "addressable_packages": 1, "vulnerability_count": 2},
            {"id": sbom_ids[1], "name": "review-f3-b", "addressable_packages": 1, "vulnerability_count": 2}
        ])
    );
    Ok(())
}

/// Twelve-package reports return complete values in the same canonical order on every request.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_order_stable(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given twelve independently addressable packages in the reviewer's ordering fixture.
    let names = (0..12).map(|i| format!("f4lib{i:02}")).collect::<Vec<_>>();
    let vendor_purls = names
        .iter()
        .map(|n| format!("pkg:maven/com.example/{n}@1.0.0.redhat-00001"))
        .collect::<Vec<_>>();
    let upstream_purls = names
        .iter()
        .map(|n| format!("pkg:maven/com.example/{n}@1.0.0"))
        .collect::<Vec<_>>();
    let components = names
        .iter()
        .zip(&vendor_purls)
        .map(|(n, p)| (n.as_str(), p.as_str()))
        .collect::<Vec<_>>();
    let indices = (0..12).collect::<Vec<_>>();
    ctx.ingest_json(minimal_csaf_vex(
        "F4-ORDER",
        "F4 Product",
        &components,
        &[("CVE-2099-84001", "fixed", &indices)],
    ))
    .await?;
    let inputs = names
        .iter()
        .zip(&upstream_purls)
        .map(|(n, p)| (n.as_str(), "1.0.0", p.as_str()))
        .collect::<Vec<_>>();
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "review-f4",
            "00000000-0000-0000-0000-f40000000001",
            &inputs,
        ))
        .await?
        .id,
    )?;
    let expected = upstream_purls
        .iter()
        .zip(&vendor_purls)
        .map(|(upstream, vendor)| {
            json!({
                "purl": upstream, "recommended_purl": vendor,
                "advisory_id": "https://test.example.com/#F4-ORDER",
                "vulnerabilities": ["CVE-2099-84001"], "found_in": [sbom_id]
            })
        })
        .collect::<Vec<_>>();
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;

    // When repeating the identical report request ten times.
    for _ in 0..10 {
        let report = recommend_report_req(&app, &[sbom_id]).await;

        // Then exact ordered values also prove that no package or CVE was dropped.
        assert_eq!(report["packages"].as_array().unwrap().len(), 12);
        assert_eq!(report["packages"], json!(expected));
        assert_eq!(report["impact_summary"]["addressable_packages"], 12);
        assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    }
    Ok(())
}

/// Builds one stable-ID component so source recovery can be tested independently of ingestion.
fn report_source_cdx(serial: &str) -> Value {
    let mut doc = minimal_cdx(
        "source-recovery",
        serial,
        &[("crosslib", "1.0.0", "pkg:maven/com.example/crosslib@1.0.0")],
    );
    doc["metadata"]["component"]["bom-ref"] = json!("root");
    doc["components"][0]["bom-ref"] = json!("component");
    doc["components"][0]["supplier"] = json!({"name": "Red Hat"});
    doc
}

/// Ingests a vendor-fixed build and an upstream SBOM for recovery failure tests.
async fn ingest_report_source_fixture(ctx: &TrustifyContext, doc: Value) -> anyhow::Result<Uuid> {
    ctx.ingest_json(minimal_csaf_vex(
        "RECOVERY-FIX",
        "Recovery Product",
        &[(
            "crosslib",
            "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-74460", "fixed", &[0])],
    ))
    .await?;
    Ok(Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?)
}

/// Reads the source metadata without changing it, for controlled storage fault fixtures.
async fn report_source_metadata(
    ctx: &TrustifyContext,
    id: Uuid,
) -> anyhow::Result<source_document::Model> {
    use sea_orm::EntityTrait;
    use trustify_entity::{sbom, source_document};
    let sbom = sbom::Entity::find_by_id(id).one(&ctx.db).await?.unwrap();
    Ok(source_document::Entity::find_by_id(sbom.source_document_id)
        .one(&ctx.db)
        .await?
        .unwrap())
}

/// One missing source must fail the request, not silently produce a partial aggregate.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_source_missing(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};
    use sea_orm::{ActiveModelTrait, Set};
    use trustify_entity::source_document;

    // Given two SBOMs with a valid recommendation, but one source object is unavailable.
    let first = ingest_report_source_fixture(
        ctx,
        report_source_cdx("00000000-0000-0000-0000-744600000001"),
    )
    .await?;
    let second = ingest_report_source_fixture(
        ctx,
        report_source_cdx("00000000-0000-0000-0000-744600000002"),
    )
    .await?;
    let metadata = report_source_metadata(ctx, second).await?;
    source_document::ActiveModel {
        id: Set(metadata.id),
        sha256: Set("00".repeat(32)),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;

    // When requesting a combined report.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [first, second]}))
                .to_request(),
        )
        .await;

    // Then no apparently complete subset is returned.
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "ReportEvidenceUnavailable");
    assert!(body.get("packages").is_none());
    Ok(())
}

/// Unreadable source data is an explicit error, never evidence of an absent supplier.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_source_corrupt(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};
    use hex::encode as encode_hex;
    use sea_orm::{ActiveModelTrait, Set};
    use std::io::Cursor;
    use trustify_entity::source_document;
    use trustify_module_storage::service::StorageBackend;

    // Given a source reference whose object can be read but no longer parsed.
    let id = ingest_report_source_fixture(
        ctx,
        report_source_cdx("00000000-0000-0000-0000-744600000003"),
    )
    .await?;
    let metadata = report_source_metadata(ctx, id).await?;
    let corrupt = ctx.storage.store(Cursor::new(b"{broken".to_vec())).await?;
    source_document::ActiveModel {
        id: Set(metadata.id),
        sha256: Set(encode_hex(corrupt.digests.sha256)),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;

    // When generating the report.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [id]}))
                .to_request(),
        )
        .await;

    // Then the failure is visible and contains no partial report.
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "ReportEvidenceUnavailable");
    assert!(body.get("packages").is_none());
    Ok(())
}

/// Source-size preflight prevents parsing an oversized document regardless of package count.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_source_size_limit(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};
    use sea_orm::{ActiveModelTrait, Set};
    use trustify_entity::source_document;

    // Given one reportable package in a source exceeding the 64 MiB recovery limit.
    let id = ingest_report_source_fixture(
        ctx,
        report_source_cdx("00000000-0000-0000-0000-744600000004"),
    )
    .await?;
    let metadata = report_source_metadata(ctx, id).await?;
    source_document::ActiveModel {
        id: Set(metadata.id),
        size: Set(64 * 1024 * 1024 + 1),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;

    // When generating a report below the existing package-count limit.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [id]}))
                .to_request(),
        )
        .await;

    // Then recovery fails as a server error, not the client's package-count limit.
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "ReportEvidenceLimitExceeded");
    assert!(body.get("packages").is_none());
    assert!(body.get("impact_summary").is_none());
    Ok(())
}

/// Anonymous indistinguishable components with different suppliers cannot be assigned by order.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_source_ambiguous(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};

    // Given two anonymous components whose only distinguishing input was discarded at ingestion.
    let mut doc = report_source_cdx("00000000-0000-0000-0000-744600000005");
    doc["components"][0]
        .as_object_mut()
        .unwrap()
        .remove("bom-ref");
    let mut second = doc["components"][0].clone();
    second["supplier"] = json!({"name": "Another Supplier"});
    doc["components"].as_array_mut().unwrap().push(second);
    let id = ingest_report_source_fixture(ctx, doc).await?;

    // When recovery would need to guess which supplier belongs to each stored random node ID.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [id]}))
                .to_request(),
        )
        .await;

    // Then attribution ambiguity is not silently converted into a successful report.
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "ReportEvidenceAmbiguous");
    Ok(())
}

/// Builds real provider and CPE attribution instead of inferring authority from an advisory title.
fn report_provider_vex(
    id: &str,
    namespace: &str,
    publisher: &str,
    cpe: &str,
    status: &str,
) -> Value {
    let mut doc = minimal_csaf_vex_at(
        id,
        MINIMAL_CSAF_RELEASE_DATE,
        "Report Product",
        &[(
            "crosslib",
            "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
        )],
        &[("CVE-2099-74461", status, &[0])],
    );
    doc["document"]["publisher"]["namespace"] = json!(namespace);
    doc["document"]["publisher"]["name"] = json!(publisher);
    doc["product_tree"]["branches"][0]["branches"][0]["product"]["product_identification_helper"] =
        json!({"cpe": cpe});
    doc
}

/// Explicit component provider authority selects both addressing and non-addressing verdicts.
#[test_context(TrustifyContext)]
#[rstest]
#[case::fixed("fixed", "known_affected", json!([{"advisory_id": "https://www.redhat.com/#PROVIDER-VENDOR", "vulnerabilities": ["CVE-2099-74461"]}]), 1)]
#[case::affected("known_affected", "known_not_affected", json!([]), 0)]
#[test_log::test(actix_web::test)]
async fn recommend_report_component_provider(
    ctx: &TrustifyContext,
    #[case] vendor_status: &str,
    #[case] upstream_status: &str,
    #[case] expected: Value,
    #[case] addressed: usize,
) -> anyhow::Result<()> {
    // Given conflicting real publishers for the same exact recommendation and product context.
    let cpe = "cpe:/a:example:report-product:1.0";
    ctx.ingest_json(report_provider_vex(
        "PROVIDER-VENDOR",
        "https://www.redhat.com",
        "Red Hat",
        cpe,
        vendor_status,
    ))
    .await?;
    let mut upstream = report_provider_vex(
        "PROVIDER-UPSTREAM",
        "https://upstream.example.org",
        "Upstream",
        cpe,
        upstream_status,
    );
    upstream["document"]["tracking"]["current_release_date"] = json!("2024-03-15T00:00:00+00:00");
    ctx.ingest_json(upstream).await?;
    let mut doc = report_source_cdx("00000000-0000-0000-0000-744610000001");
    doc["components"][0]["cpe"] = json!(cpe);
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;

    // When resolving the component's Red Hat supplier rather than choosing by advisory date.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;

    // Then the selected source/status controls both report membership and provenance.
    let packages = report["packages"].as_array().unwrap();
    let selected = packages
        .iter()
        .map(|p| {
            assert_eq!(p["purl"], "pkg:maven/com.example/crosslib@1.0.0");
            assert_eq!(
                p["recommended_purl"],
                "pkg:maven/com.example/crosslib@1.0.0.redhat-00001"
            );
            assert_eq!(p["found_in"], json!([id]));
            json!({"advisory_id": p["advisory_id"], "vulnerabilities": p["vulnerabilities"]})
        })
        .collect::<Vec<_>>();
    assert_eq!(json!(selected), expected);
    assert_eq!(report["impact_summary"]["addressable_packages"], addressed);
    assert_eq!(report["sboms"][0]["vulnerability_count"], addressed);
    Ok(())
}

/// Stored UnderInvestigation evidence from the component provider defeats an upstream fix.
/// CSAF UnderInvestigation ingestion is not supported on this release and is outside this task.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_authoritative_under_investigation(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set, sea_query::Expr};
    use trustify_entity::{advisory, purl_status, status};

    // Given actual stored UnderInvestigation evidence, rather than an ignored CSAF input field.
    let cpe = "cpe:/a:example:report-product:1.0";
    ctx.ingest_json(report_provider_vex(
        "INVESTIGATING-VENDOR",
        "https://www.redhat.com",
        "Red Hat",
        cpe,
        "known_affected",
    ))
    .await?;
    ctx.ingest_json(report_provider_vex(
        "INVESTIGATING-UPSTREAM",
        "https://upstream.example.org",
        "Upstream",
        cpe,
        "fixed",
    ))
    .await?;
    let vendor = advisory::Entity::find()
        .filter(advisory::Column::Identifier.eq("https://www.redhat.com/#INVESTIGATING-VENDOR"))
        .one(&ctx.db)
        .await?
        .unwrap();
    let status_id = Uuid::new_v4();
    status::Entity::insert(status::ActiveModel {
        id: Set(status_id),
        slug: Set("under_investigation".into()),
        name: Set("Under investigation".into()),
        description: Set(None),
    })
    .exec(&ctx.db)
    .await?;
    let changed = purl_status::Entity::update_many()
        .col_expr(purl_status::Column::StatusId, Expr::value(status_id))
        .filter(purl_status::Column::AdvisoryId.eq(vendor.id))
        .exec(&ctx.db)
        .await?;
    assert_eq!(changed.rows_affected, 1);
    let mut doc = report_source_cdx("00000000-0000-0000-0000-744610000005");
    doc["components"][0]["cpe"] = json!(cpe);
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;

    // When the report resolves all eligible statuses before filtering addressing outcomes.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;

    // Then the authoritative investigation is not advertised as addressed.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// Missing sources are irrelevant when no active addressing assessment can produce a report row.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_unneeded_source(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, EntityTrait, Set};
    use trustify_entity::purl_status;

    // Given a persisted vendor candidate with no assessments and an unavailable original SBOM.
    let id = ingest_report_source_fixture(
        ctx,
        report_source_cdx("00000000-0000-0000-0000-744610000006"),
    )
    .await?;
    purl_status::Entity::delete_many().exec(&ctx.db).await?;
    let metadata = report_source_metadata(ctx, id).await?;
    source_document::ActiveModel {
        id: Set(metadata.id),
        sha256: Set("00".repeat(32)),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;

    // When no positive outcome is even possible, there is no supplier evidence to resolve.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;

    // Then the known-empty report does not unnecessarily depend on blob availability.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// An explicit but unresolved supplier must prevent fallback to a matching product supplier.
#[test_context(TrustifyContext)]
#[rstest]
#[case::empty(json!({}))]
#[case::unknown(json!({"name": "Unknown Supplier"}))]
#[test_log::test(actix_web::test)]
async fn recommend_report_unresolved_supplier(
    ctx: &TrustifyContext,
    #[case] supplier: Value,
) -> anyhow::Result<()> {
    // Given a Red Hat product whose component explicitly has no resolvable provider.
    let cpe = "cpe:/a:example:report-product:1.0";
    ctx.ingest_json(report_provider_vex(
        "UNRESOLVED-FIX",
        "https://www.redhat.com",
        "Red Hat",
        cpe,
        "fixed",
    ))
    .await?;
    ctx.ingest_json(report_provider_vex(
        "UNRESOLVED-AFFECTED",
        "https://upstream.example.org",
        "Upstream",
        cpe,
        "known_affected",
    ))
    .await?;
    let mut doc = report_source_cdx("00000000-0000-0000-0000-744610000002");
    doc["metadata"]["supplier"] = json!({"name": "Red Hat"});
    doc["components"][0]["supplier"] = supplier;
    doc["components"][0]["cpe"] = json!(cpe);
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;

    // When equal-authority conflicting statuses must fall through to status priority.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;

    // Then affected wins; the unrelated product supplier cannot turn this into a vendor fix.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// Swapped local/root contexts for one PURL must produce different per-SBOM verdicts.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_weighted_component_contexts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given equal-provider assessments distinguished by product version and local/root specificity.
    let fixed = "cpe:/a:example:report-product:1.0";
    let affected = "cpe:/a:example:report-product:2.0";
    ctx.ingest_json(report_provider_vex(
        "WEIGHTED-FIX",
        "https://www.redhat.com",
        "Red Hat",
        fixed,
        "fixed",
    ))
    .await?;
    ctx.ingest_json(report_provider_vex(
        "WEIGHTED-AFFECTED",
        "https://www.redhat.com",
        "Red Hat",
        affected,
        "known_affected",
    ))
    .await?;
    let mut ids = Vec::new();
    for (serial, local, root) in [
        ("00000000-0000-0000-0000-744610000003", fixed, affected),
        ("00000000-0000-0000-0000-744610000004", affected, fixed),
    ] {
        let mut doc = report_source_cdx(serial);
        doc["components"][0]["cpe"] = json!(local);
        doc["metadata"]["component"]["cpe"] = json!(root);
        ids.push(Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?);
    }

    // When resolving before collapsing the PURL across SBOMs.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &ids).await;

    // Then only the local-fixed context contributes a row and counts.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": "pkg:maven/com.example/crosslib@1.0.0",
            "recommended_purl": "pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
            "advisory_id": "https://www.redhat.com/#WEIGHTED-FIX",
            "vulnerabilities": ["CVE-2099-74461"], "found_in": [ids[0]]
        }])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    assert_eq!(report["sboms"][1]["vulnerability_count"], 0);
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 1, "addressable_packages": 1})
    );
    Ok(())
}

/// A stated fix outranks the release-generated affected-before range of a later fix.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_stated_fix_beats_generated_affected(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given one Red Hat document fixing the same CVE in two upstream version lines.
    let mut advisory = minimal_csaf_vex(
        "ORIGIN-FIXES",
        "Origin Product",
        &[
            ("lib-v1", "pkg:maven/com.example/lib@1.0.0.redhat-00001"),
            ("lib-v2", "pkg:maven/com.example/lib@2.0.0.redhat-00001"),
        ],
        &[("CVE-2099-74501", "fixed", &[0, 1])],
    );
    advisory["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    advisory["document"]["publisher"]["name"] = json!("Red Hat");
    ctx.ingest_json(advisory).await?;
    let id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "origin-report",
            "00000000-0000-0000-0000-745010000001",
            &[("lib", "1.0.0", "pkg:maven/com.example/lib@1.0.0")],
        ))
        .await?
        .id,
    )?;
    // When the older fixed version also matches the generated affected-before-v2 row.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;
    // Then inferred evidence cannot erase the stated fix or its exact provenance.
    assert_eq!(
        report["packages"],
        json!([{
            "purl": "pkg:maven/com.example/lib@1.0.0", "recommended_purl": "pkg:maven/com.example/lib@1.0.0.redhat-00001",
            "advisory_id": "https://www.redhat.com/#ORIGIN-FIXES", "vulnerabilities": ["CVE-2099-74501"], "found_in": [id]
        }])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    Ok(())
}

/// Provider identifiers on a component remain available even when they have no recommendation candidate.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_retains_nonwinning_identifiers(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    use trustify_entity::{qualified_purl, sbom_node_purl_ref};
    // Given Maven assessments and an additional RPM identity identifying the component's provider.
    let cpe = "cpe:/a:example:report-product:1.0";
    ctx.ingest_json(report_provider_vex(
        "IDENTITY-VENDOR",
        "https://www.redhat.com",
        "Red Hat",
        cpe,
        "fixed",
    ))
    .await?;
    ctx.ingest_json(report_provider_vex(
        "IDENTITY-UPSTREAM",
        "https://upstream.example.org",
        "Upstream",
        cpe,
        "known_affected",
    ))
    .await?;
    let mut doc = report_source_cdx("00000000-0000-0000-0000-745020000001");
    doc["specVersion"] = json!("1.6");
    doc["components"][0]["supplier"] = Value::Null;
    doc["components"][0]["cpe"] = json!(cpe);
    doc["components"][0]["evidence"] = json!({"identity":[{"field":"purl","confidence":1.0,"concludedValue":"pkg:rpm/redhat/crosslib@1.0.0"}]});
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;
    let input = sbom_node_purl_ref::Entity::find()
        .filter(sbom_node_purl_ref::Column::SbomId.eq(id))
        .find_also_related(qualified_purl::Entity)
        .all(&ctx.db)
        .await?;
    assert_eq!(
        input
            .iter()
            .map(|(_, purl)| purl.as_ref().unwrap().purl.ty.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["maven", "rpm"])
    );
    // When only the Maven identifier can produce a vendor candidate.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;
    // Then candidate filtering must not remove the RPM provider hint from that same component.
    assert_eq!(
        report["packages"],
        json!([{
            "purl":"pkg:maven/com.example/crosslib@1.0.0", "recommended_purl":"pkg:maven/com.example/crosslib@1.0.0.redhat-00001",
            "advisory_id":"https://www.redhat.com/#IDENTITY-VENDOR", "vulnerabilities":["CVE-2099-74461"], "found_in":[id]
        }])
    );
    Ok(())
}

/// RPM qualifiers supply product context even when the SBOM contains no explicit CPEs.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_rpm_qualifier_context(ctx: &TrustifyContext) -> anyhow::Result<()> {
    // Given equal-provider assessments of the same RPM build in different RHEL products.
    for (id, cpe, status) in [
        ("RPM-RHEL8", "cpe:/o:redhat:enterprise_linux:8", "fixed"),
        (
            "RPM-RHEL9",
            "cpe:/o:redhat:enterprise_linux:9",
            "known_affected",
        ),
    ] {
        let mut advisory =
            report_provider_vex(id, "https://www.redhat.com", "Red Hat", cpe, status);
        advisory["product_tree"]["branches"][0]["branches"][1]["branches"][0]["product"]["product_identification_helper"]
            ["purl"] = json!("pkg:rpm/redhat/crosslib@1.0.0.redhat-00001");
        ctx.ingest_json(advisory).await?;
    }
    let id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "rpm-report",
            "00000000-0000-0000-0000-745030000001",
            &[(
                "crosslib",
                "1.0.0",
                "pkg:rpm/redhat/crosslib@1.0.0?distro=rhel-8",
            )],
        ))
        .await?
        .id,
    )?;
    // When the qualifier must confirm RHEL8 and reject the comparable RHEL9 context.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;
    // Then the selected fix retains its product-specific membership and provenance.
    assert_eq!(
        report["packages"],
        json!([{
            "purl":"pkg:rpm/redhat/crosslib@1.0.0", "recommended_purl":"pkg:rpm/redhat/crosslib@1.0.0.redhat-00001",
            "advisory_id":"https://www.redhat.com/#RPM-RHEL8", "vulnerabilities":["CVE-2099-74461"], "found_in":[id]
        }])
    );
    Ok(())
}

/// An explicit affected range stays stated even when a fix generates the identical legacy row UUID.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_stated_origin_wins_collision(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given a stated v1 fix and a different advisory explicitly affecting versions below v2.
    let cpe = "cpe:/a:example:report-product:1.0";
    ctx.ingest_json(report_provider_vex(
        "COLLISION-FIX",
        "https://www.redhat.com",
        "Red Hat",
        cpe,
        "fixed",
    ))
    .await?;
    let mut affected = report_provider_vex(
        "COLLISION-AFFECTED",
        "https://www.redhat.com",
        "Red Hat",
        cpe,
        "known_affected",
    );
    let mut later = affected["product_tree"]["branches"][0]["branches"][1]["branches"][0].clone();
    later["name"] = json!("crosslib-fixed2");
    later["product"]["name"] = json!("crosslib-fixed2");
    later["product"]["product_id"] = json!("crosslib-fixed2");
    later["product"]["product_identification_helper"]["purl"] =
        json!("pkg:maven/com.example/crosslib@2.0.0.redhat-00001");
    let branch = &mut affected["product_tree"]["branches"][0]["branches"][1]["branches"][0];
    branch["category"] = json!("product_version_range");
    branch["name"] = json!("vers:maven/<2.0.0.redhat-00001");
    branch["product"]["product_identification_helper"]["purl"] =
        json!("pkg:maven/com.example/crosslib");
    affected["product_tree"]["branches"][0]["branches"][1]["branches"]
        .as_array_mut()
        .unwrap()
        .push(later);
    affected["product_tree"]["relationships"].as_array_mut().unwrap().push(json!({
        "category":"default_component_of","full_product_name":{"name":"later fix","product_id":"Report Product:crosslib-fixed2"},
        "product_reference":"crosslib-fixed2","relates_to_product_reference":"Report Product"
    }));
    affected["vulnerabilities"][0]["product_status"]["fixed"] =
        json!(["Report Product:crosslib-fixed2"]);
    ctx.ingest_json(affected).await?;
    let mut doc = report_source_cdx("00000000-0000-0000-0000-745010000002");
    doc["components"][0]["cpe"] = json!(cpe);
    let id = Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?;
    // When the explicit VERS range and generated affected-before range have the same stored UUID.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;
    // Then direct evidence is not demoted by a range-shape heuristic or a duplicate generated origin.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// A missing advisory source is irrelevant to a CVE with no possible addressing assessment.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_unneeded_origin_source(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
    use trustify_entity::advisory;
    // Given an addressable CVE and another CVE whose only matched row is generated affected evidence.
    ctx.ingest_json(minimal_csaf_vex(
        "UNNEEDED-ORIGIN-POSITIVE",
        "Origin Product",
        &[("lib", "pkg:maven/com.example/lib@1.0.0.redhat-00001")],
        &[("CVE-2099-74504", "known_not_affected", &[0])],
    ))
    .await?;
    let mut negative = minimal_csaf_vex(
        "UNNEEDED-ORIGIN-NEGATIVE",
        "Origin Product",
        &[("lib", "pkg:maven/com.example/lib@2.0.0.redhat-00001")],
        &[("CVE-2099-74505", "fixed", &[0])],
    );
    negative["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    ctx.ingest_json(negative).await?;
    let negative = advisory::Entity::find()
        .filter(advisory::Column::Identifier.eq("https://www.redhat.com/#UNNEEDED-ORIGIN-NEGATIVE"))
        .one(&ctx.db)
        .await?
        .unwrap();
    source_document::ActiveModel {
        id: Set(negative.source_document_id),
        sha256: Set("00".repeat(32)),
        ..Default::default()
    }
    .update(&ctx.db)
    .await?;
    let id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "unneeded-origin",
            "00000000-0000-0000-0000-745040000001",
            &[("lib", "1.0.0", "pkg:maven/com.example/lib@1.0.0")],
        ))
        .await?
        .id,
    )?;
    // When only the first CVE can contribute to report rows, regardless of the second one's origin.
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[id]).await;
    // Then required-evidence failure policy does not introduce an unnecessary source dependency.
    assert_eq!(
        report["packages"],
        json!([{
            "purl":"pkg:maven/com.example/lib@1.0.0","recommended_purl":"pkg:maven/com.example/lib@1.0.0.redhat-00001",
            "advisory_id":"https://test.example.com/#UNNEEDED-ORIGIN-POSITIVE","vulnerabilities":["CVE-2099-74504"],"found_in":[id]
        }])
    );
    Ok(())
}

/// A superseded fixed revision must not address a CVE once the current revision says affected.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_report_ignores_deprecated_fixed_revision(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    for (date, status) in [
        ("2024-01-15T00:00:00+00:00", "fixed"),
        ("2024-02-15T00:00:00+00:00", "known_affected"),
    ] {
        ctx.ingest_json(minimal_csaf_vex_at(
            "REPORT-REVISION",
            date,
            "Report Revision Product",
            &[("revlib", "pkg:maven/com.example/revlib@1.0.0.redhat-00001")],
            &[("CVE-2099-50002", status, &[0])],
        ))
        .await?;
    }
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "report-revision",
            "00000000-0000-0000-0000-300000000002",
            &[("revlib", "1.0.0", "pkg:maven/com.example/revlib@1.0.0")],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &[sbom_id]).await;
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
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

/// Verifies that importing a Red Hat Lightwell OSV advisory does not change another vendor's
/// recommendation assessment for the same upstream CVE and package (non-Lightwell builds).
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn lightwell_preserves_redhat_recommendations(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given a Red Hat `fixed` assessment for the winner, an SBOM with the upstream build,
    // and the recommendations before any Lightwell import
    let input = "pkg:maven/io.netty/netty-codec-dns@4.1.132.Final";
    let winner = "pkg:maven/io.netty/netty-codec-dns@4.1.132.Final-redhat-00001";
    let cve = "CVE-2026-42579";
    ctx.ingest_json(minimal_csaf_vex(
        "REVIEW-LIGHTWELL-RECOMMEND-001",
        "Red Hat Review Product",
        &[("netty-codec-dns-redhat", winner)],
        &[(cve, "fixed", &[0])],
    ))
    .await?;
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "review-lightwell-upstream",
            "00000000-0000-0000-0000-000000284600",
            &[("netty-codec-dns", "4.1.132.Final", input)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)[.-]redhat-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;
    let before = recommend(&app, &[input]).await;
    let before_report = recommend_report_req(&app, &[sbom_id]).await;
    // Look the CVE up by ID: the order of `vulnerabilities` is not part of the contract.
    let cve_status = |response: &Value| {
        response["recommendations"][input][0]["vulnerabilities"]
            .as_array()
            .and_then(|vulns| vulns.iter().find(|vuln| vuln["id"] == cve))
            .map(|vuln| vuln["status"].clone())
    };
    assert_eq!(before["recommendations"][input][0]["package"], winner);
    assert_eq!(cve_status(&before), Some(Value::from("Fixed")));
    assert_eq!(before_report["packages"].as_array().unwrap().len(), 1);

    // When the unmodified Lightwell advisory for the same CVE and package is imported
    ctx.ingest_document("osv/RHLW-2026-02416b185203289c.json")
        .await?;
    let after = recommend(&app, &[input]).await;
    let after_report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the Red Hat recommendation and the report are unchanged
    assert_eq!(after["recommendations"][input][0]["package"], winner);
    assert_eq!(
        cve_status(&after),
        Some(Value::from("Fixed")),
        "Lightwell must not override another vendor's fixed assessment",
    );
    assert_eq!(after_report["packages"], before_report["packages"]);
    // Known gap, same as on main (#2833): the Lightwell range is stored on the base PURL, so
    // an additional `RHLW-…` finding is still listed for the non-Lightwell winner. Fixing this
    // needs vendor/repository-aware matching, tracked upstream in TC-7423.
    Ok(())
}

/// Builds independent Lightwell fixing evidence using the release's native OSV ingestion.
fn report_lightwell_fix(id: &str, cves: &[&str], introduced: &str, fixed: &str) -> Value {
    json!({
        "schema_version": "1.7.0", "id": id,
        "modified": "2026-01-01T00:00:00Z", "upstream": cves,
        "affected": [{
            "package": {"ecosystem": "Red Hat Lightwell:Maven",
                "name": "com.fasterxml.jackson.core:jackson-core",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": introduced}, {"fixed": fixed}
            ]}]
        }]
    })
}

/// Ingests an upstream (non-Lightwell) OSV assessment per CVE: exactly the installed `versions`
/// of `jackson-core` are affected. Lightwell is remediation-only, so a Lightwell report row needs
/// such an assessment of the installed version (TC-7959).
async fn report_upstream_affected(
    ctx: &TrustifyContext,
    cves: &[&str],
    versions: &[&str],
) -> anyhow::Result<()> {
    for cve in cves {
        ctx.ingest_json(json!({
            "schema_version": "1.7.0", "id": format!("GHSA-upstream-{cve}"),
            "modified": "2026-01-01T00:00:00Z", "aliases": [cve],
            "affected": [{
                "package": {"ecosystem": "Maven",
                    "name": "com.fasterxml.jackson.core:jackson-core",
                    "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core"},
                "versions": versions
            }]
        }))
        .await?;
    }
    Ok(())
}

/// Defines an OSV report interval and its expected applicability to the installed version.
struct NativeFixingIntervalCase {
    introduced: &'static str,
    limit: bool,
    explicit_versions: bool,
    applicable: bool,
}

const NATIVE_INTERVAL: NativeFixingIntervalCase = NativeFixingIntervalCase {
    introduced: "2.17.3",
    limit: false,
    explicit_versions: false,
    applicable: true,
};
const EXPLICIT_INTERVAL: NativeFixingIntervalCase = NativeFixingIntervalCase {
    explicit_versions: true,
    ..NATIVE_INTERVAL
};

/// Fixing-source recovery preserves the interval semantics used by native OSV ingestion.
#[test_context(TrustifyContext)]
#[rstest]
#[case::known(NATIVE_INTERVAL)]
#[case::known_limit(NativeFixingIntervalCase { limit: true, ..NATIVE_INTERVAL })]
#[case::literal_empty_bound(NativeFixingIntervalCase { introduced: "", ..NATIVE_INTERVAL })]
#[case::explicit_versions(EXPLICIT_INTERVAL)]
#[case::explicit_versions_limit(NativeFixingIntervalCase { limit: true, ..EXPLICIT_INTERVAL })]
#[case::explicit_zero(NativeFixingIntervalCase { introduced: "0", ..EXPLICIT_INTERVAL })]
#[case::explicit_zero_limit(NativeFixingIntervalCase { introduced: "0", limit: true, ..EXPLICIT_INTERVAL })]
#[case::missing_nonzero(NativeFixingIntervalCase { introduced: "2.17.2", applicable: false, ..EXPLICIT_INTERVAL })]
#[test_log::test(actix_web::test)]
async fn recommend_report_preserves_native_fixing_intervals(
    ctx: &TrustifyContext,
    #[case] case: NativeFixingIntervalCase,
) -> anyhow::Result<()> {
    // Given native intervals with ignored limits, literal empty bounds, and explicit versions.
    let NativeFixingIntervalCase {
        introduced,
        limit,
        explicit_versions,
        applicable,
    } = case;
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    let fixed = "2.17.3.rhlw-00006";
    let mut doc = report_lightwell_fix(
        "RHLW-native-interval",
        &["CVE-2099-80677"],
        introduced,
        fixed,
    );
    if limit {
        doc["affected"][0]["ranges"][0]["events"] = json!([
            {"introduced": introduced}, {"limit": "2.17.3.rhlw-00005"}, {"fixed": fixed}
        ]);
    }
    if explicit_versions {
        doc["affected"][0]["package"]["ecosystem"] = json!("Red Hat Lightwell:Debian:12");
        doc["affected"][0]["versions"] = json!(["2.17.3"]);
    }
    ctx.ingest_json(doc).await?;
    // And an upstream assessment of the installed version
    report_upstream_affected(ctx, &["CVE-2099-80677"], &["2.17.3"]).await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;

    // When the report proves the selected exact fixed row's originating affected interval.
    let report = recommend_report_req(&app, &[id]).await;

    // Then only applicable evidence contributes its exact target, provenance, membership and counts.
    let expected_packages = if applicable {
        json!([{"purl": input, "recommended_purl": format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{fixed}"), "advisory_id": "RHLW-native-interval", "vulnerabilities": ["CVE-2099-80677"], "found_in": [id]}])
    } else {
        json!([])
    };
    let count = usize::from(applicable);
    assert_eq!(report["packages"], expected_packages);
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": count, "addressable_packages": count})
    );
    assert_eq!(report["sboms"][0]["addressable_packages"], count);
    assert_eq!(report["sboms"][0]["vulnerability_count"], count);
    Ok(())
}

/// Each applicable build retains its own CVEs and membership without inflating distinct totals.
#[test_context(TrustifyContext)]
#[rstest]
#[case::advisory_only(false, false, false)]
#[case::advisory_only_reversed(false, true, false)]
#[case::persisted(true, false, false)]
#[case::persisted_reversed(true, true, false)]
#[case::shared_cve(false, false, true)]
#[test_log::test(actix_web::test)]
async fn recommend_report_retains_separate_fixing_builds(
    ctx: &TrustifyContext,
    #[case] persisted: bool,
    #[case] reverse: bool,
    #[case] repeated_cve: bool,
) -> anyhow::Result<()> {
    // Given independent advisories, two upstream SBOMs, and overlapping vendor patterns.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    let cves = [
        "CVE-2099-80651",
        if repeated_cve {
            "CVE-2099-80651"
        } else {
            "CVE-2099-80652"
        },
    ];
    let mut builds = vec![
        ("RHLW-8065-00005", "2.17.3.rhlw-00005", cves[0]),
        ("RHLW-8065-00006", "2.17.3.rhlw-00006", cves[1]),
    ];
    if reverse {
        builds.reverse();
    }
    for (id, version, cve) in &builds {
        ctx.ingest_json(report_lightwell_fix(id, &[*cve], "2.17.3", version))
            .await?;
        if persisted {
            let purl = format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{version}");
            ctx.ingest_json(minimal_cdx(
                id,
                &Uuid::new_v4().to_string(),
                &[("jackson-core", version, &purl)],
            ))
            .await?;
        }
    }
    // And an upstream assessment of the installed version
    report_upstream_affected(ctx, &cves, &["2.17.3"]).await?;
    let mut ids = Vec::new();
    for name in ["first", "second"] {
        ids.push(Uuid::parse_str(
            &ctx.ingest_json(minimal_cdx(
                name,
                &Uuid::new_v4().to_string(),
                &[("jackson-core", "2.17.3", input)],
            ))
            .await?
            .id,
        )?);
    }
    ids.sort();
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![
                Regex::new(r"^(.+)[.-]rhlw-[0-9]+$")?,
                Regex::new(r"^(.+)\.rhlw-\d+$")?,
            ],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When reporting all applicable fixing targets.
    let report = recommend_report_req(&app, &ids).await;

    // Then exact target/advisory/CVE relationships and equivalent-context membership survive.
    assert_eq!(
        report["packages"],
        json!([
            {"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005",
             "advisory_id": "RHLW-8065-00005", "vulnerabilities": [cves[0]], "found_in": ids},
            {"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006",
             "advisory_id": "RHLW-8065-00006", "vulnerabilities": [cves[1]], "found_in": ids}
        ])
    );
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 2, "addressable_packages": 1})
    );
    for sbom in report["sboms"].as_array().unwrap() {
        assert_eq!(sbom["addressable_packages"], 1);
        assert_eq!(
            sbom["vulnerability_count"],
            if repeated_cve { 1 } else { 2 }
        );
    }
    Ok(())
}

/// Creates an original component with controlled supplier and weighted product inputs.
async fn report_jackson_sbom(
    ctx: &TrustifyContext,
    input: &str,
    supplier: Option<&str>,
    local: Option<&str>,
    root: Option<&str>,
) -> anyhow::Result<Uuid> {
    let purl = Purl::from_str(input)?;
    let mut doc = minimal_cdx(
        "report-jackson",
        &Uuid::new_v4().to_string(),
        &[(
            "jackson-core",
            purl.version.as_deref().unwrap_or_default(),
            input,
        )],
    );
    doc["components"][0]["bom-ref"] = json!("jackson-core");
    doc["metadata"]["component"]["bom-ref"] = json!("root");
    if let Some(supplier) = supplier {
        doc["components"][0]["supplier"] = json!({"name": supplier});
    }
    if let Some(cpe) = local {
        doc["components"][0]["cpe"] = json!(cpe);
    }
    if let Some(cpe) = root {
        doc["metadata"]["component"]["cpe"] = json!(cpe);
    }
    Ok(Uuid::parse_str(&ctx.ingest_json(doc).await?.id)?)
}

/// The native Lightwell pattern with explicit independent limits for deterministic tests.
fn report_lightwell_config(input_limit: u64, candidate_limit: u64) -> anyhow::Result<Config> {
    Ok(Config {
        recommend_patterns: vec![Regex::new(r"^(.+)\.rhlw-[0-9]+$")?],
        recommend_report_package_limit: input_limit,
        recommend_report_candidate_limit: candidate_limit,
        ..Default::default()
    })
}

/// Captures the actual preparation entry point, independently of prerequisite supplier recovery.
#[derive(Clone, Default)]
struct ReportPreparationSpans(Arc<Mutex<Vec<&'static str>>>);

impl<S: Subscriber> Layer<S> for ReportPreparationSpans {
    fn on_new_span(&self, attrs: &span::Attributes<'_>, _: &span::Id, _: Context<'_, S>) {
        if attrs
            .metadata()
            .target()
            .starts_with("trustify_module_fundamental::purl::service::report")
        {
            self.0.lock().unwrap().push(attrs.metadata().name());
        }
    }
}

/// Reports must not borrow installed-source relevance from another CVE, target or advisory.
#[test_context(TrustifyContext)]
#[rstest]
#[case::same_target("2.17.3.rhlw-00099", "CVE-2099-80662")]
#[case::same_cve("2.17.3.rhlw-00010", "CVE-2099-80661")]
#[test_log::test(actix_web::test)]
async fn recommend_report_does_not_borrow_fixing_source_relevance(
    ctx: &TrustifyContext,
    #[case] relevant_fixed: &str,
    #[case] unrelated_cve: &str,
) -> anyhow::Result<()> {
    // Given one applicable source and a separate source whose affected interval excludes the input.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00001";
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    ctx.ingest_json(report_lightwell_fix(
        "RHLW-relevant",
        &["CVE-2099-80661"],
        "2.17.3",
        relevant_fixed,
    ))
    .await?;
    ctx.ingest_json(report_lightwell_fix(
        "RHLW-unrelated",
        &[unrelated_cve],
        "2.17.3.rhlw-00050",
        "2.17.3.rhlw-00099",
    ))
    .await?;
    // And upstream assessments of the installed version for both CVEs, so only the interval
    // decides which source applies
    report_upstream_affected(
        ctx,
        &["CVE-2099-80661", unrelated_cve],
        &["2.17.3.rhlw-00001"],
    )
    .await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 2)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When resolving the exact target's evidence.
    let report = recommend_report_req(&app, &[id]).await;
    // Then only the independently applicable source earns a row or count.
    assert_eq!(
        report["packages"],
        json!([{"purl": input, "recommended_purl": format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{relevant_fixed}"), "advisory_id": "RHLW-relevant", "vulnerabilities": ["CVE-2099-80661"], "found_in": [id]}])
    );
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 1, "addressable_packages": 1})
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    Ok(())
}

/// Equivalent fixed rows retain any applicable originating interval, but never a superseded one.
#[test_context(TrustifyContext)]
#[rstest]
#[case::relevant_first(false)]
#[case::unrelated_first(true)]
#[test_log::test(actix_web::test)]
async fn recommend_report_retains_equivalent_fixing_sources(
    ctx: &TrustifyContext,
    #[case] reverse: bool,
) -> anyhow::Result<()> {
    // Given two ranges collapsed by legacy ingestion into the same exact fixed status row.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00001";
    let fixed = "2.17.3.rhlw-00099";
    let mut doc = report_lightwell_fix("RHLW-equivalent", &["CVE-2099-80663"], "2.17.3", fixed);
    let unrelated = json!({"type": "ECOSYSTEM", "events": [{"introduced": "2.17.3.rhlw-00050"}, {"fixed": fixed}]});
    let mut ranges = vec![doc["affected"][0]["ranges"][0].clone(), unrelated.clone()];
    if reverse {
        ranges.reverse();
    }
    doc["affected"][0]["ranges"] = json!(ranges);
    ctx.ingest_json(doc.clone()).await?;
    // And an upstream assessment of the installed version
    report_upstream_affected(ctx, &["CVE-2099-80663"], &["2.17.3.rhlw-00001"]).await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When either equivalent source can establish installed applicability.
    let report = recommend_report_req(&app, &[id]).await;
    // Then one exact row survives, independent of source-range order.
    assert_eq!(
        report["packages"],
        json!([{"purl": input, "recommended_purl": format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{fixed}"), "advisory_id": "RHLW-equivalent", "vulnerabilities": ["CVE-2099-80663"], "found_in": [id]}])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    // When a new revision removes the only applicable range.
    doc["modified"] = json!("2026-02-01T00:00:00Z");
    doc["affected"][0]["ranges"] = json!([unrelated]);
    ctx.ingest_json(doc).await?;
    // Then neither the old revision nor its identical fixing target can lend relevance.
    let corrected = recommend_report_req(&app, &[id]).await;
    assert_eq!(corrected["packages"], json!([]));
    assert_eq!(
        corrected["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(corrected["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// Removing an inapplicable authoritative winner cannot promote a relevant losing provider.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recommend_report_preserves_winning_statement_provider(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given two native OSV statements keyed on the same CVE, with different advisory providers.
    for (id, introduced, issuer) in [
        ("GHSA-relevant-loser", "2.17.3", "SUSE"),
        ("GHSA-irrelevant-winner", "2.17.3.rhlw-00050", "Red Hat"),
    ] {
        let mut doc = report_lightwell_fix(id, &[], introduced, "2.17.3.rhlw-00099");
        doc["aliases"] = json!(["CVE-2099-80664"]);
        ctx.ingestor
            .ingest(
                &serde_json::to_vec(&doc)?,
                Format::OSV,
                ("source", "provider-regression"),
                Some(issuer.into()),
                Cache::Skip,
                &ctx.db,
            )
            .await?;
    }
    let id = report_jackson_sbom(
        ctx,
        "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00001",
        Some("Red Hat"),
        None,
        None,
    )
    .await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When native provider precedence selects the irrelevant Red Hat statement first.
    let report = recommend_report_req(&app, &[id]).await;
    // Then the relevant SUSE loser must not impersonate that exact winning evidence.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// A separately authoritative direct assessment remains eligible without borrowing OSV applicability.
#[test_context(TrustifyContext)]
#[rstest]
#[case::direct_fix("fixed", true)]
#[case::authoritative_affected("known_affected", false)]
#[test_log::test(actix_web::test)]
async fn recommend_report_independent_authoritative_target(
    ctx: &TrustifyContext,
    #[case] status: &str,
    #[case] addressed: bool,
) -> anyhow::Result<()> {
    // Given an inapplicable OSV fix and an independent authoritative CSAF target statement.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00001";
    let target = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00099";
    let mut osv = report_lightwell_fix(
        "GHSA-not-applicable",
        &[],
        "2.17.3.rhlw-00050",
        "2.17.3.rhlw-00099",
    );
    osv["aliases"] = json!(["CVE-2099-80665"]);
    ctx.ingest_json(osv).await?;
    let mut csaf = minimal_csaf_vex(
        "DIRECT-TARGET",
        "Direct target product",
        &[("jackson-core", target)],
        &[("CVE-2099-80665", status, &[0])],
    );
    csaf["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    csaf["document"]["publisher"]["name"] = json!("Red Hat");
    ctx.ingest_json(csaf).await?;
    let id = report_jackson_sbom(ctx, input, Some("Red Hat"), None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When resolving before applicability and addressing filters.
    let report = recommend_report_req(&app, &[id]).await;
    // Then only a positive direct winner receives credit.
    let expected = if addressed {
        json!([{"purl": input, "recommended_purl": target, "advisory_id": "https://www.redhat.com/#DIRECT-TARGET", "vulnerabilities": ["CVE-2099-80665"], "found_in": [id]}])
    } else {
        json!([])
    };
    assert_eq!(report["packages"], expected);
    assert_eq!(
        report["sboms"][0]["vulnerability_count"],
        usize::from(addressed)
    );
    Ok(())
}

/// Report upgrades ignore padding and optional leading v and compare unbounded-width numbers safely.
#[test_context(TrustifyContext)]
#[rstest]
#[case::newer("2.17.3.rhlw-00005", "2.17.3.rhlw-00006", false, true)]
#[case::equal("2.17.3.rhlw-00006", "2.17.3.rhlw-00006", false, false)]
#[case::older("2.17.3.rhlw-00006", "2.17.3.rhlw-00005", false, false)]
#[case::numeric("2.17.3.rhlw-0009", "2.17.3.rhlw-00010", false, true)]
#[case::padding("2.17.3.rhlw-9", "2.17.3.rhlw-00009", false, false)]
#[case::leading_v_inside("v2.17.3.rhlw-9", "2.17.3.rhlw-10", false, true)]
#[case::leading_v_outside("v2.17.3.rhlw-9", "2.17.3.rhlw-10", true, true)]
#[case::candidate_v("2.17.3.rhlw-9", "v2.17.3.rhlw-9", true, false)]
#[case::huge(
    "2.17.3.rhlw-99999999999999999999999999999999999999999999999999",
    "2.17.3.rhlw-100000000000000000000000000000000000000000000000000",
    false,
    true
)]
#[test_log::test(actix_web::test)]
async fn recommend_report_orders_vendor_build_suffixes_numerically(
    ctx: &TrustifyContext,
    #[case] installed: &str,
    #[case] candidate: &str,
    #[case] outside_capture: bool,
    #[case] upgrade: bool,
) -> anyhow::Result<()> {
    // Given one directly assessed target and a controlled installed vendor build.
    let input = format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{installed}");
    let target = format!("pkg:maven/com.fasterxml.jackson.core/jackson-core@{candidate}");
    ctx.ingest_json(minimal_csaf_vex(
        "NUMERIC-TARGET",
        "Numeric target product",
        &[("jackson-core", &target)],
        &[("CVE-2099-80666", "fixed", &[0])],
    ))
    .await?;
    let id = report_jackson_sbom(ctx, &input, None, None, None).await?;
    let mut config = report_lightwell_config(1, u64::from(upgrade))?;
    if outside_capture {
        config.recommend_patterns = vec![Regex::new(r"^v?(.+)\.rhlw-[0-9]+$")?];
    }
    let app = caller_with(ctx, config, PaginationCache::for_test()).await?;
    // When a zero budget admits only cases excluded before budgeting, recovery and resolution.
    let report = recommend_report_req(&app, &[id]).await;
    // Then equality and older targets earn no rows or counts, regardless of textual formatting.
    let expected = if upgrade {
        json!([{"purl": input, "recommended_purl": target, "advisory_id": "https://test.example.com/#NUMERIC-TARGET", "vulnerabilities": ["CVE-2099-80666"], "found_in": [id]}])
    } else {
        json!([])
    };
    assert_eq!(report["packages"], expected);
    assert_eq!(
        report["impact_summary"]["addressable_packages"],
        usize::from(upgrade)
    );
    Ok(())
}

/// Ordinary endpoints still choose the highest matching build, not the first pattern or persisted preference.
#[test_context(TrustifyContext)]
#[rstest]
#[case::ascending(false)]
#[case::descending(true)]
#[test_log::test(actix_web::test)]
async fn get_recommendations_selects_best_of_separate_fixing_builds(
    ctx: &TrustifyContext,
    #[case] reverse: bool,
) -> anyhow::Result<()> {
    // Given competing builds, an older persisted preference and a newer unrelated upstream base.
    let mut builds = vec![
        ("RHLW-select-5", "2.17.3.rhlw-00005"),
        ("RHLW-select-6", "2.17.3.rhlw-00006"),
        ("RHLW-other-base", "2.17.4.rhlw-00099"),
    ];
    if reverse {
        builds.reverse();
    }
    for (id, fixed) in builds {
        ctx.ingest_json(report_lightwell_fix(
            id,
            &["CVE-2099-80667"],
            "2.17.3",
            fixed,
        ))
        .await?;
    }
    report_jackson_sbom(
        ctx,
        "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005",
        None,
        None,
        None,
    )
    .await?;
    let mut config = report_lightwell_config(1, 0)?;
    config
        .recommend_patterns
        .insert(0, Regex::new(r"^(.+)\.rhlw-00005$")?);
    let app = caller_with(ctx, config, PaginationCache::for_test()).await?;
    // When requesting ordinary recommendations, whose policy is intentionally not changed here.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    let response = recommend(&app, &[input]).await;
    // Then exactly one best build remains, despite the report's independent zero candidate budget.
    let entries = response["recommendations"][input].as_array().unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry["package"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006"]
    );
    let fixed = entries[0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vuln| vuln["id"] == "RHLW-select-6")
        .unwrap();
    assert_eq!(
        fixed,
        &json!({"id": "RHLW-select-6", "status": "Fixed", "remediations": [], "advisory_id": "RHLW-select-6"})
    );
    Ok(())
}

/// Exact candidate budgets pass; overflow rejects before the observed native evidence-preparation seam.
#[test_context(TrustifyContext)]
#[rstest]
#[case::zero(0)]
#[case::one(1)]
#[test_log::test(actix_web::test)]
async fn recommend_report_rejects_candidate_expansion(
    ctx: &TrustifyContext,
    #[case] limit: u64,
) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};
    // Given one input association and two fixing candidates, with independent input/work limits.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    for (id, cve, fixed) in [
        ("RHLW-budget-5", "CVE-2099-80668", "2.17.3.rhlw-00005"),
        ("RHLW-budget-6", "CVE-2099-80669", "2.17.3.rhlw-00006"),
    ] {
        ctx.ingest_json(report_lightwell_fix(id, &[cve], "2.17.3", fixed))
            .await?;
    }
    // And upstream assessments of the installed version
    report_upstream_affected(ctx, &["CVE-2099-80668", "CVE-2099-80669"], &["2.17.3"]).await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let spans = ReportPreparationSpans::default();
    let app = caller_with(
        ctx,
        report_lightwell_config(1, limit)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When even the determinable lower bound exceeds the work limit.
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [id]}))
                .to_request(),
        )
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await;
    // Then reject the whole request before prerequisite or target-driven recovery.
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "candidate_limit_exceeded");
    assert!(body.get("packages").is_none());
    assert!(!spans.0.lock().unwrap().contains(&"prepare_evidence"));
    assert!(!spans.0.lock().unwrap().contains(&"load_sources"));
    // When the same request has exactly enough budget, the instrumentation must observe real work.
    spans.0.lock().unwrap().clear();
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 2)?,
        PaginationCache::for_test(),
    )
    .await?;
    let report = recommend_report_req(&app, &[id])
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await;
    assert!(spans.0.lock().unwrap().contains(&"prepare_evidence"));
    assert!(spans.0.lock().unwrap().contains(&"load_sources"));
    assert_eq!(
        report["packages"],
        json!([
            {"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005", "advisory_id": "RHLW-budget-5", "vulnerabilities": ["CVE-2099-80668"], "found_in": [id]},
            {"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006", "advisory_id": "RHLW-budget-6", "vulnerabilities": ["CVE-2099-80669"], "found_in": [id]}
        ])
    );
    // And an input overflow remains a separate error even with ample candidate capacity.
    let app = caller_with(
        ctx,
        report_lightwell_config(0, 100)?,
        PaginationCache::for_test(),
    )
    .await?;
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": [id]}))
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "package_limit_exceeded");
    Ok(())
}

/// Equivalent contexts share work; different providers or CPE weights consume independent units.
#[test_context(TrustifyContext)]
#[rstest]
#[case::equivalent(false, false, 1)]
#[case::providers(true, false, 2)]
#[case::weighted_contexts(false, true, 2)]
#[test_log::test(actix_web::test)]
async fn recommend_report_candidate_budget_preserves_contexts(
    ctx: &TrustifyContext,
    #[case] provider: bool,
    #[case] weights: bool,
    #[case] work: u64,
) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};
    // Given one target, overlapping patterns and two equivalent or deliberately distinct contexts.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    ctx.ingest_json(report_lightwell_fix(
        "RHLW-context-budget",
        &["CVE-2099-80670"],
        "2.17.3",
        "2.17.3.rhlw-00006",
    ))
    .await?;
    // And an upstream assessment of the installed version
    report_upstream_affected(ctx, &["CVE-2099-80670"], &["2.17.3"]).await?;
    let local = "cpe:/a:example:budget-product:1.0";
    let root = "cpe:/a:example:budget-product:2.0";
    let ids = [
        report_jackson_sbom(ctx, input, Some("Red Hat"), Some(local), Some(root)).await?,
        report_jackson_sbom(
            ctx,
            input,
            Some(if provider { "SUSE" } else { "Red Hat" }),
            Some(if weights { root } else { local }),
            Some(if weights { local } else { root }),
        )
        .await?,
    ];
    let mut config = report_lightwell_config(2, work - 1)?;
    config
        .recommend_patterns
        .push(Regex::new(r"^(.+)[.-]rhlw-\d+$")?);
    let spans = ReportPreparationSpans::default();
    let app = caller_with(ctx, config.clone(), PaginationCache::for_test()).await?;
    // When the exact context expansion exceeds capacity by one.
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": ids}))
                .to_request(),
        )
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await;
    // Then prerequisite recovery may run, but no candidate-driven evidence preparation may start.
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "candidate_limit_exceeded");
    assert!(!spans.0.lock().unwrap().contains(&"prepare_evidence"));
    assert_eq!(spans.0.lock().unwrap().contains(&"load_sources"), work > 1);
    // When exactly enough context/target work is permitted.
    spans.0.lock().unwrap().clear();
    config.recommend_report_candidate_limit = work;
    let app = caller_with(ctx, config, PaginationCache::for_test()).await?;
    let report = recommend_report_req(&app, &ids)
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await;
    assert!(spans.0.lock().unwrap().contains(&"prepare_evidence"));
    let mut memberships = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(
                row["recommended_purl"],
                "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006"
            );
            assert_eq!(row["advisory_id"], "RHLW-context-budget");
            assert_eq!(row["vulnerabilities"], json!(["CVE-2099-80670"]));
            row["found_in"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    memberships.sort();
    let mut expected = if work == 1 {
        vec![ids.iter().map(Uuid::to_string).collect::<Vec<_>>()]
    } else {
        ids.iter()
            .map(|id| vec![id.to_string()])
            .collect::<Vec<_>>()
    };
    for group in &mut expected {
        group.sort();
    }
    expected.sort();
    assert_eq!(memberships, expected);
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 2, "addressable_packages": 1})
    );
    Ok(())
}

/// Matching targets consume context work even when their assessments cannot produce report rows.
#[test_context(TrustifyContext)]
#[rstest]
#[case::nonaddressing_equivalent(false, false, 1)]
#[case::nonaddressing_providers(true, false, 2)]
#[case::mixed_equivalent(false, true, 2)]
#[case::mixed_providers(true, true, 3)]
#[test_log::test(actix_web::test)]
async fn recommend_report_candidate_budget_counts_nonaddressing_inputs(
    ctx: &TrustifyContext,
    #[case] different_provider: bool,
    #[case] mixed: bool,
    #[case] work: u64,
) -> anyhow::Result<()> {
    use actix_web::{http::StatusCode, test::read_body_json};
    // Given a persisted matching target without addressing evidence and two supplier contexts.
    ctx.graph
        .ingest_qualified_package(
            &Purl::from_str("pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006")?,
            &ctx.db,
        )
        .await?;
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    let mut ids = vec![
        report_jackson_sbom(ctx, input, Some("Red Hat"), None, None).await?,
        report_jackson_sbom(
            ctx,
            input,
            Some(if different_provider {
                "SUSE"
            } else {
                "Red Hat"
            }),
            None,
            None,
        )
        .await?,
    ];
    if mixed {
        ctx.ingest_json(report_lightwell_fix(
            "RHLW-mixed-budget",
            &["CVE-2099-80678"],
            "2.18.0",
            "2.18.0.rhlw-00006",
        ))
        .await?;
        // And an upstream assessment of the installed version
        report_upstream_affected(ctx, &["CVE-2099-80678"], &["2.18.0"]).await?;
        ids.push(
            report_jackson_sbom(
                ctx,
                "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.0",
                Some("Red Hat"),
                None,
                None,
            )
            .await?,
        );
    }
    let spans = ReportPreparationSpans::default();
    let app = caller_with(
        ctx,
        report_lightwell_config(ids.len() as u64, work - 1)?,
        PaginationCache::for_test(),
    )
    .await?;

    // When admission is one context/target pair short, eligibility must not reduce the charge.
    let response = app
        .call_service(
            TestRequest::post()
                .uri("/api/v3/purl/recommend/report")
                .set_json(json!({"sbom_ids": ids}))
                .to_request(),
        )
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = read_body_json(response).await;
    assert_eq!(body["error"], "candidate_limit_exceeded");
    assert!(body.get("packages").is_none());
    assert!(!spans.0.lock().unwrap().contains(&"prepare_evidence"));

    // When the exact budget is available, equivalent contexts deduplicate without inventing rows.
    let app = caller_with(
        ctx,
        report_lightwell_config(ids.len() as u64, work)?,
        PaginationCache::for_test(),
    )
    .await?;
    spans.0.lock().unwrap().clear();
    let report = recommend_report_req(&app, &ids)
        .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
        .await;
    let expected = if mixed {
        json!([{"purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.0", "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.18.0.rhlw-00006", "advisory_id": "RHLW-mixed-budget", "vulnerabilities": ["CVE-2099-80678"], "found_in": [ids[2]]}])
    } else {
        json!([])
    };
    assert_eq!(report["packages"], expected);
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": usize::from(mixed), "addressable_packages": usize::from(mixed)})
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    assert_eq!(report["sboms"][1]["vulnerability_count"], 0);
    if !mixed {
        // A fitting upper bound avoids unnecessary source reads; a tighter equivalent-context
        // budget still requires real recovery to prove that both inputs share one work unit.
        assert_eq!(
            spans.0.lock().unwrap().contains(&"load_parsed"),
            !different_provider
        );
    }
    Ok(())
}

/// A real advisory commit between report reads must not mix database revisions in one response.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recommend_report_uses_one_snapshot_during_advisory_revision(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{DbBackend, Statement, TransactionTrait};
    // Given an applicable source and a writer holding the report before advisory eligibility reads.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00001";
    let mut doc = report_lightwell_fix(
        "RHLW-snapshot",
        &["CVE-2099-80671"],
        "2.17.3",
        "2.17.3.rhlw-00099",
    );
    ctx.ingest_json(doc.clone()).await?;
    // And an upstream assessment of the installed version
    report_upstream_affected(ctx, &["CVE-2099-80671"], &["2.17.3.rhlw-00001"]).await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    let writer = ctx.db.begin().await?;
    doc["modified"] = json!("2026-02-01T00:00:00Z");
    doc["affected"][0]["ranges"][0]["events"][0]["introduced"] = json!("2.17.3.rhlw-00050");
    ctx.ingestor
        .ingest(
            &serde_json::to_vec(&doc)?,
            Format::OSV,
            ("source", "snapshot"),
            None,
            Cache::Skip,
            &writer,
        )
        .await?;
    writer
        .execute_unprepared("LOCK TABLE purl_status IN ACCESS EXCLUSIVE MODE")
        .await?;
    let pid: i32 = writer
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT pg_backend_pid() AS pid",
            [],
        ))
        .await?
        .unwrap()
        .try_get("", "pid")?;
    // When the input count has established the snapshot, commit before the catalog/status reads.
    // On this release, remediation loading is too late: advisory eligibility is already loaded.
    let (report, ()) = timeout(Duration::from_secs(30), async { try_join!(
        async { Ok::<_, anyhow::Error>(recommend_report_req(&app, &[id]).await) },
        async {
            loop {
                let waiting: bool = ctx.db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid))) AS waiting", [pid.into()])).await?.unwrap().try_get("", "waiting")?;
                if waiting { break; }
                yield_now().await;
            }
            writer.commit().await?;
            Ok::<_, anyhow::Error>(())
        }
    ) }).await??;
    // Then the in-flight response uses the original source, and a new request sees the correction.
    assert_eq!(
        report["packages"],
        json!([{"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00099", "advisory_id": "RHLW-snapshot", "vulnerabilities": ["CVE-2099-80671"], "found_in": [id]}])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    let corrected = recommend_report_req(&app, &[id]).await;
    assert_eq!(corrected["packages"], json!([]));
    assert_eq!(
        corrected["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(corrected["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// Source qualifiers distinguish membership even when provider/product resolution work is equivalent.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recommend_report_fixing_source_qualifiers_and_no_writes(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use sea_orm::{EntityTrait, PaginatorTrait};
    use trustify_entity::{purl_status, versioned_purl};
    // Given one vendor-repository fixing statement and two otherwise equivalent input contexts.
    let base = "pkg:maven/com.fasterxml.jackson.core/jackson-core";
    let mut stated = Purl::from_str(base)?;
    stated.qualifiers.insert(
        "repository_url".into(),
        "https://vendor.example/maven".into(),
    );
    let mut doc = report_lightwell_fix(
        "RHLW-qualified",
        &["CVE-2099-80672"],
        "2.17.3",
        "2.17.3.rhlw-00006",
    );
    doc["affected"][0]["package"]["purl"] = json!(stated.to_string());
    ctx.ingest_json(doc).await?;
    // And an upstream assessment of the installed version
    report_upstream_affected(ctx, &["CVE-2099-80672"], &["2.17.3"]).await?;
    stated.version = Some("2.17.3".into());
    let matching = report_jackson_sbom(ctx, &stated.to_string(), None, None, None).await?;
    stated.qualifiers.insert(
        "repository_url".into(),
        "https://unrelated.example/maven".into(),
    );
    let unrelated = report_jackson_sbom(ctx, &stated.to_string(), None, None, None).await?;
    let before = (
        versioned_purl::Entity::find().count(&ctx.db).await?,
        purl_status::Entity::find().count(&ctx.db).await?,
    );
    let app = caller_with(
        ctx,
        report_lightwell_config(2, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When one shared target verdict is filtered against each original component's source identity.
    let report = recommend_report_req(&app, &[matching, unrelated]).await;
    // Then applicability is not borrowed across SBOMs and synthetic candidates are never persisted.
    assert_eq!(
        report["packages"],
        json!([{"purl": format!("{base}@2.17.3"), "recommended_purl": format!("{base}@2.17.3.rhlw-00006"), "advisory_id": "RHLW-qualified", "vulnerabilities": ["CVE-2099-80672"], "found_in": [matching]}])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    assert_eq!(report["sboms"][1]["vulnerability_count"], 0);
    assert_eq!(
        (
            versioned_purl::Entity::find().count(&ctx.db).await?,
            purl_status::Entity::find().count(&ctx.db).await?
        ),
        before
    );
    Ok(())
}

/// A source's affected row elsewhere in the advisory cannot justify the wrong fixed event.
#[test_context(TrustifyContext)]
#[rstest]
#[case::unrelated_range(false)]
#[case::last_affected_fallback(true)]
#[test_log::test(actix_web::test)]
async fn recommend_report_rejects_unproven_fixing_origins(
    ctx: &TrustifyContext,
    #[case] last_affected: bool,
) -> anyhow::Result<()> {
    // Given a source whose candidate target has no applicable true fixed-event origin.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00001";
    let mut doc = report_lightwell_fix(
        "RHLW-unproven-origin",
        &["CVE-2099-80673"],
        "2.17.3.rhlw-00050",
        "2.17.3.rhlw-00099",
    );
    if last_affected {
        // The release's unknown-scheme fallback emitted fixed rows for last_affected as well.
        // Use an explicitly stated PURL with an unsupported comparison scheme to exercise it.
        doc["affected"][0]["package"]["ecosystem"] = json!("Red Hat Lightwell:Debian:12");
        doc["affected"][0]["ranges"][0]["events"][1] =
            json!({"last_affected": "2.17.3.rhlw-00099"});
    } else {
        doc["affected"][0]["versions"] = json!(["2.17.3.rhlw-00001"]);
        doc["affected"][0]["ranges"].as_array_mut().unwrap().push(json!({"type": "ECOSYSTEM", "events": [{"introduced": "2.17.3"}, {"last_affected": "2.17.3.rhlw-00002"}]}));
    }
    ctx.ingest_json(doc).await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When catalog discovery finds a target, but its own interval or event kind is inapplicable.
    let report = recommend_report_req(&app, &[id]).await;
    // Then neither an unrelated affected interval nor last_affected manufactures fixing credit.
    assert_eq!(report["packages"], json!([]));
    assert_eq!(
        report["impact_summary"],
        json!({"sboms_with_recommendations": 0, "addressable_packages": 0})
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);
    Ok(())
}

/// Equal installed targets are excluded before budgeting; the one strictly newer target still fits.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recommend_report_self_targets_do_not_consume_candidate_budget(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given an already installed fixing build and a separately evidenced newer one.
    for (id, cve, fixed) in [
        ("RHLW-installed", "CVE-2099-80674", "2.17.3.rhlw-00005"),
        ("RHLW-upgrade", "CVE-2099-80675", "2.17.3.rhlw-00006"),
    ] {
        ctx.ingest_json(report_lightwell_fix(id, &[cve], "2.17.3", fixed))
            .await?;
    }
    // And upstream assessments of the installed build, which upstream knows only as affected
    report_upstream_affected(
        ctx,
        &["CVE-2099-80674", "CVE-2099-80675"],
        &["2.17.3.rhlw-00005"],
    )
    .await?;
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00005";
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;
    // When capacity admits only the newer build, not the self target plus the newer build.
    let report = recommend_report_req(&app, &[id]).await;
    // Then only the newer target's own evidence contributes to rows and counts.
    assert_eq!(
        report["packages"],
        json!([{"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006", "advisory_id": "RHLW-upgrade", "vulnerabilities": ["CVE-2099-80675"], "found_in": [id]}])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    Ok(())
}

/// Non-numeric configured forms retain normalized lexical report ordering.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn recommend_report_custom_vendor_forms_use_lexical_fallback(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    // Given a configured vendor form without a terminal decimal build suffix.
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@v2.17.3.vendor-alpha";
    let target = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.vendor-beta";
    ctx.ingest_json(minimal_csaf_vex(
        "LEXICAL-TARGET",
        "Lexical product",
        &[("jackson-core", target)],
        &[("CVE-2099-80676", "fixed", &[0])],
    ))
    .await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let mut config = report_lightwell_config(1, 1)?;
    config.recommend_patterns = vec![Regex::new(r"^(.+)\.vendor-[a-z]+$")?];
    let app = caller_with(ctx, config, PaginationCache::for_test()).await?;
    // When the versions cannot be compared using the numeric vendor-family rule.
    let report = recommend_report_req(&app, &[id]).await;
    // Then optional leading v is normalized before the lexical fallback.
    assert_eq!(
        report["packages"],
        json!([{"purl": input, "recommended_purl": target, "advisory_id": "https://test.example.com/#LEXICAL-TARGET", "vulnerabilities": ["CVE-2099-80676"], "found_in": [id]}])
    );
    Ok(())
}

/// Verifies that a Lightwell record alone puts nothing in the remediation report. Lightwell is
/// remediation-only: the CVEs in a record's `upstream` are outstanding only where an upstream
/// source assesses the installed version as affected, and here none does (TC-7959, the merged
/// Lightwell acceptance contract of PR #3030, `lightwell_withdrawn_logback`).
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn lightwell_report_needs_an_upstream_assessment(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given the Lightwell record for `spring-webmvc`, fixed in `5.3.18.rhlw-00010` (a public
    // advisory from https://github.com/project-lightwell/lightwell-osv)
    ctx.ingest_document("osv/RHLW-2026-67afc831a93ff9cc.json")
        .await?;
    // And an SBOM with the upstream build
    let input = "pkg:maven/org.springframework/spring-webmvc@5.3.18";
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "lightwell-spring-webmvc",
            "00000000-0000-0000-0000-000000754701",
            &[("spring-webmvc", "5.3.18", input)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)[.-]rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating the remediation report
    let report = recommend_report_req(&app, &[sbom_id]).await;
    tracing::info!("{report:#?}");

    // Then nothing is outstanding: no upstream source assesses the upstream build as affected
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 0);
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["packages"].as_array().unwrap().len(), 0);
    assert_eq!(report["sboms"][0]["addressable_packages"], 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);

    Ok(())
}

/// Verifies that the vendor-pattern fallback, used where no active Lightwell evidence covers the
/// package (here, a record without an explicit base), lists a Lightwell record's CVE only once an
/// upstream source assesses the installed version as affected (TC-7959).
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn lightwell_fallback_report_needs_an_upstream_assessment(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given a Lightwell record naming a CVE, fixed in a build the vendor pattern matches
    let input = "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3";
    ctx.ingest_json(report_lightwell_fix(
        "RHLW-fallback",
        &["CVE-2099-80679"],
        "2.17.3",
        "2.17.3.rhlw-00006",
    ))
    .await?;
    let id = report_jackson_sbom(ctx, input, None, None, None).await?;
    let app = caller_with(
        ctx,
        report_lightwell_config(1, 1)?,
        PaginationCache::for_test(),
    )
    .await?;

    // When reporting with the record alone, then nothing is outstanding
    let report = recommend_report_req(&app, &[id]).await;
    assert_eq!(report["packages"], json!([]));
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);

    // When an upstream source assesses the installed version, then the Lightwell row appears
    report_upstream_affected(ctx, &["CVE-2099-80679"], &["2.17.3"]).await?;
    let report = recommend_report_req(&app, &[id]).await;
    assert_eq!(
        report["packages"],
        json!([{"purl": input, "recommended_purl": "pkg:maven/com.fasterxml.jackson.core/jackson-core@2.17.3.rhlw-00006", "advisory_id": "RHLW-fallback", "vulnerabilities": ["CVE-2099-80679"], "found_in": [id]}])
    );
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);
    Ok(())
}

/// Verifies that a Lightwell record whose `upstream` lists no `CVE-` ID puts nothing in the
/// report. Its statements are keyed by the record ID, which no upstream source assesses, and
/// Lightwell is remediation-only (TC-7959), even where the vendor pattern matches its build.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn lightwell_report_without_upstream_cves_reports_nothing(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given the Lightwell record for `spring-webmvc`, with only its GHSA upstream IDs left
    let mut document: Value = serde_json::from_slice(
        &trustify_test_context::document_bytes("osv/RHLW-2026-67afc831a93ff9cc.json").await?,
    )?;
    document["upstream"] = json!([
        "GHSA-7phw-cxx7-q9vq",
        "GHSA-cx7f-g6mp-7hqm",
        "GHSA-g5vr-rgqm-vf78",
        "GHSA-w3c8-7r8f-9jp8",
        "GHSA-r936-gwx5-v52f",
    ]);
    ctx.ingest_json(document).await?;
    // And an SBOM with the upstream build
    let input = "pkg:maven/org.springframework/spring-webmvc@5.3.18";
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "lightwell-spring-webmvc-ghsa",
            "00000000-0000-0000-0000-000000754702",
            &[("spring-webmvc", "5.3.18", input)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)[.-]rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating the remediation report
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then nothing is outstanding: the record ID is not an upstream assessment
    assert_eq!(report["impact_summary"]["sboms_with_recommendations"], 0);
    assert_eq!(report["impact_summary"]["addressable_packages"], 0);
    assert_eq!(report["packages"].as_array().unwrap().len(), 0);
    assert_eq!(report["sboms"][0]["vulnerability_count"], 0);

    Ok(())
}

/**
 * Verifies that a record keyed on CVE aliases keeps its own CVEs in the report even when its
 * `upstream` lists a different CVE: `upstream` names *other* vulnerabilities (OSV spec), so
 * substituting it would replace what the record is about (review round 1, finding F-1).
 */
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn report_keeps_cve_keyed_ids_when_upstream_differs(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    // Given an OSV record keyed on the CVE alias `CVE-2099-75471` whose `upstream` lists the
    // different CVE `CVE-2099-75472`
    let mut document: Value = serde_json::from_slice(
        &trustify_test_context::document_bytes("osv/RHLW-2026-67afc831a93ff9cc.json").await?,
    )?;
    document["id"] = json!("GHSA-7547-acce-pt01");
    document["aliases"] = json!(["CVE-2099-75471"]);
    document["upstream"] = json!(["CVE-2099-75472"]);
    document["affected"][0]["package"]["ecosystem"] = json!("Maven");
    document["affected"][0]
        .as_object_mut()
        .unwrap()
        .remove("database_specific");
    ctx.ingest_json(document).await?;
    // And an SBOM with the upstream build
    let input = "pkg:maven/org.springframework/spring-webmvc@5.3.18";
    let sbom_id = Uuid::parse_str(
        &ctx.ingest_json(minimal_cdx(
            "cve-keyed-upstream-spring-webmvc",
            "00000000-0000-0000-0000-000000754703",
            &[("spring-webmvc", "5.3.18", input)],
        ))
        .await?
        .id,
    )?;
    let app = caller_with(
        ctx,
        Config {
            recommend_patterns: vec![Regex::new(r"^(.+)[.-]rhlw-[0-9]+$")?],
            ..Default::default()
        },
        PaginationCache::for_test(),
    )
    .await?;

    // When generating the remediation report
    let report = recommend_report_req(&app, &[sbom_id]).await;

    // Then the remediated build is recommended, and the row and the count keep the record's own
    // CVE alias instead of the different upstream CVE
    let packages = report["packages"].as_array().unwrap();
    assert!(!packages.is_empty());
    for package in packages {
        assert_eq!(package["purl"], input);
        assert_eq!(
            package["recommended_purl"],
            "pkg:maven/org.springframework/spring-webmvc@5.3.18.rhlw-00010"
        );
        assert_eq!(package["advisory_id"], "GHSA-7547-acce-pt01");
        assert_eq!(package["vulnerabilities"], json!(["CVE-2099-75471"]));
    }
    assert_eq!(report["sboms"][0]["vulnerability_count"], 1);

    Ok(())
}

/// Legacy Red Hat ingestion stores an `affected` range below every stated `fixed` version.
/// That row is inference, not a statement, so it must not contradict the direct `fixed`
/// status of the same advisory for the same target.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_stated_fix_not_contradicted_by_generated_affected(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let mut advisory = minimal_csaf_vex(
        "ORIGIN-FIXES",
        "Origin Product",
        &[
            (
                "origin-v1",
                "pkg:maven/com.example/originlib@1.0.0.redhat-00001",
            ),
            (
                "origin-v2",
                "pkg:maven/com.example/originlib@2.0.0.redhat-00001",
            ),
        ],
        &[("CVE-2099-74501", "fixed", &[0, 1])],
    );
    advisory["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
    advisory["document"]["publisher"]["name"] = json!("Red Hat");
    ctx.ingest_json(advisory).await?;
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    // The older fixed version also matches the generated `affected < 2.0.0.redhat-00001` range.
    let response = recommend(&app, &["pkg:maven/com.example/originlib@1.0.0"]).await;
    assert_eq!(
        response["recommendations"]["pkg:maven/com.example/originlib@1.0.0"][0]["vulnerabilities"],
        json!([
            {"id": "CVE-2099-74501", "status": "Fixed", "remediations": [], "advisory_id": "https://www.redhat.com/#ORIGIN-FIXES"}
        ])
    );
    Ok(())
}

/// A generated `affected` range stays visible when no direct statement covers the target.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn recommend_keeps_generated_affected_without_direct_statement(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    for (id, version, cve) in [
        ("ORIGIN-FIX", "1.0.0.redhat-00001", "CVE-2099-74501"),
        ("ORIGIN-UPPER", "2.0.0.redhat-00001", "CVE-2099-74502"),
    ] {
        let mut advisory = minimal_csaf_vex(
            id,
            "Origin Product",
            &[(
                "originlib",
                &format!("pkg:maven/com.example/originlib@{version}"),
            )],
            &[(cve, "fixed", &[0])],
        );
        advisory["document"]["publisher"]["namespace"] = json!("https://www.redhat.com");
        advisory["document"]["publisher"]["name"] = json!("Red Hat");
        ctx.ingest_json(advisory).await?;
    }
    let app = caller_with(ctx, vendor_config(), PaginationCache::for_test()).await?;
    // CVE-2099-74501 is stated fixed at this target; CVE-2099-74502 is only inferred affected
    // by ORIGIN-UPPER's generated range, and that inference must survive.
    let response = recommend(&app, &["pkg:maven/com.example/originlib@1.0.0"]).await;
    assert_eq!(
        response["recommendations"]["pkg:maven/com.example/originlib@1.0.0"][0]["vulnerabilities"],
        json!([
            {"id": "CVE-2099-74501", "status": "Fixed", "remediations": [], "advisory_id": "https://www.redhat.com/#ORIGIN-FIX"},
            {"id": "CVE-2099-74502", "status": "Affected", "remediations": [], "advisory_id": "https://www.redhat.com/#ORIGIN-UPPER"}
        ])
    );
    Ok(())
}

/// The `crypto` filter keeps only packages generating a crypto asset with a matching name.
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

    // Without filter, both packages are listed
    assert_eq!(list("").await["total"], 2);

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

/// Verifies that a withdrawn Lightwell record recommends nothing, in either endpoint, even when
/// an upstream assessment makes the installed version affected by the CVE it names: in
/// `lightwell_withdrawn_logback`, `1.5.16.rhlw-00002` is the build of the withdrawn
/// `RHLW-2026-96d3ee80fb77c7d0` only, so no active evidence covers `logback-classic`, and the
/// ordinary vendor-pattern selection must not offer that build, nor an unlisted
/// `1.5.16.rhlw-00099` no record publishes.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn withdrawn_lightwell_build_is_never_recommended(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    const INSTALLED: &str = "pkg:maven/ch.qos.logback/logback-classic@1.5.16";
    // Given the withdrawn record, its upstream records, and SBOMs with the base and the build
    let mut sboms = vec![];
    for doc in [
        "advisories/RHLW-2026-96d3ee80fb77c7d0.json",
        "advisories/CVE-2026-10532.cve.json",
        "advisories/GHSA-jhq6-gfmj-v8fx.json",
        "sbom_1_5_16.cdx.json",
        "sbom_1_5_16_rhlw_00002.cdx.json",
    ] {
        let result = ctx
            .ingest_document(&format!("scenarios/lightwell_withdrawn_logback/{doc}"))
            .await?;
        if doc.starts_with("sbom") {
            sboms.push(Uuid::parse_str(result.id.trim_start_matches("urn:uuid:"))?);
        }
    }
    let app = caller_with(
        ctx,
        report_lightwell_config(100, 100)?,
        PaginationCache::for_test(),
    )
    .await?;

    // Then the withdrawn build is not recommended
    let none = json!({ INSTALLED: [] });
    assert_eq!(recommend(&app, &[INSTALLED]).await["recommendations"], none);

    // Nor once an upstream assessment makes 1.5.16 affected by the CVE the record names
    ctx.ingest_json(json!({
        "id": "GHSA-upstream-CVE-2026-10532",
        "modified": "2026-01-01T00:00:00Z",
        "aliases": ["CVE-2026-10532"],
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "ch.qos.logback:logback-classic"},
            "versions": ["1.5.16"],
        }],
    }))
    .await?;
    assert_eq!(recommend(&app, &[INSTALLED]).await["recommendations"], none);
    assert_eq!(
        recommend_report_req(&app, &sboms).await["packages"],
        json!([])
    );

    // Nor a build spelled like one of the record's that no record publishes
    ctx.ingest_json(minimal_cdx(
        "unlisted",
        "0b4d3c2a-1111-4222-8333-944455556666",
        &[(
            "logback-classic",
            "1.5.16.rhlw-00099",
            "pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00099",
        )],
    ))
    .await?;
    assert_eq!(recommend(&app, &[INSTALLED]).await["recommendations"], none);
    assert_eq!(
        recommend_report_req(&app, &sboms).await["packages"],
        json!([])
    );
    Ok(())
}

/// The `lightwell_withdrawn_logback` package, with the installed versions and candidate builds of
/// the publication regressions.
mod lightwell_publication {
    use super::*;

    pub const SCENARIO: &str = "scenarios/lightwell_withdrawn_logback";
    pub const BASE: &str = "pkg:maven/ch.qos.logback/logback-classic@1.5.16";
    pub const VENDOR_INPUT: &str = "pkg:maven/ch.qos.logback/logback-classic@1.5.17";
    pub const VENDOR_BUILD: &str = "pkg:maven/ch.qos.logback/logback-classic@1.5.17.redhat-00001";
    pub const UNLISTED: &str = "pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00099";
    /// Lightwell spellings no integer parser orders: a leading `v` base, and a revision beyond
    /// `u64` (TC-7959 B7).
    pub const V_BASE: &str = "pkg:maven/ch.qos.logback/logback-classic@v1.5.18";
    pub const V_BUILD: &str = "pkg:maven/ch.qos.logback/logback-classic@v1.5.18.rhlw-00099";
    pub const HUGE_BASE: &str = "pkg:maven/ch.qos.logback/logback-classic@1.5.19";
    pub const HUGE_BUILD: &str =
        "pkg:maven/ch.qos.logback/logback-classic@1.5.19.rhlw-18446744073709551616";

    /// One SBOM with the bases and unlisted builds of the spellings no integer parser orders.
    pub async fn ingest_odd_spellings(ctx: &TrustifyContext) -> anyhow::Result<Uuid> {
        let result = ctx
            .ingest_json(minimal_cdx(
                "logback-odd-spellings",
                "0b4d3c2a-3333-4333-8444-955566667777",
                &[
                    ("logback-classic", "v1.5.18", V_BASE),
                    ("logback-classic", "v1.5.18.rhlw-00099", V_BUILD),
                    ("logback-classic", "1.5.19", HUGE_BASE),
                    (
                        "logback-classic",
                        "1.5.19.rhlw-18446744073709551616",
                        HUGE_BUILD,
                    ),
                ],
            ))
            .await?;
        Ok(Uuid::parse_str(result.id.trim_start_matches("urn:uuid:"))?)
    }

    /// The Lightwell pattern and the ordinary Red Hat vendor pattern, both enabled.
    pub fn config() -> anyhow::Result<Config> {
        Ok(Config {
            recommend_patterns: vec![
                Regex::new(r"^(.+)[.+-]rhlw[.-][0-9]+$")?,
                Regex::new(r"^(.+)[.-]redhat-[0-9]+$")?,
            ],
            recommend_report_package_limit: 100,
            recommend_report_candidate_limit: 100,
            ..Default::default()
        })
    }

    /// The scenario's 1.5.16, 1.5.16.rhlw-00002 and 1.5.17 SBOMs, plus one SBOM with the
    /// unlisted Lightwell-spelled build and the ordinary vendor rebuild of 1.5.17.
    pub async fn ingest_sboms(ctx: &TrustifyContext) -> anyhow::Result<Vec<Uuid>> {
        let mut ids = vec![];
        for sbom in [
            "sbom_1_5_16.cdx.json",
            "sbom_1_5_16_rhlw_00002.cdx.json",
            "sbom_1_5_17.cdx.json",
        ] {
            let result = ctx.ingest_document(&format!("{SCENARIO}/{sbom}")).await?;
            ids.push(Uuid::parse_str(result.id.trim_start_matches("urn:uuid:"))?);
        }
        let candidates = ctx
            .ingest_json(minimal_cdx(
                "logback-candidates",
                "0b4d3c2a-2222-4333-8444-955566667777",
                &[
                    ("logback-classic", "1.5.16.rhlw-00099", UNLISTED),
                    ("logback-classic", "1.5.17.redhat-00001", VENDOR_BUILD),
                ],
            ))
            .await?;
        ids.push(Uuid::parse_str(
            candidates.id.trim_start_matches("urn:uuid:"),
        )?);
        Ok(ids)
    }

    /// The packages `/recommend` offers for `purl`.
    pub async fn recommended(app: &impl CallService, purl: &str) -> Vec<String> {
        recommend(app, &[purl]).await["recommendations"][purl]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|entry| entry["package"].as_str().map(ToString::to_string))
            .collect()
    }

    /// An ordinary (non-Lightwell) upstream OSV record for `cve` whose range is fixed in `fixed`:
    /// every version below it is affected, and `fixed` itself is addressing evidence.
    pub fn upstream_fixed_in(id: &str, cve: &str, fixed: &str) -> Value {
        json!({
            "id": id,
            "modified": "2026-01-01T00:00:00Z",
            "aliases": [cve],
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "ch.qos.logback:logback-classic"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            }],
        })
    }
}

/// Verifies that a Lightwell-spelled build is recommended only once an active record publishes
/// it, starting from no advisories at all, with the Lightwell and ordinary Red Hat vendor
/// patterns both enabled: the unlisted `1.5.16.rhlw-00099` is never offered for 1.5.16, neither
/// with SBOMs alone, nor once the withdrawn record names the line, nor once an active record
/// publishes `1.5.16.rhlw-00003` (which is then offered), while the ordinary vendor control
/// 1.5.17 → 1.5.17.redhat-00001 keeps working throughout.
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn lightwell_spelled_build_needs_an_active_publication(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use lightwell_publication::*;
    let app = caller_with(ctx, config()?, PaginationCache::for_test()).await?;
    let vendor = vec![VENDOR_BUILD.to_string()];

    // 1. Given only the SBOMs, no advisories
    ingest_sboms(ctx).await?;
    ingest_odd_spellings(ctx).await?;
    // Then 1.5.16 is not offered the unlisted Lightwell-spelled build
    assert_eq!(recommended(&app, BASE).await, Vec::<String>::new());
    // And neither is a Lightwell-spelled build whose base has a leading `v`, nor one whose
    // revision exceeds `u64`
    assert_eq!(recommended(&app, V_BASE).await, Vec::<String>::new());
    assert_eq!(recommended(&app, HUGE_BASE).await, Vec::<String>::new());
    // And the ordinary vendor rebuild is still offered for 1.5.17
    assert_eq!(recommended(&app, VENDOR_INPUT).await, vendor);

    // 2. Given the withdrawn record of the 1.5.16 line
    for doc in [
        "advisories/RHLW-2026-96d3ee80fb77c7d0.json",
        "advisories/CVE-2026-10532.cve.json",
        "advisories/GHSA-jhq6-gfmj-v8fx.json",
    ] {
        ctx.ingest_document(&format!("{SCENARIO}/{doc}")).await?;
    }
    // Then neither its withdrawn build nor the unlisted build is offered
    assert_eq!(recommended(&app, BASE).await, Vec::<String>::new());
    assert_eq!(recommended(&app, VENDOR_INPUT).await, vendor);

    // 3. Given an active record publishing 1.5.16.rhlw-00003 on the same line, and an upstream
    // assessment making 1.5.16 affected by a CVE it fixes
    ctx.ingest_document(&format!(
        "{SCENARIO}/advisories/RHLW-2026-4f8afe0cda7c5f03.json"
    ))
    .await?;
    ctx.ingest_json(json!({
        "id": "GHSA-upstream-CVE-2026-104721",
        "modified": "2026-01-01T00:00:00Z",
        "aliases": ["CVE-2026-104721"],
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "ch.qos.logback:logback-classic"},
            "versions": ["1.5.16"],
        }],
    }))
    .await?;
    // Then the published build is offered, and the higher unlisted build still is not
    assert_eq!(
        recommended(&app, BASE).await,
        vec!["pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00003".to_string()]
    );
    assert_eq!(recommended(&app, VENDOR_INPUT).await, vendor);
    assert_eq!(recommended(&app, V_BASE).await, Vec::<String>::new());
    assert_eq!(recommended(&app, HUGE_BASE).await, Vec::<String>::new());
    Ok(())
}

/// Verifies the report for an unlisted Lightwell-spelled build no Lightwell record publishes:
/// it is credited only by an ordinary advisory explicitly fixing that exact build, under that
/// advisory's own ID and CVE. With an upstream record that only assesses 1.5.16 as affected, the
/// build is no report target; with an upstream record fixed in `1.5.16.rhlw-00099`, the rows for
/// 1.5.16 and 1.5.16.rhlw-00002 are credited to that record. Either way the ordinary vendor
/// control (fixed in 1.5.17.redhat-00001) is reported, and `/recommend`, which has no
/// direct-fix path, never offers the unlisted build.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::no_direct_fix(false)]
#[case::direct_fix(true)]
#[test_log::test(actix_web::test)]
async fn report_credits_an_unpublished_lightwell_spelled_build_only_by_a_direct_fix(
    ctx: &TrustifyContext,
    #[case] direct_fix: bool,
) -> anyhow::Result<()> {
    use lightwell_publication::*;
    let app = caller_with(ctx, config()?, PaginationCache::for_test()).await?;
    let sboms = ingest_sboms(ctx).await?;

    // Given an ordinary upstream record of CVE-2099-80695, either fixed in the unlisted build or
    // only assessing 1.5.16 as affected, and one fixed in the vendor rebuild
    let unlisted_record = if direct_fix {
        upstream_fixed_in(
            "GHSA-tc79-unlisted-fix",
            "CVE-2099-80695",
            "1.5.16.rhlw-00099",
        )
    } else {
        json!({
            "id": "GHSA-tc79-unlisted-fix",
            "modified": "2026-01-01T00:00:00Z",
            "aliases": ["CVE-2099-80695"],
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "ch.qos.logback:logback-classic"},
                "versions": ["1.5.16"],
            }],
        })
    };
    ctx.ingest_json(unlisted_record).await?;
    ctx.ingest_json(upstream_fixed_in(
        "GHSA-tc79-vendor-fix",
        "CVE-2099-80696",
        "1.5.17.redhat-00001",
    ))
    .await?;

    // When asking for the report of all the SBOMs
    let report = recommend_report_req(&app, &sboms).await;
    let rows = report["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|row| {
            (
                row["purl"].as_str().unwrap_or_default().to_string(),
                row["recommended_purl"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                row["advisory_id"].as_str().unwrap_or_default().to_string(),
                row["vulnerabilities"].to_string(),
            )
        })
        .collect::<BTreeSet<_>>();

    // Then the unlisted build is a target only with the direct fix, credited to its record
    let unlisted = rows
        .iter()
        .filter(|(_, target, _, _)| target == UNLISTED)
        .map(|(input, _, advisory, vulnerabilities)| {
            (input.clone(), advisory.clone(), vulnerabilities.clone())
        })
        .collect::<BTreeSet<_>>();
    let expected = if direct_fix {
        [
            BASE,
            "pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00002",
        ]
        .into_iter()
        .map(|input| {
            (
                input.to_string(),
                "GHSA-tc79-unlisted-fix".to_string(),
                json!(["CVE-2099-80695"]).to_string(),
            )
        })
        .collect()
    } else {
        BTreeSet::new()
    };
    assert_eq!(unlisted, expected, "rows: {rows:?}");
    // And the ordinary vendor rebuild is reported under its own record
    assert!(
        rows.contains(&(
            VENDOR_INPUT.to_string(),
            VENDOR_BUILD.to_string(),
            "GHSA-tc79-vendor-fix".to_string(),
            json!(["CVE-2099-80696"]).to_string(),
        )),
        "rows: {rows:?}"
    );

    // And /recommend never offers the unlisted build, only the vendor rebuild
    assert_eq!(recommended(&app, BASE).await, Vec::<String>::new());
    assert_eq!(
        recommended(&app, VENDOR_INPUT).await,
        vec![VENDOR_BUILD.to_string()]
    );
    Ok(())
}

/// Report rows as `(input, target, advisory, vulnerabilities)`.
type ReportRows = BTreeSet<(String, String, String, String)>;
/// SBOM counts as `(id, addressable packages, vulnerabilities)`.
type ReportCounts = BTreeSet<(String, u64, u64)>;

/// The rows and SBOM counts of a report response.
fn report_rows_and_counts(report: &Value) -> (ReportRows, ReportCounts) {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let rows = report["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|row| {
            (
                text(&row["purl"]),
                text(&row["recommended_purl"]),
                text(&row["advisory_id"]),
                row["vulnerabilities"].to_string(),
            )
        })
        .collect();
    let counts = report["sboms"]
        .as_array()
        .expect("sboms")
        .iter()
        .map(|sbom| {
            (
                text(&sbom["id"]),
                sbom["addressable_packages"].as_u64().unwrap_or_default(),
                sbom["vulnerability_count"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    (rows, counts)
}

/// Verifies the report's unpublished-target guard recognizes the Lightwell spellings no integer
/// parser orders (TC-7959 B7): for unlisted `1.5.19.rhlw-18446744073709551616`, a
/// `known_not_affected` statement on the build is no direct fix and credits nothing, while an
/// explicit `fixed` statement on the build is credited to its own advisory.
///
/// `v1.5.18.rhlw-00099` is admitted as a report candidate too, but the release status lookup
/// matches no statement to that leading-`v` version (as before this fix), so it never has a row;
/// its recognition is covered by the shared `crate::lightwell::is_unpublished_build` unit cases.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::not_affected("known_not_affected", false)]
#[case::direct_fix("fixed", true)]
#[test_log::test(actix_web::test)]
async fn report_guard_recognizes_unordered_lightwell_spellings(
    ctx: &TrustifyContext,
    #[case] status: &str,
    #[case] credited: bool,
) -> anyhow::Result<()> {
    use lightwell_publication::*;
    let app = caller_with(ctx, config()?, PaginationCache::for_test()).await?;
    let sbom = ingest_odd_spellings(ctx).await?;

    // Given an advisory affecting both bases and stating `status` on both unlisted builds
    ctx.ingest_json(minimal_csaf_vex(
        "TC79-ODD-SPELLINGS",
        "Odd spellings product",
        &[
            ("v-base", V_BASE),
            ("v-build", V_BUILD),
            ("huge-base", HUGE_BASE),
            ("huge-build", HUGE_BUILD),
        ],
        &[
            ("CVE-2099-80697", "known_affected", &[0, 2]),
            ("CVE-2099-80697", status, &[1, 3]),
        ],
    ))
    .await?;

    // When asking for the report
    let report = recommend_report_req(&app, &[sbom]).await;
    let (rows, _) = report_rows_and_counts(&report);

    // Then only the explicit fix credits the unlisted builds, under its own advisory
    let expected = if credited {
        BTreeSet::from([(
            HUGE_BASE.to_string(),
            HUGE_BUILD.to_string(),
            "https://test.example.com/#TC79-ODD-SPELLINGS".to_string(),
            json!(["CVE-2099-80697"]).to_string(),
        )])
    } else {
        BTreeSet::new()
    };
    assert_eq!(rows, expected);

    // And /recommend offers neither build
    assert_eq!(recommended(&app, V_BASE).await, Vec::<String>::new());
    assert_eq!(recommended(&app, HUGE_BASE).await, Vec::<String>::new());
    Ok(())
}

/// Which advisories state the unlisted Logback build `1.5.16.rhlw-00099` as `fixed`.
#[derive(Clone, Copy, Debug)]
enum DirectFixAdvisories {
    /// Only a withdrawn advisory, for CVE-2099-80697.
    WithdrawnOnly,
    /// Only the same statement in an active advisory.
    ActiveOnly,
    /// A withdrawn advisory for CVE-2099-80697 and an active one for CVE-2099-80698.
    WithdrawnAndActive,
}

/// Verifies that only an active advisory can credit an unlisted Lightwell-spelled build by its
/// direct fix (TC-7959 B8): withdrawal is checked on the very advisory receiving the credit, so
/// a withdrawn advisory's fix credits nothing, the same fix in an active advisory is credited to
/// it, and an active advisory for another CVE on the same target does not validate the withdrawn
/// row; the SBOM counts reflect only the retained rows.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::withdrawn_only(DirectFixAdvisories::WithdrawnOnly)]
#[case::active_only(DirectFixAdvisories::ActiveOnly)]
#[case::withdrawn_and_active(DirectFixAdvisories::WithdrawnAndActive)]
#[test_log::test(actix_web::test)]
async fn report_direct_fix_credit_needs_an_active_advisory(
    ctx: &TrustifyContext,
    #[case] advisories: DirectFixAdvisories,
) -> anyhow::Result<()> {
    use lightwell_publication::*;
    let app = caller_with(ctx, config()?, PaginationCache::for_test()).await?;
    let sboms = ingest_sboms(ctx).await?;
    let withdrawn = |id: &str, cve: &str| {
        let mut record = upstream_fixed_in(id, cve, "1.5.16.rhlw-00099");
        record["withdrawn"] = json!("2026-02-01T00:00:00Z");
        record
    };

    // Given the selected advisories fixed in the unlisted build
    let active_id = match advisories {
        DirectFixAdvisories::WithdrawnOnly => {
            ctx.ingest_json(withdrawn("GHSA-tc79-withdrawn-fix", "CVE-2099-80697"))
                .await?;
            None
        }
        DirectFixAdvisories::ActiveOnly => {
            ctx.ingest_json(upstream_fixed_in(
                "GHSA-tc79-active-fix",
                "CVE-2099-80697",
                "1.5.16.rhlw-00099",
            ))
            .await?;
            Some(("GHSA-tc79-active-fix", "CVE-2099-80697"))
        }
        DirectFixAdvisories::WithdrawnAndActive => {
            ctx.ingest_json(withdrawn("GHSA-tc79-withdrawn-fix", "CVE-2099-80697"))
                .await?;
            ctx.ingest_json(upstream_fixed_in(
                "GHSA-tc79-active-fix",
                "CVE-2099-80698",
                "1.5.16.rhlw-00099",
            ))
            .await?;
            Some(("GHSA-tc79-active-fix", "CVE-2099-80698"))
        }
    };

    // When asking for the report of all the SBOMs
    let report = recommend_report_req(&app, &sboms).await;
    let (rows, counts) = report_rows_and_counts(&report);

    // Then only the active advisory's CVE is credited to the unlisted build, under that advisory
    let inputs = [
        BASE,
        "pkg:maven/ch.qos.logback/logback-classic@1.5.16.rhlw-00002",
    ];
    let expected = active_id
        .map(|(advisory, cve)| {
            inputs
                .iter()
                .map(|input| {
                    (
                        input.to_string(),
                        UNLISTED.to_string(),
                        advisory.to_string(),
                        json!([cve]).to_string(),
                    )
                })
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    assert_eq!(rows, expected);
    // And the 1.5.16 and 1.5.16.rhlw-00002 SBOMs count only the retained row
    let retained = u64::from(active_id.is_some());
    let expected_counts = sboms
        .iter()
        .enumerate()
        .map(|(index, id)| {
            let count = if index < 2 { retained } else { 0 };
            (id.to_string(), count, count)
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(counts, expected_counts);
    Ok(())
}
