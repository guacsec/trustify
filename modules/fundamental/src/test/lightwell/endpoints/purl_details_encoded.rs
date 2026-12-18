//! Encoded-PURL focused profile — `purl_details_encoded::lightwell_rh_csaf_agree_debezium_3_6`
//! Exercises production parser via `GET /api/v3/purl/{encoded_purl}` per §3.

use std::str::FromStr;

use actix_web::test::TestRequest;
use serde::Deserialize;
use trustify_common::purl::Purl;
use trustify_test_context::{TrustifyContext, call::CallService};
use urlencoding::encode;

use crate::test::lightwell::{
    evidence::{EvidenceCollector, FindingClass},
    setup::{caller_with_patterns, ingest_scenario},
};

#[derive(Debug, Deserialize)]
struct EncodedPurlResponse {
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
}

pub async fn run(ctx: &TrustifyContext, scenario: &str) -> anyhow::Result<()> {
    let mut evidence = EvidenceCollector::new(
        format!("lightwell::purl_details_encoded::{scenario}"),
        scenario,
        "purl_details_encoded",
    );
    let result = check_scenario(ctx, scenario, &mut evidence).await;
    if let Err(e) = &result {
        if !evidence.has_failures() {
            evidence.record_error(FindingClass::SetupError, format!("{e:#}"));
        }
    }
    evidence.finish(result)
}

async fn check_scenario(
    ctx: &TrustifyContext,
    scenario: &str,
    evidence: &mut EvidenceCollector,
) -> anyhow::Result<()> {
    // This profile is only defined for debezium — other scenarios should gracefully skip
    if scenario != "lightwell_rh_csaf_agree_debezium_3_6" {
        return Ok(());
    }

    let inputs = ingest_scenario(ctx, scenario, evidence).await?;
    let app = caller_with_patterns(ctx, inputs.recommend_patterns).await?;

    // Both 3.5.3.redhat-00001 PURLs: jar and pom, each retaining repository_url
    let fixtures = vec![
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?type=jar&repository_url=https://maven.repository.redhat.com/ga/",
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.3.redhat-00001?type=pom&repository_url=https://maven.repository.redhat.com/ga/",
        // Control: 3.5.9 jar
        "pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.5.9.redhat-00001?type=jar&repository_url=https://maven.repository.redhat.com/ga/",
    ];

    let mut uuids = Vec::new();
    for fixture in &fixtures {
        let parsed = Purl::from_str(fixture)
            .map_err(|e| anyhow::anyhow!("fixture PURL parse failed {fixture}: {e}"))?;
        // Assert expected namespace/name/version and both qualifier values per §3
        evidence.check_equal(
            &evidence.finding(FindingClass::ValueMismatch, fixture, ""),
            "purl_details_encoded.namespace",
            &"org.mariadb.jdbc",
            &parsed.namespace.as_deref().unwrap_or(""),
        );
        evidence.check_equal(
            &evidence.finding(FindingClass::ValueMismatch, fixture, ""),
            "purl_details_encoded.name",
            &"mariadb-java-client",
            &parsed.name.as_str(),
        );
        assert_eq!(
            parsed.qualifiers.get("type").map(|s| s.as_str()),
            Some(if fixture.contains("type=jar") {
                "jar"
            } else {
                "pom"
            })
        );
        assert_eq!(
            parsed.qualifiers.get("repository_url").map(|s| s.as_str()),
            Some("https://maven.repository.redhat.com/ga/")
        );

        // Serialize and URL-encode as complete HTTP path segment — preserve PURL-internal escaping
        let serialized = parsed.to_string();
        let encoded = encode(&serialized).to_string();
        // Ensure ?, &, =, / are not request separators
        assert!(
            !encoded.contains('?') || encoded.contains("%3F"),
            "PURL encoding must escape ?"
        );
        let path = format!("/api/v3/purl/{encoded}");

        let response = app
            .call_service(TestRequest::get().uri(&path).to_request())
            .await;
        let status = response.status().as_u16();
        let body = actix_web::test::read_body(response).await;
        let raw = evidence.save_raw("GET", &path, status, &body);
        let mut loc = evidence.finding(FindingClass::ValueMismatch, &path, "");
        loc.qualified_purl = Some(parsed.to_string());
        loc.response_status = Some(status);
        loc.raw_response_artifact = Some(raw);
        loc.coverage_class = Some("direct-response".into());
        loc.request_body = Some(fixture.to_string());

        if status != 200 {
            loc.finding_class = FindingClass::HttpError;
            loc.message = format!("expected HTTP 200 for encoded PURL, got {status}");
            loc.raw_response_excerpt =
                Some(String::from_utf8_lossy(&body).chars().take(500).collect());
            evidence.push(loc);
            continue;
        }

        let parsed_resp: Result<EncodedPurlResponse, _> = serde_json::from_slice(&body);
        let resp = match parsed_resp {
            Ok(r) => r,
            Err(e) => {
                loc.finding_class = FindingClass::ResponseSchemaError;
                loc.message = format!("invalid encoded PURL response: {e}");
                loc.raw_response_excerpt =
                    Some(String::from_utf8_lossy(&body).chars().take(500).collect());
                evidence.push(loc);
                continue;
            }
        };

        if resp.purl.is_none() {
            evidence.mismatch(&loc, "purl_details_encoded.purl", "present", "absent");
            continue;
        }

        let returned_purl = resp.purl.unwrap();
        let reparsed = Purl::from_str(&returned_purl)
            .map_err(|e| anyhow::anyhow!("returned PURL parse failed {returned_purl}: {e}"))?;

        // Compare complete qualified identity including repository_url and type
        evidence.check_equal(
            &loc,
            "purl_details_encoded.purl",
            &parsed.to_string(),
            &reparsed.to_string(),
        );
        evidence.check_equal(
            &loc,
            "purl_details_encoded.qualifiers",
            &parsed.qualifiers,
            &reparsed.qualifiers,
        );
        if let Some(uuid) = resp.uuid {
            uuids.push(uuid);
        }
    }

    // Require distinct returned qualified UUIDs for jar and pom per §3
    if uuids.len() >= 2 {
        evidence.check_equal(
            &evidence.finding(FindingClass::ValueMismatch, "encoded", ""),
            "purl_details_encoded.distinct_uuid",
            &false,
            &(uuids[0] == uuids[1]),
        );
    }

    // Parser/encoder round-trip unit checks — complement, not replace, real HTTP lookup per §3
    for fixture in &fixtures[..2] {
        let p = Purl::from_str(fixture).unwrap();
        let enc = encode(&p.to_string()).to_string();
        let decoded = urlencoding::decode(&enc).unwrap().to_string();
        let reparsed = Purl::from_str(&decoded).unwrap();
        assert_eq!(
            p.to_string(),
            reparsed.to_string(),
            "round-trip must preserve PURL"
        );
    }

    Ok(())
}
