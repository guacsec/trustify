use crate::{
    common::test::{
        Group, GroupRef, UpdateAssignments, create_groups, locate_id, read_assignments,
        resolve_group_refs,
    },
    purl::model::summary::purl::PurlSummary,
    sbom::model::{SbomPackage, SbomSummary},
    test::{
        caller, label::Api, label::update_labels as do_update_labels,
        label::update_labels_not_found as do_update_labels_not_found,
    },
};
use actix_http::StatusCode;
use actix_web::{
    body::MessageBody,
    dev::ServiceResponse,
    test::{TestRequest, read_body},
};
use flate2::bufread::GzDecoder;
use futures::future::join_all;
#[cfg(feature = "sbom_generation")]
use regex::Regex;
use rstest::rstest;
use serde_json::{Value, json};
#[cfg(feature = "sbom_generation")]
use std::collections::HashSet;
use std::{
    collections::HashMap,
    io::Read,
    path::{Path, PathBuf},
    str::FromStr,
};
use test_context::test_context;
use test_log::test;
use time::format_description::well_known::Rfc3339;
use trustify_common::{id::Id, model::PaginatedResults};
use trustify_module_ingestor::{model::IngestResult, service::Format};
use trustify_module_storage::service::{StorageBackend, StorageKey};
use trustify_test_context::{
    IngestionResult, TrustifyContext, call::CallService, document_bytes, subset::ContainsSubset,
};
use urlencoding::encode;
use uuid::Uuid;

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn verdict_filters_require_correlation_and_advisory_access(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    use actix_web::{App, HttpMessage, test::init_service, web};
    use trustify_auth::{
        authenticator::user::{UserDetails, UserInformation},
        authorizer::{Authorizer, AuthorizerConfig},
    };
    use trustify_common::{
        capability::{ActiveCapabilities, Capability},
        db::{ReadOnly, ReadWrite, pagination_cache::PaginationCache},
    };
    use utoipa_actix_web::AppExt;

    for enabled in [false, true] {
        let capabilities =
            ActiveCapabilities::from_iter(enabled.then_some(Capability::Correlation));
        let app = init_service(
            App::new()
                .app_data(web::Data::new(Authorizer::new(Some(
                    AuthorizerConfig::default(),
                ))))
                .app_data(web::Data::new(capabilities))
                .into_utoipa_app()
                .configure(|svc| {
                    super::configure(
                        svc,
                        ReadWrite::new(ctx.db.clone()),
                        ReadOnly::new(ctx.db.clone()),
                        1024,
                        PaginationCache::for_test(),
                    )
                })
                .into_app(),
        )
        .await;
        for permissions in [
            vec!["read.sbom"],
            vec!["read.advisory"],
            vec!["read.sbom", "read.advisory"],
        ] {
            for query in [
                "",
                "?verdict_status=affected",
                "?verdict_vulnerability_id=CVE-2024-1234",
            ] {
                let request = TestRequest::get()
                    .uri(&format!("/v3/sbom{query}"))
                    .to_request();
                request
                    .extensions_mut()
                    .insert(UserInformation::Authenticated(UserDetails {
                        id: "reader".into(),
                        permissions: permissions.iter().map(|p| (*p).into()).collect(),
                    }));
                let expected = if !permissions.contains(&"read.sbom")
                    || (!query.is_empty() && !permissions.contains(&"read.advisory"))
                {
                    StatusCode::FORBIDDEN
                } else if !query.is_empty() && !enabled {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::OK
                };
                let response = app.call_service(request).await;
                assert_eq!(
                    response.status(),
                    expected,
                    "enabled={enabled}, permissions={permissions:?}, query={query}"
                );
            }
        }
    }
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn fetch_unique_licenses(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let id = ctx
        .ingest_document("spdx/OCP-TOOLS-4.11-RHEL-8.json")
        .await?
        .id
        .to_string();

    let uri = format!("/api/v3/sbom/urn:uuid:{id}/all-license-ids");
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    let expected_result = json!([
      {
        "license_name": "(FTL or GPLv2+) and BSD and MIT and Public Domain and zlib with acknowledgement",
        "license_id": "(FTL or GPLv2+) and BSD and MIT and Public Domain and zlib with acknowledgement"
      },
      {
        "license_name": "(GPL+ OR Artistic) AND Artistic 2.0 AND UCD",
        "license_id": "(GPL+ OR Artistic) AND Artistic 2.0 AND UCD"
      },
      {
        "license_name": "(GPL+ OR Artistic) AND BSD",
        "license_id": "(GPL+ OR Artistic) AND BSD"
      },
      {
        "license_name": "(GPL+ OR Artistic) AND HSRL AND MIT AND UCD",
        "license_id": "(GPL+ OR Artistic) AND HSRL AND MIT AND UCD"
      },
      {
        "license_name": "(GPLv2+ OR AFL) AND GPLv2+",
        "license_id": "(GPLv2+ OR AFL) AND GPLv2+"
      },
      {
        "license_name": "(LGPLv2+ OR GPLv2+ OR MPL) AND (Netscape OR GPLv2+ OR LGPLv2+)",
        "license_id": "(LGPLv2+ OR GPLv2+ OR MPL) AND (Netscape OR GPLv2+ OR LGPLv2+)"
      },
      {
        "license_name": "(LGPLv3+ OR GPLv2+) AND GPLv3+",
        "license_id": "(LGPLv3+ OR GPLv2+) AND GPLv3+"
      },
      {
        "license_name": "[{'license': {'id': 'Apache-2.0'}}]",
        "license_id": "[{'license': {'id': 'Apache-2.0'}}]"
      },
      {
        "license_name": "[{'license': {'id': None}}]",
        "license_id": "[{'license': {'id': None}}]"
      },
      {
        "license_name": "AFL AND GPLv2+",
        "license_id": "AFL AND GPLv2+"
      },
      {
        "license_name": "Apache-2.0",
        "license_id": "Apache-2.0"
      },
      {
        "license_name": "Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause",
        "license_id": "Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause"
      },
      {
        "license_name": "Apache-2.0 AND BSD-3-Clause",
        "license_id": "Apache-2.0 AND BSD-3-Clause"
      },
      {
        "license_name": "Apache-2.0 AND JSON AND MIT",
        "license_id": "Apache-2.0 AND JSON AND MIT"
      },
      {
        "license_name": "Apache-2.0 AND MIT",
        "license_id": "Apache-2.0 AND MIT"
      },
      {
        "license_name": "Apache-2.0 AND Unlicense",
        "license_id": "Apache-2.0 AND Unlicense"
      },
      {
        "license_name": "ASL 2.0",
        "license_id": "ASL 2.0"
      },
      {
        "license_name": "ASL 2.0 AND BSD",
        "license_id": "ASL 2.0 AND BSD"
      },
      {
        "license_name": "BSD",
        "license_id": "BSD"
      },
      {
        "license_name": "BSD AND GPLv2",
        "license_id": "BSD AND GPLv2"
      },
      {
        "license_name": "BSD AND LGPLv2+",
        "license_id": "BSD AND LGPLv2+"
      },
      {
        "license_name": "BSD OR GPL+",
        "license_id": "BSD OR GPL+"
      },
      {
        "license_name": "BSD-2-Clause",
        "license_id": "BSD-2-Clause"
      },
      {
        "license_name": "BSD-2-Clause AND BSD-2-Clause-Views",
        "license_id": "BSD-2-Clause AND BSD-2-Clause-Views"
      },
      {
        "license_name": "BSD-2-Clause AND BSD-3-Clause",
        "license_id": "BSD-2-Clause AND BSD-3-Clause"
      },
      {
        "license_name": "BSD-2-Clause AND BSD-3-Clause AND ISC",
        "license_id": "BSD-2-Clause AND BSD-3-Clause AND ISC"
      },
      {
        "license_name": "BSD-2-Clause AND MIT",
        "license_id": "BSD-2-Clause AND MIT"
      },
      {
        "license_name": "BSD-2-Clause-Views AND MIT",
        "license_id": "BSD-2-Clause-Views AND MIT"
      },
      {
        "license_name": "BSD-3-Clause",
        "license_id": "BSD-3-Clause"
      },
      {
        "license_name": "BSD-3-Clause AND BSD-3-Clause-Clear",
        "license_id": "BSD-3-Clause AND BSD-3-Clause-Clear"
      },
      {
        "license_name": "BSD-3-Clause AND MIT",
        "license_id": "BSD-3-Clause AND MIT"
      },
      {
        "license_name": "BSD-3-Clause OR BSD-3-Clause OR ISC",
        "license_id": "BSD-3-Clause OR BSD-3-Clause OR ISC"
      },
      {
        "license_name": "CC-BY-SA-4.0 AND ISC",
        "license_id": "CC-BY-SA-4.0 AND ISC"
      },
      {
        "license_name": "CC0-1.0",
        "license_id": "CC0-1.0"
      },
      {
        "license_name": "CC0-1.0 AND MIT",
        "license_id": "CC0-1.0 AND MIT"
      },
      {
        "license_name": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
        "license_id": "CDDL-1.0 OR GPL-2.0-with-classpath-exception"
      },
      {
        "license_name": "CDDL-1.1 OR GPL-2.0-with-classpath-exception",
        "license_id": "CDDL-1.1 OR GPL-2.0-with-classpath-exception"
      },
      {
        "license_name": "Copyright only AND (Artistic OR GPL+)",
        "license_id": "Copyright only AND (Artistic OR GPL+)"
      },
      {
        "license_name": "EPL-1.0",
        "license_id": "EPL-1.0"
      },
      {
        "license_name": "EPL-2.0 OR GNU General Public License, version 2 with the GNU Classpath Exception",
        "license_id": "EPL-2.0 OR GNU General Public License, version 2 with the GNU Classpath Exception"
      },
      {
        "license_name": "GPL+ OR Artistic",
        "license_id": "GPL+ OR Artistic"
      },
      {
        "license_name": "GPL-2.0-only AND MIT",
        "license_id": "GPL-2.0-only AND MIT"
      },
      {
        "license_name": "GPLv2",
        "license_id": "GPLv2"
      },
      {
        "license_name": "GPLv2 AND GPLv2+ AND LGPLv2 AND MIT",
        "license_id": "GPLv2 AND GPLv2+ AND LGPLv2 AND MIT"
      },
      {
        "license_name": "GPLv2+",
        "license_id": "GPLv2+"
      },
      {
        "license_name": "GPLv2+ AND BSD",
        "license_id": "GPLv2+ AND BSD"
      },
      {
        "license_name": "GPLv2+ AND GPL+",
        "license_id": "GPLv2+ AND GPL+"
      },
      {
        "license_name": "GPLv2+ AND LGPLv2+",
        "license_id": "GPLv2+ AND LGPLv2+"
      },
      {
        "license_name": "GPLv2+ OR LGPLv3+",
        "license_id": "GPLv2+ OR LGPLv3+"
      },
      {
        "license_name": "GPLv3",
        "license_id": "GPLv3"
      },
      {
        "license_name": "GPLv3+",
        "license_id": "GPLv3+"
      },
      {
        "license_name": "GPLv3+ AND (GPLv2+ OR LGPLv3+)",
        "license_id": "GPLv3+ AND (GPLv2+ OR LGPLv3+)"
      },
      {
        "license_name": "GPLv3+ AND GFDL AND BSD AND MIT",
        "license_id": "GPLv3+ AND GFDL AND BSD AND MIT"
      },
      {
        "license_name": "GPLv3+ and GPLv3+ with exceptions and GPLv2+ and GPLv2+ with exceptions and GPL+ and LGPLv2+ and LGPLv3+ and BSD and Public Domain and GFDL",
        "license_id": "GPLv3+ and GPLv3+ with exceptions and GPLv2+ and GPLv2+ with exceptions and GPL+ and LGPLv2+ and LGPLv3+ and BSD and Public Domain and GFDL"
      },
      {
        "license_name": "GPLv3+ OR BSD",
        "license_id": "GPLv3+ OR BSD"
      },
      {
        "license_name": "ISC",
        "license_id": "ISC"
      },
      {
        "license_name": "ISC AND JSON",
        "license_id": "ISC AND JSON"
      },
      {
        "license_name": "ISC AND MIT",
        "license_id": "ISC AND MIT"
      },
      {
        "license_name": "JasPer",
        "license_id": "JasPer"
      },
      {
        "license_name": "JSON AND MIT",
        "license_id": "JSON AND MIT"
      },
      {
        "license_name": "LGPL-3.0-or-later OR Apache-2.0",
        "license_id": "LGPL-3.0-or-later OR Apache-2.0"
      },
      {
        "license_name": "LGPLv2",
        "license_id": "LGPLv2"
      },
      {
        "license_name": "LGPLv2 OR MPLv1.1",
        "license_id": "LGPLv2 OR MPLv1.1"
      },
      {
        "license_name": "LGPLv2+",
        "license_id": "LGPLv2+"
      },
      {
        "license_name": "LGPLv2+ AND GPLv2+ AND GPLv3+",
        "license_id": "LGPLv2+ AND GPLv2+ AND GPLv3+"
      },
      {
        "license_name": "LGPLv2+ AND GPLv3+",
        "license_id": "LGPLv2+ AND GPLv3+"
      },
      {
        "license_name": "LGPLv2+ AND MIT AND GPLv2+",
        "license_id": "LGPLv2+ AND MIT AND GPLv2+"
      },
      {
        "license_name": "LGPLv3+ AND GPLv3+ AND GFDL",
        "license_id": "LGPLv3+ AND GPLv3+ AND GFDL"
      },
      {
        "license_name": "MIT",
        "license_id": "MIT"
      },
      {
        "license_name": "MIT AND ASL 2.0 AND CC-BY AND GPLv3",
        "license_id": "MIT AND ASL 2.0 AND CC-BY AND GPLv3"
      },
      {
        "license_name": "MIT AND MPL-1.0",
        "license_id": "MIT AND MPL-1.0"
      },
      {
        "license_name": "MIT AND WTFPL",
        "license_id": "MIT AND WTFPL"
      },
      {
        "license_name": "MIT/X License, GPL/CDDL, ASL2",
        "license_id": "MIT/X License, GPL/CDDL, ASL2"
      },
      {
        "license_name": "MPL-2.0",
        "license_id": "MPL-2.0"
      },
      {
        "license_name": "NOASSERTION",
        "license_id": "NOASSERTION"
      },
      {
        "license_name": "Public Domain",
        "license_id": "Public Domain"
      },
      {
        "license_name": "Python-2.0",
        "license_id": "Python-2.0"
      },
      {
        "license_name": "Zlib",
        "license_id": "Zlib"
      },
      {
        "license_name": "Zlib AND Boost",
        "license_id": "Zlib AND Boost"
      },
      {
        "license_name": "Zlib AND Sendmail AND LGPLv2+",
        "license_id": "Zlib AND Sendmail AND LGPLv2+"
      }
    ]);
    log::debug!("{:#}", json!(response));
    assert!(expected_result.contains_subset(response.clone()));

    let id = ctx
        .ingest_document("cyclonedx/application.cdx.json")
        .await?
        .id
        .to_string();

    let uri = format!("/api/v3/sbom/urn:uuid:{id}/all-license-ids");
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    let expected_result = json!([
      {
        "license_name": "Apache-2.0",
        "license_id": "Apache-2.0"
      },
      {
        "license_name": "BSD-2-Clause",
        "license_id": "BSD-2-Clause"
      },
      {
        "license_name": "BSD-3-Clause",
        "license_id": "BSD-3-Clause"
      },
      {
        "license_name": "CC0-1.0",
        "license_id": "CC0-1.0"
      },
      {
        "license_name": "EPL 1.0",
        "license_id": "EPL 1.0"
      },
      {
        "license_name": "EPL-1.0",
        "license_id": "EPL-1.0"
      },
      {
        "license_name": "EPL-2.0",
        "license_id": "EPL-2.0"
      },
      {
        "license_name": "GNU Lesser General Public License",
        "license_id": "GNU Lesser General Public License"
      },
      {
        "license_name": "GPL-2.0-with-classpath-exception",
        "license_id": "GPL-2.0-with-classpath-exception"
      },
      {
        "license_name": "LGPL-2.1-only",
        "license_id": "LGPL-2.1-only"
      },
      {
        "license_name": "MIT",
        "license_id": "MIT"
      },
      {
        "license_name": "MPL-2.0",
        "license_id": "MPL-2.0"
      },
      {
        "license_name": "Openfont-1.1",
        "license_id": "Openfont-1.1"
      },
      {
        "license_name": "The GNU General Public License, v2 with Universal FOSS Exception, v1.0",
        "license_id": "The GNU General Public License, v2 with Universal FOSS Exception, v1.0"
      }
    ]);
    log::debug!("{:#}", json!(response));
    assert!(expected_result.contains_subset(response.clone()));

    // properly formatted but not existent Id
    let req = TestRequest::get().uri("/api/v3/sbom/sha256:e5c850b67868563002801668950832278f8093308b3a3c57931f591442ed3160/all-license-ids").to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // badly formatted Id -> 404 (not 400: the resource simply does not exist)
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha123:1234/all-license-ids")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Test license IDs are case-insensitive https://spdx.github.io/spdx-spec/v3.0.1/annexes/spdx-license-expressions/#case-sensitivity
    // because, so far, the test ingested `Apache-2.0` licenses but the next SBOM contains
    // the license ID `APACHE-2.0` (the same for `BSD-2-Clause`)
    let id = ctx
        .ingest_document("quarkus-bom-2.13.8.Final-redhat-00004.json")
        .await?
        .id
        .to_string();
    let uri = format!("/api/v3/sbom/urn:uuid:{id}/all-license-ids");
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    let expected_result = json!([
      {
        "license_id": "(APACHE-2.0 OR EPL-2.0)",
        "license_name": "(APACHE-2.0 OR EPL-2.0)"
      },
      {
        "license_id": "(EPL-2.0 OR APACHE-2.0)",
        "license_name": "(EPL-2.0 OR APACHE-2.0)"
      },
      {
        "license_id": "APACHE-2.0 OR EPL-1.0",
        "license_name": "APACHE-2.0 OR EPL-1.0"
      },
      {
        "license_id": "APACHE-2.0 OR EPL-2.0",
        "license_name": "APACHE-2.0 OR EPL-2.0"
      },
      {
        "license_id": "Apache-2.0",
        "license_name": "Apache-2.0"
      },
      {
        "license_id": "BOUNCY-CASTLE-LICENCE",
        "license_name": "BOUNCY-CASTLE-LICENCE"
      },
      {
        "license_id": "BSD-2-Clause",
        "license_name": "BSD-2-Clause"
      },
      {
        "license_id": "BSD-3-Clause",
        "license_name": "BSD-3-Clause"
      },
      {
        "license_id": "BSD-4-CLAUSE",
        "license_name": "BSD-4-CLAUSE"
      },
      {
        "license_id": "CC0-1.0",
        "license_name": "CC0-1.0"
      },
      {
        "license_id": "CC0-1.0 OR BSD-2-CLAUSE",
        "license_name": "CC0-1.0 OR BSD-2-CLAUSE"
      },
      {
        "license_id": "EPL-1.0",
        "license_name": "EPL-1.0"
      },
      {
        "license_id": "EPL-2.0",
        "license_name": "EPL-2.0"
      },
      {
        "license_id": "EPL-2.0 OR BSD-3-CLAUSE",
        "license_name": "EPL-2.0 OR BSD-3-CLAUSE"
      },
      {
        "license_id": "EPL-2.0 OR GPL-2.0-WITH-CLASSPATH-EXCEPTION",
        "license_name": "EPL-2.0 OR GPL-2.0-WITH-CLASSPATH-EXCEPTION"
      },
      {
        "license_id": "EPL-2.0 OR GPL-2.0-WITH-CLASSPATH-EXCEPTION OR BSD-3-CLAUSE",
        "license_name": "EPL-2.0 OR GPL-2.0-WITH-CLASSPATH-EXCEPTION OR BSD-3-CLAUSE"
      },
      {
        "license_id": "GNU-LESSER-GENERAL-PUBLIC-LICENSE OR APACHE-2.0",
        "license_name": "GNU-LESSER-GENERAL-PUBLIC-LICENSE OR APACHE-2.0"
      },
      {
        "license_id": "LGPL-2.1",
        "license_name": "LGPL-2.1"
      },
      {
        "license_id": "LGPL-2.1+",
        "license_name": "LGPL-2.1+"
      },
      {
        "license_id": "LGPL-2.1-ONLY OR EPL-1.0",
        "license_name": "LGPL-2.1-ONLY OR EPL-1.0"
      },
      {
        "license_id": "LGPL-2.1-OR-LATER",
        "license_name": "LGPL-2.1-OR-LATER"
      },
      {
        "license_id": "LGPL-2.1-only",
        "license_name": "LGPL-2.1-only"
      },
      {
        "license_id": "MIT",
        "license_name": "MIT"
      },
      {
        "license_id": "MPL-1.1 OR LGPL-2.1-ONLY OR APACHE-2.0",
        "license_name": "MPL-1.1 OR LGPL-2.1-ONLY OR APACHE-2.0"
      },
      {
        "license_id": "MPL-2.0 OR EPL-1.0",
        "license_name": "MPL-2.0 OR EPL-1.0"
      },
      {
        "license_id": "NOASSERTION",
        "license_name": "NOASSERTION"
      },
      {
        "license_id": "PUBLIC-DOMAIN",
        "license_name": "PUBLIC-DOMAIN"
      },
      {
        "license_id": "SIMILAR-TO-APACHE-LICENSE-BUT WITH THE-ACKNOWLEDGMENT-CLAUSE-REMOVED",
        "license_name": "SIMILAR-TO-APACHE-LICENSE-BUT WITH THE-ACKNOWLEDGMENT-CLAUSE-REMOVED"
      },
      {
        "license_id": "UPL-1.0",
        "license_name": "UPL-1.0"
      }
    ]);
    log::debug!("{}", serde_json::to_string_pretty(&response)?);
    assert!(expected_result.contains_subset(response.clone()));
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_packages_sbom_by_query(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let id = ctx
        .ingest_document("zookeeper-3.9.2-cyclonedx.json")
        .await?
        .id
        .to_string();

    async fn query_value(app: &impl CallService, id: &str, q: &str) -> Value {
        let uri = format!(
            "/api/v3/sbom/urn:uuid:{id}/packages?total=true&q={}",
            urlencoding::encode(q)
        );
        let req = TestRequest::get().uri(&uri).to_request();
        app.call_and_read_body_json(req).await
    }

    let result: Value = query_value(&app, &id, "name~logback-core").await;
    let expected_result = json!({
        "items": [
            {
                "id": "pkg:maven/ch.qos.logback/logback-core@1.2.13?type=jar",
                "name": "logback-core",
                "group": null,
                "version": "1.2.13",
                "purl": [
                    {
                        "uuid": "d09e1b8f-493c-5bf2-9bf9-e2b2bfe03c65",
                        "purl": "pkg:maven/ch.qos.logback/logback-core@1.2.13?type=jar",
                        "base": {
                            "uuid": "0bf904de-68cb-5c1b-910d-2fdc905dca4c",
                            "purl": "pkg:maven/ch.qos.logback/logback-core"
                        },
                        "version": {
                            "uuid": "35ebe249-9e92-58ea-b99c-70f451533bd7",
                            "purl": "pkg:maven/ch.qos.logback/logback-core@1.2.13",
                            "version": "1.2.13"
                        },
                        "qualifiers": {
                            "type": "jar"
                        }
                    }
                ],
                "cpe": [],
                "licenses": [
                    {"license_type": "declared", "license_name": "EPL-1.0"},
                    {"license_type": "declared", "license_name": "GNU Lesser General Public License"}
                ],
                "licenses_ref_mapping": []
            }
        ],
        "total": 1
    });

    assert!(result.contains_subset(expected_result));
    let result: Value = query_value(&app, &id, "name~logback-cor&Text~EPL").await;
    let expected_result = json!({
        "items": [
            {
                "id": "pkg:maven/ch.qos.logback/logback-core@1.2.13?type=jar",
                "name": "logback-core",
                "group": null,
                "version": "1.2.13",
                "purl": [
                    {
                        "uuid": "d09e1b8f-493c-5bf2-9bf9-e2b2bfe03c65",
                        "purl": "pkg:maven/ch.qos.logback/logback-core@1.2.13?type=jar",
                        "base": {
                            "uuid": "0bf904de-68cb-5c1b-910d-2fdc905dca4c",
                            "purl": "pkg:maven/ch.qos.logback/logback-core"
                        },
                        "version": {
                            "uuid": "35ebe249-9e92-58ea-b99c-70f451533bd7",
                            "purl": "pkg:maven/ch.qos.logback/logback-core@1.2.13",
                            "version": "1.2.13"
                        },
                        "qualifiers": {
                            "type": "jar"
                        }
                    }
                ],
                "cpe": [],
                "licenses": [
                    {"license_type": "declared", "license_name": "EPL-1.0"}
                ],
                "licenses_ref_mapping": []
            }
        ],
        "total": 1
    });
    assert!(result.contains_subset(expected_result));

    let id = ctx
        .ingest_document("spdx/SATELLITE-6.15-RHEL-8.json")
        .await?
        .id
        .to_string();

    let result = query_value(&app, &id, "name=rubygem-coffee-script").await;
    let expected_result = json!({
        "items": [
            {
                "id": "SPDXRef-02be9b35-a6ca-47b5-9c9e-9098c00ae212",
                "name": "rubygem-coffee-script",
                "group": null,
                "version": "2.4.1-5.el8sat",
                "purl": [
                    {
                        "uuid": "2ecff62f-9726-50fc-84b6-d191df754b21",
                        "purl": "pkg:rpm/redhat/rubygem-coffee-script@2.4.1-5.el8sat?arch=noarch",
                        "base": {
                            "uuid": "4b2847bd-1178-5394-9cda-7c0c5229eaba",
                            "purl": "pkg:rpm/redhat/rubygem-coffee-script"
                        },
                        "version": {
                            "uuid": "b39cd776-c23d-597f-a2e6-4d49f8216e1e",
                            "purl": "pkg:rpm/redhat/rubygem-coffee-script@2.4.1-5.el8sat",
                            "version": "2.4.1-5.el8sat"
                        },
                        "qualifiers": {
                            "arch": "noarch"
                        }
                    }
                ],
                "cpe": [],
                "licenses": [
                    {"license_type": "declared", "license_name": "MIT"},
                    {"license_type": "concluded", "license_name": "MIT"}
                ],
                "licenses_ref_mapping": []
            },
            {
                "id": "SPDXRef-9fe51d0d-aec8-4a70-9bf0-70b60606632d",
                "name": "rubygem-coffee-script",
                "group": null,
                "version": "2.4.1-5.el8sat",
                "purl": [
                    {
                        "uuid": "ebfe4205-23c4-56b3-8c94-473bfe70cc81",
                        "purl": "pkg:rpm/redhat/rubygem-coffee-script@2.4.1-5.el8sat?arch=src",
                        "base": {
                            "uuid": "4b2847bd-1178-5394-9cda-7c0c5229eaba",
                            "purl": "pkg:rpm/redhat/rubygem-coffee-script"
                        },
                        "version": {
                            "uuid": "b39cd776-c23d-597f-a2e6-4d49f8216e1e",
                            "purl": "pkg:rpm/redhat/rubygem-coffee-script@2.4.1-5.el8sat",
                            "version": "2.4.1-5.el8sat"
                        },
                        "qualifiers": {
                            "arch": "src"
                        }
                    }
                ],
                "cpe": [
                    "cpe:/a:redhat:satellite:6.15:*:el8:*",
                    "cpe:/a:redhat:satellite:6.11:*:el8:*",
                    "cpe:/a:redhat:satellite:6.14:*:el8:*",
                    "cpe:/a:redhat:satellite:6.12:*:el8:*",
                    "cpe:/a:redhat:satellite:6.13:*:el8:*"
                ],
                "licenses": [
                    {"license_type": "declared", "license_name": "MIT"},
                    {"license_type": "concluded", "license_name": "MIT"}
                ],
                "licenses_ref_mapping": []
            }
        ],
        "total": 2
    });
    assert!(result.contains_subset(expected_result));

    // Multiple LicenseRefs license expression
    let result = query_value(&app, &id, "name=foreman-bootloaders-redhat").await;
    let expected_result = json!({
      "items": [
        {
          "id": "SPDXRef-2a02a923-8a04-489d-9cbc-80f2d23de5ea",
          "name": "foreman-bootloaders-redhat",
          "group": null,
          "version": "202102220000-1.el8sat",
          "purl": [
            {
              "uuid": "7cd96c1d-391c-5e34-94be-ff48e5ae6b8c",
              "purl": "pkg:rpm/redhat/foreman-bootloaders-redhat@202102220000-1.el8sat?arch=src",
              "base": {
                "uuid": "2294dff1-103b-5cfc-9095-0c9c52e48445",
                "purl": "pkg:rpm/redhat/foreman-bootloaders-redhat"
              },
              "version": {
                "uuid": "a2257c48-57fa-52cb-8ac8-a721706cffaf",
                "purl": "pkg:rpm/redhat/foreman-bootloaders-redhat@202102220000-1.el8sat",
                "version": "202102220000-1.el8sat"
              },
              "qualifiers": {
                "arch": "src"
              }
            }
          ],
          "cpe": [
            "cpe:/a:redhat:satellite:6.15:*:el8:*",
            "cpe:/a:redhat:satellite_capsule:6.14:*:el8:*",
            "cpe:/a:redhat:satellite_capsule:6.13:*:el8:*",
            "cpe:/a:redhat:satellite_capsule:6.15:*:el8:*",
            "cpe:/a:redhat:satellite_capsule:6.12:*:el8:*",
            "cpe:/a:redhat:satellite:6.14:*:el8:*",
            "cpe:/a:redhat:satellite:6.12:*:el8:*",
            "cpe:/a:redhat:satellite:6.13:*:el8:*"
          ],
          "licenses": [
            {
              "license_name": "GPLv2+ AND GPLv3+ AND BSD",
              "license_type": "declared"
            },
            {
              "license_name": "NOASSERTION",
              "license_type": "concluded"
            }
          ],
          "licenses_ref_mapping": []
        },
        {
          "id": "SPDXRef-bad734a4-0235-478e-a95b-b20c48aa39a8",
          "name": "foreman-bootloaders-redhat",
          "group": null,
          "version": "202102220000-1.el8sat",
          "purl": [
            {
              "uuid": "610503a6-668b-5f02-9b11-435ee099bf61",
              "purl": "pkg:rpm/redhat/foreman-bootloaders-redhat@202102220000-1.el8sat?arch=noarch",
              "base": {
                "uuid": "2294dff1-103b-5cfc-9095-0c9c52e48445",
                "purl": "pkg:rpm/redhat/foreman-bootloaders-redhat"
              },
              "version": {
                "uuid": "a2257c48-57fa-52cb-8ac8-a721706cffaf",
                "purl": "pkg:rpm/redhat/foreman-bootloaders-redhat@202102220000-1.el8sat",
                "version": "202102220000-1.el8sat"
              },
              "qualifiers": {
                "arch": "noarch"
              }
            }
          ],
          "cpe": [],
          "licenses": [
            {
              "license_name": "GPLv2+ AND GPLv3+ AND BSD",
              "license_type": "declared"
            },
            {
              "license_name": "NOASSERTION",
              "license_type": "concluded"
            }
          ],
          "licenses_ref_mapping": []
        }
      ],
      "total": 2
    });
    assert!(result.contains_subset(expected_result));

    // Mixed License ID and LicenseRef license expression
    let result = query_value(&app, &id, "name=rubygem-apipie-rails").await;
    let expected_result = json!({
      "items": [
        {
          "id": "SPDXRef-2ac8cdfc-cb74-498e-90b7-cd9455736bc4",
          "name": "rubygem-apipie-rails",
          "group": null,
          "version": "1.2.3-1.el8sat",
          "purl": [
            {
              "uuid": "7aaa8d16-64c9-595d-94d0-9764ced4c6f4",
              "purl": "pkg:rpm/redhat/rubygem-apipie-rails@1.2.3-1.el8sat?arch=src",
              "base": {
                "uuid": "297c9bf5-4347-51e7-965f-5d084765157c",
                "purl": "pkg:rpm/redhat/rubygem-apipie-rails"
              },
              "version": {
                "uuid": "49f2973d-23fe-531e-8180-84065a0b1db2",
                "purl": "pkg:rpm/redhat/rubygem-apipie-rails@1.2.3-1.el8sat",
                "version": "1.2.3-1.el8sat"
              },
              "qualifiers": {
                "arch": "src"
              }
            }
          ],
          "cpe": [
            "cpe:/a:redhat:satellite:6.15:*:el8:*"
          ],
          "licenses": [
            {
              "license_name": "MIT AND ASL 2.0",
              "license_type": "declared"
            },
            {
              "license_name": "NOASSERTION",
              "license_type": "concluded"
            }
          ],
          "licenses_ref_mapping": []
        },
        {
          "id": "SPDXRef-ddce7aa4-9b82-42a5-bbc7-355d963ca2d8",
          "name": "rubygem-apipie-rails",
          "group": null,
          "version": "1.2.3-1.el8sat",
          "purl": [
            {
              "uuid": "abeef7ab-361c-5234-a27d-d016114dd3d5",
              "purl": "pkg:rpm/redhat/rubygem-apipie-rails@1.2.3-1.el8sat?arch=noarch",
              "base": {
                "uuid": "297c9bf5-4347-51e7-965f-5d084765157c",
                "purl": "pkg:rpm/redhat/rubygem-apipie-rails"
              },
              "version": {
                "uuid": "49f2973d-23fe-531e-8180-84065a0b1db2",
                "purl": "pkg:rpm/redhat/rubygem-apipie-rails@1.2.3-1.el8sat",
                "version": "1.2.3-1.el8sat"
              },
              "qualifiers": {
                "arch": "noarch"
              }
            }
          ],
          "cpe": [],
          "licenses": [
            {
              "license_name": "NOASSERTION",
              "license_type": "declared"
            },
            {
              "license_name": "NOASSERTION",
              "license_type": "concluded"
            }
          ],
          "licenses_ref_mapping": []
        }
      ],
      "total": 2
    });
    assert!(result.contains_subset(expected_result));

    // License ID only as license
    let result = query_value(&app, &id, "name=python-diff-match-patch").await;
    let expected_result = json!({
      "items": [
        {
          "id": "SPDXRef-2e34eff2-f039-4446-bf45-8e81e2c78346",
          "name": "python-diff-match-patch",
          "group": null,
          "version": "20200713-6.el8pc",
          "purl": [
            {
              "uuid": "97714c37-dd46-52dc-accb-73dc8084a10f",
              "purl": "pkg:rpm/redhat/python-diff-match-patch@20200713-6.el8pc?arch=src",
              "base": {
                "uuid": "246bc41b-3238-532d-8b82-db071dd33d3a",
                "purl": "pkg:rpm/redhat/python-diff-match-patch"
              },
              "version": {
                "uuid": "974a26ca-c417-55d9-8a5b-16adca100c53",
                "purl": "pkg:rpm/redhat/python-diff-match-patch@20200713-6.el8pc",
                "version": "20200713-6.el8pc"
              },
              "qualifiers": {
                "arch": "src"
              }
            }
          ],
          "cpe": [
            "cpe:/a:redhat:satellite:6.15:*:el8:*",
            "cpe:/a:redhat:satellite_capsule:6.15:*:el8:*"
          ],
          "licenses": [
            {
              "license_name": "Apache-2.0",
              "license_type": "declared"
            },
            {
              "license_name": "NOASSERTION",
              "license_type": "concluded"
            }
          ],
          "licenses_ref_mapping": []
        }
      ],
      "total": 1
    });
    assert!(result.contains_subset(expected_result));

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn license_export(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let id = ctx
        .ingest_document("cyclonedx/application.cdx.json")
        .await?
        .id
        .to_string();

    let uri = format!("/api/v3/sbom/urn:uuid:{id}/license-export");
    let req = TestRequest::get().uri(&uri).to_request();
    let response = app.call_service(req).await;

    assert!(response.status().is_success());
    let content_type = response
        .headers()
        .get("Content-Type")
        .expect("Content-Type header missing");
    assert_eq!(content_type, "application/gzip");

    let body = actix_web::test::read_body(response).await;
    let mut decoder = GzDecoder::new(&body[..]);
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed)?;

    assert!(decompressed.contains("spring-petclinic_license_ref.csv"));
    assert!(decompressed.contains("spring-petclinic_sbom_licenses.csv"));

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn upload(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let app = caller(ctx).await?;

    let request = TestRequest::post()
        .uri("/api/v3/sbom")
        .set_payload(document_bytes("quarkus-bom-2.13.8.Final-redhat-00004.json").await?)
        .to_request();

    let response = app.call_service(request).await;
    log::debug!("Code: {}", response.status());
    assert_eq!(response.status(), StatusCode::CREATED);
    let result: IngestResult = actix_web::test::read_body_json(response).await;
    log::debug!("ID: {result:?}");

    Ok(())
}

#[test_context(TrustifyContext)]
#[rstest]
#[case::single_group([GroupRef::ByName(&["Group 1"])], StatusCode::CREATED, 1)]
#[case::multiple_groups([GroupRef::ByName(&["Group 1"]), GroupRef::ByName(&["Group 2"])], StatusCode::CREATED, 2)]
#[case::invalid_uuid([GroupRef::ById("not-a-uuid")], StatusCode::BAD_REQUEST, 0)]
#[case::non_existent([GroupRef::ById("00000000-0000-0000-0000-000000000000")], StatusCode::BAD_REQUEST, 0)]
#[test_log::test(actix_web::test)]
async fn upload_with_groups(
    ctx: &TrustifyContext,
    #[case] groups: impl IntoIterator<Item = GroupRef>,
    #[case] expected_status: StatusCode,
    #[case] expected_assignments: usize,
) -> anyhow::Result<()> {
    let app = caller(ctx).await?;

    let groups = Vec::from_iter(groups);

    let group_paths: Vec<&[&str]> = groups
        .iter()
        .filter_map(|g| match g {
            GroupRef::ByName(n) => Some(*n),
            _ => None,
        })
        .collect();

    fn build_groups(paths: &[&[&str]]) -> Vec<Group> {
        let mut map: HashMap<&str, Vec<&[&str]>> = HashMap::new();
        for path in paths {
            if let Some((&first, rest)) = path.split_first() {
                if !rest.is_empty() {
                    map.entry(first).or_default().push(rest);
                } else {
                    map.entry(first).or_default();
                }
            }
        }
        map.into_iter()
            .map(|(name, children)| {
                let mut g = Group::new(name);
                g.children = build_groups(&children);
                g
            })
            .collect()
    }

    let ids = create_groups(&app, build_groups(&group_paths)).await?;

    let query = resolve_group_refs(&ids, groups);
    let uri = format!("/api/v3/sbom?{query}");
    let request = TestRequest::post()
        .uri(&uri)
        .set_payload(document_bytes("quarkus-bom-2.13.8.Final-redhat-00004.json").await?)
        .to_request();

    let response = app.call_service(request).await;
    assert_eq!(response.status(), expected_status);

    if expected_status == StatusCode::CREATED {
        let result: IngestResult = actix_web::test::read_body_json(response).await;
        let sbom_id = result.id.strip_prefix("urn:uuid:").unwrap();
        let assignments = read_assignments(&app, sbom_id).await?;
        assert_eq!(assignments.group_ids.len(), expected_assignments);
    }

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_sbom(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let id = ctx
        .ingest_document("spdx/quarkus-bom-3.2.11.Final-redhat-00001.json")
        .await?
        .id
        .to_string();
    let uri = format!("/api/v3/sbom/urn:uuid:{id}");
    let req = TestRequest::get().uri(&uri).to_request();
    let sbom: Value = app.call_and_read_body_json(req).await;
    log::debug!("{sbom:#?}");

    // assert expected fields
    assert_eq!(sbom["id"], format!("urn:uuid:{id}"));
    assert_eq!(sbom["number_of_packages"], 1053);

    // Non-existent UUID -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/urn:uuid:00000000-0000-0000-0000-000000000000")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Non-existent hash -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha256:0000000000000000000000000000000000000000000000000000000000000000")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Invalid identifier (no prefix) -> 404 (not 400)
    let req = TestRequest::get()
        .uri("/api/v3/sbom/not-an-id")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Unsupported prefix -> 404 (not 400)
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha123:abcd")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn filter_packages(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let id = ctx
        .ingest_document("zookeeper-3.9.2-cyclonedx.json")
        .await?
        .id
        .to_string();

    async fn query(app: &impl CallService, id: &str, q: &str) -> PaginatedResults<SbomPackage> {
        let uri = format!(
            "/api/v3/sbom/urn:uuid:{id}/packages?total=true&q={}",
            encode(q)
        );
        let req = TestRequest::get().uri(&uri).to_request();
        app.call_and_read_body_json(req).await
    }

    let result = query(&app, &id, "").await;
    assert_eq!(result.total, Some(41));

    let result = query(&app, &id, "netty-common").await;
    assert_eq!(result.total, Some(1));
    assert_eq!(result.items[0].name, "netty-common");

    let result = query(&app, &id, r"type\=jar").await;
    assert_eq!(result.total, Some(41));

    let result = query(&app, &id, "version=4.1.105.Final").await;
    assert_eq!(result.total, Some(9));

    let result = query(&app, &id, "license=Apache-2.0").await;
    assert_eq!(result.total, Some(35));

    let result = query(&app, &id, "license~GNU Lesser General Public License").await;
    assert_eq!(result.total, Some(2));

    let result = query(
        &app,
        &id,
        "license~Apache-2.0|GNU Lesser General Public License",
    )
    .await;
    assert_eq!(result.total, Some(37));

    let result = query(
        &app,
        &id,
        "license~EPL-1.0|GNU Lesser General Public License",
    )
    .await;
    assert_eq!(result.total, Some(10));

    Ok(())
}

/// Test updating labels
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn update_labels(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    do_update_labels(
        ctx,
        Api::Sbom,
        "quarkus-bom-2.13.8.Final-redhat-00004.json",
        "spdx",
    )
    .await
}

/// Test updating labels, for a document that does not exist
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn update_labels_not_found(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    do_update_labels_not_found(ctx, Api::Sbom, "quarkus-bom-2.13.8.Final-redhat-00004.json").await
}

/// Test deleting an sbom
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn delete_sbom(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let storage = &ctx.storage;
    let result = ctx
        .ingest_document("quarkus-bom-2.13.8.Final-redhat-00004.json")
        .await?;

    let key = StorageKey::try_from(Id::from_str(
        "sha256:488c5d97daed3613746f0c246f4a3d1b26ea52ce43d6bdd33f4219f881a00c07",
    )?)?;
    assert!(storage.retrieve(key.clone()).await?.is_some());

    let response = app
        .call_service(
            TestRequest::delete()
                .uri(&format!("/api/v3/sbom/urn:uuid:{}", result.id.clone()))
                .to_request(),
        )
        .await;

    log::debug!("Code: {}", response.status());
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(storage.retrieve(key).await?.is_none());

    // Deleting again should be idempotent (204, not 404).
    let response = app
        .call_service(
            TestRequest::delete()
                .uri(&format!("/api/v3/sbom/urn:uuid:{}", result.id.clone()))
                .to_request(),
        )
        .await;

    log::debug!("Code: {}", response.status());
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.into_body().try_into_bytes().unwrap().is_empty());

    // Invalid/nonsensical ID should return 204.
    let response = app
        .call_service(
            TestRequest::delete()
                .uri("/api/v3/sbom/blabla")
                .to_request(),
        )
        .await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    Ok(())
}

/// Test deleting sboms in a batch
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn delete_sboms(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    const TASKS: usize = 20;
    let app = caller(ctx).await?;
    let storage = &ctx.storage;
    let [_, id1, id2, id3] = ctx
        .ingest_documents([
            // this advisory refers to many packages in both the Quarkus SBOMs
            "csaf/rhsa-2024-2705.json",
            "spdx/quarkus-bom-3.2.11.Final-redhat-00001.json",
            "spdx/quarkus-bom-3.2.12.Final-redhat-00002.json",
            // this SBOM is totally unrelated with the previous documents
            "ubi9-9.2-755.1697625012.json",
        ])
        .await?
        .into_uuid();

    async fn get_storage_key(
        app: &impl CallService,
        id: &Uuid,
    ) -> Result<StorageKey, anyhow::Error> {
        let uri = format!("/api/v3/sbom/urn:uuid:{id}");
        let req = TestRequest::get().uri(&uri).to_request();
        let sbom = app.call_and_read_body_json::<SbomSummary>(req).await;

        Ok(sbom.source_document.try_into()?)
    }

    let key1 = get_storage_key(&app, &id1).await?;
    assert!(storage.retrieve(key1.clone()).await?.is_some());
    let key2 = get_storage_key(&app, &id2).await?;
    assert!(storage.retrieve(key2.clone()).await?.is_some());
    let key3 = get_storage_key(&app, &id3).await?;
    assert!(storage.retrieve(key3.clone()).await?.is_some());

    async fn count_purls(app: &impl CallService) -> Option<u64> {
        let req = TestRequest::get()
            .uri("/api/v3/purl?total=true")
            .to_request();

        app.call_and_read_body_json::<PaginatedResults<PurlSummary>>(req)
            .await
            .total
    }

    async fn delete<const N: usize>(app: &impl CallService, ids: [&Uuid; N]) -> ServiceResponse {
        let req = TestRequest::delete()
            .uri("/api/v3/sbom")
            .set_json(ids.into_iter().map(|x| Id::Uuid(*x)).collect::<Vec<_>>())
            .to_request();

        app.call_service(req).await
    }

    async fn delete_concurrently<const N: usize>(
        app: &impl CallService,
        ids: [&Uuid; N],
        count: usize,
    ) -> Vec<ServiceResponse> {
        let mut tasks = vec![];

        for _ in 0..count {
            let req = TestRequest::delete()
                .uri("/api/v3/sbom")
                .set_json(ids.into_iter().map(|x| Id::Uuid(*x)).collect::<Vec<_>>())
                .to_request();
            let app_ref = &app;

            tasks.push(async move { app_ref.call_service(req).await });
        }
        join_all(tasks).await
    }

    assert_eq!(count_purls(&app).await, Some(2087));

    // Delete with no input provided
    let response = delete(&app, []).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.into_body().try_into_bytes().unwrap().is_empty());
    // - no purl should be GC'ed (garbage collected)
    assert_eq!(count_purls(&app).await, Some(2087));
    // - check the storage
    assert!(storage.retrieve(key1.clone()).await?.is_some());
    assert!(storage.retrieve(key2.clone()).await?.is_some());
    assert!(storage.retrieve(key3.clone()).await?.is_some());

    // Delete quarkus #1
    let response = delete(&app, [&id1]).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.into_body().try_into_bytes().unwrap().is_empty());
    // - 4 purls should be GC'ed
    assert_eq!(count_purls(&app).await, Some(2083));
    // - check the storage
    assert!(storage.retrieve(key1.clone()).await?.is_none());
    assert!(storage.retrieve(key2.clone()).await?.is_some());
    assert!(storage.retrieve(key3.clone()).await?.is_some());

    // Delete ubi9 and quarkus #1 again, do it concurrently
    let responses = delete_concurrently(&app, [&id1, &id3], TASKS).await;
    assert_eq!(responses.len(), TASKS);
    for response in responses {
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(response.into_body().try_into_bytes().unwrap().is_empty());
    }
    // - 610 purls should be GC'ed
    assert_eq!(count_purls(&app).await, Some(1473));
    // - check the storage
    assert!(storage.retrieve(key1.clone()).await?.is_none());
    assert!(storage.retrieve(key2.clone()).await?.is_some());
    assert!(storage.retrieve(key3.clone()).await?.is_none());

    // Delete quarkus #2, and ubi9 and quarkus #1 again
    let response = delete(&app, [&id2, &id1, &id3]).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.into_body().try_into_bytes().unwrap().is_empty());
    // - 1 purl should be GC'ed
    assert_eq!(count_purls(&app).await, Some(1472));
    // - check the storage
    assert!(storage.retrieve(key1.clone()).await?.is_none());
    assert!(storage.retrieve(key2.clone()).await?.is_none());
    assert!(storage.retrieve(key3.clone()).await?.is_none());

    Ok(())
}

/// Test fetching an sbom
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn download_sbom(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    const FILE: &str = "quarkus-bom-2.13.8.Final-redhat-00004.json";
    let app = caller(ctx).await?;
    let bytes = document_bytes(FILE).await?;
    let result = ctx.ingest_document(FILE).await?;
    let id = result.id.to_string();

    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/urn:uuid:{id}"))
        .to_request();

    let sbom = app.call_and_read_body_json::<SbomSummary>(req).await;
    assert_eq!(sbom.head.id.to_string(), result.id);

    let doc = sbom.source_document;

    let hashes = vec![doc.sha256, doc.sha384, doc.sha512];

    // Verify we can download by all hashes
    for hash in hashes {
        let req = TestRequest::get()
            .uri(&format!("/api/v3/sbom/{hash}/download"))
            .to_request();
        let body = app.call_and_read_body(req).await;
        assert_eq!(bytes, body);
    }

    // Verify we can download by uuid
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/urn:uuid:{id}/download"))
        .to_request();
    let body = app.call_and_read_body(req).await;
    assert_eq!(bytes, body);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_advisories(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let id = ctx
        .ingest_documents([
            "quarkus-bom-2.13.8.Final-redhat-00004.json",
            "csaf/cve-2023-0044.json",
        ])
        .await?[0]
        .id
        .to_string();

    let app = caller(ctx).await?;
    let v: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{id}/advisory"))
                .to_request(),
        )
        .await;

    log::debug!("{v:#?}");

    // assert expected fields
    assert_eq!(v[0]["identifier"], "https://www.redhat.com/#CVE-2023-0044");
    assert_eq!(
        v[0]["status"][0]["scores"],
        json!([{"type": "3.1", "value": 5.3, "severity": "medium", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}])
    );
    // Deprecated average fields must not appear.
    assert_eq!(v[0]["status"][0]["average_score"], Value::Null);
    assert_eq!(v[0]["status"][0]["average_severity"], Value::Null);

    Ok(())
}

/// VEX reconciliation via the SBOM advisory endpoint: the quarkus BOM contains
/// quarkus-vertx-http which cve-2023-0044 marks as affected. A backport VEX
/// declares the BOM's specific version as known_not_affected. Without
/// include_resolved only the affected status is visible; with it, both surface.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_advisories_vex_reconciliation(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let id = ctx
        .ingest_documents([
            "quarkus-bom-2.13.8.Final-redhat-00004.json",
            "csaf/cve-2023-0044.json",
            "csaf/vex-cve-2023-0044-backport.json",
        ])
        .await?[0]
        .id
        .to_string();

    let app = caller(ctx).await?;

    // Default: only affected statuses
    let default_result: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{id}/advisory"))
                .to_request(),
        )
        .await;
    let default_statuses: Vec<&str> = default_result[0]["status"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["status"].as_str())
        .collect();
    assert!(
        default_statuses.iter().all(|s| *s == "affected"),
        "Default should only return affected, got: {default_statuses:?}"
    );

    // With include_resolved=true: backport VEX not_affected status also appears
    let resolved_result: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!(
                    "/api/v3/sbom/urn:uuid:{id}/advisory?include_resolved=true"
                ))
                .to_request(),
        )
        .await;
    let resolved_statuses: Vec<&str> = resolved_result
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|adv| {
            adv["status"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|s| s["status"].as_str())
        })
        .collect();
    assert!(
        !resolved_statuses.is_empty(),
        "include_resolved should return statuses"
    );
    assert!(
        resolved_statuses
            .iter()
            .all(|s| matches!(*s, "affected" | "fixed" | "not_affected")),
        "include_resolved returned an unexpected status, got: {resolved_statuses:?}"
    );
    assert!(
        resolved_statuses
            .iter()
            .any(|s| *s == "fixed" || *s == "not_affected"),
        "include_resolved should include fixed or not_affected statuses, got: {resolved_statuses:?}"
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_advisories_with_deprecated_filtering(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let id = ctx
        .ingest_documents([
            "quarkus-bom-2.13.8.Final-redhat-00004.json",
            "cve/CVE-2024-26308.json",
            // "cve/CVE-2024-26308-updated.json",
        ])
        .await?[0]
        .id
        .to_string();

    let app = caller(ctx).await?;
    let v: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{id}/advisory"))
                .to_request(),
        )
        .await;

    log::debug!("{v:#?}");

    // assert expected fields
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["identifier"], "CVE-2024-26308");
    assert!(v[0]["status"][0]["scores"].as_array().unwrap().is_empty());
    // Deprecated average fields must not appear.
    assert_eq!(v[0]["status"][0]["average_score"], Value::Null);
    assert_eq!(v[0]["status"][0]["average_severity"], Value::Null);

    ctx.ingest_documents(["cve/CVE-2024-26308-updated.json"])
        .await?;

    let v: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom/urn:uuid:{id}/advisory"))
                .to_request(),
        )
        .await;

    // Should only return 1 advisory (the updated, non-deprecated version)
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["identifier"], "CVE-2024-26308");
    // The updated version has CVSS scores, unlike the original
    assert_eq!(
        v[0]["status"][0]["scores"],
        json!([{"type": "3.1", "value": 5.5, "severity": "medium", "vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"}])
    );
    // Deprecated average fields must not appear.
    assert_eq!(v[0]["status"][0]["average_score"], Value::Null);
    assert_eq!(v[0]["status"][0]["average_severity"], Value::Null);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_sboms_by_ingested_time(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    async fn query(app: &impl CallService, q: &str) -> Value {
        let uri = format!(
            "/api/v3/sbom?total=true&q={}&sort={}",
            urlencoding::encode(q),
            urlencoding::encode("ingested:desc")
        );
        let req = TestRequest::get().uri(&uri).to_request();
        app.call_and_read_body_json(req).await
    }
    let app = caller(ctx).await?;

    // Ingest 2 sbom's, capturing the time between each ingestion
    ctx.ingest_document("ubi9-9.2-755.1697625012.json").await?;
    let t = time::OffsetDateTime::now_utc().format(&Rfc3339)?;
    ctx.ingest_document("zookeeper-3.9.2-cyclonedx.json")
        .await?;

    let all = query(&app, "ingested>yesterday").await;
    let ubi = query(&app, &format!("ingested<{t}")).await;
    let zoo = query(&app, &format!("ingested>{t}")).await;

    log::debug!("{all:#?}");

    // assert expected fields
    assert_eq!(all["total"], 2);
    assert_eq!(all["items"][0]["name"], json!("zookeeper"));
    assert_eq!(all["items"][1]["name"], json!("ubi9-container"));
    assert_eq!(ubi["total"], 1);
    assert_eq!(ubi["items"][0]["name"], json!("ubi9-container"));
    assert_eq!(zoo["total"], 1);
    assert_eq!(zoo["items"][0]["name"], json!("zookeeper"));

    Ok(())
}

/// Listing SBOMs sorted by `published` must not fail on SBOMs without a
/// timestamp, and unknown dates must sort last in either direction.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn list_sboms_sort_published_nulls_last(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    ctx.ingest_documents([
        "cyclonedx/application.cdx.json",
        "cyclonedx/rh/latest_filters/rpm/NetworkManager/network_manager_2025-02-17/1.46.0-26.el9_4-product.json",
        "cyclonedx/rh/latest_filters/rpm/NetworkManager/network_manager_2025-04-08/1.46.0-27.el9_4-product.json",
    ])
    .await?;

    for (direction, newer_first) in [("desc", true), ("asc", false)] {
        let uri = format!(
            "/api/v3/sbom?total=true&sort={}",
            encode(&format!("published:{direction}"))
        );
        let request = TestRequest::get().uri(&uri).to_request();
        let response = app.call_service(request).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "sort by published must tolerate an undated SBOM ({direction})"
        );

        let body: Value = actix_web::test::read_body_json(response).await;
        assert_eq!(body["total"], 3);

        let published: Vec<Option<&str>> = body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["published"].as_str())
            .collect();
        assert_eq!(published.len(), 3);

        assert!(
            published[2].is_none(),
            "undated SBOM must sort last ({direction}): {published:?}"
        );

        let (first, second) = (published[0].expect("date"), published[1].expect("date"));
        assert_eq!(
            first > second,
            newer_first,
            "unexpected published order ({direction}): {published:?}"
        );
    }

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_sboms_by_label(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let query = async |total, q| {
        let app = caller(ctx).await.unwrap();
        let uri = format!("/api/v3/sbom?total=true&q={}", encode(q));
        let req = TestRequest::get().uri(&uri).to_request();
        let response: Value = app.call_and_read_body_json(req).await;
        assert_eq!(total, response["total"], "for {q}");
    };
    ctx.ingest_document_as(
        "zookeeper-3.9.2-cyclonedx.json",
        Format::CycloneDX,
        [
            ("type", "cyclonedx"),
            ("source", "test"),
            ("importer", "none"),
            ("file", "zoo.json"),
            ("datasetFile", "none"),
            ("foo", "bar"),
            ("pfx/app.first-name", "jim"),
        ],
    )
    .await?;
    ctx.ingest_document_as(
        "spdx/openssl-3.0.7-18.el9_2.spdx.json",
        Format::SPDX,
        [
            ("type", "spdx"),
            ("source", "test"),
            ("importer", "some"),
            ("file", "openssl.json"),
            ("datasetFile", "zilch"),
            ("foo", "baz"),
            ("pfx/app.first-name", "carlos"),
        ],
    )
    .await?;

    query(0, "labels:type=spdx&labels:type=cyclonedx").await;
    query(0, "labels:type!=spdx&labels:type!=cyclonedx").await;
    query(0, "labels:type!=spdx|cyclonedx").await;
    query(2, "labels:type=spdx|cyclonedx").await;
    query(1, "labels:type!=spdx").await;
    query(1, "labels:type~clone").await;
    query(1, "labels:type=cyclonedx").await;
    query(1, "labels:type=cyclonedx&labels:source=test").await;
    query(
        1,
        "labels:type=cyclonedx&labels:source=test&labels:importer=none",
    )
    .await;
    query(
        1,
        "labels:type=cyclonedx&labels:source=test&labels:importer=none&labels:file=zoo.json",
    )
    .await;
    query(1, "labels:type=cyclonedx&labels:source=test&labels:importer=none&labels:file=zoo.json&labels:datasetFile=none").await;
    query(2, "labels:file>foo.json").await;
    query(1, "labels:file>poo.json").await;
    query(1, "labels:datasetFile<zilch").await;
    query(1, "label:foo=bar").await;
    query(1, "label:type=cyclonedx").await;
    query(2, "label:importer=some|none").await;
    query(1, "label:type!=spdx").await;
    query(1, "labels:type~one&labels:foo>aah").await;
    query(1, "labels:importer~one&label:file~zoo").await;
    query(2, "labels:pfx/app.first-name=carlos|jim").await;

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_sboms_by_package(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let query = async |purl, sort| {
        let app = caller(ctx).await.unwrap();
        let uri = format!(
            "/api/v3/sbom/by-package?total=true&purl={}&sort={}",
            encode(purl),
            encode(sort)
        );
        let request = TestRequest::get().uri(&uri).to_request();
        let response: Value = app.call_and_read_body_json(request).await;
        tracing::debug!(test = "", "{response:#?}");
        response
    };

    // Ingest 2 SBOM's that depend on the same purl
    ctx.ingest_documents(["spdx/simple-ext-a.json", "spdx/simple-ext-b.json"])
        .await?;

    assert_eq!(
        2,
        query("pkg:rpm/redhat/A@0.0.0?arch=src", "").await["total"]
    );
    assert_eq!(
        "simple-a",
        query("pkg:rpm/redhat/A@0.0.0?arch=src", "name:asc").await["items"][0]["name"]
    );
    assert_eq!(
        "simple-b",
        query("pkg:rpm/redhat/A@0.0.0?arch=src", "name:desc").await["items"][0]["name"]
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_sboms_by_array_values(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    ctx.ingest_documents([
        "quarkus-bom-2.13.8.Final-redhat-00004.json",
        "spdx/rhelai1_binary.json",
    ])
    .await?;

    let query = async |expected_count, q| {
        let app = caller(ctx).await.unwrap();
        let uri = format!("/api/v3/sbom?total=true&q={}", encode(q));
        let req = TestRequest::get().uri(&uri).to_request();
        let response: Value = app.call_and_read_body_json(req).await;
        tracing::debug!(test = "", "{response:#?}");
        assert_eq!(expected_count, response["total"], "for {q}");
    };

    query(1, "authors~syft").await;
    query(1, "authors~Product").await;
    query(2, "authors~Product|Tool").await;
    query(1, "suppliers~Red Hat&authors~Red Hat").await;
    query(1, "suppliers=Organization: Red Hat").await;
    query(1, "suppliers!=Organization: Red Hat&authors~syft").await;
    query(0, "authors<ZZZ").await;
    query(2, "authors>ZZZ").await;
    query(2, "organization").await;
    query(1, "tool: syft").await;

    Ok(())
}

/// Verifies that suppliers are correctly extracted for SBOMs using DESCRIBES and DESCRIBED_BY
/// relationships without a documentDescribes fallback.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn spdx_describes_suppliers(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    // Given SBOMs with DESCRIBES-only and DESCRIBED_BY-only relationships
    ctx.ingest_documents([
        "spdx/license-ref-overlap.json",
        "spdx/described-by-supplier.json",
    ])
    .await?;

    let query = async |expected_count, q| {
        let app = caller(ctx).await.unwrap();
        let uri = format!("/api/v3/sbom?total=true&q={}", encode(q));
        let req = TestRequest::get().uri(&uri).to_request();
        let response: Value = app.call_and_read_body_json(req).await;
        tracing::debug!(test = "", "{response:#?}");
        assert_eq!(expected_count, response["total"], "for {q}");
    };

    // Then suppliers from DESCRIBES relationships are populated
    query(1, "suppliers=Organization: Test").await;

    // Then suppliers from DESCRIBED_BY relationships are populated
    query(1, "suppliers=Organization: Test Supplier").await;

    Ok(())
}

async fn test_label(
    ctx: &TrustifyContext,
    query: &str,
    limit: impl Into<Option<u64>>,
    result: Value,
) -> anyhow::Result<()> {
    let app = caller(ctx).await.unwrap();

    let _id = ctx
        .ingest_document("quarkus-bom-2.13.8.Final-redhat-00004.json")
        .await?
        .id
        .to_string();

    let mut uri = format!("/api/v3/sbom-labels?filter_text={}", encode(query));

    if let Some(limit) = limit.into() {
        uri.push_str(&format!("&limit={limit}"));
    }

    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    tracing::debug!(test = "", "{response:#?}");

    assert_eq!(response, result,);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn all_labels(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    test_label(
        ctx,
        "",
        None,
        json!([
            { "key": "source", "value": "TrustifyContext"},
            { "key": "type", "value": "spdx"}
        ]),
    )
    .await?;

    test_label(
        ctx,
        "spdx",
        None,
        json!([
            { "key": "type", "value": "spdx"}
        ]),
    )
    .await?;

    test_label(
        ctx,
        "pd",
        None,
        json!([
            { "key": "type", "value": "spdx"}
        ]),
    )
    .await?;

    test_label(
        ctx,
        "yp",
        None,
        json!([
            { "key": "type", "value": "spdx"}
        ]),
    )
    .await?;

    test_label(ctx, "%", None, json!([])).await?;

    test_label(
        ctx,
        "",
        1u64,
        json!([
            { "key": "source", "value": "TrustifyContext"},
        ]),
    )
    .await?;

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_cbom(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    // First upload it via the normal SBOM endpoint
    let request = TestRequest::post()
        .uri("/api/v3/sbom")
        .set_payload(document_bytes("cyclonedx/cryptographic/keycloak-cbom.json").await?)
        .to_request();
    let response = app.call_service(request).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let result: IngestResult = actix_web::test::read_body_json(response).await;

    // Now fetch the AIBOM we just uploaded by its id
    let id = result.id.to_string();
    let uri = format!("/api/v3/sbom/{id}");

    let req = TestRequest::get().uri(&uri).to_request();
    let sbom: Value = app.call_and_read_body_json(req).await;
    log::debug!("{sbom:#?}");

    // assert expected fields
    assert_eq!(sbom["id"], id);
    assert_eq!(
        sbom["document_id"],
        "urn:uuid:eff8469d-f033-44a5-a53d-f938e6842e58/1"
    );
    assert_eq!(sbom["number_of_packages"], 0);
    let labels = sbom["labels"].as_object().unwrap();
    assert_eq!(labels["kind"], "cbom");
    assert_eq!(labels["type"], "cyclonedx");

    let uri = format!("/api/v3/sbom/{id}/packages?total=true");
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    log::info!("{:#}", json!(response));
    let expected_result = json!({
      "items": [],
      "total": 0
    });
    assert!(expected_result.contains_subset(response.clone()));
    Ok(())
}

/// The `crypto` filter must match any crypto asset (algorithms as well as keys).
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn list_sboms_filtered_by_crypto(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    let request = TestRequest::post()
        .uri("/api/v3/sbom")
        .set_payload(document_bytes("cyclonedx/cryptographic/keycloak-cbom.json").await?)
        .to_request();
    let response = app.call_service(request).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let result: IngestResult = actix_web::test::read_body_json(response).await;
    let id = result.id.to_string();

    // algorithm, key (related-crypto-material), and unknown name
    for (name, expected) in [
        ("ECDH", 1),
        ("key@b627000e-ed4e-449c-acb9-4e9547d6ee93", 1),
        ("does-not-exist", 0),
    ] {
        let uri = format!("/api/v3/sbom?total=true&crypto={name}");
        let req = TestRequest::get().uri(&uri).to_request();
        let response: Value = app.call_and_read_body_json(req).await;
        assert_eq!(response["total"], expected, "crypto={name}: {response:#}");
        if expected > 0 {
            assert_eq!(response["items"][0]["id"], id);
        }
    }

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_aibom_packages(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    // First upload it via the normal SBOM endpoint
    let request = TestRequest::post()
        .uri("/api/v3/sbom")
        .set_payload(
            document_bytes("cyclonedx/ai/ibm-granite_granite-docling-258M_aibom.json").await?,
        )
        .to_request();
    let response = app.call_service(request).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let result: IngestResult = actix_web::test::read_body_json(response).await;

    // Now fetch the AIBOM we just uploaded by its id
    let id = result.id.to_string();
    let uri = format!("/api/v3/sbom/{id}");
    let req = TestRequest::get().uri(&uri).to_request();
    let sbom: Value = app.call_and_read_body_json(req).await;
    log::debug!("{sbom:#?}");

    // assert expected fields
    assert_eq!(sbom["id"], id);
    assert_eq!(sbom["number_of_packages"], 1);
    let labels = sbom["labels"].as_object().unwrap();
    assert_eq!(labels["kind"], "aibom");
    assert_eq!(labels["type"], "cyclonedx");

    let uri = format!("/api/v3/sbom/{id}/packages?total=true");
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    log::info!("{:#}", json!(response));
    let expected_result = json!(
          {
           "items": [
        {
          "id": "pkg:generic/ibm-granite%2Fgranite-docling-258M@1.0",
          "name": "granite-docling-258M",
          "group": null,
          "version": "1.0",
          "purl": [
            {
              "uuid": "b3d8c434-ec9c-592a-91c8-596183beb691",
              "purl": "pkg:generic/ibm-granite%2Fgranite-docling-258M@1.0",
              "base": {
                "uuid": "c28a16be-ec3a-5289-a37c-769330a32905",
                "purl": "pkg:generic/ibm-granite%2Fgranite-docling-258M"
              },
              "version": {
                "uuid": "b3d8c434-ec9c-592a-91c8-596183beb691",
                "purl": "pkg:generic/ibm-granite%2Fgranite-docling-258M@1.0",
                "version": "1.0"
              },
              "qualifiers": {}
            }
          ],
          "cpe": [],
          "licenses": [],
          "licenses_ref_mapping": []
        },
      ],
      "total": 1
    }
    );
    assert!(expected_result.contains_subset(response.clone()));

    let uri = format!(
        "/api/v3/sbom/by-package?purl={}",
        encode("pkg:generic/ibm-granite%2Fgranite-docling-258M@1.0")
    );
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    assert_eq!(
        response["items"][0]["described_by"][0]["id"],
        "pkg:generic/ibm-granite%2Fgranite-docling-258M@1.0"
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn get_aibom_models(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    let id = ctx
        .ingest_document("cyclonedx/ai/ibm-granite_granite-docling-258M_aibom.json")
        .await?
        .id
        .to_string();

    let uri = format!("/api/v3/sbom/{id}/models?total=true&counts=true");
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;
    log::info!("response:\n{:#}", json!(response));
    let expected = json!({
        "items": [
            {
                "id": "pkg:huggingface/ibm-granite/granite-docling-258M@1.0",
                "name": "granite-docling-258M",
                "purls": [
                    {
                        "purl": "pkg:huggingface/ibm-granite/granite-docling-258M@1.0",
                    },
                    {
                        "purl": "pkg:boatymcboatface/ibm-granite/granite-docling-258M@1.0",
                    }
                ],
                "properties": {
                    "version": "1.0.0",
                    "licenses": "apache-2.0",
                    "bomFormat": "CycloneDX",
                    "suppliedBy": "ibm-granite",
                    "specVersion": "1.6",
                    "typeOfModel": "idefics3",
                    "serialNumber": "urn:uuid:ibm-granite-granite-docling-258M",
                    "primaryPurpose": "image-text-to-text",
                },
                "sbom_count": 1,
            },
        ],
        "total": 1
    });
    assert!(response.contains_subset(expected));

    Ok(())
}

#[test_context(TrustifyContext)]
#[rstest]
#[case("hugging", 1)]
#[case("granite", 1)]
#[case("pkg:huggingface/ibm-granite", 1)]
#[case("pkg:huggingface/ibm-granite/granite-docling-258M", 1)]
#[case("pkg:huggingface/ibm-granite/granite-docling-258M@1.0", 1)]
#[case("purl=pkg:huggingface/ibm-granite/granite-docling-258M@1.0", 1)]
#[case("purl~granite", 1)]
#[case("purl:namespace=ibm-granite&purl:version=1.0&purl:type=huggingface", 1)]
#[case("name~granite", 1)]
#[case("name=granite-docling-258M", 1)]
#[case("properties:typeOfModel=idefics3", 1)]
#[case(
    "properties:typeOfModel=idefics3&properties:primaryPurpose=image-text-to-text",
    1
)]
#[case("purl:type=boatymcboatface", 1)]
// negative / no-match queries
#[case("name=non-existent-model-name", 0)]
#[case("purl:type=does-not-exist", 0)]
#[case(
    "properties:typeOfModel=idefics3&properties:primaryPurpose=text-to-image",
    0
)]
#[test_log::test(actix_web::test)]
async fn query_aibom_models(
    ctx: &TrustifyContext,
    #[case] q: &str,
    #[case] count: i64,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    let id = ctx
        .ingest_document("cyclonedx/ai/ibm-granite_granite-docling-258M_aibom.json")
        .await?
        .id
        .to_string();

    let uri = format!("/api/v3/sbom/{id}/models?total=true&q={}", encode(q));
    let req = TestRequest::get().uri(&uri).to_request();
    let response: Value = app.call_and_read_body_json(req).await;

    assert_eq!(response["total"].as_i64(), Some(count), "q: {q}");

    Ok(())
}

#[test_context(TrustifyContext)]
#[rstest]
#[case(None, &["canary-1b-v2", "granite-docling-258M"])]
#[case(Some(""), &["canary-1b-v2", "granite-docling-258M"])]
#[case(Some("thesearenotthedroidsyouarelookingfor"), &[])]
#[case(Some("hugging"), &["canary-1b-v2", "granite-docling-258M"])]
#[case(Some("granite"), &["granite-docling-258M"])]
#[case(Some("pkg:huggingface/ibm-granite"), &["granite-docling-258M"])]
#[case(Some("pkg:huggingface/ibm-granite/granite-docling-258M"), &["granite-docling-258M"])]
#[case(Some("pkg:huggingface/ibm-granite/granite-docling-258M@1.0"), &["granite-docling-258M"])]
#[case(Some("purl=pkg:huggingface/ibm-granite/granite-docling-258M@1.0"), &["granite-docling-258M"])]
#[case(Some("purl~granite"), &["granite-docling-258M"])]
#[case(Some("purl:namespace=ibm-granite&purl:version=1.0&purl:type=huggingface"), &["granite-docling-258M"])]
#[case(Some("name~granite"), &["granite-docling-258M"])]
#[case(Some("name=granite-docling-258M"), &["granite-docling-258M"])]
#[case(Some("properties:typeOfModel=idefics3"), &["granite-docling-258M"])]
#[case(Some("properties:typeOfModel=idefics3&properties:primaryPurpose=image-text-to-text"), &["granite-docling-258M"])]
#[case(Some("purl:type=boatymcboatface"), &["granite-docling-258M"])]
#[case(Some("name=non-existent-model-name"), &[])]
#[case(Some("purl:type=does-not-exist"), &[])]
#[case(Some("properties:typeOfModel=idefics3&properties:primaryPurpose=text-to-image"), &[])]
#[test_log::test(actix_web::test)]
async fn query_all_aibom_models(
    ctx: &TrustifyContext,
    #[case] q: Option<&str>,
    #[case] names: &[&str],
) -> Result<(), anyhow::Error> {
    ctx.ingest_documents([
        "cyclonedx/ai/ibm-granite_granite-docling-258M_aibom.json",
        "cyclonedx/ai/nvidia_canary-1b-v2_aibom.json",
    ])
    .await?;

    let uri = if let Some(q) = q {
        format!("/api/v3/sbom/models?total=true&q={}", encode(q))
    } else {
        "/api/v3/sbom/models?total=true".into()
    };
    let req = TestRequest::get().uri(&uri).to_request();
    let app = caller(ctx).await?;

    #[derive(serde::Deserialize)]
    struct Page<T> {
        total: Option<usize>,
        items: Vec<T>,
    }
    #[derive(serde::Deserialize)]
    struct Summary {
        name: String,
    }

    let response: Page<Summary> = app.call_and_read_body_json(req).await;
    let mut v: Vec<_> = response.items.into_iter().map(|i| i.name).collect();
    v.sort();

    assert_eq!(response.total, Some(names.len()));
    assert_eq!(v, names);

    Ok(())
}

#[test_context(TrustifyContext)]
#[rstest]
#[case::no_filter([], 3)]
#[case::group1([GroupRef::ByName(&["Group 1"])], 2)]
#[case::group2([GroupRef::ByName(&["Group 2"])], 1)]
#[case::both_groups([GroupRef::ByName(&["Group 1"]), GroupRef::ByName(&["Group 2"])], 2)]
#[case::non_existent([GroupRef::ById("00000000-0000-0000-0000-000000000000")], 0)]
#[case::malformed([GroupRef::ById("not-a-uuid")], 0)]
#[case::malformed_and_group1([GroupRef::ById("not-a-uuid"), GroupRef::ByName(&["Group 1"])], 2)]
#[test_log::test(actix_web::test)]
async fn filter_sboms_by_group(
    ctx: &TrustifyContext,
    #[case] groups: impl IntoIterator<Item = GroupRef>,
    #[case] expected_total: u64,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;

    let ids = create_groups(&app, vec![Group::new("Group 1"), Group::new("Group 2")]).await?;

    let sbom1 = ctx
        .ingest_document("zookeeper-3.9.2-cyclonedx.json")
        .await?;
    let sbom2 = ctx
        .ingest_document("quarkus-bom-2.13.8.Final-redhat-00004.json")
        .await?;
    let _sbom3 = ctx.ingest_document("ubi9-9.2-755.1697625012.json").await?;

    UpdateAssignments::new(&sbom1.id)
        .group_ids(vec![locate_id(&ids, ["Group 1"])])
        .execute(&app)
        .await?;

    UpdateAssignments::new(&sbom2.id)
        .group_ids(vec![
            locate_id(&ids, ["Group 1"]),
            locate_id(&ids, ["Group 2"]),
        ])
        .execute(&app)
        .await?;

    let query = resolve_group_refs(&ids, groups);
    let uri = format!("/api/v3/sbom?total=true&{query}");
    log::info!("URI: {uri}");
    let req = TestRequest::get().uri(&uri).to_request();

    let result = app.call_service(req).await;
    let status = result.status();
    let body = read_body(result).await;

    log::info!("Body: {:?}", str::from_utf8(&body));

    assert_eq!(StatusCode::OK, status);

    let result: PaginatedResults<Value> = serde_json::from_slice(&body).unwrap();

    assert_eq!(result.total, Some(expected_total));

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn packages_by_hash(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let result = ctx
        .ingest_document("zookeeper-3.9.2-cyclonedx.json")
        .await?;
    let id = result.id.to_string();

    // Fetch summary to get hashes
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/urn:uuid:{id}"))
        .to_request();
    let sbom: Value = app.call_and_read_body_json(req).await;
    let sha256 = sbom["sha256"].as_str().unwrap();

    // Fetch packages by UUID
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/urn:uuid:{id}/packages?total=true"))
        .to_request();
    let by_uuid: Value = app.call_and_read_body_json(req).await;

    // Fetch packages by SHA-256
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/{sha256}/packages?total=true"))
        .to_request();
    let by_hash: Value = app.call_and_read_body_json(req).await;

    // Results should match
    assert_eq!(by_uuid["total"], by_hash["total"]);
    assert!(by_uuid["total"].as_u64().unwrap() > 0);

    // Non-existent hash -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha256:0000000000000000000000000000000000000000000000000000000000000000/packages")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Invalid identifier (no prefix) -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/not-an-id/packages")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Unsupported prefix -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha123:abcd/packages")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Bad query parameter -> 400 (query errors remain bad requests)
    let req = TestRequest::get()
        .uri(&format!(
            "/api/v3/sbom/urn:uuid:{id}/packages?sort=nonexistent_column:asc"
        ))
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::BAD_REQUEST, response.status());

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn related_by_hash(ctx: &TrustifyContext) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let result = ctx
        .ingest_document("zookeeper-3.9.2-cyclonedx.json")
        .await?;
    let id = result.id.to_string();

    // Fetch summary to get hashes
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/urn:uuid:{id}"))
        .to_request();
    let sbom: Value = app.call_and_read_body_json(req).await;
    let sha256 = sbom["sha256"].as_str().unwrap();

    // Fetch related by UUID
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/urn:uuid:{id}/related"))
        .to_request();
    let by_uuid: Value = app.call_and_read_body_json(req).await;

    // Fetch related by SHA-256
    let req = TestRequest::get()
        .uri(&format!("/api/v3/sbom/{sha256}/related"))
        .to_request();
    let by_hash: Value = app.call_and_read_body_json(req).await;

    // Results should match
    assert_eq!(by_uuid["total"], by_hash["total"]);

    // Non-existent hash -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha256:0000000000000000000000000000000000000000000000000000000000000000/related")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Invalid identifier (no prefix) -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/not-an-id/related")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Unsupported prefix -> 404
    let req = TestRequest::get()
        .uri("/api/v3/sbom/sha123:abcd/related")
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::NOT_FOUND, response.status());

    // Bad query parameter -> 400 (query errors remain bad requests)
    let req = TestRequest::get()
        .uri(&format!(
            "/api/v3/sbom/urn:uuid:{id}/related?sort=nonexistent_column:asc"
        ))
        .to_request();
    let response = app.call_service(req).await;
    assert_eq!(StatusCode::BAD_REQUEST, response.status());

    Ok(())
}

fn ds6_docs() -> Result<Vec<PathBuf>, anyhow::Error> {
    let ds6_dir = trustify_test_context::absolute("../datasets/ds6")?;
    anyhow::ensure!(
        ds6_dir.exists(),
        "DS6 dataset not found at {ds6_dir:?}. Run 'make ds6' in etc/datasets/"
    );
    let mut docs = Vec::new();
    for entry in walkdir::WalkDir::new(&ds6_dir) {
        let entry = entry?;
        if entry.file_type().is_file() {
            docs.push(entry.into_path());
        }
    }
    Ok(docs)
}

/// Verify the optional `?advisories=true` enrichment on the SBOM list endpoint.
///
/// The `expected` array contains the expected `advisories` value for each SBOM,
/// sorted alphabetically by SBOM name.
#[test_context(TrustifyContext)]
#[rstest]
// Without ?advisories param, the field should be absent from the response
#[case::without_param(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json"],
    false,
    "",
    json!([null]),
)]
// With ?advisories=true but no matching advisory data, the field is present but empty
#[case::no_advisory_data(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json"],
    true,
    "",
    json!([{}]),
)]
// CSAF advisory with CVSS 5.3 produces a medium severity count
#[case::medium_severity(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "csaf/cve-2023-0044.json"],
    true,
    "",
    json!([{"medium": 1}]),
)]
// CVE without CVSS scores maps to unknown severity
#[case::unknown_severity(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "cve/CVE-2024-26308.json"],
    true,
    "",
    json!([{"unknown": 1}]),
)]
// Multiple CVSS versions (v2 low + v3.1 medium) should pick the highest severity
#[case::multi_score_highest_wins(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "csaf/cve-2023-0044-multi-score.json"],
    true,
    "",
    json!([{"medium": 1}]),
)]
// Multiple severities from different advisories for the same SBOM
#[case::multiple_severities(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "csaf/cve-2023-0044.json", "cve/CVE-2024-26308.json"],
    true,
    "",
    json!([{"medium": 1, "unknown": 1}]),
)]
// Multiple SBOMs: only one matches the advisory (sorted by name: quarkus, zookeeper)
#[case::multiple_sboms_one_match(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "zookeeper-3.9.2-cyclonedx.json", "csaf/cve-2023-0044.json"],
    true,
    "",
    json!([{"medium": 1}, {}]),
)]
// Multiple SBOMs: both match different advisories with different severities
#[case::multiple_sboms_both_match(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "zookeeper-3.9.2-cyclonedx.json", "csaf/cve-2023-0044.json", "csaf/cve-2099-0001.json"],
    true,
    "",
    json!([{"medium": 1}, {"high": 1}]),
)]
// Two advisories for the same CVE should deduplicate to a single count
#[case::dedup_same_cve_across_advisories(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "csaf/cve-2023-0044.json", "csaf/advisory-dedup/cve-2023-0044-second-advisory.json"],
    true,
    "",
    json!([{"medium": 1}]),
)]
// An advisory without CVSS scores should not mask a real score from another advisory
#[case::unknown_does_not_mask_real_score(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "csaf/cve-2023-0044.json", "csaf/advisory-dedup/cve-2023-0044-no-score.json"],
    true,
    "",
    json!([{"medium": 1}]),
)]
// PURLs overlap but CPE contexts don't (quarkus:2.13 vs quarkus:3.2) — should exclude
#[case::purl_cpe_context_mismatch(
    &["quarkus-bom-2.13.8.Final-redhat-00004.json", "csaf/rhsa-2024-2705.json"],
    true,
    "",
    json!([{}]),
)]
// DS6 dataset: full UI e2e test data validates exact severity counts for quarkus-bom
#[case::ds6_quarkus_severity(
    ds6_docs().expect("DS6 dataset required"),
    true,
    "quarkus-bom",
    json!([{"high": 2, "medium": 13, "low": 1}]),
)]
#[test_log::test(actix_web::test)]
async fn list_sboms_advisory_summary(
    ctx: &TrustifyContext,
    #[case] docs: impl IntoIterator<Item = impl AsRef<Path>>,
    #[case] advisories_param: bool,
    #[case] q: &str,
    #[case] expected: Value,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    ctx.ingest_documents(docs).await?;

    let advisories_query = if advisories_param {
        "&advisories=true"
    } else {
        ""
    };
    let q_param = if q.is_empty() {
        String::new()
    } else {
        format!("&q={}", encode(q))
    };
    let uri = format!("/api/v3/sbom?sort=name{advisories_query}{q_param}");
    let response: Value = app
        .call_and_read_body_json(TestRequest::get().uri(&uri).to_request())
        .await;

    let items = response["items"]
        .as_array()
        .expect("items should be an array");
    let actual = items
        .iter()
        .map(|i| i["advisories"].clone())
        .collect::<Vec<_>>();
    assert_eq!(Value::Array(actual), expected);

    Ok(())
}

#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_from_group_query_including_descendants(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    let groups = create_groups(
        &app,
        vec![Group::new("generation-parent").group("generation-child")],
    )
    .await?;
    let parent_id = locate_id(&groups, ["generation-parent"]);
    let child_id = locate_id(&groups, ["generation-parent", "generation-child"]);

    let upload = TestRequest::post()
        .uri(&format!("/api/v3/sbom?group={child_id}"))
        .set_payload(document_bytes("spdx/simple.json").await?)
        .to_request();
    let response = app.call_service(upload).await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let normal_list: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("/api/v3/sbom?group={parent_id}"))
                .to_request(),
        )
        .await;
    assert!(
        normal_list["items"]
            .as_array()
            .expect("items array")
            .is_empty()
    );

    let request = TestRequest::get()
        .uri(&format!(
            "/api/v3/sbom?group={parent_id}&include_group_descendants=true&generate_sbom=true&source_format=spdx"
        ))
        .to_request();
    let response = app.call_service(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(actix_web::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/spdx+json")
    );
    let body = read_body(response).await;
    let generated: Value = serde_json::from_slice(&body)?;
    assert_eq!(generated["spdxVersion"], "SPDX-2.3");
    assert_eq!(generated["SPDXID"], "SPDXRef-DOCUMENT");
    assert!(
        !generated["packages"]
            .as_array()
            .expect("packages array")
            .is_empty()
    );
    assert!(
        generated["packages"]
            .as_array()
            .expect("packages array")
            .iter()
            .any(|package| package["name"] == "A")
    );

    let excluded = TestRequest::get()
        .uri(&format!(
            "/api/v3/sbom?group={parent_id}&include_group_descendants=true&generate_sbom=true&source_format=cyclonedx"
        ))
        .to_request();
    let response = app.call_service(excluded).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    Ok(())
}

#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_resolves_uuid_bom_links_and_preserves_sha3(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    ctx.ingest_documents([
        "cyclonedx/sbom-generation/uuid-link-source.json",
        "cyclonedx/sbom-generation/uuid-link-target.json",
    ])
    .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=cyclonedx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("X-Trustify-SBOM-Incomplete")
            .and_then(|value| value.to_str().ok()),
        Some("false")
    );

    let generated: Value = serde_json::from_slice(&read_body(response).await)?;
    let packages = generated["packages"].as_array().expect("packages array");
    assert!(packages.iter().any(|package| {
        package["name"] == "target-package"
            && package["checksums"].as_array().is_some_and(|checksums| {
                checksums
                    .iter()
                    .any(|checksum| checksum["algorithm"] == "SHA3-256")
            })
    }));
    let source = packages
        .iter()
        .find(|package| package["name"] == "source-package")
        .expect("source package");
    let target = packages
        .iter()
        .find(|package| package["name"] == "target-package")
        .expect("target package");
    assert!(
        generated["relationships"]
            .as_array()
            .is_some_and(|relations| {
                relations.iter().any(|relation| {
                    relation["spdxElementId"] == source["SPDXID"]
                        && relation["relationshipType"] == "DEPENDS_ON"
                        && relation["relatedSpdxElement"] == target["SPDXID"]
                })
            })
    );

    Ok(())
}

/// Checks that generated timestamps use the whole-second form required by SPDX 2.3.
/// Why: SPDX validators and consumers reject fractional seconds, so the document
/// cannot be consumed as valid SPDX 2.3 while they are present.
/// Expected: `creationInfo.created` and every `annotationDate` match `YYYY-MM-DDThh:mm:ssZ`.
/// Currently: they carry fractional seconds, e.g. `2026-11-18T14:25:37.992206543Z`
/// (the test stops at `annotationDate`; `created` is the same value).
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_emits_whole_second_timestamps(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    // The product and component describe the same checksummed package under
    // different names, so the aggregate document carries a diagnostic annotation.
    ctx.ingest_documents([
        "cyclonedx/rh/node-id-collision/product.json",
        "cyclonedx/rh/node-id-collision/component.json",
        "cyclonedx/rh/node-id-collision/decoy.json",
    ])
    .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=cyclonedx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    // SPDX 2.3 requires `YYYY-MM-DDThh:mm:ssZ`; fractional seconds are not valid.
    let whole_second = Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")?;

    let annotations = generated["annotations"]
        .as_array()
        .expect("incomplete document should carry annotations");
    assert!(!annotations.is_empty());
    for annotation in annotations {
        let date = annotation["annotationDate"]
            .as_str()
            .expect("annotationDate");
        assert!(
            whole_second.is_match(date),
            "annotationDate is not a whole-second SPDX timestamp: {date}"
        );
    }

    let created = generated["creationInfo"]["created"]
        .as_str()
        .expect("creationInfo.created");
    assert!(
        whole_second.is_match(created),
        "creationInfo.created is not a whole-second SPDX timestamp: {created}"
    );

    Ok(())
}

/// Checks that packages containing file nodes are marked as analyzed, and carry
/// the fields SPDX 2.3 requires with `filesAnalyzed: true`.
/// Why: `filesAnalyzed: false` alongside CONTAINS edges to files is contradictory:
/// consumers cannot tell whether the file list is exhaustive or verified, and SPDX
/// conformance checks fail. When `filesAnalyzed` is true the spec also requires
/// `packageVerificationCode` and `licenseInfoFromFiles`, which consumers rely on
/// for integrity verification and file-level licensing.
/// Expected: such packages set `filesAnalyzed: true`, `packageVerificationCode`
/// and `licenseInfoFromFiles`.
/// Currently: every package is hardcoded to `filesAnalyzed: false`; for example
/// `SPDXRef-Package-5 CONTAINS SPDXRef-File-2` is emitted with `filesAnalyzed: false`.
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_marks_packages_that_contain_files_as_analyzed(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    ctx.ingest_documents(["spdx/issue-552.json"]).await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=spdx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    let packages = generated["packages"].as_array().expect("packages array");
    let files: HashSet<&str> = generated["files"]
        .as_array()
        .expect("files array")
        .iter()
        .filter_map(|file| file["SPDXID"].as_str())
        .collect();
    assert!(!files.is_empty(), "fixture should contain file nodes");

    let mut contains_file = 0;
    for relationship in generated["relationships"]
        .as_array()
        .expect("relationships array")
    {
        if relationship["relationshipType"] != "CONTAINS" {
            continue;
        }
        let (Some(element), Some(related)) = (
            relationship["spdxElementId"].as_str(),
            relationship["relatedSpdxElement"].as_str(),
        ) else {
            continue;
        };
        if !files.contains(related) {
            continue;
        }
        contains_file += 1;
        let package = packages
            .iter()
            .find(|package| package["SPDXID"] == element)
            .unwrap_or_else(|| {
                panic!("CONTAINS source {element} is not a package in the generated document")
            });
        assert_eq!(
            package["filesAnalyzed"], true,
            "package {element} CONTAINS file {related} but filesAnalyzed is false"
        );
    }
    assert!(
        contains_file > 0,
        "fixture should produce CONTAINS relationships from a package to a file"
    );

    // SPDX 2.3 requires this information whenever filesAnalyzed is true.
    for package in packages {
        if package["filesAnalyzed"] == true {
            assert!(
                package["packageVerificationCode"].is_object(),
                "package {} has filesAnalyzed=true without packageVerificationCode",
                package["SPDXID"]
            );
            assert!(
                package["licenseInfoFromFiles"].is_array(),
                "package {} has filesAnalyzed=true without licenseInfoFromFiles",
                package["SPDXID"]
            );
        }
    }

    Ok(())
}

/// Checks licenses are validated against the SPDX license list, not just its grammar.
/// Why: emitting a non-SPDX identifier as `licenseDeclared` makes the document
/// non-conformant and misleads downstream license scanners into treating it as a
/// real SPDX license; SPDX's sanctioned representation for unknown text is
/// `NOASSERTION`, or a `LicenseRef` plus a diagnostic.
/// Expected: `pubkey` (a real RPM license name, grammar-valid but not an SPDX ID)
/// degrades to `NOASSERTION` or `LicenseRef-*`, and the document is marked incomplete.
/// Currently: `licenseDeclared` is emitted verbatim as `pubkey`.
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_degrades_unknown_licenses_to_noassertion(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    // This image SBOM declares the RPM license name `pubkey` for gpg-pubkey.
    // It parses as an SPDX license identifier but is not on the SPDX license list.
    ctx.ingest_documents(["cyclonedx/rh/latest_filters/TC-2677/D52B5B9527D4447.json"])
        .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=cyclonedx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let incomplete = response
        .headers()
        .get("X-Trustify-SBOM-Incomplete")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    // Incompleteness is signalled through this header and the document
    // annotations, as it already is for unresolved external links. An unknown
    // license identifier must follow the same mechanism.
    assert_eq!(
        incomplete.as_deref(),
        Some("true"),
        "an unknown license identifier must be reported as an incomplete diagnostic"
    );
    assert!(
        generated["annotations"].is_array(),
        "an incomplete document must carry annotations describing its diagnostics"
    );

    let packages: Vec<_> = generated["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter(|package| package["name"] == "gpg-pubkey")
        .collect();
    assert!(!packages.is_empty(), "fixture should contain gpg-pubkey");

    for package in packages {
        let declared = package["licenseDeclared"]
            .as_str()
            .expect("licenseDeclared");
        assert!(
            declared == "NOASSERTION" || declared.starts_with("LicenseRef-"),
            "unknown license identifier `pubkey` was emitted verbatim as licenseDeclared: {declared}"
        );
    }

    Ok(())
}

/// Checks that a source package supplier survives composition into the document.
/// Why: supplier is provenance; collapsing it to `NOASSERTION` loses who built or
/// shipped the package, which consumers use for origin and vulnerability
/// attribution. SPDX accepts the `Organization:`/`Person:` form (or `NOASSERTION`).
/// Expected: `shared-lib` keeps its `Red Hat` supplier, represented as
/// `Organization: Red Hat` per SPDX 2.3.
/// Currently: the supplier is discarded and emitted as `NOASSERTION`.
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_preserves_package_supplier(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    ctx.ingest_documents(["cyclonedx/rh/node-id-collision/product.json"])
        .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=cyclonedx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    let package = generated["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .find(|package| package["name"] == "shared-lib")
        .expect("shared-lib package");
    // SPDX 2.3 requires a `Person:`, `Organization:`, or `NOASSERTION` supplier.
    assert_eq!(
        package["supplier"], "Organization: Red Hat",
        "the source package supplier was discarded"
    );

    Ok(())
}

/// Checks that every `LicenseRef-*` used in the document is defined in
/// `hasExtractedLicensingInfos`, as SPDX 2.3 requires.
/// Why: a `LicenseRef-*` is only a pointer; without its definition the license text
/// is unresolvable, so consumers cannot determine the package's actual license and
/// the document is non-conformant.
/// Expected: each used identifier appears in that section with the source definition.
/// Currently: `LicenseRef-0`…`LicenseRef-9` and
/// `LicenseRef-GPL-2.0-with-classpath-exception` are used, but the section is absent.
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_defines_every_license_ref_it_uses(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    // The Quarkus BOMs carry `LicenseRef-*` identifiers plus the
    // `hasExtractedLicensingInfos` section that defines them.
    ctx.ingest_documents(["spdx/quarkus-bom-3.2.11.Final-redhat-00001.json"])
        .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=spdx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    let license_ref = Regex::new(r"LicenseRef-[A-Za-z0-9.-]+")?;
    let mut used = HashSet::new();
    for package in generated["packages"].as_array().expect("packages array") {
        for field in ["licenseDeclared", "licenseConcluded"] {
            if let Some(text) = package[field].as_str() {
                used.extend(license_ref.find_iter(text).map(|m| m.as_str().to_string()));
            }
        }
    }
    for file in generated["files"].as_array().expect("files array") {
        for license in file["licenseInfoInFiles"].as_array().into_iter().flatten() {
            if let Some(text) = license.as_str() {
                used.extend(license_ref.find_iter(text).map(|m| m.as_str().to_string()));
            }
        }
    }
    assert!(
        !used.is_empty(),
        "fixture should cause the generated document to use LicenseRef identifiers"
    );

    let defined: HashSet<String> = generated["hasExtractedLicensingInfos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|info| info["licenseId"].as_str())
        .map(ToOwned::to_owned)
        .collect();
    let mut missing: Vec<_> = used.difference(&defined).cloned().collect();
    missing.sort();
    assert!(
        missing.is_empty(),
        "generated document uses {missing:?} without defining them in hasExtractedLicensingInfos"
    );

    Ok(())
}

/// Checks that colliding `LicenseRef-*` identifiers from different source SBOMs
/// are renumbered rather than merged by identifier.
/// Why: `LicenseRef-*` identifiers are document-local, so every source numbers
/// them independently and two sources routinely define `LicenseRef-0`
/// differently. Keeping the source identifiers would make a package from one
/// source cite the other source's licence text — a valid-looking document that
/// states the wrong licence. These two fixtures both define `LicenseRef-0`, with
/// different texts.
/// Expected: both definitions survive under distinct identifiers, and every
/// reference still resolves.
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_renumbers_colliding_license_refs(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    ctx.ingest_documents(["spdx/mtv-2.6.json", "spdx/SATELLITE-6.15-RHEL-8.json"])
        .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=spdx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    let license_ref = Regex::new(r"LicenseRef-[A-Za-z0-9.-]+")?;
    let mut used = HashSet::new();
    for package in generated["packages"].as_array().expect("packages array") {
        for field in ["licenseDeclared", "licenseConcluded"] {
            if let Some(text) = package[field].as_str() {
                used.extend(license_ref.find_iter(text).map(|m| m.as_str().to_string()));
            }
        }
    }
    assert!(
        !used.is_empty(),
        "fixture should cause the generated document to use LicenseRef identifiers"
    );

    let definitions: Vec<(&str, &str)> = generated["hasExtractedLicensingInfos"]
        .as_array()
        .expect("hasExtractedLicensingInfos array")
        .iter()
        .filter_map(|info| Some((info["licenseId"].as_str()?, info["extractedText"].as_str()?)))
        .collect();

    let defined: HashSet<&str> = definitions.iter().map(|(id, _)| *id).collect();
    let mut missing: Vec<_> = used
        .iter()
        .map(String::as_str)
        .filter(|id| !defined.contains(id))
        .collect();
    missing.sort_unstable();
    assert!(
        missing.is_empty(),
        "generated document uses {missing:?} without defining them in hasExtractedLicensingInfos"
    );

    // The definition a package's licence field points at must be the one its own
    // source asserted. `mtv-operator-bundle` comes only from mtv-2.6, where
    // `LicenseRef-0` is Apache License 2.0; `qpid-proton` comes only from
    // SATELLITE-6.15-RHEL-8, where `LicenseRef-0` is ASL 2.0. Merging by source
    // identifier instead of renumbering makes both cite whichever text arrived
    // first, which these assertions catch.
    for (package, expected_text) in [
        ("mtv-operator-bundle", "Apache License 2.0"),
        ("qpid-proton", "ASL 2.0"),
    ] {
        let package = generated["packages"]
            .as_array()
            .expect("packages array")
            .iter()
            .find(|candidate| candidate["name"] == package)
            .unwrap_or_else(|| panic!("package {package} missing from the generated document"));
        let declared = package["licenseDeclared"]
            .as_str()
            .expect("licenseDeclared");
        let identifier = license_ref
            .find(declared)
            .map(|matched| matched.as_str())
            .unwrap_or_else(|| panic!("{declared} is not a LicenseRef"));
        let (_, text) = definitions
            .iter()
            .find(|(id, _)| *id == identifier)
            .unwrap_or_else(|| panic!("{identifier} is not defined"));
        assert!(
            text.contains(expected_text),
            "package points at the licence text of another source: expected `{expected_text}`, got `{text}`"
        );
    }

    Ok(())
}

/// Checks how licence assertions combine when two source SBOMs describe the same
/// package.
/// Why: `LicenseRef-*` identifiers are document-local, so equality of the source
/// identifier says nothing about equality of the licence. Two sources can use
/// different identifiers for the same text (which must not count as a
/// disagreement), or the same identifier for different texts (which must).
/// Expected: `same-text` publishes one reference to the shared definition;
/// `conflict` publishes `NOASSERTION`, and its comment cites both definitions,
/// which are present in `hasExtractedLicensingInfos`.
#[cfg(feature = "sbom_generation")]
#[test_context(TrustifyContext)]
#[test_log::test(actix_web::test)]
async fn generate_spdx_merges_license_refs_by_text(
    ctx: &TrustifyContext,
) -> Result<(), anyhow::Error> {
    let app = caller(ctx).await?;
    ctx.ingest_documents([
        "spdx/sbom-generation/license-ref-a.json",
        "spdx/sbom-generation/license-ref-b.json",
    ])
    .await?;

    let response = app
        .call_service(
            TestRequest::get()
                .uri("/api/v3/sbom?generate_sbom=true&source_format=spdx")
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let generated: Value = serde_json::from_slice(&read_body(response).await)?;

    let definitions: HashMap<&str, &str> = generated["hasExtractedLicensingInfos"]
        .as_array()
        .expect("hasExtractedLicensingInfos array")
        .iter()
        .filter_map(|info| Some((info["licenseId"].as_str()?, info["extractedText"].as_str()?)))
        .collect();
    let package = |name: &str| {
        let matches: Vec<&Value> = generated["packages"]
            .as_array()
            .expect("packages array")
            .iter()
            .filter(|candidate| candidate["name"] == name)
            .collect();
        assert_eq!(matches.len(), 1, "{name} should be one merged package");
        matches[0]
    };

    let same_text = package("same-text")["licenseDeclared"]
        .as_str()
        .expect("licenseDeclared");
    assert_eq!(
        definitions.get(same_text).copied(),
        Some("Acme Public Licence text"),
        "same-text should cite the shared definition, got `{same_text}`"
    );

    let conflict = package("conflict");
    assert_eq!(conflict["licenseDeclared"], "NOASSERTION");
    let comment = conflict["comment"].as_str().expect("comment");
    let license_ref = Regex::new(r"LicenseRef-[A-Za-z0-9.-]+")?;
    let mut cited: Vec<&str> = license_ref
        .find_iter(comment)
        .filter_map(|id| definitions.get(id.as_str()).copied())
        .collect();
    cited.sort_unstable();
    assert_eq!(
        cited,
        ["Alpha licence text", "Beta licence text"],
        "comment should cite both definitions: {comment}"
    );

    Ok(())
}
