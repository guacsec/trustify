use super::tls_test::MockServer;
use super::*;
use crate::{
    model::{ImporterConfiguration, auth::CredentialConfig},
    runner::http::sha256_hex,
};
use test_context::test_context;
use test_log::test;
use trustify_common::db::ReadWrite;
use trustify_test_context::TrustifyContext;
use wiremock::{
    Mock, MockBuilder, ResponseTemplate,
    matchers::{body_string, header, method, path, query_param},
};

const SBOM: &str = include_str!("../../../../../etc/test-data/cyclonedx/decompress/simple.json");
const SECOND_SBOM: &str = include_str!("../../../../../etc/test-data/cyclonedx/simple-ext-a.json");
const ADVISORY: &str = include_str!("../../../../../etc/test-data/osv/GHSA-2ccf-ffrj-m4qw.json");

fn runner(ctx: &TrustifyContext) -> ImportRunner {
    ImportRunner {
        db: ReadWrite::new(ctx.db.clone()),
        storage: ctx.storage.clone().into(),
        working_dir: None,
        analysis: None,
        credential_config: CredentialConfig::default(),
    }
}

fn configuration(server: &MockServer, kind: &str) -> Value {
    json!({ "trustify": {
        "source": format!("{}/source/", server.uri()),
        "type": kind,
        "period": "1m",
        "labels": { "replica": "test" }
    } })
}

fn parse_configuration(value: Value) -> anyhow::Result<TrustifyImporter> {
    match serde_json::from_value(value)? {
        ImporterConfiguration::Trustify(config) => Ok(config),
        _ => anyhow::bail!("expected a Trustify importer"),
    }
}

fn item(id_field: &str, id: Uuid, bytes: &str) -> Value {
    json!({
        id_field: id.urn().to_string(),
        "sha256": format!("sha256:{}", sha256_hex(bytes.as_bytes())),
        "size": bytes.len(),
        "ingested": "2025-01-01T10:00:00Z",
        "labels": { "origin": "ignore" }
    })
}

fn list(resource: &str, sort: &str, query: &str, page_size: u64) -> MockBuilder {
    Mock::given(method("GET"))
        .and(path(resource))
        .and(query_param("q", query))
        .and(query_param("sort", sort))
        .and(query_param("limit", page_size.to_string()))
}

fn document(resource: &str, id: Uuid) -> MockBuilder {
    Mock::given(method("GET")).and(path(format!("{resource}/{}/download", id.urn())))
}

#[test(tokio::test)]
async fn configuration_validates_and_round_trips_settings() -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let mut value = configuration(&server, "sbom");
    let parsed = parse_configuration(value.clone())?;
    assert_eq!(parsed.overlap(), time::Duration::hours(1));
    assert_eq!(parsed.timeout(), Duration::from_secs(30));
    assert_eq!(parsed.page_size.get(), 100);
    let mut invalid_page = value.clone();
    invalid_page["trustify"]["pageSize"] = json!(0);
    assert!(parse_configuration(invalid_page).is_err());
    for field in ["overlap", "timeout"] {
        for invalid in ["0s", "-1h"] {
            let mut invalid_config = value.clone();
            invalid_config["trustify"][field] = json!(invalid);
            assert!(parse_configuration(invalid_config).is_err());
        }
    }
    value["trustify"]["overlap"] = json!("1h 30m");
    value["trustify"]["timeout"] = json!("500ms");
    let parsed = parse_configuration(value)?;
    assert_eq!(parsed.overlap(), time::Duration::minutes(90));
    assert_eq!(parsed.timeout(), Duration::from_millis(500));
    let output = serde_json::to_value(ImporterConfiguration::Trustify(parsed.clone()))?;
    assert_eq!(parse_configuration(output)?, parsed);
    Ok(())
}

#[test(tokio::test)]
async fn source_read_honors_configured_timeout() -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let mut config = configuration(&server, "sbom");
    config["trustify"]["timeout"] = json!("200ms");
    let config = parse_configuration(config)?;
    list("/source/api/v3/sbom", "sbom_id", "", 100)
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "items": [] }))
                .set_delay(Duration::from_secs(1)),
        )
        .mount(&server)
        .await;

    let mut source = Source::new(&config, &CredentialConfig::default()).await?;
    assert!(matches!(
        source.list("", None).await,
        Err(Error::Http(error)) if error.is_timeout()
    ));
    Ok(())
}

#[test(tokio::test)]
async fn source_follows_redirects() -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let config = parse_configuration(configuration(&server, "sbom"))?;
    list("/source/api/v3/sbom", "sbom_id", "", 100)
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/redirected"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/redirected"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [] })))
        .expect(1)
        .mount(&server)
        .await;

    let mut source = Source::new(&config, &CredentialConfig::default()).await?;
    assert!(source.list("", None).await?.is_empty());
    Ok(())
}

#[test(tokio::test)]
async fn source_rejects_plain_http_and_downgrade_redirects() -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let http = wiremock::MockServer::start().await;
    let mut config = configuration(&server, "sbom");
    config["trustify"]["source"] = json!(http.uri());
    let insecure = parse_configuration(config)?;
    assert!(matches!(
        Source::new(&insecure, &CredentialConfig::default()).await,
        Err(Error::Url("source"))
    ));

    let mut config = configuration(&server, "sbom");
    config["trustify"]["oidc"] = json!({
        "issuerUrl": http.uri(),
        "clientId": "client",
        "clientSecret": { "type": "inline", "value": "secret" }
    });
    let insecure = parse_configuration(config)?;
    assert!(matches!(
        Source::new(&insecure, &CredentialConfig::default()).await,
        Err(Error::Url("OIDC issuer"))
    ));

    list("/source/api/v3/sbom", "sbom_id", "", 100)
        .respond_with(ResponseTemplate::new(302).insert_header("location", http.uri()))
        .expect(1)
        .mount(&server)
        .await;
    let config = parse_configuration(configuration(&server, "sbom"))?;
    let mut source = Source::new(&config, &CredentialConfig::default()).await?;
    assert!(source.list("", None).await.is_err());
    assert!(
        http.received_requests()
            .await
            .is_some_and(|requests| requests.is_empty())
    );
    Ok(())
}

#[test(tokio::test)]
async fn oidc_http_opt_in_allows_tokens_but_rejects_http_source() -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let http = wiremock::MockServer::start().await;
    let issuer = format!("{}/issuer", http.uri());
    let mut config = configuration(&server, "sbom");
    config["trustify"]["oidc"] = json!({
        "issuerUrl": issuer,
        "clientId": "client",
        "clientSecret": { "type": "inline", "value": "secret" },
        "allowHttp": true
    });
    let mut insecure_source = config.clone();
    insecure_source["trustify"]["source"] = json!(http.uri());
    let insecure_source = parse_configuration(insecure_source)?;
    let credentials = CredentialConfig::default();
    assert!(matches!(
        Source::new(&insecure_source, &credentials).await,
        Err(Error::Url("source"))
    ));

    Mock::given(method("GET"))
        .and(path("/issuer/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"]
        })))
        .expect(1)
        .mount(&http)
        .await;
    Mock::given(method("GET"))
        .and(path("/issuer/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [] })))
        .expect(1)
        .mount(&http)
        .await;
    Mock::given(method("POST"))
        .and(path("/issuer/token"))
        .and(body_string("grant_type=client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "test-token",
            "token_type": "Bearer",
            "expires_in": 300
        })))
        .expect(1)
        .mount(&http)
        .await;
    list("/source/api/v3/sbom", "sbom_id", "", 100)
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [] })))
        .expect(1)
        .mount(&server)
        .await;

    let config = parse_configuration(config)?;
    let mut source = Source::new(&config, &credentials).await?;
    assert!(source.list("", None).await?.is_empty());
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn imports_all_pages_and_downloads_only_missing_sboms(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let resource = "/source/api/v3/sbom";
    let first = Uuid::from_u128(1);
    let second = Uuid::from_u128(2);
    let first_item = item("id", first, SBOM);
    let second_item = item("id", second, SECOND_SBOM);
    let mut config = configuration(&server, "sbom");
    config["trustify"]["overlap"] = json!("2h");
    config["trustify"]["pageSize"] = json!(2);
    let config = parse_configuration(config)?;

    list(resource, "sbom_id", "", 2)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [first_item] })))
        .expect(1)
        .mount(&server)
        .await;
    list(resource, "sbom_id", &format!("sbom_id>{first}"), 2)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [second_item] })))
        .expect(1)
        .mount(&server)
        .await;
    list(resource, "sbom_id", &format!("sbom_id>{second}"), 2)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [] })))
        .expect(1)
        .mount(&server)
        .await;
    document(resource, first)
        .respond_with(ResponseTemplate::new(200).set_body_string(SBOM))
        .expect(1)
        .mount(&server)
        .await;
    document(resource, second)
        .respond_with(ResponseTemplate::new(200).set_body_string(SECOND_SBOM))
        .expect(1)
        .mount(&server)
        .await;

    let runner = runner(ctx);
    let output = runner
        .run_once_trustify((), config.clone(), Value::Null)
        .await?;
    assert_eq!(output.report.number_of_items, 2);
    let continuation = output
        .continuation
        .ok_or_else(|| anyhow::anyhow!("missing checkpoint"))?;
    let checkpoint = Checkpoint::deserialize(&continuation["trustify"])?;
    let cutoff = (checkpoint.run_start - time::Duration::hours(2)).format(&Rfc3339)?;
    let query = format!("ingested>={cutoff}");
    list(resource, "sbom_id", &query, 2)
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "items": [first_item, second_item] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    list(resource, "sbom_id", &format!("{query}&sbom_id>{second}"), 2)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [] })))
        .expect(1)
        .mount(&server)
        .await;
    let output = runner.run_once_trustify((), config, continuation).await?;
    assert_eq!(output.report.number_of_items, 0);
    for sbom in sbom::Entity::find().all(&ctx.db).await? {
        let labels = sbom.labels;
        assert_eq!(labels.get("replica").map(String::as_str), Some("test"));
        assert!(!labels.contains_key("origin"));
    }
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn imports_late_advisory_through_legacy_api_with_oidc(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let resource = "/source/api/v2/advisory";
    let mut config = configuration(&server, "advisory");
    let issuer = format!("{}/issuer", server.uri());
    config["trustify"]["oidc"] = json!({
        "issuerUrl": issuer,
        "clientId": "client",
        "clientSecret": { "type": "inline", "value": "secret" }
    });
    let config = parse_configuration(config)?;
    let checkpoint = json!({ "trustify": {
        "source": format!("{}/source/", server.uri()),
        "documentType": "advisory",
        "runStart": "2025-01-01T10:30:00Z"
    } });
    let query = "ingested>=2025-01-01T09:30:00Z";
    Mock::given(method("GET"))
        .and(path("/issuer/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "id_token_signing_alg_values_supported": ["RS256"]
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/issuer/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [] })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/issuer/token"))
        .and(header("authorization", "Basic Y2xpZW50OnNlY3JldA=="))
        .and(body_string("grant_type=client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "test-token",
            "token_type": "Bearer",
            "expires_in": 300
        })))
        .expect(2)
        .mount(&server)
        .await;

    let id = Uuid::from_u128(1);
    let revision_id = Uuid::from_u128(2);
    let revision = ADVISORY.replace("2023-04-24T15:56:27Z", "2023-04-25T15:56:27Z");
    let initial = item("uuid", id, ADVISORY);
    let late = item("uuid", revision_id, &revision);
    let runner = runner(ctx);
    for (filter, end_filter, items, download_id, body, previous) in [
        (
            "",
            format!("id>{id}"),
            vec![initial.clone()],
            id,
            ADVISORY,
            Value::Null,
        ),
        (
            query,
            format!("{query}&id>{revision_id}"),
            vec![initial, late],
            revision_id,
            revision.as_str(),
            checkpoint.clone(),
        ),
    ] {
        list("/source/api/v3/advisory", "id", filter, 100)
            .and(header("authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        list(resource, "id", filter, 100)
            .and(query_param("deprecated", "Consider"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "total": items.len(),
                "items": items
            })))
            .expect(1)
            .mount(&server)
            .await;
        document(resource, download_id)
            .and(header("authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .expect(1)
            .mount(&server)
            .await;
        list(resource, "id", &end_filter, 100)
            .and(query_param("deprecated", "Consider"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "total": 0, "items": [] })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let output = runner
            .run_once_trustify((), config.clone(), previous.clone())
            .await?;
        assert_eq!(output.report.number_of_items, 1);
        assert_ne!(output.continuation, Some(previous));
    }
    assert_eq!(advisory::Entity::find().all(&ctx.db).await?.len(), 2);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn imports_after_a_bad_document_and_preserves_checkpoint(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    #[derive(Debug)]
    struct NamedRun;

    impl RunContext for NamedRun {
        fn name(&self) -> &str {
            "trustify-replica"
        }

        async fn is_canceled(&self) -> bool {
            false
        }
    }

    let server = MockServer::start().await?;
    let resource = "/source/api/v3/sbom";
    let config = parse_configuration(configuration(&server, "sbom"))?;
    let checkpoint = json!({ "trustify": {
        "source": config.source,
        "documentType": "sbom",
        "runStart": "2025-01-01T10:30:00Z"
    } });
    let cutoff = "ingested>=2025-01-01T09:30:00Z";
    let bad_id = Uuid::from_u128(1);
    let good_id = Uuid::from_u128(2);
    let bad = "{invalid JSON";
    let mut sbom: Value = serde_json::from_str(SBOM)?;
    sbom["serialNumber"] = json!(Uuid::new_v4().urn().to_string());
    let good = serde_json::to_string(&sbom)?;
    let good_digest = sha256_hex(good.as_bytes());
    list(resource, "sbom_id", cutoff, 100)
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [item("id", bad_id, bad), item("id", good_id, &good)]
        })))
        .expect(1)
        .mount(&server)
        .await;
    list(
        resource,
        "sbom_id",
        &format!("{cutoff}&sbom_id>{good_id}"),
        100,
    )
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "items": [] })))
    .expect(1)
    .mount(&server)
    .await;
    document(resource, bad_id)
        .respond_with(ResponseTemplate::new(200).set_body_string(bad))
        .expect(1)
        .mount(&server)
        .await;
    document(resource, good_id)
        .respond_with(ResponseTemplate::new(200).set_body_string(good))
        .expect(1)
        .mount(&server)
        .await;

    let result = runner(ctx)
        .run_once_trustify(NamedRun, config.clone(), checkpoint.clone())
        .await;
    let Err(ScannerError::Normal { output, .. }) = result else {
        anyhow::bail!("expected a reported document failure");
    };
    assert_eq!(output.continuation, Some(checkpoint));
    assert_eq!(output.report.number_of_items, 1);
    assert!(output.report.messages[&Phase::Upload].contains_key(&bad_id.to_string()));
    let imported = sbom::Entity::find()
        .join(JoinType::InnerJoin, sbom::Relation::SourceDocument.def())
        .filter(source_document::Column::Sha256.eq(good_digest))
        .one(&ctx.db)
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing the valid SBOM"))?;
    assert_eq!(
        imported.labels.get("source").map(String::as_str),
        Some(config.source.as_str())
    );
    assert_eq!(
        imported.labels.get("importer").map(String::as_str),
        Some(NamedRun.name())
    );
    assert_eq!(
        imported.labels.get("replica").map(String::as_str),
        Some("test")
    );
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(tokio::test)]
async fn preserves_checkpoint_on_failure_or_cancellation(
    ctx: &TrustifyContext,
) -> anyhow::Result<()> {
    let server = MockServer::start().await?;
    let resource = "/source/api/v3/sbom";
    let config = parse_configuration(configuration(&server, "sbom"))?;
    let checkpoint = json!({ "trustify": {
        "source": format!("{}/source/", server.uri()),
        "documentType": "sbom",
        "runStart": "2025-01-01T10:30:00Z"
    } });
    let runner = runner(ctx);
    for (status, contents, phase) in [
        (401, SBOM.to_string(), Phase::Retrieval),
        (200, "x".repeat(SBOM.len()), Phase::Validation),
        (200, "x".repeat(SBOM.len()), Phase::Upload),
    ] {
        let id = Uuid::from_u128(1);
        let expected = if phase == Phase::Upload {
            &contents
        } else {
            SBOM
        };
        list(resource, "sbom_id", "ingested>=2025-01-01T09:30:00Z", 100)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [item("id", id, expected)]
            })))
            .expect(1)
            .mount(&server)
            .await;
        document(resource, id)
            .respond_with(ResponseTemplate::new(status).set_body_string(contents))
            .expect(1)
            .mount(&server)
            .await;
        let result = runner
            .run_once_trustify((), config.clone(), checkpoint.clone())
            .await;
        let Err(ScannerError::Normal { output, .. }) = result else {
            anyhow::bail!("expected a reported failure");
        };
        assert!(output.report.messages.contains_key(&phase));
        assert_eq!(output.continuation, Some(checkpoint.clone()));
        server.verify().await;
        server.reset().await;
    }
    list(resource, "sbom_id", "ingested>=2025-01-01T09:30:00Z", 100)
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/source/api/v2/sbom"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let result = runner
        .run_once_trustify((), config.clone(), checkpoint.clone())
        .await;
    let Err(ScannerError::Normal { err, output }) = result else {
        anyhow::bail!("expected an authorization failure");
    };
    assert!(err.to_string().contains("403"));
    assert_eq!(output.continuation, Some(checkpoint.clone()));

    #[derive(Debug)]
    struct Canceled;

    impl RunContext for Canceled {
        fn name(&self) -> &str {
            "canceled"
        }

        async fn is_canceled(&self) -> bool {
            true
        }
    }

    let result = runner
        .run_once_trustify(Canceled, config, checkpoint.clone())
        .await;
    let Err(ScannerError::Normal { err, output }) = result else {
        anyhow::bail!("expected cancellation");
    };
    assert!(err.to_string().contains("canceled"));
    assert_eq!(output.continuation, Some(checkpoint));
    assert!(sbom::Entity::find().one(&ctx.db).await?.is_none());
    Ok(())
}
