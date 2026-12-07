use crate::{
    extractor::Extractors,
    model::{ExtractionLag, FreshnessOverview, FreshnessOverviewResponse},
    service::{freshness::run_step, tuning::WorkerConfig},
};
use actix_web::{
    App, HttpMessage,
    test::{TestRequest, call_service, read_body_json},
    web,
};
use test_context::test_context;
use test_log::test;
use trustify_auth::{
    authenticator::user::{UserDetails, UserInformation},
    authorizer::{Authorizer, AuthorizerConfig},
};
use trustify_common::capability::{ActiveCapabilities, Capability};
use trustify_common::db::{ReadOnly, ReadWrite, pagination_cache::PaginationCache};
use trustify_test_context::TrustifyContext;
use utoipa_actix_web::AppExt;
use uuid::Uuid;

/// Configure the correlation endpoints on the test database.
fn configure(svc: &mut utoipa_actix_web::service_config::ServiceConfig, ctx: &TrustifyContext) {
    svc.app_data(web::Data::new(ActiveCapabilities::from_iter([
        Capability::Correlation,
    ])));
    super::configure(
        svc,
        ReadOnly::new(ctx.db.clone()),
        ReadWrite::new(ctx.db.clone()),
        PaginationCache::for_test(),
    );
}

/// Every correlation route rejects a disabled capability before accessing stored data.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::disabled(true)]
#[case::missing(false)]
#[test_log::test(actix_web::test)]
async fn correlation_capability_disabled(
    ctx: &TrustifyContext,
    #[case] register_capabilities: bool,
) {
    use actix_web::http::{Method, StatusCode};
    use serde_json::{Value, json};

    let mut app = App::new().app_data(web::Data::new(Authorizer::new(None)));
    if register_capabilities {
        app = app.app_data(web::Data::new(ActiveCapabilities::default()));
    }
    let app = actix_web::test::init_service(
        app.into_utoipa_app()
            .configure(|svc| {
                super::configure(
                    svc,
                    ReadOnly::new(ctx.db.clone()),
                    ReadWrite::new(ctx.db.clone()),
                    PaginationCache::for_test(),
                )
            })
            .into_app(),
    )
    .await;
    let id = Uuid::new_v4();
    let option = json!({"key":"versionless_purl", "publisher_namespace":"https://example.com", "value":true});
    let alias = json!({"provider":"example", "aliases":[{"kind":"name","value":"Example"}]});
    let cases = [
        (Method::GET, format!("sbom/{id}"), None),
        (Method::GET, format!("sbom/{id}/unmatched"), None),
        (
            Method::POST,
            "verdict-counts".into(),
            Some(json!({"sbom_ids":[id]})),
        ),
        (
            Method::GET,
            "query?kind=purl&q=pkg:generic/example@1".into(),
            None,
        ),
        (
            Method::GET,
            format!("advisory/{id}/statement?kind=purl"),
            None,
        ),
        (Method::GET, "option".into(), None),
        (Method::GET, "processing".into(), None),
        (
            Method::PUT,
            "processing".into(),
            Some(json!({"enabled": false})),
        ),
        (Method::GET, format!("option/{id}"), None),
        (Method::POST, "option".into(), Some(option.clone())),
        (Method::PUT, format!("option/{id}"), Some(option)),
        (Method::DELETE, format!("option/{id}"), None),
        (Method::GET, "provider-alias".into(), None),
        (Method::POST, "provider-alias".into(), Some(alias.clone())),
        (Method::PUT, format!("provider-alias/{id}"), Some(alias)),
        (Method::DELETE, format!("provider-alias/{id}"), None),
        (
            Method::POST,
            "preview".into(),
            Some(json!({
                "target":{"kind":"sbom", "sbom_id":id}, "resolution":{}
            })),
        ),
        (Method::GET, "freshness".into(), None),
        (Method::GET, "freshness/sbom".into(), None),
        (Method::GET, format!("refresh/{id}"), None),
    ];
    for (method, path, body) in cases {
        let mut request = TestRequest::default()
            .method(method.clone())
            .uri(&format!("/v3/correlation/{path}"));
        if let Some(body) = body {
            request = request.set_json(body);
        }
        let response = call_service(&app, request.to_request()).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{method} {path}"
        );
        let body: Value = read_body_json(response).await;
        assert_eq!(body["error"], "CapabilityDisabled", "{method} {path}");
        assert_eq!(
            body["message"],
            "The 'correlation' capability is not configured on this instance."
        );
    }
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn processing_uses_existing_correlation_option_permissions(ctx: &TrustifyContext) {
    use actix_web::http::{Method, StatusCode};
    use serde_json::{Value, json};

    let app = actix_web::test::init_service(
        App::new()
            .app_data(web::Data::new(Authorizer::new(Some(
                AuthorizerConfig::default(),
            ))))
            .into_utoipa_app()
            .configure(|svc| configure(svc, ctx))
            .into_app(),
    )
    .await;
    for (method, permission, body, expected) in [
        (Method::GET, "read.advisory", None, StatusCode::FORBIDDEN),
        (Method::GET, "read.correlationOption", None, StatusCode::OK),
        (
            Method::PUT,
            "read.correlationOption",
            Some(false),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::PUT,
            "update.correlationOption",
            Some(false),
            StatusCode::OK,
        ),
        (
            Method::PUT,
            "update.correlationOption",
            Some(false),
            StatusCode::OK,
        ),
        (
            Method::PUT,
            "update.correlationOption",
            Some(true),
            StatusCode::OK,
        ),
    ] {
        let mut request = TestRequest::default()
            .method(method)
            .uri("/v3/correlation/processing");
        if let Some(enabled) = body {
            request = request.set_json(json!({"enabled": enabled}));
        }
        let request = request.to_request();
        request
            .extensions_mut()
            .insert(UserInformation::Authenticated(UserDetails {
                id: "operator".into(),
                permissions: [permission.into()].into(),
            }));
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            assert_eq!(
                read_body_json::<Value, _>(response).await,
                json!({"enabled": body.unwrap_or(true)})
            );
        }
    }
}

/// Readers must have access to every kind of document used by a correlation request.
#[test_context(TrustifyContext)]
#[rstest::rstest]
#[case::enabled(true)]
#[case::disabled(false)]
#[test_log::test(actix_web::test)]
async fn correlation_read_permissions(
    ctx: &TrustifyContext,
    #[case] authorization_enabled: bool,
) -> anyhow::Result<()> {
    use serde_json::json;

    let app = actix_web::test::init_service(
        App::new()
            .app_data(web::Data::new(Authorizer::new(
                authorization_enabled.then(AuthorizerConfig::default),
            )))
            .into_utoipa_app()
            .configure(|svc| configure(svc, ctx))
            .into_app(),
    )
    .await;
    let id = Uuid::new_v4();
    let cases = [
        (format!("/v3/correlation/sbom/{id}"), None, true),
        (format!("/v3/correlation/sbom/{id}/unmatched"), None, true),
        (
            "/v3/correlation/verdict-counts".into(),
            Some(json!({"sbom_ids": [id]})),
            true,
        ),
        (
            "/v3/correlation/query?kind=purl&q=pkg:generic/absent@1".into(),
            None,
            false,
        ),
        (
            "/v3/correlation/preview".into(),
            Some(json!({
                "target": {"kind": "sbom", "sbom_id": id}, "resolution": {}
            })),
            true,
        ),
        (
            "/v3/correlation/preview".into(),
            Some(json!({
                "target": {"kind": "identifier", "identifier": {"kind": "purl", "value": "pkg:generic/absent@1"}},
                "resolution": {}
            })),
            false,
        ),
    ];
    let permissions: &[Option<&[&str]>] = &[
        None,
        Some(&[]),
        Some(&["read.correlationOption"]),
        Some(&["read.sbom"]),
        Some(&["read.advisory"]),
        Some(&["read.sbom", "read.advisory"]),
    ];
    for (uri, body, needs_sbom) in cases {
        for permissions in permissions {
            let request = match &body {
                Some(body) => TestRequest::post().uri(&uri).set_json(body),
                None => TestRequest::get().uri(&uri),
            }
            .to_request();
            if let Some(permissions) = permissions {
                request
                    .extensions_mut()
                    .insert(UserInformation::Authenticated(UserDetails {
                        id: "reader".into(),
                        permissions: permissions.iter().map(|p| (*p).into()).collect(),
                    }));
            }
            let granted = !authorization_enabled
                || permissions.is_some_and(|p| {
                    p.contains(&"read.advisory") && (!needs_sbom || p.contains(&"read.sbom"))
                });
            let response = call_service(&app, request).await;
            assert_eq!(
                response.status(),
                if granted { 200 } else { 403 },
                "{uri}: {permissions:?}"
            );
        }
    }
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn freshness_overview_and_refresh_jobs(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let id = Uuid::parse_str(&ctx.ingest_document("spdx/simple.json").await?.id)?;
    let app = App::new()
        .app_data(web::Data::new(Authorizer::new(Some(
            AuthorizerConfig::default(),
        ))))
        .into_utoipa_app()
        .configure(|svc| configure(svc, ctx))
        .into_app();
    let app = actix_web::test::init_service(app).await;
    let reader = UserInformation::Authenticated(UserDetails {
        id: "reader".into(),
        permissions: vec!["read.advisory".into()],
    });
    let req = TestRequest::get()
        .uri("/v3/correlation/freshness")
        .to_request();
    assert_eq!(call_service(&app, req).await.status(), 403);
    let req = TestRequest::get()
        .uri("/v3/correlation/freshness")
        .to_request();
    req.extensions_mut().insert(reader.clone());
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = read_body_json(resp).await;
    let overview: FreshnessOverview = serde_json::from_value(body.clone())?;
    assert_eq!(overview.unknown, 1);
    assert_eq!(overview.needs_refresh, 1);
    assert_eq!(overview.extraction_lag, Some(ExtractionLag::default()));
    let response: FreshnessOverviewResponse = serde_json::from_value(body)?;
    assert_eq!(response.verdicts_current, Some(0));
    assert_eq!(response.overview, overview);
    let legacy_response: FreshnessOverviewResponse =
        serde_json::from_value(serde_json::to_value(&overview)?)?;
    assert_eq!(legacy_response.verdicts_current, None);
    assert_eq!(legacy_response.overview, overview);
    let req = TestRequest::get()
        .uri("/v3/correlation/freshness/sbom?status=unknown&limit=1&total=true")
        .to_request();
    req.extensions_mut().insert(reader.clone());
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = read_body_json(resp).await;
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["sbom_id"], id.to_string());
    // Refreshes are not started by clients.
    let req = TestRequest::post()
        .uri("/v3/correlation/refresh")
        .to_request();
    req.extensions_mut().insert(reader.clone());
    assert_eq!(call_service(&app, req).await.status(), 404);
    // The worker schedules a job for the never-extracted SBOM.
    assert!(
        run_step(
            &ReadWrite::new(ctx.db.clone()),
            &Extractors::default(),
            &WorkerConfig::default()
        )
        .await?
    );
    let req = TestRequest::get()
        .uri("/v3/correlation/freshness")
        .to_request();
    req.extensions_mut().insert(reader.clone());
    let body: serde_json::Value = read_body_json(call_service(&app, req).await).await;
    assert_eq!(body["active_job"]["remaining"], 1);
    let job_id = body["active_job"]["id"].as_str().unwrap().to_string();
    let req = TestRequest::get()
        .uri(&format!("/v3/correlation/refresh/{job_id}?limit=0"))
        .to_request();
    req.extensions_mut().insert(reader.clone());
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let details: serde_json::Value = read_body_json(resp).await;
    assert_eq!(details["job"]["id"], job_id);
    assert_eq!(details["failures"], serde_json::json!([]));
    let req = TestRequest::get()
        .uri(&format!("/v3/correlation/refresh/{}", Uuid::new_v4()))
        .to_request();
    req.extensions_mut().insert(reader);
    assert_eq!(call_service(&app, req).await.status(), 404);
    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn empty_sbom_returns_empty_verdicts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let app = App::new()
        .app_data(web::Data::new(Authorizer::new(None)))
        .into_utoipa_app()
        .configure(|svc| {
            configure(svc, ctx);
        })
        .into_app();
    let app = actix_web::test::init_service(app).await;

    let id = Uuid::new_v4();
    let req = TestRequest::get()
        .uri(&format!("/v3/correlation/sbom/{id}"))
        .to_request();
    let resp = call_service(&app, req).await;

    assert_eq!(resp.status(), 200);

    let body: serde_json::Value = read_body_json(resp).await;
    assert_eq!(body["items"], serde_json::json!([]));
    assert!(body["total"].is_null());
    assert!(body.get("verdicts").is_none());

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn query_requires_kind(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let app = App::new()
        .app_data(web::Data::new(Authorizer::new(None)))
        .into_utoipa_app()
        .configure(|svc| {
            configure(svc, ctx);
        })
        .into_app();
    let app = actix_web::test::init_service(app).await;

    let req = TestRequest::get()
        .uri("/v3/correlation/query?q=6925281924439")
        .to_request();
    assert_eq!(call_service(&app, req).await.status(), 400);

    let req = TestRequest::get()
        .uri("/v3/correlation/query?kind=sku&q=6925281924439")
        .to_request();
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), 200);

    let body: serde_json::Value = read_body_json(resp).await;
    assert_eq!(
        body,
        serde_json::json!({
            "query": { "kind": "sku", "value": "6925281924439" },
            "verdicts": [],
        })
    );

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn verdict_counts(ctx: &TrustifyContext) -> anyhow::Result<()> {
    let app = App::new()
        .app_data(web::Data::new(Authorizer::new(None)))
        .into_utoipa_app()
        .configure(|svc| {
            configure(svc, ctx);
        })
        .into_app();
    let app = actix_web::test::init_service(app).await;

    // unknown SBOMs get zero counts, in the requested order
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let req = TestRequest::post()
        .uri("/v3/correlation/verdict-counts")
        .set_json(serde_json::json!({ "sbom_ids": [a, b] }))
        .to_request();
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = read_body_json(resp).await;
    let zero = |id: Uuid| {
        serde_json::json!({
            "sbom_id": id,
            "affected": 0,
            "fixed": 0,
            "not_affected": 0,
            "under_investigation": 0,
            "none": 0,
            "remediations": 0, "verdict_freshness": {"status":"unknown", "generation":null, "completed_at":null, "required_revision":0, "completed_revision":null},
            "freshness": {"status":"unknown", "required_revision":2, "completed_revision":null, "completed_at":null},
        })
    };
    assert_eq!(body, serde_json::json!([zero(a), zero(b)]));

    // the number of SBOMs per request is limited
    let ids = (0..1001).map(|_| Uuid::new_v4()).collect::<Vec<_>>();
    let req = TestRequest::post()
        .uri("/v3/correlation/verdict-counts")
        .set_json(serde_json::json!({ "sbom_ids": ids }))
        .to_request();
    assert_eq!(call_service(&app, req).await.status(), 400);

    Ok(())
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn aliases_and_read_only_context_preview(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use serde_json::{Value, json};
    use trustify_test_context::call::{CallService, caller};
    let app = caller(|svc| configure(svc, ctx)).await?;
    let base = "/api/v3/correlation";
    let response = app
        .call_service(
            TestRequest::post()
                .uri(&format!("{base}/provider-alias"))
                .set_json(json!({"provider":"A/","aliases":[{"kind":"name","value":"Acme"}]}))
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), 201);
    let alias: Value = read_body_json(response).await;
    assert_eq!(alias["provider"], "A");
    assert_eq!(alias["aliases"], json!([{"kind":"name","value":"acme"}]));
    let id = alias["id"].as_str().unwrap();
    for aliases in [
        json!(["name:Acme"]),
        json!([{"kind":"unknown","value":"Acme"}]),
        json!([{"kind":"name"}]),
        json!([{"kind":"name","value":"  "}]),
        json!([{"kind":"namespace","value":" / "}]),
        json!([{"kind":"name","value":"Organization: "}]),
        json!([]),
    ] {
        let response = app
            .call_service(
                TestRequest::post()
                    .uri(&format!("{base}/provider-alias"))
                    .set_json(json!({"provider":"invalid","aliases":aliases}))
                    .to_request(),
            )
            .await;
        assert_eq!(response.status(), 400);
    }
    let response = app
        .call_service(
            TestRequest::post()
                .uri(&format!("{base}/provider-alias"))
                .set_json(json!({"provider":"B","aliases":[{"kind":"name","value":"ACME"}]}))
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), 409);
    let response = app
        .call_service(
            TestRequest::put()
                .uri(&format!("{base}/provider-alias/{id}"))
                .set_json(json!({"provider":"A","aliases":[{"kind":"name","value":"Acme"}, {"kind":"name","value":"Acme Inc."}]}))
                .to_request(),
        )
        .await;
    assert_eq!(response.status(), 200);
    let updated: Value = read_body_json(response).await;
    assert_ne!(updated["revision"], alias["revision"]);
    let before: Vec<Value> = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("{base}/provider-alias"))
                .to_request(),
        )
        .await;
    let target =
        json!({"kind":"identifier","identifier":{"kind":"purl","value":"pkg:generic/absent@1"}});
    let response = app.call_service(TestRequest::post()
        .uri(&format!("{base}/preview"))
        .set_json(json!({"target":target,"resolution":{"include_explanation":true,"component_provider":"A"}})).to_request()).await;
    assert_eq!(response.status(), 200);
    let after: Vec<Value> = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("{base}/provider-alias"))
                .to_request(),
        )
        .await;
    assert_eq!(before, after);
    assert!(after.contains(&updated));

    for resolution in [
        json!({"overrides":{"direct":0}}),
        json!({"group_id":Uuid::nil()}),
        json!({"weights":{}}),
        json!({"component_provider":" / "}),
        json!({"node_id":"node"}),
    ] {
        let response = app
            .call_service(
                TestRequest::post()
                    .uri(&format!("{base}/preview"))
                    .set_json(json!({"target":target,"resolution":resolution}))
                    .to_request(),
            )
            .await;
        assert_eq!(response.status(), 400);
    }
    for (path, status) in [
        (
            format!("sbom/{}?group_id={}", Uuid::nil(), Uuid::nil()),
            200,
        ),
        (
            "query?kind=purl&q=pkg:generic/absent@1&direct=2".into(),
            400,
        ),
    ] {
        let response = app
            .call_service(
                TestRequest::get()
                    .uri(&format!("{base}/{path}"))
                    .to_request(),
            )
            .await;
        assert_eq!(response.status(), status);
    }
    for request in [
        TestRequest::get().uri(&format!("{base}/weight-policy")),
        TestRequest::post()
            .uri(&format!("{base}/weight-policy"))
            .set_json(json!({})),
        TestRequest::put()
            .uri(&format!("{base}/weight-policy/{}", Uuid::nil()))
            .set_json(json!({})),
        TestRequest::delete().uri(&format!("{base}/weight-policy/{}", Uuid::nil())),
    ] {
        assert_eq!(app.call_service(request.to_request()).await.status(), 404);
    }
    assert_eq!(
        app.call_service(
            TestRequest::delete()
                .uri(&format!("{base}/provider-alias/{id}"))
                .to_request()
        )
        .await
        .status(),
        204
    );
    let aliases: Vec<Value> = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("{base}/provider-alias"))
                .to_request(),
        )
        .await;
    assert!(!aliases.iter().any(|alias| alias["id"] == id));
    Ok(())
}

mod option {
    use super::configure;
    use crate::model::{CorrelationOption, CorrelationOptionData, CorrelationOptionKey};
    use actix_http::StatusCode;
    use actix_web::test::{TestRequest, read_body_json};
    use serde_json::{Value, json};
    use test_context::test_context;
    use test_log::test;
    use trustify_common::model::PaginatedResults;
    use trustify_test_context::{
        TrustifyContext,
        call::{CallService, caller},
    };
    use uuid::Uuid;

    const BASE: &str = "/api/v3/correlation/option";

    fn data(publisher_namespace: &str, value: Value) -> CorrelationOptionData {
        CorrelationOptionData {
            key: CorrelationOptionKey::VersionlessPurl,
            publisher_namespace: publisher_namespace.into(),
            value,
            reason: Some("test".into()),
        }
    }

    /// The defaults are listed, ordered by publisher namespace.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn defaults(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let app = caller(|svc| configure(svc, ctx)).await?;

        let result: PaginatedResults<CorrelationOption> = app
            .call_and_read_body_json(TestRequest::get().uri(BASE).to_request())
            .await;

        assert_eq!(
            result
                .items
                .iter()
                .map(|option| (
                    option.data.key,
                    option.data.publisher_namespace.as_str(),
                    &option.data.value
                ))
                .collect::<Vec<_>>(),
            [
                (
                    CorrelationOptionKey::VersionlessPurl,
                    "https://www.redhat.com",
                    &json!(true)
                ),
                (
                    CorrelationOptionKey::VersionlessPurl,
                    "https://www.suse.com",
                    &json!(true)
                ),
                (
                    CorrelationOptionKey::FixedIsFirstFixed,
                    "https://www.redhat.com",
                    &json!(true)
                ),
            ]
        );

        Ok(())
    }

    /// Create, read, update and delete an option. The publisher namespace is stored without a
    /// trailing slash, and deleting is idempotent.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn crud(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let app = caller(|svc| configure(svc, ctx)).await?;

        // create

        let response = app
            .call_service(
                TestRequest::post()
                    .uri(BASE)
                    .set_json(data("https://example.com/", json!(true)))
                    .to_request(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created: Value = read_body_json(response).await;
        let id: Uuid = serde_json::from_value(created["id"].clone())?;
        let uri = format!("{BASE}/{id}");

        let option: CorrelationOption = app
            .call_and_read_body_json(TestRequest::get().uri(&uri).to_request())
            .await;
        assert_eq!(
            option,
            CorrelationOption {
                id,
                data: data("https://example.com", json!(true)),
            }
        );

        // update

        let response = app
            .call_service(
                TestRequest::put()
                    .uri(&uri)
                    .set_json(data("https://example.com", json!(false)))
                    .to_request(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let option: CorrelationOption = app
            .call_and_read_body_json(TestRequest::get().uri(&uri).to_request())
            .await;
        assert_eq!(option.data.value, json!(false));

        // delete, twice

        for _ in 0..2 {
            let response = app
                .call_service(TestRequest::delete().uri(&uri).to_request())
                .await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        let response = app
            .call_service(TestRequest::get().uri(&uri).to_request())
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        Ok(())
    }

    /// Invalid requests: a duplicate, an unknown key, a value not fitting the key, and an update
    /// of an unknown option.
    #[test_context(TrustifyContext)]
    #[test(actix_web::test)]
    async fn invalid(ctx: &TrustifyContext) -> anyhow::Result<()> {
        let app = caller(|svc| configure(svc, ctx)).await?;

        for (body, expected) in [
            // the default exists
            (
                serde_json::to_value(data("https://www.redhat.com/", json!(false)))?,
                StatusCode::CONFLICT,
            ),
            (
                json!({"key": "unknown", "publisher_namespace": "https://example.com", "value": true}),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::to_value(data("https://example.com", json!("yes")))?,
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"key": "fixed_is_first_fixed", "publisher_namespace": "https://example.com", "value": 1}),
                StatusCode::BAD_REQUEST,
            ),
            (
                serde_json::to_value(data("/", json!(true)))?,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = app
                .call_service(TestRequest::post().uri(BASE).set_json(&body).to_request())
                .await;
            assert_eq!(response.status(), expected, "{body}");
        }

        let response = app
            .call_service(
                TestRequest::put()
                    .uri(&format!("{BASE}/{}", Uuid::now_v7()))
                    .set_json(data("https://example.com", json!(true)))
                    .to_request(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        Ok(())
    }
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn advisory_statements(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use crate::model::{
        AdvisoryStatement, MatchedRange, RangeBound, StatementKind, StatementSubject,
    };
    use trustify_common::model::PaginatedResults;
    use trustify_test_context::call::{CallService, caller};

    let advisory = ctx.ingest_document("csaf/CVE-2024-34502.json").await?;
    let app = caller(|svc| configure(svc, ctx)).await?;

    let mut result = Vec::new();
    for kind in StatementKind::ALL {
        let statements: PaginatedResults<AdvisoryStatement> = app
            .call_and_read_body_json(
                TestRequest::get()
                    .uri(&format!(
                        "/api/v3/correlation/advisory/{}/statement?kind={}&vulnerability=CVE-2024-34502",
                        advisory.id,
                        kind.as_str()
                    ))
                    .to_request(),
            )
            .await;
        result.push((kind, statements));
    }

    let statement = |subject, range| AdvisoryStatement {
        vulnerability_id: "CVE-2024-34502".into(),
        status: "affected".into(),
        subject,
        range,
        default: false,
    };
    let bound = |version: &str, inclusive| {
        Some(RangeBound {
            version: version.into(),
            inclusive,
        })
    };

    assert_eq!(
        result,
        vec![
            (
                StatementKind::Purl,
                PaginatedResults {
                    items: vec![statement(
                        StatementSubject::Purl {
                            purl: "pkg:rpm/redhat/mediawiki?arch=src".into(),
                        },
                        // a versionless PURL is stored with an empty version
                        MatchedRange {
                            scheme: "generic".into(),
                            low: bound("", true),
                            high: bound("", true),
                        },
                    )],
                    total: None,
                }
            ),
            (
                StatementKind::Cpe,
                PaginatedResults {
                    items: vec![],
                    total: None,
                }
            ),
            (
                StatementKind::Product,
                PaginatedResults {
                    items: vec![statement(
                        StatementSubject::Product {
                            name: "Red Hat OpenShift Container Platform 3.11".into(),
                            cpe_key: Some("3.11".into()),
                            package: None,
                            csaf_product_ids: vec![
                                "red_hat_openshift_container_platform_3.11:mediawiki".into(),
                            ],
                        },
                        MatchedRange {
                            scheme: "rpm".into(),
                            low: bound("3.11.0", true),
                            high: bound("4.0.0", false),
                        },
                    )],
                    total: None,
                }
            ),
        ]
    );

    Ok(())
}

/// Ordinary reads and context previews expose the same explanation contract.
#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn explained_query_matches_preview(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use serde_json::{Value, json};
    use trustify_test_context::call::{CallService, caller};
    ctx.ingest_document("scenarios/S18_digest_correlation/vex/vde-2025-106.json")
        .await?;
    let app = caller(|svc| configure(svc, ctx)).await?;
    let base = "/api/v3/correlation";
    let digest = "sha256:d62b79b11e2ec822514b5b75fc7733e274b7efc722a3d099e10c4e1184dcf849";
    let ordinary: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!("{base}/query?kind=digest&q={digest}"))
                .to_request(),
        )
        .await;
    let mut explained: Value = app
        .call_and_read_body_json(
            TestRequest::get()
                .uri(&format!(
                    "{base}/query?kind=digest&q={digest}&include_explanation=true"
                ))
                .to_request(),
        )
        .await;
    let preview: Value = app.call_and_read_body_json(TestRequest::post()
        .uri(&format!("{base}/preview"))
        .set_json(json!({"target":{"kind":"identifier","identifier":{"kind":"digest","value":digest}},"resolution":{"include_explanation":true}})).to_request()).await;
    assert_eq!(preview["result"], explained);
    let verdict = &mut explained["verdicts"][0];
    assert_eq!(verdict["status"], "fixed");
    assert_eq!(verdict["confidence"], 1.0);
    assert!(verdict.get("decision_weight").is_none());
    let trace = verdict
        .as_object_mut()
        .unwrap()
        .remove("explanation")
        .unwrap();
    assert!(trace.get("settings").is_none());
    assert!(trace.get("policy_revision").is_none());
    assert!(trace.get("confidence_penalty").is_none());
    assert!(trace["resolution_revision"].is_string());
    assert_eq!(trace["deciding_criterion"], "only_eligible_evidence");
    assert_eq!(trace["evidence"][0]["outcome"], "selected");
    assert_eq!(trace["evidence"][0]["match_confidence"], 1.0);
    assert!(trace["evidence"][0].get("weight").is_none());
    assert_eq!(ordinary, explained);
    Ok(())
}

/// Normal query extractors accept shared pagination fields and ignore unknown parameters.
#[test]
fn sbom_page_query_parameters() {
    use super::SbomCorrelationParams;
    use trustify_common::model::Paginated;
    let defaults = web::Query::<Paginated>::from_query("").unwrap();
    assert_eq!(defaults.into_inner(), Paginated::default());
    let query = "offset=7&limit=0&total=true&include_explanation=true&node_id=node&vulnerability_id=CVE-1&unknown=value";
    let paginated = web::Query::<Paginated>::from_query(query).unwrap();
    let filters = web::Query::<SbomCorrelationParams>::from_query(query).unwrap();
    assert_eq!(paginated.offset, 7);
    assert_eq!(paginated.limit, 0);
    assert!(paginated.total);
    assert!(filters.include_explanation);
    assert_eq!(filters.node_id.as_deref(), Some("node"));
    for invalid in ["limit=-1", "offset=-1", "total=maybe"] {
        assert!(
            web::Query::<Paginated>::from_query(invalid).is_err(),
            "{invalid}"
        );
    }
}

#[test_context(TrustifyContext)]
#[test(actix_web::test)]
async fn sbom_page_http_contract(ctx: &TrustifyContext) -> anyhow::Result<()> {
    use std::time::Duration;
    let app = actix_web::test::init_service(
        App::new()
            .app_data(web::Data::new(Authorizer::new(None)))
            .into_utoipa_app()
            .configure(|svc| {
                svc.app_data(web::Data::new(ActiveCapabilities::from_iter([
                    Capability::Correlation,
                ])));
                super::configure(
                    svc,
                    ReadOnly::new(ctx.db.clone()),
                    ReadWrite::new(ctx.db.clone()),
                    PaginationCache::new(Duration::ZERO, 25),
                );
            })
            .into_app(),
    )
    .await;
    for limit in [0, 25, 26] {
        let response = call_service(
            &app,
            TestRequest::get()
                .uri(&format!("/v3/correlation/freshness/sbom?limit={limit}"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), if limit > 25 { 400 } else { 200 });
        if limit > 25 {
            assert_eq!(
                response.headers().get("X-Pagination-Max-Limit").unwrap(),
                "25"
            );
            let body: serde_json::Value = read_body_json(response).await;
            assert_eq!(body["error"], "LimitExceeded");
        }
    }
    let id = Uuid::new_v4();
    for suffix in ["", "/unmatched"] {
        for id in ["not-a-uuid", "123", "urn:uuid:not-a-uuid"] {
            let uri = format!("/v3/correlation/sbom/{id}{suffix}");
            let response = call_service(&app, TestRequest::get().uri(&uri).to_request()).await;
            assert_eq!(response.status(), 404, "{uri}");
            let body: serde_json::Value = read_body_json(response).await;
            assert_eq!(body["error"], "NotFound");
        }
        for query in [
            "",
            "?limit=0",
            "?offset=999&limit=0&total=true",
            "?offset=999&limit=1&total=true",
            "?unknown=true&include_unmatched=true",
        ] {
            let uri = format!("/v3/correlation/sbom/{id}{suffix}{query}");
            let response = call_service(&app, TestRequest::get().uri(&uri).to_request()).await;
            assert_eq!(response.status(), 200, "{uri}");
            let body: serde_json::Value = read_body_json(response).await;
            assert_eq!(body["items"], serde_json::json!([]), "{uri}");
            assert_eq!(
                body["total"],
                if query.contains("total=true") {
                    serde_json::json!(0)
                } else {
                    serde_json::Value::Null
                },
                "{uri}"
            );
            assert_eq!(
                body.as_object().unwrap().len(),
                if suffix.is_empty() { 3 } else { 2 }
            );
        }
        for query in ["?limit=26", "?limit=-1", "?offset=-1", "?total=maybe"] {
            let response = call_service(
                &app,
                TestRequest::get()
                    .uri(&format!("/v3/correlation/sbom/{id}{suffix}{query}"))
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), 400, "{suffix}{query}");
            if query == "?limit=26" {
                assert_eq!(
                    response.headers().get("X-Pagination-Max-Limit").unwrap(),
                    "25"
                );
                let body: serde_json::Value = read_body_json(response).await;
                assert_eq!(body["error"], "LimitExceeded");
            }
        }
    }
    Ok(())
}
