#![cfg(test)]

use super::{
    model::{
        CommonImporter, HttpDiscovery, HttpImporter, Importer, ImporterConfiguration, ImporterData,
        SbomImporter, State,
    },
    service::ImporterService,
};
use actix_http::{Request, body::BoxBody};
use actix_web::{
    App,
    dev::{Service, ServiceResponse},
    http::{StatusCode, header},
    test as actix,
};
use serde_json::json;
use std::time::Duration;
use test_context::test_context;
use test_log::test;
use trustify_common::{
    capability::{VariantDisabled, VariantFilter},
    db::{self, pagination_cache::PaginationCache},
    model::PaginatedResults,
};
use trustify_test_context::{ReadOnly, TrustifyContext, app::TestApp};
use utoipa_actix_web::AppExt;

fn mock_configuration(source: impl Into<String>) -> ImporterConfiguration {
    ImporterConfiguration::Sbom(SbomImporter {
        common: CommonImporter {
            disabled: false,
            period: Duration::from_secs(30),
            description: None,
            labels: Default::default(),
        },
        source: source.into(),
        keys: vec![],

        only_patterns: vec![],
        v3_signatures: false,

        size_limit: None,
        fetch_retries: None,
        ignore_missing: false,
    })
}

fn mock_importer(result: &Importer, source: impl Into<String>) -> Importer {
    Importer {
        name: "foo".into(),
        heartbeat: None,
        data: ImporterData {
            configuration: mock_configuration(source),
            state: State::Waiting,
            last_change: result.data.last_change, // we can't predict timestamps
            last_success: None,
            last_error: None,
            last_run: None,
            progress: Default::default(),
            continuation: serde_json::Value::Null,
        },
    }
}

async fn app(
    ctx: &TrustifyContext,
) -> impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error> {
    app_with(ctx, VariantFilter::default()).await
}

async fn app_with(
    ctx: &TrustifyContext,
    importer_filter: VariantFilter,
) -> impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error> {
    let db = db::ReadWrite::new(ctx.db.clone());
    actix::init_service(
        App::new()
            .into_utoipa_app()
            .add_test_authorizer()
            .service(utoipa_actix_web::scope("/api").configure(|svc| {
                super::endpoints::configure(svc, db, PaginationCache::for_test(), importer_filter)
            }))
            .into_app(),
    )
    .await
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn force_during_a_run_preserves_the_reset(ctx: TrustifyContext) -> anyhow::Result<()> {
    let app = app(&ctx).await;
    let service = ImporterService::new(
        db::ReadWrite::new(ctx.db.clone()),
        PaginationCache::for_test(),
        VariantFilter::default(),
    );
    let name = "force-during-run";
    let configuration = serde_json::from_value(json!({
        "trustify": {
            "source": "https://example.com",
            "type": "advisory",
            "period": "1h"
        }
    }))?;
    service.create(name.into(), configuration).await?;

    let first = service.update_start(name).await?;
    let checkpoint = json!({ "cursor": 1 });
    service
        .update_finish(
            name,
            first.data.last_change,
            None,
            Some(checkpoint.clone()),
            None,
        )
        .await?;
    let active = service.update_start(name).await?;
    assert_eq!(active.data.continuation, checkpoint);
    assert_eq!(active.data.last_success, first.data.last_run);
    assert!(active.data.last_success.is_some());

    let request = actix::TestRequest::post()
        .uri("/api/v3/importer/force-during-run/force")
        .to_request();
    assert_eq!(
        actix::call_service(&app, request).await.status(),
        StatusCode::NO_CONTENT
    );
    service.update_progress(name, None, 1, 1).await?;
    service
        .update_finish(
            name,
            active.data.last_change,
            None,
            Some(json!({ "cursor": 2 })),
            None,
        )
        .await?;

    let saved = service
        .read(name)
        .await?
        .ok_or_else(|| anyhow::anyhow!("importer disappeared"))?
        .value;
    assert_eq!(saved.data.state, State::Waiting);
    assert!(saved.is_due());
    assert!(saved.data.last_run.is_none());
    assert_eq!(saved.data.last_success, first.data.last_run);
    assert!(saved.data.continuation.is_null());

    let next = service.update_start(name).await?;
    assert!(next.data.continuation.is_null());
    Ok(())
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn default(ctx: TrustifyContext) {
    let app = app(&ctx).await;

    // create one

    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("bar"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // now list all

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Vec<Importer> = actix::read_body_json(resp).await;
    assert_eq!(
        result,
        vec![Importer {
            name: "foo".into(),
            heartbeat: None,
            data: ImporterData {
                configuration: mock_configuration("bar"),
                state: State::Waiting,
                last_change: result[0].data.last_change, // we can't predict timestamps
                last_success: None,
                last_run: None,
                last_error: None,
                progress: Default::default(),
                continuation: serde_json::Value::Null,
            }
        }]
    );

    // update it

    let req = actix::TestRequest::put()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("baz"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get it

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "baz"));

    // delete it

    let req = actix::TestRequest::delete()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get none

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn oplock(ctx: TrustifyContext) {
    let app = app(&ctx).await;

    // create one

    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("bar"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // update it (no lock)

    let req = actix::TestRequest::put()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("baz"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get it

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let etag = resp.headers().get(header::ETAG);
    assert!(etag.is_some());
    let etag = etag.cloned().unwrap();

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "baz"));

    // update it (with lock)

    let req = actix::TestRequest::put()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("buz"))
        .append_header((header::IF_MATCH, etag.clone()))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get it

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "buz"));

    // update it (with broken lock)

    let req = actix::TestRequest::put()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("boz"))
        .append_header((header::IF_MATCH, etag.clone()))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

    // update it (with wrong name)

    let req = actix::TestRequest::put()
        .uri("/api/v3/importer/foo2")
        .set_json(mock_configuration("boz"))
        .append_header((header::IF_MATCH, etag.clone()))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // get it (must not change)

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let old_etag = etag;
    let etag = resp.headers().get(header::ETAG);
    assert!(etag.is_some());
    let etag = etag.cloned().unwrap();
    assert_ne!(old_etag, etag);

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "buz"));

    // delete it (wrong lock)

    let req = actix::TestRequest::delete()
        .uri("/api/v3/importer/foo")
        .append_header((header::IF_MATCH, old_etag.clone()))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get it (must still be there)

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "buz"));

    // delete it (correct lock)

    let req = actix::TestRequest::delete()
        .uri("/api/v3/importer/foo")
        .append_header((header::IF_MATCH, etag.clone()))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get none

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn patch(ctx: TrustifyContext) {
    let app = app(&ctx).await;

    // create one

    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("bar"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // get it

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "bar"));

    // patch it

    let req = actix::TestRequest::patch()
        .uri("/api/v3/importer/foo")
        .set_json(json!({
            "sbom": {
                "source": "baz",
            },
        }))
        .insert_header(("content-type", "application/merge-patch+json"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get it (again)

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(result, mock_importer(&result, "baz"));

    // delete it

    let req = actix::TestRequest::delete()
        .uri("/api/v3/importer/foo")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // try again

    let req = actix::TestRequest::patch()
        .uri("/api/v3/importer/foo")
        .set_json(json!({
            "sbom": {
                "source": "bar",
            },
        }))
        .insert_header(("content-type", "application/merge-patch+json"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test_context(ReadOnly<TrustifyContext>)]
#[test(actix_web::test)]
async fn read_only(ctx: &mut ReadOnly<TrustifyContext>) {
    let app = app(ctx).await;

    // list all

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer")
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: Vec<Importer> = actix::read_body_json(resp).await;
    assert_eq!(result, vec![]);

    // try to create one, must fail

    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("bar"))
        .to_request();

    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Returns a minimal [`ImporterConfiguration::Http`] pointing at `source`.
fn mock_http_configuration(source: impl Into<String>) -> ImporterConfiguration {
    ImporterConfiguration::Http(HttpImporter {
        common: CommonImporter {
            disabled: false,
            period: Duration::from_secs(30),
            description: None,
            labels: Default::default(),
        },
        source: source.into(),
        discovery: HttpDiscovery::Pulp,
        auth: None,
        only_patterns: vec![],
        fetch_retries: None,
    })
}

/// Verifies the full CRUD lifecycle for an `Http`-variant importer via the
/// REST API: create, list, get, update, and delete.
#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn http_importer_round_trip(ctx: TrustifyContext) {
    let app = app(&ctx).await;

    // create
    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/http-test")
        .set_json(mock_http_configuration("http://example.com/repo"))
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // list — must contain the new importer
    let req = actix::TestRequest::get()
        .uri("/api/v3/importer")
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let result: Vec<Importer> = actix::read_body_json(resp).await;
    assert_eq!(result.len(), 1);
    assert_eq!(
        result[0].data.configuration,
        mock_http_configuration("http://example.com/repo")
    );

    // update source URL
    let req = actix::TestRequest::put()
        .uri("/api/v3/importer/http-test")
        .set_json(mock_http_configuration("http://example.com/repo2"))
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get — source must reflect the update
    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/http-test")
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let result: Importer = actix::read_body_json(resp).await;
    assert_eq!(
        result.data.configuration,
        mock_http_configuration("http://example.com/repo2")
    );

    // delete
    let req = actix::TestRequest::delete()
        .uri("/api/v3/importer/http-test")
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // get after delete — must be 404
    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/http-test")
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn variant_disabled(ctx: TrustifyContext) {
    // create one, while the importer type is still enabled

    let app = app(&ctx).await;
    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/foo")
        .set_json(mock_configuration("bar"))
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    // now disable the type

    use strum::VariantNames;
    let filter = VariantFilter::new(
        "importer",
        ImporterConfiguration::VARIANTS,
        &[],
        &["sbom".into()],
    );
    let app = app_with(&ctx, filter.clone()).await;

    // forcing a run must fail

    let req = actix::TestRequest::post()
        .uri("/api/v3/importer/foo/force")
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // enabling must fail, disabling must work

    for (state, status) in [
        (true, StatusCode::UNPROCESSABLE_ENTITY),
        (false, StatusCode::NO_CONTENT),
    ] {
        let req = actix::TestRequest::put()
            .uri("/api/v3/importer/foo/enabled")
            .set_json(state)
            .to_request();
        let resp = actix::call_service(&app, req).await;
        assert_eq!(resp.status(), status, "enabled: {state}");
    }

    // the error gets recorded once

    let service = super::service::ImporterService::new(
        db::ReadWrite::new(ctx.db.clone()),
        PaginationCache::for_test(),
        filter,
    );
    let err = VariantDisabled {
        kind: "importer".into(),
        name: "sbom".into(),
    };
    assert!(service.mark_variant_disabled("foo", &err).await.unwrap());
    assert!(!service.mark_variant_disabled("foo", &err).await.unwrap());

    let req = actix::TestRequest::get()
        .uri("/api/v3/importer/foo")
        .to_request();
    let result: Importer = actix::call_and_read_body_json(&app, req).await;
    assert_eq!(result.data.last_error, Some(err.to_string()));
    assert_eq!(result.data.last_run, None);
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn list_paginated(ctx: TrustifyContext) {
    let app = app(&ctx).await;

    // create them out of order, the listing is ordered by name
    for name in ["c", "a", "b"] {
        let req = actix::TestRequest::post()
            .uri(&format!("/api/v3/importer/{name}"))
            .set_json(mock_configuration("bar"))
            .to_request();
        let resp = actix::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let req = actix::TestRequest::get()
        .uri("/api/v4/importer?offset=1&limit=1&total=true")
        .to_request();
    let resp = actix::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let result: PaginatedResults<Importer> = actix::read_body_json(resp).await;
    assert_eq!(result.total, Some(3));
    assert_eq!(
        result
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        ["b"]
    );
}

#[test_context(TrustifyContext, skip_teardown)]
#[test(actix_web::test)]
async fn unsupported_content_type(ctx: TrustifyContext) {
    let app = app(&ctx).await;

    for content_type in [None, Some("text/plain")] {
        for (method, uri, body) in [
            (
                actix::TestRequest::post as fn() -> actix::TestRequest,
                "/api/v3/importer/foo",
                "{}",
            ),
            (actix::TestRequest::put, "/api/v3/importer/foo", "{}"),
            (
                actix::TestRequest::put,
                "/api/v3/importer/foo/enabled",
                "true",
            ),
        ] {
            let mut req = method().uri(uri).set_payload(body);
            if let Some(content_type) = content_type {
                req = req.insert_header((header::CONTENT_TYPE, content_type));
            }
            let resp = actix::call_service(&app, req.to_request()).await;
            assert_eq!(
                resp.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected 415 for {uri} with content-type {content_type:?}"
            );
        }
    }
}
