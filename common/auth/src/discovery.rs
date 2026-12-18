use anyhow::{Context, ensure};
use openid::{Claims, Client, CompactJson, Config, Discovered};
use reqwest::{ClientBuilder, redirect::Policy};
use url::Url;

/// Discovers an OIDC issuer, fetches its signing keys, and builds an OpenID client.
///
/// HTTPS issuers use the library's discovery flow over HTTPS. Set `allow_http`
/// only for trusted HTTP issuers. For those issuers, the discovery document must
/// report the configured issuer exactly, the signing keys must share its origin,
/// and the HTTP client disables redirect following.
///
/// # Errors
///
/// Returns an error if the issuer violates the transport policy, discovery
/// metadata is invalid, or the signing keys cannot be fetched.
pub(crate) async fn discover<C: Claims + CompactJson>(
    builder: ClientBuilder,
    client_id: String,
    client_secret: Option<String>,
    issuer: Url,
    allow_http: bool,
) -> anyhow::Result<Client<Discovered, C>> {
    if issuer.scheme() == "https" {
        return Ok(Client::discover_with_client(
            builder.https_only(true).build()?,
            client_id,
            client_secret,
            None,
            issuer,
        )
        .await?);
    }

    ensure!(
        allow_http && issuer.scheme() == "http",
        "OIDC issuer must use HTTPS unless HTTP is explicitly enabled: {issuer}"
    );

    let mut discovery_url = issuer.clone();
    discovery_url
        .path_segments_mut()
        .map_err(|()| anyhow::anyhow!("Invalid OIDC issuer URL"))?
        .pop_if_empty()
        .extend([".well-known", "openid-configuration"]);

    let http = builder.redirect(Policy::none()).build()?;
    let mut response = http.get(discovery_url).send().await?;
    ensure!(
        response.status().is_success(),
        "OIDC discovery returned HTTP {}",
        response.status()
    );
    // Match openid's limit for provider metadata.
    const MAX_DISCOVERY_BYTES: usize = 1024 * 1024;
    let mut metadata = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= MAX_DISCOVERY_BYTES - metadata.len(),
            "OIDC discovery document exceeds 1 MiB"
        );
        metadata.extend_from_slice(&chunk);
    }
    let config: Config =
        serde_json::from_slice(&metadata).context("Read OIDC discovery document")?;
    ensure!(
        config.issuer == issuer,
        "OIDC discovery issuer did not match {issuer}"
    );
    ensure!(
        config.jwks_uri.origin() == issuer.origin(),
        "OIDC signing keys must use the same origin as the HTTP issuer"
    );

    let keys = openid::jwks_insecure(&http, config.jwks_uri.clone()).await?;
    let mut client = Client::new(
        config.into(),
        client_id,
        client_secret,
        None,
        http,
        Some(keys),
    );
    client.allow_insecure_endpoints();
    Ok(client)
}

#[cfg(all(test, feature = "actix"))]
mod tests {
    use super::*;
    use actix_web::{App, HttpResponse, HttpServer, web};
    use openid::StandardClaims;
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod},
        x509::{
            X509, X509NameBuilder,
            extension::{ExtendedKeyUsage, SubjectAlternativeName},
        },
    };
    use reqwest::Certificate;
    use serde_json::json;
    use std::net::TcpListener;

    fn test_tls(host: &str) -> anyhow::Result<(SslAcceptorBuilder, Certificate)> {
        let key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", host)?;
        let name = name.build();
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
        cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
        let san = SubjectAlternativeName::new()
            .dns(host)
            .build(&cert.x509v3_context(None, None))?;
        cert.append_extension(san)?;
        cert.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        cert.sign(&key, MessageDigest::sha256())?;
        let cert = cert.build();

        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        tls.set_certificate(&cert)?;
        tls.set_private_key(&key)?;
        Ok((tls, Certificate::from_der(&cert.to_der()?)?))
    }

    #[actix_web::test]
    async fn issuer_relative_discovery_after_rfc8414_client_error() -> anyhow::Result<()> {
        let host = "oidc.example.test";
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let base = format!("https://{host}:{}", addr.port());
        let server_base = base.clone();
        let (tls, cert) = test_tls(host)?;
        let server = HttpServer::new(move || {
            let base = server_base.clone();
            App::new()
                .route(
                    "/.well-known/openid-configuration/{realm}",
                    web::get().to(|realm: web::Path<String>| async move {
                        match realm.as_str() {
                            "forbidden" => HttpResponse::Forbidden().finish(),
                            "not-found" => HttpResponse::NotFound().finish(),
                            "server-error" => HttpResponse::InternalServerError().finish(),
                            _ => HttpResponse::BadRequest().finish(),
                        }
                    }),
                )
                .route(
                    "/{realm}/.well-known/openid-configuration",
                    web::get().to(move |realm: web::Path<String>| {
                        let base = base.clone();
                        async move {
                            let issuer = match realm.as_str() {
                                "wrong-issuer" => format!("{base}/other"),
                                _ => format!("{base}/{realm}"),
                            };
                            let jwks = match realm.as_str() {
                                "http-keys" => format!("http://{host}:{}/keys", addr.port()),
                                _ => format!("{base}/keys"),
                            };
                            HttpResponse::Ok().json(json!({
                                "issuer": issuer,
                                "jwks_uri": jwks,
                                "authorization_endpoint": format!("{base}/authorize"),
                                "token_endpoint": format!("{base}/token"),
                                "response_types_supported": ["code"]
                            }))
                        }
                    }),
                )
                .route(
                    "/keys",
                    web::get().to(|| async { HttpResponse::Ok().json(json!({"keys": []})) }),
                )
        })
        .workers(1)
        .listen_openssl(listener, tls)?
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        let builder = || {
            ClientBuilder::new()
                .tls_certs_only([cert.clone()])
                .no_proxy()
                .resolve(host, addr)
        };
        for realm in ["example", "forbidden", "not-found"] {
            let issuer = Url::parse(&format!("{base}/{realm}"))?;
            let client = discover::<StandardClaims>(
                builder(),
                "test-client".into(),
                None,
                issuer.clone(),
                false,
            )
            .await?;
            assert_eq!(client.config().issuer, issuer);
        }

        for realm in ["wrong-issuer", "http-keys", "server-error"] {
            let issuer = Url::parse(&format!("{base}/{realm}"))?;
            let result =
                discover::<StandardClaims>(builder(), "test-client".into(), None, issuer, false)
                    .await;
            assert!(result.is_err(), "expected discovery to fail for {realm}");
        }

        handle.stop(false).await;
        Ok(())
    }

    #[actix_web::test]
    async fn http_discovery_requires_opt_in_and_matching_metadata() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let base = format!("http://{}", listener.local_addr()?);
        let server_base = base.clone();
        let server = HttpServer::new(move || {
            let base = server_base.clone();
            App::new()
                .route(
                    "/{realm}/.well-known/openid-configuration",
                    web::get().to(move |realm: web::Path<String>| {
                        let base = base.clone();
                        async move {
                            let issuer = match realm.as_str() {
                                "wrong-issuer" => format!("{base}/other"),
                                _ => format!("{base}/{realm}"),
                            };
                            let keys = match realm.as_str() {
                                "wrong-origin" => "http://example.invalid/keys".into(),
                                "redirect" => format!("{base}/redirect-keys"),
                                _ => format!("{base}/keys"),
                            };
                            HttpResponse::Ok().json(json!({
                                "issuer": issuer,
                                "jwks_uri": keys,
                                "authorization_endpoint": format!("{base}/auth"),
                                "token_endpoint": format!("{base}/token"),
                                "response_types_supported": ["code"]
                            }))
                        }
                    }),
                )
                .route(
                    "/keys",
                    web::get().to(|| async { HttpResponse::Ok().json(json!({"keys": []})) }),
                )
                .route(
                    "/redirect-keys",
                    web::get().to(|| async {
                        HttpResponse::TemporaryRedirect()
                            .append_header(("Location", "/keys"))
                            .finish()
                    }),
                )
        })
        .workers(1)
        .listen(listener)?
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        for (realm, allow_http, expected_error) in [
            ("valid", false, Some("OIDC issuer must use HTTPS")),
            ("valid", true, None),
            (
                "wrong-issuer",
                true,
                Some("OIDC discovery issuer did not match"),
            ),
            ("wrong-origin", true, Some("same origin")),
        ] {
            let issuer = Url::parse(&format!("{base}/{realm}"))?;
            let result = discover::<StandardClaims>(
                ClientBuilder::new(),
                "test-client".into(),
                None,
                issuer,
                allow_http,
            )
            .await;
            match expected_error {
                Some(expected) => {
                    let Err(error) = result else {
                        panic!("expected discovery to fail for {realm}");
                    };
                    assert!(error.to_string().contains(expected), "{error}");
                }
                None => {
                    result?;
                }
            }
        }

        let result = discover::<StandardClaims>(
            ClientBuilder::new(),
            "test-client".into(),
            None,
            Url::parse(&format!("{base}/redirect"))?,
            true,
        )
        .await;
        assert!(result.is_err(), "JWKS redirects must not be followed");

        handle.stop(false).await;
        Ok(())
    }
}
