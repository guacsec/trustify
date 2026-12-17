use anyhow::{Context, ensure};
use openid::{
    Claims, Client, CompactJson, Config, Discovered, error::Error, jwks_insecure,
    jwks_with_max_size,
};
use reqwest::{ClientBuilder, redirect::Policy};
use url::Url;

// Match openid's limit for provider metadata.
const MAX_DISCOVERY_BYTES: usize = 1024 * 1024;

fn is_rfc8414_client_error(issuer: &Url, error: &reqwest::Error) -> bool {
    let path = issuer.path().trim_matches('/');
    if path.is_empty()
        || !error
            .status()
            .is_some_and(|status| status.is_client_error())
    {
        return false;
    }
    let mut rfc8414 = issuer.clone();
    rfc8414.set_path(&format!("/.well-known/openid-configuration/{path}"));
    error.url() == Some(&rfc8414)
}

/// Discovers an OIDC issuer, fetches its signing keys, and builds an OpenID client.
///
/// HTTPS discovery uses the library's flow and also tries issuer-relative discovery
/// if the RFC 8414 discovery URL returns an HTTP 4xx. The compatibility request and
/// its signing-key request require HTTPS and disable redirects. Set `allow_http`
/// only for trusted HTTP issuers. For those issuers, the discovery document must
/// report the configured issuer exactly, the signing keys must share its origin,
/// and the HTTP client disables redirect following.
///
/// # Errors
///
/// Returns an error if the issuer violates the transport policy, discovery
/// metadata is invalid, or the signing keys cannot be fetched.
pub(crate) async fn discover<C: Claims + CompactJson>(
    new_builder: impl Fn() -> anyhow::Result<ClientBuilder>,
    client_id: String,
    client_secret: Option<String>,
    issuer: Url,
    allow_http: bool,
) -> anyhow::Result<Client<Discovered, C>> {
    let https = issuer.scheme() == "https";
    if https {
        match Client::discover_with_client(
            new_builder()?.https_only(true).build()?,
            client_id.clone(),
            client_secret.clone(),
            None,
            issuer.clone(),
        )
        .await
        {
            Ok(client) => return Ok(client),
            // openid falls back only on 404. See the upstream issue.
            // https://github.com/kilork/openid/issues/118
            Err(Error::Http(error)) if is_rfc8414_client_error(&issuer, &error) => {}
            Err(error) => return Err(error.into()),
        }
    }

    ensure!(
        https || (allow_http && issuer.scheme() == "http"),
        "OIDC issuer must use HTTPS unless HTTP is explicitly enabled: {issuer}"
    );

    let mut discovery_url = issuer.clone();
    discovery_url
        .path_segments_mut()
        .map_err(|()| anyhow::anyhow!("Invalid OIDC issuer URL"))?
        .pop_if_empty()
        .extend([".well-known", "openid-configuration"]);

    let mut builder = new_builder()?.redirect(Policy::none());
    if https {
        builder = builder.https_only(true);
    }
    let http = builder.build()?;
    let mut response = http.get(discovery_url).send().await?;
    ensure!(
        response.status().is_success(),
        "OIDC discovery returned HTTP {}",
        response.status()
    );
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
    let keys = if https {
        ensure!(
            config.authorization_endpoint.scheme() == "https"
                && config.token_endpoint.scheme() == "https",
            "OIDC authorization and token endpoints must use HTTPS"
        );
        jwks_with_max_size(&http, config.jwks_uri.clone(), MAX_DISCOVERY_BYTES).await?
    } else {
        ensure!(
            config.jwks_uri.origin() == issuer.origin(),
            "OIDC signing keys must use the same origin as the HTTP issuer"
        );
        jwks_insecure(&http, config.jwks_uri.clone()).await?
    };
    let mut client = Client::new(
        config.into(),
        client_id,
        client_secret,
        None,
        http,
        Some(keys),
    );
    if !https {
        client.allow_insecure_endpoints();
    }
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
                                "redirect-keys" => format!("{base}/redirect-keys"),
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
        let issuer = Url::parse(&format!("{base}/example"))?;
        let rfc8414 = Client::<Discovered, StandardClaims>::discover_with_client(
            builder().build()?,
            "test-client".into(),
            None,
            None,
            issuer.clone(),
        )
        .await
        .err();
        assert!(
            matches!(&rfc8414, Some(openid::error::Error::Http(error)) if error.status() == Some(reqwest::StatusCode::BAD_REQUEST)),
            "expected HTTP 400 from the RFC 8414 path, got {rfc8414:?}"
        );

        for realm in ["example", "forbidden", "not-found"] {
            let issuer = Url::parse(&format!("{base}/{realm}"))?;
            let client = discover::<StandardClaims>(
                || Ok(builder()),
                "test-client".into(),
                None,
                issuer.clone(),
                false,
            )
            .await?;
            assert_eq!(client.config().issuer, issuer);
        }

        for realm in ["wrong-issuer", "http-keys", "redirect-keys", "server-error"] {
            let issuer = Url::parse(&format!("{base}/{realm}"))?;
            let result = discover::<StandardClaims>(
                || Ok(builder()),
                "test-client".into(),
                None,
                issuer,
                false,
            )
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
                || Ok(ClientBuilder::new()),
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
            || Ok(ClientBuilder::new()),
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
