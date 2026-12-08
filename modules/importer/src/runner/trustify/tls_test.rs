//! TLS transport for the importer tests' Wiremock servers.

use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    ssl::{Ssl, SslAcceptor, SslMethod},
    x509::{
        X509, X509NameBuilder,
        extension::{ExtendedKeyUsage, SubjectAlternativeName},
    },
};
use reqwest::{Certificate, ClientBuilder};
use std::{net::SocketAddr, ops::Deref, pin::Pin, sync::LazyLock};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_openssl::SslStream;

/// A loopback certificate and its server-side TLS configuration.
struct TestTls {
    certificate: Certificate,
    acceptor: SslAcceptor,
}

static TLS: LazyLock<TestTls> =
    LazyLock::new(|| test_tls().expect("create the importer test certificate"));

/// Trust the loopback certificate while retaining certificate and hostname checks.
pub(super) fn trust_test_certificate(client: ClientBuilder) -> ClientBuilder {
    client.tls_certs_only([TLS.certificate.clone()])
}

/// Generate a fresh certificate for the test process.
fn test_tls() -> anyhow::Result<TestTls> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "127.0.0.1")?;
    let name = name.build();
    let mut certificate = X509::builder()?;
    certificate.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    certificate.set_serial_number(&serial)?;
    certificate.set_subject_name(&name)?;
    certificate.set_issuer_name(&name)?;
    certificate.set_pubkey(&key)?;
    let start = Asn1Time::days_from_now(0)?;
    let end = Asn1Time::days_from_now(1)?;
    certificate.set_not_before(&start)?;
    certificate.set_not_after(&end)?;
    certificate.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    let subject = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&certificate.x509v3_context(None, None))?;
    certificate.append_extension(subject)?;
    certificate.sign(&key, MessageDigest::sha256())?;
    let certificate = certificate.build();
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls_server())?;
    acceptor.set_private_key(&key)?;
    acceptor.set_certificate(&certificate)?;
    Ok(TestTls {
        certificate: Certificate::from_der(&certificate.to_der()?)?,
        acceptor: acceptor.build(),
    })
}

/// Wiremock server with a loopback TLS listener in front of it.
pub(super) struct MockServer {
    mock: wiremock::MockServer,
    uri: String,
    task: JoinHandle<()>,
}

impl MockServer {
    /// Start a TLS listener that forwards the decrypted stream to Wiremock.
    pub(super) async fn start() -> anyhow::Result<Self> {
        let mock = wiremock::MockServer::start().await;
        let upstream = *mock.address();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let uri = format!("https://{}", listener.local_addr()?);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Err(error) = forward(stream, upstream).await {
                        tracing::debug!(%error, "test TLS connection closed");
                    }
                });
            }
        });
        Ok(Self { mock, uri, task })
    }

    /// Return the HTTPS endpoint used by the importer under test.
    pub(super) fn uri(&self) -> &str {
        &self.uri
    }
}

impl Deref for MockServer {
    type Target = wiremock::MockServer;

    fn deref(&self) -> &Self::Target {
        &self.mock
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Terminate TLS and relay one connection to the HTTP mock server.
async fn forward(stream: TcpStream, upstream: SocketAddr) -> anyhow::Result<()> {
    let ssl = Ssl::new(TLS.acceptor.context())?;
    let mut stream = SslStream::new(ssl, stream)?;
    Pin::new(&mut stream).accept().await?;
    let mut upstream = TcpStream::connect(upstream).await?;
    copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}
