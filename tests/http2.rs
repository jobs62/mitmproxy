//! End-to-end HTTP/2 test through the intercepted CONNECT path.
//!
//! Setup: spawn the real proxy binary with a temp config + generated CA, run
//! a local TLS upstream that advertises only one ALPN protocol, CONNECT to it
//! through the proxy with an h2-only client, and assert the response. The
//! proxy verifies upstream certs against webpki roots, so the config's
//! `upstream_ca` knob adds the test CA to the proxy's root store.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Version};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// One self-signed CA + a `localhost` server cert signed by it.
fn upstream_identity() -> (String, rustls::ServerConfig) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test upstream CA");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .distinguished_name
        .push(DnType::CommonName, "localhost".to_string());
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut config = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![server_cert.der().clone()],
        PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = Vec::new();
    (ca_cert.pem(), config)
}

/// Spawn a TLS upstream answering `marker` to every request; `alpn` is the
/// only protocol it advertises. Returns its port.
async fn spawn_upstream(alpn: &'static [u8], marker: &'static str) -> (u16, String) {
    let (ca_pem, mut config) = upstream_identity();
    config.alpn_protocols = vec![alpn.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = acceptor.accept(stream).await.unwrap();
                let expected_host = format!("localhost:{port}");
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let valid_target = req
                        .uri()
                        .path_and_query()
                        .is_some_and(|target| target.as_str() == "/hello?via=proxy");
                    let valid_http1 = req.uri().authority().is_none()
                        && req
                            .headers()
                            .get(http::header::HOST)
                            .is_some_and(|host| host == expected_host.as_str());
                    let valid_http2 = req.uri().scheme_str() == Some("https")
                        && req
                            .uri()
                            .authority()
                            .is_some_and(|authority| authority.as_str() == expected_host.as_str());
                    let valid_authority = if alpn == b"h2" {
                        valid_http2
                    } else {
                        valid_http1
                    };
                    async move {
                        let mut res = Response::new(Full::new(Bytes::from(marker)));
                        if !valid_target || !valid_authority {
                            *res.status_mut() = http::StatusCode::BAD_REQUEST;
                        }
                        Ok::<_, Infallible>(res)
                    }
                });
                let io = TokioIo::new(tls);
                let served = if alpn == b"h2" {
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await
                } else {
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await
                };
                served.unwrap();
            });
        }
    });
    (port, ca_pem)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Spawn the proxy binary; returns (child, proxy addr, tempdir with ca.pem).
async fn spawn_proxy(dir: &Path, upstream_ca_pem: &str) -> (tokio::process::Child, SocketAddr) {
    let port = free_port();
    std::fs::write(dir.join("upstream-ca.pem"), upstream_ca_pem).unwrap();
    let config = format!(
        "listen: 127.0.0.1:{port}\nca_cert: ca.pem\nca_key: ca-key.pem\nupstream_ca: upstream-ca.pem\nfallback: passthrough\n"
    );
    let config_path = dir.join("config.yaml");
    std::fs::write(&config_path, config).unwrap();
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_mitmproxy"))
        .arg(&config_path)
        .current_dir(dir)
        .env("RUST_LOG", "mitmproxy=debug")
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // Wait until the CA is on disk and the listener accepts connections.
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for _ in 0..100 {
        if dir.join("ca.pem").exists() && TcpStream::connect(addr).await.is_ok() {
            return (child, addr);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("proxy did not start listening");
}

/// CONNECT through the proxy, then negotiate TLS (h2 only) with the forged
/// cert and issue one h2 request. Returns (status, version, body).
async fn h2_request_via_proxy(
    proxy_addr: SocketAddr,
    dir: &Path,
    upstream_port: u16,
    request_uri: &str,
) -> (http::StatusCode, Version, Bytes) {
    let target = format!("localhost:{upstream_port}");
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "proxy closed CONNECT");
        buf.extend_from_slice(&chunk[..n]);
    }
    assert!(
        buf.starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&buf)
    );

    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = std::fs::read(dir.join("ca.pem")).unwrap();
    for cert in rustls_pemfile::certs(&mut &ca_pem[..]) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut client_config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();
    let tls = TlsConnector::from(Arc::new(client_config))
        .connect(server_name, stream)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "proxy did not negotiate h2 downstream"
    );

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::get(request_uri)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    let status = res.status();
    let version = res.version();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, version, body)
}

async fn run_case(upstream_alpn: &'static [u8], marker: &'static str) -> (Version, Bytes) {
    let (upstream_port, ca_pem) = spawn_upstream(upstream_alpn, marker).await;
    let dir = tempfile::tempdir().unwrap();
    let (_child, proxy_addr) = spawn_proxy(dir.path(), &ca_pem).await;
    let uri = format!("https://localhost:{upstream_port}/hello?via=proxy");
    let (status, version, body) =
        h2_request_via_proxy(proxy_addr, dir.path(), upstream_port, &uri).await;
    assert_eq!(status, http::StatusCode::OK, "body: {body:?}");
    (version, body)
}

#[tokio::test]
async fn h2_downstream_to_h2_only_upstream() {
    let (version, body) =
        tokio::time::timeout(Duration::from_secs(30), run_case(b"h2", "h2-upstream-ok"))
            .await
            .expect("test timed out");
    assert_eq!(version, Version::HTTP_2);
    assert_eq!(body.as_ref(), b"h2-upstream-ok");
}

#[tokio::test]
async fn h2_downstream_to_http1_only_upstream() {
    // ALPN fallback: upstream advertises only http/1.1, so the proxy must
    // speak HTTP/1.1 upstream while the client connection stays h2.
    let (version, body) = tokio::time::timeout(
        Duration::from_secs(30),
        run_case(b"http/1.1", "http1-upstream-ok"),
    )
    .await
    .expect("test timed out");
    assert_eq!(version, Version::HTTP_2);
    assert_eq!(body.as_ref(), b"http1-upstream-ok");
}

#[tokio::test]
async fn h2_authority_and_scheme_must_match_connect_destination() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (upstream_port, ca_pem) = spawn_upstream(b"h2", "bound-authority").await;
        let dir = tempfile::tempdir().unwrap();
        let (_child, proxy_addr) = spawn_proxy(dir.path(), &ca_pem).await;
        let other_port = if upstream_port == u16::MAX {
            upstream_port - 1
        } else {
            upstream_port + 1
        };
        for (uri, expected) in [
            (
                format!("https://LOCALHOST:{upstream_port}/hello?via=proxy"),
                http::StatusCode::OK,
            ),
            (
                format!("https://example.com:{upstream_port}/hello?via=proxy"),
                http::StatusCode::BAD_REQUEST,
            ),
            (
                format!("https://localhost:{other_port}/hello?via=proxy"),
                http::StatusCode::BAD_REQUEST,
            ),
            (
                format!("http://localhost:{upstream_port}/hello?via=proxy"),
                http::StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, version, body) =
                h2_request_via_proxy(proxy_addr, dir.path(), upstream_port, &uri).await;
            assert_eq!(version, Version::HTTP_2);
            assert_eq!(status, expected, "{uri}: {body:?}");
            if status == http::StatusCode::OK {
                assert_eq!(body.as_ref(), b"bound-authority");
            }
        }
    })
    .await
    .expect("test timed out");
}
