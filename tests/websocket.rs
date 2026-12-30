//! WebSocket handshakes and frame tunnels through the plain and TLS proxy paths.

// The proxy child is reaped in `ProxyProc::drop` (kill + wait), which the
// lint cannot see.
#![allow(clippy::zombie_processes)]

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_hdr_async, WebSocketStream};

struct ProxyProc {
    child: Child,
    _dir: TempDir,
}

impl Drop for ProxyProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Spawn the proxy binary with explicit passthrough and optional upstream CA.
async fn spawn_proxy(policies: &str, upstream_ca: Option<&str>) -> (SocketAddr, ProxyProc) {
    let dir = TempDir::new().unwrap();
    let port = free_port().await;
    let upstream_ca_config = if let Some(pem) = upstream_ca {
        std::fs::write(dir.path().join("upstream-ca.pem"), pem).unwrap();
        "upstream_ca: upstream-ca.pem\n"
    } else {
        ""
    };
    let config = format!(
        "listen: 127.0.0.1:{port}\nca_cert: ca.pem\nca_key: ca-key.pem\nfallback: passthrough\n{upstream_ca_config}{policies}"
    );
    std::fs::write(dir.path().join("config.yaml"), config).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_mitmproxy"))
        .arg("config.yaml")
        .current_dir(dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return (addr, ProxyProc { child, _dir: dir });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("proxy did not start listening on {addr}");
}

async fn echo_websocket<S>(stream: S, expected_host: String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ws = accept_hdr_async(stream, move |request: &Request, mut response: Response| {
        assert_eq!(
            request.headers().get("host").unwrap(),
            expected_host.as_str()
        );
        assert_eq!(request.headers().get("connection").unwrap(), "upgrade");
        assert_eq!(request.headers().get("upgrade").unwrap(), "websocket");
        assert!(!request.headers().contains_key("x-private"));
        response.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("Upgrade, X-Private"),
        );
        response
            .headers_mut()
            .insert("x-private", http::HeaderValue::from_static("hidden"));
        Ok(response)
    })
    .await
    .unwrap();
    while let Some(msg) = ws.next().await {
        let msg = msg.unwrap();
        if msg.is_close() {
            break;
        }
        ws.send(msg).await.unwrap();
    }
}

/// Plain-TCP WebSocket echo server.
async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(echo_websocket(stream, addr.to_string()));
        }
    });
    addr
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// Open a TCP connection to the proxy and do an absolute-form WS handshake.
/// Returns the stream and the raw response head.
async fn ws_handshake(proxy: SocketAddr, target: SocketAddr) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request = format!(
        "GET http://{target}/chat HTTP/1.1\r\n\
         Host: {target}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade, X-Private\r\n\
         X-Private: hidden\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    (stream, head)
}

#[tokio::test]
async fn websocket_echo_through_plain_proxy() {
    let echo = spawn_echo_server().await;
    let (proxy, _proc) = spawn_proxy("", None).await;

    let (stream, head) = ws_handshake(proxy, echo).await;
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "unexpected response: {head}"
    );
    assert!(
        head.to_ascii_lowercase().contains("sec-websocket-accept"),
        "missing Sec-WebSocket-Accept: {head}"
    );
    assert!(!head.to_ascii_lowercase().contains("x-private"), "{head}");

    let mut ws = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    ws.send(Message::Text("hello tunnel".into())).await.unwrap();
    let echoed = ws.next().await.unwrap().unwrap();
    assert_eq!(echoed, Message::Text("hello tunnel".into()));
}

#[tokio::test]
async fn websocket_handshake_blocked_by_policy() {
    let echo = spawn_echo_server().await;
    let (proxy, _proc) = spawn_proxy(
        "policies:\n  - match:\n      host: 127.0.0.1\n    action:\n      block: true\n",
        None,
    )
    .await;

    // Policy blocks before any upstream connection is made, so there is no
    // tunnel: the proxy itself answers with the policy status.
    let (_stream, head) = ws_handshake(proxy, echo).await;
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "unexpected response: {head}"
    );
}

#[tokio::test]
async fn unsolicited_or_invalid_upgrade_responses_are_rejected() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (proxy, _proc) = spawn_proxy("", None).await;
        for (websocket, response) in [
            (false, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: accepted\r\n\r\n"),
            (true, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\nSec-WebSocket-Accept: accepted\r\n\r\n"),
            (true, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, Sec-WebSocket-Accept\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: accepted\r\n\r\n"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let origin = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _request = read_head(&mut stream).await;
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            let head = if websocket {
                ws_handshake(proxy, target).await.1
            } else {
                let mut stream = TcpStream::connect(proxy).await.unwrap();
                stream
                    .write_all(format!("GET http://{target}/chat HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                read_head(&mut stream).await
            };
            assert!(head.starts_with("HTTP/1.1 502"), "{head}");
            origin.await.unwrap();
        }
    })
    .await
    .expect("test timed out");
}

/// A local CA and TLS origin offering both protocols, with h2 preferred.
fn upstream_identity() -> (String, rustls::ServerConfig) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test upstream CA");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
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
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (ca_cert.pem(), config)
}

#[tokio::test]
async fn websocket_over_tls_uses_http1_upstream_and_bound_host() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream_ca, config) = upstream_identity();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = TlsAcceptor::from(Arc::new(config)).accept(stream).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
            echo_websocket(stream, format!("localhost:{port}")).await;
        });
        let (proxy, proc) = spawn_proxy("", Some(&upstream_ca)).await;
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        let target = format!("localhost:{port}");
        stream
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let connect = read_head(&mut stream).await;
        assert!(connect.starts_with("HTTP/1.1 200"), "{connect}");

        let mut roots = rustls::RootCertStore::empty();
        let ca_pem = std::fs::read(proc._dir.path().join("ca.pem")).unwrap();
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
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap()
            .to_owned();
        let mut stream = TlsConnector::from(Arc::new(client_config))
            .connect(server_name, stream)
            .await
            .unwrap();
        stream.write_all(b"GET /chat HTTP/1.1\r\nHost: evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade, X-Private\r\nX-Private: hidden\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
        let head = read_head(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(!head.to_ascii_lowercase().contains("x-private"), "{head}");
        let mut ws = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
        ws.send(Message::Text("secure tunnel".into())).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), Message::Text("secure tunnel".into()));
        ws.close(None).await.unwrap();
        origin.await.unwrap();
    })
    .await
    .expect("test timed out");
}
