//! WebSocket tunneling through the plain-HTTP proxy path: handshake relay,
//! bidirectional frame tunnel, and policy blocking of WS handshakes.
//!
//! The TLS-intercepted wss:// path is not covered here: `forward()` always
//! verifies the upstream against `webpki-roots` only, so no local TLS echo
//! server can pass verification without changing production code. Both paths
//! share `forward()`, which is what the WS logic lives in.

// The proxy child is reaped in `ProxyProc::drop` (kill + wait), which the
// lint cannot see.
#![allow(clippy::zombie_processes)]

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, WebSocketStream};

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

/// Spawn the proxy binary with a temp config; `policies` is a YAML snippet
/// inserted under `policies:` (empty for the permissive default).
async fn spawn_proxy(policies: &str) -> (SocketAddr, ProxyProc) {
    let dir = TempDir::new().unwrap();
    let port = free_port().await;
    let config = format!(
        "listen: 127.0.0.1:{port}\nca_cert: ca.pem\nca_key: ca-key.pem\nfallback: passthrough\n{policies}"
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

/// Plain-TCP WebSocket echo server.
async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut ws = accept_async(stream).await.unwrap();
                while let Some(msg) = ws.next().await {
                    let msg = msg.unwrap();
                    if msg.is_close() {
                        break;
                    }
                    ws.send(msg).await.unwrap();
                }
            });
        }
    });
    addr
}

/// Open a TCP connection to the proxy and do an absolute-form WS handshake.
/// Returns the stream and the raw response head.
async fn ws_handshake(proxy: SocketAddr, target: SocketAddr) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request = format!(
        "GET http://{target}/chat HTTP/1.1\r\n\
         Host: {target}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    (stream, String::from_utf8(head).unwrap())
}

#[tokio::test]
async fn websocket_echo_through_plain_proxy() {
    let echo = spawn_echo_server().await;
    let (proxy, _proc) = spawn_proxy("").await;

    let (stream, head) = ws_handshake(proxy, echo).await;
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "unexpected response: {head}"
    );
    assert!(
        head.to_ascii_lowercase().contains("sec-websocket-accept"),
        "missing Sec-WebSocket-Accept: {head}"
    );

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
