//! Proxy core: plain-HTTP forwarding and CONNECT-based TLS interception.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderName, HOST};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::ca::Ca;
use crate::policy::{BoxedBody, Engine};

#[derive(Clone)]
pub struct Proxy {
    ca: Ca,
    engine: Arc<Engine>,
    upstream_tls: Arc<ClientConfig>,
}

fn empty() -> BoxedBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn error_response(status: StatusCode, msg: &str) -> Response<BoxedBody> {
    let mut res = Response::new(empty());
    *res.status_mut() = status;
    res.headers_mut().insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("0"),
    );
    tracing::debug!(%status, msg, "proxy response");
    res
}

fn single_header_value(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    if headers.get_all(&name).iter().nth(1).is_some() {
        None
    } else {
        headers.get(name)
    }
}

fn has_websocket_upgrade_headers(headers: &HeaderMap) -> bool {
    let upgrade = headers
        .get_all(http::header::UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
        });
    let connection = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        });
    upgrade && connection
}

/// True for a valid HTTP/1.1 WebSocket upgrade request (RFC 6455 §4.1).
fn is_websocket_upgrade(req: &Request<BoxedBody>) -> bool {
    let headers = req.headers();
    let mut decoded_key = [0; 18];
    req.version() == http::Version::HTTP_11
        && req.method() == Method::GET
        && has_websocket_upgrade_headers(headers)
        && single_header_value(headers, http::header::SEC_WEBSOCKET_VERSION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "13")
        && single_header_value(headers, http::header::SEC_WEBSOCKET_KEY)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                matches!(
                    base64::engine::general_purpose::STANDARD
                        .decode_slice(v.trim(), &mut decoded_key),
                    Ok(16)
                )
            })
}

/// Parse a single validated authority, rejecting userinfo and malformed ports.
fn host_port(authority: &http::uri::Authority, default_port: u16) -> Option<(String, u16)> {
    let value = authority.as_str();
    if value.contains('@') {
        return None;
    }
    let raw_host = authority.host();
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.ends_with('.') || rustls::pki_types::ServerName::try_from(host.clone()).is_err() {
        return None;
    }
    let rest = value.strip_prefix(raw_host)?;
    let port = if rest.is_empty() {
        default_port
    } else {
        let raw_port = rest.strip_prefix(':')?;
        if raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        raw_port.parse::<u16>().ok().filter(|p| *p != 0)?
    };
    Some((host, port))
}

fn same_host(a: &str, b: &str) -> bool {
    a == b
        || (a.contains(':')
            && b.contains(':')
            && matches!(
                (a.parse::<std::net::Ipv6Addr>(), b.parse::<std::net::Ipv6Addr>()),
                (Ok(a), Ok(b)) if a == b
            ))
}

fn formatted_authority(host: &str, port: u16, default_port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Strip both standard hop-by-hop fields and fields named by Connection.
fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), ()> {
    let mut named = Vec::new();
    for value in headers.get_all(http::header::CONNECTION) {
        for name in value.to_str().map_err(|_| ())?.split(',') {
            let name = name.trim();
            if !name.is_empty() {
                named.push(HeaderName::from_bytes(name.as_bytes()).map_err(|_| ())?);
            }
        }
    }
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Ok(())
}

/// Use the origin-form target required by HTTP/1.1 origins, not the proxy URI.
fn use_origin_form(req: &mut Request<BoxedBody>) {
    if !req.headers().contains_key(HOST) {
        // An HTTP/2 client can send :authority without a Host header.
        let authority = req.uri().authority().expect("forwarding URI authority");
        let host = http::HeaderValue::from_str(authority.as_str()).expect("valid URI authority");
        req.headers_mut().insert(HOST, host);
    }
    *req.uri_mut() = req
        .uri()
        .path_and_query()
        .cloned()
        .map_or_else(|| Uri::from_static("/"), Uri::from);
    if req.version() == http::Version::HTTP_2 {
        *req.version_mut() = http::Version::HTTP_11;
    }
}

impl Proxy {
    /// Root store + client config for upstream TLS verification. `extra_ca`
    /// is an optional PEM file of additional root certificates (e.g. a
    /// private CA for test origins). ALPN advertises h2 with http/1.1
    /// fallback.
    pub fn upstream_tls_config(
        extra_ca: Option<&std::path::Path>,
    ) -> std::io::Result<ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = extra_ca {
            let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert?;
                roots
                    .add(cert)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            }
        }
        let mut config = ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(config)
    }

    pub fn new(ca: Ca, engine: Engine, upstream_tls: Arc<ClientConfig>) -> Self {
        Self {
            ca,
            engine: Arc::new(engine),
            upstream_tls,
        }
    }

    /// Entry point: service for client-facing connections (plain HTTP on the
    /// proxy listener; CONNECT requests trigger interception).
    pub async fn serve(
        &self,
        req: Request<Incoming>,
        client_addr: SocketAddr,
    ) -> Result<Response<BoxedBody>, Infallible> {
        if req.method() == Method::CONNECT {
            return self.handle_connect(req, client_addr).await;
        }
        // Only HTTP absolute-form requests may use the plaintext forwarding path.
        if req.uri().scheme_str() != Some("http") {
            return Ok(error_response(StatusCode::BAD_REQUEST, "expected http URI"));
        }
        let (host, port) = match req.uri().authority().and_then(|a| host_port(a, 80)) {
            Some(destination) => destination,
            None => return Ok(error_response(StatusCode::BAD_REQUEST, "invalid authority")),
        };
        let (parts, body) = req.into_parts();
        let res = self
            .forward(Request::from_parts(parts, body.boxed()), host, port, false)
            .await;
        Ok(res)
    }

    async fn handle_connect(
        &self,
        req: Request<Incoming>,
        client_addr: SocketAddr,
    ) -> Result<Response<BoxedBody>, Infallible> {
        let (host, port) = match req.uri().authority().and_then(|a| host_port(a, 443)) {
            Some(destination) => destination,
            None => {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid CONNECT authority",
                ))
            }
        };
        if self.engine.blocks_connect(&host, port) {
            tracing::info!(%host, "CONNECT blocked by policy");
            return Ok(error_response(StatusCode::FORBIDDEN, "blocked"));
        }
        tracing::info!(%host, port, %client_addr, "CONNECT intercepted");

        let proxy = self.clone();
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    if let Err(e) = proxy.serve_tls(upgraded, host, port).await {
                        tracing::error!(error = %e, "TLS interception failed");
                    }
                }
                Err(e) => tracing::error!(error = %e, "upgrade failed"),
            }
        });
        Ok(Response::new(empty()))
    }

    /// After a CONNECT: accept TLS with a forged cert, then serve the inner
    /// HTTP connection request-by-request.
    async fn serve_tls(
        &self,
        upgraded: Upgraded,
        host: String,
        port: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let certified_key = self.ca.certified_key(&host);

        struct Resolver(Arc<rustls::sign::CertifiedKey>);
        impl std::fmt::Debug for Resolver {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("Resolver")
            }
        }
        impl rustls::server::ResolvesServerCert for Resolver {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }

        let mut server_config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(certified_key)));
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls = TlsAcceptor::from(Arc::new(server_config))
            .accept(TokioIo::new(upgraded))
            .await?;

        let proxy = self.clone();
        let authority = formatted_authority(&host, port, 443);
        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .preserve_header_case(true)
            .title_case_headers(true);
        builder
            .serve_connection_with_upgrades(
                TokioIo::new(tls),
                service_fn(move |req| {
                    let proxy = proxy.clone();
                    let authority = authority.clone();
                    let host = host.clone();
                    async move {
                        let res = proxy.forward_intercepted(req, host, port, authority).await;
                        Ok::<_, Infallible>(res)
                    }
                }),
            )
            .await?;
        Ok(())
    }

    /// Inner (decrypted) request: rewrite to full form and forward upstream.
    async fn forward_intercepted(
        &self,
        req: Request<Incoming>,
        host: String,
        port: u16,
        authority: String,
    ) -> Response<BoxedBody> {
        let valid_target = if req.version() == http::Version::HTTP_2 {
            req.uri()
                .scheme_str()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
                && req
                    .uri()
                    .authority()
                    .and_then(|a| host_port(a, 443))
                    .is_some_and(|(request_host, request_port)| {
                        same_host(&request_host, &host) && request_port == port
                    })
        } else {
            req.uri().authority().is_none() && req.uri().scheme().is_none()
        };
        if req.method() == Method::CONNECT || !valid_target || !req.uri().path().starts_with('/') {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid intercepted request target",
            );
        }
        let (mut parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        parts.uri = format!("https://{authority}{path}")
            .parse::<Uri>()
            .expect("rebuilt uri");
        self.forward(Request::from_parts(parts, body.boxed()), host, port, true)
            .await
    }

    /// Send a request to the origin over a fresh connection and relay the
    /// response. Rules (block, inject) are applied here.
    async fn forward(
        &self,
        mut req: Request<BoxedBody>,
        host: String,
        port: u16,
        tls: bool,
    ) -> Response<BoxedBody> {
        let websocket = is_websocket_upgrade(&req);
        if strip_hop_headers(req.headers_mut()).is_err() {
            return error_response(StatusCode::BAD_REQUEST, "invalid Connection header");
        }
        // Connection-nominated fields stay stripped, including WebSocket fields.
        let websocket = websocket
            && req.headers().contains_key(http::header::SEC_WEBSOCKET_KEY)
            && req
                .headers()
                .contains_key(http::header::SEC_WEBSOCKET_VERSION);
        if websocket {
            req.headers_mut().insert(
                http::header::CONNECTION,
                HeaderValue::from_static("upgrade"),
            );
            req.headers_mut()
                .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        }
        let authority = formatted_authority(&host, port, if tls { 443 } else { 80 });
        let host_header = match HeaderValue::from_str(&authority) {
            Ok(value) => value,
            Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid host"),
        };
        req.headers_mut().insert(HOST, host_header);
        if let Err(status) = self.engine.process(&mut req, &host, port, tls).await {
            return error_response(status, "policy");
        }

        tracing::info!(%host, port, method = %req.method(), "forwarding");

        let addr = formatted_authority(&host, port, 0);
        let stream = match TcpStream::connect((host.as_str(), port)).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(%addr, error = %e, "upstream connect failed");
                return error_response(StatusCode::BAD_GATEWAY, "connect failed");
            }
        };

        // Capture the client-side upgrade handle before the request is moved
        // into `send_request`; the server connection fulfills it once it has
        // relayed the 101.
        let client_upgrade = websocket.then(|| hyper::upgrade::on(&mut req));

        let res = if tls {
            let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
                Ok(n) => n.to_owned(),
                Err(_) => return error_response(StatusCode::BAD_REQUEST, "bad server name"),
            };
            let upstream_tls = if websocket {
                let mut config = (*self.upstream_tls).clone();
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                Arc::new(config)
            } else {
                self.upstream_tls.clone()
            };
            let connector = TlsConnector::from(upstream_tls);
            let tls_stream = match connector.connect(server_name, stream).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(%host, error = %e, "upstream TLS failed");
                    return error_response(StatusCode::BAD_GATEWAY, "upstream TLS failed");
                }
            };
            if tls_stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                // h2 forbids connection-scoped headers; :authority (derived
                // from the absolute URI by hyper) replaces Host.
                for h in [
                    HOST,
                    http::header::HeaderName::from_static("keep-alive"),
                    http::header::TRANSFER_ENCODING,
                    http::header::UPGRADE,
                ] {
                    req.headers_mut().remove(h);
                }
                let (mut sender, conn) = match hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(tls_stream),
                )
                .await
                {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::error!(%host, error = %e, "upstream h2 handshake failed");
                        return error_response(StatusCode::BAD_GATEWAY, "handshake failed");
                    }
                };
                tokio::spawn(async move {
                    if let Err(e) = conn.await {
                        tracing::debug!(error = %e, "upstream conn closed");
                    }
                });
                sender.send_request(req).await
            } else {
                use_origin_form(&mut req);
                let (mut sender, conn) =
                    match hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::error!(%host, error = %e, "upstream handshake failed");
                            return error_response(StatusCode::BAD_GATEWAY, "handshake failed");
                        }
                    };
                tokio::spawn(async move {
                    if let Err(e) = conn.with_upgrades().await {
                        tracing::debug!(error = %e, "upstream conn closed");
                    }
                });
                sender.send_request(req).await
            }
        } else {
            use_origin_form(&mut req);
            let (mut sender, conn) =
                match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::error!(%host, error = %e, "upstream handshake failed");
                        return error_response(StatusCode::BAD_GATEWAY, "handshake failed");
                    }
                };
            tokio::spawn(async move {
                if let Err(e) = conn.with_upgrades().await {
                    tracing::debug!(error = %e, "upstream conn closed");
                }
            });
            sender.send_request(req).await
        };

        match res {
            Ok(mut r) => {
                let switching = r.status() == StatusCode::SWITCHING_PROTOCOLS;
                if switching
                    && (client_upgrade.is_none()
                        || !has_websocket_upgrade_headers(r.headers())
                        || single_header_value(r.headers(), http::header::SEC_WEBSOCKET_ACCEPT)
                            .is_none())
                {
                    return error_response(StatusCode::BAD_GATEWAY, "invalid upstream upgrade");
                }
                if strip_hop_headers(r.headers_mut()).is_err() {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "invalid upstream Connection header",
                    );
                }
                if switching {
                    if single_header_value(r.headers(), http::header::SEC_WEBSOCKET_ACCEPT)
                        .is_none()
                    {
                        return error_response(StatusCode::BAD_GATEWAY, "invalid upstream upgrade");
                    }
                    r.headers_mut().insert(
                        http::header::CONNECTION,
                        HeaderValue::from_static("upgrade"),
                    );
                    r.headers_mut()
                        .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
                    let client_upgrade = client_upgrade.expect("validated WebSocket request");
                    let server_upgrade = hyper::upgrade::on(&mut r);
                    tokio::spawn(async move {
                        match tokio::try_join!(client_upgrade, server_upgrade) {
                            Ok((client, server)) => {
                                let mut client = TokioIo::new(client);
                                let mut server = TokioIo::new(server);
                                match tokio::io::copy_bidirectional(&mut client, &mut server).await
                                {
                                    Ok((sent, received)) => {
                                        tracing::debug!(%host, sent, received, "websocket tunnel closed")
                                    }
                                    Err(e) => {
                                        tracing::debug!(%host, error = %e, "websocket tunnel closed with error")
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::debug!(%host, error = %e, "websocket upgrade failed to materialize")
                            }
                        }
                    });
                }
                r.map(|b| b.boxed())
            }
            Err(e) => {
                tracing::error!(%host, error = %e, "upstream request failed");
                error_response(StatusCode::BAD_GATEWAY, "request failed")
            }
        }
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::config::Config;
    use rustls::pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{timeout, Duration};

    struct Resolver(Arc<rustls::sign::CertifiedKey>);
    impl std::fmt::Debug for Resolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Resolver")
        }
    }
    impl rustls::server::ResolvesServerCert for Resolver {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    fn engine(yaml: &str) -> std::io::Result<Engine> {
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        config.build_engine(
            std::path::Path::new("."),
            Arc::new(Proxy::upstream_tls_config(None).unwrap()),
        )
    }

    fn rule(port: u16) -> String {
        format!(
            r#"
fallback: block
policies:
  - match:
      host: localhost
      port: {port}
      methods: [GET]
      paths: [/allowed]
      headers:
        authorization: Bearer placeholder
    action:
      modify:
        authorization: Bearer secret
"#
        )
    }

    fn request(method: Method, uri: &str) -> Request<BoxedBody> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", "Bearer placeholder")
            .body(empty())
            .unwrap()
    }

    #[test]
    fn security_configuration_rejects_unsafe_rules() {
        for yaml in [
            "fallback: passthrough\npolicies:\n  - match: {host: example.com}\n    action: {modify: {authorization: secret}}\n",
            "policies:\n  - match: {}\n    action: {modify: {authorization: secret}}\n",
            "policies:\n  - match: {host: '*.example.com'}\n    action: {modify: {authorization: secret}}\n",
            "policies:\n  - match: {host: example.com}\n    action: {modify: {host: evil.example}}\n",
            "policies:\n  - match: {host: example.com, port: 0}\n    action: {modify: {authorization: secret}}\n",
            "policies:\n  - match: {host: example.com, paths: ['relative']}\n    action: {modify: {authorization: secret}}\n",
        ] {
            assert!(engine(yaml).is_err(), "accepted {yaml}");
        }
        assert!(serde_yaml::from_str::<Config>(
            "policies:\n  - match: {host: example.com, method: GET}\n    action: {block: true}\n"
        )
        .is_err());
    }

    #[test]
    fn security_authorities_reject_ambiguous_targets() {
        for value in [
            "user@example.com:443",
            "example.com:0",
            "example.com:99999",
            "example.com:abc",
            "example.com:",
            "example.com.:443",
        ] {
            let authority = value.parse::<http::uri::Authority>().unwrap();
            assert!(host_port(&authority, 443).is_none(), "accepted {value}");
        }
        assert_eq!(
            host_port(&"EXAMPLE.COM:443".parse().unwrap(), 80),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            host_port(&"[::1]:443".parse().unwrap(), 80),
            Some(("::1".into(), 443))
        );
        assert_eq!(formatted_authority("::1", 443, 443), "[::1]");
        assert!(same_host("::1", "0:0:0:0:0:0:0:1"));
        assert!(!same_host("::1", "::2"));
    }

    #[tokio::test]
    async fn security_plaintext_subdomains_ports_and_request_constraints_are_denied() {
        let proxy = Proxy::new(
            Ca::generate(),
            engine(&rule(443)).unwrap(),
            Arc::new(Proxy::upstream_tls_config(None).unwrap()),
        );
        for (host, port, tls, method, uri) in [
            (
                "localhost",
                443,
                false,
                Method::GET,
                "http://localhost:443/allowed",
            ),
            (
                "attacker.localhost",
                443,
                true,
                Method::GET,
                "https://attacker.localhost/allowed",
            ),
            (
                "localhost",
                444,
                true,
                Method::GET,
                "https://localhost:444/allowed",
            ),
            (
                "localhost",
                443,
                true,
                Method::POST,
                "https://localhost/allowed",
            ),
            (
                "localhost",
                443,
                true,
                Method::GET,
                "https://localhost/other",
            ),
        ] {
            let response = proxy
                .forward(request(method, uri), host.into(), port, tls)
                .await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{host}:{port} {uri}"
            );
        }
        let mut req = request(Method::GET, "https://localhost/allowed");
        req.headers_mut()
            .insert("connection", HeaderValue::from_static("authorization"));
        assert_eq!(
            proxy
                .forward(req, "localhost".into(), 443, true)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let mut req = request(Method::GET, "https://localhost/allowed");
        req.headers_mut().append(
            "authorization",
            HeaderValue::from_static("Bearer placeholder"),
        );
        assert_eq!(
            proxy
                .forward(req, "localhost".into(), 443, true)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn security_connect_defers_header_conditions_but_blocks_other_destinations() {
        let proxy = Proxy::new(
            Ca::generate(),
            engine(&rule(443)).unwrap(),
            Arc::new(Proxy::upstream_tls_config(None).unwrap()),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (stream, client_addr) = listener.accept().await.unwrap();
                let proxy = proxy.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req| {
                        let proxy = proxy.clone();
                        async move { proxy.serve(req, client_addr).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        });
        for (destination, status) in [
            ("localhost:443", "200"),
            ("attacker.localhost:443", "403"),
            ("localhost:444", "403"),
        ] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut response = [0; 256];
            let n = timeout(Duration::from_secs(3), client.read(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(
                String::from_utf8_lossy(&response[..n]).starts_with(&format!("HTTP/1.1 {status}"))
            );
        }
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"GET http://localhost:443/allowed HTTP/1.1\r\nHost: localhost:443\r\nAuthorization: Bearer placeholder\r\n\r\n").await.unwrap();
        let mut response = [0; 256];
        let n = timeout(Duration::from_secs(3), client.read(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response[..n].starts_with(b"HTTP/1.1 403"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn security_tls_origin_receives_only_bound_authority_and_end_to_end_headers() {
        let ca = Ca::generate();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls::pki_types::CertificateDer::from_pem_slice(ca.cert_pem().as_bytes())
                    .unwrap(),
            )
            .unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let server_config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(ca.certified_key("localhost"))));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(Arc::new(server_config))
                .accept(stream)
                .await
                .unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).await.unwrap();
                bytes.push(byte[0]);
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: x-private\r\nX-Private: hidden\r\n\r\n").await.unwrap();
            String::from_utf8(bytes).unwrap()
        });
        let proxy_ca = Ca::generate();
        let mut proxy_roots = rustls::RootCertStore::empty();
        proxy_roots
            .add(
                rustls::pki_types::CertificateDer::from_pem_slice(proxy_ca.cert_pem().as_bytes())
                    .unwrap(),
            )
            .unwrap();
        let proxy_client_config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(proxy_roots)
        .with_no_client_auth();
        let proxy = Proxy::new(
            proxy_ca,
            engine(&rule(port)).unwrap(),
            Arc::new(client_config),
        );
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (stream, client_addr) = proxy_listener.accept().await.unwrap();
            let service = service_fn(move |req| {
                let proxy = proxy.clone();
                async move { proxy.serve(req, client_addr).await }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut connect_response = Vec::new();
        while !connect_response.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            timeout(Duration::from_secs(3), client.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            connect_response.push(byte[0]);
        }
        assert!(connect_response.starts_with(b"HTTP/1.1 200"));
        let server_name = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap()
            .to_owned();
        let mut client = TlsConnector::from(Arc::new(proxy_client_config))
            .connect(server_name, client)
            .await
            .unwrap();
        client.write_all(b"GET /allowed?private=value HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer placeholder\r\nConnection: x-private\r\nX-Private: hidden\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            timeout(Duration::from_secs(3), client.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            response.push(byte[0]);
        }
        let response = String::from_utf8(response).unwrap().to_ascii_lowercase();
        assert!(response.starts_with("http/1.1 200"), "{response}");
        assert!(!response.contains("x-private"), "{response}");
        proxy_task.await.unwrap();
        let received = timeout(Duration::from_secs(3), origin)
            .await
            .unwrap()
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            received.contains(&format!("host: localhost:{port}\r\n")),
            "{received}"
        );
        assert!(
            received.contains("authorization: bearer secret\r\n"),
            "{received}"
        );
        assert!(
            !received.contains("evil.example") && !received.contains("x-private"),
            "{received}"
        );
    }

    #[tokio::test]
    async fn security_untrusted_upstream_never_receives_credentials() {
        let ca = Ca::generate();
        let server_config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(ca.certified_key("localhost"))));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if let Ok(mut stream) = TlsAcceptor::from(Arc::new(server_config))
                .accept(stream)
                .await
            {
                let mut bytes = [0; 1024];
                let result = timeout(Duration::from_secs(3), stream.read(&mut bytes))
                    .await
                    .unwrap();
                assert!(
                    matches!(result, Ok(0) | Err(_)),
                    "upstream received request bytes"
                );
            }
        });
        let proxy = Proxy::new(
            Ca::generate(),
            engine(&rule(port)).unwrap(),
            Arc::new(Proxy::upstream_tls_config(None).unwrap()),
        );
        let response = timeout(
            Duration::from_secs(3),
            proxy.forward(
                request(Method::GET, &format!("https://localhost:{port}/allowed")),
                "localhost".into(),
                port,
                true,
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        timeout(Duration::from_secs(3), origin)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn security_explicit_passthrough_still_forwards_plain_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).await.unwrap();
                bytes.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(bytes).unwrap()
        });
        let proxy = Proxy::new(
            Ca::generate(),
            engine("fallback: passthrough\npolicies: []\n").unwrap(),
            Arc::new(Proxy::upstream_tls_config(None).unwrap()),
        );
        let req = request(Method::GET, &format!("http://localhost:{port}/allowed"));
        let response = timeout(
            Duration::from_secs(3),
            proxy.forward(req, "localhost".into(), port, false),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let received = timeout(Duration::from_secs(3), origin)
            .await
            .unwrap()
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            received.contains(&format!("host: localhost:{port}\r\n")),
            "{received}"
        );
    }
}
