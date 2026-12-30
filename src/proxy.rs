//! Proxy core: plain-HTTP forwarding and CONNECT-based TLS interception.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::HOST;
use http::{Method, Request, Response, StatusCode, Uri};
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

/// True for an HTTP/1.1 WebSocket upgrade request (RFC 6455 §4.1).
fn is_websocket_upgrade(req: &Request<BoxedBody>) -> bool {
    if req.version() != http::Version::HTTP_11 {
        return false;
    }
    let headers = req.headers();
    let upgrade = headers
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let connection = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        });
    upgrade && connection && headers.contains_key(http::header::SEC_WEBSOCKET_KEY)
}

/// Split an authority `host[:port]`, applying `default_port`.
fn host_port(authority: &str, default_port: u16) -> (String, u16) {
    match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.starts_with('[') => match p.parse::<u16>() {
            Ok(port) => (h.trim_matches(['[', ']']).to_string(), port),
            Err(_) => (authority.to_string(), default_port),
        },
        _ => (authority.to_string(), default_port),
    }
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
        // Plain HTTP forward proxy: absolute-form URI.
        let host = match req.uri().host() {
            Some(h) => h.to_string(),
            None => return Ok(error_response(StatusCode::BAD_REQUEST, "no host in URI")),
        };
        let port = req.uri().port_u16().unwrap_or(80);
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
        let authority = match req.uri().authority() {
            Some(a) => a.to_string(),
            None => {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "CONNECT needs authority",
                ))
            }
        };
        let (host, port) = host_port(&authority, 443);
        if self.engine.blocks_connect(&host) {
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
        let authority = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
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
        if let Err(status) = self.engine.process(&mut req, &host).await {
            return error_response(status, "policy");
        }
        let websocket = is_websocket_upgrade(&req);
        // Proxy headers must not leak upstream. `Connection` is hop-by-hop and
        // is stripped for plain requests, but WebSocket handshakes keep it
        // (with `Upgrade`/`Sec-WebSocket-*`) so the upstream can switch
        // protocols.
        for h in [
            http::header::PROXY_AUTHORIZATION,
            http::header::PROXY_AUTHENTICATE,
            http::header::HeaderName::from_static("proxy-connection"),
        ] {
            req.headers_mut().remove(h);
        }
        if !websocket {
            req.headers_mut().remove(http::header::CONNECTION);
        }

        tracing::info!(%host, port, method = %req.method(), uri = %req.uri(), "forwarding");

        let addr = format!("{host}:{port}");
        let stream = match TcpStream::connect(&addr).await {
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
            let connector = TlsConnector::from(self.upstream_tls.clone());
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
                if r.status() == StatusCode::SWITCHING_PROTOCOLS {
                    if let Some(client_upgrade) = client_upgrade {
                        // Relay the 101 unchanged and tunnel both upgraded
                        // streams bidirectionally.
                        let server_upgrade = hyper::upgrade::on(&mut r);
                        tokio::spawn(async move {
                            match tokio::try_join!(client_upgrade, server_upgrade) {
                                Ok((client, server)) => {
                                    let mut client = TokioIo::new(client);
                                    let mut server = TokioIo::new(server);
                                    match tokio::io::copy_bidirectional(&mut client, &mut server)
                                        .await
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
