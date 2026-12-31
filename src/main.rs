mod aws_sigv4;
mod ca;
mod config;
mod github_app;
mod policy;
mod proxy;
mod vault;

#[cfg(test)]
mod config_tests;

use std::net::SocketAddr;
use std::path::PathBuf;

use ca::Ca;
use config::Config;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::Proxy;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mitmproxy=info".into()),
        )
        .init();

    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config.yaml"));
    let (config, config_dir) = Config::load(&config_path)?;

    let ca_cert = if config.ca_cert.is_absolute() {
        config.ca_cert.clone()
    } else {
        config_dir.join(&config.ca_cert)
    };
    let ca_key = if config.ca_key.is_absolute() {
        config.ca_key.clone()
    } else {
        config_dir.join(&config.ca_key)
    };
    let ca = Ca::load_or_generate(&ca_cert, &ca_key)?;

    let upstream_ca = config.upstream_ca.as_deref().map(|p| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            config_dir.join(p)
        }
    });
    let upstream_tls = std::sync::Arc::new(Proxy::upstream_tls_config(upstream_ca.as_deref())?);
    // Engine helpers (GitHub App, etc.) speak HTTP/1.1 only; they must not
    // offer h2 in ALPN.
    let mut engine_tls = (*upstream_tls).clone();
    engine_tls.alpn_protocols = Vec::new();
    let engine = config.build_engine(&config_dir, std::sync::Arc::new(engine_tls))?;
    tracing::info!(
        policies = engine.policies.len(),
        fallback = ?engine.fallback,
        github_apps = engine.github.len(),
        aws_signers = engine.aws.len(),
        "engine loaded"
    );
    let proxy = Proxy::new(ca, engine, upstream_tls);

    let addr: SocketAddr = config.listen.parse()?;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, config = %config_path.display(), "listening");

    loop {
        let (stream, client_addr) = listener.accept().await?;
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let proxy = proxy.clone();
                async move { proxy.serve(req, client_addr).await }
            });
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            if let Err(e) = builder
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await
            {
                tracing::error!(error = %e, "connection error");
            }
        });
    }
}
