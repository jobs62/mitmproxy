use std::convert::Infallible;
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::config::Config;
use crate::policy::BoxedBody;
use crate::proxy::Proxy;

fn engine(config: &str, dir: &Path) -> std::io::Result<crate::policy::Engine> {
    let config: Config = serde_yaml::from_str(config).unwrap();
    config.build_engine(dir, Arc::new(Proxy::upstream_tls_config(None)?))
}

fn request() -> Request<BoxedBody> {
    Request::builder()
        .uri("https://example.com/path")
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

async fn assert_auth_cases(config: &str, cases: &[(&[&str], Option<&str>)]) {
    let engine = engine(config, Path::new(".")).unwrap();
    for (values, expected) in cases {
        let mut req = request();
        for value in *values {
            req.headers_mut()
                .append("authorization", value.parse().unwrap());
        }
        let result = engine.process(&mut req, "example.com", 443, true).await;
        match expected {
            Some(output) => {
                assert_eq!(result, Ok(()), "input: {values:?}");
                assert_eq!(req.headers()["authorization"], *output, "input: {values:?}");
            }
            None => {
                assert_eq!(result, Err(StatusCode::FORBIDDEN), "input: {values:?}");
                let actual: Vec<_> = req
                    .headers()
                    .get_all("authorization")
                    .iter()
                    .map(|value| value.to_str().unwrap())
                    .collect();
                assert_eq!(actual, *values, "input must not be rewritten");
            }
        }
    }
}

#[tokio::test]
async fn scalar_header_match_requires_exact_value_and_single_header() {
    let config = r#"
fallback: block
policies:
  - match: { host: example.com, headers: { Authorization: 'Bearer placeholder' } }
    action: { modify: { Authorization: 'Bearer replacement' } }
"#;
    assert_auth_cases(
        config,
        &[
            (&["Bearer placeholder"], Some("Bearer replacement")),
            (&["Bearer wrong"], None),
            (&["bearer placeholder"], None),
            (&[], None),
            (&["Bearer placeholder", "Bearer placeholder"], None),
        ],
    )
    .await;
}

#[tokio::test]
async fn wildcard_header_match_requires_one_header() {
    let config = r#"
fallback: block
policies:
  - match: { host: example.com, headers: { Authorization: '*' } }
    action: { modify: { Authorization: replacement } }
"#;
    assert_auth_cases(
        config,
        &[
            (&["anything"], Some("replacement")),
            (&[""], Some("replacement")),
            (&[], None),
            (&["a", "b"], None),
        ],
    )
    .await;
}

#[tokio::test]
async fn basic_auth_match_and_rewrite_validate_credentials() {
    let config = r#"
fallback: block
policies:
  - match:
      host: example.com
      headers:
        Authorization: { username: alice, password: placeholder }
    action:
      modify:
        Authorization: { username: service, password: secret }
"#;
    assert_auth_cases(
        config,
        &[
            (
                &["Basic YWxpY2U6cGxhY2Vob2xkZXI="],
                Some("Basic c2VydmljZTpzZWNyZXQ="),
            ),
            (
                &["basic YWxpY2U6cGxhY2Vob2xkZXI="],
                Some("Basic c2VydmljZTpzZWNyZXQ="),
            ),
            (&["Basic YWxpY2U6d3Jvbmc="], None),
            (&["Basic Ym9iOnBsYWNlaG9sZGVy"], None),
            (&["Basic YWxpY2U="], None),
            (&["Basic !!!"], None),
            (&["Bearer placeholder"], None),
            (&[], None),
            (
                &[
                    "Basic YWxpY2U6cGxhY2Vob2xkZXI=",
                    "Basic YWxpY2U6cGxhY2Vob2xkZXI=",
                ],
                None,
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn bearer_auth_match_and_rewrite_validate_token() {
    let config = r#"
fallback: block
policies:
  - match:
      host: example.com
      headers:
        Authorization: { token: placeholder }
    action:
      modify:
        Authorization: { token: replacement }
"#;
    assert_auth_cases(
        config,
        &[
            (&["Bearer placeholder"], Some("Bearer replacement")),
            (&["bEaReR   placeholder  "], Some("Bearer replacement")),
            (&["Bearer wrong"], None),
            (&["Basic placeholder"], None),
            (&["Bearer "], None),
            (&[], None),
            (&["Bearer placeholder", "Bearer placeholder"], None),
        ],
    )
    .await;
}

#[tokio::test]
async fn unmatched_passthrough_keeps_header_but_matching_rule_rewrites_it() {
    let config = r#"
fallback: passthrough
policies:
  - match: { host: example.com, headers: { Authorization: { token: placeholder } } }
    action: { modify: { Authorization: { token: replacement } } }
"#;
    let engine = engine(config, Path::new(".")).unwrap();
    for (input, expected) in [
        ("Bearer placeholder", "Bearer replacement"),
        ("Bearer wrong", "Bearer wrong"),
    ] {
        let mut req = request();
        req.headers_mut()
            .insert("authorization", input.parse().unwrap());
        assert_eq!(
            engine.process(&mut req, "example.com", 443, true).await,
            Ok(())
        );
        assert_eq!(req.headers()["authorization"], expected);
    }
}

#[tokio::test]
async fn existing_literal_configs_still_build_and_sign() {
    let config = r#"
helpers:
  github_apps:
    ci:
      app_id: 123
      installation_id: 456
      private_key_file: tests/fixtures/github-app-test-key.pem
  aws_sigv4:
    prod:
      access_key: ORIGINAL
      secret_key: secret
      session_token: session
      region: us-east-1
      service: execute-api
policies:
  - match: { host: example.com }
    action: { aws_sigv4: prod }
"#;
    let engine = engine(config, Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap();
    assert!(engine.github.contains_key("ci"));
    let mut req = request();
    engine
        .process(&mut req, "example.com", 443, true)
        .await
        .unwrap();
    assert!(req.headers()["authorization"]
        .to_str()
        .unwrap()
        .contains("Credential=ORIGINAL/"));
    assert_eq!(req.headers()["x-amz-security-token"], "session");
}

#[test]
fn invalid_vault_references_and_ambiguous_credentials_fail_at_startup() {
    let unknown = r#"
helpers:
  aws_sigv4:
    prod:
      access_key: { vault: missing, mount: secret, path: aws/prod, key: access_key }
      secret_key: secret
      region: us-east-1
      service: execute-api
"#;
    assert!(engine(unknown, Path::new(".")).is_err());
    let token_file =
        std::env::temp_dir().join(format!("mitmproxy-vault-conflict-{}", std::process::id()));
    std::fs::write(&token_file, "test-token").unwrap();
    let ambiguous = format!(
        r#"
helpers:
  vault:
    main: {{ address: 'http://127.0.0.1:12345', token_file: '{}' }}
  aws_sigv4:
    prod:
      credentials: {{ vault: main, mount: secret, path: aws/prod }}
      access_key: old
      secret_key: old
      region: us-east-1
      service: execute-api
"#,
        token_file.display()
    );
    let error = match engine(&ambiguous, Path::new(".")) {
        Ok(_) => panic!("ambiguous credentials accepted"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("cannot be combined"));
    std::fs::remove_file(token_file).unwrap();
}

#[tokio::test]
async fn leased_aws_credentials_refresh_together_and_expired_values_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = hits.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let hits = server_hits.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = hits.clone();
                    async move {
                        assert_eq!(req.uri().path(), "/v1/aws/creds/prod");
                        assert_eq!(req.headers()["x-vault-token"], "test-token");
                        let n = hits.fetch_add(1, Ordering::SeqCst);
                        let body = match n {
                            0 => {
                                r#"{"lease_duration":1,"data":{"access_key":"FIRST","secret_key":"secret1","security_token":"token1"}}"#
                            }
                            1 => {
                                r#"{"lease_duration":1,"data":{"access_key":"SECOND","secret_key":"secret2","security_token":"token2"}}"#
                            }
                            2 => {
                                r#"{"lease_duration":1,"data":{"access_key":"THIRD","secret_key":"secret3"}}"#
                            }
                            _ => {
                                r#"{"lease_duration":60,"data":{"access_key":"EXPIRED","secret_key":"secret3","expiration":"2000-01-01T00:00:00Z"}}"#
                            }
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            body.as_bytes(),
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let token_file = std::env::temp_dir().join(format!(
        "mitmproxy-vault-test-{}-{}",
        std::process::id(),
        address.port()
    ));
    tokio::fs::write(&token_file, "test-token\n").await.unwrap();
    let config = format!(
        r#"
helpers:
  vault:
    main:
      address: 'http://{address}'
      token_file: '{}'
      cache_ttl_seconds: 60
  aws_sigv4:
    prod:
      credentials: {{ vault: main, mount: aws, path: creds/prod, engine: generic }}
      region: us-east-1
      service: execute-api
policies:
  - match: {{ host: example.com }}
    action: {{ aws_sigv4: prod }}
"#,
        token_file.display()
    );
    let engine = engine(&config, Path::new(".")).unwrap();
    let mut first = request();
    engine
        .process(&mut first, "example.com", 443, true)
        .await
        .unwrap();
    assert!(first.headers()["authorization"]
        .to_str()
        .unwrap()
        .contains("Credential=FIRST/"));
    assert_eq!(first.headers()["x-amz-security-token"], "token1");
    let mut cached = request();
    engine
        .process(&mut cached, "example.com", 443, true)
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (mut a, mut b) = (request(), request());
    let (ra, rb) = tokio::join!(
        engine.process(&mut a, "example.com", 443, true),
        engine.process(&mut b, "example.com", 443, true)
    );
    ra.unwrap();
    rb.unwrap();
    for req in [&a, &b] {
        assert!(req.headers()["authorization"]
            .to_str()
            .unwrap()
            .contains("Credential=SECOND/"));
        assert_eq!(req.headers()["x-amz-security-token"], "token2");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut permanent = request();
    permanent
        .headers_mut()
        .insert("x-amz-security-token", "stale".parse().unwrap());
    engine
        .process(&mut permanent, "example.com", 443, true)
        .await
        .unwrap();
    assert!(permanent.headers()["authorization"]
        .to_str()
        .unwrap()
        .contains("Credential=THIRD/"));
    assert!(!permanent.headers().contains_key("x-amz-security-token"));
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut expired = request();
    assert_eq!(
        engine.process(&mut expired, "example.com", 443, true).await,
        Err(StatusCode::BAD_GATEWAY)
    );
    assert!(!expired.headers().contains_key("authorization"));
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    server.abort();
    tokio::fs::remove_file(token_file).await.unwrap();
}

#[tokio::test]
async fn aws_rejects_credentials_that_expire_during_resolution() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let body = if req.uri().path().ends_with("/access") {
                        r#"{"lease_duration":1,"data":{"value":"ACCESS"}}"#
                    } else {
                        tokio::time::sleep(Duration::from_millis(1100)).await;
                        r#"{"lease_duration":60,"data":{"value":"secret"}}"#
                    };
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        body.as_bytes(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let token_file = std::env::temp_dir().join(format!(
        "mitmproxy-vault-expiring-{}-{}",
        std::process::id(),
        address.port()
    ));
    tokio::fs::write(&token_file, "test-token").await.unwrap();
    let config = format!(
        r#"
helpers:
  vault:
    main: {{ address: 'http://{address}', token_file: '{}' }}
  aws_sigv4:
    prod:
      access_key: {{ vault: main, mount: aws, path: access, engine: generic, key: value }}
      secret_key: {{ vault: main, mount: aws, path: secret, engine: generic, key: value }}
      region: us-east-1
      service: execute-api
policies:
  - match: {{ host: example.com }}
    action: {{ aws_sigv4: prod }}
"#,
        token_file.display()
    );
    let engine = engine(&config, Path::new(".")).unwrap();
    let mut req = request();
    assert_eq!(
        engine.process(&mut req, "example.com", 443, true).await,
        Err(StatusCode::BAD_GATEWAY)
    );
    assert!(!req.headers().contains_key("authorization"));
    server.abort();
    tokio::fs::remove_file(token_file).await.unwrap();
}

#[tokio::test]
async fn vault_header_references_inject_literal_secrets_and_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let hits = hits.clone();
            tokio::spawn(async move {
                let service = service_fn(move |_: Request<hyper::body::Incoming>| {
                    let index = hits.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let (status, body) = match index {
                            0 => (
                                StatusCode::OK,
                                r#"{"data":{"data":{"token":"${github_app:not-a-template}"}}}"#,
                            ),
                            1 => (
                                StatusCode::OK,
                                r#"{"data":{"data":{"token":"bad\nvalue"}}}"#,
                            ),
                            _ => (StatusCode::SERVICE_UNAVAILABLE, ""),
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from_static(body.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let token_file = std::env::temp_dir().join(format!(
        "mitmproxy-vault-header-{}-{}",
        std::process::id(),
        address.port()
    ));
    tokio::fs::write(&token_file, "test-token").await.unwrap();
    let config = format!(
        r#"
helpers:
  vault:
    main: {{ address: 'http://{address}', token_file: '{}', cache_ttl_seconds: 0 }}
policies:
  - match: {{ host: example.com }}
    action:
      modify:
        Authorization:
          vault: main
          mount: secret
          path: api/service
          key: token
          prefix: 'Bearer '
          suffix: '!'
"#,
        token_file.display()
    );
    let engine = engine(&config, Path::new(".")).unwrap();
    let mut req = request();
    engine
        .process(&mut req, "example.com", 443, true)
        .await
        .unwrap();
    assert_eq!(
        req.headers()["authorization"],
        "Bearer ${github_app:not-a-template}!"
    );
    for _ in 0..2 {
        let mut req = request();
        assert_eq!(
            engine.process(&mut req, "example.com", 443, true).await,
            Err(StatusCode::BAD_GATEWAY)
        );
        assert!(!req.headers().contains_key("authorization"));
    }
    server.abort();
    tokio::fs::remove_file(token_file).await.unwrap();
}
