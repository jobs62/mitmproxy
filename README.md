> FULLY VIBECODED dont trust it with shit

# mitmproxy-rs

An HTTP/HTTPS intercepting forward proxy written in Rust (hyper, tokio, rustls, rcgen).
It decrypts TLS traffic (after you trust its CA), applies policies — block or modify
headers — and forwards upstream. Built-in helpers can inject GitHub App installation
tokens and AWS Signature Version 4.

## Features

- Plain HTTP forwarding and HTTPS interception via `CONNECT` + per-host forged certificates
- Policy engine: match by host suffix and/or exact header values → **block** or **modify headers**, with a `passthrough`/`block` fallback
- Header value templates: `Bearer ${github_app:myapp}`
- **GitHub App helper**: forges the app JWT (RS256), fetches the installation access token, caches it until expiry
- **AWS SigV4 helper**: signs requests in place, no AWS SDK (aws-lc-rs HMAC/SHA256)
- **Vault/OpenBao helper**: supplies rotating credentials to AWS and GitHub helpers
- Persistent CA (`ca.pem` / `ca-key.pem`), YAML configuration
- Docker image via Nix flake

## Quick start

```sh
nix develop          # toolchain + curl + python3
cargo run            # writes config.yaml + ca.pem on first run
```

Trust the CA, then proxy through it:

```sh
# one-off
curl -x http://127.0.0.1:3000 --cacert ca.pem https://example.com/

# system-wide (NixOS: security.pki.certificateFiles)
sudo cp ca.pem /usr/local/share/ca-certificates/mitmproxy-rs.crt && sudo update-ca-certificates
```

Config path is the first argument (default `config.yaml`):

```sh
mitmproxy /path/to/config.yaml
```

## Minimal config

```yaml
listen: 127.0.0.1:3000
fallback: passthrough

policies:
  - match:
      host: ads.example.com        # exact host or any subdomain
    action:
      block: true

  - match:
      host: api.github.com
      headers:
        Authorization: "Bearer placeholder"
    action:
      modify:
        Authorization: "Bearer ${github_app:myapp}"
```

Full schema and examples: [docs/configuration.md](docs/configuration.md),
[docs/github-app.md](docs/github-app.md), [docs/aws-sigv4.md](docs/aws-sigv4.md),
and [docs/vault.md](docs/vault.md).

## Docker

```sh
nix build .#docker
docker load < result          # image: mitmproxy:latest
docker run -p 3000:3000 -v $PWD/data:/data mitmproxy:latest
```

The container listens on `0.0.0.0` if you set `listen: 0.0.0.0:3000` in `/data/config.yaml`;
CA files and config live in the `/data` volume.

## Kubernetes

Deploy the proxy with the [Kubernetes manifests](examples/kubernetes) and a
dedicated interception CA. See the [Kubernetes guide](docs/kubernetes.md) for
cluster setup, client trust, and the end-to-end test.

## How interception works

1. Client sends `CONNECT host:443`; the proxy answers `200 OK`.
2. Proxy forges a leaf certificate for `host` signed by its CA and completes the TLS handshake with the client.
3. Decrypted requests are matched against policies, possibly rewritten, then sent to the real origin over a fresh TLS connection (verified against webpki roots).

Policies with header conditions can only be evaluated after decryption; host-only
`block` policies are already enforced at `CONNECT` time. Requests matching no policy
follow `fallback` (`passthrough` by default).

## Limits

- HTTP/1.1 only (client and upstream); no h2/gRPC, no WebSocket relaying yet
- One fresh upstream connection per request (no pooling)
- SigV4 buffers the request body to hash it — fine for API calls, not for large uploads

## Development

```sh
nix develop
cargo build
cargo test     # includes a JWT signature verification test
```
