# Configuration reference

The proxy reads one YAML file (default `config.yaml`, or the path passed as first
argument). If the file does not exist, a commented example is written and defaults
are used. Relative `ca_cert` / `ca_key` / `private_key_file` paths resolve against
the config file's directory.

## Top-level schema

```yaml
listen: 127.0.0.1:3000     # proxy listen address
ca_cert: ca.pem            # CA certificate (generated + persisted if missing)
ca_key: ca-key.pem         # CA private key, written chmod 0600
fallback: block            # block (default) | passthrough

helpers:                   # named credential providers (see helper docs)
  github_apps: {}
  aws_sigv4: {}
  vault: {}                # optional Vault/OpenBao KV v2 or generic secret providers

policies: []               # first matching policy wins
```

## Policies

```yaml
policies:
  - match:
      host: api.github.com            # exact for modify/sign; block includes subdomains
      port: 443                       # modify/sign default 443; block default any
      methods: [GET]                  # optional exact method allowlist
      paths: [/installation/repositories] # optional exact encoded paths, no query
      headers:                        # optional; ALL must match
        Authorization: "Bearer placeholder"   # exact value
        X-Api-Version: "*"                    # "*" = header present, any value
    action:
      # exactly one of:
      block: true                                  # respond 403
      # modify:                                    # set/replace headers
      #   Authorization: "Bearer ${github_app:myapp}"
      # aws_sigv4: myaws                           # sign the whole request
```

- `match.host` may be omitted only for block rules. Block rules also match
  subdomains; modifying and signing rules match only the exact host and port.
- Modifying and signing rules require HTTPS and `fallback: block`. This also
  applies to literal header values, which may contain credentials. `passthrough`
  is available only without modify/sign rules.
- `methods` and `paths` restrict matching when present. Paths match the exact
  encoded request path, excluding the query; they do not constrain query values
  or request bodies. Empty lists impose no restriction.
- Conditional policies are evaluated after the CONNECT tunnel is established;
  the first matching policy wins. Unmatched requests follow `fallback`.
- A `modify` value may contain at most one `${github_app:NAME}` template,
  surrounded by a literal prefix and suffix. Unknown helpers, invalid hosts and
  attempts to modify Host or hop-by-hop headers fail at startup.

Policy headers and AWS and GitHub helper fields can also reference Vault/OpenBao
secrets; see [Vault and OpenBao](vault.md). Existing literal fields remain supported.

These policies do not authenticate clients or prevent use of allowed operations.
They are not a network firewall: enforce egress separately and protect proxy
credentials and the CA private key from clients.

## Full example

```yaml
listen: 0.0.0.0:3000
ca_cert: ca.pem
ca_key: ca-key.pem
fallback: block          # allowlist mode: unlisted traffic is refused

helpers:
  github_apps:
    ci:
      app_id: 123456
      installation_id: 87654321
      private_key_file: ci-app.pem
  aws_sigv4:
    prod:
      access_key: AKIAIOSFODNN7EXAMPLE
      secret_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
      region: eu-west-1
      service: execute-api

policies:
  # Replace a placeholder token with a real GitHub App installation token.
  - match:
      host: api.github.com
      headers:
        Authorization: "Bearer placeholder"
    action:
      modify:
        Authorization: "Bearer ${github_app:ci}"

  # Sign anything headed for the API Gateway stage.
  - match:
      host: abc123.execute-api.eu-west-1.amazonaws.com
    action:
      aws_sigv4: prod

  # Telemetry sinkhole.
  - match:
      host: telemetry.example.com
    action:
      block: true
```

With `fallback: block`, unmatched requests and CONNECT destinations are refused.
CONNECTs for request-conditional policies are admitted for inspection; the
decrypted request is still denied unless a policy matches.

## Logging

`RUST_LOG` controls verbosity (default `mitmproxy=info`):

```sh
RUST_LOG=mitmproxy=debug mitmproxy config.yaml
```
