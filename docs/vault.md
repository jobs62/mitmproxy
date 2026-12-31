# Vault and OpenBao secrets

The proxy reads secrets from Vault or OpenBao using a token stored in a local
file. It supports KV v2 and generic read endpoints, including endpoints that
issue dynamic credentials. The proxy does not renew leases; it fetches replacements.
Modify and signing policies match only their exact HTTPS host and port. With
`fallback: passthrough`, unmatched requests are forwarded unchanged; use
`fallback: block` when unmatched traffic should be refused.

## Configuration

Define named clients under `helpers.vault`. Each client has an `address`, a
`token_file`, and an optional `cache_ttl_seconds` (default `60`; `0` disables
caching). Relative token-file paths are resolved against the configuration
file's directory. The token file is a literal bootstrap path, not a Vault
reference; protect it as a secret.

```yaml
helpers:
  vault:
    production:
      address: https://vault.example.com:8200
      token_file: vault-token
      cache_ttl_seconds: 60

  github_apps:
    ci:
      app_id: 123456
      installation_id: 87654321
      private_key:
        vault: production
        mount: secret
        path: github/ci
        key: private_key

  aws_sigv4:
    prod:
      credentials:
        vault: production
        mount: secret
        path: aws/prod
      region: eu-west-1
      service: execute-api

policies:
  - match:
      host: api.github.com
      headers:
        Authorization: {token: placeholder}
    action:
      modify:
        Authorization: {token: "${github_app:ci}"}
  - match:
      host: abc123.execute-api.eu-west-1.amazonaws.com
    action:
      aws_sigv4: prod
```

The GitHub secret in this example must contain a `private_key` field holding
the PEM string. The AWS secret must contain string fields `access_key` and
`secret_key`, and may contain a string `session_token` or `security_token`
(the latter is returned by the Vault AWS secrets engine). Supplying both token
fields is an error. Store these fields together so the bundle is retrieved as
one secret version.

For dynamic AWS credentials, point the bundle at the AWS secrets engine and
select the generic engine on the reference:

```yaml
helpers:
  aws_sigv4:
    prod:
      credentials:
        vault: production
        mount: aws
        path: creds/prod
        engine: generic
      region: eu-west-1
      service: execute-api
```

## Inject a secret into a header

Use a typed reference as a `modify` value. `prefix` and `suffix` are optional
literal strings; the secret itself is not interpreted as a template.

```yaml
policies:
  - match:
      host: api.example.com
    action:
      modify:
        Authorization:
          vault: production
          mount: secret
          path: api/service
          key: token
          prefix: "Bearer "
```

The selected value must be a string valid as part of an HTTP header. A failed
read or invalid header value fails the request rather than forwarding it.

## References and precedence

A scalar reference has the shape `{vault: NAME, mount: MOUNT, path: PATH,
key: KEY}`. `vault` selects a named client; `mount` identifies the secrets
engine, `path` is the path within that mount, and `key` selects a field in the
secret. The selected value must have the type required by the configuration
field: GitHub `app_id` and `installation_id` are numbers; the other fields
listed below are strings.

Both scalar and bundle references accept an optional `engine`: `kv2` is the
default; use `generic` for a direct secrets-engine read.

Scalar references may replace literals only in these fields:

- `github_apps.NAME`: `app_id`, `installation_id`, `private_key`.
- `aws_sigv4.NAME`: `access_key`, `secret_key`, `region`, `service`,
  `session_token`.

Alternatively, `aws_sigv4.NAME.credentials` accepts a bundle reference with
`vault`, `mount`, and `path` (no `key`). It is mutually exclusive with the
scalar `access_key`, `secret_key`, and `session_token` fields, whether those
are literals or references; mixing them is a configuration error. `region`
and `service` remain separate fields and can each be literal or a scalar
reference. Without a bundle, configure the scalar AWS credentials as before.

For GitHub, `private_key` takes precedence over `private_key_file` when both
are present, including when `private_key` is a Vault reference. A failed
reference does not fall back to the file. Relative `private_key_file` paths
continue to resolve against the configuration file's directory.

References are typed configuration values, not general templates. Secret
values are used as data and are never recursively parsed as references or
expressions.

## Retrieval, rotation, and security

Secrets are fetched lazily when needed. KV v2 responses must contain a
`data.data` object. For a generic engine, the proxy reads
`GET /v1/{mount}/{path}` and expects a top-level `data` object; a positive
`lease_duration`, when supplied, limits its lifetime. Missing fields, wrong
types, invalid responses, and Vault request failures cause the affected operation
to fail rather than use missing
or expired credentials. Invalid configuration and unknown Vault client names
are errors. Secret values are not logged.

Successful reads are cached for at most the configured TTL. A positive
`lease_duration` caps the cache lifetime; zero means no lease is specified,
so the configured TTL still applies. Optional `data.expiration` or
`data.expires_at` RFC3339 timestamps also cap the lifetime. Malformed or
already expired timestamps fail closed.

Refreshes are coordinated for concurrent users. Once cached data expires, the
next use fetches a replacement; expired data is never served and a failed
refresh has no stale fallback. With a zero TTL each use retrieves the secret
without caching. Rotate values in Vault and allow for the cache lifetime before
expecting newly fetched values. When GitHub credentials change, the cached
installation token is discarded and a replacement is fetched.

Use HTTPS for Vault addresses; plain HTTP is permitted only for loopback
addresses. Vault HTTPS connections use the proxy's upstream TLS trust roots:
webpki roots and any additional CA configured with `upstream_ca`.
Give the token only the KV v2 read permissions needed for the configured paths
(for example, `read` on `secret/data/github/ci` and `secret/data/aws/prod` for
the example), and restrict access to the token file. The token must remain
valid for reads; token and lease renewal are outside this integration.
