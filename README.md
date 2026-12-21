# Hookglass

**A small webhook echo server with optional HMAC, header, and Bearer verification.**

Hookglass accepts HTTP requests, logs accepted webhook bodies using Go's default `slog` logger, and responds with `204 No Content` by default. It is designed for local development and integration testing, not as a production webhook ingestion service.

## Endpoints

| Method   | Path        | Behavior                                                                                |
| -------- | ----------- | --------------------------------------------------------------------------------------- |
| `POST`   | `/echo`     | Logs requests without authentication; always enabled.                                   |
| `POST`   | `/hmac`     | Verifies a configurable HMAC signature and optional timestamp before logging; optional. |
| `POST`   | `/header`   | Requires a specific header with an exact configured value; optional.                    |
| `POST`   | `/bearer`   | Requires `Authorization: Bearer <token>`; optional.                                     |
| `GET`    | `/healthz`  | Returns `204` without logging.                                                          |
| `GET`    | `/requests` | Lists captured requests oldest first when history is enabled.                           |
| `DELETE` | `/requests` | Clears the history and returns `204` when enabled.                                      |

Protected endpoints return `401` on failed verification. Oversized bodies return `413`. By default, request bodies are limited to **64 KiB**. Authentication credentials, signature values, and arbitrary request headers are **not logged**. A verified request body is logged verbatim, so it may still contain sensitive data.

**Security:** `/echo` is _always unauthenticated_, even when other verification routes are enabled. Bind Hookglass to loopback or a trusted development network; **do not expose it to the public Internet**.

## Request history and response codes

Use these options to inspect deliveries and simulate webhook failures in integration tests.

| Flag                | Environment variable         | Default | Behavior                                                                                   |
| ------------------- | ---------------------------- | ------- | ------------------------------------------------------------------------------------------ |
| `--history-enabled` | `HOOKGLASS__HISTORY_ENABLED` | `false` | Enables both history routes.                                                               |
| `--history-limit`   | `HOOKGLASS__HISTORY_LIMIT`   | `100`   | Retains the newest N accepted requests across all routes. Must be positive.                |
| `--response-code`   | `HOOKGLASS__RESPONSE_CODE`   | `204`   | Returns a fixed status from 200 through 599 with an empty body for every accepted webhook. |

**Anyone who can reach the listener can read or clear history when enabled**, even if verification protects incoming webhooks. Use loopback or an isolated test network. History excludes headers and query strings. Bodies can contain secrets and are also logged. Clearing history does not erase logs.

Start Hookglass with a simulated temporary failure.

```sh
go run ./cmd/hookglass --history-enabled --history-limit=10 --response-code=503
```

Send a request from another terminal, inspect the captured JSON body and reset the history.

```sh
curl -i -d '{"status":"missing"}' http://127.0.0.1:8080/echo
curl -s http://127.0.0.1:8080/requests
curl -i -X DELETE http://127.0.0.1:8080/requests
```

```json
[
  {
    "timestamp": "2026-12-21T14:00:00Z",
    "method": "POST",
    "path": "/echo",
    "body": "{\"status\":\"missing\"}"
  }
]
```

The body is a UTF-8 string. Parse it separately for JSON webhooks. History starts empty (`[]`) on every process start. Hookglass records each accepted attempt before sending the configured status, including retries. Failed verification and oversized bodies are never recorded and retain their original error codes. Health and history endpoints ignore the configured response code.

## Quick start

```sh
make run HOOKGLASS_ASSIGNED_PORT=8080
# In another terminal:
curl -i -X POST http://127.0.0.1:8080/echo \
  -H 'Content-Type: application/json' \
  -d '{"hello":"world"}'
```

Use the included example files for specific verification schemes:

```sh
# Verify a Keycloak Snitch (or Warden) webhook signature.
export WEBHOOK_SECRET='replace-me'
make run HOOKGLASS_ASSIGNED_PORT=8080 CONFIG=examples/snitch.yaml
# POST http://127.0.0.1:8080/hmac

# Require a shared API key in X-API-Key.
export WEBHOOK_API_KEY='replace-me'
make run HOOKGLASS_ASSIGNED_PORT=8080 CONFIG=examples/header.yaml
curl -i http://127.0.0.1:8080/header -X POST \
  -H "X-API-Key: $WEBHOOK_API_KEY" -d 'test'

# Require a Bearer token.
export WEBHOOK_TOKEN='replace-me'
make run HOOKGLASS_ASSIGNED_PORT=8080 CONFIG=examples/bearer.yaml
curl -i http://127.0.0.1:8080/bearer -X POST \
  -H "Authorization: Bearer $WEBHOOK_TOKEN" -d 'test'
```

`make run` assigns a reusable local port and prints the endpoint URLs. The examples above pin port 8080 to keep the commands copyable; without that override, use the printed port. Run the `curl` commands in another terminal and use Ctrl+C to stop the server.

## Configuration

Use `--config=path/to/config.yaml` for verification settings and `--listen-address=:8080` to override the listening address. The listen address is a CLI/environment setting, not a YAML field. Without a configuration file or request history, only `/echo` and `/healthz` are registered; running the binary directly defaults to `127.0.0.1:8080`.

Hookglass uses [tinyflags](https://github.com/containeroo/tinyflags). Flags can also be set through `HOOKGLASS__CONFIG` and `HOOKGLASS__LISTEN_ADDRESS` environment variables (command-line flags take precedence). The former `LISTEN_ADDR` environment override has been replaced by `HOOKGLASS__LISTEN_ADDRESS`.

All three verification routes can be enabled at once:

```yaml
max-body-bytes: 65536

hmac:
  enabled: true
  secret-env: WEBHOOK_SECRET
  algorithm: sha256
  signature-header: X-Snitch-Signature
  signature-prefix: "v1="
  signature-encoding: hex
  message-format: "{timestamp}.{body}"
  timestamp-header: X-Snitch-Timestamp
  timestamp-format: unix
  max-age: 5m

header:
  enabled: true
  name: X-API-Key
  value-env: WEBHOOK_API_KEY

bearer:
  enabled: true
  token-env: WEBHOOK_TOKEN
```

Each verification route is optional and **only registered when `enabled: true`**. Secrets and expected values are read from the named environment variables at startup, not from the YAML file. Missing or empty environment variables and invalid enabled-route configuration prevent startup. Credential values are never trimmed. Header credentials must not contain invalid HTTP field-value bytes or leading/trailing HTTP whitespace; Bearer tokens must not contain whitespace or invalid HTTP field-value bytes.

### Verification settings

| Section  | Key                  | Meaning                                                                                        |
| -------- | -------------------- | ---------------------------------------------------------------------------------------------- |
| `header` | `name`               | Any valid HTTP header field name, e.g. `X-API-Key`.                                            |
| `header` | `value-env`          | Environment variable containing the exact expected header value.                               |
| `bearer` | `token-env`          | Environment variable containing the expected Bearer credential (without the `Bearer ` prefix). |
| `hmac`   | `secret-env`         | Environment variable containing the signing secret.                                            |
| `hmac`   | `algorithm`          | `sha256` or `sha512`.                                                                          |
| `hmac`   | `signature-header`   | Header containing the provided signature.                                                      |
| `hmac`   | `signature-prefix`   | Optional literal prefix, e.g. `v1=` or `sha256=`.                                              |
| `hmac`   | `signature-encoding` | `hex` or standard padded `base64`.                                                             |
| `hmac`   | `message-format`     | Literal text and request placeholders (see below).                                             |
| `hmac`   | `timestamp-header`   | Header holding the signed timestamp.                                                           |
| `hmac`   | `timestamp-format`   | `unix`, `unix-ms`, or `rfc3339`.                                                               |
| `hmac`   | `max-age`            | Duration such as `5m` required with `{timestamp}`.                                             |

`/header` and `/bearer` accept exactly one matching credential header and reject duplicates. Bearer scheme matching is case-insensitive. Header and token comparisons use constant-time digest comparison. The request body is logged **only after** authentication succeeds.

### HMAC message format

Set `hmac.message-format` to the exact message signed by the sender. Placeholders can appear in any order, with literal prefixes or separators between them. `{body}` must occur exactly once so the payload is always authenticated; all other placeholders are optional. Unknown placeholders and malformed braces are rejected at startup.

| Placeholder        | Value                                                       |
| ------------------ | ----------------------------------------------------------- |
| `{body}`           | Original body bytes, without parsing or re-encoding.        |
| `{timestamp}`      | Original value of the configured timestamp header.          |
| `{method}`         | HTTP method exactly as received, e.g. `POST`.               |
| `{path}`           | Escaped URL path, without the query string (e.g. `/hmac`).  |
| `{query}`          | Raw query string, without `?`; empty when absent.           |
| `{request-target}` | Escaped URL path and raw query, including `?` when present. |
| `{host}`           | Request host, including the port if present.                |

URL components preserve escaping and query parameter order; they are not decoded, sorted, or normalized by the verifier. The host is taken from the HTTP request, not from forwarded headers. If a reverse proxy rewrites the path, host or query, the signature must match the request as received by Hookglass. The `/hmac` endpoint still accepts only `POST`.

Example formats (YAML double quotes interpret `\n` as a newline):

```yaml
# GitHub: raw body only.
message-format: "{body}"

# Snitch and Warden: timestamp and body.
message-format: "{timestamp}.{body}"

# Custom: method, path, timestamp and body.
message-format: "{method}\n{path}\n{timestamp}\n{body}"

# Custom: method, path including query, and body.
message-format: "{method}\n{request-target}\n{body}"
```

Choose only one `message-format` in your configuration. Use unambiguous separators matching the sender's protocol. Include `timestamp-header`, `timestamp-format` and `max-age` only when `{timestamp}` is used. Timestamp validation enforces a freshness window but **does not prevent replays within the window**. Signature formats with compound headers (such as Stripe) still require provider-specific parsing.

To try the custom scheme:

```sh
export WEBHOOK_SECRET='replace-me'
make run HOOKGLASS_ASSIGNED_PORT=8080 CONFIG=examples/custom-hmac.yaml
```

In another terminal (with the same secret):

```sh
export WEBHOOK_SECRET='replace-me'
body='{"hello":"world"}'
timestamp=$(date +%s)
signature=$(printf '%s\n%s\n%s\n%s' POST /hmac "$timestamp" "$body" |
  openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $NF}')
curl -i http://127.0.0.1:8080/hmac \
  -H 'Content-Type: application/json' \
  -H "X-Timestamp: $timestamp" \
  -H "X-Signature: sha256=$signature" \
  --data-binary "$body"
```

Examples are available under [`examples/`](examples/): `snitch.yaml`, `warden.yaml`, `github.yaml`, `slack.yaml`, `custom-hmac.yaml`, `header.yaml`, and `bearer.yaml`.

## Project layout

```text
cmd/hookglass/          CLI entry point (delegates to app.Run)
internal/app/           Startup, configuration, logging, graceful shutdown
internal/flags/         tinyflags CLI and environment overrides
internal/config/        Strict YAML configuration
internal/verification/  Enabled-route verification setup, header and Bearer checks
internal/hmacverify/    Configurable raw-body HMAC implementation
internal/server/        HTTP routing and request logging
examples/               Example verifier configurations
```

## Docker

```sh
docker build -t hookglass .
docker run --rm -p 127.0.0.1:8080:8080 hookglass
```

To enable HMAC verification:

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -e WEBHOOK_SECRET='replace-me' \
  -v "$(pwd)/examples/snitch.yaml:/etc/hookglass.yaml:ro" \
  hookglass --config=/etc/hookglass.yaml --listen-address=:8080
```

The image runs as a non-root user on a distroless base. Use `make check`, `make test`, or `make build` for local development.

## License

Apache-2.0. See [LICENSE](LICENSE).
