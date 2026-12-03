# How Beacon Works

Beacon v0.2 is a Rust edge server that keeps each site as a PostgreSQL row. The public listener matches the requested host against a published snapshot and runs one handler: reverse proxy, WebSocket bridge, static files, redirect, or a composite of those. Operators and agents change one site at a time through a separate admin listener. DNS updates and certificates run only when you configure them.

## Mental model

Picture a front door with a card file behind it.

- The **card file** is PostgreSQL. One row is one site: domain, subdomain, handler, and status.
- The **snapshot** is the in-memory copy of active rows. The public listener reads only that copy.
- The **front door** is the public HTTP listener, or HTTP plus HTTPS when `tls.enabled` is true. It never serves the admin API.
- The **office** is the admin listener. It defaults to IPv4 loopback on port 5900. The browser UI is `GET /`. The JSON API lives under `/_beacon`.

A write clears the snapshot, saves the row, then publishes a fresh snapshot. If that publish fails, the front door stays empty until a later publish succeeds.

## Overview and purpose

The binary in `src/main.rs` wires eight crates:

| Crate | Job |
| --- | --- |
| `beacon-core` | Configuration, site types, and the DNS provider registry |
| `beacon-store` | PostgreSQL migrations, site rows, operations, and the audit log |
| `beacon-admin` | Admin UI, session gate, and `/_beacon` API |
| `beacon-http` | Host routing, proxy, static files, redirects, WebSocket, optional SSO, optional `/metrics` |
| `beacon-tls` | rustls SNI selection, self-signed certs, and the external `lego` ACME client |
| `beacon-dns` | `DnsProvider`: Porkbun is implemented; Cloudflare is a skeleton |
| `beacon-brain` | Turns one plain-English message into a structured intent. It writes nothing |
| `beacon-forward` | Optional TCP/UDP lanes. Omitted unless you build with `game_forward` |

Startup reads `BEACON_CONFIG_JSON`, checks it, connects to PostgreSQL, and runs migrations before any listener opens. Required pieces are `server`, `brain` (`api_key`, `api_base`, `model`), `dns.default_ip`, and `store.database_url`. Missing or invalid fields stop the process. Error text names the field and does not echo the value.

## Runtime location

Beacon is one process. You choose where it binds.

| Listener | Default | What it serves |
| --- | --- | --- |
| Admin | `127.0.0.1:5900` | UI at `/`, API at `/_beacon` |
| Public HTTP | `0.0.0.0:8080` | Routed sites. With TLS on, this port redirects to HTTPS |
| Public HTTPS | `0.0.0.0:8443` | Same routes over rustls, only when `tls.enabled` is true |

`server.admin_host` is independent of `server.host`. A non-loopback admin address is rejected unless `auth.enabled` is true. On a loopback admin bind, the Host must be `localhost` or a loopback address, with an optional port. Anything else gets `400 Invalid admin Host`.

State lives in the PostgreSQL database named by `store.database_url`. Certificate files default to `certs/beacon-cert.pem` and `certs/beacon-key.pem`, with ACME work under `certs/acme`. On Unix, managed private keys are mode `0600` and their directories are mode `0700`. Use directories owned by the Beacon service account.

A static handler with no `root` uses `/var/www`. Treat that directory as trusted. An unknown `handler_type` is also served as static files from that same default root, so set `handler_type` explicitly.

Optional `game_forward` is off in the default build. The crate is excluded from the default workspace. Build with `--features game_forward` when you want TCP/UDP lanes.

## Request lifecycle

```mermaid
flowchart LR
    Client["Browser or API client"] --> Public["Public HTTP or HTTPS listener"]
    Public --> Snap["Active host snapshot"]
    Snap --> Proxy["Proxy or WebSocket bridge"]
    Snap --> Files["Static file root"]
    Snap --> Bounce["Redirect"]
    Snap --> Mix["Composite path router"]
    Proxy --> Origin["Upstream service"]
    Operator["Operator or agent"] --> Admin["Loopback admin UI and API"]
    Admin --> Gate["Session check"]
    Gate --> DB["PostgreSQL site rows"]
    DB --> Publish["Snapshot publish"]
    Publish --> Snap
    Gate --> Names["DNS provider"]
    Gate --> Certs["TLS certificate manager"]
```

### 1. Process start

1. Install the rustls ring crypto provider and load config.
2. Connect to PostgreSQL and run migrations. A row whose trimmed subdomain is `@` or `_` aborts startup with `unsupported legacy site alias`. The row stays as it is, and no listener opens.
3. Build the DNS adapter, the auth manager, and the HTTP router. Empty `dns.provider` selects Porkbun. An unknown name fails here. The Cloudflare skeleton is constructed and later returns a typed error on every call.
4. If `sso.enabled` is true, SSO is attached. It requires auth to be enabled, plus a valid portal host, cookie domain, and protected hosts.
5. Load sites into the snapshot. Only rows with status `active` are published. A background probe then checks proxy upstreams every 10 seconds.
6. Bind the admin listener. If TLS is enabled, obtain the edge certificate, bind HTTPS, and bind an HTTP port that redirects to HTTPS. If TLS is off, bind plain HTTP on the public port.

With `game_forward`, startup also reconciles TCP/UDP lanes from stored desired state and probes TCP lanes every 15 seconds.

### 2. A public request

1. Reject a duplicate Host header, or a URI authority that conflicts with Host, with `400` before routing.
2. Strip client-supplied SSO identity headers, including underscore aliases, before Beacon decides who the user is.
3. If this host is the SSO portal, serve the portal and stop.
4. If this host is SSO-protected, require a valid signed session cookie. A browser navigation without one is redirected to the portal login. Any other caller gets `401` with `error: sso_required` and the login URL. The cookie check is skipped only when the path starts with a bypass prefix, the request has exactly one non-empty `Authorization` bearer, and the path has no `.` or `..` segments. The default prefixes are `/v1/`, `/api/`, and `/mcp`. That bearer is forwarded for the upstream to judge. A valid cookie may set identity headers for the upstream, and the cookie is removed before the upstream sees the request. With no `signing_secret`, the HMAC key is random for this process, so SSO sessions end at restart.
5. If the path is `/metrics` and `BEACON_METRICS=true`, return the Prometheus counter `beacon_requests_total`. This counter is on the public listener.
6. Find the active route whose host matches. No match returns `404` with `Site not found`.
7. For a WebSocket upgrade, if `websocket_allowed_origins` is present, require exactly one Origin that matches an entry exactly, including scheme and port. A miss, a duplicate, or an empty list returns `403` before any upstream connection. If the list is absent, Cookie and Origin are forwarded and the upstream must check Origin.
8. Dispatch the handler.

**Proxy.** Path routes are tested in order. The first match can rewrite the path, then Beacon calls that upstream. Otherwise it uses the handler default. The outbound client does not follow redirects, so an upstream `3xx` is returned to the caller. Hop-by-hop headers are dropped on the way back. Default limits are a 3 second connect timeout, a 30 second request timeout, and a 10 MiB body.

**WebSocket.** Setup uses the same request timeout. Timeout returns `504` and counts as an upstream failure. An established session is not cut by that timer.

**Static.** The file is resolved under the root and rejected with `403` if it escapes that root. A missing file can use a `404.html` sitting in the root.

**Redirect.** `permanent: true` is HTTP 301. Otherwise the response is HTTP 302. The token `{uri}` in the target is replaced with the request path and query.

**Composite.** Same idea as proxy path routes: first matching path wins, then a proxy, static, or redirect action runs. WebSocket Origin policy still comes from the site-level list.

**Identity headers.** By default Beacon removes `x-forwarded-for`, `x-real-ip`, `forwarded`, `x-forwarded-host`, and `x-forwarded-proto`, then writes the transport peer, the received Host, and the real listener protocol (`https` on the TLS port, `http` otherwise). Keeping an incoming chain requires both `proxy.preserve_forwarded_headers: true` and a transport peer that is inside `proxy.trusted_proxies`. Beacon then appends its own peer. An untrusted peer is still stripped. Underscore aliases of those fields are always removed.

**Circuits.** Five consecutive failures open a circuit for 20 seconds. Failures include connect errors, upstream HTTP 5xx, failed health probes, and WebSocket setup timeouts. While open, that upstream returns `503`. A later success clears it. Both numbers are configurable.

The public paths `/routes` and `/api/routes` always return `404`. The live table is only `GET /_beacon/routes` on the admin listener.

### 3. An admin change

JSON responses use `{"success", "data", "error"}`.

1. `GET /_beacon/health` needs no session.
2. If `auth.enabled` is false, admin calls are accepted only because the listener is loopback. `POST /_beacon/auth/login` still returns a token, and it does not check a password.
3. If auth is on, login checks the configured username and password with bcrypt. Five attempts per effective client are allowed in a fixed 60 second window, across every username, and a successful login counts. The map holds at most 1024 clients and drops the earliest expiry when full. With no trusted proxy, the transport peer is the client, so everyone behind one address shares the budget. With `auth.trusted_proxies`, one valid `X-Forwarded-For` chain is read from the trusted end. A missing or malformed chain falls back to the peer. At most two password checks run at once.
4. Send the token as `Authorization: Bearer` or in `X-Beacon-Token`. Rename the header with `BEACON_TOKEN_HEADER`. The UI stores it under `beacon_token` unless `BEACON_TOKEN_KEY` is set. Default session life is 12 hours. A positive `auth.session_ttl_seconds` is used as given.
5. Create, patch, or delete addresses one site by domain and subdomain. In the URL, `@` means the apex. Beacon stores that as an empty subdomain. The write takes the site-refresh lock, clears the snapshot, then talks to PostgreSQL. A following reload clears the snapshot again, reads the rows, and publishes active ones.
6. `POST /_beacon/deploy/:domain/:subdomain` reloads the snapshot and leaves DNS unchanged.
7. `POST /_beacon/oneshot/deploy` validates the handler, creates the site when it is missing, mints a self-signed certificate when `tls_enabled` is set, and for a new site calls `ensure_record_with_change` then one immediate propagation check. Failure rolls that DNS change back and deletes a site this call created. A site that already existed is left alone, and its DNS is not rewritten. Retries are clamped from 1 to 5. Each step timeout is clamped from 1 to 60 seconds.
8. `POST /_beacon/ask` with `{"message": "..."}` returns an intent from `brain.api_base`. Review it, then make the site call yourself.
9. `GET /_beacon/audit` returns the latest 100 audit rows. `GET /_beacon/operations` and `GET /_beacon/operations/:id` show long-running one-shot work.

The admin HTML sets `X-Frame-Options: DENY` and `frame-ancestors 'none'`. API text, including model output, is rendered as text.

With `game_forward`, `/_beacon/forwards` creates, reads, and deletes lanes, and apply reconciles them. Deleting or replacing a lane stops admitted workers before reconcile returns. UDP sessions are capped at 4096. A full table refuses new sessions and keeps the ones it already has. Reply traffic is accepted only from the selected responder.

### 4. Certificates and DNS

Hot SNI looks up a certificate for the client name in `beacon-tls`, then falls back to the configured PEM pair. Creating or patching a site with TLS on mints a self-signed certificate for that host immediately. Turning TLS off drops it.

ACME runs only when you enable it and install `lego` yourself. The certificate lifecycle reads the same provider registry as DNS, so it does not grow a separate provider switch. Porkbun DNS-01 is the implemented path. The Cloudflare skeleton does not issue certificates. `acme_staging: true` sends `lego` to the public Let's Encrypt staging directory. Renewal lead time defaults to 30 days.

## Health and logs

- Public liveness, including on the HTTP redirect port when TLS is on: `curl -sS http://127.0.0.1:8080/__beacon/health` returns the plain text `ok`.
- Admin liveness: `curl -sS http://127.0.0.1:5900/_beacon/health` returns JSON `status: ok`, `service: beacon`, `version: 0.2.0`.
- After a change, read `GET /_beacon/routes` and confirm the host and handler you expect.
- Logs use the `tracing` subscriber. Set `RUST_LOG` to choose verbosity. Startup logs the admin address and whether the public edge is HTTP or HTTPS.
- The audit log records site creates, patches, deletes, and deploys. It is not a packet capture.

## Failure modes and safety boundaries

- **Config rejected at startup.** Malformed JSON, the wrong type, a missing section, an empty required string, a bad URL, or a bad address stops the process. Fix the field the error names.
- **Legacy alias row.** Startup stops before listeners open. Replace `@` or `_` subdomains with an empty apex through a reviewed migration, then start again.
- **Empty edge after a failed reload.** The public listener has no routes. Call deploy or patch again so `reload_routes` can publish. Withdrawn routes are not kept as a fallback.
- **`401 Unauthorized`.** Auth is on and the bearer token or `X-Beacon-Token` is missing or expired. Log in again.
- **Login budget exhausted.** Wait for the 60 second window, or confirm the effective client IP. Clients that share an untrusted address share one budget.
- **`400 Invalid admin Host` or `400 Invalid request authority`.** Use `localhost` or a loopback literal on the admin port. On the public port, send one Host that matches the request URI.
- **`403 WebSocket Origin refused`.** The Origin is missing, duplicated, or not an exact list entry. An empty list refuses every upgrade.
- **`403 Path traversal denied`.** The static path resolved outside the site root.
- **`502` from a proxy.** The upstream connect or request failed. The failure counts toward the circuit.
- **`503 Upstream circuit open`.** That upstream has hit the failure threshold or failed its health probe. Wait for the open interval or fix the upstream.
- **`504` on WebSocket setup.** The handshake exceeded `proxy.request_timeout_ms`. The circuit records a failure. Live sessions are unaffected.
- **`404 Site not found`.** No active row matches the host. Check status, spelling, and `GET /_beacon/routes`.
- **DNS skeleton or propagation miss.** Cloudflare returns a typed skeleton error. A one-shot propagation miss rolls back the new DNS change and deletes a site created by that call.
- **`lego` missing or ACME failure.** Install `lego`, set email and domains, and read the process error. Self-signed minting is separate and can still succeed when ACME is off.
- **Anonymous admin.** Safe only on loopback. Public TLS does not encrypt the admin port. Put a remote admin listener behind an encrypted hop you control, and turn auth on. `auth.trusted_proxies` and `proxy.trusted_proxies` are separate lists. Trust an ingress you operate, one that overwrites the client address it actually saw.
- **SSO cookie and upstream auth are separate.** A browser navigation to a protected host without a valid cookie is redirected to the portal. Other callers receive `401` and `login_url`. A bypass prefix plus exactly one Authorization bearer skips the cookie, and Beacon leaves that bearer for the upstream to judge. WebSocket Origin filtering applies to browsers. The upstream still authenticates its own clients.
- **Static roots and metrics.** Anyone who can change files under a static root can change the site. `/metrics` is public when enabled. Do not put secrets in handler config that will be returned by the admin API to authenticated operators.

## Verification

From a checkout with Rust and Cargo 1.98.1, rustfmt, and a populated Cargo cache:

```sh
sh ./check-toolchain.sh
cargo fmt --all -- --check
cargo build --locked --offline
cargo test --locked --offline --workspace --all-targets
```

Database tests need `BEACON_TEST_BINARY` pointing at that debug binary and `BEACON_TEST_DATABASE_URL` pointing at a disposable PostgreSQL role that can create databases. They fail when the URL is absent. They do not skip. `cargo test -p beacon-admin pg_` selects those regressions. Repeat the build and test commands with `--features game_forward` for the optional lanes. `node --test tests/ui.test.cjs` checks the DOM helpers.

The published FF3 badge records 199 passed and 0 failed for the commit named in `AUDIT.md`. That is a historical result for that commit. Re-run the commands above on the tree you are shipping. The offline RustSec snapshot used for that review cannot prove whether a crate was yanked. Maintainers with network access should run `cargo audit` and `cargo deny check advisories bans licenses sources`, including once with `--features game_forward`, as `docs/SECURITY.md` describes.

After the process is up, `GET /__beacon/health` on the public port and `GET /_beacon/health` on the admin port are the two liveness checks. Read `GET /_beacon/routes` before and after a site write.
