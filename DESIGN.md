# Beacon design

Beacon is a Rust HTTP edge server with a separate administrative surface. PostgreSQL holds site configuration; public requests use a published route snapshot rather than reading the database for every request.

## Components and trust boundaries

| Component | Responsibility |
| --- | --- |
| Administrative API and UI | Authenticate administrators, validate site changes and coordinate deployment operations. |
| PostgreSQL and route publication | Persist site records and publish the active host/path routing snapshot. |
| Public HTTP and TLS edge | Normalize request authority, select routes, dispatch reverse proxy, static, redirect, composite and WebSocket handlers. |
| DNS and certificate lifecycle | Apply provider-specific DNS changes and validate certificate artifacts before installing them for rustls selection. |
| Optional SSO portal | Gate configured public hosts using browser sessions, independently of administrative API sessions. |
| Optional game forwarding | TCP/UDP forwarding behind the `game_forward` build feature; off by default. |

DNS adapters implement a common provider interface, including rollback of owned record changes. The supported lego integration uses Porkbun DNS-01; the Cloudflare adapter is a non-production skeleton.

## Shared sign-in architecture

The optional `sso` configuration requires enabled `auth`. Configure a cookie domain, a portal host and protected hosts (exact names or wildcard suffixes within that domain). The public router and admin service share the core credential verifier and admission controls. Portal sign-in verifies the configured administrator identity without issuing an administrative API session.

The edge handles portal requests locally, gates protected HTTP and WebSocket requests before dispatch, and validates the expiry and HMAC-SHA256 signature of browser sessions. Browser navigation can redirect to the portal; non-navigation requests without a session are refused. Redirect destinations are constrained to configured protected hosts. The domain cookie is Secure, HttpOnly, SameSite=Lax and time-limited. A configured signing value allows continuity across process restarts; otherwise a fresh process key is used. Logout clears the browser cookie and revokes the presented session in memory until its expiry. Revocation state does not persist across process restarts.

The portal exposes sign-in, sign-out and `/whoami` on its configured host. The edge filters SSO identity headers and removes the SSO cookie before proxying. An optional path-based bearer bypass delegates authentication to the upstream API; it is not evidence that Beacon authenticated that bearer credential. A separate administrative session is required to administer Beacon.

## Invariants

- Administration binds to loopback by default. Non-loopback binds require enabled authentication and an operator-managed encrypted management ingress.
- Public and administrative proxy trust are configured independently. Forwarding headers describe the observed connection by default; preservation requires explicitly trusted peers.
- Route selection and upstream forwarding agree on a single validated HTTP authority. Legacy imported `@` and `_` alias rows are rejected before publishing routes.
- Optional WebSocket Origin checks occur before upstream contact. Connection and handshake setup are bounded by the proxy request timeout.
- Static file roots and configuration must be under trusted operator control. Public TLS is not a substitute for securing the separate management listener.

## Wave 1 hardening

The post-FF3 hardening revision `c509b96` adds shared-auth regression coverage for configured-user matching during bcrypt verification, consistent bcrypt work across usernames, and honoring positive short administrative session lifetimes. It also centralizes HTTP authority validation, filters forwarding-header aliases under both forwarding policies and restricts loopback management requests to unambiguous local authority.

These are source changes and regression cases, not a new independent audit result. [AUDIT.md](AUDIT.md) records the earlier FF3 evidence. See [security guidance](docs/SECURITY.md) for deployment boundaries and release checks.

## TLS hardening

Revision `4518315` restricts private TLS files and directories to owner-only permissions on Unix and bounds concurrent public HTTPS handshakes with a configurable timeout. Established connections do not consume handshake capacity. These changes have regression coverage but are not an independent audit result.
