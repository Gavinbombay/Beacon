# Security policy

## Supported versions

Beacon is pre-1.0 software. The current source declares version 0.2.0. Maintainers review security issues against the current development branch; there is no stated long-term support or backport commitment for older versions.

## Reporting vulnerabilities

Use the repository Security tab to report a vulnerability privately when private vulnerability reporting is enabled. If unavailable, request a private reporting channel without including vulnerability details in a public issue. Include the affected revision, a description of the impact and relevant sanitized evidence. Do not include credentials, session material or private infrastructure details.

## Operator trust boundaries

- Keep the management listener local unless authentication is enabled and an encrypted, trusted ingress is configured. Public TLS does not encrypt the separate administrative listener. Loopback management also checks that its request authority is local.
- Use strong administrator credentials and protect configuration, database access, certificate private material and DNS provider credentials. Keep static roots and runtime files under operator control, protected from concurrent untrusted modification.
- Public forwarding and administrator login proxy trust are separate settings. Default forwarding replaces incoming identity headers with transport-derived information. Chain preservation needs an explicit flag and an allowlisted transport peer. A trusted ingress must accurately record the client it observed.
- Configure `websocket_allowed_origins` on sites where browser cookies authorize actions. Without an allowed-Origin list, the upstream must enforce Origin. Origin filtering does not authenticate a non-browser client.
- Enable SSO only for a domain and protected hosts under the same trust boundary. Serve the portal and protected hosts over HTTPS. Domain-scoped cookies are intentionally shared between configured browser services; do not mix untrusted applications into that domain.
- Protect the SSO signing material. When no signing value is configured, restarting Beacon invalidates existing SSO sessions. Signed sessions expire at their configured TTL; logout clears the browser cookie and revokes the presented session in the running process until expiry. Revocation state does not survive a restart. Rotate signing material when invalidation of previously issued sessions is required.
- Browser SSO and administrative API sessions are distinct. SSO uses the shared administrator credential verifier, not an external identity provider or multi-user directory. The portal enforces same-origin sign-in and sign-out checks. Protected routes receive edge-asserted identity only after session validation; direct upstream access must be blocked or independently authenticated.
- Treat `sso.bypass_bearer_paths` as an explicit delegation of authentication to the upstream. Configure only paths whose upstream enforces its own authentication and authorization. Do not rely on SSO to validate an upstream bearer credential.

## Audit and Wave 1 status

The independent FF3 audit completed on 2026-11-15 at revision `cff28dd31c5620390d6218cfa6448da0f5d07872`, with zero open findings. Its recorded matrix was 199 passed, 0 failed, including 45 database test executions. This evidence predates SSO and Wave 1 and is not a claim about the current revision or a live deployment.

The later SSO implementation and Wave 1 hardening (`c509b96`) add shared credential verification, configured-identity matching, short administrative session lifetime handling, request authority normalization, forwarding-header alias filtering and local management authority validation. Associated regression tests are present in the source. A fresh test run and independent audit of the release candidate are required before describing the newer revision as audited.

See [AUDIT.md](../AUDIT.md) for the recorded review history, scope and limitations.

Revision `4518315` also restricts private TLS file and directory permissions on Unix and bounds public HTTPS handshake concurrency and duration. This revision is newer than the recorded independent audit.

## Release dependency checks

The FF3 review used a staged RustSec advisory snapshot but had no crates.io index entries. Its advisory results do not establish that locked package versions are unyanked.

From the repository root, with current cargo-audit and cargo-deny installed, network access, writable Cargo storage and the applicable dependency/license policy, run:

```sh
cargo audit
cargo deny check advisories bans licenses sources
cargo deny --features game_forward check advisories bans licenses sources
```

Allow the advisory database and registry index to refresh. Verify that the yanked-version check completed and resolve missing-index diagnostics before release. Review both default and optional-feature graphs. Run formatting, Clippy, workspace tests for both feature sets and the documented disposable PostgreSQL regression fixture. Do not use production data for release tests.
