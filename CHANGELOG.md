# Changelog

## [Unreleased]

### Added

- Release packaging configuration (`dist-workspace.toml`, `.github/workflows/release.yml`, and `[package.metadata.binstall]` in `Cargo.toml`) targeting `Gavinbombay/homebrew-tap`, `cargo-binstall`, and shell installer downloads.
- Community and repository health files: `CONTRIBUTING.md`, root `SECURITY.md`, GitHub issue templates (`bug_report.yml`, `feature_request.yml`, `benchmark_receipt.yml`), and pull request template.
- Quickstart install options in `README.md` for Homebrew, `cargo-binstall`, and the shell installer alongside source builds.

## v0.2.0

### Added

- Public MCP sharing with OAuth 2.1 (Dynamic Client Registration, PKCE S256, RFC 8707 resource binding, refresh-token rotation with replay family revocation), per-site exposure guard (`lan` vs `public`), tool allowlist filtering, `web_safe` MCP profile with default tool arguments and response budget guard, and PostgreSQL OAuth persistence.
- Optional shared single sign-on (SSO) for protected HTTP hosts, with a Beacon-hosted login portal and shared credential verification and login rate limits with the admin API.
- GitHub Actions CI for Rust formatting, workspace test compilation, and library and binary regression tests without a PostgreSQL fixture.

### Security

- Enforced TLS SNI match against HTTP `Host` to block domain fronting with `421 Misdirected Request`.
- Hardened OAuth 2.1 lifecycle (Codex Luna `CLEAN_PASS` audit): transactional PostgreSQL refresh-token rotation, persistent access-token family revocation across restarts with fail-closed startup hydration, atomic DCR capacity reservation, and per-IP pending consent bounds.
- Admin sessions honor the configured positive `auth.session_ttl_seconds` without a minimum-duration clamp. Bcrypt password verification runs off the async executor, uses bounded verification slots, and performs equivalent bcrypt work regardless of whether the username matches.
- Loopback admin listeners require an unambiguous `Host` or authority naming `localhost` or a loopback IP. Non-loopback admin binds require enabled authentication.
- Public HTTP and WebSocket routing rejects duplicate `Host` headers and conflicting URI and `Host` authorities. Forwarding headers, including `Forwarded` and underscore aliases, are sanitized according to the explicit proxy trust policy.
- On Unix, managed TLS private keys are enforced at mode `0600`, and their containing directories, including ACME work and certificate directories, at mode `0700`.
- Public HTTPS handshakes are bounded by a 128-slot concurrency limit and a 10s timeout by default. Both limits are configurable through `tls.max_concurrent_handshakes` and `tls.handshake_timeout_seconds`. Established connections do not consume handshake slots.
