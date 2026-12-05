# Changelog

## v0.2.0

### Added

- Optional shared single sign-on (SSO) for protected HTTP hosts, with a Beacon-hosted login portal and shared credential verification and login rate limits with the admin API.
- GitHub Actions CI for Rust formatting, workspace test compilation, and library and binary regression tests without a PostgreSQL fixture.

### Security

- Admin sessions honor the configured positive `auth.session_ttl_seconds` without a minimum-duration clamp. Bcrypt password verification runs off the async executor, uses bounded verification slots, and performs equivalent bcrypt work regardless of whether the username matches.
- Loopback admin listeners require an unambiguous `Host` or authority naming `localhost` or a loopback IP. Non-loopback admin binds require enabled authentication.
- Public HTTP and WebSocket routing rejects duplicate `Host` headers and conflicting URI and `Host` authorities. Forwarding headers, including `Forwarded` and underscore aliases, are sanitized according to the explicit proxy trust policy.
- On Unix, managed TLS private keys are enforced at mode `0600`, and their containing directories, including ACME work and certificate directories, at mode `0700`.
- Public HTTPS handshakes are bounded by a 128-slot concurrency limit and a 10s timeout by default. Both limits are configurable through `tls.max_concurrent_handshakes` and `tls.handshake_timeout_seconds`. Established connections do not consume handshake slots.
