## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] Feature
- [ ] Documentation or packaging
- [ ] Security hardening

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo check --workspace --tests`
- [ ] `cargo test -p beacon-tls -p beacon-dns -p beacon-core -p beacon-http -p beacon --lib --bins`
- [ ] PostgreSQL regression tests (if applicable)

## Security and Hygiene Checklist

- [ ] No secrets, tokens, certificates, or private LAN addresses committed
- [ ] Updated `CHANGELOG.md` under `[Unreleased]` (if user-visible)
