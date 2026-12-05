# Contributing to Beacon

Thank you for your interest in contributing to Beacon.

## Development Setup

1. Install the pinned Rust toolchain (`1.98.1` with `rustfmt`). Verify with:
   ```sh
   sh ./check-toolchain.sh
   ```
2. Check formatting and workspace compilation:
   ```sh
   cargo fmt --all -- --check
   cargo check --workspace --tests
   ```
3. Run unit and binary regression tests (no PostgreSQL required):
   ```sh
   cargo test -p beacon-tls -p beacon-dns -p beacon-core -p beacon-http -p beacon --lib --bins
   ```
4. For database-backed admin tests, see the PostgreSQL fixture instructions in `README.md` (`BEACON_TEST_DATABASE_URL` and `BEACON_TEST_BINARY`).

## Pull Request Guidelines

- Keep pull requests focused on a single bug fix, feature, or documentation improvement.
- Do not commit secrets, API keys, certificates, or private network addresses.
- Add or update regression tests for behavioral and security changes.
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Ensure CI passes before requesting review.

## Security Issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).
