# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

### Added
- Initial documentation set: README, responsible use, disclosure policy, architecture,
  report templates, configuration, plugin guide, threat model, privacy, FAQ, governance.
- Dual license: MIT OR Apache-2.0.
- Cargo workspace metadata, pinned Rust toolchain, dependency policy, CI checks, and
  pre-commit hooks.
- TOML configuration loading for the database path and local API port.
- Bounded JSON and SARIF 2.1.0 findings import/export; imported findings always require review.
- Bearer-token authentication for all loopback API routes.
- The `constant_time_eq` dependency is used to compare API bearer tokens without an early-exit string comparison.
- The `chrono` dependency supplies UTC calendar-date checks for expiring authorizations.
- Versioned authorization-file parsing and host include/exclude/date checks; the network scanner gate remains pending.
- A loopback-only intentionally vulnerable Python fixture for future scanner work.
- Local private-security and public-bug report drafts with explicit review placeholders; no submission support.
- Approved-finding handoff to a GitHub private advisory form without embedding report data or submitting it.

## Release process

1. Move *Unreleased* entries under a new version heading with the date.
2. Bump versions in the workspace `Cargo.toml` and run `cargo update -w`.
3. Tag `vX.Y.Z` (signed) and push; CI builds release binaries and publishes to crates.io.
4. Publish GitHub release notes copied from this file.
5. Security fixes: release the fix first, then publish the advisory (see `docs/DISCLOSURE_POLICY.md`).
