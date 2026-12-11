# Roadmap

Dates are targets, not promises. Start from the safest, highest-value pieces.

## Milestone 0: Foundations (weeks 1–2)
- [x] Language: Rust. License: MIT OR Apache-2.0
- [ ] Choose the final project name and register it on crates.io
- [x] Cargo workspace, `rust-toolchain.toml`, `deny.toml`, CI (fmt, clippy, test, cargo-deny, cargo-audit), pre-commit (CI passed on GitHub)
- [x] Issue and PR templates, CODEOWNERS, governance docs (drafted)
- [ ] Publish `README`, `RESPONSIBLE_USE`, `DISCLOSURE_POLICY`, `SECURITY`, `CODE_OF_CONDUCT`
- [ ] Set up a private security contact and mailing list

## Milestone 1: MVP, open-source repos (weeks 3–8)
- [x] CLI skeleton for finding add/list/review and local API server
- [x] TOML config loader (database path and local API port)
- [x] SQLite findings store
- [x] JSON/SARIF schema and import/export (basic finding fields; SARIF 2.1.0)
- [x] `deps` scanner (direct OSV.dev queries for 8 lockfile formats; optional Trivy wrapper)
- [x] `sast` scanner (Semgrep wrapper over the SARIF importer)
- [x] Deduplicator: fingerprints, OSV alias merging, local duplicate suggestions, and repository advisory/issue search
- [x] Report builder with templates A and B (local drafts only; no sending)
- [x] One-time finding review decisions through CLI/API
- [ ] Interactive review TUI
- [x] GitHub adapter: Private Vulnerability Reporting submission and public issues for non-security bugs, behind approval and `--confirm`
- [x] SQLite audit records for finding creation and review decisions
- [x] Test fixtures (one local-only intentionally vulnerable sample app)

## Milestone 2: Websites (weeks 9–14)
- [x] Authorization file format and scan gate (checked before every website request and redirect)
- [x] Rate limiter and robots.txt handling (one request per second; RFC 9309 rules for probes)
- [x] `web-passive` scanner: headers, cookies, CORS, HTTPS redirect, exposed `.git`/`.env` (TLS protocol checks pending)
- [x] `security.txt` and VDP / bug bounty discovery (security.txt, SECURITY.md, PVR status, platform links)
- [x] Email adapter (unsent `.eml` drafts the user sends; no SMTP) and website report template

## Milestone 3: Installed software (weeks 15–18)
- [x] `scan host`: pip, global npm, cargo, dpkg, apk, and rpm (Debian, Ubuntu, Alpine, AlmaLinux, Rocky); OSV has no winget or Homebrew data
- [x] SBOM import (CycloneDX, SPDX JSON) and export (CycloneDX 1.5)
- [ ] Vendor contact discovery and routing (repository and website routing done; package-registry and CNA contacts pending)

## Milestone 4: Ecosystem (weeks 19–26)
- [ ] Plugin SDK and registry (external plugin protocol and runner done; Rust SDK crate, OS sandboxing, network proxy, and registry pending)
- [x] GitLab, Codeberg, Bugzilla, Jira adapters
- [ ] HackerOne / Bugcrowd integration (draft only)
- [ ] Release automation: binaries with checksums and signed provenance done; crates.io publish is still manual
- [x] GitHub Action and Docker image
- [x] Fuzz targets (cargo-fuzz) for every parser of untrusted input, a stable-Rust smoke test, and a CI fuzz job
- [x] Optional `web-active` reflection probe with strict opt-in
- [x] Follow-up tracker and deadline reminders (`disclosure status`)
- [x] Public advisory generator

## Milestone 5: Hardening and 1.0
- [ ] Third-party security review of the safety layer
- [ ] Documentation site (mdBook) and published rustdoc for the SDK
- [ ] Localization of templates
- [ ] Stable plugin API (semver)
- [ ] 1.0 release

## Ideas backlog
- Fuzzing harness integration (OSS-Fuzz style)
- AI-assisted triage and report drafting (always human-reviewed)
- Maintainer-side mode: receive and triage reports
- Reputation and rate controls per maintainer to prevent spam
- Web dashboard

## Additional gaps identified

- [x] API authentication for the loopback server (single bearer token)
- [x] Multi-user authorization: API users with viewer/reviewer roles and rate limits
- [ ] Evidence storage with size limits, secret redaction, access controls, and retention/purge behavior (bounded text attachments, redaction, export, purge, age-based expiry, secure deletion, and AES-256-GCM encryption are implemented; access controls beyond local filesystem permissions remain).
- [x] Schema migrations (`PRAGMA user_version`) and the extended finding model (kind, details, references, CVSS, confidence, fingerprint)
- [x] Disclosure lifecycle statuses: submitted, acknowledged, fixed, disclosed
- [x] Tamper-evident (hash-chained) audit log with `audit verify`
- [x] CVSS 3.x/4.0 scoring, OSV advisory lookup with EPSS and CISA KEV context
- [x] Confidence scores, `--min-confidence` filtering, and re-verification of OSV, secret, and website findings
- [x] Split `src/main.rs` into modules: `store`, `api`, `cli`, `config`, `authz`, `report`, and `redact`, alongside the scanner, intelligence, and disclosure modules
- [ ] Windows CI job (the HTTP stack is verified locally on Windows but CI runs Ubuntu only)
