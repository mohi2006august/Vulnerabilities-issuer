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
- [ ] `deps` scanner (OSV-Scanner / Trivy wrapper)
- [ ] `sast` scanner (Semgrep wrapper; SARIF import is implemented)
- [ ] Deduplicator against OSV and GitHub advisories and issues
- [x] Report builder with templates A and B (local drafts only; no sending)
- [x] One-time finding review decisions through CLI/API
- [ ] Interactive review TUI
- [ ] GitHub adapter: public issues + Private Vulnerability Reporting handoff (approved-finding private form handoff exists; public issue adapter pending)
- [x] SQLite audit records for finding creation and review decisions
- [x] Test fixtures (one local-only intentionally vulnerable sample app)

## Milestone 2: Websites (weeks 9–14)
- [ ] Authorization file format and scan gate (versioned scope/date checker exists; scanner integration is pending)
- [ ] Rate limiter and robots.txt handling
- [ ] `web-passive` scanner: headers, TLS, cookies, CORS, exposed files
- [ ] `security.txt` and VDP / bug bounty discovery
- [ ] Email adapter and website report template (C draft is implemented; email sending is not)

## Milestone 3: Installed software (weeks 15–18)
- [ ] `scan host --local`: package manager inventory (dpkg, rpm, brew, winget, pip, npm)
- [ ] SBOM import/export (CycloneDX, SPDX)
- [ ] Vendor contact discovery and routing

## Milestone 4: Ecosystem (weeks 19–26)
- [ ] Plugin SDK and registry
- [ ] GitLab, Codeberg, Bugzilla, Jira adapters
- [ ] HackerOne / Bugcrowd integration (draft only)
- [ ] Release automation (cargo-dist): signed binaries, checksums, crates.io publish
- [ ] GitHub Action and Docker image
- [ ] Fuzz targets (cargo-fuzz) for every parser of untrusted input
- [ ] Optional `web-active` scanner with strict opt-in
- [ ] Follow-up tracker and deadline reminders
- [ ] Public advisory generator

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
- [ ] Multi-user authorization and role/scope checks.
- [ ] Evidence storage with size limits, secret redaction, access controls, and retention/purge behavior (bounded text attachments, redaction, export, and manual purge are implemented; encryption, access controls beyond local filesystem permissions, and scheduled retention remain).
