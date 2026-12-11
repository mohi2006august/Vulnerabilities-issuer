# BugRaiser

An open-source tool that helps you **find, verify, and responsibly report** vulnerabilities and bugs in:

- **Open-source projects** (GitHub, GitLab, Codeberg, etc.): scan code and dependencies, then open well-formed issues or private security advisories.
- **Installed software** (packages, binaries, containers): match versions against known vulnerability databases and file reports with vendors.
- **Websites and web apps**: non-intrusive checks, run **only against targets you own or are explicitly authorized to test**.

> BugRaiser does not exploit anything. It detects, verifies, deduplicates, and drafts reports. A human reviews every report before it is sent.

---

## Why this exists

Finding a bug is easy. Reporting it well is hard: you need to check for duplicates, find the right contact, avoid leaking the issue publicly, and write a clear, reproducible report. BugRaiser automates the tedious parts and keeps a human in control.

## Core features

| Area | What it does |
|---|---|
| Scanners | Lockfile and SBOM dependency audit against OSV, committed-secret patterns, Semgrep/Trivy/gitleaks wrappers, TLS and passive website checks (plus an opt-in active probe), installed pip/npm/cargo and Linux system packages |
| Verification | Confidence scores, re-running the original check (`findings verify`), filtering with `--min-confidence` |
| Deduplication | Fingerprints skip repeated findings; alias grouping (CVE/GHSA); searches the target repository's advisories and issues |
| Severity and intelligence | CVSS 3.x/4.0 scoring, OSV advisory lookup with EPSS and CISA KEV context |
| Report builder | Markdown drafts from templates; sending requires a completed draft and `--confirm` |
| Disclosure router | Finds `SECURITY.md`, `security.txt`, GitHub Private Vulnerability Reporting, and GitLab contacts; submits to GitHub, GitLab, Codeberg, Bugzilla, or Jira, writes an unsent email, and drafts public advisories after disclosure |
| Human review gate | Nothing is submitted without an approved finding and explicit confirmation |
| Audit log | Hash-chained, actor-attributed record of creation, review, scans (with authorization reference), drafts, and submissions; anchor checks detect a rewritten chain |
| Access and safety | API users with viewer/reviewer roles and rate limits, evidence encryption, `init` responsible-use acceptance, and a `stop` kill switch |

Planned: interactive review TUI, plugin SDK, release binaries, and a Docker image. See [ROADMAP.md](ROADMAP.md).

## Install

Download an archive for your platform from [GitHub Releases](https://github.com/mohi2006august/Vulnerabilities-issuer/releases): Linux (x86-64, ARM64), macOS (Apple silicon, Intel), and Windows (x86-64). Each release lists SHA-256 checksums in `SHA256SUMS`, and every archive carries a signed build-provenance attestation:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify bugraiser-x86_64-unknown-linux-gnu.tar.gz --repo mohi2006august/Vulnerabilities-issuer
```

Or run the container image (Linux x86-64), which stores findings in a `/data` volume and runs as an unprivileged user:

```sh
docker run --rm -v "$PWD:/work:ro" -v bugraiser-data:/data ghcr.io/mohi2006august/bugraiser scan repo /work --offline
```

To build from source, see [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

## GitHub Action

Scan a repository in CI and upload the results to code scanning. Every finding still needs human review; the action never reports anything to third parties.

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - id: bugraiser
    uses: mohi2006august/Vulnerabilities-issuer@v0.1.0
    with:
      offline: "false"          # "true" keeps package names on the runner
      fail-on-findings: "false"
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.bugraiser.outputs.sarif-file }}
```

Inputs: `path`, `version` (a release tag or `latest`), `offline`, `min-confidence`, `sarif-file`, `fail-on-findings`. Outputs: `sarif-file` and `findings` (the count). The action downloads the release for the runner's platform and checks its SHA-256 checksum before running it.

## Terminal quick start

```bash
cargo run -- --help
cargo run -- findings add --title "Example issue" --target ./project --scanner manual --severity high
cargo run -- findings list
cargo run -- findings review YOUR_FINDING_ID approved
cargo run -- scan repo ./project --tool semgrep
cargo run -- intel duplicates
cargo run -- disclosure route YOUR_FINDING_ID --repository owner/repo
cargo run -- authorization check authorization.toml https://example.com
cargo run -- scan site https://example.com --authorization authorization.toml
export BUGRAISER_API_TOKEN="$(openssl rand -hex 32)"
cargo run -- serve
```

Replace `YOUR_FINDING_ID` with the ID printed by `findings add`. The CLI and local API share `bugraiser.db` by default. Set `BUGRAISER_DATABASE` or `storage.path` in `bugraiser.toml` to use another SQLite file. Every scan result, import, and manual finding starts as `needs-review`. Website scans refuse to send any request outside a valid authorization file. Reports are sent only for approved findings, only from a completed draft, and only with `--confirm`. See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for the full workflow and [docs/IMPORT_EXPORT.md](docs/IMPORT_EXPORT.md) for JSON and SARIF interchange.

## Documentation

| Doc | Purpose |
|---|---|
| [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md) | **Read first.** Rules, scope, authorization |
| [docs/DISCLOSURE_POLICY.md](docs/DISCLOSURE_POLICY.md) | How reports are timed and routed |
| [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) | Install and first scan |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design (Rust workspace) |
| [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md) | Writing scanner plugins |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Risks and mitigations |
| [docs/PRIVACY.md](docs/PRIVACY.md) | What data is stored and sent |
| [docs/REPORT_TEMPLATE.md](docs/REPORT_TEMPLATE.md) | Vulnerability and bug report templates |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Supported TOML settings and CLI reference |
| [docs/IMPORT_EXPORT.md](docs/IMPORT_EXPORT.md) | JSON and SARIF findings interchange |
| [templates/](templates/) | Built-in private security and public bug report drafts |
| [docs/FAQ.md](docs/FAQ.md) | Common questions |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [AGENTS.md](AGENTS.md) | Minimal-code rules for contributors and AI assistants |
| [GOVERNANCE.md](GOVERNANCE.md) | Roles and decision making |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities in BugRaiser itself |
| [ROADMAP.md](ROADMAP.md) | Milestones |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community standards |

## Backend API (early development)

The initial Rust backend provides a loopback-only API and SQLite store for findings. Start it with `cargo run -- serve`; see [docs/API.md](docs/API.md) for routes and configuration. Findings require an explicit review decision. Scans and submissions are CLI-only; the API does not submit reports.

## Ground rules (summary)

1. Only test what you own or have **written permission** to test.
2. No exploitation beyond the minimum proof needed. No data access, no denial of service.
3. Report privately first. Follow coordinated disclosure.
4. Never spam maintainers: one verified, deduplicated, well-written report beats fifty automated ones.

## License

Dual-licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT license](LICENSE-MIT)

at your option. Unless you state otherwise, contributions you submit are dual-licensed the same way, without additional terms.

## Status

Pre-alpha, written in Rust. The terminal findings commands and authenticated loopback API are early backend slices. Evidence can be stored as bounded, redacted text attachments and manually purged. Target scanning, multi-user authorization, automated retention, and report submission are not implemented. See [ROADMAP.md](ROADMAP.md).
