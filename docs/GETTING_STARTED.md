# Getting Started

BugRaiser is pre-alpha. The Rust program scans repositories, authorized websites, and installed packages; stores findings for human review; and, after approval, routes and sends reviewed reports. It also provides a loopback-only API.

## Requirements

- Rust 1.89 or newer
- Git, to clone the source repository

## Run from source

```powershell
git clone https://github.com/mohi2006august/Vulnerabilities-issuer.git
cd Vulnerabilities-issuer
cargo run -- --help
```

## Add and review a finding

```powershell
cargo run -- findings add --title "Example issue" --target ./project --scanner manual --severity high
cargo run -- findings list
```

Copy the ID shown by the add command and use it in the review command:

```powershell
cargo run -- findings review "paste-the-finding-id-here" approved
```

Replace the example text with the actual ID. Supported decisions are `approved`, `rejected`, `duplicate`, and `false-positive`. A finding can be reviewed once; approval does not send a report.

The CLI and API share `bugraiser.db` in the current directory. Set `BUGRAISER_DATABASE` or `storage.path` in `bugraiser.toml` to choose another SQLite path. See [CONFIGURATION.md](CONFIGURATION.md) for supported configuration and precedence. On Unix, the database file is restricted to the current user. On Windows, it inherits the access rules of its containing directory.

## Store text evidence

Evidence is associated with an existing finding. It is redacted on ingestion and never included in finding exports or report drafts.

```powershell
cargo run -- findings evidence add FINDING_ID .\reproduction.txt
cargo run -- findings evidence list FINDING_ID
cargo run -- findings evidence export EVIDENCE_ID .\evidence-copy.txt
cargo run -- findings evidence purge FINDING_ID
```

Each UTF-8 text file is limited to 256 KiB and each finding to 2 MiB. Purging deletes the database records; exported copies are the user's responsibility.

## Start the local API

```powershell
$env:BUGRAISER_API_TOKEN = "<random value with at least 32 visible ASCII characters>"
cargo run -- serve
```

Use a generated token and keep it private. The server listens on `127.0.0.1:3000` by default. Set `BUGRAISER_PORT` to change the port. See [API.md](API.md) for authenticated requests and available routes.

## Scan

```powershell
cargo run -- scan repo .\project                 # lockfiles vs OSV, plus committed secrets
cargo run -- scan repo .\project --tool semgrep --tool trivy --tool gitleaks
cargo run -- scan repo .\project --offline       # no package names leave the machine
cargo run -- scan host                           # pip, global npm, cargo, and Linux system packages
cargo run -- scan sbom .\bom.cdx.json             # CycloneDX or SPDX JSON
cargo run -- sbom export .\project --output .\bom.cdx.json
cargo run -- init --accept-responsible-use        # required once before website scans
cargo run -- scan site https://example.com --authorization .\authorization.toml
cargo run -- stop                                 # from another terminal: abort running scans
```

Supported lockfiles: `Cargo.lock`, `package-lock.json`, `requirements.txt` (`==` pins), `poetry.lock`, `Pipfile.lock`, `go.mod`, `Gemfile.lock`, and `composer.lock`. External tools are used only when installed and requested; Trivy 0.69.4–0.69.6 (a compromised release) is refused. Website scans first check the TLS certificate (untrusted, expiring within 30 days, or no TLS 1.3), then send a handful of ordinary GET requests one second apart, check every connection and redirect against the authorization file, honour robots.txt for file probes, and never store response bodies. `--active` also sends one request per query parameter of the given URL with a harmless marker and reports parameters reflected unescaped (possible XSS); it runs only if the authorization file sets `allow_active = true`. System packages are checked on Debian, Ubuntu, Alpine, AlmaLinux, and Rocky Linux; OSV has no data for winget or Homebrew. Repeated scans skip findings that are already stored; `--min-confidence` drops low-confidence results (paths such as `tests/` and `vendor/` halve confidence).

## Triage

```powershell
cargo run -- findings show FINDING_ID
cargo run -- findings verify FINDING_ID           # re-run the check; records verified or not-reproduced
cargo run -- intel lookup CVE-2021-23337          # CVSS, EPSS, and CISA KEV context
cargo run -- intel duplicates                     # findings that look like the same issue
cargo run -- findings review FINDING_ID approved
```

## Report

```powershell
cargo run -- disclosure route FINDING_ID --repository owner/repo --site example.com
cargo run -- disclosure duplicates FINDING_ID --repository owner/repo
cargo run -- findings report FINDING_ID security --output .\report.md
# Complete every bracketed section of report.md, then preview and send:
cargo run -- disclosure raise FINDING_ID --channel github-private --repository owner/repo --report .\report.md
cargo run -- disclosure raise FINDING_ID --channel github-private --repository owner/repo --report .\report.md --confirm
cargo run -- disclosure status
```

`raise` refuses unapproved findings, drafts with unfilled sections, and security findings on the public-issue channel. The `email` channel writes an unsent `.eml` file for your mail client; after sending it, run `findings mark FINDING_ID submitted`. Record later progress with `findings mark FINDING_ID acknowledged|fixed|disclosed`. GitHub submission needs `BUGRAISER_GITHUB_TOKEN`; GitLab and Codeberg channels need the tokens listed in [CONFIGURATION.md](CONFIGURATION.md). Once a finding is fixed, disclosed, or past its 90-day deadline, `disclosure advisory FINDING_ID --output advisory.md` drafts a public advisory with the disclosure timeline. For published dependency advisories, `disclosure route` reminds you not to re-report them to the package maintainers.

## Evidence retention

Text evidence attachments are available through `findings evidence`; each file is limited to 256 KiB and each finding to 2 MiB total. Attachments are redacted on ingestion and stored in the local SQLite database. `findings evidence purge` deletes a finding's evidence and `findings evidence expire --older-than-days 90` deletes old evidence (schedule it with cron or Task Scheduler). Deleted content is overwritten in the database file. Set `BUGRAISER_EVIDENCE_KEY` (generate one with `findings evidence new-key`) to encrypt new attachments with AES-256-GCM; keep the key safe, because encrypted evidence cannot be exported without it.

## Audit log

`audit verify` recomputes the hash chain. Run `audit head` now and then and store the printed hash somewhere else (a ticket, a notes app); `audit verify --expected HASH` later proves the chain was not rewritten since.

To bring findings from an existing scanner into the review queue, see [IMPORT_EXPORT.md](IMPORT_EXPORT.md) for JSON and SARIF import commands.
