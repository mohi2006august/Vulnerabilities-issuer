# Configuration Reference

The executable loads a small TOML configuration for the database path and local API port. Other configuration sections described in earlier drafts are not supported yet; unknown keys are rejected so settings are not silently ignored.

Configuration files are loaded in this order, with later values overriding earlier ones:

1. `~/.config/bugraiser/config.toml` (user)
2. `./bugraiser.toml` (project)
3. The file selected by `--config <path>` or `BUGRAISER_CONFIG` (when supplied, this file is used by itself)
4. `BUGRAISER_DATABASE` and `BUGRAISER_PORT` (the API token is accepted only through `BUGRAISER_API_TOKEN`, never from a config file)

Never put tokens in config files. Use environment variables or your OS keychain.

```toml
version = 1

[storage]
path = "~/.local/share/bugraiser/findings.db"

[api]
port = 3000
```

Currently supported keys are `version`, `storage.path`, and `api.port`. `storage.path` may begin with `~/` and is expanded to the current user's home directory. Relative paths are resolved from the current working directory. The file is limited to 64 KiB and must set `version = 1`.

## CLI commands

| Command | Purpose |
|---|---|
| `bugraiser serve` | Loopback API (see [API.md](API.md)) |
| `bugraiser authorization check <file> <target>` | Validate an authorization file for a target |
| `bugraiser findings add/list/show/review/mark` | Manual findings, triage, and disclosure progress (`submitted`, `acknowledged`, `fixed`, `disclosed`) |
| `bugraiser findings verify <id> [--authorization <file>]` | Re-run the producing check (OSV, secrets, website) and record whether it reproduced |
| `bugraiser findings import-json/export-json/import-sarif/export-sarif` | Interchange (see [IMPORT_EXPORT.md](IMPORT_EXPORT.md)) |
| `bugraiser findings report <id> <template> --output <file>` | Local report draft |
| `bugraiser findings evidence add/list/export/purge/expire` | Redacted text evidence; `expire --older-than-days N` for scheduled retention |
| `bugraiser scan repo <path> [--tool semgrep\|trivy\|gitleaks] [--offline] [--min-confidence N]` | Lockfiles against OSV, committed secrets, and optional external tools |
| `bugraiser scan site <url> --authorization <file>` | Passive website checks inside an authorization scope |
| `bugraiser scan host` | Installed pip, global npm, and cargo packages against OSV |
| `bugraiser intel lookup <id>` | Advisory details, CVSS score, EPSS, and CISA KEV status |
| `bugraiser intel duplicates` | Stored findings that look like the same issue |
| `bugraiser disclosure route <id> [--repository o/r] [--site url]` | Reporting channels in disclosure-policy order |
| `bugraiser disclosure duplicates <id> --repository o/r` | Existing advisories and issues that may already cover a finding |
| `bugraiser disclosure raise <id> --channel github-private\|github-issue\|email --report <file> [--confirm]` | Send a completed report for an approved finding; a dry run without `--confirm` |
| `bugraiser disclosure status` | Follow-up (day 7) and disclosure (day 90) dates for submitted findings |
| `bugraiser audit verify` | Detect edited or deleted audit entries |

Not implemented yet: `init`, an interactive `review` TUI, `disclose` (public advisory generator), and `stop`. Scans run in the foreground; stop one with Ctrl+C. The global flags are `--config <path>` and `--version`.

## Environment variables for network features

| Variable | Used by |
|---|---|
| `BUGRAISER_GITHUB_TOKEN` (or `GITHUB_TOKEN`) | `disclosure raise` (required) and GitHub lookups (optional, raises rate limits). Use a fine-grained token: "Repository security advisories: write" for private reports, "Issues: write" for public bug issues. |

External tools run with a cleared environment: only `PATH`, home and temporary-directory variables, locale, and proxy settings are passed, so tokens are never inherited by Semgrep, Trivy, or gitleaks.

## Tokens and permissions

- GitHub: use a fine-grained token with only the scopes you need. External reporters normally use Private Vulnerability Reporting through the web flow, which the tool opens for you; API write access to someone else's repository is usually not available and not needed.
- Never commit tokens. The repo ships a `gitleaks` pre-commit hook.
