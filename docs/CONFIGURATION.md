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

Currently supported keys are `version`, `storage.path`, `api.port`, and `safety.responsible_use_accepted` (a date written by `bugraiser init --accept-responsible-use`; `scan site` refuses to run without it). `storage.path` may begin with `~/` and is expanded to the current user's home directory. Relative paths are resolved from the current working directory. The file is limited to 64 KiB and must set `version = 1`.

## CLI commands

| Command | Purpose |
|---|---|
| `bugraiser serve` | Loopback API (see [API.md](API.md)) |
| `bugraiser authorization check <file> <target>` | Validate an authorization file for a target |
| `bugraiser findings add/list/show/review/mark` | Manual findings, triage, and disclosure progress (`submitted`, `acknowledged`, `fixed`, `disclosed`) |
| `bugraiser findings verify <id> [--authorization <file>]` | Re-run the producing check (OSV, secrets, website) and record whether it reproduced |
| `bugraiser findings import-json/export-json/import-sarif/export-sarif` | Interchange (see [IMPORT_EXPORT.md](IMPORT_EXPORT.md)) |
| `bugraiser findings report <id> <template> --output <file>` | Local report draft |
| `bugraiser init --accept-responsible-use [--project]` | Show the responsible-use rules and write a configuration recording acceptance |
| `bugraiser stop` | Abort every running scan that uses the same database (between files, requests, and while external tools run) |
| `bugraiser users add <name> --role viewer\|reviewer` / `users list` / `users revoke <name>` | API users; the token is shown once and only its hash is stored |
| `bugraiser findings evidence add/list/export/purge/expire/new-key` | Redacted text evidence; `expire --older-than-days N` for scheduled retention; `new-key` for encryption |
| `bugraiser scan repo <path> [--tool semgrep\|trivy\|gitleaks] [--offline] [--min-confidence N]` | Lockfiles against OSV, committed secrets, and optional external tools |
| `bugraiser scan site <url> --authorization <file> [--active]` | TLS certificate and passive website checks inside an authorization scope; `--active` adds the reflection probe and needs `allow_active = true` in the authorization file |
| `bugraiser scan host` | Installed pip, global npm, cargo, and Debian/Ubuntu/Alpine/AlmaLinux/Rocky system packages against OSV |
| `bugraiser scan sbom <file>` | Packages in a CycloneDX or SPDX JSON SBOM against OSV |
| `bugraiser scan plugin <manifest> <path>` | Run an external plugin ([PLUGIN_GUIDE.md](PLUGIN_GUIDE.md)) over a local path |
| `bugraiser sbom export <path> --output <file>` | CycloneDX 1.5 JSON SBOM of the lockfiles under a path |
| `bugraiser intel lookup <id>` | Advisory details, CVSS score, EPSS, and CISA KEV status |
| `bugraiser intel duplicates` | Stored findings that look like the same issue |
| `bugraiser disclosure route <id> [--repository o/r] [--gitlab-project g/p] [--site url]` | Reporting channels in disclosure-policy order |
| `bugraiser disclosure duplicates <id> --repository o/r` | Existing advisories and issues that may already cover a finding |
| `bugraiser disclosure raise <id> --channel <channel> --report <file> [--confirm]` | Send a completed report for an approved finding; a dry run without `--confirm`. Channels: `github-private`, `gitlab-confidential`, `email` (unsent draft), `bugzilla` and `jira` (security findings only with a configured security group or level), and, for non-security bugs only, `github-issue`, `gitlab-issue`, `codeberg-issue`. `--repository` takes OWNER/REPOSITORY, GROUP/PROJECT for GitLab, PRODUCT/COMPONENT for Bugzilla, or a Jira project key |
| `bugraiser disclosure advisory <id> --output <file>` | Public advisory draft, allowed once a finding is fixed, disclosed, or past its 90-day deadline |
| `bugraiser disclosure status` | Follow-up (day 7) and disclosure (day 90) dates for submitted findings |
| `bugraiser audit verify [--expected <hash>]` | Detect edited or deleted audit entries; with `--expected`, also detect a rewritten chain |
| `bugraiser audit head` | Print the latest audit hash to record outside the database |

Not implemented yet: an interactive `review` TUI. The global flags are `--config <path>` and `--version`. Diagnostics (HTTP requests, external tool runs, API requests) go to stderr when `RUST_LOG` is set, for example `RUST_LOG=bugraiser=debug`; headers and tokens are never logged.

## Environment variables for network features

| Variable | Used by |
|---|---|
| `BUGRAISER_GITHUB_TOKEN` (or `GITHUB_TOKEN`) | `disclosure raise` (required) and GitHub lookups (optional, raises rate limits). Use a fine-grained token: "Repository security advisories: write" for private reports, "Issues: write" for public bug issues. |
| `BUGRAISER_GITLAB_TOKEN`, `BUGRAISER_GITLAB_URL` | GitLab channels; the URL defaults to `https://gitlab.com`. The token needs the `api` scope. |
| `BUGRAISER_FORGEJO_TOKEN`, `BUGRAISER_FORGEJO_URL` | `codeberg-issue`; the URL defaults to `https://codeberg.org` and may name another Forgejo or Gitea instance. |
| `BUGRAISER_BUGZILLA_URL`, `BUGRAISER_BUGZILLA_API_KEY`, `BUGRAISER_BUGZILLA_SECURITY_GROUP`, `BUGRAISER_BUGZILLA_VERSION` | `bugzilla` channel (Bugzilla 5 REST API). The security group is required for security findings; the version defaults to `unspecified`. |
| `BUGRAISER_JIRA_URL`, `BUGRAISER_JIRA_TOKEN`, `BUGRAISER_JIRA_EMAIL`, `BUGRAISER_JIRA_SECURITY_LEVEL`, `BUGRAISER_JIRA_ISSUE_TYPE` | `jira` channel (REST API v2). With `BUGRAISER_JIRA_EMAIL` the token is a Jira Cloud API token; without it, a Data Center personal access token. The security level is required for security findings; the issue type defaults to `Bug`. |
| `BUGRAISER_EVIDENCE_KEY` | 64 hex characters (`findings evidence new-key`). New evidence is sealed with AES-256-GCM and bound to its finding; sealed evidence cannot be exported without the key. |
| `BUGRAISER_API_TOKEN` | Optional operator token for `serve` (reviewer rights) when API users exist; required otherwise. |

External tools run with a cleared environment: only `PATH`, home and temporary-directory variables, locale, and proxy settings are passed, so tokens are never inherited by Semgrep, Trivy, or gitleaks.

## Tokens and permissions

- GitHub: use a fine-grained token with only the scopes you need. External reporters normally use Private Vulnerability Reporting through the web flow, which the tool opens for you; API write access to someone else's repository is usually not available and not needed.
- Never commit tokens. The repo ships a `gitleaks` pre-commit hook.
