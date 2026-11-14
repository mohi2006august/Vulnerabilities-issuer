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

## Planned CLI commands

The current executable supports `serve`, `authorization check`, `findings add`, `findings list`, `findings review`, `findings import-json`, `findings export-json`, `findings import-sarif`, `findings export-sarif`, `findings report`, and `findings github-private-handoff`. The commands below are design targets and are not available yet.

| Command | Purpose |
|---|---|
| `bugraiser init` | Create config and walk through the responsible-use acknowledgment |
| `bugraiser scan repo <url\|path>` | Scan source and dependencies |
| `bugraiser scan site <url> --authorized-by <file>` | Authorized web scan |
| `bugraiser scan host --local` | Audit software installed on this machine |
| `bugraiser findings list` | List stored findings |
| `bugraiser review` | Interactive triage |
| `bugraiser raise --finding <id> [--dry-run] [--channel <name> --to <addr>]` | Build, route, and (after approval) submit |
| `bugraiser status` | Track acknowledgments and deadlines |
| `bugraiser disclose --finding <id>` | Produce the public advisory |
| `bugraiser data purge ...` | Delete stored findings, evidence, or everything |
| `bugraiser stop` | Abort running scans |

The implemented global flag is `--config <path>`. Logging is controlled with `RUST_LOG` (for example `RUST_LOG=bugraiser=debug`).

## Tokens and permissions

- GitHub: use a fine-grained token with only the scopes you need. External reporters normally use Private Vulnerability Reporting through the web flow, which the tool opens for you; API write access to someone else's repository is usually not available and not needed.
- Never commit tokens. The repo ships a `gitleaks` pre-commit hook.
