# Getting Started

BugRaiser is pre-alpha. The current Rust program provides terminal commands to add, list, and review findings, plus a loopback-only API. It does not scan targets or submit reports yet.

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

## Start the local API

```powershell
$env:BUGRAISER_API_TOKEN = "<random value with at least 32 visible ASCII characters>"
cargo run -- serve
```

Use a generated token and keep it private. The server listens on `127.0.0.1:3000` by default. Set `BUGRAISER_PORT` to change the port. See [API.md](API.md) for authenticated requests and available routes.

Scanning, vulnerability lookups, interactive review, evidence storage, and report submission are planned but not implemented.

To bring findings from an existing scanner into the review queue, see [IMPORT_EXPORT.md](IMPORT_EXPORT.md) for JSON and SARIF import commands.
