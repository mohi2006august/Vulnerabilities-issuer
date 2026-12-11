# Local API

The backend stores findings in SQLite and exposes a loopback-only HTTP API for reading, adding, and reviewing findings. Scanning and report submission run from the CLI (see [GETTING_STARTED.md](GETTING_STARTED.md)); the API never sends reports.

Set `BUGRAISER_API_TOKEN` to a random string of 32–4096 visible ASCII characters before starting the API. Requests without the matching bearer token receive `401 Unauthorized`; the token is held in process memory and is never written to the database or logs. Generate a token with `openssl rand -hex 32`, then run `cargo run -- serve`. The server listens on `127.0.0.1:3000` by default. Set `BUGRAISER_PORT` to change the port and `BUGRAISER_DATABASE` to choose the SQLite file path. The terminal commands use the same database.

All routes are under `/api/v1` and require `Authorization: Bearer <token>`:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness check |
| `GET` | `/findings?limit=50&offset=0` | List findings, up to 100 per page |
| `POST` | `/findings` | Store a finding in `needs-review` |
| `GET` | `/findings/{id}` | One finding with its audit trail |
| `POST` | `/findings/{id}/decision` | Review once: `approved`, `rejected`, `duplicate`, or `false-positive` |

Create a finding with JSON fields `title`, `target`, `scanner`, and optional `component`, `severity`, `kind` (`vulnerability`, `hardening`, or `bug`), `details` (up to 16,000 characters), `references` (up to 50 advisory IDs), `cvss_vector` (CVSS 3.x or 4.0; the score and, if missing, the severity are computed), `confidence` (0–1), and `fingerprint`. Request bodies are limited to 64 KiB and each text field to 2,000 characters after redaction. A finding whose fingerprint (by default a hash of scanner, target, component, and title) is already stored is rejected with `409 Conflict`. Common bearer tokens, GitHub, GitLab, Slack, Google, Stripe, and AWS token formats, and values assigned to fields named `api_key`, `access_token`, `client_secret`, `secret`, `password`, or `token` are redacted before storage. Pattern-based redaction can miss novel formats, so do not send confidential evidence. Review decisions are recorded with the creation event in the local SQLite audit log, whose entries are hash-chained (`bugraiser audit verify`). Approval only changes the finding status; no report is sent.

The CLI's `findings list` command supports `--limit` (1–1,000) and `--offset` for paging. On Unix, the SQLite database file is restricted to the current user (`0600`); on Windows it inherits the directory's access-control rules.

Example:

```sh
curl -X POST http://127.0.0.1:3000/api/v1/findings \
  -H "authorization: Bearer $BUGRAISER_API_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"title":"Example issue","target":"local/project","scanner":"manual"}'
```
