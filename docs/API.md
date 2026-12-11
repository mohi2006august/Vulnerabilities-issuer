# Local API

The backend stores findings in SQLite and exposes a loopback-only HTTP API for review workflows: findings, decisions, disclosure progress, report drafts, evidence, duplicate suggestions, audit verification, and imports. Scans (long-running, and gated by authorization files) and report submission run from the CLI (see [GETTING_STARTED.md](GETTING_STARTED.md)); the API never sends reports.

Each request needs a bearer token: either an API user's token or the operator token `BUGRAISER_API_TOKEN` (32–4096 visible ASCII characters). Create users with `bugraiser users add NAME --role viewer|reviewer`; the token is printed once and only its SHA-256 hash is stored, and `users revoke NAME` disables it immediately. Viewers can only use `GET` routes (`403 Forbidden` otherwise); reviewers and the operator token can also add and review findings. Each user may make 120 requests per minute (`429 Too Many Requests` beyond that). Audit entries record the acting user as `api:NAME` (CLI actions as `cli:USERNAME`). Requests without a valid token receive `401 Unauthorized`. `serve` starts if the operator token is set or at least one API user is active. Generate a token with `openssl rand -hex 32`, then run `cargo run -- serve`. The server listens on `127.0.0.1:3000` by default. Set `BUGRAISER_PORT` to change the port and `BUGRAISER_DATABASE` to choose the SQLite file path. The terminal commands use the same database.

All routes are under `/api/v1` and require `Authorization: Bearer <token>`:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness check |
| `GET` | `/findings?limit=50&offset=0` | List findings, up to 100 per page |
| `POST` | `/findings` | Store a finding in `needs-review` |
| `GET` | `/findings/{id}` | One finding with its audit trail |
| `POST` | `/findings/{id}/decision` | Review once: `approved`, `rejected`, `duplicate`, or `false-positive` |
| `POST` | `/findings/{id}/progress` | Record disclosure progress: `{"status": "submitted"}`, then `acknowledged`, `fixed`, `disclosed` |
| `GET` | `/findings/{id}/report?template=security` | Markdown report draft (`security`, `bug`, or `website`); nothing is sent |
| `GET` | `/findings/{id}/evidence` | Evidence IDs, sizes, and times (reviewers only) |
| `POST` | `/findings/{id}/evidence` | Store redacted text evidence: `{"contents": "..."}` (reviewers only; 64 KiB request limit) |
| `GET` | `/evidence/{id}` | One evidence record as text, decrypted if sealed (reviewers only) |
| `GET` | `/disclosure/status` | Submitted findings with follow-up and disclosure dates (Unix seconds) |
| `GET` | `/duplicates` | Groups of findings that look like the same issue |
| `GET` | `/audit/verify?expected=HASH` | Recompute the audit chain; with `expected`, also confirm a recorded anchor |
| `POST` | `/import/json`, `/import/sarif` | Import findings (up to 8 MiB); all need review and known fingerprints are skipped |

Create a finding with JSON fields `title`, `target`, `scanner`, and optional `component`, `severity`, `kind` (`vulnerability`, `hardening`, or `bug`), `details` (up to 16,000 characters), `references` (up to 50 advisory IDs), `cvss_vector` (CVSS 3.x or 4.0; the score and, if missing, the severity are computed), `confidence` (0–1), and `fingerprint`. Request bodies are limited to 64 KiB and each text field to 2,000 characters after redaction. A finding whose fingerprint (by default a hash of scanner, target, component, and title) is already stored is rejected with `409 Conflict`. Common bearer tokens, GitHub, GitLab, Slack, Google, Stripe, and AWS token formats, and values assigned to fields named `api_key`, `access_token`, `client_secret`, `secret`, `password`, or `token` are redacted before storage. Pattern-based redaction can miss novel formats, so do not send confidential evidence. Review decisions are recorded with the creation event in the local SQLite audit log, whose entries are hash-chained (`bugraiser audit verify`). Approval only changes the finding status; no report is sent.

The CLI's `findings list` command supports `--limit` (1–1,000) and `--offset` for paging. On Unix, the SQLite database file is restricted to the current user (`0600`); on Windows it inherits the directory's access-control rules.

Example:

```sh
curl -X POST http://127.0.0.1:3000/api/v1/findings \
  -H "authorization: Bearer $BUGRAISER_API_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"title":"Example issue","target":"local/project","scanner":"manual"}'
```
