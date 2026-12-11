# Privacy and Data Handling

This document describes the current early implementation, including what each network feature sends.

## Local data

The CLI and local API store findings and audit events in SQLite. The default file is `bugraiser.db` in the current directory; set `BUGRAISER_DATABASE` to choose another path. On Unix, the database file is set to mode `0600`. On Windows, it inherits the access-control rules of its directory. Keep the database in a directory accessible only to its intended users.

Stored finding fields are title, target, scanner, component, severity, status, creation time, kind, details, references, CVSS vector and score, confidence, and a fingerprint. The audit table records creation (with the scan's authorization file path for website scans), review decisions, verification, report drafts, routing and duplicate checks, evidence changes, and disclosure progress. Secret scanners record the rule, file, and line of a match, never the value. The CLI can store UTF-8 text evidence attachments up to 256 KiB each and 2 MiB total per finding in SQLite. Attachments are redacted on ingestion, can be exported, purged, or expired by age, and are encrypted with AES-256-GCM when `BUGRAISER_EVIDENCE_KEY` is set. API users with the viewer role can read findings but not evidence (evidence is CLI-only). API user names, roles, and SHA-256 hashes of their tokens are stored; tokens themselves are not. Configuration and scan authorization documents are not stored (only the authorization file path, in the audit entry of findings it produced).

Common bearer tokens, selected provider-token formats, and values assigned to fields named `api_key`, `access_token`, `client_secret`, `secret`, `password`, or `token` are redacted before a finding is stored. Pattern-based redaction cannot recognize every secret format. Avoid placing credentials, personal data, or confidential evidence in finding fields.

`bugraiser serve` listens on `127.0.0.1` and requires a bearer token from `BUGRAISER_API_TOKEN` for every route. The token remains in process memory and is not stored in SQLite or logged. BugRaiser has no telemetry. Network requests happen only for these commands:

| Command | Sends | To |
|---|---|---|
| `scan repo` (without `--offline`), `scan host`, `scan sbom`, `findings verify` on dependency findings | Package names, versions, and ecosystems (for `scan host`, including Linux system packages) | api.osv.dev |
| `scan site`, `findings verify` on website findings | A TLS handshake and ordinary GET requests (with `--active`, also a harmless marker in query parameters) | The authorized site only |
| `intel lookup` | The advisory ID and its CVE aliases | api.osv.dev, api.first.org, cisa.gov |
| `disclosure route` | Repository or project name and site host | GitHub, raw.githubusercontent.com, GitLab, the site's security.txt |
| `disclosure duplicates` | Repository name, the finding's advisory IDs, and up to six title words | GitHub search and advisories APIs |
| `disclosure raise --confirm` (GitHub, GitLab, Codeberg, Bugzilla, Jira channels) | The reviewed report text and the finding title and severity | The chosen tracker |

External tools you run with `--tool` may make their own requests (for example, Semgrep registry rules and the Trivy vulnerability database).

## Deletion

`findings evidence purge <finding-id>` deletes a finding's evidence, and `findings evidence expire --older-than-days N` deletes old evidence; run it from a scheduler for automatic retention. Deleted content is overwritten in the database file (`secure_delete`). Stop the API and delete the SQLite database file to remove findings and audit events. Back up the database first if you need to preserve findings.

## Planned behavior

Future scanners and adapters will need to document their network requests, data retention, evidence redaction, and disclosure controls before those features are released. The project must use synthetic test data and must never commit real credentials or personal data.
