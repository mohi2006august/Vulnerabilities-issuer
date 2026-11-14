# Privacy and Data Handling

This document describes the current early implementation. Planned scanners and reporting adapters are not implemented and do not yet send data.

## Local data

The CLI and local API store findings and audit events in SQLite. The default file is `bugraiser.db` in the current directory; set `BUGRAISER_DATABASE` to choose another path. On Unix, the database file is set to mode `0600`. On Windows, it inherits the access-control rules of its directory. Keep the database in a directory accessible only to its intended users.

Stored finding fields are title, target, scanner, component, severity, status, and creation time. The audit table records finding creation and review decisions. The CLI can store UTF-8 text evidence attachments up to 256 KiB each and 2 MiB total per finding in SQLite. Attachments are redacted on ingestion, can be exported, and can be manually purged. They are not encrypted separately from the database, have no automatic retention schedule, and have no per-user access controls. Configuration, identity details, and scan authorization documents are not stored.

Common bearer tokens, selected provider-token formats, and values assigned to fields named `api_key`, `access_token`, `client_secret`, `secret`, `password`, or `token` are redacted before a finding is stored. Pattern-based redaction cannot recognize every secret format. Avoid placing credentials, personal data, or confidential evidence in finding fields.

The current CLI makes no external network requests. `bugraiser serve` listens on `127.0.0.1` and requires a bearer token from `BUGRAISER_API_TOKEN` for every route. The token remains in process memory and is not stored in SQLite or logged. Scanning, external vulnerability lookups, telemetry, and report submission are not implemented.

## Deletion

Stop the API and delete the SQLite database file to remove findings and audit events. There is no retention or purge command yet. Back up the database first if you need to preserve findings.

## Planned behavior

Future scanners and adapters will need to document their network requests, data retention, evidence redaction, and disclosure controls before those features are released. The project must use synthetic test data and must never commit real credentials or personal data.
