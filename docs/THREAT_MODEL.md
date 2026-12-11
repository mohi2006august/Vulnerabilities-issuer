# Threat Model

BugRaiser is pre-alpha. This document distinguishes protections in the current findings CLI/API from controls required before planned scanners, plugins, and reporting features are released.

## Assets

- Vulnerability findings and any sensitive details users enter
- The local SQLite database and audit records
- The user's computer and any systems they may later scan
- Maintainer trust and private disclosure channels

## Current attack surface

The executable accepts finding text through CLI arguments or a loopback-only HTTP API. HTTP request bodies are limited to 64 KiB, text fields to 2,000 characters, and API finding lists to 100 rows per request. Common bearer tokens, selected provider token formats, and values assigned to common secret field names are redacted before storage. On Unix, the SQLite file is set to mode `0600`; on Windows, it uses the containing directory's access rules.

Redaction uses patterns and can miss secrets. The API listens only on loopback and requires a bearer token (`BUGRAISER_API_TOKEN`, compared in constant time); a local process that knows the token can add or review findings. The database has no encryption. Audit entries are hash-chained, so `bugraiser audit verify` detects edits and deletions, but a person with file access can rewrite the whole chain; keep a copy of the latest hash elsewhere if you need stronger guarantees.

Network-facing scanners now exist. `scan site` checks the authorization file (dates and host scope) before every request and redirect hop, sends one request per second, caps response sizes and request time (30 seconds), honours robots.txt for file probes, and sends only GET requests. `scan repo` and `scan host` send package names and versions to OSV.dev; `--offline` disables that. External tools (Semgrep, Trivy, gitleaks) run without a shell, with a cleared environment so tokens are not inherited, from a private temporary directory, with BugRaiser-owned gitleaks configuration, and under a 30-minute timeout; only the direct child process can be killed on timeout. Report submission requires an approved finding, a completed draft, and `--confirm`, and security findings cannot use the public-issue channel.

## Planned controls

| Threat | Required control before feature release |
|---|---|
| Unauthorized scanning | Require explicit authorization for network targets; enforce scope and expiry; record authorization references |
| Excess load or accidental denial of service | Per-host rate limits, concurrency caps, request timeouts, cancellation, and conservative scanner defaults |
| Active exploitation or unintended data access | Keep scanners non-exploitative; require opt-in and authorization for any active checks |
| Spam or low-quality reports | Verify and deduplicate findings; require explicit human approval; prevent bulk submission |
| Premature public disclosure | Prefer private channels and stop when a safe disclosure route is unavailable |
| Secret leakage | Redact at ingestion and output boundaries; store secret type and location rather than values; test patterns against fixtures |
| Hostile repository or website content | Bound file, response, time, and parser inputs; never execute target code; block out-of-scope redirects |
| Report content injection | Escape target-controlled text and show the exact report to a reviewer before submission |
| Malicious plugins | Declare capabilities, isolate execution, and prevent inherited credentials or direct network access |
| Token theft | Use least-privilege credentials through a secret store or environment; never store tokens in findings |
| Dependency or release compromise | Run dependency and license checks in CI; pin release inputs; publish verifiable artifacts |
| Audit tampering | Audit entries are SHA-256 hash-chained and verifiable; anchoring the chain head outside the database is still manual |
| Findings disclosure | Keep storage local by default; use restrictive file permissions; consider encryption and retention controls before multi-user use |
| False positives | Add verification and confidence data; keep findings clearly marked until reviewed |

## Trust boundaries

```text
[User / CLI] ── local data ── [SQLite findings store]
                                   ▲
                            [Loopback API]

Planned: target content, scanners, plugins, and external reporting services
         are untrusted and require explicit scope and data-flow controls.
```
