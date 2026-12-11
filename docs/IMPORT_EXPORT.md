# Findings import and export

BugRaiser accepts findings as a JSON array or SARIF 2.1.0. Imported items are always stored as `needs-review`; imported IDs, statuses, and timestamps are not trusted or preserved. Common secrets are redacted before findings are stored.

```sh
bugraiser findings import-json findings.json
bugraiser findings import-sarif semgrep.sarif
bugraiser findings export-json findings-export.json
bugraiser findings export-sarif findings-export.sarif
bugraiser findings report <finding-id> security --output private-report.md
bugraiser findings report <finding-id> bug --output bug-report.md
bugraiser findings report <finding-id> website --output website-report.md
bugraiser findings github-private-handoff <finding-id> --repository owner/repo
```

JSON input is an array with these fields:

```json
[
  {
    "title": "Example issue",
    "target": "src/example.rs",
    "scanner": "manual",
    "component": "example-component",
    "severity": "high"
  }
]
```

Optional fields are `kind`, `details`, `references`, `cvss_vector`, `confidence`, and `fingerprint` (see [API.md](API.md) for limits). The schema is available at [`finding.schema.json`](finding.schema.json). Exported `id`, `status`, `created_at`, and `cvss_score` fields are accepted for round trips but ignored on import; IDs and statuses are regenerated, and every imported finding goes through review again. Findings whose fingerprint is already stored are skipped, so re-importing an export does not create duplicates.

SARIF import reads each result's message, level (falling back to the rule's `defaultConfiguration.level`, then `warning`, as Semgrep and gitleaks put levels on rules), rule ID, tool name, and first physical location. Suppressed results and results whose `kind` is not `fail` are skipped, and a `null` results list counts as empty. Rule IDs that look like advisory IDs (`CVE-…`, `GHSA-…`) become references. Results without a file location use `unknown` as the target. The exported SARIF uses BugRaiser scanner names as rule IDs, stores every finding field in result properties, and puts the fingerprint in `partialFingerprints`; importing BugRaiser's own SARIF restores the original scanner, severity, component, and other fields.

Imports are limited to 8 MiB and 5,000 findings per file. Each imported text field must be non-empty where required and no longer than 2,000 characters. A malformed or invalid import is rejected before any of its findings are saved. Exports include at most 50,000 findings and fail if the selected output path already exists.

JSON and SARIF exports contain finding records only. They do not include the audit log or evidence files.

Report commands build a local draft from the private security report (template A), public bug report (template B), or website report (template C). Drafts are never submitted, have explicit placeholders for missing reproduction and impact details, and are written only when the output path does not already exist. Review and complete the draft before sharing it.

`github-private-handoff` requires the finding to be approved and prints GitHub's private advisory form for the selected repository. It does not place finding details in the URL, open a browser, or submit anything; attach a completed draft manually.
