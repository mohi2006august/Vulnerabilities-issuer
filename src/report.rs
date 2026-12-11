//! Report drafts and JSON/SARIF interchange.

use clap::ValueEnum;
use serde_json::json;

use crate::{
    intel,
    store::{FINDING_KINDS, Finding, MAX_IMPORTED_FINDINGS, NewFinding},
};

#[derive(Clone, ValueEnum)]
pub(crate) enum ReportTemplate {
    Security,
    Bug,
    Website,
    /// Only through `disclosure advisory`, which checks the disclosure gate.
    #[value(skip)]
    Advisory,
}

pub(crate) fn render_report(finding: &Finding, template: &ReportTemplate) -> String {
    let source = match template {
        ReportTemplate::Security => include_str!("../templates/private-security.md"),
        ReportTemplate::Bug => include_str!("../templates/public-bug.md"),
        ReportTemplate::Website => include_str!("../templates/website-report.md"),
        ReportTemplate::Advisory => include_str!("../templates/public-advisory.md"),
    };
    let replacements = [
        ("{{title}}", markdown_inline(&finding.title)),
        ("{{target}}", markdown_inline(&finding.target)),
        (
            "{{component}}",
            markdown_inline(finding.component.as_deref().unwrap_or("Not provided")),
        ),
        (
            "{{severity}}",
            markdown_inline(finding.severity.as_deref().unwrap_or("Not assessed")),
        ),
        ("{{scanner}}", markdown_inline(&finding.scanner)),
        ("{{status}}", markdown_inline(&finding.status)),
        ("{{recipient}}", "security team".to_owned()),
        (
            "{{cvss}}",
            match (&finding.cvss_vector, finding.cvss_score) {
                (Some(vector), Some(score)) => {
                    format!("{score:.1} (`{}`)", markdown_inline(vector))
                }
                _ => "Not scored".to_owned(),
            },
        ),
        (
            "{{references}}",
            if finding.references.is_empty() {
                "None".to_owned()
            } else {
                markdown_inline(&finding.references.join(", "))
            },
        ),
        (
            "{{details}}",
            finding
                .details
                .as_deref()
                .map(markdown_inline)
                .unwrap_or_else(|| "No scanner details recorded.".to_owned()),
        ),
    ];
    replacements
        .iter()
        .fold(source.to_owned(), |report, (key, value)| {
            report.replace(key, value)
        })
}

pub(crate) fn markdown_inline(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            escaped.push(' ');
        } else {
            if "\\`*_{}[]()#+-.!|>".contains(character) {
                escaped.push('\\');
            }
            escaped.push(character);
        }
    }
    escaped
}

pub(crate) fn github_private_handoff(
    finding: &Finding,
    repository: &str,
) -> Result<String, &'static str> {
    if finding.status != "approved" {
        return Err("finding must be approved before a private reporting handoff");
    }
    let (owner, name) = parse_repository(repository)?;
    Ok(format!(
        "https://github.com/{owner}/{name}/security/advisories/new"
    ))
}

/// Splits `OWNER/REPOSITORY`, allowing only characters GitHub permits so the parts
/// are safe to place in URLs.
pub(crate) fn parse_repository(repository: &str) -> Result<(&str, &str), &'static str> {
    let mut parts = repository.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("repository must be written as OWNER/REPOSITORY");
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err("repository contains invalid characters");
    }
    Ok((owner, name))
}

pub(crate) fn sarif_inputs(contents: &str) -> Result<Vec<NewFinding>, std::io::Error> {
    let invalid = |message| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let document: serde_json::Value = serde_json::from_str(contents)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if document.get("version").and_then(serde_json::Value::as_str) != Some("2.1.0") {
        return Err(invalid("only SARIF version 2.1.0 is supported"));
    }
    let runs = document
        .get("runs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| invalid("SARIF runs must be an array"))?;
    let mut findings = Vec::new();
    for run in runs {
        let scanner = run
            .pointer("/tool/driver/name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .unwrap_or("SARIF");
        // BugRaiser's own export stores the original scanner as the rule ID.
        let own_export = scanner == "BugRaiser";
        let rules = run
            .pointer("/tool/driver/rules")
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let results = match run.get("results") {
            None | Some(serde_json::Value::Null) => &[][..],
            Some(results) => results
                .as_array()
                .ok_or_else(|| invalid("SARIF run results must be an array"))?,
        };
        for result in results {
            let suppressed = result
                .get("suppressions")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|suppressions| !suppressions.is_empty());
            let passed = result
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|kind| kind != "fail");
            if suppressed || passed {
                continue;
            }
            if findings.len() == MAX_IMPORTED_FINDINGS {
                return Err(invalid("SARIF import is limited to 5000 results"));
            }
            let title = result
                .pointer("/message/text")
                .or_else(|| result.pointer("/message/markdown"))
                .and_then(serde_json::Value::as_str)
                .filter(|message| !message.trim().is_empty())
                .ok_or_else(|| invalid("SARIF result is missing a message"))?;
            let physical = result
                .pointer("/locations/0/physicalLocation")
                .unwrap_or(&serde_json::Value::Null);
            let target = physical
                .pointer("/artifactLocation/uri")
                .and_then(serde_json::Value::as_str)
                .filter(|uri| !uri.trim().is_empty())
                .unwrap_or("unknown");
            let rule_id = result
                .get("ruleId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unspecified");
            let line = physical
                .pointer("/region/startLine")
                .and_then(serde_json::Value::as_u64);
            let property = |name: &str| {
                result
                    .pointer(&format!("/properties/{name}"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            };
            // Semgrep and gitleaks put the level on the rule, not the result; SARIF's
            // default level is "warning".
            let level = result
                .get("level")
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    rules
                        .iter()
                        .find(|rule| {
                            rule.get("id").and_then(serde_json::Value::as_str) == Some(rule_id)
                        })?
                        .pointer("/defaultConfiguration/level")?
                        .as_str()
                })
                .unwrap_or("warning");
            let references = result
                .pointer("/properties/references")
                .and_then(serde_json::Value::as_array)
                .map(|references| {
                    references
                        .iter()
                        .filter_map(|reference| reference.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_else(|| {
                    if intel::is_advisory_id(rule_id) {
                        vec![rule_id.to_owned()]
                    } else {
                        Vec::new()
                    }
                });
            findings.push(NewFinding {
                title: title.to_owned(),
                target: target.to_owned(),
                scanner: if own_export { rule_id } else { scanner }.to_owned(),
                component: property("component")
                    .filter(|_| own_export)
                    .or(Some(match line {
                        Some(line) => format!("{rule_id} at {target}:{line}"),
                        None => format!("{rule_id} at {target}"),
                    })),
                severity: property("severity")
                    .filter(|_| own_export)
                    .or(Some(level.to_owned())),
                kind: property("kind")
                    .filter(|kind| own_export && FINDING_KINDS.contains(&kind.as_str())),
                details: property("details").filter(|_| own_export),
                references,
                cvss_vector: property("cvssVector").filter(|_| own_export),
                confidence: result
                    .pointer("/properties/confidence")
                    .and_then(serde_json::Value::as_f64)
                    .filter(|_| own_export),
                fingerprint: result
                    .pointer("/partialFingerprints/bugraiser~1v1")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
            });
        }
    }
    Ok(findings)
}

pub(crate) fn sarif_export(findings: &[Finding]) -> Result<Vec<u8>, serde_json::Error> {
    let rules = findings
        .iter()
        .map(|finding| finding.scanner.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|scanner| json!({ "id": scanner, "name": scanner }))
        .collect::<Vec<_>>();
    let results = findings
        .iter()
        .map(|finding| {
            let level = match finding
                .severity
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "critical" | "high" | "error" => "error",
                "medium" | "warning" => "warning",
                "low" | "note" | "informational" | "info" => "note",
                _ => "none",
            };
            json!({
                "ruleId": finding.scanner,
                "level": level,
                "message": { "text": finding.title },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": finding.target }
                    }
                }],
                "partialFingerprints": { "bugraiser/v1": finding.fingerprint },
                "properties": {
                    "findingId": finding.id,
                    "status": finding.status,
                    "severity": finding.severity,
                    "component": finding.component,
                    "kind": finding.kind,
                    "details": finding.details,
                    "references": finding.references,
                    "cvssVector": finding.cvss_vector,
                    "confidence": finding.confidence,
                    "createdAt": finding.created_at
                }
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_vec_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "BugRaiser", "rules": rules } },
            "results": results
        }]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_import_maps_tool_message_location_and_level() {
        let inputs = sarif_inputs(
            r#"{
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "Semgrep" } },
                    "results": [{
                        "ruleId": "rust.lang.security.audit.command-injection",
                        "level": "error",
                        "message": { "text": "Untrusted command argument" },
                        "locations": [{ "physicalLocation": {
                            "artifactLocation": { "uri": "src/main.rs" },
                            "region": { "startLine": 27 }
                        }}]
                    }]
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].scanner, "Semgrep");
        assert_eq!(inputs[0].title, "Untrusted command argument");
        assert_eq!(inputs[0].target, "src/main.rs");
        assert_eq!(inputs[0].severity.as_deref(), Some("error"));
        assert_eq!(
            inputs[0].component.as_deref(),
            Some("rust.lang.security.audit.command-injection at src/main.rs:27")
        );
    }

    #[test]
    fn sarif_export_keeps_finding_review_status() {
        let bytes = sarif_export(&[Finding {
            id: "finding-1".to_owned(),
            title: "Example finding".to_owned(),
            target: "src/main.rs".to_owned(),
            scanner: "Semgrep".to_owned(),
            component: Some("rule-1".to_owned()),
            severity: Some("high".to_owned()),
            status: "needs-review".to_owned(),
            created_at: 1,
            ..Finding::default()
        }])
        .unwrap();
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document["version"], "2.1.0");
        assert_eq!(document["runs"][0]["results"][0]["ruleId"], "Semgrep");
        assert_eq!(
            document["runs"][0]["results"][0]["properties"]["status"],
            "needs-review"
        );
    }

    #[test]
    fn report_drafts_escape_finding_text_and_keep_send_gate_explicit() {
        let finding = Finding {
            id: "finding-1".to_owned(),
            title: "Heading\n# injected".to_owned(),
            target: "src/main.rs".to_owned(),
            scanner: "manual".to_owned(),
            component: None,
            severity: None,
            status: "needs-review".to_owned(),
            created_at: 1,
            ..Finding::default()
        };
        let report = render_report(&finding, &ReportTemplate::Security);
        assert!(report.contains("Draft only. BugRaiser has not sent this report."));
        assert!(report.contains("\\# injected"));
        assert!(!report.contains("{{title}}"));
    }

    #[test]
    fn github_private_handoff_requires_approval_and_valid_repository() {
        let mut finding = Finding {
            id: "finding-1".to_owned(),
            title: "Example finding".to_owned(),
            target: "local/project".to_owned(),
            scanner: "manual".to_owned(),
            component: None,
            severity: None,
            status: "needs-review".to_owned(),
            created_at: 1,
            ..Finding::default()
        };
        assert!(github_private_handoff(&finding, "owner/repo").is_err());
        finding.status = "approved".to_owned();
        assert_eq!(
            github_private_handoff(&finding, "owner/repo").unwrap(),
            "https://github.com/owner/repo/security/advisories/new"
        );
        assert!(github_private_handoff(&finding, "owner/../repo").is_err());
    }

    #[test]
    fn sarif_import_uses_rule_levels_and_skips_suppressed_results() {
        let inputs = sarif_inputs(
            r#"{"version":"2.1.0","runs":[
                {"tool":{"driver":{"name":"Semgrep","rules":[{"id":"r1","defaultConfiguration":{"level":"error"}}]}},
                 "results":[
                    {"ruleId":"r1","message":{"text":"From rule"}},
                    {"ruleId":"r2","message":{"text":"Default level"}},
                    {"ruleId":"r1","message":{"text":"Suppressed"},"suppressions":[{"kind":"inSource"}]},
                    {"ruleId":"CVE-2021-1234","kind":"pass","message":{"text":"Passed"}}]},
                {"tool":{"driver":{"name":"Empty"}},"results":null}]}"#,
        )
        .unwrap();
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0].severity.as_deref(), Some("error"));
        assert_eq!(inputs[1].severity.as_deref(), Some("warning"));
    }

    #[test]
    fn advisory_template_is_fully_rendered() {
        let finding = Finding {
            title: "Example".to_owned(),
            status: "fixed".to_owned(),
            ..Finding::default()
        };
        let advisory =
            render_report(&finding, &ReportTemplate::Advisory).replace("{{timeline}}", "- x");
        assert!(!advisory.contains("{{"));
        assert!(advisory.contains("Draft only"));
    }
}
