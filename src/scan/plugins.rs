//! External scanner plugins (docs/PLUGIN_GUIDE.md): an executable plus a
//! `bugraiser-plugin.toml` manifest. BugRaiser writes one JSON request to the
//! plugin's standard input and reads findings as newline-delimited JSON from its
//! standard output, through the same runner as other external tools: cleared
//! environment, private working directory, timeout, and process-tree kill.

use std::{path::Path, process::ExitStatus, time::Duration};

use serde::Deserialize;
use serde_json::json;

use crate::{
    error::{Error, invalid},
    intel, read_limited_file,
    store::{FINDING_KINDS, NewFinding},
};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_PLUGIN_FINDINGS: usize = 500;
const PLUGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// Leaves room under the 2,000-character field limit for redaction markers.
const MAX_TEXT_CHARS: usize = 1_800;
const MAX_DETAILS_CHARS: usize = 8_000;
const CATEGORIES: [&str; 6] = [
    "deps",
    "sast",
    "secrets",
    "web-passive",
    "web-active",
    "bugs",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    name: String,
    version: String,
    category: String,
    #[serde(default)]
    requires_authorization: bool,
    #[serde(default)]
    network: bool,
    command: Vec<String>,
}

impl Manifest {
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        let manifest: Self = toml::from_str(text)?;
        let simple = |value: &str| {
            (1..=64).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        };
        if !simple(&manifest.name) || !simple(&manifest.version) {
            return Err(invalid(
                "plugin name and version may use letters, digits, '-', '_', and '.'",
            ));
        }
        if !CATEGORIES.contains(&manifest.category.as_str()) {
            return Err(invalid(format!(
                "plugin category must be one of {}",
                CATEGORIES.join(", ")
            )));
        }
        if manifest.command.is_empty()
            || manifest.command.len() > 64
            || manifest
                .command
                .iter()
                .any(|part| part.is_empty() || part.len() > 1024)
        {
            return Err(invalid("plugin command must have 1 to 64 non-empty parts"));
        }
        // Both need the scoped proxy described in the plugin guide, which is not built yet.
        if manifest.network {
            return Err(invalid(
                "plugins that need network access are not supported yet",
            ));
        }
        if manifest.requires_authorization {
            return Err(invalid(
                "plugins that require an authorization file are not supported yet",
            ));
        }
        Ok(manifest)
    }
}

#[derive(Deserialize)]
struct PluginFinding {
    title: String,
    kind: Option<String>,
    component: Option<String>,
    location: Option<Location>,
    severity: Option<Severity>,
    confidence: Option<f64>,
    description: Option<String>,
    recommendation: Option<String>,
    #[serde(default)]
    references: Vec<String>,
}

#[derive(Deserialize)]
struct Location {
    file: Option<String>,
    line: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Severity {
    Label { label: String },
    Text(String),
}

fn clip(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Maps a plugin's standard output to findings. Lines that are not valid findings
/// are skipped and counted; output past 500 findings is ignored.
pub(crate) fn findings_from_output(
    plugin: &str,
    root: &str,
    output: &str,
) -> (Vec<NewFinding>, usize) {
    let mut skipped = 0;
    // Some Windows tools start their output with a byte-order mark.
    let findings = output
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| match serde_json::from_str::<PluginFinding>(line) {
            Ok(finding) if !finding.title.trim().is_empty() => Some(finding),
            _ => {
                skipped += 1;
                None
            }
        })
        .take(MAX_PLUGIN_FINDINGS)
        .map(|finding| {
            let file = finding
                .location
                .as_ref()
                .and_then(|location| location.file.as_deref());
            let line = finding.location.as_ref().and_then(|location| location.line);
            let place = match (file, line) {
                (Some(file), Some(line)) => format!("{file}:{line}"),
                (Some(file), None) => file.to_owned(),
                _ => "unspecified location".to_owned(),
            };
            let target = file.map_or_else(|| root.to_owned(), |file| format!("{root}/{file}"));
            let component = clip(
                &finding.component.unwrap_or_else(|| place.clone()),
                MAX_TEXT_CHARS,
            );
            let title = clip(&finding.title, MAX_TEXT_CHARS);
            let details = [
                finding.description,
                finding
                    .recommendation
                    .map(|text| format!("Recommendation: {text}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n\n");
            NewFinding {
                fingerprint: Some(intel::fingerprint(&[
                    "plugin", plugin, &target, &component, &title,
                ])),
                title,
                target: clip(&target, MAX_TEXT_CHARS),
                scanner: format!("plugin:{plugin}"),
                component: Some(component),
                severity: finding.severity.map(|severity| match severity {
                    Severity::Label { label } | Severity::Text(label) => {
                        clip(&label.to_ascii_lowercase(), 32)
                    }
                }),
                kind: Some(
                    finding
                        .kind
                        .filter(|kind| FINDING_KINDS.contains(&kind.as_str()))
                        .unwrap_or_else(|| "vulnerability".to_owned()),
                ),
                details: (!details.is_empty()).then(|| clip(&details, MAX_DETAILS_CHARS)),
                references: finding
                    .references
                    .iter()
                    .filter(|reference| intel::is_advisory_id(reference))
                    .take(20)
                    .cloned()
                    .collect(),
                cvss_vector: None,
                confidence: finding
                    .confidence
                    .map(|confidence| intel::confidence(confidence, file.unwrap_or_default())),
            }
        })
        .collect();
    (findings, skipped)
}

/// Runs the plugin described by `manifest_path` against `target` and returns its
/// findings and, if it failed after emitting some, why. Exit code 2 (invalid
/// request) and 3 (missing dependency) are errors.
pub(crate) fn scan(
    manifest_path: &Path,
    target: &Path,
) -> Result<(Vec<NewFinding>, Option<String>), Error> {
    let manifest = Manifest::parse(&read_limited_file(
        manifest_path,
        MAX_MANIFEST_BYTES,
        "plugin manifest exceeds 64 KiB",
    )?)?;
    let target = std::path::absolute(target)?;
    let root = target.display().to_string();
    // Parts starting with "./" are files in the plugin's own directory (the program
    // or a script it runs); bare names such as `python` are found on PATH.
    let directory = std::path::absolute(manifest_path)?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| invalid("plugin manifest has no directory"))?;
    let command = manifest
        .command
        .iter()
        .map(
            |part| match part.strip_prefix("./").or_else(|| part.strip_prefix(".\\")) {
                Some(file) => directory
                    .join(file)
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("plugin path is not valid UTF-8")),
                None => Ok(part.clone()),
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    let request = json!({
        "protocol": 1,
        "target": { "kind": "repo", "path": root },
        "limits": { "timeout_seconds": PLUGIN_TIMEOUT.as_secs(), "max_findings": MAX_PLUGIN_FINDINGS },
        "proxy": null
    });
    let args = command[1..].iter().map(String::as_str).collect::<Vec<_>>();
    let (status, output, stderr) = super::tools::run_plugin(
        &command[0],
        &args,
        &serde_json::to_vec(&request)?,
        PLUGIN_TIMEOUT,
    )?;
    let (findings, skipped) = findings_from_output(&manifest.name, &root, &output);
    let failure = outcome(&manifest.name, status, skipped, stderr.trim())?;
    Ok((findings, failure))
}

fn outcome(
    plugin: &str,
    status: ExitStatus,
    skipped: usize,
    stderr: &str,
) -> Result<Option<String>, Error> {
    match status.code() {
        Some(0) if skipped == 0 => Ok(None),
        Some(0) => Ok(Some(format!(
            "{plugin} wrote {skipped} lines that are not valid findings"
        ))),
        Some(2) => Err(invalid(format!("{plugin} rejected the request: {stderr}"))),
        Some(3) => Err(invalid(format!(
            "{plugin} is missing a dependency: {stderr}"
        ))),
        _ => Ok(Some(format!("{plugin} failed ({status}): {stderr}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "name = \"demo\"\nversion = \"0.1.0\"\ncategory = \"sast\"\ncommand = [\"./demo\", \"--json\"]\n";

    #[test]
    fn manifests_are_validated_and_network_plugins_refused() {
        assert_eq!(
            Manifest::parse(MANIFEST).unwrap().command,
            ["./demo", "--json"]
        );
        for bad in [
            MANIFEST.replace("demo\"\nversion", "bad name\"\nversion"),
            MANIFEST.replace("\"sast\"", "\"exploit\""),
            MANIFEST.replace("[\"./demo\", \"--json\"]", "[]"),
            format!("{MANIFEST}network = true\n"),
            format!("{MANIFEST}requires_authorization = true\n"),
            format!("{MANIFEST}unknown = 1\n"),
        ] {
            assert!(Manifest::parse(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn plugin_output_maps_to_bounded_findings() {
        let long = format!(r#"{{"title":"{}"}}"#, "x".repeat(5000));
        let output = format!(
            "{}\nnot json\n{}\n{long}\n",
            r#"{"title":"Hardcoded password","kind":"vulnerability","component":"app/config.py","location":{"file":"app/config.py","line":14},"severity":{"label":"HIGH"},"confidence":0.8,"description":"d","recommendation":"r","references":["CVE-2021-1","not an id"]}"#,
            r#"{"title":"Unknown kind","kind":"exploit","severity":"low","location":{"file":"tests/x.py"},"confidence":0.8}"#,
        );
        let (findings, skipped) = findings_from_output("demo", "/repo", &output);
        assert_eq!((findings.len(), skipped), (3, 1));
        let first = &findings[0];
        assert_eq!(first.scanner, "plugin:demo");
        assert_eq!(first.target, "/repo/app/config.py");
        assert_eq!(first.severity.as_deref(), Some("high"));
        assert_eq!(first.references, ["CVE-2021-1"]);
        assert_eq!(first.details.as_deref(), Some("d\n\nRecommendation: r"));
        assert_eq!(findings[1].kind.as_deref(), Some("vulnerability"));
        assert_eq!(findings[1].confidence, Some(0.4));
        assert_eq!(findings[2].title.chars().count(), MAX_TEXT_CHARS);
        let many = format!("{}\n", r#"{"title":"t"}"#).repeat(MAX_PLUGIN_FINDINGS + 10);
        assert_eq!(
            findings_from_output("demo", "/repo", &many).0.len(),
            MAX_PLUGIN_FINDINGS
        );
    }
}
