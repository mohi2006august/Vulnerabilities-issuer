//! External scanners (Semgrep, Trivy, gitleaks) and package-manager queries.
//!
//! Tools run without a shell, with a cleared environment so no tokens are inherited,
//! from a private temporary directory so target-supplied tool configs in the working
//! directory are not picked up, and under a timeout. Reports are written to files
//! that BugRaiser reads with a size limit; no pipe is held open, so nothing deadlocks.

use std::{
    env,
    ffi::OsStr,
    fs::File,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use clap::ValueEnum;
use serde_json::Value;

use crate::{
    error::{Error, invalid},
    intel, read_limited_file,
    report::sarif_inputs,
    store::NewFinding,
};

const SCAN_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DETAILS_CHARS: usize = 4_000;
/// Non-secret variables the tools need to find themselves, their caches, and a proxy.
const PASSTHROUGH_ENV: [&str; 15] = [
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "TEMP",
    "TMP",
    "XDG_CACHE_HOME",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "LANG",
];
/// Trivy releases published by the March 2026 supply-chain compromise
/// (GHSA-69fq-xp46-6x23 / CVE-2026-33634).
const COMPROMISED_TRIVY: [&str; 3] = ["0.69.4", "0.69.5", "0.69.6"];

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Tool {
    Semgrep,
    Trivy,
    Gitleaks,
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn new() -> Result<Self, Error> {
        let path = env::temp_dir().join(format!("bugraiser-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        // Best effort: the directory holds only tool output for this run.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn execute(
    work: &WorkDir,
    program: &str,
    args: &[&OsStr],
    stdin: Option<&Path>,
    timeout: Duration,
) -> Result<ExitStatus, Error> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(&work.0)
        .env_clear()
        .stdin(match stdin {
            Some(path) => Stdio::from(File::open(path)?),
            None => Stdio::null(),
        })
        .stdout(File::create(work.0.join("stdout"))?)
        .stderr(File::create(work.0.join("stderr"))?);
    for name in PASSTHROUGH_ENV {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    // Its own process group, so a timeout can stop helpers the tool started.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    tracing::info!(program, ?args, "running external tool");
    let started = Instant::now();
    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            invalid(format!("{program} is not installed or not on PATH"))
        } else {
            error.into()
        }
    })?;
    let deadline = started + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            tracing::debug!(program, %status, elapsed = ?started.elapsed(), "external tool finished");
            return Ok(status);
        }
        let stopped = super::check_stop();
        if stopped.is_err() || Instant::now() >= deadline {
            kill_tree(&mut child);
            stopped?;
            return Err(invalid(format!(
                "{program} timed out after {} seconds",
                timeout.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Stops the child and everything it started: its process group on Unix, its
/// process tree on Windows. Best effort; the child itself is always killed.
fn kill_tree(child: &mut std::process::Child) {
    let id = child.id().to_string();
    let quiet = |command: &mut Command| {
        let _ = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    if cfg!(windows) {
        quiet(Command::new("taskkill").args(["/T", "/F", "/PID", &id]));
    } else {
        quiet(Command::new("kill").args(["-KILL", "--", &format!("-{id}")]));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_output(path: &Path) -> Result<String, Error> {
    Ok(read_limited_file(
        path,
        MAX_OUTPUT_BYTES,
        "tool output exceeds 32 MiB",
    )?)
}

/// Runs a command and returns its standard output whatever the exit status, so
/// callers can parse tools such as `npm ls` that exit non-zero with valid output.
pub(crate) fn run(program: &str, args: &[&str], timeout: Duration) -> Result<String, Error> {
    let work = WorkDir::new()?;
    let args = args.iter().map(OsStr::new).collect::<Vec<_>>();
    execute(&work, program, &args, None, timeout)?;
    read_output(&work.0.join("stdout"))
}

/// Runs a plugin: writes `request` to its standard input and returns its exit
/// status, its standard output (at most 32 MiB), and the start of its standard error.
pub(crate) fn run_plugin(
    program: &str,
    args: &[&str],
    request: &[u8],
    timeout: Duration,
) -> Result<(ExitStatus, String, String), Error> {
    let work = WorkDir::new()?;
    let request_path = work.0.join("request.json");
    std::fs::write(&request_path, request)?;
    let args = args.iter().map(OsStr::new).collect::<Vec<_>>();
    let status = execute(&work, program, &args, Some(&request_path), timeout)?;
    let stderr = std::fs::read(work.0.join("stderr"))
        .map(|bytes| String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned())
        .unwrap_or_default();
    Ok((status, read_output(&work.0.join("stdout"))?, stderr))
}

/// Runs one external scanner over `root` and maps its report to findings.
pub(crate) fn scan(
    tool: Tool,
    root: &Path,
    semgrep_config: &str,
) -> Result<Vec<NewFinding>, Error> {
    let root = std::path::absolute(root)?;
    let work = WorkDir::new()?;
    let report = work.0.join("report");
    let gitleaks_config = work.0.join("gitleaks.toml");
    // Each argument list ends with the tool's report-path flag; the report path and
    // the scan root follow.
    let (program, mut args) = match tool {
        Tool::Semgrep => (
            "semgrep",
            [
                "scan",
                "--config",
                semgrep_config,
                "--sarif",
                "--metrics",
                "off",
                "--disable-version-check",
                "--quiet",
                "--output",
            ]
            .map(OsStr::new)
            .to_vec(),
        ),
        Tool::Trivy => {
            let version = run("trivy", &["--version"], Duration::from_secs(60))?;
            if let Some(bad) = COMPROMISED_TRIVY.iter().find(|bad| {
                version
                    .lines()
                    .any(|line| line.trim() == format!("Version: {bad}"))
            }) {
                return Err(invalid(format!(
                    "refusing to run Trivy {bad}, a compromised release (GHSA-69fq-xp46-6x23); install a verified version"
                )));
            }
            (
                "trivy",
                [
                    "fs",
                    "--scanners",
                    "vuln,secret,misconfig",
                    "--format",
                    "json",
                    "--skip-version-check",
                    "--quiet",
                    "--timeout",
                    "25m",
                    "--output",
                ]
                .map(OsStr::new)
                .to_vec(),
            )
        }
        Tool::Gitleaks => {
            // An explicit config stops gitleaks from loading a .gitleaks.toml that the
            // scanned repository could use to hide its own secrets.
            std::fs::write(&gitleaks_config, "[extend]\nuseDefault = true\n")?;
            let mut args = [
                "dir",
                "--report-format",
                "json",
                "--redact",
                "--no-banner",
                "--exit-code",
                "0",
                "--config",
            ]
            .map(OsStr::new)
            .to_vec();
            args.extend([gitleaks_config.as_os_str(), OsStr::new("--report-path")]);
            ("gitleaks", args)
        }
    };
    args.extend([report.as_os_str(), root.as_os_str()]);
    let status = execute(&work, program, &args, None, SCAN_TIMEOUT)?;
    if !status.success() {
        return Err(invalid(format!("{program} failed ({status})")));
    }
    if !report.exists() {
        return Ok(Vec::new());
    }
    let output = read_output(&report)?;
    match tool {
        Tool::Semgrep => Ok(sarif_inputs(&output)?
            .into_iter()
            .map(|finding| NewFinding {
                confidence: Some(intel::confidence(0.6, &finding.target)),
                ..finding
            })
            .collect()),
        Tool::Trivy => trivy_findings(&output, &root),
        Tool::Gitleaks => gitleaks_findings(&output, &root),
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)?
        .as_str()
        .filter(|text| !text.trim().is_empty())
}

fn items<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn severity(value: &Value, key: &str) -> Option<String> {
    text(value, key)
        .map(str::to_ascii_lowercase)
        .filter(|severity| severity != "unknown")
}

fn details(text: &str) -> String {
    text.chars().take(MAX_DETAILS_CHARS).collect()
}

/// Maps a Trivy JSON report. Secret matches are never read: Trivy masks the secret
/// itself but not the surrounding lines, so only the rule and location are kept.
pub(crate) fn trivy_findings(report: &str, root: &Path) -> Result<Vec<NewFinding>, Error> {
    let document: Value = serde_json::from_str(report)?;
    let root = root.display().to_string();
    let mut findings = Vec::new();
    for result in items(&document, "Results") {
        let location = text(result, "Target").unwrap_or("unknown");
        let target = format!("{root}/{location}");
        for vuln in items(result, "Vulnerabilities") {
            let (Some(id), Some(package), Some(version)) = (
                text(vuln, "VulnerabilityID"),
                text(vuln, "PkgName"),
                text(vuln, "InstalledVersion"),
            ) else {
                continue;
            };
            let component = format!("{package}@{version}");
            let cvss_vector = vuln
                .get("CVSS")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|sources| sources.values())
                .find_map(|source| text(source, "V40Vector").or_else(|| text(source, "V3Vector")))
                .map(str::to_owned);
            findings.push(NewFinding {
                title: format!("{} ({component})", text(vuln, "Title").unwrap_or(id)),
                target: target.clone(),
                scanner: "trivy".to_owned(),
                component: Some(component.clone()),
                severity: severity(vuln, "Severity"),
                kind: Some("vulnerability".to_owned()),
                details: Some(details(&format!(
                    "{}\n\nFixed version: {}\nAdvisory: {}",
                    text(vuln, "Description").unwrap_or(id),
                    text(vuln, "FixedVersion").unwrap_or("none published"),
                    text(vuln, "PrimaryURL").unwrap_or("not provided"),
                ))),
                references: vec![id.to_owned()],
                cvss_vector,
                confidence: Some(intel::confidence(0.85, location)),
                fingerprint: Some(intel::fingerprint(&["trivy", &target, &component, id])),
            });
        }
        for secret in items(result, "Secrets") {
            let rule = text(secret, "RuleID").unwrap_or("secret");
            let line = secret.get("StartLine").and_then(Value::as_u64).unwrap_or(0);
            findings.push(secret_finding(
                "trivy",
                &target,
                location,
                rule,
                text(secret, "Title").unwrap_or(rule),
                line,
            ));
        }
        for misconfiguration in
            items(result, "Misconfigurations").filter(|item| text(item, "Status") == Some("FAIL"))
        {
            let id = text(misconfiguration, "AVDID")
                .or_else(|| text(misconfiguration, "ID"))
                .unwrap_or("misconfiguration");
            findings.push(NewFinding {
                title: text(misconfiguration, "Title").unwrap_or(id).to_owned(),
                target: target.clone(),
                scanner: "trivy".to_owned(),
                component: Some(format!("{id} at {location}")),
                severity: severity(misconfiguration, "Severity"),
                kind: Some("hardening".to_owned()),
                details: Some(details(&format!(
                    "{}\n\nResolution: {}",
                    text(misconfiguration, "Message").unwrap_or(id),
                    text(misconfiguration, "Resolution").unwrap_or("not provided"),
                ))),
                references: Vec::new(),
                cvss_vector: None,
                confidence: Some(intel::confidence(0.7, location)),
                fingerprint: Some(intel::fingerprint(&["trivy", &target, id])),
            });
        }
    }
    Ok(findings)
}

/// Maps a gitleaks JSON report produced with `--redact`. Only the rule and location
/// are used; `Secret` and `Match` are never read.
pub(crate) fn gitleaks_findings(report: &str, root: &Path) -> Result<Vec<NewFinding>, Error> {
    let document: Value = serde_json::from_str(report)?;
    let leaks = document
        .as_array()
        .ok_or_else(|| invalid("gitleaks report must be a JSON array"))?;
    Ok(leaks
        .iter()
        .map(|leak| {
            let file = text(leak, "File").unwrap_or("unknown");
            let location = crate::scan::relative(root, Path::new(file));
            let rule = text(leak, "RuleID").unwrap_or("secret");
            secret_finding(
                "gitleaks",
                file,
                &location,
                rule,
                text(leak, "Description").unwrap_or(rule),
                leak.get("StartLine").and_then(Value::as_u64).unwrap_or(0),
            )
        })
        .collect())
}

/// A committed-secret finding that records the rule and location but never the value.
pub(crate) fn secret_finding(
    scanner: &str,
    target: &str,
    location: &str,
    rule: &str,
    description: &str,
    line: u64,
) -> NewFinding {
    let line = line.to_string();
    NewFinding {
        title: format!("Possible secret committed: {description}"),
        target: target.to_owned(),
        scanner: scanner.to_owned(),
        component: Some(format!("{rule} at {location}:{line}")),
        severity: Some("high".to_owned()),
        kind: Some("vulnerability".to_owned()),
        details: Some(
            "A value matching this secret pattern was found. BugRaiser did not store the value. \
             Confirm whether it is a live credential; if so, revoke and rotate it before reporting."
                .to_owned(),
        ),
        references: Vec::new(),
        cvss_vector: None,
        confidence: Some(intel::confidence(0.8, location)),
        fingerprint: Some(intel::fingerprint(&["secret", target, rule, &line])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_trivy_vulnerabilities_misconfigurations_and_secrets_without_values() {
        let report = r#"{"Results":[{
            "Target":"package-lock.json",
            "Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.15",
              "FixedVersion":"4.17.21","Severity":"HIGH","Title":"Command injection",
              "CVSS":{"nvd":{"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}}}],
            "Secrets":[{"RuleID":"aws-access-key-id","Title":"AWS Access Key ID","StartLine":3,
              "Match":"AWS_KEY=AKIA****************","Code":{"Lines":[{"Content":"neighbour secret=hunter2"}]}}],
            "Misconfigurations":[{"AVDID":"AVD-DS-0002","Title":"Image user should not be root","Severity":"HIGH","Status":"FAIL"},
              {"AVDID":"AVD-DS-0001","Title":"ok","Status":"PASS"}]
        }]}"#;
        let findings = trivy_findings(report, Path::new("/repo")).unwrap();
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].title, "Command injection (lodash@4.17.15)");
        assert_eq!(findings[0].references, ["CVE-2021-23337"]);
        assert!(findings[0].cvss_vector.is_some());
        assert_eq!(
            findings[1].component.as_deref(),
            Some("aws-access-key-id at package-lock.json:3")
        );
        assert_eq!(findings[2].kind.as_deref(), Some("hardening"));
        let serialized = format!(
            "{:?}",
            findings
                .iter()
                .map(|f| (&f.title, &f.details))
                .collect::<Vec<_>>()
        );
        assert!(!serialized.contains("hunter2") && !serialized.contains("AKIA"));
    }

    #[test]
    fn maps_gitleaks_reports_without_secret_values() {
        let report = r#"[{"RuleID":"github-pat","Description":"GitHub Personal Access Token","File":"/repo/src/config.rs",
            "StartLine":12,"Secret":"REDACTED","Match":"token = REDACTED"}]"#;
        let findings = gitleaks_findings(report, Path::new("/repo")).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].component.as_deref(),
            Some("github-pat at src/config.rs:12")
        );
        assert!(gitleaks_findings("{}", Path::new("/repo")).is_err());
    }

    #[test]
    fn missing_tools_are_reported_clearly() {
        let error = run("bugraiser-no-such-tool", &[], Duration::from_secs(5)).unwrap_err();
        assert!(error.to_string().contains("not installed"));
    }
}
