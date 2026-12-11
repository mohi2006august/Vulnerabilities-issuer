//! BugRaiser: find, verify, and responsibly report vulnerabilities.
//!
//! The `bugraiser` binary calls [`run`]. Everything else is internal; the
//! `fuzzing` feature exposes parser entry points for the fuzz targets in `fuzz/`.

#![forbid(unsafe_code)]

mod api;
mod authz;
mod cli;
mod config;
mod crypto;
mod disclosure;
mod error;
mod http;
mod intel;
mod redact;
mod report;
mod scan;
mod store;

use std::io::{Read, Write};

const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FIELD_CHARS: usize = 2_000;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= MAX_FIELD_CHARS
}

fn terminal_text(value: &str) -> String {
    value.chars().flat_map(char::escape_default).collect()
}

fn read_import(path: &std::path::Path) -> Result<String, std::io::Error> {
    read_limited_file(path, MAX_IMPORT_BYTES, "import file exceeds 8 MiB")
}

fn read_limited_file(
    path: &std::path::Path,
    max_bytes: u64,
    too_large: &'static str,
) -> Result<String, std::io::Error> {
    let mut contents = Vec::new();
    std::fs::File::open(path)?
        .take(max_bytes + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            too_large,
        ));
    }
    String::from_utf8(contents).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "import file is not UTF-8")
    })
}

/// Creates a new file readable only by the current user on Unix; exports and
/// report drafts can hold sensitive finding details.
fn write_new_file(path: &std::path::Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents)
}

fn date_time(timestamp: i64) -> String {
    jiff::Timestamp::from_second(timestamp)
        .map_or_else(|_| timestamp.to_string(), |time| time.to_string())
}

/// The calendar date of a Unix timestamp in UTC.
fn utc_date(timestamp: jiff::Timestamp) -> jiff::civil::Date {
    jiff::tz::Offset::UTC.to_datetime(timestamp).date()
}

/// Today's date in UTC, used for authorization windows.
fn today() -> jiff::civil::Date {
    utc_date(jiff::Timestamp::now())
}

/// Runs the command line and returns the process exit code. Errors are printed to
/// standard error with control characters escaped.
pub async fn run() -> std::process::ExitCode {
    match cli::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {}", terminal_text(&error.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Entry points for the fuzz targets in `fuzz/`, enabled only by the `fuzzing`
/// feature and not a stable API. Each feeds arbitrary bytes to the parsers for one
/// kind of untrusted input; any panic is a bug.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use crate::scan::{deps, sbom, tools, web};
    use ureq::http::{HeaderMap, HeaderName, HeaderValue};

    fn text(data: &[u8]) -> Option<&str> {
        std::str::from_utf8(data).ok()
    }

    /// Lockfiles (the first byte picks the format), OS package inventories, and
    /// stored package components.
    pub fn packages(data: &[u8]) {
        let Some((&selector, rest)) = data.split_first() else {
            return;
        };
        let Some(text) = text(rest) else {
            return;
        };
        let name = deps::LOCKFILES[usize::from(selector) % deps::LOCKFILES.len()];
        let _ = deps::parse_lockfile(name, text);
        let _ = deps::distro_ecosystem(text);
        let _ = deps::dpkg_packages("Debian:12", text);
        let _ = deps::apk_packages("Alpine:v3.19", text);
        let _ = deps::rpm_packages("AlmaLinux:9", text);
        let _ = deps::Package::from_component(text);
    }

    /// Reports written by external tools: SARIF, Trivy JSON, gitleaks JSON, plugin
    /// output, and plugin manifests.
    pub fn tool_reports(data: &[u8]) {
        let Some(text) = text(data) else {
            return;
        };
        let root = std::path::Path::new("/repo");
        let _ = crate::report::sarif_inputs(text);
        let _ = tools::trivy_findings(text, root);
        let _ = tools::gitleaks_findings(text, root);
        let _ = crate::scan::plugins::findings_from_output("fuzz", "/repo", text);
        let _ = crate::scan::plugins::Manifest::parse(text);
    }

    /// CycloneDX and SPDX documents and package URLs.
    pub fn sbom(data: &[u8]) {
        let Some(text) = text(data) else {
            return;
        };
        let _ = sbom::packages(text);
        let _ = sbom::package_from_purl(text);
    }

    /// What scanned websites send back: certificates, security.txt, robots.txt,
    /// redirect locations, and headers. The first line is the URL or path.
    pub fn web(data: &[u8]) {
        let _ = web::not_after(data);
        let Some(text) = text(data) else {
            return;
        };
        let _ = crate::disclosure::SecurityTxt::parse(text).expired(jiff::Timestamp::now());
        let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
        let _ = web::robots_allows(rest, first);
        let _ = web::resolve(first, rest);
        let mut headers = HeaderMap::new();
        for line in rest.lines() {
            if let Some((name, value)) = line.split_once(':')
                && let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(name.trim().as_bytes()),
                    HeaderValue::from_str(value.trim()),
                )
            {
                headers.append(name, value);
            }
        }
        let _ = web::header_checks(first, &headers);
        let _ = web::cors_checks(&headers);
    }

    /// Text that is redacted, escaped, scored, or sent: finding fields, report
    /// drafts, CVSS vectors, and targets.
    pub fn text_handling(data: &[u8]) {
        let Some(text) = text(data) else {
            return;
        };
        let _ = crate::redact::redact(text);
        let _ = crate::report::markdown_inline(text);
        let _ = crate::terminal_text(text);
        let _ = crate::disclosure::reviewed_report(text);
        let _ = crate::intel::cvss(text);
        let _ = crate::authz::target_host(text);
    }

    /// Authorization files with their scope check, configuration files, and
    /// imported finding JSON.
    pub fn imports(data: &[u8]) {
        let Some(text) = text(data) else {
            return;
        };
        if let Ok(authorization) = toml::from_str::<crate::authz::AuthorizationFile>(text) {
            let today = jiff::civil::date(2026, 12, 12);
            for target in authorization
                .scope
                .include
                .iter()
                .chain(&authorization.scope.exclude)
            {
                let _ = crate::authz::authorize_target(&authorization, target, today);
            }
        }
        let _ = toml::from_str::<crate::config::AppConfig>(text);
        if let Ok(findings) = serde_json::from_str::<Vec<crate::store::NewFinding>>(text) {
            for finding in findings.into_iter().take(64) {
                let _ = crate::store::prepare_finding(finding, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_characters_before_terminal_output() {
        assert_eq!(terminal_text("first\n\u{1b}[31m"), "first\\n\\u{1b}[31m");
    }
}
