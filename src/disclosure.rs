//! Disclosure routing and submission, following docs/DISCLOSURE_POLICY.md.
//!
//! Discovery reads only files published for reporters (SECURITY.md, security.txt)
//! and GitHub metadata. Submission sends one reviewed report for one approved
//! finding per command; callers gate it behind an explicit `--confirm`.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use regex::Regex;
use serde_json::{Value, json};
use ureq::Agent;

use crate::{
    Finding,
    error::{Error, invalid},
    http, intel,
};

const GITHUB_API: &str = "https://api.github.com";
const GITHUB_RAW: &str = "https://raw.githubusercontent.com";
/// Supported until 2028-03-10 and the default when no version header is sent.
const GITHUB_API_VERSION: &str = "2022-11-28";
const MAX_GITHUB_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SECURITY_MD_BYTES: u64 = 256 * 1024;
/// RFC 9116 lets parsers reject files over 32 KiB or 1,000 lines.
const MAX_SECURITY_TXT_BYTES: u64 = 32 * 1024;
const MAX_SECURITY_TXT_LINES: usize = 1_000;
const MAX_SUMMARY_CHARS: usize = 1_024;
const FOLLOW_UP_DAYS: i64 = 7;
const DISCLOSURE_DEADLINE_DAYS: i64 = 90;
const BOUNTY_PLATFORMS: [&str; 4] = [
    "hackerone.com/",
    "bugcrowd.com/",
    "intigriti.com/",
    "yeswehack.com/",
];

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
pub(crate) enum Channel {
    /// GitHub Private Vulnerability Reporting (security findings).
    GithubPrivate,
    /// A public GitHub issue (non-security bugs only).
    GithubIssue,
    /// An unsent .eml draft for the user to send from their own mail client.
    Email,
}

/// Fields of an RFC 9116 security.txt file that routing uses.
#[derive(Debug, Default)]
pub(crate) struct SecurityTxt {
    pub(crate) contacts: Vec<String>,
    pub(crate) expires: Option<String>,
    pub(crate) policies: Vec<String>,
    pub(crate) canonical: Vec<String>,
}

impl SecurityTxt {
    pub(crate) fn parse(text: &str) -> Self {
        let mut parsed = Self::default();
        for line in text.lines().take(MAX_SECURITY_TXT_LINES) {
            // Cleartext-signed files dash-escape lines and end with the signature.
            if line.starts_with("-----BEGIN PGP SIGNATURE") {
                break;
            }
            let line = line.strip_prefix("- ").unwrap_or(line).trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().to_owned();
            if value.is_empty() || value.len() > 2_048 {
                continue;
            }
            match name.trim().to_ascii_lowercase().as_str() {
                "contact" => parsed.contacts.push(value),
                "expires" if parsed.expires.is_none() => parsed.expires = Some(value),
                "policy" => parsed.policies.push(value),
                "canonical" => parsed.canonical.push(value),
                _ => {}
            }
        }
        parsed
    }

    /// Missing or unparseable Expires values count as expired: RFC 9116 makes the
    /// field mandatory, and stale contacts should not receive reports.
    pub(crate) fn expired(&self, now: DateTime<Utc>) -> bool {
        self.expires
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .is_none_or(|expires| expires < now)
    }
}

/// A reporting channel found during discovery, in policy order.
pub(crate) struct Route {
    pub(crate) channel: &'static str,
    pub(crate) destination: String,
    pub(crate) source: String,
}

fn github_token() -> Option<String> {
    ["BUGRAISER_GITHUB_TOKEN", "GITHUB_TOKEN"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|token| !token.is_empty()))
}

fn github_get(agent: &Agent, path: &str, query: &[(&str, &str)]) -> Result<(u16, Value), Error> {
    let mut request = agent
        .get(format!("{GITHUB_API}{path}"))
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", GITHUB_API_VERSION);
    for (name, value) in query {
        request = request.query(name, value);
    }
    if let Some(token) = github_token() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut response = request.call()?;
    let status = response.status().as_u16();
    let body = http::read_body(&mut response, MAX_GITHUB_BYTES)?;
    Ok((status, serde_json::from_str(&body).unwrap_or(Value::Null)))
}

fn github_post(agent: &Agent, path: &str, body: &Value) -> Result<(u16, Value), Error> {
    let token = github_token().ok_or_else(|| {
        invalid("set BUGRAISER_GITHUB_TOKEN (or GITHUB_TOKEN) to a fine-grained token to submit")
    })?;
    let mut response = agent
        .post(format!("{GITHUB_API}{path}"))
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", GITHUB_API_VERSION)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .send(serde_json::to_vec(body)?)?;
    let status = response.status().as_u16();
    let body = http::read_body(&mut response, MAX_GITHUB_BYTES)?;
    Ok((status, serde_json::from_str(&body).unwrap_or(Value::Null)))
}

fn github_error(status: u16, response: &Value) -> Error {
    let message = response
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("no message");
    invalid(format!("GitHub returned HTTP {status}: {message}"))
}

/// Fetches SECURITY.md where GitHub looks for it: `.github/`, the root, `docs/`,
/// then the owner's `.github` repository.
fn security_md(agent: &Agent, owner: &str, name: &str) -> Result<Option<(String, String)>, Error> {
    let candidates = [".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md"]
        .map(|path| format!("{GITHUB_RAW}/{owner}/{name}/HEAD/{path}"))
        .into_iter()
        .chain([format!("{GITHUB_RAW}/{owner}/.github/HEAD/SECURITY.md")]);
    for url in candidates {
        let mut response = agent.get(&url).call()?;
        if response.status() == 200 {
            return Ok(Some((
                url,
                http::read_body(&mut response, MAX_SECURITY_MD_BYTES)?,
            )));
        }
    }
    Ok(None)
}

/// Fetches and parses security.txt from the RFC 9116 location, then the legacy one.
pub(crate) fn security_txt(
    agent: &Agent,
    origin: &str,
) -> Result<Option<(String, SecurityTxt)>, Error> {
    for path in ["/.well-known/security.txt", "/security.txt"] {
        let url = format!("{origin}{path}");
        let mut response = agent.get(&url).call()?;
        if response.status() == 200 {
            let parsed =
                SecurityTxt::parse(&http::read_body(&mut response, MAX_SECURITY_TXT_BYTES)?);
            // Sites that answer every path with an HTML page have no real file.
            if !parsed.contacts.is_empty() {
                return Ok(Some((url, parsed)));
            }
        }
    }
    Ok(None)
}

/// Email addresses and bug-bounty links mentioned in a security policy.
fn contacts_in(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let email = Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
        .expect("email pattern is valid");
    let link = Regex::new(r#"https://[^\s)\]>"']+"#).expect("link pattern is valid");
    let emails = email
        .find_iter(text)
        .map(|found| found.as_str().trim_end_matches('.').to_owned())
        .collect();
    let platforms = link
        .find_iter(text)
        .map(|found| found.as_str().to_owned())
        .filter(|url| {
            BOUNTY_PLATFORMS
                .iter()
                .any(|platform| url.contains(platform))
        })
        .collect();
    (emails, platforms)
}

/// Discovers reporting channels in the order of the disclosure policy. Returns the
/// channels and notes about anything that should make the reviewer cautious.
pub(crate) fn discover(
    finding: &Finding,
    repository: Option<(&str, &str)>,
    site: Option<&str>,
) -> Result<(Vec<Route>, Vec<String>), Error> {
    let agent = http::agent();
    let mut routes = Vec::new();
    let mut notes = Vec::new();
    if let Some((owner, name)) = repository {
        if finding.kind == "bug" {
            routes.push(Route {
                channel: "github-issue",
                destination: format!("{owner}/{name}"),
                source: "non-security bugs go to the public issue tracker".to_owned(),
            });
        }
        if let Some((url, text)) = security_md(&agent, owner, name)? {
            let (emails, platforms) = contacts_in(&text);
            routes.extend(emails.into_iter().map(|email| Route {
                channel: "email",
                destination: email,
                source: url.clone(),
            }));
            routes.extend(platforms.into_iter().map(|link| Route {
                channel: "bug-bounty platform (submit manually)",
                destination: link,
                source: url.clone(),
            }));
            notes.push(format!("Read the full policy before reporting: {url}"));
        }
        let (status, response) = github_get(
            &agent,
            &format!("/repos/{owner}/{name}/private-vulnerability-reporting"),
            &[],
        )?;
        match (status, response.get("enabled").and_then(Value::as_bool)) {
            (200, Some(true)) => routes.push(Route {
                channel: "github-private",
                destination: format!("{owner}/{name}"),
                source: "GitHub private vulnerability reporting is enabled".to_owned(),
            }),
            (200, Some(false)) => {
                notes.push("GitHub private vulnerability reporting is disabled.".to_owned())
            }
            _ => notes.push(format!(
                "Could not check GitHub private vulnerability reporting (HTTP {status})."
            )),
        }
    }
    if let Some(site) = site {
        let host =
            crate::target_host(site).ok_or_else(|| invalid("--site must be a host or URL"))?;
        match security_txt(&agent, &format!("https://{host}"))? {
            Some((url, parsed)) if parsed.expired(Utc::now()) => notes.push(format!(
                "{url} is expired or has no valid Expires field; confirm its contacts before use."
            )),
            Some((url, parsed)) => {
                if !parsed.canonical.is_empty() && !parsed.canonical.contains(&url) {
                    notes.push(format!(
                        "{url} is not listed in its own Canonical field; treat it with caution."
                    ));
                }
                for contact in parsed.contacts {
                    let (channel, destination) = match contact.strip_prefix("mailto:") {
                        Some(email) => ("email", email.to_owned()),
                        None if contact.starts_with("https://") => {
                            ("web form (submit manually)", contact)
                        }
                        None => continue,
                    };
                    routes.push(Route {
                        channel,
                        destination,
                        source: url.clone(),
                    });
                }
                notes.extend(
                    parsed
                        .policies
                        .iter()
                        .map(|policy| format!("Policy: {policy}")),
                );
            }
            None => notes.push(format!("No security.txt found for {host}.")),
        }
    }
    if routes.is_empty() {
        if let Some((owner, name)) = repository {
            routes.push(Route {
                channel: "github-issue (contact request only)",
                destination: format!("{owner}/{name}"),
                source:
                    "fallback: ask for a private security contact and include no technical details"
                        .to_owned(),
            });
        } else {
            notes.push("No reporting channel found. Do not disclose publicly; look for a vendor contact manually.".to_owned());
        }
    }
    Ok((routes, notes))
}

/// Accepts a report the reviewer has completed: no template placeholders and no
/// unfilled bracketed sections. Removes the draft banner.
pub(crate) fn reviewed_report(text: &str) -> Result<String, Error> {
    if text.contains("{{") {
        return Err(invalid("the report still contains template placeholders"));
    }
    if let Some(line) = text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with('[') && line.ends_with(']'))
    {
        return Err(invalid(format!(
            "complete or remove this section before sending: {line}"
        )));
    }
    let report = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("> Draft only."))
        .collect::<Vec<_>>()
        .join("\n");
    let report = report.trim();
    if report.is_empty() {
        return Err(invalid("the report is empty"));
    }
    Ok(report.to_owned())
}

/// Checks a channel is appropriate for the finding before anything is sent.
pub(crate) fn check_channel(finding: &Finding, channel: Channel) -> Result<(), Error> {
    if finding.status != "approved" {
        return Err(invalid("only approved findings can be raised"));
    }
    if channel == Channel::GithubIssue && finding.kind != "bug" {
        return Err(invalid(
            "security findings must not go to public issues; use github-private or email",
        ));
    }
    Ok(())
}

fn summary(finding: &Finding) -> String {
    finding
        .title
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(MAX_SUMMARY_CHARS)
        .collect()
}

/// Files a GitHub private vulnerability report and returns its URL.
pub(crate) fn submit_github_private(
    repository: (&str, &str),
    finding: &Finding,
    report: &str,
) -> Result<String, Error> {
    let (owner, name) = repository;
    let mut body = json!({ "summary": summary(finding), "description": report });
    if let Some(severity) = finding
        .severity
        .as_deref()
        .filter(|severity| ["critical", "high", "medium", "low"].contains(severity))
    {
        body["severity"] = json!(severity);
    }
    let (status, response) = github_post(
        &http::agent(),
        &format!("/repos/{owner}/{name}/security-advisories/reports"),
        &body,
    )?;
    match status {
        201 => Ok(response
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("GitHub accepted the report")
            .to_owned()),
        404 => Err(invalid(
            "the repository does not exist or does not accept private vulnerability reports",
        )),
        _ => Err(github_error(status, &response)),
    }
}

/// Opens a public GitHub issue for a non-security bug and returns its URL.
pub(crate) fn submit_github_issue(
    repository: (&str, &str),
    finding: &Finding,
    report: &str,
) -> Result<String, Error> {
    let (owner, name) = repository;
    let (status, response) = github_post(
        &http::agent(),
        &format!("/repos/{owner}/{name}/issues"),
        &json!({ "title": summary(finding), "body": report }),
    )?;
    match status {
        201 => Ok(response
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("GitHub created the issue")
            .to_owned()),
        _ => Err(github_error(status, &response)),
    }
}

/// Builds an unsent RFC 5322 message the user opens and sends from their own client.
pub(crate) fn email_draft(to: &str, finding: &Finding, report: &str) -> Result<String, Error> {
    let valid = to.len() <= 254
        && to.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.')
        })
        && to
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@.!#$%&'*+/=?^_`{|}~-".contains(&byte));
    if !valid {
        return Err(invalid("--to must be a single email address"));
    }
    let body = report.replace("\r\n", "\n").replace('\n', "\r\n");
    Ok(format!(
        "To: {to}\r\nSubject: [Security] {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nX-Unsent: 1\r\n\r\n{body}\r\n",
        summary(finding)
    ))
}

/// Searches the repository's published advisories and issues for reports that
/// may already cover the finding. Results are suggestions for the reviewer.
pub(crate) fn existing_reports(
    repository: (&str, &str),
    finding: &Finding,
) -> Result<Vec<String>, Error> {
    let (owner, name) = repository;
    let agent = http::agent();
    let references = finding
        .references
        .iter()
        .map(|reference| reference.to_ascii_uppercase())
        .collect::<BTreeSet<_>>();
    let mut matches = BTreeSet::new();
    let (status, advisories) = github_get(
        &agent,
        &format!("/repos/{owner}/{name}/security-advisories"),
        &[("state", "published"), ("per_page", "100")],
    )?;
    if status == 200 {
        for advisory in advisories.as_array().into_iter().flatten() {
            let ids = ["ghsa_id", "cve_id"]
                .iter()
                .filter_map(|key| advisory.get(key)?.as_str())
                .map(str::to_ascii_uppercase)
                .collect::<Vec<_>>();
            let advisory_summary = advisory
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if ids.iter().any(|id| references.contains(id))
                || intel::normalize(advisory_summary) == intel::normalize(&finding.title)
            {
                matches.insert(format!(
                    "Published advisory: {advisory_summary} {}",
                    advisory
                        .get("html_url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                ));
            }
        }
    }
    let title_words = intel::normalize(&finding.title)
        .split(' ')
        .take(6)
        .collect::<Vec<_>>()
        .join(" ");
    let queries = references
        .iter()
        .take(3)
        .map(|reference| format!("repo:{owner}/{name} \"{reference}\""))
        .chain(
            (title_words.split(' ').count() >= 3)
                .then(|| format!("repo:{owner}/{name} in:title {title_words}")),
        );
    for query in queries {
        let (status, results) = github_get(
            &agent,
            "/search/issues",
            &[("q", &query), ("per_page", "10")],
        )?;
        if status != 200 {
            return Err(github_error(status, &results));
        }
        for item in results
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            matches.insert(format!(
                "Issue #{} [{}]: {} {}",
                item.get("number")
                    .and_then(Value::as_u64)
                    .unwrap_or_default(),
                item.get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
                item.get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                item.get("html_url")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ));
        }
    }
    Ok(matches.into_iter().collect())
}

/// Follow-up date (only while unacknowledged) and default public disclosure date.
pub(crate) fn deadlines(submitted_at: i64, status: &str) -> (Option<i64>, i64) {
    let day = 24 * 60 * 60;
    (
        (status == "submitted").then_some(submitted_at + FOLLOW_UP_DAYS * day),
        submitted_at + DISCLOSURE_DEADLINE_DAYS * day,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(status: &str, kind: &str) -> Finding {
        Finding {
            title: "SQL injection\nin login".to_owned(),
            status: status.to_owned(),
            kind: kind.to_owned(),
            severity: Some("high".to_owned()),
            ..Finding::default()
        }
    }

    #[test]
    fn parses_security_txt_fields_and_expiry() {
        let text = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n# comment\nContact: mailto:security@example.com\ncontact: https://example.com/report\nExpires: 2030-01-01T00:00:00Z\nPolicy: https://example.com/policy\nCanonical: https://example.com/.well-known/security.txt\n-----BEGIN PGP SIGNATURE-----\nContact: mailto:forged@example.com\n";
        let parsed = SecurityTxt::parse(text);
        assert_eq!(
            parsed.contacts,
            ["mailto:security@example.com", "https://example.com/report"]
        );
        assert_eq!(parsed.policies, ["https://example.com/policy"]);
        let now = DateTime::parse_from_rfc3339("2026-12-11T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(!parsed.expired(now));
        assert!(
            SecurityTxt::parse("Contact: mailto:a@b.c\nExpires: 2020-01-01T00:00:00Z").expired(now)
        );
        assert!(SecurityTxt::parse("Contact: mailto:a@b.c").expired(now));
    }

    #[test]
    fn finds_policy_contacts_and_bounty_platforms() {
        let (emails, platforms) = contacts_in(
            "Email security@example.org. Or use https://hackerone.com/example). Docs: https://example.org/x",
        );
        assert_eq!(
            emails.into_iter().collect::<Vec<_>>(),
            ["security@example.org"]
        );
        assert_eq!(
            platforms.into_iter().collect::<Vec<_>>(),
            ["https://hackerone.com/example"]
        );
    }

    #[test]
    fn reports_must_be_completed_before_sending() {
        let template = include_str!("../templates/private-security.md");
        assert!(reviewed_report(template).is_err());
        assert!(reviewed_report("Title\n\n[Describe the impact.]\n").is_err());
        assert_eq!(
            reviewed_report("> Draft only. BugRaiser has not sent this report.\n\nFull details [link](https://x).").unwrap(),
            "Full details [link](https://x)."
        );
    }

    #[test]
    fn channels_require_approval_and_keep_security_findings_private() {
        assert!(
            check_channel(
                &finding("needs-review", "vulnerability"),
                Channel::GithubPrivate
            )
            .is_err()
        );
        assert!(
            check_channel(&finding("approved", "vulnerability"), Channel::GithubIssue).is_err()
        );
        assert!(check_channel(&finding("approved", "hardening"), Channel::GithubIssue).is_err());
        assert!(check_channel(&finding("approved", "bug"), Channel::GithubIssue).is_ok());
        assert!(check_channel(&finding("approved", "vulnerability"), Channel::Email).is_ok());
    }

    #[test]
    fn email_drafts_reject_header_injection() {
        let finding = finding("approved", "vulnerability");
        let draft = email_draft("security@example.com", &finding, "line1\nline2").unwrap();
        assert!(draft.starts_with(
            "To: security@example.com\r\nSubject: [Security] SQL injection in login\r\n"
        ));
        assert!(draft.ends_with("line1\r\nline2\r\n"));
        assert!(email_draft("a@example.com\r\nBcc: x@y.z", &finding, "x").is_err());
        assert!(email_draft("a@example.com,b@example.com", &finding, "x").is_err());
    }

    #[test]
    fn deadlines_follow_the_disclosure_policy() {
        let day = 86_400;
        assert_eq!(deadlines(0, "submitted"), (Some(7 * day), 90 * day));
        assert_eq!(deadlines(0, "acknowledged"), (None, 90 * day));
    }
}
