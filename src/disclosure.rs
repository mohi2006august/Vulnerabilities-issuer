//! Disclosure routing and submission, following docs/DISCLOSURE_POLICY.md.
//!
//! Discovery reads only files published for reporters (SECURITY.md, security.txt)
//! and GitHub metadata. Submission sends one reviewed report for one approved
//! finding per command; callers gate it behind an explicit `--confirm`.

use std::{borrow::Cow, collections::BTreeSet};

use clap::ValueEnum;
use jiff::Timestamp;
use regex::Regex;
use serde_json::{Value, json};
use ureq::Agent;

use crate::{
    error::{Error, invalid},
    http, intel,
    store::Finding,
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
    /// A confidential GitLab issue, visible only to project members.
    GitlabConfidential,
    /// A public GitLab issue (non-security bugs only).
    GitlabIssue,
    /// A public Codeberg or other Forgejo issue (non-security bugs only; Forgejo
    /// has no confidential issues).
    CodebergIssue,
    /// A Bugzilla bug; security findings need BUGRAISER_BUGZILLA_SECURITY_GROUP.
    Bugzilla,
    /// A Jira issue; security findings need BUGRAISER_JIRA_SECURITY_LEVEL.
    Jira,
    /// An unsent .eml draft for the user to send from their own mail client.
    Email,
}

impl Channel {
    pub(crate) fn is_public(self) -> bool {
        matches!(
            self,
            Self::GithubIssue | Self::GitlabIssue | Self::CodebergIssue
        )
    }

    /// The variable naming the instance-specific restriction (Bugzilla security
    /// group, Jira security level) that keeps a security report private.
    fn restriction_variable(self) -> Option<&'static str> {
        match self {
            Self::Bugzilla => Some("BUGRAISER_BUGZILLA_SECURITY_GROUP"),
            Self::Jira => Some("BUGRAISER_JIRA_SECURITY_LEVEL"),
            _ => None,
        }
    }

    fn restriction(self) -> Option<String> {
        std::env::var(self.restriction_variable()?)
            .ok()
            .filter(|value| !value.trim().is_empty())
    }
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
    pub(crate) fn expired(&self, now: Timestamp) -> bool {
        self.expires
            .as_deref()
            .and_then(|value| without_extra_fraction(value).parse::<Timestamp>().ok())
            .is_none_or(|expires| expires < now)
    }
}

/// RFC 3339 allows any number of fractional-second digits; jiff parses at most
/// nine (nanoseconds), so digits beyond that are dropped before parsing.
fn without_extra_fraction(value: &str) -> Cow<'_, str> {
    let Some(dot) = value.find('.') else {
        return Cow::Borrowed(value);
    };
    let digits = value[dot + 1..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digits <= 9 {
        return Cow::Borrowed(value);
    }
    Cow::Owned(format!(
        "{}{}",
        &value[..dot + 10],
        &value[dot + 1 + digits..]
    ))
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
    gitlab_project: Option<&str>,
    site: Option<&str>,
) -> Result<(Vec<Route>, Vec<String>), Error> {
    let agent = http::agent();
    let mut routes = Vec::new();
    let mut notes = Vec::new();
    if ["osv", "trivy"].contains(&finding.scanner.as_str()) && !finding.references.is_empty() {
        notes.push(format!(
            "This matches published advisories ({}). Their maintainers already know: upgrade to a fixed version, or tell the project that depends on the package. Do not file a new report with the package maintainers.",
            finding.references.join(", ")
        ));
    }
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
        } else {
            notes.push(format!("No SECURITY.md found for {owner}/{name}."));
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
    if let Some(project) = gitlab_project {
        let base = forge_url("BUGRAISER_GITLAB_URL", "https://gitlab.com")?;
        if finding.kind == "bug" {
            routes.push(Route {
                channel: "gitlab-issue",
                destination: project.to_owned(),
                source: "non-security bugs go to the public issue tracker".to_owned(),
            });
        }
        let url = format!("{base}/{project}/-/raw/HEAD/SECURITY.md");
        let mut response = agent.get(&url).call()?;
        if response.status() == 200 {
            let (emails, platforms) =
                contacts_in(&http::read_body(&mut response, MAX_SECURITY_MD_BYTES)?);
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
        } else {
            notes.push(format!("No SECURITY.md found for {project}."));
        }
        routes.push(Route {
            channel: "gitlab-confidential",
            destination: project.to_owned(),
            source: "GitLab confidential issues are visible only to project members".to_owned(),
        });
    }
    if let Some(site) = site {
        let host = crate::authz::target_host(site)
            .ok_or_else(|| invalid("--site must be a host or URL"))?;
        match security_txt(&agent, &format!("https://{host}"))? {
            Some((url, parsed)) if parsed.expired(Timestamp::now()) => notes.push(format!(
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
    check_channel_with(finding, channel, channel.restriction().is_some())
}

/// `restricted`: the channel's private security group or level is configured.
fn check_channel_with(finding: &Finding, channel: Channel, restricted: bool) -> Result<(), Error> {
    if let Some(variable) = channel.restriction_variable()
        && finding.kind != "bug"
        && !restricted
    {
        return Err(invalid(format!(
            "set {variable} so this security report is not publicly visible"
        )));
    }
    if finding.status != "approved" {
        return Err(invalid("only approved findings can be raised"));
    }
    if channel.is_public() && finding.kind != "bug" {
        return Err(invalid(
            "security findings must not go to public issues; use github-private, gitlab-confidential, or email",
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

fn forge_url(variable: &str, default: &str) -> Result<String, Error> {
    let url = std::env::var(variable).unwrap_or_else(|_| default.to_owned());
    let url = url.trim_end_matches('/');
    if !url.starts_with("https://") || url.contains(['?', '#', ' ']) {
        return Err(invalid(format!("{variable} must be an https:// base URL")));
    }
    Ok(url.to_owned())
}

fn forge_token(variable: &str) -> Result<String, Error> {
    std::env::var(variable)
        .ok()
        .filter(|token| !token.is_empty())
        .ok_or_else(|| invalid(format!("set {variable} to a token that can create issues")))
}

fn created(status: u16, response: &Value, url_key: &str) -> Result<String, Error> {
    if status == 201 {
        return Ok(response
            .get(url_key)
            .and_then(Value::as_str)
            .unwrap_or("created")
            .to_owned());
    }
    let message = response
        .get("message")
        .or_else(|| response.get("error"))
        .map(Value::to_string)
        .unwrap_or_else(|| "no message".to_owned());
    Err(invalid(format!(
        "the server returned HTTP {status}: {message}"
    )))
}

/// Validates a GitLab project path such as `group/subgroup/project`.
pub(crate) fn gitlab_project(path: &str) -> Result<&str, Error> {
    let segments = path.split('/').collect::<Vec<_>>();
    let valid = (2..=20).contains(&segments.len())
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && *segment != "."
                && *segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        });
    if valid {
        Ok(path)
    } else {
        Err(invalid(
            "GitLab projects are written as GROUP/PROJECT (subgroups allowed)",
        ))
    }
}

/// Opens a GitLab issue (confidential for security findings) and returns its URL.
pub(crate) fn submit_gitlab(
    project: &str,
    finding: &Finding,
    report: &str,
    confidential: bool,
) -> Result<String, Error> {
    let base = forge_url("BUGRAISER_GITLAB_URL", "https://gitlab.com")?;
    let token = forge_token("BUGRAISER_GITLAB_TOKEN")?;
    let mut response = http::agent()
        .post(format!(
            "{base}/api/v4/projects/{}/issues",
            gitlab_project(project)?.replace('/', "%2F")
        ))
        .header("private-token", &token)
        .header("content-type", "application/json")
        .send(serde_json::to_vec(&json!({
            "title": summary(finding),
            "description": report,
            "confidential": confidential
        }))?)?;
    let status = response.status().as_u16();
    let body = serde_json::from_str(&http::read_body(&mut response, MAX_GITHUB_BYTES)?)
        .unwrap_or(Value::Null);
    created(status, &body, "web_url")
}

/// Opens a public issue on Codeberg or another Forgejo instance and returns its URL.
pub(crate) fn submit_forgejo(
    repository: (&str, &str),
    finding: &Finding,
    report: &str,
) -> Result<String, Error> {
    let (owner, name) = repository;
    let base = forge_url("BUGRAISER_FORGEJO_URL", "https://codeberg.org")?;
    let token = forge_token("BUGRAISER_FORGEJO_TOKEN")?;
    let mut response = http::agent()
        .post(format!("{base}/api/v1/repos/{owner}/{name}/issues"))
        .header("authorization", format!("token {token}"))
        .header("content-type", "application/json")
        .send(serde_json::to_vec(
            &json!({ "title": summary(finding), "body": report }),
        )?)?;
    let status = response.status().as_u16();
    let body = serde_json::from_str(&http::read_body(&mut response, MAX_GITHUB_BYTES)?)
        .unwrap_or(Value::Null);
    created(status, &body, "html_url")
}

/// Validates a Bugzilla destination written as `PRODUCT/COMPONENT`.
pub(crate) fn bugzilla_destination(destination: &str) -> Result<(&str, &str), Error> {
    destination
        .split_once('/')
        .filter(|(product, component)| {
            [product, component].iter().all(|part| {
                !part.trim().is_empty() && part.len() <= 128 && !part.chars().any(char::is_control)
            })
        })
        .ok_or_else(|| invalid("Bugzilla destinations are written as PRODUCT/COMPONENT"))
}

/// Validates a Jira project key such as `SEC`.
pub(crate) fn jira_project(key: &str) -> Result<&str, Error> {
    let valid = key.len() <= 32
        && key.starts_with(|first: char| first.is_ascii_uppercase())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        Ok(key)
    } else {
        Err(invalid("Jira destinations are project keys such as SEC"))
    }
}

/// Files a bug through the Bugzilla 5 REST API and returns its URL. Security
/// findings are placed in the configured security group.
pub(crate) fn submit_bugzilla(
    destination: &str,
    finding: &Finding,
    report: &str,
) -> Result<String, Error> {
    let (product, component) = bugzilla_destination(destination)?;
    let base = forge_url("BUGRAISER_BUGZILLA_URL", "")?;
    let key = forge_token("BUGRAISER_BUGZILLA_API_KEY")?;
    let version =
        std::env::var("BUGRAISER_BUGZILLA_VERSION").unwrap_or_else(|_| "unspecified".to_owned());
    let mut body = json!({
        "product": product,
        "component": component,
        "version": version,
        "summary": summary(finding),
        "description": report,
        "op_sys": "All",
        "platform": "All"
    });
    if finding.kind != "bug" {
        let group = Channel::Bugzilla
            .restriction()
            .ok_or_else(|| invalid("set BUGRAISER_BUGZILLA_SECURITY_GROUP"))?;
        body["groups"] = json!([group]);
    }
    let mut response = http::agent()
        .post(format!("{base}/rest/bug"))
        .header("x-bugzilla-api-key", &key)
        .header("content-type", "application/json")
        .send(serde_json::to_vec(&body)?)?;
    let status = response.status().as_u16();
    let body = serde_json::from_str(&http::read_body(&mut response, MAX_GITHUB_BYTES)?)
        .unwrap_or(Value::Null);
    // Bugzilla answers a created bug with 200 and its numeric ID.
    match body
        .get("id")
        .and_then(Value::as_u64)
        .filter(|_| status == 200)
    {
        Some(id) => Ok(format!("{base}/show_bug.cgi?id={id}")),
        None => created(status, &body, "id"),
    }
}

/// Opens a Jira issue through REST API v2 and returns its URL. With
/// BUGRAISER_JIRA_EMAIL set the token is a Jira Cloud API token (basic auth);
/// otherwise it is a Data Center personal access token (bearer). Security findings
/// get the configured security level.
pub(crate) fn submit_jira(project: &str, finding: &Finding, report: &str) -> Result<String, Error> {
    let project = jira_project(project)?;
    let base = forge_url("BUGRAISER_JIRA_URL", "")?;
    let token = forge_token("BUGRAISER_JIRA_TOKEN")?;
    let authorization = match std::env::var("BUGRAISER_JIRA_EMAIL") {
        Ok(email) if !email.is_empty() => {
            format!("Basic {}", base64(format!("{email}:{token}").as_bytes()))
        }
        _ => format!("Bearer {token}"),
    };
    let issue_type =
        std::env::var("BUGRAISER_JIRA_ISSUE_TYPE").unwrap_or_else(|_| "Bug".to_owned());
    let mut fields = json!({
        "project": { "key": project },
        "summary": summary(finding),
        "description": report,
        "issuetype": { "name": issue_type }
    });
    if finding.kind != "bug" {
        let level = Channel::Jira
            .restriction()
            .ok_or_else(|| invalid("set BUGRAISER_JIRA_SECURITY_LEVEL"))?;
        fields["security"] = json!({ "name": level });
    }
    let mut response = http::agent()
        .post(format!("{base}/rest/api/2/issue"))
        .header("authorization", &authorization)
        .header("content-type", "application/json")
        .send(serde_json::to_vec(&json!({ "fields": fields }))?)?;
    let status = response.status().as_u16();
    let body = serde_json::from_str(&http::read_body(&mut response, MAX_GITHUB_BYTES)?)
        .unwrap_or(Value::Null);
    let key = created(status, &body, "key")?;
    Ok(format!("{base}/browse/{key}"))
}

/// Standard base64 with padding, for HTTP basic authentication.
fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    input
        .chunks(3)
        .flat_map(|chunk| {
            let bytes = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let group = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
            (0..4).map(move |index| {
                if index <= chunk.len() {
                    char::from(ALPHABET[(group >> (18 - 6 * index) & 63) as usize])
                } else {
                    '='
                }
            })
        })
        .collect()
}

/// A public advisory may be drafted once the issue is fixed or disclosed, or once
/// the disclosure deadline has passed without a fix.
pub(crate) fn advisory_allowed(
    status: &str,
    submitted_at: Option<i64>,
    now: i64,
) -> Result<(), Error> {
    let deadline_passed = submitted_at.is_some_and(|at| deadlines(at, status).1 <= now);
    match status {
        "fixed" | "disclosed" => Ok(()),
        "submitted" | "acknowledged" if deadline_passed => Ok(()),
        _ => Err(invalid(
            "public advisories wait until the finding is fixed, disclosed, or past its 90-day disclosure deadline",
        )),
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
        let now: Timestamp = "2026-12-11T00:00:00Z".parse().unwrap();
        assert!(!parsed.expired(now));
        assert!(
            SecurityTxt::parse("Contact: mailto:a@b.c\nExpires: 2020-01-01T00:00:00Z").expired(now)
        );
        assert!(SecurityTxt::parse("Contact: mailto:a@b.c").expired(now));
        // RFC 3339 allows more fractional digits than jiff parses.
        let precise = |expires: &str| {
            SecurityTxt::parse(&format!("Contact: mailto:a@b.c\nExpires: {expires}")).expired(now)
        };
        assert!(!precise("2030-01-01T00:00:00.1234567890Z"));
        assert!(precise("2020-01-01T00:00:00.1234567890123+05:00"));
        assert!(precise("2030-01-01T00:00:00.Z"));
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
    fn public_channels_and_advisories_are_gated() {
        let bug = finding("approved", "bug");
        let vulnerability = finding("approved", "vulnerability");
        for channel in [Channel::GitlabIssue, Channel::CodebergIssue] {
            assert!(check_channel(&vulnerability, channel).is_err());
            assert!(check_channel(&bug, channel).is_ok());
        }
        assert!(check_channel(&vulnerability, Channel::GitlabConfidential).is_ok());
        let day = 86_400;
        assert!(advisory_allowed("fixed", None, 0).is_ok());
        assert!(advisory_allowed("submitted", Some(0), 89 * day).is_err());
        assert!(advisory_allowed("acknowledged", Some(0), 90 * day).is_ok());
        assert!(advisory_allowed("approved", Some(0), 400 * day).is_err());
        assert!(gitlab_project("group/sub/project").is_ok());
        assert!(gitlab_project("project").is_err());
        assert!(gitlab_project("group/../x").is_err());
        assert!(created(422, &json!({"message": "bad"}), "web_url").is_err());
        assert_eq!(
            created(201, &json!({"web_url": "u"}), "web_url").unwrap(),
            "u"
        );
    }

    #[test]
    fn bugzilla_and_jira_keep_security_reports_restricted() {
        let vulnerability = finding("approved", "vulnerability");
        let bug = finding("approved", "bug");
        for channel in [Channel::Bugzilla, Channel::Jira] {
            assert!(check_channel_with(&vulnerability, channel, false).is_err());
            assert!(check_channel_with(&vulnerability, channel, true).is_ok());
            assert!(check_channel_with(&bug, channel, false).is_ok());
        }
        assert_eq!(
            bugzilla_destination("Firefox/Security").unwrap(),
            ("Firefox", "Security")
        );
        assert!(bugzilla_destination("Firefox").is_err());
        assert!(bugzilla_destination("Fire\nfox/x").is_err());
        assert_eq!(jira_project("SEC_2").unwrap(), "SEC_2");
        for bad in ["sec", "2SEC", "SEC-1", ""] {
            assert!(jira_project(bad).is_err());
        }
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b"a@b.c:tok"), "YUBiLmM6dG9r");
    }

    #[test]
    fn deadlines_follow_the_disclosure_policy() {
        let day = 86_400;
        assert_eq!(deadlines(0, "submitted"), (Some(7 * day), 90 * day));
        assert_eq!(deadlines(0, "acknowledged"), (None, 90 * day));
    }
}
