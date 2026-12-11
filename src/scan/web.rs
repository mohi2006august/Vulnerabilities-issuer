//! Passive checks of an authorized website: security headers, cookie flags, CORS,
//! the HTTP-to-HTTPS redirect, security.txt, and two exposed-file probes.
//!
//! Every request (including each redirect hop) is checked against the
//! authorization file, requests are sequential with a one-second gap, robots.txt is
//! honoured for the probes, and only ordinary GET requests are sent.

use std::{
    thread,
    time::{Duration, Instant},
};

use chrono::{NaiveDate, Utc};
use regex::Regex;
use ureq::{
    Agent, Body,
    http::{HeaderMap, Response, Uri},
};

use crate::{
    AuthorizationFile, NewFinding, authorize_target,
    disclosure::SecurityTxt,
    error::{Error, invalid},
    http, intel,
};

const REQUEST_GAP: Duration = Duration::from_secs(1);
const MAX_REDIRECTS: usize = 5;
const MAX_PROBE_BYTES: u64 = 64 * 1024;
/// RFC 9309 asks crawlers to accept at least 500 KiB of robots.txt.
const MAX_ROBOTS_BYTES: u64 = 512 * 1024;
const MAX_SECURITY_TXT_BYTES: u64 = 32 * 1024;
const HSTS_MIN_SECONDS: u64 = 15_768_000;
const CORS_PROBE_ORIGIN: &str = "https://bugraiser-cors-check.invalid";
const VERSION_HEADERS: [&str; 4] = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
];

/// One failed check, before it becomes a finding.
#[derive(Debug, PartialEq)]
pub(crate) struct Check {
    id: String,
    title: String,
    severity: &'static str,
    kind: &'static str,
    details: String,
}

impl Check {
    fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        severity: &'static str,
        details: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            severity,
            kind: "hardening",
            details: details.into(),
        }
    }

    fn vulnerability(mut self) -> Self {
        self.kind = "vulnerability";
        self
    }
}

struct Client<'a> {
    agent: Agent,
    authorization: &'a AuthorizationFile,
    today: NaiveDate,
    last_request: Option<Instant>,
}

impl Client<'_> {
    /// GETs `url`, following up to five redirects that stay in the authorized scope.
    /// Returns the final URL and response.
    fn get(&mut self, url: &str, origin: Option<&str>) -> Result<(String, Response<Body>), Error> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            authorize_target(self.authorization, &url, self.today)
                .map_err(|reason| invalid(format!("{url}: {reason}")))?;
            if let Some(gap) = self
                .last_request
                .and_then(|last| REQUEST_GAP.checked_sub(last.elapsed()))
            {
                thread::sleep(gap);
            }
            self.last_request = Some(Instant::now());
            let mut request = self.agent.get(&url);
            if let Some(origin) = origin {
                request = request.header("origin", origin);
            }
            let response = request.call()?;
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok());
            match location {
                Some(location) if response.status().is_redirection() => {
                    url = resolve(&url, location)?
                }
                _ => return Ok((url, response)),
            }
        }
        Err(invalid("stopped after five redirects"))
    }
}

/// Resolves a redirect `Location` against the URL that returned it.
fn resolve(base: &str, location: &str) -> Result<String, Error> {
    let uri: Uri = base.parse().map_err(|_| invalid("invalid URL"))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let authority = uri.authority().map_or("", |authority| authority.as_str());
    let resolved = if location.starts_with("https://") || location.starts_with("http://") {
        location.to_owned()
    } else if location.contains("://") {
        return Err(invalid("redirect to a non-HTTP URL"));
    } else if let Some(rest) = location.strip_prefix("//") {
        format!("{scheme}://{rest}")
    } else if location.starts_with('/') {
        format!("{scheme}://{authority}{location}")
    } else {
        let path = uri.path();
        let directory = &path[..path.rfind('/').map_or(0, |index| index + 1)];
        format!("{scheme}://{authority}{directory}{location}")
    };
    Ok(resolved)
}

/// Scans an authorized site. Fails before any request if the authorization does
/// not cover the URL today.
pub(crate) fn scan(
    authorization: &AuthorizationFile,
    url: &str,
    today: NaiveDate,
) -> Result<Vec<NewFinding>, Error> {
    let uri: Uri = url
        .parse()
        .map_err(|_| invalid("the site must be an absolute http:// or https:// URL"))?;
    let (Some("http" | "https"), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return Err(invalid(
            "the site must be an absolute http:// or https:// URL",
        ));
    };
    let authority = authority.as_str().to_owned();
    authorize_target(authorization, url, today).map_err(invalid)?;
    let mut client = Client {
        agent: http::agent(),
        authorization,
        today,
        last_request: None,
    };
    let mut checks = Vec::new();

    let (final_url, response) = client.get(url, None)?;
    checks.extend(header_checks(&final_url, response.headers()));
    drop(response);
    let origin = final_url
        .parse::<Uri>()
        .ok()
        .and_then(|uri| Some(format!("{}://{}", uri.scheme_str()?, uri.authority()?)))
        .unwrap_or_else(|| format!("https://{authority}"));

    // A closed port 80 or an out-of-scope redirect is not a finding.
    if let Ok((landed, _)) = client.get(&format!("http://{authority}/"), None)
        && !landed.starts_with("https://")
    {
        checks.push(Check::new(
            "https-redirect",
            "HTTP requests are not redirected to HTTPS",
            "medium",
            format!("http://{authority}/ was served without redirecting to HTTPS."),
        ));
    }

    let (_, response) = client.get(&final_url, Some(CORS_PROBE_ORIGIN))?;
    checks.extend(cors_checks(response.headers()));
    drop(response);

    let (_, mut response) = client.get(&format!("{origin}/.well-known/security.txt"), None)?;
    let security_txt = (response.status() == 200)
        .then(|| http::read_body(&mut response, MAX_SECURITY_TXT_BYTES))
        .transpose()?
        .map(|body| SecurityTxt::parse(&body))
        .filter(|parsed| !parsed.contacts.is_empty());
    match security_txt {
        None => checks.push(Check::new(
            "security-txt",
            "No security.txt published",
            "info",
            "Researchers have no documented private reporting channel. Publish /.well-known/security.txt (RFC 9116).",
        )),
        Some(parsed) if parsed.expired(Utc::now()) => checks.push(Check::new(
            "security-txt-expired",
            "security.txt is expired or has no valid Expires field",
            "low",
            "RFC 9116 says expired files should not be used. Update the Expires field.",
        )),
        Some(_) => {}
    }

    // RFC 9309: a 4xx means no restrictions; an unreachable robots.txt or a 5xx
    // means "disallow everything", so the probes are skipped.
    let robots = match client.get(&format!("{origin}/robots.txt"), None) {
        Ok((_, mut response)) => match response.status().as_u16() {
            200..=299 => http::read_body(&mut response, MAX_ROBOTS_BYTES).ok(),
            400..=499 => Some(String::new()),
            _ => None,
        },
        Err(_) => None,
    };
    for (path, matches, title, description) in [
        (
            "/.git/HEAD",
            git_head as fn(&str) -> bool,
            "Git repository metadata is publicly readable",
            "The response matched a Git HEAD file, so source history may be downloadable.",
        ),
        (
            "/.env",
            env_file,
            "Environment file is publicly readable",
            "The response matched an environment-variable file, which commonly holds credentials.",
        ),
    ] {
        if !robots
            .as_deref()
            .is_some_and(|robots| robots_allows(robots, path))
        {
            continue;
        }
        let (_, mut response) = client.get(&format!("{origin}{path}"), None)?;
        if response.status() == 200 && matches(&http::read_body(&mut response, MAX_PROBE_BYTES)?) {
            checks.push(
                Check::new(
                    format!("exposed:{path}"),
                    title,
                    "high",
                    format!("{description} Its contents were not stored. URL: {origin}{path}"),
                )
                .vulnerability(),
            );
        }
    }

    let reference = format!(
        "Passive scan authorized by {} ({}) for {}; evidence: {}.",
        authorization.authorized_by,
        authorization.contact,
        authorization.target,
        authorization.evidence
    );
    Ok(checks
        .into_iter()
        .map(|check| NewFinding {
            title: check.title,
            target: origin.clone(),
            scanner: "bugraiser-web".to_owned(),
            component: Some(check.id.clone()),
            severity: Some(check.severity.to_owned()),
            kind: Some(check.kind.to_owned()),
            details: Some(format!("{}\n\n{reference}", check.details)),
            references: Vec::new(),
            cvss_vector: None,
            confidence: Some(0.95),
            fingerprint: Some(intel::fingerprint(&["web", &origin, &check.id])),
        })
        .collect())
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok().map(str::trim)
}

/// Header and cookie checks for one response, following the MDN HTTP Observatory
/// and OWASP Secure Headers recommendations.
pub(crate) fn header_checks(url: &str, headers: &HeaderMap) -> Vec<Check> {
    let https = url.starts_with("https://");
    let html = header(headers, "content-type")
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/html"));
    let csp = header(headers, "content-security-policy");
    let mut checks = Vec::new();
    if https {
        let max_age = header(headers, "strict-transport-security").map(|value| {
            value
                .split(';')
                .filter_map(|directive| directive.trim().split_once('='))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("max-age"))
                .and_then(|(_, age)| age.trim().trim_matches('"').parse::<u64>().ok())
                .unwrap_or(0)
        });
        match max_age {
            None => checks.push(Check::new(
                "header:strict-transport-security",
                "Strict-Transport-Security header is missing",
                "medium",
                "Browsers can be downgraded to HTTP on later visits. Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            )),
            Some(age) if age < HSTS_MIN_SECONDS => checks.push(Check::new(
                "header:strict-transport-security",
                "Strict-Transport-Security max-age is shorter than six months",
                "low",
                format!("max-age is {age} seconds; use at least 15768000 (six months), ideally 31536000."),
            )),
            Some(_) => {}
        }
    }
    if html {
        if csp.is_none() {
            checks.push(Check::new(
                "header:content-security-policy",
                "Content-Security-Policy header is missing",
                "medium",
                "Without a CSP, any injected script runs with the page's privileges.",
            ));
        }
        let framing_blocked = header(headers, "x-frame-options").is_some_and(|value| {
            value.eq_ignore_ascii_case("deny") || value.eq_ignore_ascii_case("sameorigin")
        }) || csp
            .is_some_and(|policy| policy.to_ascii_lowercase().contains("frame-ancestors"));
        if !framing_blocked {
            checks.push(Check::new(
                "header:frame-options",
                "Page can be framed by other sites (clickjacking)",
                "medium",
                "Send `Content-Security-Policy: frame-ancestors 'self'` or `X-Frame-Options: DENY`.",
            ));
        }
    }
    if !header(headers, "x-content-type-options")
        .is_some_and(|value| value.eq_ignore_ascii_case("nosniff"))
    {
        checks.push(Check::new(
            "header:x-content-type-options",
            "X-Content-Type-Options: nosniff is missing",
            "low",
            "Browsers may MIME-sniff responses into executable types.",
        ));
    }
    for name in VERSION_HEADERS {
        if let Some(value) =
            header(headers, name).filter(|value| value.bytes().any(|byte| byte.is_ascii_digit()))
        {
            checks.push(Check::new(
                format!("header:{name}"),
                format!("Software version disclosed in the {name} header"),
                "low",
                format!("{name}: {value}. Version details help attackers pick known exploits."),
            ));
        }
    }
    for cookie in headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        let mut parts = cookie.split(';');
        let Some(name) = parts
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(name, _)| name.trim())
            .filter(|name| !name.is_empty() && name.len() <= 128)
        else {
            continue;
        };
        let attributes = parts
            .map(|part| {
                part.split('=')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
            })
            .collect::<Vec<_>>();
        let has = |attribute: &str| attributes.iter().any(|present| present == attribute);
        let missing = [
            ("Secure", https && !has("secure")),
            ("HttpOnly", !has("httponly")),
            ("SameSite", !has("samesite")),
        ]
        .into_iter()
        .filter_map(|(flag, missing)| missing.then_some(flag))
        .collect::<Vec<_>>();
        if !missing.is_empty() {
            checks.push(Check::new(
                format!("cookie:{name}"),
                format!("Cookie {name} is missing {}", missing.join(", ")),
                if missing.contains(&"Secure") { "medium" } else { "low" },
                "Session cookies should be Secure, HttpOnly, and SameSite. The cookie value was not stored.",
            ));
        }
    }
    checks
}

/// Detects CORS policies that trust arbitrary origins.
pub(crate) fn cors_checks(headers: &HeaderMap) -> Vec<Check> {
    if header(headers, "access-control-allow-origin") != Some(CORS_PROBE_ORIGIN) {
        return Vec::new();
    }
    let credentials = header(headers, "access-control-allow-credentials")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"));
    vec![if credentials {
        Check::new(
            "cors:reflected-origin-with-credentials",
            "CORS policy trusts any origin with credentials",
            "high",
            "The server echoed an untrusted Origin and allowed credentials, so any site can read authenticated responses.",
        )
        .vulnerability()
    } else {
        Check::new(
            "cors:reflected-origin",
            "CORS policy reflects any origin",
            "low",
            "The server echoed an untrusted Origin. Restrict Access-Control-Allow-Origin to an allowlist.",
        )
    }]
}

fn git_head(body: &str) -> bool {
    let body = body.trim();
    body.starts_with("ref: refs/")
        || (body.len() == 40 && body.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn env_file(body: &str) -> bool {
    !body.trim_start().starts_with('<')
        && body
            .lines()
            .filter(|line| {
                line.split_once('=').is_some_and(|(key, _)| {
                    !key.is_empty()
                        && key.bytes().all(|byte| {
                            byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
                        })
                })
            })
            .count()
            >= 2
}

/// User agents of one robots.txt group and its (allow, pattern) rules.
type RobotsGroup = (Vec<String>, Vec<(bool, String)>);

/// RFC 9309: rules come from the group naming BugRaiser, else the `*` group; the
/// longest matching rule wins and Allow wins ties.
pub(crate) fn robots_allows(robots: &str, path: &str) -> bool {
    let mut groups: Vec<RobotsGroup> = Vec::new();
    let mut reading_agents = false;
    for line in robots.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        match key.as_str() {
            "user-agent" => {
                if !reading_agents {
                    groups.push((Vec::new(), Vec::new()));
                }
                reading_agents = true;
                if let Some(group) = groups.last_mut() {
                    group.0.push(value.to_ascii_lowercase());
                }
            }
            "allow" | "disallow" => {
                reading_agents = false;
                if let Some(group) = groups.last_mut().filter(|_| !value.is_empty()) {
                    group.1.push((key == "allow", value.to_owned()));
                }
            }
            _ => {}
        }
    }
    let rules = groups
        .iter()
        .find(|(agents, _)| agents.iter().any(|agent| agent == "bugraiser"))
        .or_else(|| {
            groups
                .iter()
                .find(|(agents, _)| agents.iter().any(|agent| agent == "*"))
        })
        .map(|(_, rules)| rules);
    let Some(rules) = rules else {
        return true;
    };
    rules
        .iter()
        .filter(|(_, pattern)| robots_match(pattern, path))
        .max_by_key(|(allow, pattern)| (pattern.len(), *allow))
        .is_none_or(|(allow, _)| *allow)
}

fn robots_match(pattern: &str, path: &str) -> bool {
    let (pattern, anchored) = pattern
        .strip_suffix('$')
        .map_or((pattern, false), |pattern| (pattern, true));
    let expression = format!(
        "^{}{}",
        pattern
            .split('*')
            .map(regex::escape)
            .collect::<Vec<_>>()
            .join(".*"),
        if anchored { "$" } else { "" }
    );
    Regex::new(&expression).is_ok_and(|regex| regex.is_match(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::HeaderValue;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    fn ids(checks: &[Check]) -> Vec<&str> {
        checks.iter().map(|check| check.id.as_str()).collect()
    }

    #[test]
    fn flags_missing_and_weak_security_headers() {
        let bare = headers(&[
            ("content-type", "text/html; charset=utf-8"),
            ("server", "nginx/1.18.0"),
            ("set-cookie", "session=abc; Path=/"),
        ]);
        let checks = header_checks("https://example.com/", &bare);
        assert_eq!(
            ids(&checks),
            [
                "header:strict-transport-security",
                "header:content-security-policy",
                "header:frame-options",
                "header:x-content-type-options",
                "header:server",
                "cookie:session"
            ]
        );
        assert_eq!(
            checks[5].title,
            "Cookie session is missing Secure, HttpOnly, SameSite"
        );
        assert!(!checks[5].details.contains("abc"));

        let good = headers(&[
            ("content-type", "text/html"),
            (
                "strict-transport-security",
                "max-age=31536000; includeSubDomains",
            ),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
            ("x-content-type-options", "nosniff"),
            ("server", "nginx"),
            ("set-cookie", "id=1; Secure; HttpOnly; SameSite=Lax"),
        ]);
        assert!(header_checks("https://example.com/", &good).is_empty());

        let short = headers(&[
            ("strict-transport-security", "max-age=300"),
            ("x-content-type-options", "nosniff"),
        ]);
        assert_eq!(
            header_checks("https://example.com/", &short)[0].severity,
            "low"
        );
    }

    #[test]
    fn flags_reflected_cors_origins() {
        let reflected = headers(&[
            ("access-control-allow-origin", CORS_PROBE_ORIGIN),
            ("access-control-allow-credentials", "true"),
        ]);
        assert_eq!(cors_checks(&reflected)[0].kind, "vulnerability");
        assert!(cors_checks(&headers(&[("access-control-allow-origin", "*")])).is_empty());
    }

    #[test]
    fn exposed_file_signatures_avoid_soft_404_pages() {
        assert!(git_head("ref: refs/heads/main\n"));
        assert!(!git_head("<html>Not found</html>"));
        assert!(env_file("DB_HOST=db\nDB_PASSWORD=x\n"));
        assert!(!env_file("<!doctype html>\nA=1\nB=2"));
    }

    #[test]
    fn robots_rules_follow_rfc_9309_precedence() {
        let robots = "User-agent: *\nDisallow: /private\nAllow: /private/ok\n\nUser-agent: other\nDisallow: /\n";
        assert!(!robots_allows(robots, "/private/x"));
        assert!(robots_allows(robots, "/private/ok/1"));
        assert!(robots_allows(robots, "/.env"));
        assert!(!robots_allows(
            "User-agent: BugRaiser\nDisallow: /.git\nUser-agent: *\nAllow: /",
            "/.git/HEAD"
        ));
        assert!(!robots_allows("User-agent: *\nDisallow: /*.env$", "/.env"));
        assert!(robots_allows("", "/.env"));
    }

    #[test]
    fn redirects_resolve_relative_locations() {
        assert_eq!(
            resolve("http://a.example/x/y", "/z").unwrap(),
            "http://a.example/z"
        );
        assert_eq!(
            resolve("http://a.example/x/y", "z").unwrap(),
            "http://a.example/x/z"
        );
        assert_eq!(
            resolve("http://a.example/", "https://a.example/").unwrap(),
            "https://a.example/"
        );
        assert_eq!(
            resolve("https://a.example/", "//b.example/p").unwrap(),
            "https://b.example/p"
        );
        assert!(resolve("https://a.example/", "javascript://x").is_err());
    }
}
