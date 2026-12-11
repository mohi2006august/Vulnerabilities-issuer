//! Checks of an authorized website: the TLS certificate, security headers, cookie
//! flags, CORS, the HTTP-to-HTTPS redirect, security.txt, and two exposed-file
//! probes. With `--active` and `allow_active = true` in the authorization file, query
//! parameters are also probed for unescaped reflection.
//!
//! Every connection (including each redirect hop) is checked against the
//! authorization file, requests are sequential with a one-second gap, robots.txt is
//! honoured for the probes, and only ordinary GET requests are sent.

use std::{
    net::{TcpStream, ToSocketAddrs},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use jiff::{Timestamp, civil::Date, tz::Offset};
use regex::Regex;
use ureq::{
    Agent, Body,
    http::{HeaderMap, Response, Uri},
};

use crate::{
    authz::AuthorizationFile,
    authz::authorize_target,
    disclosure::SecurityTxt,
    error::{Error, invalid},
    http, intel,
    store::NewFinding,
};

const REQUEST_GAP: Duration = Duration::from_secs(1);
const MAX_REDIRECTS: usize = 5;
const MAX_PROBE_BYTES: u64 = 64 * 1024;
/// RFC 9309 asks crawlers to accept at least 500 KiB of robots.txt.
const MAX_ROBOTS_BYTES: u64 = 512 * 1024;
const MAX_SECURITY_TXT_BYTES: u64 = 32 * 1024;
const HSTS_MIN_SECONDS: u64 = 15_768_000;
const CORS_PROBE_ORIGIN: &str = "https://bugraiser-cors-check.invalid";
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
const CERTIFICATE_WARNING_DAYS: i64 = 30;
const MAX_ACTIVE_PARAMETERS: usize = 10;
const MAX_ACTIVE_BODY_BYTES: u64 = 1024 * 1024;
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
    today: Date,
    last_request: Option<Instant>,
}

impl Client<'_> {
    fn pace(&mut self) {
        if let Some(gap) = self
            .last_request
            .and_then(|last| REQUEST_GAP.checked_sub(last.elapsed()))
        {
            thread::sleep(gap);
        }
        self.last_request = Some(Instant::now());
    }

    /// Checks the TLS certificate of `authority` (host or host:port).
    fn tls(&mut self, authority: &str) -> Result<Vec<Check>, Error> {
        authorize_target(
            self.authorization,
            &format!("https://{authority}/"),
            self.today,
        )
        .map_err(|reason| invalid(format!("{authority}: {reason}")))?;
        crate::scan::check_stop()?;
        self.pace();
        let uri: Uri = format!("https://{authority}/")
            .parse()
            .map_err(|_| invalid("invalid host"))?;
        let host = uri.host().ok_or_else(|| invalid("invalid host"))?;
        tls_checks(host, uri.port_u16().unwrap_or(443), Timestamp::now())
    }

    /// GETs `url`, following up to five redirects that stay in the authorized scope.
    /// Returns the final URL and response.
    fn get(&mut self, url: &str, origin: Option<&str>) -> Result<(String, Response<Body>), Error> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            authorize_target(self.authorization, &url, self.today)
                .map_err(|reason| invalid(format!("{url}: {reason}")))?;
            self.pace();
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
pub(crate) fn resolve(base: &str, location: &str) -> Result<String, Error> {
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

/// Completes one TLS handshake and reports an untrusted or soon-to-expire
/// certificate and missing TLS 1.3. Legacy protocol versions cannot be tested:
/// rustls never offers TLS 1.0 or 1.1.
fn tls_checks(host: &str, port: u16, now: Timestamp) -> Result<Vec<Check>, Error> {
    let tls_error = |error: rustls::Error| invalid(format!("TLS setup failed: {error}"));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone()).map_err(tls_error)?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| invalid("invalid TLS server name"))?;
    let mut connection =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(tls_error)?;
    let address = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| invalid(format!("{host} did not resolve")))?;
    let mut socket = TcpStream::connect_timeout(&address, TLS_TIMEOUT)?;
    socket.set_read_timeout(Some(TLS_TIMEOUT))?;
    socket.set_write_timeout(Some(TLS_TIMEOUT))?;
    while connection.is_handshaking() {
        if let Err(error) = connection.complete_io(&mut socket) {
            // rustls reports certificate failures as InvalidData wrapping its error.
            return match error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                Some(rustls::Error::InvalidCertificate(reason)) => Ok(vec![Check::new(
                    "tls:certificate",
                    "TLS certificate is not trusted",
                    "high",
                    format!(
                        "Certificate validation failed ({reason:?}). Browsers show an error, and users who click through can be intercepted."
                    ),
                )]),
                Some(other) => Err(invalid(format!("TLS handshake failed: {other}"))),
                None => Err(error.into()),
            };
        }
    }
    let mut checks = Vec::new();
    if let Some(expires) = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .and_then(|leaf| not_after(leaf.as_ref()))
    {
        let days = expires.duration_since(now).as_secs() / 86_400;
        if days < CERTIFICATE_WARNING_DAYS {
            checks.push(Check::new(
                "tls:certificate-expiry",
                format!("TLS certificate expires in {days} days"),
                if days < 7 { "medium" } else { "low" },
                format!("The certificate is valid until {expires}. Renew it before then."),
            ));
        }
    }
    if connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2) {
        checks.push(Check::new(
            "tls:no-tls13",
            "TLS 1.3 is not supported",
            "info",
            "The server chose TLS 1.2 although TLS 1.3 was offered.",
        ));
    }
    Ok(checks)
}

/// Splits one DER element into its tag, contents, and the bytes after it.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// Reads `notAfter` from a DER X.509 certificate: Certificate → TBSCertificate →
/// [optional version], serial, signature algorithm, issuer, validity.
pub(crate) fn not_after(certificate: &[u8]) -> Option<Timestamp> {
    let (_, certificate, _) = der_element(certificate)?;
    let (_, tbs, _) = der_element(certificate)?;
    let (tag, _, after_version) = der_element(tbs)?;
    let mut rest = if tag == 0xa0 { after_version } else { tbs };
    for _ in 0..3 {
        rest = der_element(rest)?.2;
    }
    let (_, validity, _) = der_element(rest)?;
    let (_, _, after_not_before) = der_element(validity)?;
    let (tag, time, _) = der_element(after_not_before)?;
    let time = std::str::from_utf8(time).ok()?;
    let time = match tag {
        // UTCTime has a two-digit year: 50–99 are 19xx, 00–49 are 20xx.
        0x17 => format!("{}{time}", if time.get(..2)? >= "50" { "19" } else { "20" }),
        0x18 => time.to_owned(),
        _ => return None,
    };
    let time = jiff::civil::DateTime::strptime("%Y%m%d%H%M%SZ", &time).ok()?;
    Offset::UTC.to_timestamp(time).ok()
}

/// Opt-in active check: puts a harmless marker containing `<`, `"`, and `'` into each
/// query parameter of `url`, one at a time, and reports parameters whose value comes
/// back unescaped in HTML. Nothing executes; the marker is not a script.
fn reflection_checks(client: &mut Client, url: &str) -> Result<Vec<Check>, Error> {
    let Some((base, query)) = url.split_once('?') else {
        return Ok(Vec::new());
    };
    let pairs = query
        .split('#')
        .next()
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
        .take(MAX_ACTIVE_PARAMETERS)
        .collect::<Vec<_>>();
    let marker = format!("bgr{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let mut checks = Vec::new();
    for (index, pair) in pairs.iter().enumerate() {
        let name = pair.split('=').next().unwrap_or_default();
        let probe = pairs
            .iter()
            .enumerate()
            .map(|(other, pair)| {
                if other == index {
                    format!("{name}={marker}%3Cx%22%27%3E")
                } else {
                    (*pair).to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        let (_, mut response) = client.get(&format!("{base}?{probe}"), None)?;
        let html = header(response.headers(), "content-type")
            .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/html"));
        let body = http::read_body(&mut response, MAX_ACTIVE_BODY_BYTES)?;
        if html && body.contains(&format!("{marker}<x\"'>")) {
            let name = name.chars().take(64).collect::<String>();
            checks.push(
                Check::new(
                    format!("reflected-input:{name}"),
                    format!("Parameter {name} is reflected without HTML escaping (possible XSS)"),
                    "high",
                    "A harmless marker containing <, \", and ' came back unescaped in an HTML response. Confirm manually with a benign payload before reporting.",
                )
                .vulnerability(),
            );
        }
    }
    Ok(checks)
}

/// Scans an authorized site. Fails before any request if the authorization does
/// not cover the URL today, and before active probes unless the authorization
/// file sets `allow_active = true`.
pub(crate) fn scan(
    authorization: &AuthorizationFile,
    url: &str,
    today: Date,
    active: bool,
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
    if active && !authorization.allow_active {
        return Err(invalid(
            "active checks need `allow_active = true` in the authorization file",
        ));
    }
    let reference = format!(
        "{} scan authorized by {} ({}) for {}; evidence: {}.",
        if active { "Active" } else { "Passive" },
        authorization.authorized_by,
        authorization.contact,
        authorization.target,
        authorization.evidence
    );
    let mut client = Client {
        agent: http::agent(),
        authorization,
        today,
        last_request: None,
    };
    let mut checks = Vec::new();

    // Check the certificate first: an untrusted one makes every HTTPS fetch fail.
    if uri.scheme_str() == Some("https") {
        checks.extend(client.tls(&authority)?);
        if checks.iter().any(|check| check.id == "tls:certificate") {
            return Ok(to_findings(
                checks,
                &format!("https://{authority}"),
                &reference,
            ));
        }
    }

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
        Some(parsed) if parsed.expired(Timestamp::now()) => checks.push(Check::new(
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
    // The robots.txt fetch tolerates network errors, but must not swallow a stop.
    crate::scan::check_stop()?;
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

    if active {
        checks.extend(reflection_checks(&mut client, url)?);
    }
    Ok(to_findings(checks, &origin, &reference))
}

fn to_findings(checks: Vec<Check>, origin: &str, reference: &str) -> Vec<NewFinding> {
    checks
        .into_iter()
        .map(|check| NewFinding {
            title: check.title,
            target: origin.to_owned(),
            scanner: "bugraiser-web".to_owned(),
            component: Some(check.id.clone()),
            severity: Some(check.severity.to_owned()),
            kind: Some(check.kind.to_owned()),
            details: Some(format!("{}\n\n{reference}", check.details)),
            references: Vec::new(),
            cvss_vector: None,
            confidence: Some(0.95),
            fingerprint: Some(intel::fingerprint(&["web", origin, &check.id])),
        })
        .collect()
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
    fn reads_certificate_expiry_from_der() {
        // Self-signed test certificate with notAfter 2030-01-02T03:04:05Z.
        let der = "308201873082012da003020102021453c6f4f4a036a22555dac598f96b2076447e6ce4300a06082a8648ce3d04030230193117301506035504030c0e6275677261697365722e74657374301e170d3236313231313131323234325a170d3330303130323033303430355a30193117301506035504030c0e6275677261697365722e746573743059301306072a8648ce3d020106082a8648ce3d03010703420004d811ef19023ddcfaa360a3debd575ea8bd607ae43f0332f9b40b7b70e152a600e64c5f37e188df3d51ea917bb5f7da7c5842fa16889351837d9b43abed9ff803a3533051301d0603551d0e041604141054f04d1ae93425eee8ec3d6ccee1648de6a3d3301f0603551d230418301680141054f04d1ae93425eee8ec3d6ccee1648de6a3d3300f0603551d130101ff040530030101ff300a06082a8648ce3d040302034800304502210086b5a52d890b1e624e792fe31fac48209ed682a36b81959f5af44e3a4e0e15d0022008221406dda0195bfec00e60313f0dc73a556db93d16a0852420cb81e312f640";
        let bytes = (0..der.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&der[index..index + 2], 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            not_after(&bytes).unwrap().to_string(),
            "2030-01-02T03:04:05Z"
        );
        assert!(not_after(&bytes[..40]).is_none());
        assert!(not_after(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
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
