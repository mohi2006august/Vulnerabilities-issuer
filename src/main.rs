use std::{
    env,
    io::{Read, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{NaiveDate, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use constant_time_eq::constant_time_eq;
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FIELD_CHARS: usize = 2_000;
const MAX_IMPORTED_FINDINGS: usize = 5_000;
const MAX_EXPORT_FINDINGS: usize = 50_000;
const MAX_EVIDENCE_BYTES: usize = 256 * 1024;
const MAX_EVIDENCE_PER_FINDING: usize = 2 * 1024 * 1024;
const API_PAGE_SIZE: u32 = 100;

#[derive(Clone)]
struct AppState {
    connection: Arc<Mutex<Connection>>,
    api_token: Option<Arc<str>>,
}

#[derive(Deserialize)]
struct NewFinding {
    title: String,
    target: String,
    scanner: String,
    component: Option<String>,
    severity: Option<String>,
}

#[derive(Deserialize)]
struct ReviewDecision {
    decision: String,
}

#[derive(Deserialize, Default)]
struct FindingsQuery {
    limit: Option<u32>,
    offset: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AppConfig {
    version: Option<u32>,
    storage: StorageConfig,
    api: ApiConfig,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StorageConfig {
    path: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ApiConfig {
    port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationFile {
    version: u32,
    target: String,
    authorized_by: String,
    contact: String,
    valid_from: toml::value::Datetime,
    valid_until: toml::value::Datetime,
    evidence: String,
    scope: AuthorizationScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationScope {
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Parser)]
#[command(
    name = "bugraiser",
    about = "Find, review, and responsibly report vulnerabilities"
)]
struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve,
    Authorization {
        #[command(subcommand)]
        command: AuthorizationCommand,
    },
    Findings {
        #[command(subcommand)]
        command: FindingCommand,
    },
}

#[derive(Subcommand)]
enum AuthorizationCommand {
    Check { path: PathBuf, target: String },
}

#[derive(Subcommand)]
enum FindingCommand {
    Add {
        #[arg(long)]
        title: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        scanner: String,
        #[arg(long)]
        component: Option<String>,
        #[arg(long)]
        severity: Option<String>,
    },
    List {
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    Review {
        id: String,
        #[arg(value_enum)]
        decision: Decision,
    },
    ImportJson {
        path: PathBuf,
    },
    ExportJson {
        path: PathBuf,
    },
    ImportSarif {
        path: PathBuf,
    },
    ExportSarif {
        path: PathBuf,
    },
    Report {
        id: String,
        #[arg(value_enum)]
        template: ReportTemplate,
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
    },
    GithubPrivateHandoff {
        id: String,
        #[arg(long, value_name = "OWNER/REPOSITORY")]
        repository: String,
    },
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
}

#[derive(Subcommand)]
enum EvidenceCommand {
    Add { finding_id: String, path: PathBuf },
    List { finding_id: String },
    Export { evidence_id: String, path: PathBuf },
    Purge { finding_id: String },
}

#[derive(Clone, ValueEnum)]
enum ReportTemplate {
    Security,
    Bug,
    Website,
}

#[derive(Clone, ValueEnum)]
enum Decision {
    Approved,
    Rejected,
    Duplicate,
    FalsePositive,
}

impl Decision {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Duplicate => "duplicate",
            Self::FalsePositive => "false-positive",
        }
    }
}

#[derive(Serialize)]
struct Finding {
    id: String,
    title: String,
    target: String,
    scanner: String,
    component: Option<String>,
    severity: Option<String>,
    status: String,
    created_at: i64,
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl AppState {
    fn open(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let connection = Connection::open(path)?;
        #[cfg(unix)]
        if path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS findings (
                 id TEXT PRIMARY KEY,
                 title TEXT NOT NULL,
                 target TEXT NOT NULL,
                 scanner TEXT NOT NULL,
                 component TEXT,
                 severity TEXT,
                 status TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_log (
                 id INTEGER PRIMARY KEY,
                 finding_id TEXT NOT NULL,
                 action TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 FOREIGN KEY(finding_id) REFERENCES findings(id)
             );
             CREATE TABLE IF NOT EXISTS evidence (
                 id TEXT PRIMARY KEY,
                 finding_id TEXT NOT NULL,
                 contents TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
             );",
        )?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            api_token: None,
        })
    }

    fn connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ApiError> {
        self.connection
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))
    }

    fn with_api_token(mut self, token: Arc<str>) -> Self {
        self.api_token = Some(token);
        self
    }

    fn add_finding(&self, input: NewFinding) -> Result<Finding, ApiError> {
        self.add_findings(vec![input])?.pop().ok_or(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage unavailable",
        ))
    }

    fn add_findings(&self, inputs: Vec<NewFinding>) -> Result<Vec<Finding>, ApiError> {
        if inputs.len() > MAX_IMPORTED_FINDINGS {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "too many findings in one import",
            ));
        }
        if inputs.iter().any(|input| {
            !valid_text(&input.title)
                || !valid_text(&input.target)
                || !valid_text(&input.scanner)
                || input.component.as_deref().is_some_and(|v| !valid_text(v))
                || input.severity.as_deref().is_some_and(|v| !valid_text(v))
        }) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "fields must be non-empty and at most 2000 characters",
            ));
        }

        let timestamp = now_unix();
        let findings = inputs
            .into_iter()
            .map(|input| Finding {
                id: Uuid::new_v4().to_string(),
                title: redact(&input.title),
                target: redact(&input.target),
                scanner: redact(&input.scanner),
                component: input.component.as_deref().map(redact),
                severity: input.severity.as_deref().map(redact),
                status: "needs-review".to_owned(),
                created_at: timestamp,
            })
            .collect::<Vec<_>>();
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        for finding in &findings {
            transaction.execute(
                "INSERT INTO findings (id, title, target, scanner, component, severity, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![finding.id, finding.title, finding.target, finding.scanner, finding.component, finding.severity, finding.status, finding.created_at],
            ).map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
            transaction
                .execute(
                    "INSERT INTO audit_log (finding_id, action, created_at) VALUES (?1, 'created', ?2)",
                    params![finding.id, finding.created_at],
                )
                .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        }
        transaction
            .commit()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        Ok(findings)
    }

    fn list_findings(&self, limit: u32, offset: u32) -> Result<Vec<Finding>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT id, title, target, scanner, component, severity, status, created_at FROM findings ORDER BY created_at DESC, id LIMIT ?1 OFFSET ?2")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        statement
            .query_map(params![limit, offset], read_finding)
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))
    }

    fn all_findings(&self) -> Result<Vec<Finding>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT id, title, target, scanner, component, severity, status, created_at FROM findings ORDER BY created_at DESC, id LIMIT ?1")
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        let findings = statement
            .query_map([MAX_EXPORT_FINDINGS as i64 + 1], read_finding)
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        if findings.len() > MAX_EXPORT_FINDINGS {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "export is limited to 50000 findings",
            ));
        }
        Ok(findings)
    }

    fn get_finding(&self, id: &str) -> Result<Finding, ApiError> {
        self.connection()?
            .query_row(
                "SELECT id, title, target, scanner, component, severity, status, created_at FROM findings WHERE id = ?1",
                [id],
                read_finding,
            )
            .optional()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "finding not found"))
    }

    fn decide_finding(&self, id: &str, decision: &str) -> Result<Finding, ApiError> {
        if !matches!(
            decision,
            "approved" | "rejected" | "duplicate" | "false-positive"
        ) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "decision must be approved, rejected, duplicate, or false-positive",
            ));
        }

        let mut connection = self.connection()?;
        let transaction = connection
            .transaction()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        let changed = transaction
            .execute(
                "UPDATE findings SET status = ?1 WHERE id = ?2 AND status = 'needs-review'",
                params![decision, id],
            )
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        if changed == 0 {
            let exists = transaction
                .query_row("SELECT 1 FROM findings WHERE id = ?1", [id], |_| Ok(()))
                .optional()
                .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?
                .is_some();
            return Err(if exists {
                ApiError(StatusCode::CONFLICT, "finding already reviewed")
            } else {
                ApiError(StatusCode::NOT_FOUND, "finding not found")
            });
        }
        let timestamp = now_unix();
        transaction
            .execute(
                "INSERT INTO audit_log (finding_id, action, created_at) VALUES (?1, ?2, ?3)",
                params![id, decision, timestamp],
            )
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        let finding = transaction
            .query_row("SELECT id, title, target, scanner, component, severity, status, created_at FROM findings WHERE id = ?1", [id], read_finding)
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        transaction
            .commit()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        Ok(finding)
    }

    fn add_evidence(&self, finding_id: &str, contents: &str) -> Result<String, ApiError> {
        if contents.is_empty() || contents.len() > MAX_EVIDENCE_BYTES {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "evidence must be non-empty and at most 256 KiB",
            ));
        }
        let contents = redact(contents);
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        let existing: Option<i64> = transaction
            .query_row(
                "SELECT COALESCE(SUM(length(contents)), 0) FROM evidence WHERE finding_id = ?1",
                [finding_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        let existing = existing.unwrap_or(0) as usize;
        if existing.saturating_add(contents.len()) > MAX_EVIDENCE_PER_FINDING {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "evidence limit is 2 MiB per finding",
            ));
        }
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM findings WHERE id = ?1)",
                [finding_id],
                |row| row.get(0),
            )
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        if !exists {
            return Err(ApiError(StatusCode::NOT_FOUND, "finding not found"));
        }
        let id = Uuid::new_v4().to_string();
        transaction.execute("INSERT INTO evidence (id, finding_id, contents, created_at) VALUES (?1, ?2, ?3, ?4)", params![id, finding_id, contents, now_unix()]).map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        transaction
            .commit()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        Ok(id)
    }

    fn list_evidence(&self, finding_id: &str) -> Result<Vec<(String, i64, i64)>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection.prepare("SELECT id, length(contents), created_at FROM evidence WHERE finding_id = ?1 ORDER BY created_at, id").map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?;
        statement
            .query_map([finding_id], |row| {
                Ok((row.get(0)?, row.get::<_, i64>(1)?, row.get(2)?))
            })
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))
    }

    fn purge_evidence(&self, finding_id: &str) -> Result<usize, ApiError> {
        let connection = self.connection()?;
        connection
            .execute("DELETE FROM evidence WHERE finding_id = ?1", [finding_id])
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))
    }

    fn export_evidence(&self, evidence_id: &str) -> Result<String, ApiError> {
        self.connection()?
            .query_row(
                "SELECT contents FROM evidence WHERE id = ?1",
                [evidence_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "evidence not found"))
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= MAX_FIELD_CHARS
}

fn redact(value: &str) -> String {
    static PATTERNS: OnceLock<[Regex; 3]> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*").unwrap(),
            Regex::new(r#"(?i)((?:api[_-]?key|access[_-]?token|client[_-]?secret|credential|jwt|private[_-]?key|secret|password|token)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^,\s;&]+)"#).unwrap(),
            Regex::new(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[A-Za-z0-9_-]{30,}|sk-(?:proj-)?[A-Za-z0-9_-]{32,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b").unwrap(),
        ]
    });
    let redacted = patterns[0].replace_all(value, "$1[REDACTED]");
    let redacted = patterns[1].replace_all(&redacted, "$1[REDACTED]");
    patterns[2]
        .replace_all(&redacted, "[REDACTED]")
        .into_owned()
}

fn terminal_text(value: &str) -> String {
    value.chars().flat_map(char::escape_default).collect()
}

fn read_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Finding> {
    Ok(Finding {
        id: row.get(0)?,
        title: row.get(1)?,
        target: row.get(2)?,
        scanner: row.get(3)?,
        component: row.get(4)?,
        severity: row.get(5)?,
        status: row.get(6)?,
        created_at: row.get(7)?,
    })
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

fn load_authorization(path: &std::path::Path) -> Result<AuthorizationFile, std::io::Error> {
    let contents = read_limited_file(path, MAX_CONFIG_BYTES, "authorization file exceeds 64 KiB")?;
    toml::from_str(&contents)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

fn authorize_target(
    authorization: &AuthorizationFile,
    requested_target: &str,
    today: NaiveDate,
) -> Result<(), &'static str> {
    if authorization.version != 1
        || !valid_text(&authorization.target)
        || !valid_text(&authorization.authorized_by)
        || !valid_text(&authorization.contact)
        || !valid_text(&authorization.evidence)
        || authorization.scope.include.is_empty()
        || authorization.scope.include.len() > 500
        || authorization.scope.exclude.len() > 500
    {
        return Err("authorization file fields are invalid");
    }
    let valid_from = NaiveDate::parse_from_str(&authorization.valid_from.to_string(), "%Y-%m-%d")
        .map_err(|_| "authorization dates must use YYYY-MM-DD")?;
    let valid_until = NaiveDate::parse_from_str(&authorization.valid_until.to_string(), "%Y-%m-%d")
        .map_err(|_| "authorization dates must use YYYY-MM-DD")?;
    if valid_from > valid_until {
        return Err("authorization start date must not be after its end date");
    }
    if today < valid_from || today > valid_until {
        return Err("authorization is not currently valid");
    }

    let included = authorization
        .scope
        .include
        .iter()
        .map(|pattern| scope_pattern(pattern))
        .collect::<Option<Vec<_>>>()
        .ok_or("authorization include scope contains an invalid host")?;
    let excluded = authorization
        .scope
        .exclude
        .iter()
        .map(|pattern| scope_pattern(pattern))
        .collect::<Option<Vec<_>>>()
        .ok_or("authorization exclude scope contains an invalid host")?;

    let declared_host = target_host(&authorization.target)
        .ok_or("authorization target must be a host or absolute URL")?;
    if !host_is_allowed(&declared_host, &included, &excluded) {
        return Err("authorization target is outside its declared scope");
    }
    let requested_host =
        target_host(requested_target).ok_or("requested target must be a host or absolute URL")?;
    if !host_is_allowed(&requested_host, &included, &excluded) {
        return Err("requested target is outside the authorized scope");
    }
    Ok(())
}

fn target_host(target: &str) -> Option<String> {
    let target = target.trim();
    let absolute = if target.contains("://") {
        target.to_owned()
    } else {
        format!("https://{target}")
    };
    axum::http::Uri::try_from(absolute.as_str())
        .ok()?
        .host()
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
}

fn scope_pattern(pattern: &str) -> Option<(bool, String)> {
    let (wildcard, host_pattern) = pattern
        .strip_prefix("*.")
        .map_or((false, pattern), |host| (true, host));
    if host_pattern.contains(['*', '/', '?', '#', '@']) {
        return None;
    }
    target_host(host_pattern).map(|host| (wildcard, host))
}

fn host_is_allowed(host: &str, included: &[(bool, String)], excluded: &[(bool, String)]) -> bool {
    let matches = |(wildcard, domain): &(bool, String)| {
        if *wildcard {
            host.len() > domain.len() && host.ends_with(&format!(".{domain}"))
        } else {
            host == domain
        }
    };
    included.iter().any(matches) && !excluded.iter().any(matches)
}

fn write_new_file(path: &std::path::Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(contents)
}

fn render_report(finding: &Finding, template: &ReportTemplate) -> String {
    let source = match template {
        ReportTemplate::Security => include_str!("../templates/private-security.md"),
        ReportTemplate::Bug => include_str!("../templates/public-bug.md"),
        ReportTemplate::Website => include_str!("../templates/website-report.md"),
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
    ];
    replacements
        .iter()
        .fold(source.to_owned(), |report, (key, value)| {
            report.replace(key, value)
        })
}

fn markdown_inline(value: &str) -> String {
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

fn github_private_handoff(finding: &Finding, repository: &str) -> Result<String, &'static str> {
    if finding.status != "approved" {
        return Err("finding must be approved before a private reporting handoff");
    }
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
    Ok(format!(
        "https://github.com/{owner}/{name}/security/advisories/new"
    ))
}

fn sarif_inputs(contents: &str) -> Result<Vec<NewFinding>, std::io::Error> {
    let document: serde_json::Value = serde_json::from_str(contents)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if document.get("version").and_then(serde_json::Value::as_str) != Some("2.1.0") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "only SARIF version 2.1.0 is supported",
        ));
    }
    let runs = document
        .get("runs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SARIF runs must be an array",
            )
        })?;
    let mut findings = Vec::new();
    for run in runs {
        let scanner = run
            .pointer("/tool/driver/name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .unwrap_or("SARIF");
        let results = run
            .get("results")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SARIF run results must be an array",
                )
            })?;
        for result in results {
            if findings.len() == MAX_IMPORTED_FINDINGS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SARIF import is limited to 5000 results",
                ));
            }
            let title = result
                .pointer("/message/text")
                .or_else(|| result.pointer("/message/markdown"))
                .and_then(serde_json::Value::as_str)
                .filter(|message| !message.trim().is_empty())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "SARIF result is missing a message",
                    )
                })?;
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
            let component = Some(match line {
                Some(line) => format!("{rule_id} at {target}:{line}"),
                None => format!("{rule_id} at {target}"),
            });
            let severity = result
                .get("level")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            findings.push(NewFinding {
                title: title.to_owned(),
                target: target.to_owned(),
                scanner: scanner.to_owned(),
                component,
                severity,
            });
        }
    }
    Ok(findings)
}

fn sarif_export(findings: &[Finding]) -> Result<Vec<u8>, serde_json::Error> {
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
                "low" | "note" | "informational" => "note",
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
                "properties": {
                    "findingId": finding.id,
                    "status": finding.status,
                    "severity": finding.severity,
                    "component": finding.component,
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

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

async fn list_findings(
    State(state): State<AppState>,
    Query(query): Query<FindingsQuery>,
) -> Result<Json<Vec<Finding>>, ApiError> {
    let limit = query.limit.unwrap_or(50);
    if !(1..=API_PAGE_SIZE).contains(&limit) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    Ok(Json(state.list_findings(limit, query.offset.unwrap_or(0))?))
}

async fn create_finding(
    State(state): State<AppState>,
    Json(input): Json<NewFinding>,
) -> Result<(StatusCode, Json<Finding>), ApiError> {
    let finding = state.add_finding(input)?;
    Ok((StatusCode::CREATED, Json(finding)))
}

async fn decide_finding(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<ReviewDecision>,
) -> Result<Json<Finding>, ApiError> {
    Ok(Json(state.decide_finding(&id, &input.decision)?))
}

fn api_token_matches(headers: &HeaderMap, expected: &str) -> bool {
    let Some(provided) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

async fn require_api_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    if state
        .api_token
        .as_deref()
        .is_some_and(|expected| api_token_matches(&headers, expected))
    {
        next.run(request).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "unauthorized").into_response()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let config = load_config(cli.config)?;
    let database_path = env::var("BUGRAISER_DATABASE")
        .ok()
        .or(config.storage.path)
        .unwrap_or_else(|| "bugraiser.db".to_owned());
    let database_path = expand_home(&database_path)?;
    let state = AppState::open(&database_path)?;
    match cli.command {
        Command::Serve => serve(state, config.api.port).await?,
        Command::Authorization { command } => match command {
            AuthorizationCommand::Check { path, target } => {
                let authorization = load_authorization(&path)?;
                authorize_target(&authorization, &target, Utc::now().date_naive())
                    .map_err(std::io::Error::other)?;
                println!(
                    "Target {} is within the current authorization scope.",
                    terminal_text(&target)
                );
            }
        },
        Command::Findings { command } => match command {
            FindingCommand::Add {
                title,
                target,
                scanner,
                component,
                severity,
            } => {
                let finding = state
                    .add_finding(NewFinding {
                        title,
                        target,
                        scanner,
                        component,
                        severity,
                    })
                    .map_err(|error| std::io::Error::other(error.1))?;
                println!(
                    "Created {} ({}) — {}",
                    terminal_text(&finding.id),
                    terminal_text(&finding.status),
                    terminal_text(&finding.title)
                );
            }
            FindingCommand::List { limit, offset } => {
                let findings = state
                    .list_findings(limit, offset)
                    .map_err(|error| std::io::Error::other(error.1))?;
                if findings.is_empty() {
                    println!("No findings yet.");
                } else {
                    println!("ID | STATUS | SEVERITY | TITLE | TARGET");
                    for finding in findings {
                        println!(
                            "{} | {} | {} | {} | {}",
                            terminal_text(&finding.id),
                            terminal_text(&finding.status),
                            terminal_text(finding.severity.as_deref().unwrap_or("-")),
                            terminal_text(&finding.title),
                            terminal_text(&finding.target)
                        );
                    }
                }
            }
            FindingCommand::Review { id, decision } => {
                let finding = state
                    .decide_finding(&id, decision.as_str())
                    .map_err(|error| std::io::Error::other(error.1))?;
                println!(
                    "{} marked {}.",
                    terminal_text(&finding.id),
                    terminal_text(&finding.status)
                );
            }
            FindingCommand::ImportJson { path } => {
                let contents = read_import(&path)?;
                let inputs: Vec<NewFinding> = serde_json::from_str(&contents)?;
                let imported = state
                    .add_findings(inputs)
                    .map_err(|error| std::io::Error::other(error.1))?;
                println!("Imported {} findings; all need review.", imported.len());
            }
            FindingCommand::ExportJson { path } => {
                let findings = state
                    .all_findings()
                    .map_err(|error| std::io::Error::other(error.1))?;
                let contents = serde_json::to_vec_pretty(&findings)?;
                write_new_file(&path, &contents)?;
                println!("Exported {} findings as JSON.", findings.len());
            }
            FindingCommand::ImportSarif { path } => {
                let contents = read_import(&path)?;
                let inputs = sarif_inputs(&contents)?;
                let imported = state
                    .add_findings(inputs)
                    .map_err(|error| std::io::Error::other(error.1))?;
                println!(
                    "Imported {} SARIF results; all need review.",
                    imported.len()
                );
            }
            FindingCommand::ExportSarif { path } => {
                let findings = state
                    .all_findings()
                    .map_err(|error| std::io::Error::other(error.1))?;
                let contents = sarif_export(&findings)?;
                write_new_file(&path, &contents)?;
                println!("Exported {} findings as SARIF 2.1.0.", findings.len());
            }
            FindingCommand::Report {
                id,
                template,
                output,
            } => {
                let finding = state
                    .get_finding(&id)
                    .map_err(|error| std::io::Error::other(error.1))?;
                let report = render_report(&finding, &template);
                write_new_file(&output, report.as_bytes())?;
                println!(
                    "Wrote an unsent report draft to {}.",
                    terminal_text(&output.display().to_string())
                );
            }
            FindingCommand::GithubPrivateHandoff { id, repository } => {
                let finding = state
                    .get_finding(&id)
                    .map_err(|error| std::io::Error::other(error.1))?;
                let url =
                    github_private_handoff(&finding, &repository).map_err(std::io::Error::other)?;
                println!(
                    "Open this GitHub private reporting form and attach your reviewed draft:\n{url}\nNothing has been sent."
                );
            }
            FindingCommand::Evidence { command } => match command {
                EvidenceCommand::Add { finding_id, path } => {
                    state
                        .get_finding(&finding_id)
                        .map_err(|error| std::io::Error::other(error.1))?;
                    let contents = read_limited_file(
                        &path,
                        MAX_EVIDENCE_BYTES as u64,
                        "evidence file exceeds 256 KiB",
                    )?;
                    let id = state
                        .add_evidence(&finding_id, &contents)
                        .map_err(|error| std::io::Error::other(error.1))?;
                    println!(
                        "Stored redacted evidence {} for finding {}.",
                        id, finding_id
                    );
                }
                EvidenceCommand::List { finding_id } => {
                    state
                        .get_finding(&finding_id)
                        .map_err(|error| std::io::Error::other(error.1))?;
                    for (id, bytes, created_at) in state
                        .list_evidence(&finding_id)
                        .map_err(|error| std::io::Error::other(error.1))?
                    {
                        println!("{id} | {bytes} bytes | {created_at}");
                    }
                }
                EvidenceCommand::Export { evidence_id, path } => {
                    let contents = state
                        .export_evidence(&evidence_id)
                        .map_err(|error| std::io::Error::other(error.1))?;
                    write_new_file(&path, contents.as_bytes())?;
                    println!(
                        "Exported redacted evidence to {}.",
                        terminal_text(&path.display().to_string())
                    );
                }
                EvidenceCommand::Purge { finding_id } => {
                    state
                        .get_finding(&finding_id)
                        .map_err(|error| std::io::Error::other(error.1))?;
                    let count = state
                        .purge_evidence(&finding_id)
                        .map_err(|error| std::io::Error::other(error.1))?;
                    println!(
                        "Purged {count} evidence records for finding {}.",
                        finding_id
                    );
                }
            },
        },
    }
    Ok(())
}

fn load_config(explicit_path: Option<PathBuf>) -> Result<AppConfig, Box<dyn std::error::Error>> {
    let explicit_path =
        explicit_path.or_else(|| env::var_os("BUGRAISER_CONFIG").map(PathBuf::from));
    let explicit = explicit_path.is_some();
    let paths = match explicit_path {
        Some(path) => vec![path],
        None => {
            let mut paths = Vec::new();
            if let Some(home) = home_dir() {
                paths.push(home.join(".config/bugraiser/config.toml"));
            }
            paths.push(PathBuf::from("bugraiser.toml"));
            paths
        }
    };

    let mut config = AppConfig::default();
    for path in paths {
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !explicit => continue,
            Err(error) => return Err(error.into()),
        };
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("configuration file exceeds {MAX_CONFIG_BYTES} bytes"),
            )
            .into());
        }
        let contents = std::fs::read_to_string(&path)?;
        let parsed: AppConfig = toml::from_str(&contents)?;
        if parsed.version != Some(1) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "configuration must set version = 1",
            )
            .into());
        }
        if parsed.storage.path.as_deref().is_some_and(str::is_empty) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "storage.path must not be empty",
            )
            .into());
        }
        if parsed.api.port == Some(0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "api.port must be between 1 and 65535",
            )
            .into());
        }
        if parsed.storage.path.is_some() {
            config.storage.path = parsed.storage.path;
        }
        if parsed.api.port.is_some() {
            config.api.port = parsed.api.port;
        }
    }
    Ok(config)
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn expand_home(path: &str) -> Result<String, std::io::Error> {
    if path == "~" || path.starts_with("~/") || path.starts_with("~\\") {
        let home = home_dir().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "home directory is unavailable",
            )
        })?;
        let suffix = path.strip_prefix('~').unwrap_or_default();
        return Ok(home
            .join(suffix.trim_start_matches(['/', '\\']))
            .display()
            .to_string());
    }
    Ok(path.to_owned())
}

async fn serve(
    state: AppState,
    configured_port: Option<u16>,
) -> Result<(), Box<dyn std::error::Error>> {
    let api_token = env::var("BUGRAISER_API_TOKEN").map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "BUGRAISER_API_TOKEN must be set to a random value of at least 32 ASCII characters",
        )
    })?;
    if !(32..=4096).contains(&api_token.len())
        || !api_token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "BUGRAISER_API_TOKEN must be 32 to 4096 visible ASCII characters",
        )
        .into());
    }
    let state = state.with_api_token(Arc::from(api_token));
    let port = match env::var("BUGRAISER_PORT") {
        Ok(value) => value.parse::<u16>()?,
        Err(_) => configured_port.unwrap_or(3000),
    };
    let app = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/findings", get(list_findings).post(create_finding))
        .route("/api/v1/findings/{id}/decision", post(decide_finding))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_token,
        ))
        .with_state(state);
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("BugRaiser API listening on http://{address}");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn redacts_common_credentials_including_quoted_values() {
        let input = "Bearer abc.def api_key='two words' ghp_abcdefghijklmnopqrstuvwxyz012345 glpat-abcdefghijklmnopqrstuvwxyz012345 AKIA1234567890ABCDEF";
        let output = redact(input);

        for secret in [
            "abc.def",
            "two words",
            "ghp_abcdefghijklmnopqrstuvwxyz012345",
            "glpat-abcdefghijklmnopqrstuvwxyz012345",
            "AKIA1234567890ABCDEF",
        ] {
            assert!(!output.contains(secret));
        }
        assert_eq!(output.matches("[REDACTED]").count(), 5);
    }

    #[test]
    fn escapes_control_characters_before_terminal_output() {
        assert_eq!(terminal_text("first\n\u{1b}[31m"), "first\\n\\u{1b}[31m");
    }

    #[test]
    fn api_requires_an_exact_bearer_token() {
        let expected = "0123456789abcdef0123456789abcdef";
        let mut headers = HeaderMap::new();
        assert!(!api_token_matches(&headers, expected));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer 0123456789abcdef0123456789abc0"),
        );
        assert!(!api_token_matches(&headers, expected));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer 0123456789abcdef0123456789abcdef"),
        );
        assert!(api_token_matches(&headers, expected));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("0123456789abcdef0123456789abcdef"),
        );
        assert!(!api_token_matches(&headers, expected));
    }

    #[test]
    fn findings_are_reviewed_once_and_audited() {
        let state = AppState::open(":memory:").unwrap();
        let finding = state
            .add_finding(NewFinding {
                title: "Example issue".to_owned(),
                target: "local/project".to_owned(),
                scanner: "manual".to_owned(),
                component: None,
                severity: Some("high".to_owned()),
            })
            .unwrap();

        assert_eq!(finding.status, "needs-review");
        assert_eq!(state.list_findings(50, 0).unwrap().len(), 1);
        assert_eq!(
            state
                .decide_finding(&finding.id, "approved")
                .unwrap()
                .status,
            "approved"
        );
        assert!(matches!(
            state.decide_finding(&finding.id, "rejected"),
            Err(ApiError(StatusCode::CONFLICT, _))
        ));

        let connection = state.connection().unwrap();
        let audit_entries: i64 = connection
            .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
            .unwrap();
        assert_eq!(audit_entries, 2);
    }

    #[test]
    fn rejects_empty_and_oversized_finding_fields() {
        let state = AppState::open(":memory:").unwrap();
        for title in [String::new(), "x".repeat(MAX_FIELD_CHARS + 1)] {
            assert!(matches!(
                state.add_finding(NewFinding {
                    title,
                    target: "local/project".to_owned(),
                    scanner: "manual".to_owned(),
                    component: None,
                    severity: None,
                }),
                Err(ApiError(StatusCode::BAD_REQUEST, _))
            ));
        }
    }

    #[test]
    fn evidence_is_bounded_redacted_exportable_and_purgeable() {
        let state = AppState::open(":memory:").unwrap();
        let finding = state
            .add_finding(NewFinding {
                title: "Evidence case".to_owned(),
                target: "local/project".to_owned(),
                scanner: "manual".to_owned(),
                component: None,
                severity: None,
            })
            .unwrap();
        let id = state
            .add_evidence(&finding.id, "api_key=example-secret")
            .unwrap();
        let saved = state.export_evidence(&id).unwrap();
        assert!(!saved.contains("example-secret"));
        assert_eq!(state.list_evidence(&finding.id).unwrap().len(), 1);
        assert!(matches!(
            state.add_evidence(&finding.id, &"x".repeat(MAX_EVIDENCE_BYTES + 1)),
            Err(ApiError(StatusCode::BAD_REQUEST, _))
        ));
        assert_eq!(state.purge_evidence(&finding.id).unwrap(), 1);
        assert!(matches!(
            state.export_evidence(&id),
            Err(ApiError(StatusCode::NOT_FOUND, _))
        ));
    }

    #[test]
    fn finding_pages_are_bounded_and_do_not_overlap() {
        let state = AppState::open(":memory:").unwrap();
        for number in 0..3 {
            state
                .add_finding(NewFinding {
                    title: format!("Finding {number}"),
                    target: "local/project".to_owned(),
                    scanner: "manual".to_owned(),
                    component: None,
                    severity: None,
                })
                .unwrap();
        }

        let first_page = state.list_findings(2, 0).unwrap();
        let second_page = state.list_findings(2, 2).unwrap();
        assert_eq!(first_page.len(), 2);
        assert_eq!(second_page.len(), 1);
        assert!(
            first_page
                .iter()
                .all(|first| second_page.iter().all(|second| first.id != second.id))
        );
    }

    #[test]
    fn configuration_accepts_supported_keys_and_rejects_unknown_sections() {
        let config: AppConfig =
            toml::from_str("version = 1\n[storage]\npath = \"findings.db\"\n[api]\nport = 4321\n")
                .unwrap();
        assert_eq!(config.version, Some(1));
        assert_eq!(config.storage.path.as_deref(), Some("findings.db"));
        assert_eq!(config.api.port, Some(4321));
        assert!(
            toml::from_str::<AppConfig>("version = 1\n[safety]\nrate_limit_rps = 5\n").is_err()
        );
    }

    #[test]
    fn authorization_enforces_dates_and_include_exclude_scope() {
        let authorization: AuthorizationFile = toml::from_str(
            r#"version = 1
target = "example.com"
authorized_by = "Project owner"
contact = "security@example.com"
valid_from = 2026-10-26
valid_until = 2026-11-26
evidence = "https://example.com/security-policy"

[scope]
include = ["example.com", "*.example.com"]
exclude = ["payments.example.com"]
"#,
        )
        .unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 11, 14).unwrap();
        assert!(authorize_target(&authorization, "https://api.example.com", today).is_ok());
        assert!(authorize_target(&authorization, "https://payments.example.com", today).is_err());
        assert!(authorize_target(&authorization, "https://example.org", today).is_err());
        assert!(
            authorize_target(
                &authorization,
                "https://example.com",
                NaiveDate::from_ymd_opt(2026, 11, 27).unwrap()
            )
            .is_err()
        );
    }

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
    fn bulk_import_rejects_every_record_if_one_is_invalid() {
        let state = AppState::open(":memory:").unwrap();
        let result = state.add_findings(vec![
            NewFinding {
                title: "Valid finding".to_owned(),
                target: "local/project".to_owned(),
                scanner: "manual".to_owned(),
                component: None,
                severity: None,
            },
            NewFinding {
                title: " ".to_owned(),
                target: "local/project".to_owned(),
                scanner: "manual".to_owned(),
                component: None,
                severity: None,
            },
        ]);
        assert!(matches!(result, Err(ApiError(StatusCode::BAD_REQUEST, _))));
        assert!(state.list_findings(50, 0).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn database_file_permissions_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!("bugraiser-{}.db", Uuid::new_v4()));
        let state = AppState::open(path.to_str().unwrap()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(state);
        std::fs::remove_file(path).unwrap();
    }
}
