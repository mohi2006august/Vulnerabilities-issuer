#![forbid(unsafe_code)]

mod disclosure;
mod error;
mod http;
mod intel;
mod scan;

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
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    disclosure::Channel,
    scan::{deps, tools::Tool},
};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_DETAILS_CHARS: usize = 16_000;
const MAX_REFERENCES: usize = 50;
const MAX_REPORT_BYTES: u64 = 1024 * 1024;
const MAX_STORE_BATCH: usize = 5_000;
const FINDING_KINDS: [&str; 3] = ["vulnerability", "hardening", "bug"];
const FINDING_COLUMNS: &str = "id, title, target, scanner, component, severity, status, created_at, kind, details, refs, cvss_vector, cvss_score, confidence, fingerprint";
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

/// A finding before storage. Optional fields are filled by scanners or imports;
/// `fingerprint` defaults to a hash of scanner, target, component, and title.
#[derive(Debug, Default, Deserialize)]
struct NewFinding {
    title: String,
    target: String,
    scanner: String,
    component: Option<String>,
    severity: Option<String>,
    kind: Option<String>,
    details: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    cvss_vector: Option<String>,
    confidence: Option<f64>,
    fingerprint: Option<String>,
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
    version,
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
    /// Discover vulnerabilities; results enter the review queue as needs-review.
    Scan {
        #[command(subcommand)]
        command: ScanCommand,
    },
    /// Advisory lookups and duplicate suggestions.
    Intel {
        #[command(subcommand)]
        command: IntelCommand,
    },
    /// Find reporting channels, raise approved findings, and track deadlines.
    Disclosure {
        #[command(subcommand)]
        command: DisclosureCommand,
    },
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
}

#[derive(Subcommand)]
enum AuthorizationCommand {
    Check { path: PathBuf, target: String },
}

#[derive(Subcommand)]
enum ScanCommand {
    /// Lockfiles (OSV), committed secrets, and optional external tools.
    Repo {
        path: PathBuf,
        /// External scanner to run as well; repeat for several.
        #[arg(long = "tool", value_enum)]
        tools: Vec<Tool>,
        /// Semgrep rules: a local path works offline; registry packs need network.
        #[arg(long, default_value = "p/default")]
        semgrep_config: String,
        /// Skip OSV lookups so no package names leave this machine.
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
    /// Passive checks of a website covered by an authorization file.
    Site {
        url: String,
        #[arg(long, value_name = "PATH")]
        authorization: PathBuf,
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
    /// Packages installed through pip, npm (global), and cargo, checked against OSV.
    Host {
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
}

#[derive(Subcommand)]
enum IntelCommand {
    /// Show an advisory (CVE, GHSA, OSV ID) with CVSS, EPSS, and CISA KEV context.
    Lookup { id: String },
    /// Suggest stored findings that look like duplicates of each other.
    Duplicates,
}

#[derive(Subcommand)]
enum DisclosureCommand {
    /// List reporting channels in disclosure-policy order.
    Route {
        id: String,
        #[arg(long, value_name = "OWNER/REPOSITORY")]
        repository: Option<String>,
        #[arg(long, value_name = "URL")]
        site: Option<String>,
    },
    /// Search the repository's advisories and issues for existing reports.
    Duplicates {
        id: String,
        #[arg(long, value_name = "OWNER/REPOSITORY")]
        repository: String,
    },
    /// Send a completed report for an approved finding. Without --confirm this is a dry run.
    Raise {
        id: String,
        #[arg(long, value_enum)]
        channel: Channel,
        /// The reviewed report, usually a completed `findings report` draft.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
        #[arg(long, value_name = "OWNER/REPOSITORY")]
        repository: Option<String>,
        /// Recipient for the email channel.
        #[arg(long)]
        to: Option<String>,
        /// Where to write the email draft.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        #[arg(long)]
        confirm: bool,
    },
    /// Submitted findings with follow-up and disclosure deadlines.
    Status,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Recompute the audit hash chain and report the first altered entry.
    Verify,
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
        /// vulnerability, hardening, or bug (only bugs may go to public issues).
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        details: Option<String>,
        #[arg(long = "reference")]
        references: Vec<String>,
        #[arg(long)]
        cvss_vector: Option<String>,
    },
    /// Show every field of a finding and its audit trail.
    Show {
        id: String,
    },
    /// Re-run the check that produced a finding and record whether it reproduced.
    Verify {
        id: String,
        /// Required to re-check website findings.
        #[arg(long, value_name = "PATH")]
        authorization: Option<PathBuf>,
    },
    /// Record disclosure progress after approval.
    Mark {
        id: String,
        #[arg(value_enum)]
        status: Progress,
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
    Add {
        finding_id: String,
        path: PathBuf,
    },
    List {
        finding_id: String,
    },
    Export {
        evidence_id: String,
        path: PathBuf,
    },
    Purge {
        finding_id: String,
    },
    /// Delete evidence older than the given number of days (run it from a scheduler).
    Expire {
        #[arg(long)]
        older_than_days: u32,
    },
}

#[derive(Clone, ValueEnum)]
enum Progress {
    Submitted,
    Acknowledged,
    Fixed,
    Disclosed,
}

impl Progress {
    /// The status and the statuses it may follow.
    fn transition(&self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Submitted => ("submitted", &["approved"]),
            Self::Acknowledged => ("acknowledged", &["submitted"]),
            Self::Fixed => ("fixed", &["submitted", "acknowledged"]),
            Self::Disclosed => ("disclosed", &["submitted", "acknowledged", "fixed"]),
        }
    }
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

#[derive(Debug, Default, Serialize)]
struct Finding {
    id: String,
    title: String,
    target: String,
    scanner: String,
    component: Option<String>,
    severity: Option<String>,
    status: String,
    created_at: i64,
    kind: String,
    details: Option<String>,
    references: Vec<String>,
    cvss_vector: Option<String>,
    cvss_score: Option<f64>,
    confidence: Option<f64>,
    fingerprint: Option<String>,
}

#[derive(Serialize)]
struct AuditEntry {
    action: String,
    detail: Option<String>,
    created_at: i64,
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.1)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn storage_error<E>(_: E) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable")
}

fn audit_hash(
    previous: &str,
    finding_id: &str,
    action: &str,
    created_at: i64,
    detail: Option<&str>,
) -> String {
    intel::fingerprint(&[
        previous,
        finding_id,
        action,
        &created_at.to_string(),
        detail.unwrap_or_default(),
    ])
}

/// Appends an audit entry chained to the previous one by SHA-256, so editing or
/// deleting an entry is detectable with `audit verify`. Call inside a write
/// transaction.
fn append_audit(
    connection: &Connection,
    finding_id: &str,
    action: &str,
    detail: Option<&str>,
) -> rusqlite::Result<()> {
    let created_at = now_unix();
    let detail = detail.map(redact);
    let previous: String = connection
        .query_row(
            "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .unwrap_or_default();
    let hash = audit_hash(&previous, finding_id, action, created_at, detail.as_deref());
    connection.execute(
        "INSERT INTO audit_log (finding_id, action, created_at, detail, hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![finding_id, action, created_at, detail, hash],
    )?;
    Ok(())
}

/// Adds the columns scanners and disclosure need, the fingerprint index used for
/// deduplication, and the audit hash chain. Databases created by earlier versions
/// are upgraded in place.
fn migrate(connection: &mut Connection) -> rusqlite::Result<()> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version >= 1 {
        return Ok(());
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(
        "ALTER TABLE findings ADD COLUMN kind TEXT NOT NULL DEFAULT 'vulnerability';
         ALTER TABLE findings ADD COLUMN details TEXT;
         ALTER TABLE findings ADD COLUMN refs TEXT NOT NULL DEFAULT '[]';
         ALTER TABLE findings ADD COLUMN cvss_vector TEXT;
         ALTER TABLE findings ADD COLUMN cvss_score REAL;
         ALTER TABLE findings ADD COLUMN confidence REAL;
         ALTER TABLE findings ADD COLUMN fingerprint TEXT;
         CREATE UNIQUE INDEX findings_fingerprint ON findings(fingerprint);
         CREATE INDEX findings_status ON findings(status);
         ALTER TABLE audit_log ADD COLUMN detail TEXT;
         ALTER TABLE audit_log ADD COLUMN hash TEXT;
         CREATE INDEX audit_log_finding ON audit_log(finding_id);",
    )?;
    let existing = transaction
        .prepare("SELECT id, scanner, target, COALESCE(component, ''), title FROM findings ORDER BY created_at, id")?
        .query_map([], |row| {
            Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?])
        })?
        .collect::<rusqlite::Result<Vec<[String; 5]>>>()?;
    for [id, scanner, target, component, title] in existing {
        // Older databases may hold exact duplicates; only the first gets the fingerprint.
        transaction.execute(
            "UPDATE findings SET fingerprint = ?1 WHERE id = ?2
             AND NOT EXISTS (SELECT 1 FROM findings WHERE fingerprint = ?1)",
            params![
                intel::fingerprint(&[&scanner, &target, &component, &title]),
                id
            ],
        )?;
    }
    let entries = transaction
        .prepare("SELECT id, finding_id, action, created_at FROM audit_log ORDER BY id")?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut previous = String::new();
    for (id, finding_id, action, created_at) in entries {
        previous = audit_hash(&previous, &finding_id, &action, created_at, None);
        transaction.execute(
            "UPDATE audit_log SET hash = ?1 WHERE id = ?2",
            params![previous, id],
        )?;
    }
    transaction.execute_batch("PRAGMA user_version = 1")?;
    transaction.commit()
}

/// Redacts, validates, scores, and fingerprints one finding before storage.
/// Validation runs after redaction so stored fields never exceed their limits.
fn prepare_finding(input: NewFinding, created_at: i64) -> Result<Finding, ApiError> {
    let bad = |message| ApiError(StatusCode::BAD_REQUEST, message);
    let title = redact(&input.title);
    let target = redact(&input.target);
    let scanner = redact(&input.scanner);
    let component = input.component.as_deref().map(redact);
    let mut severity = input.severity.as_deref().map(redact);
    if !valid_text(&title)
        || !valid_text(&target)
        || !valid_text(&scanner)
        || component.as_deref().is_some_and(|value| !valid_text(value))
        || severity.as_deref().is_some_and(|value| !valid_text(value))
    {
        return Err(bad("fields must be non-empty and at most 2000 characters"));
    }
    let details = input.details.as_deref().map(redact);
    if details
        .as_deref()
        .is_some_and(|value| value.chars().count() > MAX_DETAILS_CHARS)
    {
        return Err(bad("details must be at most 16000 characters"));
    }
    let kind = input.kind.unwrap_or_else(|| "vulnerability".to_owned());
    if !FINDING_KINDS.contains(&kind.as_str()) {
        return Err(bad("kind must be vulnerability, hardening, or bug"));
    }
    let references = input
        .references
        .iter()
        .map(|reference| redact(reference))
        .collect::<Vec<_>>();
    if references.len() > MAX_REFERENCES || references.iter().any(|value| !valid_text(value)) {
        return Err(bad("at most 50 non-empty references are allowed"));
    }
    if input
        .confidence
        .is_some_and(|value| !(0.0..=1.0).contains(&value))
    {
        return Err(bad("confidence must be between 0 and 1"));
    }
    let cvss_score = match input.cvss_vector.as_deref() {
        Some(vector) => {
            let (score, band) = intel::cvss(vector)
                .map_err(|_| bad("cvss_vector must be a valid CVSS 3.x or 4.0 base vector"))?;
            severity.get_or_insert_with(|| band.to_owned());
            Some(score)
        }
        None => None,
    };
    let fingerprint = match input.fingerprint {
        Some(value) if valid_text(&value) && value.len() <= 256 => value,
        Some(_) => return Err(bad("fingerprint must be 1 to 256 characters")),
        None => intel::fingerprint(&[
            &scanner,
            &target,
            component.as_deref().unwrap_or_default(),
            &title,
        ]),
    };
    Ok(Finding {
        id: Uuid::new_v4().to_string(),
        title,
        target,
        scanner,
        component,
        severity,
        status: "needs-review".to_owned(),
        created_at,
        kind,
        details,
        references,
        cvss_vector: input.cvss_vector,
        cvss_score,
        confidence: input.confidence,
        fingerprint: Some(fingerprint),
    })
}

impl AppState {
    fn open(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut connection = Connection::open(path)?;
        #[cfg(unix)]
        if path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        // The CLI and API share the file; wait for a writer instead of failing, and
        // overwrite deleted content so purged evidence does not linger on disk.
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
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
        migrate(&mut connection)?;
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
        self.add_findings(vec![input], None)?.pop().ok_or(ApiError(
            StatusCode::CONFLICT,
            "an identical finding already exists",
        ))
    }

    /// Stores findings in one transaction and returns those that were new. Inputs
    /// whose fingerprint is already stored (or repeated in the batch) are skipped,
    /// which is how repeated scans and re-imports avoid duplicates. If any input is
    /// invalid, nothing is stored.
    fn add_findings(
        &self,
        inputs: Vec<NewFinding>,
        audit_note: Option<&str>,
    ) -> Result<Vec<Finding>, ApiError> {
        if inputs.len() > MAX_IMPORTED_FINDINGS {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "too many findings in one import",
            ));
        }
        let timestamp = now_unix();
        let findings = inputs
            .into_iter()
            .map(|input| prepare_finding(input, timestamp))
            .collect::<Result<Vec<_>, _>>()?;
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let mut stored = Vec::new();
        for finding in findings {
            let references = serde_json::to_string(&finding.references).map_err(storage_error)?;
            let inserted = transaction
                .execute(
                    "INSERT OR IGNORE INTO findings (id, title, target, scanner, component, severity, status, created_at, kind, details, refs, cvss_vector, cvss_score, confidence, fingerprint)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![finding.id, finding.title, finding.target, finding.scanner, finding.component, finding.severity, finding.status, finding.created_at, finding.kind, finding.details, references, finding.cvss_vector, finding.cvss_score, finding.confidence, finding.fingerprint],
                )
                .map_err(storage_error)?;
            if inserted == 1 {
                let detail = match audit_note {
                    Some(note) => format!("scanner {}; {note}", finding.scanner),
                    None => format!("scanner {}", finding.scanner),
                };
                append_audit(&transaction, &finding.id, "created", Some(&detail))
                    .map_err(storage_error)?;
                stored.push(finding);
            }
        }
        transaction.commit().map_err(storage_error)?;
        Ok(stored)
    }

    fn list_findings(&self, limit: u32, offset: u32) -> Result<Vec<Finding>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare(&format!("SELECT {FINDING_COLUMNS} FROM findings ORDER BY created_at DESC, id LIMIT ?1 OFFSET ?2"))
            .map_err(storage_error)?;
        statement
            .query_map(params![limit, offset], read_finding)
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    fn all_findings(&self) -> Result<Vec<Finding>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare(&format!(
                "SELECT {FINDING_COLUMNS} FROM findings ORDER BY created_at DESC, id LIMIT ?1"
            ))
            .map_err(storage_error)?;
        let findings = statement
            .query_map([MAX_EXPORT_FINDINGS as i64 + 1], read_finding)
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)?;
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
                &format!("SELECT {FINDING_COLUMNS} FROM findings WHERE id = ?1"),
                [id],
                read_finding,
            )
            .optional()
            .map_err(storage_error)?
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
        self.set_status(id, &["needs-review"], decision, None)
    }

    /// Moves a finding to `to` if its current status is one of `from`, and audits it.
    fn set_status(
        &self,
        id: &str,
        from: &[&str],
        to: &str,
        detail: Option<&str>,
    ) -> Result<Finding, ApiError> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let current: String = transaction
            .query_row("SELECT status FROM findings WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()
            .map_err(storage_error)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "finding not found"))?;
        if !from.contains(&current.as_str()) {
            return Err(ApiError(
                StatusCode::CONFLICT,
                if from == ["needs-review"] {
                    "finding already reviewed"
                } else {
                    "finding status does not allow this change"
                },
            ));
        }
        transaction
            .execute(
                "UPDATE findings SET status = ?1 WHERE id = ?2",
                params![to, id],
            )
            .map_err(storage_error)?;
        append_audit(&transaction, id, to, detail).map_err(storage_error)?;
        let finding = transaction
            .query_row(
                &format!("SELECT {FINDING_COLUMNS} FROM findings WHERE id = ?1"),
                [id],
                read_finding,
            )
            .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)?;
        Ok(finding)
    }

    /// Records an audit event that does not change the finding's status.
    fn record(&self, finding_id: &str, action: &str, detail: Option<&str>) -> Result<(), ApiError> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        append_audit(&transaction, finding_id, action, detail).map_err(storage_error)?;
        transaction.commit().map_err(storage_error)
    }

    /// Stores a verification result: a reproduced finding gains confidence (at least
    /// 0.9); one that did not reproduce has its confidence halved.
    fn record_verification(&self, finding: &Finding, reproduced: bool) -> Result<(), ApiError> {
        let confidence = finding.confidence.unwrap_or(0.5);
        let (action, confidence) = if reproduced {
            ("verified", confidence.max(0.9))
        } else {
            ("not-reproduced", confidence / 2.0)
        };
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        transaction
            .execute(
                "UPDATE findings SET confidence = ?1 WHERE id = ?2",
                params![confidence, finding.id],
            )
            .map_err(storage_error)?;
        append_audit(
            &transaction,
            &finding.id,
            action,
            Some(&format!("confidence {confidence:.2}")),
        )
        .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)
    }

    fn audit_trail(&self, finding_id: &str) -> Result<Vec<AuditEntry>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT action, detail, created_at FROM audit_log WHERE finding_id = ?1 ORDER BY id")
            .map_err(storage_error)?;
        statement
            .query_map([finding_id], |row| {
                Ok(AuditEntry {
                    action: row.get(0)?,
                    detail: row.get(1)?,
                    created_at: row.get(2)?,
                })
            })
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    /// Recomputes the audit hash chain. Returns the number of entries checked, or
    /// the ID of the first entry whose hash does not match.
    fn verify_audit(&self) -> Result<Result<usize, i64>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT id, finding_id, action, created_at, detail, hash FROM audit_log ORDER BY id")
            .map_err(storage_error)?;
        let mut rows = statement.query([]).map_err(storage_error)?;
        let (mut previous, mut checked) = (String::new(), 0);
        while let Some(row) = rows.next().map_err(storage_error)? {
            let id: i64 = row.get(0).map_err(storage_error)?;
            let detail: Option<String> = row.get(4).map_err(storage_error)?;
            let stored: Option<String> = row.get(5).map_err(storage_error)?;
            let expected = audit_hash(
                &previous,
                &row.get::<_, String>(1).map_err(storage_error)?,
                &row.get::<_, String>(2).map_err(storage_error)?,
                row.get(3).map_err(storage_error)?,
                detail.as_deref(),
            );
            if stored.as_deref() != Some(expected.as_str()) {
                return Ok(Err(id));
            }
            previous = expected;
            checked += 1;
        }
        Ok(Ok(checked))
    }

    /// Findings in disclosure with the time they were first submitted.
    fn submissions(&self) -> Result<Vec<(Finding, i64)>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare(&format!(
                "SELECT {FINDING_COLUMNS}, (SELECT MIN(created_at) FROM audit_log a WHERE a.finding_id = findings.id AND a.action = 'submitted')
                 FROM findings WHERE status IN ('submitted', 'acknowledged', 'fixed') ORDER BY created_at"
            ))
            .map_err(storage_error)?;
        statement
            .query_map([], |row| {
                Ok((read_finding(row)?, row.get::<_, Option<i64>>(15)?))
            })
            .map_err(storage_error)?
            .map(|row| {
                row.map(|(finding, submitted)| {
                    let submitted = submitted.unwrap_or(finding.created_at);
                    (finding, submitted)
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    fn add_evidence(&self, finding_id: &str, contents: &str) -> Result<String, ApiError> {
        let contents = redact(contents);
        if contents.is_empty() || contents.len() > MAX_EVIDENCE_BYTES {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "evidence must be non-empty and at most 256 KiB",
            ));
        }
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM findings WHERE id = ?1)",
                [finding_id],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        if !exists {
            return Err(ApiError(StatusCode::NOT_FOUND, "finding not found"));
        }
        let existing: i64 = transaction
            .query_row(
                "SELECT COALESCE(SUM(length(CAST(contents AS BLOB))), 0) FROM evidence WHERE finding_id = ?1",
                [finding_id],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        if (existing as usize).saturating_add(contents.len()) > MAX_EVIDENCE_PER_FINDING {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "evidence limit is 2 MiB per finding",
            ));
        }
        let id = Uuid::new_v4().to_string();
        transaction
            .execute(
                "INSERT INTO evidence (id, finding_id, contents, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, finding_id, contents, now_unix()],
            )
            .map_err(storage_error)?;
        append_audit(&transaction, finding_id, "evidence-added", Some(&id))
            .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)?;
        Ok(id)
    }

    fn list_evidence(&self, finding_id: &str) -> Result<Vec<(String, i64, i64)>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT id, length(CAST(contents AS BLOB)), created_at FROM evidence WHERE finding_id = ?1 ORDER BY created_at, id")
            .map_err(storage_error)?;
        statement
            .query_map([finding_id], |row| {
                Ok((row.get(0)?, row.get::<_, i64>(1)?, row.get(2)?))
            })
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    fn purge_evidence(&self, finding_id: &str) -> Result<usize, ApiError> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let count = transaction
            .execute("DELETE FROM evidence WHERE finding_id = ?1", [finding_id])
            .map_err(storage_error)?;
        append_audit(
            &transaction,
            finding_id,
            "evidence-purged",
            Some(&format!("{count} records")),
        )
        .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)?;
        Ok(count)
    }

    /// Deletes evidence older than `days` days, auditing each affected finding.
    fn expire_evidence(&self, days: u32) -> Result<usize, ApiError> {
        let cutoff = now_unix() - i64::from(days) * 24 * 60 * 60;
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let affected = transaction
            .prepare("SELECT finding_id, COUNT(*) FROM evidence WHERE created_at < ?1 GROUP BY finding_id")
            .map_err(storage_error)?
            .query_map([cutoff], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)?;
        let count = transaction
            .execute("DELETE FROM evidence WHERE created_at < ?1", [cutoff])
            .map_err(storage_error)?;
        for (finding_id, records) in affected {
            append_audit(
                &transaction,
                &finding_id,
                "evidence-expired",
                Some(&format!("{records} records older than {days} days")),
            )
            .map_err(storage_error)?;
        }
        transaction.commit().map_err(storage_error)?;
        Ok(count)
    }

    fn export_evidence(&self, evidence_id: &str) -> Result<String, ApiError> {
        self.connection()?
            .query_row(
                "SELECT contents FROM evidence WHERE id = ?1",
                [evidence_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_error)?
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

/// Removes credentials before anything is stored: bearer tokens, values assigned to
/// secret-like keys (including quoted JSON keys), passwords in URLs, and every
/// provider format the secret scanner detects.
fn redact(value: &str) -> String {
    static PATTERNS: OnceLock<[Regex; 3]> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*").unwrap(),
            Regex::new(r#"(?i)([A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|credential|jwt|passw(?:or)?d|private[_-]?key|secret|token)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^,\s;&]+)"#).unwrap(),
            Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+@").unwrap(),
        ]
    });
    let redacted = patterns[0].replace_all(value, "$1[REDACTED]");
    let redacted = patterns[1].replace_all(&redacted, "$1[REDACTED]");
    let mut redacted = patterns[2]
        .replace_all(&redacted, "$1[REDACTED]@")
        .into_owned();
    for (_, rule) in scan::secrets::rules() {
        if rule.is_match(&redacted) {
            redacted = rule.replace_all(&redacted, "[REDACTED]").into_owned();
        }
    }
    redacted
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
        kind: row.get(8)?,
        details: row.get(9)?,
        references: serde_json::from_str(&row.get::<_, String>(10)?).unwrap_or_default(),
        cvss_vector: row.get(11)?,
        cvss_score: row.get(12)?,
        confidence: row.get(13)?,
        fingerprint: row.get(14)?,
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

/// Creates a new file readable only by the current user on Unix; exports and
/// report drafts can hold sensitive finding details.
fn write_new_file(path: &std::path::Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents)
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
    let (owner, name) = parse_repository(repository)?;
    Ok(format!(
        "https://github.com/{owner}/{name}/security/advisories/new"
    ))
}

/// Splits `OWNER/REPOSITORY`, allowing only characters GitHub permits so the parts
/// are safe to place in URLs.
fn parse_repository(repository: &str) -> Result<(&str, &str), &'static str> {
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

fn sarif_inputs(contents: &str) -> Result<Vec<NewFinding>, std::io::Error> {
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

async fn get_finding(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let finding = state.get_finding(&id)?;
    let audit = state.audit_trail(&id)?;
    Ok(Json(json!({ "finding": finding, "audit": audit })))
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
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {}", terminal_text(&error.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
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
                kind,
                details,
                references,
                cvss_vector,
            } => {
                let finding = state.add_finding(NewFinding {
                    title,
                    target,
                    scanner,
                    component,
                    severity,
                    kind,
                    details,
                    references,
                    cvss_vector,
                    ..NewFinding::default()
                })?;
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
                    println!("ID | STATUS | SEVERITY | CONFIDENCE | TITLE | TARGET");
                    for finding in findings {
                        println!(
                            "{} | {} | {} | {} | {} | {}",
                            terminal_text(&finding.id),
                            terminal_text(&finding.status),
                            terminal_text(finding.severity.as_deref().unwrap_or("-")),
                            finding
                                .confidence
                                .map_or_else(|| "-".to_owned(), |value| format!("{value:.2}")),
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
            FindingCommand::Show { id } => {
                let finding = state.get_finding(&id)?;
                print_finding(&finding);
                println!("Audit trail:");
                for entry in state.audit_trail(&id)? {
                    println!(
                        "  {} {} {}",
                        date_time(entry.created_at),
                        terminal_text(&entry.action),
                        terminal_text(entry.detail.as_deref().unwrap_or_default())
                    );
                }
            }
            FindingCommand::Verify { id, authorization } => {
                let finding = state.get_finding(&id)?;
                let reproduced = verify_finding(&finding, authorization.as_deref())?;
                state.record_verification(&finding, reproduced)?;
                println!(
                    "{}",
                    if reproduced {
                        "The check reproduced the finding; recorded as verified."
                    } else {
                        "The check did not reproduce the finding; confidence was lowered. Consider reviewing it as false-positive."
                    }
                );
            }
            FindingCommand::Mark { id, status } => {
                let (to, from) = status.transition();
                let finding = state.set_status(&id, from, to, None)?;
                println!(
                    "{} marked {}.",
                    terminal_text(&finding.id),
                    terminal_text(&finding.status)
                );
            }
            FindingCommand::ImportJson { path } => {
                let contents = read_import(&path)?;
                let inputs: Vec<NewFinding> = serde_json::from_str(&contents)?;
                let total = inputs.len();
                let imported = state.add_findings(inputs, Some("JSON import"))?;
                println!(
                    "Imported {} findings; all need review. Skipped {} already stored.",
                    imported.len(),
                    total - imported.len()
                );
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
                let total = inputs.len();
                let imported = state.add_findings(inputs, Some("SARIF import"))?;
                println!(
                    "Imported {} SARIF results; all need review. Skipped {} already stored.",
                    imported.len(),
                    total - imported.len()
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
                state.record(&id, "report-drafted", Some(&output.display().to_string()))?;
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
                state.record(&id, "handoff", Some(&url))?;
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
                EvidenceCommand::Expire { older_than_days } => {
                    let count = state.expire_evidence(older_than_days)?;
                    println!("Deleted {count} evidence records older than {older_than_days} days.");
                }
            },
        },
        Command::Scan { command } => run_scan(&state, command)?,
        Command::Intel { command } => match command {
            IntelCommand::Lookup { id } => {
                for line in intel::lookup(&id)? {
                    println!("{}", terminal_text(&line));
                }
            }
            IntelCommand::Duplicates => {
                let findings = state.all_findings()?;
                let groups = intel::duplicate_groups(&findings);
                if groups.is_empty() {
                    println!("No likely duplicates.");
                }
                for group in groups {
                    println!("Likely the same issue:");
                    for finding in group {
                        println!(
                            "  {} | {} | {}",
                            terminal_text(&finding.id),
                            terminal_text(&finding.status),
                            terminal_text(&finding.title)
                        );
                    }
                }
                println!("Record decisions with `findings review <id> duplicate`.");
            }
        },
        Command::Disclosure { command } => run_disclosure(&state, command)?,
        Command::Audit { command } => match command {
            AuditCommand::Verify => match state.verify_audit()? {
                Ok(count) => println!("Audit chain intact: {count} entries verified."),
                Err(id) => {
                    return Err(std::io::Error::other(format!(
                        "audit entry {id} or an earlier entry was altered or deleted"
                    ))
                    .into());
                }
            },
        },
    }
    Ok(())
}

fn date_time(timestamp: i64) -> String {
    chrono::DateTime::from_timestamp(timestamp, 0)
        .map_or_else(|| timestamp.to_string(), |time| time.to_rfc3339())
}

fn print_finding(finding: &Finding) {
    let optional = |value: Option<&str>| terminal_text(value.unwrap_or("-"));
    println!("ID: {}", terminal_text(&finding.id));
    println!("Title: {}", terminal_text(&finding.title));
    println!("Status: {}", terminal_text(&finding.status));
    println!("Kind: {}", terminal_text(&finding.kind));
    println!("Target: {}", terminal_text(&finding.target));
    println!("Scanner: {}", terminal_text(&finding.scanner));
    println!("Component: {}", optional(finding.component.as_deref()));
    println!("Severity: {}", optional(finding.severity.as_deref()));
    if let (Some(vector), Some(score)) = (&finding.cvss_vector, finding.cvss_score) {
        println!("CVSS: {score:.1} {}", terminal_text(vector));
    }
    println!(
        "Confidence: {}",
        finding
            .confidence
            .map_or_else(|| "-".to_owned(), |value| format!("{value:.2}"))
    );
    println!(
        "References: {}",
        terminal_text(&finding.references.join(", "))
    );
    println!("Details: {}", optional(finding.details.as_deref()));
}

/// Stores scan results in batches, dropping findings below `min_confidence`.
fn store_scan(
    state: &AppState,
    findings: Vec<NewFinding>,
    min_confidence: f64,
    note: &str,
) -> Result<(), ApiError> {
    let found = findings.len();
    let kept = findings
        .into_iter()
        .filter(|finding| {
            finding
                .confidence
                .is_none_or(|value| value >= min_confidence)
        })
        .collect::<Vec<_>>();
    let filtered = found - kept.len();
    let candidates = kept.len();
    let mut stored = 0;
    let mut batch = Vec::new();
    for finding in kept {
        batch.push(finding);
        if batch.len() == MAX_STORE_BATCH {
            stored += state
                .add_findings(std::mem::take(&mut batch), Some(note))?
                .len();
        }
    }
    stored += state.add_findings(batch, Some(note))?.len();
    println!(
        "Stored {stored} new findings for review; skipped {} already stored and {filtered} below --min-confidence.",
        candidates - stored
    );
    Ok(())
}

fn run_scan(state: &AppState, command: ScanCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ScanCommand::Repo {
            path,
            tools,
            semgrep_config,
            offline,
            min_confidence,
        } => {
            let mut findings = Vec::new();
            let mut failures = Vec::new();
            let sources = scan::dependency_sources(&path)?;
            let packages = sources
                .iter()
                .map(|source| source.packages.len())
                .sum::<usize>();
            println!(
                "Found {} lockfiles listing {packages} packages.",
                sources.len()
            );
            if offline {
                println!("Skipped OSV lookups (--offline).");
            } else if packages > 0 {
                match deps::scan(&sources) {
                    Ok(found) => {
                        println!("OSV: {} vulnerable dependency findings.", found.len());
                        findings.extend(found);
                    }
                    Err(error) => failures.push(format!("OSV: {error}")),
                }
            }
            match scan::secrets::scan(&path) {
                Ok(found) => {
                    println!("Secret patterns: {} matches.", found.len());
                    findings.extend(found);
                }
                Err(error) => failures.push(format!("secret scan: {error}")),
            }
            for tool in tools {
                match scan::tools::scan(tool, &path, &semgrep_config) {
                    Ok(found) => {
                        println!("{tool:?}: {} findings.", found.len());
                        findings.extend(found);
                    }
                    Err(error) => failures.push(format!("{tool:?}: {error}")),
                }
            }
            // Keep what succeeded, then report every stage that failed.
            store_scan(state, findings, min_confidence, "repository scan")?;
            if !failures.is_empty() {
                return Err(std::io::Error::other(terminal_text(&failures.join("; "))).into());
            }
        }
        ScanCommand::Site {
            url,
            authorization,
            min_confidence,
        } => {
            let authorization_file = load_authorization(&authorization)?;
            let findings = scan::web::scan(&authorization_file, &url, Utc::now().date_naive())?;
            let note = format!("authorization {}", authorization.display());
            store_scan(state, findings, min_confidence, &note)?;
        }
        ScanCommand::Host { min_confidence } => {
            let sources = deps::installed_packages();
            for source in &sources {
                println!("{}: {} packages.", source.target, source.packages.len());
            }
            if sources.is_empty() {
                println!("No supported package managers (pip, npm, cargo) were found.");
                return Ok(());
            }
            store_scan(state, deps::scan(&sources)?, min_confidence, "host scan")?;
        }
    }
    Ok(())
}

/// Re-runs the check that produced a finding and reports whether its fingerprint
/// reappears. External-tool findings are re-checked by running the tool again.
fn verify_finding(
    finding: &Finding,
    authorization: Option<&std::path::Path>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let findings = match finding.scanner.as_str() {
        "osv" => {
            let package = finding
                .component
                .as_deref()
                .and_then(deps::Package::from_component)
                .ok_or_else(|| std::io::Error::other("finding has no package component"))?;
            deps::scan(&[deps::Source {
                target: finding.target.clone(),
                location: finding.target.clone(),
                packages: vec![package],
            }])?
        }
        "bugraiser-secrets" => scan::secrets::scan(std::path::Path::new(&finding.target))?,
        "bugraiser-web" => {
            let path = authorization.ok_or_else(|| {
                std::io::Error::other("website findings need --authorization to re-check")
            })?;
            scan::web::scan(
                &load_authorization(path)?,
                &finding.target,
                Utc::now().date_naive(),
            )?
        }
        _ => {
            return Err(std::io::Error::other(
                "automatic verification covers osv, bugraiser-secrets, and bugraiser-web findings; re-run other tools and re-import, or verify manually",
            )
            .into());
        }
    };
    Ok(findings
        .iter()
        .filter_map(|candidate| candidate.fingerprint.as_deref())
        .any(|fingerprint| finding.fingerprint.as_deref() == Some(fingerprint)))
}

fn run_disclosure(
    state: &AppState,
    command: DisclosureCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        DisclosureCommand::Route {
            id,
            repository,
            site,
        } => {
            let finding = state.get_finding(&id)?;
            let repository = repository
                .as_deref()
                .map(parse_repository)
                .transpose()
                .map_err(std::io::Error::other)?;
            if repository.is_none() && site.is_none() {
                return Err(std::io::Error::other("give --repository, --site, or both").into());
            }
            let (routes, notes) = disclosure::discover(&finding, repository, site.as_deref())?;
            println!("Reporting channels, in disclosure-policy order:");
            for (index, route) in routes.iter().enumerate() {
                println!(
                    "{}. {} -> {} (from {})",
                    index + 1,
                    terminal_text(route.channel),
                    terminal_text(&route.destination),
                    terminal_text(&route.source)
                );
            }
            for note in notes {
                println!("Note: {}", terminal_text(&note));
            }
            state.record(
                &id,
                "route-discovered",
                Some(&format!("{} channels", routes.len())),
            )?;
        }
        DisclosureCommand::Duplicates { id, repository } => {
            let finding = state.get_finding(&id)?;
            let repository = parse_repository(&repository).map_err(std::io::Error::other)?;
            let matches = disclosure::existing_reports(repository, &finding)?;
            if matches.is_empty() {
                println!("No existing advisories or issues matched.");
            }
            for line in &matches {
                println!("{}", terminal_text(line));
            }
            state.record(
                &id,
                "duplicate-check",
                Some(&format!("{} possible matches", matches.len())),
            )?;
        }
        DisclosureCommand::Raise {
            id,
            channel,
            report,
            repository,
            to,
            output,
            confirm,
        } => {
            let finding = state.get_finding(&id)?;
            disclosure::check_channel(&finding, channel)?;
            let report = disclosure::reviewed_report(&read_limited_file(
                &report,
                MAX_REPORT_BYTES,
                "report exceeds 1 MiB",
            )?)?;
            let report = redact(&report);
            let repository = repository
                .as_deref()
                .map(parse_repository)
                .transpose()
                .map_err(std::io::Error::other)?;
            let destination = match channel {
                Channel::GithubPrivate | Channel::GithubIssue => {
                    let (owner, name) = repository.ok_or_else(|| {
                        std::io::Error::other("--repository is required for GitHub channels")
                    })?;
                    format!("{owner}/{name}")
                }
                Channel::Email => to
                    .clone()
                    .ok_or_else(|| std::io::Error::other("--to is required for email"))?,
            };
            if !confirm {
                println!("Dry run: nothing was sent.");
                println!(
                    "Channel: {channel:?}\nDestination: {}\n",
                    terminal_text(&destination)
                );
                println!("{}", terminal_text(&report).replace("\\n", "\n"));
                println!("\nRe-run with --confirm to send exactly this report.");
                return Ok(());
            }
            match (channel, repository) {
                (Channel::GithubPrivate, Some(repository)) => {
                    let url = disclosure::submit_github_private(repository, &finding, &report)?;
                    state.set_status(
                        &id,
                        &["approved"],
                        "submitted",
                        Some(&format!("github-private {url}")),
                    )?;
                    println!("Submitted privately: {}", terminal_text(&url));
                }
                (Channel::GithubIssue, Some(repository)) => {
                    let url = disclosure::submit_github_issue(repository, &finding, &report)?;
                    state.set_status(
                        &id,
                        &["approved"],
                        "submitted",
                        Some(&format!("github-issue {url}")),
                    )?;
                    println!("Opened issue: {}", terminal_text(&url));
                }
                _ => {
                    let output = output.ok_or_else(|| {
                        std::io::Error::other("--output is required for the email draft")
                    })?;
                    let draft = disclosure::email_draft(&destination, &finding, &report)?;
                    write_new_file(&output, draft.as_bytes())?;
                    state.record(&id, "email-drafted", Some(&destination))?;
                    println!(
                        "Wrote an unsent email to {}. Send it from your mail client, then run `findings mark {} submitted`.",
                        terminal_text(&output.display().to_string()),
                        terminal_text(&id)
                    );
                }
            }
        }
        DisclosureCommand::Status => {
            let submissions = state.submissions()?;
            if submissions.is_empty() {
                println!("No findings are in disclosure.");
            }
            let now = now_unix();
            let date = |timestamp: i64| {
                chrono::DateTime::from_timestamp(timestamp, 0)
                    .map_or_else(|| "?".to_owned(), |time| time.date_naive().to_string())
            };
            for (finding, submitted_at) in submissions {
                let (follow_up, deadline) = disclosure::deadlines(submitted_at, &finding.status);
                let follow_up = follow_up.map_or_else(String::new, |due| {
                    format!(
                        " | follow up {}{}",
                        date(due),
                        if due < now { " (OVERDUE)" } else { "" }
                    )
                });
                println!(
                    "{} | {} | submitted {}{follow_up} | disclose after {}{} | {}",
                    terminal_text(&finding.id),
                    terminal_text(&finding.status),
                    date(submitted_at),
                    date(deadline),
                    if deadline < now {
                        " (deadline passed)"
                    } else {
                        ""
                    },
                    terminal_text(&finding.title)
                );
            }
        }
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
        .route("/api/v1/findings/{id}", get(get_finding))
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
                ..NewFinding::default()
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
                    ..NewFinding::default()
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
                ..NewFinding::default()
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
                    ..NewFinding::default()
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
    fn bulk_import_rejects_every_record_if_one_is_invalid() {
        let state = AppState::open(":memory:").unwrap();
        let result = state.add_findings(
            vec![
                NewFinding {
                    title: "Valid finding".to_owned(),
                    target: "local/project".to_owned(),
                    scanner: "manual".to_owned(),
                    component: None,
                    severity: None,
                    ..NewFinding::default()
                },
                NewFinding {
                    title: " ".to_owned(),
                    target: "local/project".to_owned(),
                    scanner: "manual".to_owned(),
                    component: None,
                    severity: None,
                    ..NewFinding::default()
                },
            ],
            None,
        );
        assert!(matches!(result, Err(ApiError(StatusCode::BAD_REQUEST, _))));
        assert!(state.list_findings(50, 0).unwrap().is_empty());
    }

    fn manual(title: &str) -> NewFinding {
        NewFinding {
            title: title.to_owned(),
            target: "local/project".to_owned(),
            scanner: "manual".to_owned(),
            ..NewFinding::default()
        }
    }

    #[test]
    fn upgrades_existing_databases_in_place() {
        let path = std::env::temp_dir().join(format!("bugraiser-{}.db", Uuid::new_v4()));
        {
            let connection = Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE findings (id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL, scanner TEXT NOT NULL, component TEXT, severity TEXT, status TEXT NOT NULL, created_at INTEGER NOT NULL);
                     CREATE TABLE audit_log (id INTEGER PRIMARY KEY, finding_id TEXT NOT NULL, action TEXT NOT NULL, created_at INTEGER NOT NULL);
                     INSERT INTO findings VALUES ('a', 'Old', 'repo', 'manual', NULL, NULL, 'needs-review', 1);
                     INSERT INTO findings VALUES ('b', 'Old', 'repo', 'manual', NULL, NULL, 'needs-review', 2);
                     INSERT INTO audit_log (finding_id, action, created_at) VALUES ('a', 'created', 1), ('b', 'created', 2);",
                )
                .unwrap();
        }
        let state = AppState::open(path.to_str().unwrap()).unwrap();
        let first = state.get_finding("a").unwrap();
        assert_eq!(first.kind, "vulnerability");
        assert!(first.fingerprint.is_some());
        // The exact duplicate keeps no fingerprint instead of breaking the unique index.
        assert!(state.get_finding("b").unwrap().fingerprint.is_none());
        assert_eq!(state.verify_audit().unwrap(), Ok(2));
        assert!(matches!(
            state.add_finding(NewFinding {
                title: "Old".to_owned(),
                target: "repo".to_owned(),
                ..manual("x")
            }),
            Err(ApiError(StatusCode::CONFLICT, _))
        ));
        drop(state);
        // Opening again must not re-run the migration.
        drop(AppState::open(path.to_str().unwrap()).unwrap());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn repeated_findings_are_skipped_by_fingerprint() {
        let state = AppState::open(":memory:").unwrap();
        state.add_finding(manual("Same")).unwrap();
        assert!(matches!(
            state.add_finding(manual("Same")),
            Err(ApiError(StatusCode::CONFLICT, _))
        ));
        let stored = state
            .add_findings(vec![manual("New"), manual("New"), manual("Same")], None)
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(state.list_findings(50, 0).unwrap().len(), 2);
    }

    #[test]
    fn audit_chain_detects_edits_and_deletions() {
        let state = AppState::open(":memory:").unwrap();
        let finding = state.add_finding(manual("Chain")).unwrap();
        state.decide_finding(&finding.id, "approved").unwrap();
        state.record(&finding.id, "handoff", Some("url")).unwrap();
        assert_eq!(state.verify_audit().unwrap(), Ok(3));
        state
            .connection()
            .unwrap()
            .execute("UPDATE audit_log SET action = 'rejected' WHERE id = 2", [])
            .unwrap();
        assert_eq!(state.verify_audit().unwrap(), Err(2));
        state
            .connection()
            .unwrap()
            .execute("UPDATE audit_log SET action = 'approved' WHERE id = 2", [])
            .unwrap();
        state
            .connection()
            .unwrap()
            .execute("DELETE FROM audit_log WHERE id = 2", [])
            .unwrap();
        assert_eq!(state.verify_audit().unwrap(), Err(3));
    }

    #[test]
    fn disclosure_lifecycle_only_moves_forward_from_approval() {
        let state = AppState::open(":memory:").unwrap();
        let id = state.add_finding(manual("Lifecycle")).unwrap().id;
        let (to, from) = Progress::Submitted.transition();
        assert!(matches!(
            state.set_status(&id, from, to, None),
            Err(ApiError(StatusCode::CONFLICT, _))
        ));
        state.decide_finding(&id, "approved").unwrap();
        for progress in [
            Progress::Submitted,
            Progress::Acknowledged,
            Progress::Fixed,
            Progress::Disclosed,
        ] {
            let (to, from) = progress.transition();
            assert_eq!(state.set_status(&id, from, to, None).unwrap().status, to);
        }
        let (to, from) = Progress::Acknowledged.transition();
        assert!(state.set_status(&id, from, to, None).is_err());
        assert_eq!(
            state
                .audit_trail(&id)
                .unwrap()
                .iter()
                .map(|entry| entry.action.as_str())
                .collect::<Vec<_>>(),
            [
                "created",
                "approved",
                "submitted",
                "acknowledged",
                "fixed",
                "disclosed"
            ]
        );
    }

    #[test]
    fn scanner_fields_are_validated_and_scored() {
        let state = AppState::open(":memory:").unwrap();
        let finding = state
            .add_finding(NewFinding {
                cvss_vector: Some(
                    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N".to_owned(),
                ),
                references: vec!["CVE-2021-23337".to_owned()],
                confidence: Some(0.9),
                ..manual("Scored")
            })
            .unwrap();
        assert_eq!(finding.cvss_score, Some(9.3));
        assert_eq!(finding.severity.as_deref(), Some("critical"));
        let stored = state.get_finding(&finding.id).unwrap();
        assert_eq!(stored.references, ["CVE-2021-23337"]);
        for invalid in [
            NewFinding {
                kind: Some("exploit".to_owned()),
                ..manual("a")
            },
            NewFinding {
                confidence: Some(1.5),
                ..manual("b")
            },
            NewFinding {
                cvss_vector: Some("CVSS:4.0/AV:Q".to_owned()),
                ..manual("c")
            },
            // Redaction lengthens the title past the limit, so it is rejected.
            manual(&format!("{} token=a", "x".repeat(MAX_FIELD_CHARS - 8))),
        ] {
            assert!(matches!(
                state.add_finding(invalid),
                Err(ApiError(StatusCode::BAD_REQUEST, _))
            ));
        }
    }

    #[test]
    fn redacts_formats_found_in_the_audit() {
        let input = r#"{"password":"hunter2"} AWS_SECRET_ACCESS_KEY=abc123 https://admin:pa55@example.com/ ASIA1234567890ABCDEF eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASC
-----END PRIVATE KEY-----"#;
        let output = redact(input);
        for secret in [
            "hunter2",
            "abc123",
            "pa55",
            "ASIA1234567890ABCDEF",
            "eyJhbGci",
            "MIIEvQ",
        ] {
            assert!(!output.contains(secret), "{secret} leaked: {output}");
        }
        assert!(output.contains("https://admin:[REDACTED]@example.com/"));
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
    fn sarif_export_round_trips_without_duplicates() {
        let state = AppState::open(":memory:").unwrap();
        state
            .add_finding(NewFinding {
                component: Some("lodash@4.17.15".to_owned()),
                severity: Some("high".to_owned()),
                references: vec!["CVE-2021-23337".to_owned()],
                ..manual("Round trip")
            })
            .unwrap();
        let exported = sarif_export(&state.all_findings().unwrap()).unwrap();
        let inputs = sarif_inputs(std::str::from_utf8(&exported).unwrap()).unwrap();
        assert_eq!(inputs[0].scanner, "manual");
        assert_eq!(inputs[0].severity.as_deref(), Some("high"));
        assert_eq!(inputs[0].component.as_deref(), Some("lodash@4.17.15"));
        assert_eq!(inputs[0].references, ["CVE-2021-23337"]);
        assert!(state.add_findings(inputs, None).unwrap().is_empty());

        let fresh = AppState::open(":memory:").unwrap();
        let inputs = sarif_inputs(std::str::from_utf8(&exported).unwrap()).unwrap();
        assert_eq!(fresh.add_findings(inputs, None).unwrap().len(), 1);
    }

    #[test]
    fn evidence_quota_counts_bytes_and_old_evidence_expires() {
        let state = AppState::open(":memory:").unwrap();
        let id = state.add_finding(manual("Evidence bytes")).unwrap().id;
        state.add_evidence(&id, &"é".repeat(100)).unwrap();
        assert_eq!(state.list_evidence(&id).unwrap()[0].1, 200);
        state
            .connection()
            .unwrap()
            .execute("UPDATE evidence SET created_at = 0", [])
            .unwrap();
        state.add_evidence(&id, "recent").unwrap();
        assert_eq!(state.expire_evidence(30).unwrap(), 1);
        assert_eq!(state.list_evidence(&id).unwrap().len(), 1);
        assert!(
            state
                .audit_trail(&id)
                .unwrap()
                .iter()
                .any(|entry| entry.action == "evidence-expired")
        );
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
