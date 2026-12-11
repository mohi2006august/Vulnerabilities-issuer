//! SQLite storage: findings, evidence, API users, schema migrations, and the
//! hash-chained audit log.

use std::{
    env,
    sync::{Arc, Mutex},
};

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use clap::ValueEnum;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{crypto, intel, now_unix, redact::redact, valid_text};

pub(crate) const MAX_DETAILS_CHARS: usize = 16_000;
pub(crate) const MAX_REFERENCES: usize = 50;
pub(crate) const API_REQUESTS_PER_MINUTE: u32 = 120;
pub(crate) const FINDING_KINDS: [&str; 3] = ["vulnerability", "hardening", "bug"];
pub(crate) const FINDING_COLUMNS: &str = "id, title, target, scanner, component, severity, status, created_at, kind, details, refs, cvss_vector, cvss_score, confidence, fingerprint";
pub(crate) const MAX_IMPORTED_FINDINGS: usize = 5_000;
pub(crate) const MAX_EXPORT_FINDINGS: usize = 50_000;
pub(crate) const MAX_EVIDENCE_BYTES: usize = 256 * 1024;
pub(crate) const MAX_EVIDENCE_PER_FINDING: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) connection: Arc<Mutex<Connection>>,
    pub(crate) api_token: Option<Arc<str>>,
    /// Who audit entries are attributed to: the OS user for the CLI, the API user
    /// for API requests.
    pub(crate) actor: Arc<str>,
    /// Seals new evidence and opens sealed evidence; from `BUGRAISER_EVIDENCE_KEY`.
    pub(crate) evidence_key: Option<Arc<aws_lc_rs::aead::LessSafeKey>>,
    pub(crate) rate_limits:
        Arc<Mutex<std::collections::HashMap<String, (std::time::Instant, u32)>>>,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(crate) enum Role {
    /// Read findings and audit trails.
    Viewer,
    /// Also add findings and record review decisions.
    Reviewer,
}

/// A finding before storage. Optional fields are filled by scanners or imports;
/// `fingerprint` defaults to a hash of scanner, target, component, and title.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct NewFinding {
    pub(crate) title: String,
    pub(crate) target: String,
    pub(crate) scanner: String,
    pub(crate) component: Option<String>,
    pub(crate) severity: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) details: Option<String>,
    #[serde(default)]
    pub(crate) references: Vec<String>,
    pub(crate) cvss_vector: Option<String>,
    pub(crate) confidence: Option<f64>,
    pub(crate) fingerprint: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct Finding {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) target: String,
    pub(crate) scanner: String,
    pub(crate) component: Option<String>,
    pub(crate) severity: Option<String>,
    pub(crate) status: String,
    pub(crate) created_at: i64,
    pub(crate) kind: String,
    pub(crate) details: Option<String>,
    pub(crate) references: Vec<String>,
    pub(crate) cvss_vector: Option<String>,
    pub(crate) cvss_score: Option<f64>,
    pub(crate) confidence: Option<f64>,
    pub(crate) fingerprint: Option<String>,
}

/// Result of recomputing the audit hash chain.
#[derive(Debug, PartialEq)]
pub(crate) enum AuditCheck {
    Intact {
        entries: usize,
        head: String,
    },
    /// The first entry whose hash does not match.
    Altered(i64),
    /// The chain is consistent but no longer contains the anchor recorded earlier,
    /// so it was rewritten.
    AnchorMissing,
}

/// The evidence encryption key, if `BUGRAISER_EVIDENCE_KEY` is set.
pub(crate) fn evidence_key() -> Result<Option<aws_lc_rs::aead::LessSafeKey>, ApiError> {
    env::var("BUGRAISER_EVIDENCE_KEY")
        .ok()
        .filter(|key| !key.is_empty())
        .map(|key| crypto::parse_key(&key))
        .transpose()
        .map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "BUGRAISER_EVIDENCE_KEY must be 64 hexadecimal characters",
            )
        })
}

pub(crate) struct ApiUser {
    pub(crate) name: String,
    pub(crate) role: String,
    pub(crate) created_at: i64,
    pub(crate) revoked_at: Option<i64>,
}

#[derive(Serialize)]
pub(crate) struct AuditEntry {
    pub(crate) action: String,
    pub(crate) detail: Option<String>,
    pub(crate) created_at: i64,
    pub(crate) actor: Option<String>,
}

#[derive(Debug)]
pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) &'static str);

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

pub(crate) fn storage_error<E>(_: E) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable")
}

/// Entries written before actors were recorded hash without the actor, so older
/// chains still verify.
pub(crate) fn audit_hash(
    previous: &str,
    finding_id: &str,
    action: &str,
    created_at: i64,
    detail: Option<&str>,
    actor: Option<&str>,
) -> String {
    let created_at = created_at.to_string();
    let mut parts = vec![
        previous,
        finding_id,
        action,
        &created_at,
        detail.unwrap_or_default(),
    ];
    parts.extend(actor);
    intel::fingerprint(&parts)
}

/// Appends an audit entry chained to the previous one by SHA-256, so editing or
/// deleting an entry is detectable with `audit verify`. Call inside a write
/// transaction.
pub(crate) fn append_audit(
    connection: &Connection,
    actor: &str,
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
    let hash = audit_hash(
        &previous,
        finding_id,
        action,
        created_at,
        detail.as_deref(),
        Some(actor),
    );
    connection.execute(
        "INSERT INTO audit_log (finding_id, action, created_at, detail, hash, actor) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![finding_id, action, created_at, detail, hash, actor],
    )?;
    Ok(())
}

/// Adds the columns scanners and disclosure need, the fingerprint index used for
/// deduplication, and the audit hash chain. Databases created by earlier versions
/// are upgraded in place.
pub(crate) fn migrate(connection: &mut Connection) -> rusqlite::Result<()> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 1 {
        migrate_to_v1(connection)?;
    }
    if version < 2 {
        // API users for role checks, and the actor of each audit entry.
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(
            "CREATE TABLE api_users (
                 name TEXT PRIMARY KEY,
                 role TEXT NOT NULL,
                 token_hash TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL,
                 revoked_at INTEGER
             );
             ALTER TABLE audit_log ADD COLUMN actor TEXT;
             PRAGMA user_version = 2;",
        )?;
        transaction.commit()?;
    }
    Ok(())
}

pub(crate) fn migrate_to_v1(connection: &mut Connection) -> rusqlite::Result<()> {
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
        previous = audit_hash(&previous, &finding_id, &action, created_at, None, None);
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
pub(crate) fn prepare_finding(input: NewFinding, created_at: i64) -> Result<Finding, ApiError> {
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
    pub(crate) fn open(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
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
        let user = env::var("USERNAME")
            .or_else(|_| env::var("USER"))
            .unwrap_or_default();
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            api_token: None,
            actor: Arc::from(format!("cli:{user}").trim_end_matches(':')),
            evidence_key: None,
            rate_limits: Arc::default(),
        })
    }

    pub(crate) fn connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ApiError> {
        self.connection
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "storage unavailable"))
    }

    pub(crate) fn with_api_token(mut self, token: Arc<str>) -> Self {
        self.api_token = Some(token);
        self
    }

    pub(crate) fn with_actor(&self, actor: &str) -> Self {
        Self {
            actor: Arc::from(actor),
            ..self.clone()
        }
    }

    /// Counts a request against the actor's per-minute budget.
    pub(crate) fn within_rate_limit(&self, actor: &str) -> bool {
        let Ok(mut limits) = self.rate_limits.lock() else {
            return false;
        };
        let now = std::time::Instant::now();
        let window = limits.entry(actor.to_owned()).or_insert((now, 0));
        if now.duration_since(window.0) >= std::time::Duration::from_secs(60) {
            *window = (now, 0);
        }
        window.1 += 1;
        window.1 <= API_REQUESTS_PER_MINUTE
    }

    /// Creates an API user and returns their token. Only its SHA-256 is stored.
    pub(crate) fn add_user(
        &self,
        name: &str,
        role: Role,
    ) -> Result<String, Box<dyn std::error::Error>> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@".contains(&byte))
        {
            return Err(std::io::Error::other(
                "user names are 1-64 letters, digits, '-', '_', '.', or '@'",
            )
            .into());
        }
        let token = crypto::random_hex(32)?;
        let role = if role == Role::Reviewer {
            "reviewer"
        } else {
            "viewer"
        };
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let inserted = transaction
            .execute(
                "INSERT OR IGNORE INTO api_users (name, role, token_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![name, role, intel::fingerprint(&[&token]), now_unix()],
            )
            .map_err(storage_error)?;
        if inserted == 0 {
            return Err(std::io::Error::other("a user with that name already exists").into());
        }
        transaction.commit().map_err(storage_error)?;
        Ok(token)
    }

    pub(crate) fn list_users(&self) -> Result<Vec<ApiUser>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT name, role, created_at, revoked_at FROM api_users ORDER BY name")
            .map_err(storage_error)?;
        statement
            .query_map([], |row| {
                Ok(ApiUser {
                    name: row.get(0)?,
                    role: row.get(1)?,
                    created_at: row.get(2)?,
                    revoked_at: row.get(3)?,
                })
            })
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    pub(crate) fn revoke_user(&self, name: &str) -> Result<bool, ApiError> {
        Ok(self
            .connection()?
            .execute(
                "UPDATE api_users SET revoked_at = ?1 WHERE name = ?2 AND revoked_at IS NULL",
                params![now_unix(), name],
            )
            .map_err(storage_error)?
            == 1)
    }

    /// The name and role of the active user holding `token`.
    pub(crate) fn user_for_token(&self, token: &str) -> Result<Option<(String, Role)>, ApiError> {
        self.connection()?
            .query_row(
                "SELECT name, role FROM api_users WHERE token_hash = ?1 AND revoked_at IS NULL",
                [intel::fingerprint(&[token])],
                |row| {
                    let role: String = row.get(1)?;
                    Ok((
                        row.get(0)?,
                        if role == "reviewer" {
                            Role::Reviewer
                        } else {
                            Role::Viewer
                        },
                    ))
                },
            )
            .optional()
            .map_err(storage_error)
    }

    pub(crate) fn add_finding(&self, input: NewFinding) -> Result<Finding, ApiError> {
        self.add_findings(vec![input], None)?.pop().ok_or(ApiError(
            StatusCode::CONFLICT,
            "an identical finding already exists",
        ))
    }

    /// Stores findings in one transaction and returns those that were new. Inputs
    /// whose fingerprint is already stored (or repeated in the batch) are skipped,
    /// which is how repeated scans and re-imports avoid duplicates. If any input is
    /// invalid, nothing is stored.
    pub(crate) fn add_findings(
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
                append_audit(
                    &transaction,
                    &self.actor,
                    &finding.id,
                    "created",
                    Some(&detail),
                )
                .map_err(storage_error)?;
                stored.push(finding);
            }
        }
        transaction.commit().map_err(storage_error)?;
        Ok(stored)
    }

    pub(crate) fn list_findings(&self, limit: u32, offset: u32) -> Result<Vec<Finding>, ApiError> {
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

    pub(crate) fn all_findings(&self) -> Result<Vec<Finding>, ApiError> {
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

    pub(crate) fn get_finding(&self, id: &str) -> Result<Finding, ApiError> {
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

    pub(crate) fn decide_finding(&self, id: &str, decision: &str) -> Result<Finding, ApiError> {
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
    pub(crate) fn set_status(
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
        append_audit(&transaction, &self.actor, id, to, detail).map_err(storage_error)?;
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
    pub(crate) fn record(
        &self,
        finding_id: &str,
        action: &str,
        detail: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        append_audit(&transaction, &self.actor, finding_id, action, detail)
            .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)
    }

    /// Stores a verification result: a reproduced finding gains confidence (at least
    /// 0.9); one that did not reproduce has its confidence halved.
    pub(crate) fn record_verification(
        &self,
        finding: &Finding,
        reproduced: bool,
    ) -> Result<(), ApiError> {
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
            &self.actor,
            &finding.id,
            action,
            Some(&format!("confidence {confidence:.2}")),
        )
        .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)
    }

    pub(crate) fn audit_trail(&self, finding_id: &str) -> Result<Vec<AuditEntry>, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT action, detail, created_at, actor FROM audit_log WHERE finding_id = ?1 ORDER BY id")
            .map_err(storage_error)?;
        statement
            .query_map([finding_id], |row| {
                Ok(AuditEntry {
                    action: row.get(0)?,
                    detail: row.get(1)?,
                    created_at: row.get(2)?,
                    actor: row.get(3)?,
                })
            })
            .map_err(storage_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage_error)
    }

    /// Recomputes the audit hash chain. Returns the number of entries checked, or
    /// the ID of the first entry whose hash does not match.
    pub(crate) fn verify_audit(&self, anchor: Option<&str>) -> Result<AuditCheck, ApiError> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT id, finding_id, action, created_at, detail, hash, actor FROM audit_log ORDER BY id")
            .map_err(storage_error)?;
        let mut rows = statement.query([]).map_err(storage_error)?;
        let (mut previous, mut entries, mut anchor_seen) = (String::new(), 0, anchor.is_none());
        while let Some(row) = rows.next().map_err(storage_error)? {
            let id: i64 = row.get(0).map_err(storage_error)?;
            let detail: Option<String> = row.get(4).map_err(storage_error)?;
            let stored: Option<String> = row.get(5).map_err(storage_error)?;
            let actor: Option<String> = row.get(6).map_err(storage_error)?;
            let expected = audit_hash(
                &previous,
                &row.get::<_, String>(1).map_err(storage_error)?,
                &row.get::<_, String>(2).map_err(storage_error)?,
                row.get(3).map_err(storage_error)?,
                detail.as_deref(),
                actor.as_deref(),
            );
            if stored.as_deref() != Some(expected.as_str()) {
                return Ok(AuditCheck::Altered(id));
            }
            anchor_seen |= anchor == Some(expected.as_str());
            previous = expected;
            entries += 1;
        }
        Ok(if anchor_seen {
            AuditCheck::Intact {
                entries,
                head: previous,
            }
        } else {
            AuditCheck::AnchorMissing
        })
    }

    /// Findings in disclosure with the time they were first submitted.
    pub(crate) fn submissions(&self) -> Result<Vec<(Finding, i64)>, ApiError> {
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

    /// Stores redacted evidence, sealed with AES-256-GCM when
    /// `BUGRAISER_EVIDENCE_KEY` is set.
    pub(crate) fn add_evidence(
        &self,
        finding_id: &str,
        contents: &str,
    ) -> Result<String, ApiError> {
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
        let stored = match &self.evidence_key {
            Some(key) => rusqlite::types::Value::Blob(
                crypto::seal(key, finding_id, contents.as_bytes()).map_err(storage_error)?,
            ),
            None => rusqlite::types::Value::Text(contents),
        };
        transaction
            .execute(
                "INSERT INTO evidence (id, finding_id, contents, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, finding_id, stored, now_unix()],
            )
            .map_err(storage_error)?;
        append_audit(
            &transaction,
            &self.actor,
            finding_id,
            "evidence-added",
            Some(&id),
        )
        .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)?;
        Ok(id)
    }

    pub(crate) fn list_evidence(
        &self,
        finding_id: &str,
    ) -> Result<Vec<(String, i64, i64)>, ApiError> {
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

    pub(crate) fn purge_evidence(&self, finding_id: &str) -> Result<usize, ApiError> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        let count = transaction
            .execute("DELETE FROM evidence WHERE finding_id = ?1", [finding_id])
            .map_err(storage_error)?;
        append_audit(
            &transaction,
            &self.actor,
            finding_id,
            "evidence-purged",
            Some(&format!("{count} records")),
        )
        .map_err(storage_error)?;
        transaction.commit().map_err(storage_error)?;
        Ok(count)
    }

    /// Deletes evidence older than `days` days, auditing each affected finding.
    pub(crate) fn expire_evidence(&self, days: u32) -> Result<usize, ApiError> {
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
                &self.actor,
                &finding_id,
                "evidence-expired",
                Some(&format!("{records} records older than {days} days")),
            )
            .map_err(storage_error)?;
        }
        transaction.commit().map_err(storage_error)?;
        Ok(count)
    }

    pub(crate) fn export_evidence(&self, evidence_id: &str) -> Result<String, ApiError> {
        let (finding_id, contents): (String, rusqlite::types::Value) = self
            .connection()?
            .query_row(
                "SELECT finding_id, contents FROM evidence WHERE id = ?1",
                [evidence_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage_error)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "evidence not found"))?;
        match contents {
            rusqlite::types::Value::Text(text) => Ok(text),
            rusqlite::types::Value::Blob(sealed) if crypto::is_sealed(&sealed) => {
                let key = self.evidence_key.as_deref().ok_or(ApiError(
                    StatusCode::BAD_REQUEST,
                    "this evidence is encrypted; set BUGRAISER_EVIDENCE_KEY",
                ))?;
                let plaintext = crypto::open(key, &finding_id, &sealed).map_err(|_| {
                    ApiError(
                        StatusCode::BAD_REQUEST,
                        "evidence could not be decrypted: wrong key or altered data",
                    )
                })?;
                String::from_utf8(plaintext).map_err(storage_error)
            }
            _ => Err(storage_error(())),
        }
    }
}

pub(crate) fn read_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Finding> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MAX_FIELD_CHARS,
        cli::Progress,
        report::{sarif_export, sarif_inputs},
    };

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
        assert!(matches!(
            state.verify_audit(None).unwrap(),
            AuditCheck::Intact { entries: 2, .. }
        ));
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
        assert!(matches!(
            state.verify_audit(None).unwrap(),
            AuditCheck::Intact { entries: 3, .. }
        ));
        state
            .connection()
            .unwrap()
            .execute("UPDATE audit_log SET action = 'rejected' WHERE id = 2", [])
            .unwrap();
        assert_eq!(state.verify_audit(None).unwrap(), AuditCheck::Altered(2));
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
        assert_eq!(state.verify_audit(None).unwrap(), AuditCheck::Altered(3));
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
    fn api_users_have_roles_rate_limits_and_attributed_audit_entries() {
        let state = AppState::open(":memory:").unwrap();
        let token = state.add_user("alice", Role::Viewer).unwrap();
        assert!(state.add_user("alice", Role::Reviewer).is_err());
        assert!(state.add_user("bad name", Role::Viewer).is_err());
        assert_eq!(state.user_for_token(&token).unwrap().unwrap().0, "alice");
        assert!(state.user_for_token("wrong").unwrap().is_none());
        let reviewer = state.add_user("bob", Role::Reviewer).unwrap();
        assert!(state.user_for_token(&reviewer).unwrap().unwrap().1 == Role::Reviewer);
        assert!(state.revoke_user("alice").unwrap());
        assert!(state.user_for_token(&token).unwrap().is_none());

        for _ in 0..API_REQUESTS_PER_MINUTE {
            assert!(state.within_rate_limit("bob"));
        }
        assert!(!state.within_rate_limit("bob"));
        assert!(state.within_rate_limit("carol"));

        let api = state.with_actor("api:bob");
        let id = api.add_finding(manual("Attributed")).unwrap().id;
        let actor: String = state
            .connection()
            .unwrap()
            .query_row(
                "SELECT actor FROM audit_log WHERE finding_id = ?1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(actor, "api:bob");
        let AuditCheck::Intact { head, .. } = state.verify_audit(None).unwrap() else {
            panic!("chain should verify");
        };
        state.decide_finding(&id, "approved").unwrap();
        assert!(matches!(
            state.verify_audit(Some(&head)).unwrap(),
            AuditCheck::Intact { entries: 2, .. }
        ));
        assert_eq!(
            state.verify_audit(Some(&"0".repeat(64))).unwrap(),
            AuditCheck::AnchorMissing
        );
    }

    #[test]
    fn evidence_is_sealed_when_a_key_is_configured() {
        let mut state = AppState::open(":memory:").unwrap();
        let key = crypto::random_hex(32).unwrap();
        state.evidence_key = Some(Arc::new(crypto::parse_key(&key).unwrap()));
        let id = state.add_finding(manual("Sealed")).unwrap().id;
        let evidence = state.add_evidence(&id, "steps password=hunter2").unwrap();
        let stored: Vec<u8> = state
            .connection()
            .unwrap()
            .query_row(
                "SELECT contents FROM evidence WHERE id = ?1",
                [&evidence],
                |row| row.get(0),
            )
            .unwrap();
        assert!(crypto::is_sealed(&stored));
        assert!(!String::from_utf8_lossy(&stored).contains("steps"));
        assert_eq!(
            state.export_evidence(&evidence).unwrap(),
            "steps password=[REDACTED]"
        );
        state.evidence_key = None;
        assert!(matches!(
            state.export_evidence(&evidence),
            Err(ApiError(StatusCode::BAD_REQUEST, _))
        ));
        state.evidence_key = Some(Arc::new(
            crypto::parse_key(&crypto::random_hex(32).unwrap()).unwrap(),
        ));
        assert!(state.export_evidence(&evidence).is_err());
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
