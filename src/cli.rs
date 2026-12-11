//! Command-line interface: argument definitions and command handlers.

use std::{env, path::PathBuf, sync::Arc};

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};

use crate::{
    api::serve,
    authz::{authorize_target, load_authorization},
    config::{expand_home, init, load_config},
    crypto, date_time, disclosure,
    disclosure::Channel,
    intel, now_unix, read_import, read_limited_file,
    redact::redact,
    report::{
        ReportTemplate, github_private_handoff, parse_repository, render_report, sarif_export,
        sarif_inputs,
    },
    scan,
    scan::{deps, tools::Tool},
    store::{
        ApiError, ApiUser, AppState, AuditCheck, Finding, MAX_EVIDENCE_BYTES, NewFinding, Role,
        evidence_key,
    },
    terminal_text, write_new_file,
};

pub(crate) const MAX_REPORT_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_STORE_BATCH: usize = 5_000;
pub(crate) const MAX_SBOM_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "bugraiser",
    version,
    about = "Find, review, and responsibly report vulnerabilities"
)]
pub(crate) struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Write a configuration file after accepting the responsible-use rules.
    Init {
        #[arg(long)]
        accept_responsible_use: bool,
        /// Write ./bugraiser.toml instead of the user configuration file.
        #[arg(long)]
        project: bool,
    },
    Serve,
    /// Abort every running scan that uses this database.
    Stop,
    /// API users and their roles.
    Users {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Software bills of materials.
    Sbom {
        #[command(subcommand)]
        command: SbomCommand,
    },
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
pub(crate) enum AuthorizationCommand {
    Check { path: PathBuf, target: String },
}

#[derive(Subcommand)]
pub(crate) enum UserCommand {
    /// Create an API user and print their token once.
    Add {
        name: String,
        #[arg(long, value_enum)]
        role: Role,
    },
    List,
    Revoke {
        name: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum SbomCommand {
    /// Write a CycloneDX 1.5 JSON SBOM of the lockfiles under PATH.
    Export {
        path: PathBuf,
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum ScanCommand {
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
        /// Also probe query parameters for unescaped reflection. Requires
        /// `allow_active = true` in the authorization file.
        #[arg(long)]
        active: bool,
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
    /// Installed packages (pip, global npm, cargo, and Debian, Ubuntu, Alpine,
    /// AlmaLinux, or Rocky system packages) checked against OSV.
    Host {
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
    /// Packages listed in a CycloneDX or SPDX JSON SBOM, checked against OSV.
    Sbom {
        path: PathBuf,
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
    /// Run an external plugin (see docs/PLUGIN_GUIDE.md) over a local path.
    Plugin {
        /// The plugin's bugraiser-plugin.toml.
        manifest: PathBuf,
        path: PathBuf,
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
    },
}

#[derive(Subcommand)]
pub(crate) enum IntelCommand {
    /// Show an advisory (CVE, GHSA, OSV ID) with CVSS, EPSS, and CISA KEV context.
    Lookup { id: String },
    /// Suggest stored findings that look like duplicates of each other.
    Duplicates,
}

#[derive(Subcommand)]
pub(crate) enum DisclosureCommand {
    /// List reporting channels in disclosure-policy order.
    Route {
        id: String,
        #[arg(long, value_name = "OWNER/REPOSITORY")]
        repository: Option<String>,
        #[arg(long, value_name = "GROUP/PROJECT")]
        gitlab_project: Option<String>,
        #[arg(long, value_name = "URL")]
        site: Option<String>,
    },
    /// Draft a public advisory once the finding is fixed, disclosed, or past its deadline.
    Advisory {
        id: String,
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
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
        /// OWNER/REPOSITORY; GROUP/PROJECT for GitLab; PRODUCT/COMPONENT for
        /// Bugzilla; a project key for Jira.
        #[arg(long, value_name = "REPOSITORY")]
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
pub(crate) enum AuditCommand {
    /// Recompute the audit hash chain and report the first altered entry.
    Verify {
        /// A head hash recorded earlier with `audit head`; it must still be in the chain.
        #[arg(long, value_name = "HASH")]
        expected: Option<String>,
    },
    /// Print the latest hash, to record outside the database as an anchor.
    Head,
}

#[derive(Subcommand)]
pub(crate) enum FindingCommand {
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
pub(crate) enum EvidenceCommand {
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
    /// Print a new random key for BUGRAISER_EVIDENCE_KEY.
    NewKey,
}

#[derive(Clone, ValueEnum)]
pub(crate) enum Progress {
    Submitted,
    Acknowledged,
    Fixed,
    Disclosed,
}

impl Progress {
    /// The status and the statuses it may follow.
    pub(crate) fn transition(&self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Submitted => ("submitted", &["approved"]),
            Self::Acknowledged => ("acknowledged", &["submitted"]),
            Self::Fixed => ("fixed", &["submitted", "acknowledged"]),
            Self::Disclosed => ("disclosed", &["submitted", "acknowledged", "fixed"]),
        }
    }
}

#[derive(Clone, ValueEnum)]
pub(crate) enum Decision {
    Approved,
    Rejected,
    Duplicate,
    FalsePositive,
}

impl Decision {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Duplicate => "duplicate",
            Self::FalsePositive => "false-positive",
        }
    }
}

pub(crate) async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Diagnostics go to stderr, controlled by RUST_LOG (for example bugraiser=debug).
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let cli = Cli::parse();
    if let Command::Init {
        accept_responsible_use,
        project,
    } = cli.command
    {
        return init(cli.config, accept_responsible_use, project);
    }
    let config = load_config(cli.config)?;
    let database_path = env::var("BUGRAISER_DATABASE")
        .ok()
        .or(config.storage.path)
        .unwrap_or_else(|| "bugraiser.db".to_owned());
    let database_path = expand_home(&database_path)?;
    let stop_file = PathBuf::from(format!("{database_path}.stop"));
    if let Command::Stop = cli.command {
        scan::request_stop(&stop_file, now_unix())?;
        println!("Stop requested. Scans using this database abort at their next check.");
        return Ok(());
    }
    scan::arm_stop(stop_file, now_unix());
    let responsible_use_accepted = config.safety.responsible_use_accepted.is_some();
    let mut state = AppState::open(&database_path)?;
    state.evidence_key = evidence_key()?.map(Arc::new);
    match cli.command {
        Command::Init { .. } | Command::Stop => {}
        Command::Users { command } => match command {
            UserCommand::Add { name, role } => {
                let token = state.add_user(&name, role)?;
                println!(
                    "Created API user {}. Their token is shown only once:\n{token}",
                    terminal_text(&name)
                );
            }
            UserCommand::List => {
                for ApiUser {
                    name,
                    role,
                    created_at,
                    revoked_at,
                } in state.list_users()?
                {
                    println!(
                        "{} | {} | created {}{}",
                        terminal_text(&name),
                        terminal_text(&role),
                        date_time(created_at),
                        revoked_at
                            .map_or_else(String::new, |at| format!(" | revoked {}", date_time(at)))
                    );
                }
            }
            UserCommand::Revoke { name } => {
                if !state.revoke_user(&name)? {
                    return Err(std::io::Error::other("no active API user with that name").into());
                }
                println!("Revoked {}.", terminal_text(&name));
            }
        },
        Command::Sbom {
            command: SbomCommand::Export { path, output },
        } => {
            let packages = scan::dependency_sources(&path)?
                .into_iter()
                .flat_map(|source| source.packages)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let document = scan::sbom::cyclonedx(&packages, &Utc::now().to_rfc3339());
            write_new_file(&output, &serde_json::to_vec_pretty(&document)?)?;
            println!(
                "Wrote a CycloneDX SBOM with {} components to {}.",
                document["components"].as_array().map_or(0, Vec::len),
                terminal_text(&output.display().to_string())
            );
        }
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
                        "  {} {} [{}] {}",
                        date_time(entry.created_at),
                        terminal_text(&entry.action),
                        terminal_text(entry.actor.as_deref().unwrap_or("-")),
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
                EvidenceCommand::NewKey => {
                    println!("{}", crypto::random_hex(32)?);
                    println!(
                        "Set this as BUGRAISER_EVIDENCE_KEY to encrypt new evidence. Keep it safe: encrypted evidence cannot be exported without it."
                    );
                }
            },
        },
        Command::Scan { command } => run_scan(&state, command, responsible_use_accepted)?,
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
        Command::Audit { command } => {
            let expected = match &command {
                AuditCommand::Verify { expected } => expected.as_deref(),
                AuditCommand::Head => None,
            };
            match (state.verify_audit(expected)?, command) {
                (AuditCheck::Intact { entries, head }, AuditCommand::Verify { .. }) => {
                    println!("Audit chain intact: {entries} entries verified. Head: {head}");
                }
                (AuditCheck::Intact { entries, head }, AuditCommand::Head) => {
                    println!("{head}");
                    println!(
                        "({entries} entries. Record this hash outside the database, then check it later with `audit verify --expected`.)"
                    );
                }
                (AuditCheck::Altered(id), _) => {
                    return Err(std::io::Error::other(format!(
                        "audit entry {id} or an earlier entry was altered or deleted"
                    ))
                    .into());
                }
                (AuditCheck::AnchorMissing, _) => {
                    return Err(std::io::Error::other(
                        "the recorded hash is no longer in the audit chain, so the chain was rewritten",
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn print_finding(finding: &Finding) {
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
pub(crate) fn store_scan(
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

pub(crate) fn run_scan(
    state: &AppState,
    command: ScanCommand,
    responsible_use_accepted: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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
            active,
            min_confidence,
        } => {
            if !responsible_use_accepted {
                return Err(std::io::Error::other(
                    "run `bugraiser init --accept-responsible-use` before scanning websites",
                )
                .into());
            }
            let authorization_file = load_authorization(&authorization)?;
            let findings =
                scan::web::scan(&authorization_file, &url, Utc::now().date_naive(), active)?;
            let note = format!("authorization {}", authorization.display());
            store_scan(state, findings, min_confidence, &note)?;
        }
        ScanCommand::Host { min_confidence } => {
            let (sources, notes) = deps::installed_packages();
            for source in &sources {
                println!("{}: {} packages.", source.target, source.packages.len());
            }
            for note in notes {
                println!("Note: {note}");
            }
            if !sources.is_empty() {
                store_scan(state, deps::scan(&sources)?, min_confidence, "host scan")?;
            }
        }
        ScanCommand::Plugin {
            manifest,
            path,
            min_confidence,
        } => {
            let (findings, failure) = scan::plugins::scan(&manifest, &path)?;
            println!("The plugin reported {} findings.", findings.len());
            store_scan(state, findings, min_confidence, "plugin scan")?;
            if let Some(failure) = failure {
                return Err(std::io::Error::other(terminal_text(&failure)).into());
            }
        }
        ScanCommand::Sbom {
            path,
            min_confidence,
        } => {
            let packages = scan::sbom::packages(&read_limited_file(
                &path,
                MAX_SBOM_BYTES,
                "SBOM exceeds 32 MiB",
            )?)?;
            println!("The SBOM lists {} packages OSV can check.", packages.len());
            let target = path.display().to_string();
            let source = deps::Source {
                location: target.clone(),
                target,
                packages,
            };
            store_scan(state, deps::scan(&[source])?, min_confidence, "SBOM scan")?;
        }
    }
    Ok(())
}

/// Re-runs the check that produced a finding and reports whether its fingerprint
/// reappears. External-tool findings are re-checked by running the tool again.
pub(crate) fn verify_finding(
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
            let active = finding
                .component
                .as_deref()
                .is_some_and(|component| component.starts_with("reflected-input:"));
            scan::web::scan(
                &load_authorization(path)?,
                &finding.target,
                Utc::now().date_naive(),
                active,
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

pub(crate) fn run_disclosure(
    state: &AppState,
    command: DisclosureCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        DisclosureCommand::Route {
            id,
            repository,
            gitlab_project,
            site,
        } => {
            let finding = state.get_finding(&id)?;
            let repository = repository
                .as_deref()
                .map(parse_repository)
                .transpose()
                .map_err(std::io::Error::other)?;
            let gitlab_project = gitlab_project
                .as_deref()
                .map(disclosure::gitlab_project)
                .transpose()?;
            if repository.is_none() && gitlab_project.is_none() && site.is_none() {
                return Err(std::io::Error::other(
                    "give --repository, --gitlab-project, --site, or a combination",
                )
                .into());
            }
            let (routes, notes) =
                disclosure::discover(&finding, repository, gitlab_project, site.as_deref())?;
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
            let repository = || {
                repository.as_deref().ok_or_else(|| {
                    std::io::Error::other("--repository is required for this channel")
                })
            };
            let destination = match channel {
                Channel::Email => to
                    .clone()
                    .ok_or_else(|| std::io::Error::other("--to is required for email"))?,
                Channel::GitlabConfidential | Channel::GitlabIssue => {
                    disclosure::gitlab_project(repository()?)?.to_owned()
                }
                Channel::Bugzilla => {
                    let (product, component) = disclosure::bugzilla_destination(repository()?)?;
                    format!("{product}/{component}")
                }
                Channel::Jira => disclosure::jira_project(repository()?)?.to_owned(),
                _ => {
                    let (owner, name) =
                        parse_repository(repository()?).map_err(std::io::Error::other)?;
                    format!("{owner}/{name}")
                }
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
            let owner_and_name = || parse_repository(&destination).map_err(std::io::Error::other);
            let receipt = match channel {
                Channel::GithubPrivate => {
                    disclosure::submit_github_private(owner_and_name()?, &finding, &report)?
                }
                Channel::GithubIssue => {
                    disclosure::submit_github_issue(owner_and_name()?, &finding, &report)?
                }
                Channel::GitlabConfidential => {
                    disclosure::submit_gitlab(&destination, &finding, &report, true)?
                }
                Channel::GitlabIssue => {
                    disclosure::submit_gitlab(&destination, &finding, &report, false)?
                }
                Channel::CodebergIssue => {
                    disclosure::submit_forgejo(owner_and_name()?, &finding, &report)?
                }
                Channel::Bugzilla => disclosure::submit_bugzilla(&destination, &finding, &report)?,
                Channel::Jira => disclosure::submit_jira(&destination, &finding, &report)?,
                Channel::Email => {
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
                    return Ok(());
                }
            };
            state.set_status(
                &id,
                &["approved"],
                "submitted",
                Some(&format!("{channel:?} {receipt}")),
            )?;
            println!("Submitted: {}", terminal_text(&receipt));
        }
        DisclosureCommand::Advisory { id, output } => {
            let finding = state.get_finding(&id)?;
            let trail = state.audit_trail(&id)?;
            let submitted = trail
                .iter()
                .find(|entry| entry.action == "submitted")
                .map(|entry| entry.created_at);
            disclosure::advisory_allowed(&finding.status, submitted, now_unix())?;
            let timeline = trail
                .iter()
                .filter_map(|entry| {
                    let event = match entry.action.as_str() {
                        "created" => "Found",
                        "approved" => "Verified and approved for reporting",
                        "submitted" => "Reported privately to the maintainers",
                        "acknowledged" => "Maintainers acknowledged the report",
                        "fixed" => "Fix released",
                        "disclosed" => "Publicly disclosed",
                        _ => return None,
                    };
                    let date = chrono::DateTime::from_timestamp(entry.created_at, 0)?.date_naive();
                    Some(format!("- {date}: {event}"))
                })
                .collect::<Vec<_>>()
                .join("\n");
            let advisory = render_report(&finding, &ReportTemplate::Advisory)
                .replace("{{timeline}}", &timeline);
            write_new_file(&output, advisory.as_bytes())?;
            state.record(&id, "advisory-drafted", Some(&output.display().to_string()))?;
            println!(
                "Wrote a public advisory draft to {}. Review it before publishing; do not include exploit code.",
                terminal_text(&output.display().to_string())
            );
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
