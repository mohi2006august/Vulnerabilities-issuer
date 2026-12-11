//! End-to-end tests of the `bugraiser` binary. Each test gets a private
//! directory, database, and home directory, and nothing touches the network.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("bugraiser-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, &[])
    }

    fn run_with(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bugraiser"))
            .args(args)
            .envs(envs.iter().copied())
            .current_dir(&self.dir)
            .env("BUGRAISER_DATABASE", self.path("test.db"))
            .env("HOME", &self.dir)
            .env("USERPROFILE", &self.dir)
            .env_remove("BUGRAISER_CONFIG")
            .env_remove("BUGRAISER_API_TOKEN")
            .env_remove("BUGRAISER_EVIDENCE_KEY")
            .env_remove("RUST_LOG")
            .output()
            .unwrap()
    }

    /// Runs a command that must succeed and returns its standard output.
    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that must fail and returns its error message.
    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        String::from_utf8(output.stderr).unwrap()
    }

    fn add(&self, title: &str, kind: &str) -> String {
        let output = self.ok(&[
            "findings",
            "add",
            "--title",
            title,
            "--target",
            "local/project",
            "--scanner",
            "manual",
            "--kind",
            kind,
        ]);
        output.split_whitespace().nth(1).unwrap().to_owned()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn path_arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn findings_are_reviewed_once_audited_and_round_trip_without_duplicates() {
    let sandbox = Sandbox::new();
    let id = sandbox.add("Example issue", "vulnerability");
    assert!(sandbox.ok(&["findings", "list"]).contains("Example issue"));
    sandbox.ok(&["findings", "review", &id, "approved"]);
    assert!(
        sandbox
            .fails(&["findings", "review", &id, "rejected"])
            .contains("already reviewed")
    );
    let shown = sandbox.ok(&["findings", "show", &id]);
    assert!(shown.contains("Status: approved") && shown.contains("Audit trail:"));
    assert!(
        sandbox
            .ok(&["audit", "verify"])
            .contains("Audit chain intact: 2 entries")
    );

    let export = sandbox.path("export.json");
    sandbox.ok(&["findings", "export-json", path_arg(&export)]);
    assert!(
        sandbox
            .ok(&["findings", "import-json", path_arg(&export)])
            .contains("Skipped 1 already stored")
    );
    let other = Sandbox::new();
    assert!(
        other
            .ok(&["findings", "import-json", path_arg(&export)])
            .contains("Imported 1 findings")
    );
}

#[test]
fn offline_repository_scans_report_secrets_without_storing_them() {
    let sandbox = Sandbox::new();
    let project = sandbox.path("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("settings.py"),
        "KEY = 'AKIA1234567890ABCDEF'\n",
    )
    .unwrap();
    std::fs::write(project.join("requirements.txt"), "Jinja2==2.10\n").unwrap();

    let output = sandbox.ok(&["scan", "repo", path_arg(&project), "--offline"]);
    assert!(output.contains("Found 1 lockfiles listing 1 packages"));
    assert!(output.contains("Skipped OSV lookups"));
    assert!(output.contains("Stored 1 new findings"));
    assert!(
        sandbox
            .ok(&["scan", "repo", path_arg(&project), "--offline"])
            .contains("skipped 1 already stored")
    );
    assert!(
        sandbox
            .ok(&["findings", "list"])
            .contains("Possible secret committed: aws-access-key-id")
    );
    let database = std::fs::read(sandbox.path("test.db")).unwrap();
    assert!(!String::from_utf8_lossy(&database).contains("AKIA1234567890ABCDEF"));
}

#[test]
fn website_scans_need_init_and_an_authorization_covering_the_target() {
    let sandbox = Sandbox::new();
    let authorization = sandbox.path("authorization.toml");
    std::fs::write(
        &authorization,
        "version = 1\ntarget = \"example.com\"\nauthorized_by = \"Owner\"\ncontact = \"owner@example.com\"\nvalid_from = 2020-01-01\nvalid_until = 2099-12-31\nevidence = \"written permission\"\n\n[scope]\ninclude = [\"example.com\"]\n",
    )
    .unwrap();
    let config = sandbox.path("config.toml");
    let scan = |config: Option<&Path>| {
        let mut args = Vec::new();
        if let Some(config) = config {
            args.extend(["--config", path_arg(config)]);
        }
        args.extend([
            "scan",
            "site",
            "http://127.0.0.1:9/",
            "--authorization",
            path_arg(&authorization),
        ]);
        sandbox.fails(&args)
    };
    assert!(scan(None).contains("bugraiser init"));
    assert!(
        sandbox
            .fails(&["--config", path_arg(&config), "init"])
            .contains("--accept-responsible-use")
    );
    sandbox.ok(&[
        "--config",
        path_arg(&config),
        "init",
        "--accept-responsible-use",
    ]);
    assert!(
        std::fs::read_to_string(&config)
            .unwrap()
            .contains("responsible_use_accepted")
    );
    // Refused before any request: 127.0.0.1 is outside the authorized scope.
    assert!(scan(Some(&config)).contains("outside the authorized scope"));
}

#[test]
fn reports_are_sent_only_for_approved_findings_from_completed_drafts() {
    let sandbox = Sandbox::new();
    let id = sandbox.add("Login crash", "vulnerability");
    let draft = sandbox.path("draft.md");
    sandbox.ok(&[
        "findings",
        "report",
        &id,
        "security",
        "--output",
        path_arg(&draft),
    ]);
    let raise = |report: &Path, extra: &[&str]| {
        let mut args = vec![
            "disclosure",
            "raise",
            &id,
            "--channel",
            "email",
            "--to",
            "security@example.com",
            "--report",
            path_arg(report),
        ];
        args.extend(extra);
        args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>()
    };
    let run = |args: Vec<String>| sandbox.run(&args.iter().map(String::as_str).collect::<Vec<_>>());

    let unapproved = run(raise(&draft, &[]));
    assert!(String::from_utf8_lossy(&unapproved.stderr).contains("only approved findings"));
    sandbox.ok(&["findings", "review", &id, "approved"]);
    let incomplete = run(raise(&draft, &[]));
    assert!(
        String::from_utf8_lossy(&incomplete.stderr).contains("complete or remove this section")
    );
    let public = sandbox.fails(&[
        "disclosure",
        "raise",
        &id,
        "--channel",
        "github-issue",
        "--repository",
        "owner/repo",
        "--report",
        path_arg(&draft),
    ]);
    assert!(public.contains("must not go to public issues"));

    let completed = sandbox.path("completed.md");
    let text = std::fs::read_to_string(&draft).unwrap();
    let text = text
        .lines()
        .map(|line| {
            if line.trim().starts_with('[') {
                "Verified details."
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&completed, text).unwrap();
    let dry_run = run(raise(&completed, &[]));
    assert!(String::from_utf8_lossy(&dry_run.stdout).contains("Dry run: nothing was sent."));
    let email = sandbox.path("report.eml");
    let sent = run(raise(
        &completed,
        &["--confirm", "--output", path_arg(&email)],
    ));
    assert!(sent.status.success());
    assert!(
        std::fs::read_to_string(&email)
            .unwrap()
            .starts_with("To: security@example.com\r\n")
    );
    sandbox.ok(&["findings", "mark", &id, "submitted"]);
    assert!(sandbox.ok(&["disclosure", "status"]).contains("follow up"));
    assert!(
        sandbox
            .fails(&["disclosure", "advisory", &id, "--output", "advisory.md"])
            .contains("public advisories wait")
    );
}

#[test]
fn stop_and_sbom_export_work_without_network() {
    let sandbox = Sandbox::new();
    assert!(sandbox.ok(&["stop"]).contains("Stop requested"));
    assert!(sandbox.path("test.db.stop").exists());

    let project = sandbox.path("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("Cargo.lock"),
        "[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    let sbom = sandbox.path("bom.json");
    sandbox.ok(&[
        "sbom",
        "export",
        path_arg(&project),
        "--output",
        path_arg(&sbom),
    ]);
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sbom).unwrap()).unwrap();
    assert_eq!(document["bomFormat"], "CycloneDX");
    assert_eq!(document["components"][0]["purl"], "pkg:cargo/time@0.1.43");
}

#[test]
fn plugins_get_the_request_on_stdin_and_no_inherited_tokens() {
    let sandbox = Sandbox::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/plugin");
    let command = if cfg!(windows) {
        r#"["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", "./plugin.ps1"]"#
    } else {
        r#"["sh", "./plugin.sh"]"#
    };
    let plugin = sandbox.path("plugin");
    std::fs::create_dir_all(&plugin).unwrap();
    for script in ["plugin.ps1", "plugin.sh"] {
        std::fs::copy(fixture.join(script), plugin.join(script)).unwrap();
    }
    let manifest = plugin.join("bugraiser-plugin.toml");
    let write_manifest = |extra: &str| {
        std::fs::write(
            &manifest,
            format!("name = \"demo\"\nversion = \"0.1.0\"\ncategory = \"sast\"\n{extra}command = {command}\n"),
        )
        .unwrap();
    };
    write_manifest("");
    let project = sandbox.path("project");
    std::fs::create_dir_all(&project).unwrap();

    let output = sandbox.run_with(
        &["scan", "plugin", path_arg(&manifest), path_arg(&project)],
        &[("GITHUB_TOKEN", "ghp_test_value_that_must_not_reach_plugins")],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("The plugin reported 1 findings."),
        "{stdout}"
    );
    let list = sandbox.ok(&["findings", "list"]);
    assert!(list.contains("Protocol 1 clean"), "{list}");

    write_manifest("network = true\n");
    let refused = sandbox.fails(&["scan", "plugin", path_arg(&manifest), path_arg(&project)]);
    assert!(refused.contains("network access"), "{refused}");
}
