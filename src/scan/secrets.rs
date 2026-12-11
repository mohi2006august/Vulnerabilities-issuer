//! Built-in secret scanner for when gitleaks is unavailable. The same rules drive
//! `redact`, so any credential format the scanner detects is also removed before
//! anything is stored.

use std::{path::Path, sync::OnceLock};

use regex::Regex;

use crate::{
    error::{Error, invalid},
    store::NewFinding,
};

const MAX_SECRET_FINDINGS: usize = 1_000;

/// Rule ID and pattern for high-precision provider credential formats.
const RULES: [(&str, &str); 11] = [
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github-token",
        r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})",
    ),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{20,}"),
    (
        "slack-webhook",
        r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}",
    ),
    ("google-api-key", r"\bAIza[A-Za-z0-9_-]{30,}"),
    ("stripe-key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    (
        "ai-provider-api-key",
        r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}",
    ),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    ),
    // Without an END line the rest of the text is treated as key material.
    (
        "private-key",
        r"-----BEGIN[A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----|[\s\S]*)",
    ),
];

pub(crate) fn rules() -> &'static [(&'static str, Regex)] {
    static COMPILED: OnceLock<Vec<(&str, Regex)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .map(|(name, pattern)| {
                (
                    *name,
                    Regex::new(pattern).expect("built-in secret patterns are valid"),
                )
            })
            .collect()
    })
}

/// Reports each line under `root` that matches a rule. Values are never stored.
pub(crate) fn scan(root: &Path) -> Result<Vec<NewFinding>, Error> {
    let mut findings = Vec::new();
    super::walk_files(root, |path| {
        let Some(contents) = super::read_text(path)? else {
            return Ok(());
        };
        let target = path.display().to_string();
        let location = super::relative(root, path);
        for (number, line) in contents.lines().enumerate() {
            for (rule, pattern) in rules() {
                if pattern.is_match(line) {
                    findings.push(super::tools::secret_finding(
                        "bugraiser-secrets",
                        &target,
                        &location,
                        rule,
                        rule,
                        number as u64 + 1,
                    ));
                }
            }
            if findings.len() > MAX_SECRET_FINDINGS {
                return Err(invalid(
                    "more than 1000 possible secrets found; scan a smaller directory",
                ));
            }
        }
        Ok(())
    })?;
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_secrets_by_rule_and_line_without_storing_values() {
        let root = std::env::temp_dir().join(format!("bugraiser-secrets-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("config.py"),
            "x = 1\nkey = 'AKIA1234567890ABCDEF'\n-----BEGIN RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        std::fs::write(
            root.join("tests/fake.env"),
            "TOKEN=npm_abcdefghijklmnopqrstuvwxyz0123456789\n",
        )
        .unwrap();
        let mut findings = scan(&root).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        findings.sort_by(|a, b| a.component.cmp(&b.component));
        let components = findings
            .iter()
            .map(|finding| finding.component.as_deref().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            components,
            [
                "aws-access-key-id at config.py:2",
                "npm-token at tests/fake.env:1",
                "private-key at config.py:3"
            ]
        );
        assert_eq!(findings[1].confidence, Some(0.4));
        let text = format!(
            "{:?}",
            findings
                .iter()
                .map(|f| (&f.title, &f.details, &f.fingerprint))
                .collect::<Vec<_>>()
        );
        assert!(!text.contains("AKIA1234567890ABCDEF"));
    }
}
