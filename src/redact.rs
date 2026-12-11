//! Secret redaction applied before anything is stored or sent.

use std::sync::OnceLock;

use regex::Regex;

use crate::scan;

/// Removes credentials before anything is stored: bearer tokens, values assigned to
/// secret-like keys (including quoted JSON keys), passwords in URLs, and every
/// provider format the secret scanner detects.
pub(crate) fn redact(value: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
