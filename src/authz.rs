//! Authorization files and the host scope and date checks that gate scans.

use chrono::NaiveDate;
use serde::Deserialize;

use crate::{config::MAX_CONFIG_BYTES, read_limited_file, valid_text};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizationFile {
    pub(crate) version: u32,
    pub(crate) target: String,
    pub(crate) authorized_by: String,
    pub(crate) contact: String,
    pub(crate) valid_from: toml::value::Datetime,
    pub(crate) valid_until: toml::value::Datetime,
    pub(crate) evidence: String,
    /// Permits `scan site --active` probes; passive checks never need it.
    #[serde(default)]
    pub(crate) allow_active: bool,
    pub(crate) scope: AuthorizationScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizationScope {
    pub(crate) include: Vec<String>,
    #[serde(default)]
    pub(crate) exclude: Vec<String>,
}

pub(crate) fn load_authorization(
    path: &std::path::Path,
) -> Result<AuthorizationFile, std::io::Error> {
    let contents = read_limited_file(path, MAX_CONFIG_BYTES, "authorization file exceeds 64 KiB")?;
    toml::from_str(&contents)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

pub(crate) fn authorize_target(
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

pub(crate) fn target_host(target: &str) -> Option<String> {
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

pub(crate) fn scope_pattern(pattern: &str) -> Option<(bool, String)> {
    let (wildcard, host_pattern) = pattern
        .strip_prefix("*.")
        .map_or((false, pattern), |host| (true, host));
    if host_pattern.contains(['*', '/', '?', '#', '@']) {
        return None;
    }
    target_host(host_pattern).map(|host| (wildcard, host))
}

pub(crate) fn host_is_allowed(
    host: &str,
    included: &[(bool, String)],
    excluded: &[(bool, String)],
) -> bool {
    let matches = |(wildcard, domain): &(bool, String)| {
        if *wildcard {
            host.len() > domain.len() && host.ends_with(&format!(".{domain}"))
        } else {
            host == domain
        }
    };
    included.iter().any(matches) && !excluded.iter().any(matches)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
