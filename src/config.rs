//! Configuration files and `bugraiser init`.

use std::{env, path::PathBuf};

use chrono::Utc;
use serde::Deserialize;

use crate::{terminal_text, write_new_file};

pub(crate) const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AppConfig {
    pub(crate) version: Option<u32>,
    pub(crate) storage: StorageConfig,
    pub(crate) api: ApiConfig,
    pub(crate) safety: SafetyConfig,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct SafetyConfig {
    /// Set by `bugraiser init`; website scans require it.
    pub(crate) responsible_use_accepted: Option<toml::value::Datetime>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct StorageConfig {
    pub(crate) path: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ApiConfig {
    pub(crate) port: Option<u16>,
}

/// Shows the responsible-use rules and, once accepted, writes a configuration file
/// recording the acceptance. Website scans require it.
pub(crate) fn init(
    explicit_path: Option<PathBuf>,
    accepted: bool,
    project: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "BugRaiser rules (full text: docs/RESPONSIBLE_USE.md):\n  1. Only test what you own or have written permission to test.\n  2. Do not exploit, access data, or degrade service.\n  3. Report privately first and follow coordinated disclosure.\n  4. Send one verified, deduplicated report at a time; never bulk-submit."
    );
    if !accepted {
        return Err(std::io::Error::other(
            "re-run with --accept-responsible-use to accept these rules and write the configuration",
        )
        .into());
    }
    let path = match (explicit_path, project) {
        (Some(path), _) => path,
        (None, true) => PathBuf::from("bugraiser.toml"),
        (None, false) => home_dir()
            .ok_or_else(|| std::io::Error::other("home directory is unavailable"))?
            .join(".config/bugraiser/config.toml"),
    };
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    let contents = format!(
        "version = 1\n\n[safety]\n# Recorded by `bugraiser init --accept-responsible-use`.\nresponsible_use_accepted = {}\n",
        Utc::now().date_naive()
    );
    write_new_file(&path, contents.as_bytes()).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            std::io::Error::other(format!(
                "{} already exists; add `responsible_use_accepted = YYYY-MM-DD` under [safety] instead",
                path.display()
            ))
        } else {
            error
        }
    })?;
    println!("Wrote {}.", terminal_text(&path.display().to_string()));
    Ok(())
}

pub(crate) fn load_config(
    explicit_path: Option<PathBuf>,
) -> Result<AppConfig, Box<dyn std::error::Error>> {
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
        if parsed.safety.responsible_use_accepted.is_some() {
            config.safety.responsible_use_accepted = parsed.safety.responsible_use_accepted;
        }
    }
    Ok(config)
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub(crate) fn expand_home(path: &str) -> Result<String, std::io::Error> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::AuthorizationFile;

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
    fn config_and_authorization_accept_new_safety_fields() {
        let config: AppConfig =
            toml::from_str("version = 1\n[safety]\nresponsible_use_accepted = 2026-12-11\n")
                .unwrap();
        assert!(config.safety.responsible_use_accepted.is_some());
        let authorization: AuthorizationFile = toml::from_str(
            "version = 1\ntarget = \"a.example\"\nauthorized_by = \"o\"\ncontact = \"c\"\nvalid_from = 2026-01-01\nvalid_until = 2026-12-31\nevidence = \"e\"\n[scope]\ninclude = [\"a.example\"]\n",
        )
        .unwrap();
        assert!(!authorization.allow_active);
    }
}
