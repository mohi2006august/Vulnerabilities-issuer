#![forbid(unsafe_code)]

mod api;
mod authz;
mod cli;
mod config;
mod crypto;
mod disclosure;
mod error;
mod http;
mod intel;
mod redact;
mod report;
mod scan;
mod store;

use std::io::{Read, Write};

const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FIELD_CHARS: usize = 2_000;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= MAX_FIELD_CHARS
}

fn terminal_text(value: &str) -> String {
    value.chars().flat_map(char::escape_default).collect()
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

/// Creates a new file readable only by the current user on Unix; exports and
/// report drafts can hold sensitive finding details.
fn write_new_file(path: &std::path::Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents)
}

fn date_time(timestamp: i64) -> String {
    chrono::DateTime::from_timestamp(timestamp, 0)
        .map_or_else(|| timestamp.to_string(), |time| time.to_rfc3339())
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match cli::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {}", terminal_text(&error.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_characters_before_terminal_output() {
        assert_eq!(terminal_text("first\n\u{1b}[31m"), "first\\n\\u{1b}[31m");
    }
}
