//! Scanners. Every scanner returns `NewFinding`s, which then go through the same
//! redaction, validation, deduplication, and human-review queue as manual findings.

pub(crate) mod deps;
pub(crate) mod plugins;
pub(crate) mod sbom;
pub(crate) mod secrets;
pub(crate) mod tools;
pub(crate) mod web;

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use crate::error::{Error, invalid};

const MAX_WALK_FILES: usize = 100_000;
const MAX_WALK_DEPTH: usize = 32;
const MAX_SCANNED_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Version-control metadata and installed third-party code, not the project's own.
const SKIPPED_DIRS: [&str; 8] = [
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
];

/// The kill-switch file and the time (Unix seconds) this scan started.
static STOP: OnceLock<(PathBuf, i64)> = OnceLock::new();

/// Makes this process honour `bugraiser stop` requests issued after `started_at`.
pub(crate) fn arm_stop(stop_file: PathBuf, started_at: i64) {
    let _ = STOP.set((stop_file, started_at));
}

/// Records a stop request that every running scan sharing the database sees.
pub(crate) fn request_stop(stop_file: &Path, now: i64) -> Result<(), Error> {
    Ok(std::fs::write(stop_file, now.to_string())?)
}

fn stop_requested(stop_file: &Path, started_at: i64) -> bool {
    std::fs::read_to_string(stop_file)
        .ok()
        .and_then(|text| text.trim().parse::<i64>().ok())
        .is_some_and(|requested| requested >= started_at)
}

/// Fails once `bugraiser stop` has been run since this scan started. Scanners call
/// it between files, requests, and while waiting for external tools.
pub(crate) fn check_stop() -> Result<(), Error> {
    match STOP.get() {
        Some((path, started_at)) if stop_requested(path, *started_at) => {
            Err(invalid("scan stopped by `bugraiser stop`"))
        }
        _ => Ok(()),
    }
}

/// Visits regular files under `root` (or `root` itself if it is a file). Symbolic
/// links are never followed, so a hostile repository cannot point the scan
/// outside its own tree.
pub(crate) fn walk_files(
    root: &Path,
    mut visit: impl FnMut(&Path) -> Result<(), Error>,
) -> Result<(), Error> {
    if std::fs::symlink_metadata(root)?.is_file() {
        return visit(root);
    }
    let mut pending = vec![(root.to_path_buf(), 0)];
    let mut files = 0;
    while let Some((directory, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                let name = entry.file_name();
                if depth < MAX_WALK_DEPTH && !SKIPPED_DIRS.iter().any(|skip| name == *skip) {
                    pending.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() {
                files += 1;
                if files % 256 == 0 {
                    check_stop()?;
                }
                if files > MAX_WALK_FILES {
                    return Err(invalid(
                        "scan stopped after 100000 files; scan a subdirectory",
                    ));
                }
                visit(&entry.path())?;
            }
        }
    }
    Ok(())
}

/// Reads a UTF-8 text file of at most 8 MiB. Returns `None` for larger or binary files.
pub(crate) fn read_text(path: &Path) -> Result<Option<String>, Error> {
    let mut contents = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SCANNED_FILE_BYTES + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > MAX_SCANNED_FILE_BYTES {
        return Ok(None);
    }
    Ok(String::from_utf8(contents).ok())
}

/// The path of `path` relative to the scan root, with `/` separators.
pub(crate) fn relative(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let text = relative.to_string_lossy().replace('\\', "/");
    if text.is_empty() {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    } else {
        text
    }
}

/// Lockfile sources for a dependency scan of `root`.
pub(crate) fn dependency_sources(root: &Path) -> Result<Vec<deps::Source>, Error> {
    Ok(deps::inventory(root)?
        .into_iter()
        .map(|(path, packages): (PathBuf, _)| deps::Source {
            target: path.display().to_string(),
            location: relative(root, &path),
            packages,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_files_skipping_dependency_directories() {
        let root = std::env::temp_dir().join(format!("bugraiser-walk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("src/app.py"), "print(1)").unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), "x").unwrap();
        let mut seen = Vec::new();
        walk_files(&root, |path| {
            seen.push(relative(&root, path));
            Ok(())
        })
        .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(seen, ["src/app.py"]);
    }

    #[test]
    fn stop_requests_apply_only_to_scans_started_before_them() {
        let path = std::env::temp_dir().join(format!("bugraiser-stop-{}", uuid::Uuid::new_v4()));
        assert!(!stop_requested(&path, 100));
        request_stop(&path, 99).unwrap();
        assert!(!stop_requested(&path, 100));
        request_stop(&path, 100).unwrap();
        assert!(stop_requested(&path, 100));
        std::fs::remove_file(path).unwrap();
    }
}
