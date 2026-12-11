//! Dependency vulnerability scanning: package inventory from lockfiles or the local
//! machine, matched against OSV.dev. Only package names, versions, and ecosystems
//! leave the machine; file contents never do.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    NewFinding,
    error::{Error, invalid},
    http, intel,
};

const OSV_API: &str = "https://api.osv.dev/v1";
const OSV_BATCH_SIZE: usize = 1000;
const MAX_PACKAGES: usize = 20_000;
const MAX_ADVISORIES: usize = 2_000;
const MAX_BATCH_RESPONSE: u64 = 32 * 1024 * 1024;
const MAX_ADVISORY_RESPONSE: u64 = 4 * 1024 * 1024;
const MAX_DETAILS_CHARS: usize = 4_000;
const MAX_REFERENCES: usize = 20;

pub(crate) const LOCKFILES: [&str; 8] = [
    "Cargo.lock",
    "package-lock.json",
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "go.mod",
    "Gemfile.lock",
    "composer.lock",
];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Package {
    pub(crate) ecosystem: &'static str,
    pub(crate) name: String,
    pub(crate) version: String,
}

impl Package {
    fn new(ecosystem: &'static str, name: &str, version: &str) -> Option<Self> {
        let (name, version) = (name.trim(), version.trim());
        (!name.is_empty() && !version.is_empty() && name.len() <= 512 && version.len() <= 128).then(
            || Self {
                ecosystem,
                name: name.to_owned(),
                version: version.to_owned(),
            },
        )
    }

    /// The `component` string stored on findings; `verify` parses it back.
    pub(crate) fn component(&self) -> String {
        format!("{}:{}@{}", self.ecosystem, self.name, self.version)
    }

    pub(crate) fn from_component(component: &str) -> Option<Self> {
        let (ecosystem, rest) = component.split_once(':')?;
        let (name, version) = rest.rsplit_once('@')?;
        let ecosystem = LOCKFILE_ECOSYSTEMS
            .iter()
            .chain(&["PyPI", "npm", "crates.io"])
            .find(|known| **known == ecosystem)?;
        Self::new(ecosystem, name, version)
    }
}

const LOCKFILE_ECOSYSTEMS: [&str; 6] = ["crates.io", "npm", "PyPI", "Go", "RubyGems", "Packagist"];

/// Parses one supported lockfile. Unknown file names yield no packages.
pub(crate) fn parse_lockfile(file_name: &str, contents: &str) -> Result<Vec<Package>, Error> {
    #[derive(Deserialize)]
    struct TomlLock {
        #[serde(default)]
        package: Vec<TomlPackage>,
    }
    #[derive(Deserialize)]
    struct TomlPackage {
        name: String,
        version: String,
        source: Option<String>,
    }

    let packages = match file_name {
        "Cargo.lock" => toml::from_str::<TomlLock>(contents)?
            .package
            .into_iter()
            // Path and git dependencies are not published to crates.io.
            .filter(|package| {
                package.source.as_deref().is_some_and(|source| {
                    source.contains("crates.io-index") || source.contains("index.crates.io")
                })
            })
            .filter_map(|package| Package::new("crates.io", &package.name, &package.version))
            .collect(),
        "poetry.lock" => toml::from_str::<TomlLock>(contents)?
            .package
            .into_iter()
            .filter_map(|package| Package::new("PyPI", &package.name, &package.version))
            .collect(),
        "package-lock.json" => npm_lock(&serde_json::from_str(contents)?),
        "Pipfile.lock" => {
            let document: Value = serde_json::from_str(contents)?;
            ["default", "develop"]
                .iter()
                .filter_map(|section| document.get(section)?.as_object())
                .flatten()
                .filter_map(|(name, entry)| {
                    let version = entry.get("version")?.as_str()?.strip_prefix("==")?;
                    Package::new("PyPI", name, version)
                })
                .collect()
        }
        "composer.lock" => {
            let document: Value = serde_json::from_str(contents)?;
            ["packages", "packages-dev"]
                .iter()
                .filter_map(|section| document.get(section)?.as_array())
                .flatten()
                .filter_map(|entry| {
                    let version = entry.get("version")?.as_str()?;
                    Package::new(
                        "Packagist",
                        entry.get("name")?.as_str()?,
                        version.strip_prefix('v').unwrap_or(version),
                    )
                })
                .collect()
        }
        "requirements.txt" => requirements(contents),
        "go.mod" => go_mod(contents),
        "Gemfile.lock" => gemfile_lock(contents),
        _ => Vec::new(),
    };
    if packages.len() > MAX_PACKAGES {
        return Err(invalid("lockfile lists more than 20000 packages"));
    }
    Ok(packages)
}

fn npm_lock(document: &Value) -> Vec<Package> {
    // lockfileVersion 2 and 3 list every installed package under "packages".
    if let Some(packages) = document.get("packages").and_then(Value::as_object) {
        return packages
            .iter()
            .filter(|(path, entry)| !path.is_empty() && entry.get("link").is_none())
            .filter_map(|(path, entry)| {
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .or_else(|| path.rsplit("node_modules/").next())?;
                Package::new("npm", name, entry.get("version")?.as_str()?)
            })
            .collect();
    }
    // lockfileVersion 1 nests dependencies recursively.
    fn walk(dependencies: Option<&Value>, packages: &mut Vec<Package>) {
        for (name, entry) in dependencies
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if let Some(package) = entry
                .get("version")
                .and_then(Value::as_str)
                .and_then(|version| Package::new("npm", name, version))
            {
                packages.push(package);
            }
            walk(entry.get("dependencies"), packages);
        }
    }
    let mut packages = Vec::new();
    walk(document.get("dependencies"), &mut packages);
    packages
}

fn requirements(contents: &str) -> Vec<Package> {
    contents
        .lines()
        .filter_map(|line| {
            let line = line.split(" #").next()?.split(';').next()?.trim();
            if line.starts_with(['#', '-']) {
                return None;
            }
            let (name, version) = line.split_once("===").or_else(|| line.split_once("=="))?;
            let name = name.split('[').next()?;
            Package::new("PyPI", name, version.split(',').next()?)
        })
        .collect()
}

fn go_mod(contents: &str) -> Vec<Package> {
    let mut in_block = false;
    contents
        .lines()
        .filter_map(|line| {
            let line = line.split("//").next()?.trim();
            let requirement = if in_block {
                if line == ")" {
                    in_block = false;
                    return None;
                }
                line
            } else if line == "require (" {
                in_block = true;
                return None;
            } else {
                line.strip_prefix("require ")?
            };
            let mut parts = requirement.split_whitespace();
            let (module, version) = (parts.next()?, parts.next()?);
            Package::new("Go", module, version.strip_prefix('v').unwrap_or(version))
        })
        .collect()
}

fn gemfile_lock(contents: &str) -> Vec<Package> {
    let mut in_specs = false;
    contents
        .lines()
        .filter_map(|line| {
            if !line.starts_with(' ') {
                in_specs = false;
                return None;
            }
            if line.trim() == "specs:" {
                in_specs = true;
                return None;
            }
            // Exactly four spaces: a resolved gem. Six or more: its requirements.
            let spec = line.strip_prefix("    ").filter(|_| in_specs)?;
            if spec.starts_with(' ') {
                return None;
            }
            let (name, version) = spec.split_once(" (")?;
            let version = version.strip_suffix(')')?;
            // Platform-specific gems append "-<platform>" to the version.
            Package::new("RubyGems", name, version.split('-').next()?)
        })
        .collect()
}

/// Finds supported lockfiles under `root` and returns each with its packages.
pub(crate) fn inventory(root: &Path) -> Result<Vec<(PathBuf, Vec<Package>)>, Error> {
    let mut found = Vec::new();
    super::walk_files(root, |path| {
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            return Ok(());
        };
        if LOCKFILES.contains(&name) {
            let contents = super::read_text(path)?.ok_or_else(|| {
                invalid(format!(
                    "{} is larger than 8 MiB or not UTF-8",
                    path.display()
                ))
            })?;
            let packages = parse_lockfile(name, &contents)
                .map_err(|error| invalid(format!("could not parse {}: {error}", path.display())))?;
            found.push((path.to_path_buf(), packages));
        }
        Ok(())
    })?;
    Ok(found)
}

/// Lists packages installed for the current user through pip, npm, and cargo.
/// Managers that are not installed are skipped.
pub(crate) fn installed_packages() -> Vec<Source> {
    let timeout = Duration::from_secs(120);
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let mut sources = Vec::new();
    if let Ok(output) =
        super::tools::run("python", &["-m", "pip", "list", "--format=json"], timeout)
        && let Ok(Value::Array(entries)) = serde_json::from_str(&output)
    {
        let packages = entries
            .iter()
            .filter_map(|entry| {
                Package::new(
                    "PyPI",
                    entry.get("name")?.as_str()?,
                    entry.get("version")?.as_str()?,
                )
            })
            .collect();
        sources.push(Source::installed("pip", packages));
    }
    if let Ok(output) = super::tools::run(npm, &["ls", "--global", "--json", "--depth=0"], timeout)
        && let Ok(document) = serde_json::from_str::<Value>(&output)
    {
        sources.push(Source::installed("npm --global", npm_lock(&document)));
    }
    if let Ok(output) = super::tools::run("cargo", &["install", "--list"], timeout) {
        // Lines look like "ripgrep v14.1.0:"; indented lines list binaries.
        let packages = output
            .lines()
            .filter(|line| !line.starts_with(' '))
            .filter_map(|line| {
                let (name, version) = line.trim_end_matches(':').split_once(" v")?;
                Package::new("crates.io", name, version.split(' ').next()?)
            })
            .collect();
        sources.push(Source::installed("cargo install", packages));
    }
    sources
}

/// Packages from one lockfile or package manager. `target` is stored on findings;
/// `location` is the scan-relative path used for confidence scoring.
pub(crate) struct Source {
    pub(crate) target: String,
    pub(crate) location: String,
    pub(crate) packages: Vec<Package>,
}

impl Source {
    fn installed(manager: &str, packages: Vec<Package>) -> Self {
        let target = format!("installed packages ({manager})");
        Self {
            location: target.clone(),
            target,
            packages,
        }
    }
}

/// Queries OSV for every package and turns each matching advisory into a finding.
pub(crate) fn scan(sources: &[Source]) -> Result<Vec<NewFinding>, Error> {
    let unique = sources
        .iter()
        .flat_map(|source| &source.packages)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if unique.len() > MAX_PACKAGES {
        return Err(invalid(
            "dependency scans are limited to 20000 unique packages",
        ));
    }
    let agent = http::agent();
    let mut matches = BTreeMap::new();
    for chunk in unique.chunks(OSV_BATCH_SIZE) {
        let queries = chunk
            .iter()
            .map(|package| {
                json!({
                    "package": { "name": package.name, "ecosystem": package.ecosystem },
                    "version": package.version
                })
            })
            .collect::<Vec<_>>();
        let mut response = agent
            .post(format!("{OSV_API}/querybatch"))
            .header("content-type", "application/json")
            .send(serde_json::to_vec(&json!({ "queries": queries }))?)?;
        if !response.status().is_success() {
            return Err(invalid(format!("OSV returned HTTP {}", response.status())));
        }
        let body: Value =
            serde_json::from_str(&http::read_body(&mut response, MAX_BATCH_RESPONSE)?)?;
        let results = body
            .get("results")
            .and_then(Value::as_array)
            .filter(|results| results.len() == chunk.len())
            .ok_or_else(|| invalid("OSV returned a malformed batch response"))?;
        for (package, result) in chunk.iter().zip(results) {
            let ids = result
                .get("vulns")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|vuln| vuln.get("id")?.as_str().map(str::to_owned))
                .collect::<Vec<_>>();
            if !ids.is_empty() {
                matches.insert((*package).clone(), ids);
            }
        }
    }

    let ids = matches.values().flatten().collect::<BTreeSet<_>>();
    if ids.len() > MAX_ADVISORIES {
        return Err(invalid(
            "more than 2000 advisories matched; scan a smaller directory",
        ));
    }
    let mut advisories = BTreeMap::new();
    for id in ids {
        advisories.insert(id.clone(), advisory(&agent, id)?);
    }
    Ok(sources
        .iter()
        .flat_map(|source| {
            source.packages.iter().filter_map(|package| {
                let found = matches.get(package)?;
                Some(findings_for(source, package, found, &advisories))
            })
        })
        .flatten()
        .collect())
}

/// Fetches one OSV record by ID (OSV, GHSA, CVE, PYSEC, RUSTSEC, ...).
pub(crate) fn advisory(agent: &ureq::Agent, id: &str) -> Result<Value, Error> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err(invalid(
            "advisory IDs may contain only letters, digits, '-', '_', '.', and ':'",
        ));
    }
    let mut response = agent.get(format!("{OSV_API}/vulns/{id}")).call()?;
    if response.status() == 404 {
        return Err(invalid(format!("OSV has no record for {id}")));
    }
    if !response.status().is_success() {
        return Err(invalid(format!("OSV returned HTTP {}", response.status())));
    }
    Ok(serde_json::from_str(&http::read_body(
        &mut response,
        MAX_ADVISORY_RESPONSE,
    )?)?)
}

/// Builds one finding per distinct vulnerability. OSV often returns the same issue
/// under several IDs (GHSA and PYSEC, for example); records that share an alias are
/// merged so the reviewer sees one finding.
pub(crate) fn findings_for(
    source: &Source,
    package: &Package,
    ids: &[String],
    advisories: &BTreeMap<String, Value>,
) -> Vec<NewFinding> {
    let mut merged: BTreeMap<String, (&Value, BTreeSet<String>)> = BTreeMap::new();
    for record in ids.iter().filter_map(|id| advisories.get(id)) {
        if record.get("withdrawn").is_some() {
            continue;
        }
        let all_ids = std::iter::once(record.get("id"))
            .chain(
                record
                    .get("aliases")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(Some),
            )
            .filter_map(|value| value?.as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        let key = intel::canonical_id(&all_ids);
        let entry = merged.entry(key).or_insert((record, BTreeSet::new()));
        // Prefer the reviewed GitHub record for its summary and severity label.
        if record
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.starts_with("GHSA-"))
        {
            entry.0 = record;
        }
        entry.1.extend(all_ids);
    }
    merged
        .into_iter()
        .map(|(key, (record, references))| {
            let id = record.get("id").and_then(Value::as_str).unwrap_or(&key);
            let summary = record
                .get("summary")
                .and_then(Value::as_str)
                .filter(|summary| !summary.trim().is_empty())
                .unwrap_or(id);
            let cvss_vector = ["CVSS_V4", "CVSS_V3"].iter().find_map(|kind| {
                record
                    .get("severity")?
                    .as_array()?
                    .iter()
                    .find(|entry| entry.get("type").and_then(Value::as_str) == Some(kind))?
                    .get("score")?
                    .as_str()
                    .map(str::to_owned)
            });
            // GitHub labels medium severity "MODERATE".
            let severity = record
                .pointer("/database_specific/severity")
                .and_then(Value::as_str)
                .map(|label| match label.to_ascii_lowercase().as_str() {
                    "moderate" => "medium".to_owned(),
                    other => other.to_owned(),
                });
            let fixed = fixed_versions(record, package);
            let mut details = record
                .get("details")
                .and_then(Value::as_str)
                .unwrap_or(summary)
                .chars()
                .take(MAX_DETAILS_CHARS)
                .collect::<String>();
            details.push_str(&format!(
                "\n\nFixed versions: {}\nAdvisory: https://osv.dev/vulnerability/{id}",
                if fixed.is_empty() {
                    "none published".to_owned()
                } else {
                    fixed.join(", ")
                }
            ));
            NewFinding {
                title: format!("{summary} ({}@{})", package.name, package.version),
                target: source.target.clone(),
                scanner: "osv".to_owned(),
                component: Some(package.component()),
                severity,
                kind: Some("vulnerability".to_owned()),
                details: Some(details),
                references: references.into_iter().take(MAX_REFERENCES).collect(),
                cvss_vector,
                confidence: Some(intel::confidence(0.9, &source.location)),
                fingerprint: Some(intel::fingerprint(&[
                    "osv",
                    &source.target,
                    &package.component(),
                    &key,
                ])),
            }
        })
        .collect()
}

fn fixed_versions(record: &Value, package: &Package) -> Vec<String> {
    record
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        // Registries such as PyPI match names case-insensitively.
        .filter(|affected| {
            affected
                .pointer("/package/name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.eq_ignore_ascii_case(&package.name))
        })
        .filter_map(|affected| affected.get("ranges")?.as_array())
        .flatten()
        .filter_map(|range| range.get("events")?.as_array())
        .flatten()
        .filter_map(|event| event.get("fixed")?.as_str().map(str::to_owned))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(packages: &[Package]) -> Vec<String> {
        packages.iter().map(Package::component).collect()
    }

    #[test]
    fn parses_supported_lockfiles() {
        let cargo = r#"
[[package]]
name = "local-crate"
version = "0.1.0"

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        assert_eq!(
            names(&parse_lockfile("Cargo.lock", cargo).unwrap()),
            ["crates.io:time@0.1.43"]
        );

        let npm = r#"{"lockfileVersion":3,"packages":{
            "":{"name":"app","version":"1.0.0"},
            "node_modules/lodash":{"version":"4.17.15"},
            "node_modules/@scope/pkg":{"version":"2.0.0"},
            "node_modules/a/node_modules/b":{"version":"1.2.3"},
            "node_modules/linked":{"link":true}}}"#;
        let mut parsed = names(&parse_lockfile("package-lock.json", npm).unwrap());
        parsed.sort();
        assert_eq!(
            parsed,
            ["npm:@scope/pkg@2.0.0", "npm:b@1.2.3", "npm:lodash@4.17.15"]
        );

        let npm_v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        assert_eq!(
            names(&parse_lockfile("package-lock.json", npm_v1).unwrap()),
            ["npm:a@1.0.0", "npm:b@2.0.0"]
        );

        let requirements_txt = "# comment\nJinja2==2.4.1\nrequests[security]==2.19.0 ; python_version>'3'\nflask>=1.0\n-r other.txt\n";
        assert_eq!(
            names(&parse_lockfile("requirements.txt", requirements_txt).unwrap()),
            ["PyPI:Jinja2@2.4.1", "PyPI:requests@2.19.0"]
        );

        let go = "module example.com/app\n\nrequire golang.org/x/text v0.3.0\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0 // indirect\n)\n";
        assert_eq!(
            names(&parse_lockfile("go.mod", go).unwrap()),
            [
                "Go:golang.org/x/text@0.3.0",
                "Go:github.com/gin-gonic/gin@1.6.0"
            ]
        );

        let gems = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n";
        assert_eq!(
            names(&parse_lockfile("Gemfile.lock", gems).unwrap()),
            ["RubyGems:nokogiri@1.13.0", "RubyGems:rack@2.2.3"]
        );

        let composer =
            r#"{"packages":[{"name":"symfony/http-kernel","version":"v5.4.1"}],"packages-dev":[]}"#;
        assert_eq!(
            names(&parse_lockfile("composer.lock", composer).unwrap()),
            ["Packagist:symfony/http-kernel@5.4.1"]
        );

        assert!(parse_lockfile("Cargo.lock", "not = [valid").is_err());
    }

    #[test]
    fn component_strings_round_trip() {
        let package = Package::new("npm", "@scope/pkg", "1.0.0").unwrap();
        assert_eq!(Package::from_component(&package.component()), Some(package));
        assert_eq!(Package::from_component("Unknown:pkg@1.0.0"), None);
    }

    #[test]
    fn merges_aliases_skips_withdrawn_and_keeps_vectors() {
        let package = Package::new("PyPI", "Jinja2", "2.4.1").unwrap();
        let advisories = BTreeMap::from([
            (
                "GHSA-aaaa".to_owned(),
                json!({
                    "id": "GHSA-aaaa", "aliases": ["CVE-2019-10906", "PYSEC-1"],
                    "summary": "Sandbox escape",
                    "database_specific": { "severity": "HIGH" },
                    "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" }],
                    "affected": [{ "package": { "name": "jinja2" }, "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "2.10.1" }] }] }]
                }),
            ),
            (
                "PYSEC-1".to_owned(),
                json!({ "id": "PYSEC-1", "aliases": ["CVE-2019-10906", "GHSA-aaaa"] }),
            ),
            (
                "GHSA-gone".to_owned(),
                json!({ "id": "GHSA-gone", "withdrawn": "2024-01-01T00:00:00Z" }),
            ),
        ]);
        let ids = ["PYSEC-1", "GHSA-aaaa", "GHSA-gone"].map(str::to_owned);
        let source = Source {
            target: "requirements.txt".to_owned(),
            location: "requirements.txt".to_owned(),
            packages: Vec::new(),
        };
        let findings = findings_for(&source, &package, &ids, &advisories);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.title, "Sandbox escape (Jinja2@2.4.1)");
        assert_eq!(finding.severity.as_deref(), Some("high"));
        assert!(
            finding
                .cvss_vector
                .as_deref()
                .unwrap()
                .starts_with("CVSS:3.1/")
        );
        assert_eq!(
            finding.references,
            ["CVE-2019-10906", "GHSA-aaaa", "PYSEC-1"]
        );
        assert!(
            finding
                .details
                .as_deref()
                .unwrap()
                .contains("Fixed versions: 2.10.1")
        );
    }

    #[test]
    fn advisory_ids_are_validated_before_use_in_urls() {
        assert!(advisory(&http::agent(), "../../etc").is_err());
        assert!(advisory(&http::agent(), "").is_err());
    }
}
