//! Vulnerability intelligence: stable fingerprints, confidence, CVSS scoring,
//! duplicate grouping, and advisory lookups (OSV, EPSS, CISA KEV).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{
    error::{Error, invalid},
    http,
    scan::deps,
    store::Finding,
};

const EPSS_API: &str = "https://api.first.org/data/v1/epss";
const KEV_FEED: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_KEV_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EPSS_BYTES: u64 = 256 * 1024;

/// SHA-256 over the parts, separated by a byte that cannot appear in them.
pub(crate) fn fingerprint(parts: &[&str]) -> String {
    hex(digest(parts.join("\u{1f}").as_bytes()).as_ref())
}

pub(crate) fn digest(bytes: &[u8]) -> aws_lc_rs::digest::Digest {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const LOW_SIGNAL_DIRS: [&str; 12] = [
    "test",
    "tests",
    "testdata",
    "__tests__",
    "spec",
    "fixture",
    "fixtures",
    "example",
    "examples",
    "vendor",
    "third_party",
    "node_modules",
];

/// Halves a scanner's base confidence for paths that usually hold tests, examples,
/// or vendored copies, where a match is rarely an exploitable issue.
pub(crate) fn confidence(base: f64, location: &str) -> f64 {
    let low_signal = location.split(['/', '\\']).any(|part| {
        LOW_SIGNAL_DIRS
            .iter()
            .any(|dir| part.eq_ignore_ascii_case(dir))
    });
    let value = if low_signal { base / 2.0 } else { base };
    (value.clamp(0.0, 1.0) * 100.0).round() / 100.0
}

/// Picks one ID for an alias group so GHSA, PYSEC, and CVE records of the same
/// issue share a fingerprint: the CVE if there is one, then GHSA, then the smallest.
pub(crate) fn canonical_id(ids: &BTreeSet<String>) -> String {
    ids.iter()
        .find(|id| id.starts_with("CVE-"))
        .or_else(|| ids.iter().find(|id| id.starts_with("GHSA-")))
        .or_else(|| ids.first())
        .cloned()
        .unwrap_or_default()
}

/// True for identifiers advisory databases use (CVE-, GHSA-, RUSTSEC-, PYSEC-, ...).
pub(crate) fn is_advisory_id(value: &str) -> bool {
    let Some((prefix, rest)) = value.split_once('-') else {
        return false;
    };
    (2..=12).contains(&prefix.len())
        && prefix.bytes().all(|byte| byte.is_ascii_uppercase())
        && rest.len() <= 64
        && rest.bytes().any(|byte| byte.is_ascii_digit())
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Scores a CVSS 3.x or 4.0 base vector and returns the score and its severity band.
pub(crate) fn cvss(vector: &str) -> Result<(f64, &'static str), Error> {
    let score = if vector.starts_with("CVSS:4.0/") {
        vector
            .parse::<cvss::v4::Vector>()
            .map_err(|error| invalid(format!("invalid CVSS 4.0 vector: {error}")))?
            .score()
            .value()
    } else if vector.starts_with("CVSS:3.0/") || vector.starts_with("CVSS:3.1/") {
        vector
            .parse::<cvss::v3::Vector>()
            .map_err(|error| invalid(format!("invalid CVSS 3.x vector: {error}")))?
            .score()
            .value()
    } else {
        return Err(invalid(
            "CVSS vectors must start with CVSS:3.0/, CVSS:3.1/, or CVSS:4.0/",
        ));
    };
    Ok((score, severity_band(score)))
}

fn severity_band(score: f64) -> &'static str {
    match score {
        score if score <= 0.0 => "none",
        score if score < 4.0 => "low",
        score if score < 7.0 => "medium",
        score if score < 9.0 => "high",
        _ => "critical",
    }
}

/// Groups findings that probably describe the same issue: they share an advisory
/// ID, or they have the same normalized title and target. These are suggestions for
/// the reviewer, who records the decision with `findings review <id> duplicate`.
pub(crate) fn duplicate_groups(findings: &[Finding]) -> Vec<Vec<&Finding>> {
    fn root(parent: &mut [usize], mut index: usize) -> usize {
        while parent[index] != index {
            parent[index] = parent[parent[index]];
            index = parent[index];
        }
        index
    }
    let mut parent = (0..findings.len()).collect::<Vec<_>>();
    let mut first_with_key = BTreeMap::new();
    for (index, finding) in findings.iter().enumerate() {
        let keys = finding
            .references
            .iter()
            .map(|reference| format!("ref:{}", reference.to_ascii_uppercase()))
            .chain([format!(
                "title:{}|{}",
                normalize(&finding.title),
                finding.target
            )]);
        for key in keys {
            let other = *first_with_key.entry(key).or_insert(index);
            let (left, right) = (root(&mut parent, index), root(&mut parent, other));
            parent[left] = right;
        }
    }
    let mut groups = BTreeMap::<usize, Vec<&Finding>>::new();
    for (index, finding) in findings.iter().enumerate() {
        groups
            .entry(root(&mut parent, index))
            .or_default()
            .push(finding);
    }
    groups
        .into_values()
        .filter(|group| group.len() > 1)
        .collect()
}

pub(crate) fn normalize(title: &str) -> String {
    title
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Looks up an advisory by ID and returns printable lines: the OSV record, a CVSS
/// score computed from its vector, EPSS probability, and CISA KEV status.
pub(crate) fn lookup(id: &str) -> Result<Vec<String>, Error> {
    let agent = http::agent();
    let record = deps::advisory(&agent, id)?;
    let text = |pointer: &str| record.pointer(pointer).and_then(Value::as_str);
    let ids = std::iter::once(text("/id"))
        .chain(
            record
                .get("aliases")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(Value::as_str),
        )
        .flatten()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let mut lines = vec![
        format!("ID: {}", text("/id").unwrap_or(id)),
        format!("Summary: {}", text("/summary").unwrap_or("Not provided")),
        format!(
            "Aliases: {}",
            ids.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
        format!("Published: {}", text("/published").unwrap_or("unknown")),
        format!(
            "Severity label: {}",
            text("/database_specific/severity").unwrap_or("none")
        ),
    ];
    if record.get("withdrawn").is_some() {
        lines.push("Status: withdrawn — do not report this advisory".to_owned());
    }
    for vector in record
        .get("severity")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("score")?.as_str())
    {
        match cvss(vector) {
            Ok((score, band)) => lines.push(format!("CVSS: {score:.1} ({band}) {vector}")),
            Err(_) => lines.push(format!("CVSS vector (not scored): {vector}")),
        }
    }
    let cves = ids
        .iter()
        .filter(|id| id.starts_with("CVE-"))
        .collect::<Vec<_>>();
    if cves.is_empty() {
        lines.push("EPSS and KEV: no CVE alias".to_owned());
        return Ok(lines);
    }
    let cve_list = cves
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let mut response = agent.get(EPSS_API).query("cve", &cve_list).call()?;
    if response.status().is_success() {
        let epss: Value = serde_json::from_str(&http::read_body(&mut response, MAX_EPSS_BYTES)?)?;
        for entry in epss
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            lines.push(format!(
                "EPSS {}: probability {} (percentile {}, {})",
                entry.get("cve").and_then(Value::as_str).unwrap_or("?"),
                entry.get("epss").and_then(Value::as_str).unwrap_or("?"),
                entry
                    .get("percentile")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
                entry.get("date").and_then(Value::as_str).unwrap_or("?"),
            ));
        }
    }
    let mut response = agent.get(KEV_FEED).call()?;
    if response.status().is_success() {
        let kev: Value = serde_json::from_str(&http::read_body(&mut response, MAX_KEV_BYTES)?)?;
        let known = kev_entries(&kev, &cves);
        if known.is_empty() {
            lines.push("CISA KEV: not listed".to_owned());
        }
        lines.extend(known);
    }
    Ok(lines)
}

fn kev_entries(kev: &Value, cves: &[&String]) -> Vec<String> {
    kev.get("vulnerabilities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry
                .get("cveID")
                .and_then(Value::as_str)
                .is_some_and(|cve| cves.iter().any(|wanted| wanted.as_str() == cve))
        })
        .map(|entry| {
            format!(
                "CISA KEV: {} listed {} (ransomware use: {})",
                entry.get("cveID").and_then(Value::as_str).unwrap_or("?"),
                entry
                    .get("dateAdded")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
                entry
                    .get("knownRansomwareCampaignUse")
                    .and_then(Value::as_str)
                    .unwrap_or("Unknown"),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scores_cvss_v4_and_v3_vectors() {
        let (score, band) =
            cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").unwrap();
        assert_eq!((score, band), (9.3, "critical"));
        let (score, band) = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N").unwrap();
        assert_eq!((score, band), (7.5, "high"));
        assert!(cvss("CVSS:4.0/AV:X").is_err());
        assert!(cvss("AV:N/AC:L").is_err());
    }

    #[test]
    fn fingerprints_are_stable_and_unambiguous() {
        assert_eq!(fingerprint(&["a", "b"]), fingerprint(&["a", "b"]));
        assert_ne!(fingerprint(&["ab", ""]), fingerprint(&["a", "b"]));
        assert_eq!(fingerprint(&["x"]).len(), 64);
    }

    #[test]
    fn confidence_drops_for_test_and_vendor_paths() {
        assert_eq!(confidence(0.9, "app/Cargo.lock"), 0.9);
        assert_eq!(confidence(0.9, "tests\\fixtures\\Cargo.lock"), 0.45);
        assert_eq!(confidence(1.5, "src/main.rs"), 1.0);
    }

    #[test]
    fn canonical_id_prefers_cve_then_ghsa() {
        let ids = ["PYSEC-1", "GHSA-x", "CVE-2020-1"]
            .map(str::to_owned)
            .into();
        assert_eq!(canonical_id(&ids), "CVE-2020-1");
        let ids = ["PYSEC-1", "GHSA-x"].map(str::to_owned).into();
        assert_eq!(canonical_id(&ids), "GHSA-x");
        assert!(is_advisory_id("CVE-2021-23337"));
        assert!(is_advisory_id("GHSA-35jh-r3h4-6jhm"));
        assert!(!is_advisory_id("rust.lang.security.audit"));
        assert!(!is_advisory_id("generic-api-key"));
    }

    #[test]
    fn groups_findings_by_shared_reference_or_title() {
        let finding = |id: &str, title: &str, references: &[&str]| Finding {
            id: id.to_owned(),
            title: title.to_owned(),
            target: "repo".to_owned(),
            references: references.iter().map(|r| (*r).to_owned()).collect(),
            ..Finding::default()
        };
        let findings = [
            finding("1", "Lodash prototype pollution", &["CVE-2020-8203"]),
            finding("2", "Different wording", &["cve-2020-8203", "GHSA-p6mc"]),
            finding("3", "Unrelated", &[]),
            finding("4", "lodash: Prototype pollution!", &[]),
        ];
        let groups = duplicate_groups(&findings);
        assert_eq!(groups.len(), 1);
        let ids = groups[0].iter().map(|f| f.id.as_str()).collect::<Vec<_>>();
        assert_eq!(ids, ["1", "2", "4"]);
    }

    #[test]
    fn kev_entries_match_only_requested_cves() {
        let kev = json!({ "vulnerabilities": [
            { "cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known" },
            { "cveID": "CVE-2000-0001", "dateAdded": "2022-01-01" }
        ]});
        let wanted = "CVE-2021-44228".to_owned();
        let lines = kev_entries(&kev, &[&wanted]);
        assert_eq!(
            lines,
            ["CISA KEV: CVE-2021-44228 listed 2021-12-10 (ransomware use: Known)"]
        );
    }
}
