//! Software bills of materials: CycloneDX and SPDX JSON in (packages for an OSV
//! scan), CycloneDX JSON out (the lockfile inventory of a project).

use serde_json::{Value, json};

use super::deps::Package;
use crate::error::{Error, invalid};

const MAX_COMPONENTS: usize = 20_000;
/// purl type → OSV ecosystem, for the ecosystems OSV and BugRaiser both support.
const PURL_TYPES: [(&str, &str); 8] = [
    ("cargo", "crates.io"),
    ("npm", "npm"),
    ("pypi", "PyPI"),
    ("golang", "Go"),
    ("gem", "RubyGems"),
    ("composer", "Packagist"),
    ("nuget", "NuGet"),
    ("maven", "Maven"),
];

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = text.get(index + 1..index + 3)?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// Parses a package URL (`pkg:type/namespace/name@version?qualifiers#subpath`).
/// Returns `None` for types OSV cannot match by name and version.
pub(crate) fn package_from_purl(purl: &str) -> Option<Package> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (path, version) = rest.rsplit_once('@')?;
    let (kind, path) = path.split_once('/')?;
    let ecosystem = PURL_TYPES
        .iter()
        .find(|(purl_type, _)| purl_type.eq_ignore_ascii_case(kind))?
        .1;
    let segments = path
        .split('/')
        .map(percent_decode)
        .collect::<Option<Vec<_>>>()?;
    let name = match ecosystem {
        "Maven" => segments.join(":"),
        _ => segments.join("/"),
    };
    Package::new(ecosystem, &name, &percent_decode(version)?)
}

/// The package URL for a language-ecosystem package, if it has one.
pub(crate) fn purl(package: &Package) -> Option<String> {
    let kind = PURL_TYPES
        .iter()
        .find(|(_, ecosystem)| *ecosystem == package.ecosystem)?
        .0;
    let name = match kind {
        "maven" => package.name.replacen(':', "/", 1),
        // npm scopes keep "@", which purl encodes.
        "npm" => package.name.replace('@', "%40"),
        _ => package.name.clone(),
    };
    Some(format!("pkg:{kind}/{name}@{}", package.version))
}

/// Packages listed in a CycloneDX or SPDX JSON document, by package URL.
pub(crate) fn packages(document: &str) -> Result<Vec<Package>, Error> {
    let document: Value = serde_json::from_str(document)?;
    let mut purls = Vec::new();
    if document.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let mut pending = vec![&document];
        while let Some(node) = pending.pop() {
            for component in node
                .get("components")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                purls.extend(component.get("purl").and_then(Value::as_str));
                pending.push(component);
            }
            if purls.len() > MAX_COMPONENTS {
                return Err(invalid("SBOMs are limited to 20000 components"));
            }
        }
    } else if document.get("spdxVersion").is_some() {
        purls.extend(
            document
                .get("packages")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|package| package.get("externalRefs")?.as_array())
                .flatten()
                .filter(|reference| {
                    reference.get("referenceType").and_then(Value::as_str) == Some("purl")
                })
                .filter_map(|reference| reference.get("referenceLocator")?.as_str()),
        );
    } else {
        return Err(invalid(
            "expected a CycloneDX (bomFormat) or SPDX (spdxVersion) JSON document",
        ));
    }
    if purls.len() > MAX_COMPONENTS {
        return Err(invalid("SBOMs are limited to 20000 components"));
    }
    Ok(purls
        .into_iter()
        .filter_map(package_from_purl)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// A CycloneDX 1.5 JSON document listing `packages`.
pub(crate) fn cyclonedx(packages: &[Package], timestamp: &str) -> Value {
    let components = packages
        .iter()
        .filter_map(|package| {
            let purl = purl(package)?;
            Some(json!({
                "type": "library",
                "bom-ref": purl,
                "name": package.name,
                "version": package.version,
                "purl": purl
            }))
        })
        .collect::<Vec<_>>();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{
                "type": "application",
                "name": "bugraiser",
                "version": env!("CARGO_PKG_VERSION")
            }]}
        },
        "components": components
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_urls_map_to_osv_ecosystems_and_back() {
        let package = package_from_purl("pkg:npm/%40babel/core@7.0.0?foo=bar").unwrap();
        assert_eq!(package.component(), "npm:@babel/core@7.0.0");
        assert_eq!(purl(&package).unwrap(), "pkg:npm/%40babel/core@7.0.0");
        let maven =
            package_from_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1").unwrap();
        assert_eq!(maven.name, "org.apache.logging.log4j:log4j-core");
        assert_eq!(
            purl(&maven).unwrap(),
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        );
        assert_eq!(
            package_from_purl("pkg:golang/github.com/gin-gonic/gin@v1.6.0")
                .unwrap()
                .name,
            "github.com/gin-gonic/gin"
        );
        assert!(package_from_purl("pkg:deb/debian/openssl@3.0").is_none());
        assert!(package_from_purl("pkg:npm/bad%zz@1").is_none());
    }

    #[test]
    fn reads_cyclonedx_and_spdx_documents() {
        let cyclonedx = r#"{"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:pypi/jinja2@2.10","components":[{"purl":"pkg:cargo/time@0.1.43"}]},
            {"name":"no purl"}]}"#;
        let found = packages(cyclonedx).unwrap();
        assert_eq!(found.len(), 2);
        let spdx = r#"{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[
            {"referenceType":"purl","referenceLocator":"pkg:gem/rack@2.2.3"},
            {"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:x"}]}]}"#;
        assert_eq!(
            packages(spdx).unwrap()[0].component(),
            "RubyGems:rack@2.2.3"
        );
        assert!(packages(r#"{"hello":1}"#).is_err());
    }

    #[test]
    fn exports_cyclonedx_that_imports_again() {
        let input = vec![
            Package::new("npm", "@scope/pkg", "1.0.0").unwrap(),
            Package::new("Debian:12", "openssl", "3.0").unwrap(),
        ];
        let document = cyclonedx(&input, "2026-12-11T00:00:00Z");
        assert_eq!(document["components"].as_array().unwrap().len(), 1);
        assert_eq!(packages(&document.to_string()).unwrap(), input[..1]);
    }
}
