//! Compose SBOMs without deserializing away unknown fields in the base document.

use crate::error::{Context, Result, bail, ensure};
use crate::{
    Build, Component, Edition, Inventory, file_hash, hex, parse_revision, read_json, sha256,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_CYCLONEDX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COMPONENT_DEPTH: usize = 32;

fn read_cyclonedx(path: &Path) -> Result<Value> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_CYCLONEDX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CYCLONEDX_BYTES,
        "CycloneDX document exceeds 64 MiB"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

/// Build binding and output choices for offline composition.
#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    inventory: PathBuf,
    #[arg(long)]
    binary: PathBuf,
    #[arg(long, value_parser = parse_revision)]
    revision: String,
    #[arg(long)]
    target: String,
    #[arg(long)]
    edition: Edition,
    #[arg(long = "feature")]
    features: Vec<String>,
    #[arg(long, group = "format", required_unless_present = "spdx")]
    cyclonedx: Option<PathBuf>,
    #[arg(long, group = "format", requires = "source_date_epoch")]
    spdx: bool,
    #[arg(long, value_parser = parse_epoch)]
    source_date_epoch: Option<DateTime<Utc>>,
    #[arg(long)]
    pub(crate) output: PathBuf,
}

fn parse_epoch(value: &str) -> std::result::Result<DateTime<Utc>, &'static str> {
    value
        .parse::<i64>()
        .ok()
        .filter(|epoch| *epoch >= 0)
        .and_then(|epoch| DateTime::from_timestamp(epoch, 0))
        .ok_or("expected a representable non-negative Unix timestamp")
}

/// Bind the inventory to an independent executable and compose the requested format.
pub(crate) fn enrich(args: &Args) -> Result<Value> {
    let mut inventory: Inventory = read_json(&args.inventory)?;
    validate(
        &inventory,
        &Build {
            binary_sha256: file_hash(&args.binary)?,
            revision: args.revision.clone(),
            target: args.target.clone(),
            edition: args.edition,
            features: args.edition.features(&args.features)?,
        },
    )?;
    inventory.components.sort_by_cached_key(purl);
    if let Some(path) = &args.cyclonedx {
        cyclonedx(read_cyclonedx(path)?, &inventory)
    } else {
        let timestamp = args
            .source_date_epoch
            .context("expected --source-date-epoch")?;
        spdx(
            &inventory,
            &timestamp.to_rfc3339_opts(SecondsFormat::Secs, true),
        )
    }
}

fn validate(inventory: &Inventory, expected: &Build) -> Result<()> {
    ensure!(
        inventory.schema_version == 1,
        "unsupported native inventory schema"
    );
    ensure!(
        &inventory.build == expected,
        "inventory build binding does not match the requested binary, revision, target, edition or features"
    );
    ensure!(
        hex(&inventory.link_map_sha256, 64),
        "missing or malformed link map SHA-256"
    );
    ensure!(
        !inventory.components.is_empty(),
        "native inventory has no bundled components"
    );
    let mut identities = BTreeSet::new();
    for c in &inventory.components {
        ensure!(
            !c.name.is_empty() && !c.description.is_empty() && !c.source_path.is_empty(),
            "native component is missing name, description or source path"
        );
        ensure!(
            c.version.as_ref().is_none_or(|version| !version.is_empty())
                && hex(&c.source_sha256, 64),
            "invalid version or source digest for {}",
            c.name
        );
        ensure!(
            !c.members.is_empty() && c.members.iter().all(|m| !m.is_empty()),
            "no included linker members for {}",
            c.name
        );
        ensure!(
            identities.insert(purl(c)),
            "duplicate native identity for {}",
            c.name
        );
    }
    Ok(())
}

fn encode(s: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::new();
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn purl(c: &Component) -> String {
    let mut purl = format!("pkg:generic/{}", encode(&c.name.to_lowercase()));
    if let Some(version) = &c.version {
        purl.push('@');
        purl.push_str(&encode(version));
    }
    if c.source_qualified || c.version.is_none() {
        purl.push_str("?checksum=sha256:");
        purl.push_str(&c.source_sha256);
    }
    purl
}

fn canonical(value: &impl Serialize) -> Result<String> {
    Ok(serde_json::to_string(&serde_json::to_value(value)?)?)
}

fn objects<'a>(value: &'a mut Value, key: &str) -> Result<&'a mut Vec<Value>> {
    let items = value
        .as_object_mut()
        .context("expected object")?
        .entry(key)
        .or_insert_with(|| json!([]));
    let items = items
        .as_array_mut()
        .with_context(|| format!("{key} is not an array"))?;
    ensure!(
        items.iter().all(Value::is_object),
        "{key} is not an array of objects"
    );
    Ok(items)
}

/// Identity index and structural checks before mutable component traversal.
#[derive(Default)]
struct ComponentIndex {
    refs: BTreeSet<String>,
    purls: BTreeMap<String, usize>,
}

impl ComponentIndex {
    fn inspect(&mut self, root: &Value) -> Result<()> {
        let mut pending = vec![(root, 1)];
        while let Some((component, depth)) = pending.pop() {
            ensure!(
                depth <= MAX_COMPONENT_DEPTH,
                "CycloneDX component nesting exceeds {MAX_COMPONENT_DEPTH}"
            );
            ensure!(component.is_object(), "expected a CycloneDX component");
            self.index(component)?;
            if let Some(children) = component.get("components") {
                pending.extend(
                    children
                        .as_array()
                        .context("nested components is not an array")?
                        .iter()
                        .map(|child| (child, depth + 1)),
                );
            }
        }
        Ok(())
    }

    fn index(&mut self, component: &Value) -> Result<()> {
        if let Some(reference) = component.get("bom-ref") {
            let reference = reference
                .as_str()
                .filter(|s| !s.is_empty())
                .context("invalid CycloneDX bom-ref")?;
            self.reserve(reference)?;
        }
        if let Some(purl) = component["purl"].as_str() {
            *self.purls.entry(purl.to_owned()).or_default() += 1;
        }
        Ok(())
    }

    fn reserve(&mut self, reference: &str) -> Result<()> {
        ensure!(
            self.refs.insert(reference.to_owned()),
            "duplicate CycloneDX bom-ref: {reference}"
        );
        Ok(())
    }
}

fn matches<'a>(component: &'a mut Value, purl: &str, found: &mut Vec<&'a mut Value>) {
    if component["purl"] == purl {
        found.push(component);
    } else if let Some(children) = component
        .get_mut("components")
        .and_then(Value::as_array_mut)
    {
        for child in children {
            matches(child, purl, found);
        }
    }
}

fn bind(root: &mut Value, inv: &Inventory) -> Result<()> {
    let mut matched = false;
    for entry in objects(root, "hashes")? {
        if entry["alg"] == "SHA-256" {
            ensure!(
                entry["content"]
                    .as_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&inv.build.binary_sha256)),
                "CycloneDX root SHA-256 does not match the build executable"
            );
            matched = true;
        }
    }
    ensure!(
        matched,
        "missing CycloneDX root SHA-256 from the SBOM producer"
    );
    let evidence =
        canonical(&json!({"link_map_sha256": inv.link_map_sha256, "components": inv.components}))?;
    set_property(root, "trustify:native:build", &canonical(&inv.build)?)?;
    set_property(
        root,
        "trustify:native:evidence-sha256",
        &sha256(evidence.as_bytes())?,
    )
}

fn set_property(component: &mut Value, name: &str, value: &str) -> Result<()> {
    let properties = objects(component, "properties")?;
    let recorded: Vec<_> = properties.iter().filter(|p| p["name"] == name).collect();
    match recorded.as_slice() {
        [] => properties.push(json!({"name": name, "value": value})),
        [record] if record["value"] == value => (),
        _ => bail!("CycloneDX document conflicts with {name}"),
    }
    Ok(())
}

fn index_cyclonedx(document: &mut Value, inv: &Inventory) -> Result<(String, ComponentIndex)> {
    ensure!(
        document["bomFormat"] == "CycloneDX" && document["specVersion"] == "1.5",
        "expected a CycloneDX 1.5 JSON document"
    );
    let root = document
        .pointer_mut("/metadata/component")
        .context("missing CycloneDX metadata component")?;
    ensure!(
        root["name"] == "trustd",
        "CycloneDX metadata must identify trustd"
    );
    let root_ref = root["bom-ref"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("missing root bom-ref")?
        .to_owned();
    let mut index = ComponentIndex::default();
    index.inspect(root)?;
    bind(root, inv)?;
    for component in objects(document, "components")? {
        index.inspect(component)?;
    }
    Ok((root_ref, index))
}

fn merge_components(
    document: &mut Value,
    index: &mut ComponentIndex,
    components: &[Component],
) -> Result<Vec<String>> {
    let mut links = Vec::new();
    for c in components {
        let purl = purl(c);
        ensure!(
            index.purls.get(&purl).copied().unwrap_or_default() < 2,
            "ambiguous existing CycloneDX component: {purl}"
        );
        ensure!(
            document["metadata"]["component"]["purl"] != purl,
            "native identity matches trustd"
        );
        let mut found = Vec::new();
        // Search the whole document component tree, including nested root components.
        let document_object = document
            .as_object_mut()
            .context("expected a CycloneDX object")?;
        for (key, value) in document_object {
            if key == "components" {
                for component in value.as_array_mut().context("expected a component array")? {
                    matches(component, &purl, &mut found);
                }
            } else if key == "metadata" {
                matches(&mut value["component"], &purl, &mut found);
            }
        }
        let reference = format!("native:{}", sha256(purl.as_bytes())?);
        match found.as_mut_slice() {
            [] => {
                index.reserve(&reference)?;
                let mut value = json!({"type":"library", "bom-ref":reference, "name":c.name,
                    "purl":purl, "description":c.description, "properties":[
                        {"name":"trustify:native:source-path","value":c.source_path},
                        {"name":"trustify:native:source-sha256","value":c.source_sha256}]});
                if let Some(version) = &c.version {
                    value["version"] = json!(version);
                }
                objects(document, "components")?.push(value);
                links.push(reference);
            }
            [component] => {
                set_property(component, "trustify:native:source-path", &c.source_path)?;
                set_property(component, "trustify:native:source-sha256", &c.source_sha256)?;
                if let Some(existing) = component["bom-ref"].as_str() {
                    links.push(existing.to_owned());
                } else {
                    index.reserve(&reference)?;
                    component["bom-ref"] = json!(reference);
                    links.push(reference);
                }
            }
            _ => bail!("ambiguous existing CycloneDX component: {purl}"),
        }
    }
    Ok(links)
}

fn link_components(document: &mut Value, root_ref: &str, links: Vec<String>) -> Result<()> {
    let deps = objects(document, "dependencies")?;
    let positions: Vec<_> = deps
        .iter()
        .enumerate()
        .filter_map(|(i, d)| (d["ref"] == root_ref).then_some(i))
        .collect();
    let index = match positions.as_slice() {
        [index] => *index,
        [] => {
            deps.push(json!({"ref":root_ref}));
            deps.len() - 1
        }
        _ => bail!("multiple dependency entries for the CycloneDX root"),
    };
    let depends_on = deps[index]
        .as_object_mut()
        .context("expected dependency object")?
        .entry("dependsOn")
        .or_insert_with(|| json!([]));
    let depends_on = depends_on
        .as_array_mut()
        .context("root dependsOn is not an array")?;
    ensure!(
        depends_on
            .iter()
            .all(|v| v.as_str().is_some_and(|s| !s.is_empty())),
        "invalid CycloneDX root dependency reference"
    );
    for reference in links {
        if !depends_on.iter().any(|v| v == &reference) {
            depends_on.push(json!(reference));
        }
    }
    Ok(())
}

fn cyclonedx(mut document: Value, inv: &Inventory) -> Result<Value> {
    let (root_ref, mut index) = index_cyclonedx(&mut document, inv)?;
    let links = merge_components(&mut document, &mut index, &inv.components)?;
    link_components(&mut document, &root_ref, links)?;
    Ok(document)
}

fn package(name: &str, id: &str) -> Value {
    json!({"name":name,"SPDXID":id,"downloadLocation":"NOASSERTION","filesAnalyzed":false,
        "licenseConcluded":"NOASSERTION","licenseDeclared":"NOASSERTION","copyrightText":"NOASSERTION"})
}

fn spdx(inv: &Inventory, created: &str) -> Result<Value> {
    let binding = canonical(&inv.build)?;
    let root = "SPDXRef-trustd";
    let mut executable = package("trustd", root);
    executable["checksums"] =
        json!([{"algorithm":"SHA256","checksumValue":inv.build.binary_sha256}]);
    executable["comment"] = json!(binding);
    let mut packages = vec![executable];
    let mut relationships = vec![
        json!({"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":root}),
    ];
    for c in &inv.components {
        let purl = purl(c);
        let id = format!("SPDXRef-Native-{}", sha256(purl.as_bytes())?);
        let mut entry = package(&c.name, &id);
        entry["description"] = json!(c.description);
        entry["sourceInfo"] = json!(format!(
            "{} (source SHA-256: {})",
            c.source_path, c.source_sha256
        ));
        entry["externalRefs"] = json!([{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":purl}]);
        if let Some(version) = &c.version {
            entry["versionInfo"] = json!(version);
        }
        packages.push(entry);
        // The downstream scanner retains DEPENDS_ON, but not STATIC_LINK.
        relationships.push(json!({"spdxElementId":root,"relationshipType":"DEPENDS_ON","relatedSpdxElement":id,"comment":"Statically linked"}));
    }
    let mut document = json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
        "name":"trustd-native","creationInfo":{"created":created,"creators":["Tool: trustify-native-sbom-1"]},
        "packages":packages,"relationships":relationships});
    let identity = sha256(canonical(&document)?.as_bytes())?;
    document["documentNamespace"] = json!(format!(
        "https://guacsec.github.io/trustify/sbom/native/{identity}"
    ));
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Result<Inventory> {
        Ok(serde_json::from_value(json!({
            "schema_version": 1,
            "build": {"binary_sha256":"a".repeat(64),"revision":"b".repeat(40),"target":crate::TARGET,"edition":"standard","features":[]},
            "link_map_sha256": "c".repeat(64),
            "components": [{"name":"llhttp","version":"9.2.1","description":"Bundled native code.","source_path":"example/llhttp","source_sha256":"d".repeat(64),"members":["example.rlib(http.o)"]}]
        }))?)
    }

    /// Preserve the Cargo graph, produce a native edge, and reject replay against another build.
    #[test]
    fn cyclonedx_preserves_existing_graph_and_is_idempotent() -> Result<()> {
        let mut inv = fixture()?;
        let base = json!({"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"trustd","bom-ref":"root","hashes":[{"alg":"SHA-256","content":inv.build.binary_sha256}]}},
            "components":[{"name":"libgit2-sys","bom-ref":"wrapper","purl":"pkg:cargo/libgit2-sys"}],
            "dependencies":[{"ref":"root","dependsOn":["wrapper"]},{"ref":"wrapper","dependsOn":[]}]});
        validate(&inv, &inv.build)?;
        let enriched = cyclonedx(base.clone(), &inv)?;
        assert_eq!(enriched["components"][0], base["components"][0]);
        assert_eq!(enriched["dependencies"][1], base["dependencies"][1]);
        assert_eq!(
            enriched["components"][1]["purl"],
            "pkg:generic/llhttp@9.2.1"
        );
        assert_eq!(
            enriched["dependencies"][0]["dependsOn"][1],
            enriched["components"][1]["bom-ref"]
        );
        assert_eq!(cyclonedx(enriched.clone(), &inv)?, enriched);
        let mut unhashed = base.clone();
        unhashed["metadata"]["component"]["hashes"] = json!([]);
        assert!(
            cyclonedx(unhashed, &inv)
                .is_err_and(|error| error.to_string().contains("missing CycloneDX root SHA-256"))
        );
        let mut stale = base;
        stale["components"]
            .as_array_mut()
            .context("fixture components")?
            .push(json!({
                "type":"library", "name":"llhttp", "purl":"pkg:generic/llhttp@9.2.1",
                "properties":[{"name":"trustify:native:source-sha256","value":"stale"}]
            }));
        assert!(
            cyclonedx(stale, &inv).is_err_and(|error| error.to_string().contains("source-sha256"))
        );
        let other = Build {
            binary_sha256: "e".repeat(64),
            ..serde_json::from_value(serde_json::to_value(&inv.build)?)?
        };
        assert!(validate(&inv, &other).is_err());
        inv.components[0].members.clear();
        assert!(validate(&inv, &inv.build).is_err());
        Ok(())
    }

    /// Keep SPDX package identities and relationships suitable for downstream import.
    #[test]
    fn spdx_has_build_digest_and_native_dependency() -> Result<()> {
        let inv = fixture()?;
        let sbom = spdx(&inv, "2025-01-01T00:00:00Z")?;
        assert_ne!(
            sbom["documentNamespace"],
            spdx(&inv, "2025-01-02T00:00:00Z")?["documentNamespace"]
        );
        assert_eq!(sbom["spdxVersion"], "SPDX-2.3");
        assert_eq!(
            sbom["packages"][0]["checksums"][0]["checksumValue"],
            inv.build.binary_sha256
        );
        assert_eq!(sbom["packages"][1]["versionInfo"], "9.2.1");
        assert_eq!(sbom["relationships"][1]["relationshipType"], "DEPENDS_ON");
        assert_eq!(
            sbom["relationships"][1]["relatedSpdxElement"],
            sbom["packages"][1]["SPDXID"]
        );
        Ok(())
    }
}
