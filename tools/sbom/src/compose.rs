//! Compose SBOMs without deserializing away unknown fields in the base document.

use crate::{Build, Component, Edition, Inventory, file_hash, hex, read_json, revision, sha256};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, SecondsFormat};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// Build binding and output choices for offline composition.
#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    inventory: PathBuf,
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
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
    #[arg(long)]
    source_date_epoch: Option<u64>,
    #[arg(long)]
    pub(crate) output: PathBuf,
}

/// Bind the inventory to an independent executable and compose the requested format.
pub(crate) fn enrich(args: &Args) -> Result<Value> {
    let mut inventory: Inventory = read_json(&args.inventory)?;
    let mut features = args.features.clone();
    features.sort();
    features.dedup();
    validate(
        &inventory,
        &Build {
            binary_sha256: file_hash(&args.binary)?,
            revision: args.revision.clone(),
            target: args.target.clone(),
            edition: args.edition,
            features,
        },
    )?;
    inventory.components.sort_by_cached_key(purl);
    if let Some(path) = &args.cyclonedx {
        cyclonedx(read_json(path)?, &inventory)
    } else {
        let epoch = args
            .source_date_epoch
            .context("expected --source-date-epoch")?;
        let timestamp =
            DateTime::from_timestamp(i64::try_from(epoch)?, 0).context("invalid epoch")?;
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
    revision(&expected.revision)?;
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

fn inspect(
    component: &Value,
    refs: &mut BTreeSet<String>,
    purls: &mut BTreeMap<String, usize>,
) -> Result<()> {
    ensure!(component.is_object(), "expected a CycloneDX component");
    if let Some(reference) = component.get("bom-ref").filter(|v| !v.is_null()) {
        let reference = reference
            .as_str()
            .filter(|s| !s.is_empty())
            .context("invalid CycloneDX bom-ref")?;
        ensure!(
            refs.insert(reference.to_owned()),
            "duplicate CycloneDX bom-ref: {reference}"
        );
    }
    if let Some(purl) = component["purl"].as_str() {
        *purls.entry(purl.to_owned()).or_default() += 1;
    }
    if let Some(children) = component.get("components") {
        for child in children
            .as_array()
            .context("nested components is not an array")?
        {
            inspect(child, refs, purls)?;
        }
    }
    Ok(())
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
    if root.get("hashes").is_some() {
        for entry in objects(root, "hashes")? {
            ensure!(
                entry["alg"] != "SHA-256"
                    || entry["content"]
                        .as_str()
                        .is_some_and(|h| h.eq_ignore_ascii_case(&inv.build.binary_sha256)),
                "CycloneDX root SHA-256 does not match the build executable"
            );
        }
    }
    let properties = objects(root, "properties")?;
    let evidence =
        canonical(&json!({"link_map_sha256": inv.link_map_sha256, "components": inv.components}))?;
    for (name, value) in [
        ("trustify:native:build", canonical(&inv.build)?),
        (
            "trustify:native:evidence-sha256",
            sha256(evidence.as_bytes())?,
        ),
    ] {
        let recorded: Vec<_> = properties.iter().filter(|p| p["name"] == name).collect();
        match recorded.as_slice() {
            [] => properties.push(json!({"name": name, "value": value})),
            [record] if record["value"] == value => (),
            _ => anyhow::bail!("CycloneDX document conflicts with {name}"),
        }
    }
    Ok(())
}

fn cyclonedx(mut document: Value, inv: &Inventory) -> Result<Value> {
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
    let mut refs = BTreeSet::new();
    let mut purls = BTreeMap::new();
    inspect(root, &mut refs, &mut purls)?;
    bind(root, inv)?;
    for component in objects(&mut document, "components")? {
        inspect(component, &mut refs, &mut purls)?;
    }
    let mut links = Vec::new();
    for c in &inv.components {
        let purl = purl(c);
        ensure!(
            purls.get(&purl).copied().unwrap_or_default() < 2,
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
                ensure!(
                    refs.insert(reference.clone()),
                    "CycloneDX bom-ref collision: {reference}"
                );
                let mut value = json!({"type":"library", "bom-ref":reference, "name":c.name,
                    "purl":purl, "description":c.description, "properties":[
                        {"name":"trustify:native:source-path","value":c.source_path},
                        {"name":"trustify:native:source-sha256","value":c.source_sha256}]});
                if let Some(version) = &c.version {
                    value["version"] = json!(version);
                }
                objects(&mut document, "components")?.push(value);
                links.push(reference);
            }
            [component] => {
                if let Some(existing) = component["bom-ref"].as_str() {
                    links.push(existing.to_owned());
                } else {
                    ensure!(
                        refs.insert(reference.clone()),
                        "CycloneDX bom-ref collision: {reference}"
                    );
                    component["bom-ref"] = json!(reference);
                    links.push(reference);
                }
            }
            _ => anyhow::bail!("ambiguous existing CycloneDX component: {purl}"),
        }
    }
    let deps = objects(&mut document, "dependencies")?;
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
        _ => anyhow::bail!("multiple dependency entries for the CycloneDX root"),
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
    Ok(
        json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
        "name":"trustd-native","documentNamespace":format!("https://guacsec.github.io/trustify/sbom/native/{}", sha256(binding.as_bytes())?),
        "creationInfo":{"created":created,"creators":["Tool: trustify-native-sbom-1"]},"packages":packages,"relationships":relationships}),
    )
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
        let base = json!({"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"trustd","bom-ref":"root"}},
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
