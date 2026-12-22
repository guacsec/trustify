//! Reviewed source layouts and checksum-verified native identities.

use crate::error::{Context, Result, ToolError, ensure};
use crate::{Component, file_hash, hex, sha256};
use flate2::read::GzDecoder;
use regex::{Regex, escape};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    iter::once,
    path::{Component as Part, Path, PathBuf},
    sync::LazyLock,
};

/// A recognized subtree, not a claim that the subtree was linked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    crate_name: String,
    name: String,
    subtree: String,
    header: Option<String>,
    #[serde(default)]
    macros: Vec<String>,
    #[serde(default)]
    additional: Vec<String>,
    #[serde(default)]
    exclude_paths: Vec<String>,
    #[serde(default)]
    exclude_filenames: Vec<String>,
    suffix: Option<Suffix>,
}

/// Version convention that requires more than plain header macros.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Suffix {
    Git2Prerelease,
    LzmaStability,
    Pcre2Prerelease,
}

/// Versioned configuration bundled into the executable.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema_version: u32,
    rules: Vec<Rule>,
}

impl Rule {
    fn paths(&self) -> impl Iterator<Item = &str> {
        once(self.subtree.as_str()).chain(self.additional.iter().map(String::as_str))
    }
}

fn parse_rules(contents: &str) -> Result<Vec<Rule>> {
    let config: Config = serde_json::from_str(contents)?;
    ensure!(
        config.schema_version == 1 && !config.rules.is_empty(),
        "expected nonempty source rules schema 1"
    );
    let safe_path = |s: &str| {
        !s.contains('\\')
            && !s.is_empty()
            && s.split('/').all(|part| !matches!(part, "" | "." | ".."))
    };
    let mut claimed = BTreeSet::new();
    for rule in &config.rules {
        ensure!(
            !rule.crate_name.is_empty() && !rule.name.is_empty(),
            "missing source rule identity"
        );
        ensure!(
            rule.paths()
                .chain(rule.exclude_paths.iter().map(String::as_str))
                .chain(rule.header.as_deref())
                .all(safe_path)
                && rule
                    .exclude_filenames
                    .iter()
                    .all(|name| safe_path(name) && !name.contains('/')),
            "invalid relative path for {}",
            rule.name
        );
        ensure!(
            rule.paths()
                .all(|path| claimed.insert((&rule.crate_name, path))),
            "duplicate source subtree for {}",
            rule.name
        );
        ensure!(
            rule.header.is_some() != rule.macros.is_empty()
                && (rule.suffix.is_none() || rule.header.is_some()),
            "invalid version metadata for {}",
            rule.name
        );
        ensure!(
            rule.macros.iter().all(|name| !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')),
            "invalid version macro for {}",
            rule.name
        );
    }
    Ok(config.rules)
}

fn rules() -> Result<&'static [Rule]> {
    static RULES: LazyLock<Result<Vec<Rule>>> =
        LazyLock::new(|| parse_rules(include_str!("../source-rules.json")));
    RULES
        .as_deref()
        .map_err(|error| ToolError::InvalidEvidence(format!("invalid source-rules.json: {error}")))
}

/// Identifies a rule from the validated, embedded source table.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct RuleId(usize);

/// Select the most specific reviewed source rule for an observed translation unit.
pub(crate) fn identify(crate_name: &str, path: &Path) -> Result<RuleId> {
    let unknown = || {
        format!(
            "unrecognized retained source: {crate_name}/{}",
            path.display()
        )
    };
    let rules = rules()?;
    let mut matches = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.crate_name == crate_name)
        .flat_map(|(index, rule)| {
            rule.paths()
                .filter(|p| path.starts_with(p))
                .map(move |p| (Path::new(p).components().count(), index))
        })
        .collect::<Vec<_>>();
    matches.sort_unstable();
    let (depth, selected) = matches.pop().with_context(unknown)?;
    ensure!(
        matches.last().is_none_or(|other| other.0 != depth),
        "ambiguous retained source: {crate_name}/{}",
        path.display()
    );
    // An unknown nested library is not part of the parent library's identity.
    let rule = &rules[selected];
    ensure!(
        !rule
            .exclude_paths
            .iter()
            .any(|exclude| path.starts_with(exclude))
            && !rule
                .exclude_filenames
                .iter()
                .any(|exclude| path.ends_with(exclude)),
        "{}",
        unknown()
    );
    Ok(RuleId(selected))
}

fn definition(header: &str, name: &str, pattern: &str) -> Result<String> {
    let define = Regex::new(&format!(
        r"(?m)^[ \t]*#[ \t]*define[ \t]+{}(?:[ \t]+([^\r\n]*)|$)",
        escape(name)
    ))?;
    let value = Regex::new(&format!(r"\A{pattern}\z"))?;
    let mut definitions = define.captures_iter(header);
    let first = definitions
        .next()
        .with_context(|| format!("unrecognized source layout for {name}"))?;
    let body = first.get(1).map_or("", |m| m.as_str());
    let body = body
        .split("/*")
        .next()
        .unwrap_or("")
        .split("//")
        .next()
        .unwrap_or("")
        .trim();
    ensure!(
        definitions.next().is_none(),
        "duplicate definition for {name}"
    );
    Ok(value
        .captures(body)
        .and_then(|c| c.get(1))
        .with_context(|| format!("unrecognized source layout for {name}"))?
        .as_str()
        .to_owned())
}

fn version(rule: &Rule, header: &str) -> Result<String> {
    let mut version = if let [name] = rule.macros.as_slice() {
        definition(
            header,
            name,
            r#""(\d+(?:\.\d+){1,3}(?:[-_+][0-9A-Za-z.-]+)?)""#,
        )?
    } else {
        rule.macros
            .iter()
            .map(|name| definition(header, name, "([0-9]+)"))
            .collect::<Result<Vec<_>>>()?
            .join(".")
    };
    let tag = match rule.suffix {
        Some(Suffix::LzmaStability) => {
            let value = definition(
                header,
                "LZMA_VERSION_STABILITY",
                "LZMA_VERSION_STABILITY_(ALPHA|BETA|STABLE)",
            )?;
            (value != "STABLE").then(|| value.to_lowercase())
        }
        Some(Suffix::Git2Prerelease) => {
            let value = definition(
                header,
                "LIBGIT2_VERSION_PRERELEASE",
                r#"(NULL|"[0-9A-Za-z.-]+")"#,
            )?;
            (value != "NULL" && !version.contains(['-', '_', '+']))
                .then(|| value.trim_matches('"').to_owned())
        }
        Some(Suffix::Pcre2Prerelease) => {
            let value = definition(header, "PCRE2_PRERELEASE", "(-?[0-9A-Za-z.-]*)")?;
            (!value.is_empty()).then(|| value.trim_start_matches('-').to_owned())
        }
        _ => None,
    };
    if let Some(tag) = tag {
        version.push('-');
        version.push_str(&tag);
    }
    Ok(version)
}

/// Visit files beneath a directory without following directory symlinks.
pub(crate) fn visit_files(root: &Path, visit: &mut impl FnMut(&Path) -> Result<()>) -> Result<()> {
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in
            fs::read_dir(&dir).with_context(|| format!("read directory {}", dir.display()))?
        {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            } else {
                visit(&entry.path())?;
            }
        }
    }
    Ok(())
}

/// Files and identity metadata read from the checksum-locked crate.
struct VerifiedSource {
    files: BTreeSet<PathBuf>,
    header: Option<String>,
    vcs: Map<String, Value>,
}

fn verify_archive_files(
    rule: &Rule,
    crate_dir: &str,
    archive: &Path,
    root: &Path,
) -> Result<VerifiedSource> {
    let header_path = rule
        .header
        .as_deref()
        .map(|name| Path::new(&rule.subtree).join(name));
    let mut found = BTreeSet::new();
    let mut header = None;
    let mut vcs = Map::new();
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(archive)?));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let Ok(path) = path.strip_prefix(crate_dir) else {
            continue;
        };
        if path == Path::new(".cargo_vcs_info.json") {
            ensure!(
                entry.header().entry_type().is_file(),
                "invalid crate revision entry"
            );
            let value: Map<String, Value> = serde_json::from_reader(entry)?;
            if let Some(git) = value.get("git") {
                vcs = git
                    .as_object()
                    .context("malformed crate revision information")?
                    .clone();
            }
        } else if rule.paths().any(|p| path.starts_with(p)) && !entry.header().entry_type().is_dir()
        {
            ensure!(
                entry.header().entry_type().is_file()
                    && path.components().all(|p| matches!(p, Part::Normal(_)))
                    && found.insert(path.to_owned()),
                "unsupported source archive entry: {}",
                path.display()
            );
            let local = root
                .join(path)
                .canonicalize()
                .with_context(|| format!("missing build source {}", path.display()))?;
            ensure!(
                local.starts_with(root) && local.is_file(),
                "invalid build source {}",
                local.display()
            );
            let published = if Some(path) == header_path.as_deref() {
                let mut data = String::new();
                entry.read_to_string(&mut data)?;
                let digest = sha256(data.as_bytes())?;
                header = Some(data);
                digest
            } else {
                sha256(entry)?
            };
            ensure!(
                file_hash(&local)? == published,
                "build source differs from verified crate: {}",
                local.display()
            );
        }
    }
    ensure!(
        !found.is_empty() && (rule.header.is_none() || header.is_some()),
        "unsupported source layout for {}",
        rule.name
    );
    Ok(VerifiedSource {
        files: found,
        header,
        vcs,
    })
}

fn verify_local_layout(rule: &Rule, root: &Path, files: &BTreeSet<PathBuf>) -> Result<()> {
    let mut local_files = BTreeSet::<PathBuf>::new();
    for subtree in rule.paths() {
        let dir = root.join(subtree);
        if dir.exists() {
            visit_files(&dir, &mut |path| {
                local_files.insert(path.strip_prefix(root)?.to_owned());
                Ok(())
            })?;
        }
    }
    ensure!(
        files == &local_files,
        "unexpected or missing source files for {}",
        rule.name
    );
    Ok(())
}

/// Verify the selected source subtree against its locked archive before reading identity metadata.
pub(crate) fn resolve(
    id: RuleId,
    crate_version: &str,
    checksum: &str,
    archive: &Path,
    root: &Path,
    members: Vec<String>,
) -> Result<Component> {
    let rule = &rules()?[id.0];
    ensure!(
        hex(checksum, 64) && file_hash(archive)? == checksum,
        "Cargo.lock source checksum mismatch for {}",
        archive.display()
    );
    let crate_dir = format!("{}-{crate_version}", rule.crate_name);
    let verified = verify_archive_files(rule, &crate_dir, archive, root)?;
    verify_local_layout(rule, root, &verified.files)?;
    let version = verified
        .header
        .as_deref()
        .map(|header| version(rule, header))
        .transpose()?;
    let source_qualified = version
        .as_ref()
        .is_none_or(|value| value.contains(['-', '_', '+']));
    let source_path = format!("{crate_dir}/{}", rule.subtree);
    let description = if rule.header.is_some() {
        format!("Bundled native code from {source_path}.")
    } else {
        format!("Vendored subset from {source_path}.")
    };
    Ok(Component {
        name: rule.name.to_owned(),
        version,
        source_path,
        source_sha256: checksum.to_owned(),
        source_qualified,
        crate_vcs: Some(verified.vcs),
        description,
        members,
    })
}

#[cfg(test)]
mod config_tests {
    use super::*;

    /// Reject unsupported rules instead of silently reclassifying linked source.
    #[test]
    fn fail_closed_on_bad_config_or_unreviewed_source() -> Result<()> {
        assert!(parse_rules(r#"{"schema_version":2,"rules":[]}"#).is_err());
        assert!(parse_rules(r#"{"schema_version":1,"rules":[{"crate_name":"test","name":"test","subtree":"../wrong"}]}"#).is_err());
        assert!(identify("libgit2-sys", Path::new("libgit2/deps/zlib/zutil.c")).is_err());
        let rules = rules()?;
        let fiat = &rules[identify("ring", Path::new("third_party/fiat/asm/example.S"))?.0];
        assert_eq!(fiat.name, "Fiat Cryptography");
        assert!(fiat.header.is_none());
        let sha1dc = &rules[identify(
            "libgit2-sys",
            Path::new("libgit2/src/util/hash/sha1dc/sha1.c"),
        )?
        .0];
        assert_eq!(sha1dc.name, "SHA1DC (libgit2 subset)");
        assert!(sha1dc.header.is_none());
        Ok(())
    }
}
