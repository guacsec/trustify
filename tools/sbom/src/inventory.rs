//! Join retained LLD inputs to target Cargo archives and compiler records.

use crate::{
    Build, Component, Edition, Inventory, TARGET, file_hash, read_json, revision, sha256, source,
    write_json,
};
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    io::{BufRead, BufReader, Read},
    path::{Component as Part, Path, PathBuf},
    process::{Command, ExitCode},
};

/// Input files and release lane for collection from a single build.
#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    binary: PathBuf,
    #[arg(long)]
    map: PathBuf,
    #[arg(long)]
    cargo_messages: PathBuf,
    #[arg(long)]
    lock: PathBuf,
    #[arg(long)]
    registry: PathBuf,
    #[arg(long)]
    revision: String,
    #[arg(long, default_value = "standard")]
    edition: Edition,
    #[arg(long)]
    pub(crate) output: PathBuf,
}

/// Compiler sidecar linking one object to a translation unit.
#[derive(Deserialize, Serialize)]
struct Record {
    schema_version: u32,
    source: PathBuf,
    source_sha256: String,
    object_sha256: String,
}

/// Forward a compile command unchanged; record only unambiguous object/source pairs.
pub(crate) fn record(compiler: &Path, args: &[OsString]) -> Result<ExitCode> {
    let status = Command::new(compiler)
        .args(args)
        .status()
        .with_context(|| format!("run {}", compiler.display()))?;
    if !status.success() {
        return Ok(status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from));
    }
    let Some(index) = args.iter().position(|a| a == "-o").map(|i| i + 1) else {
        return Ok(ExitCode::SUCCESS);
    };
    if !args.iter().any(|a| a == "-c") {
        return Ok(ExitCode::SUCCESS);
    }
    let Some(object) = args
        .get(index)
        .map(Path::new)
        .filter(|path| path.extension().is_some_and(|e| e == "o"))
    else {
        return Ok(ExitCode::SUCCESS);
    };
    let sources = args
        .iter()
        .enumerate()
        .filter_map(|(i, a)| {
            let path = Path::new(a);
            (i != index
                && !a.as_encoded_bytes().starts_with(b"-")
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| matches!(e, "c" | "cc" | "cpp" | "cxx" | "s" | "S"))
                && path.is_file())
            .then_some(path)
        })
        .collect::<Vec<_>>();
    if let [source] = sources.as_slice() {
        let source = source.canonicalize()?;
        write_json(
            &object.with_extension("o.native-v1.json"),
            &Record {
                schema_version: 1,
                source_sha256: file_hash(&source)?,
                source,
                object_sha256: file_hash(object)?,
            },
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn retained(path: &Path) -> Result<BTreeSet<String>> {
    let file = File::open(path).with_context(|| format!("open linker map {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header = lines.next().context("empty linker map")??;
    ensure!(
        header
            .split_whitespace()
            .eq("VMA LMA Size Align Out In Symbol".split_whitespace()),
        "expected a 64-bit ELF LLD link map"
    );
    let mut live = false;
    let mut inputs = BTreeSet::new();
    for (line, row) in lines.enumerate() {
        let row = row?;
        let Some((address, size, label)) = row
            .get(..16)
            .zip(row.get(34..42))
            .zip(row.get(49..))
            .map(|((a, s), l)| (a, s, l))
        else {
            anyhow::bail!("{}:{}: malformed ELF LLD row", path.display(), line + 2);
        };
        let size = u64::from_str_radix(size.trim(), 16)
            .with_context(|| format!("{}:{}: malformed ELF LLD size", path.display(), line + 2))?;
        ensure!(
            !label.is_empty(),
            "{}:{}: malformed ELF LLD row",
            path.display(),
            line + 2
        );
        if !label.starts_with(' ') {
            live = ![".debug", ".zdebug", ".rel", ".eh_frame"]
                .iter()
                .any(|prefix| label.starts_with(prefix));
            continue;
        }
        if let Some(input) = label
            .strip_prefix("        ")
            .filter(|s| !s.starts_with(' '))
            && live
            && size > 0
            && u64::from_str_radix(address.trim(), 16)? > 0
            && let Some((name, section)) = input.rsplit_once(":(.")
            && section.ends_with(')')
            && name != "<internal>"
        {
            inputs.insert(name.to_owned());
        }
    }
    ensure!(!inputs.is_empty(), "no retained ELF LLD input sections");
    Ok(inputs)
}

/// Cargo's exact target archives, build-script outputs, and executable binding.
struct CargoBuild {
    archives: BTreeMap<PathBuf, String>,
    outputs: BTreeMap<String, PathBuf>,
    executable: PathBuf,
    features: Vec<String>,
}

fn field<'a>(event: &'a Value, name: &str) -> Result<&'a str> {
    event[name]
        .as_str()
        .filter(|v| !v.is_empty())
        .with_context(|| format!("missing Cargo message field {name}"))
}

fn cargo_build(path: &Path) -> Result<CargoBuild> {
    let mut archives = BTreeMap::new();
    let mut outputs = Vec::new();
    let mut executable = None;
    let mut finished = false;
    for (line, event) in BufReader::new(File::open(path)?).lines().enumerate() {
        let event: Value = serde_json::from_str(&event?)
            .with_context(|| format!("invalid Cargo JSON at {}:{}", path.display(), line + 1))?;
        match field(&event, "reason")? {
            "build-finished" => finished = event["success"] == true,
            "compiler-artifact" => {
                let name = field(&event["target"], "name")?;
                if name == "trustd" && !event["executable"].is_null() {
                    let features: Vec<String> = serde_json::from_value(event["features"].clone())?;
                    ensure!(
                        executable
                            .replace((PathBuf::from(field(&event, "executable")?), features))
                            .is_none(),
                        "multiple trustd executables in Cargo evidence"
                    );
                }
                for name in event["filenames"]
                    .as_array()
                    .context("missing Cargo artifact filenames")?
                {
                    let name = name.as_str().context("invalid Cargo artifact filename")?;
                    if name.ends_with(".rlib") {
                        let owner = field(&event, "package_id")?;
                        ensure!(
                            archives
                                .entry(PathBuf::from(name))
                                .or_insert_with(|| owner.to_owned())
                                == owner,
                            "ambiguous Cargo owner for {name}"
                        );
                    }
                }
            }
            "build-script-executed" => outputs.push((
                field(&event, "package_id")?.to_owned(),
                PathBuf::from(field(&event, "out_dir")?),
            )),
            _ => (),
        }
    }
    let (executable, mut features) =
        executable.context("missing trustd executable in Cargo evidence")?;
    ensure!(
        finished && executable.is_absolute(),
        "expected one successful trustd build"
    );
    let release = executable
        .parent()
        .context("missing Cargo release directory")?;
    ensure!(
        release.ends_with(Path::new(TARGET).join("release")),
        "trustd was not built for {TARGET}/release"
    );
    let deps = release.join("deps");
    archives.retain(|path, _| path.parent() == Some(&deps));
    let mut target_outputs = BTreeMap::new();
    for (owner, output) in outputs {
        if output.starts_with(release.join("build")) {
            ensure!(
                target_outputs
                    .entry(owner.clone())
                    .or_insert_with(|| output.clone())
                    == &output,
                "ambiguous target build output for {owner}"
            );
        }
    }
    features.sort();
    Ok(CargoBuild {
        archives,
        outputs: target_outputs,
        executable,
        features,
    })
}

fn toolchain(input: &str, allowed: &Regex) -> bool {
    let mut path = PathBuf::new();
    for part in Path::new(input).components() {
        if part == Part::ParentDir {
            path.pop();
        } else {
            path.push(part);
        }
    }
    path.to_str().is_some_and(|p| allowed.is_match(p))
}

fn ar(command: &str, archive: &Path, member: Option<&str>) -> Result<Vec<u8>> {
    let output = Command::new("ar")
        .arg(command)
        .arg(archive)
        .args(member)
        .output()?;
    ensure!(
        output.status.success(),
        "ar {command} {}: {}",
        archive.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn resolve_archive(
    archive: &Path,
    members: &BTreeSet<String>,
    out: &Path,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut magic = [0; 8];
    File::open(archive)?.read_exact(&mut magic)?;
    ensure!(
        &magic == b"!<arch>\n",
        "expected a regular archive: {}",
        archive.display()
    );
    let listed = String::from_utf8(ar("t", archive, None)?)?;
    let mut counts = BTreeMap::new();
    for name in listed.lines() {
        *counts.entry(name).or_insert(0usize) += 1;
    }
    let valid = Regex::new(r"\A[A-Za-z0-9_][A-Za-z0-9_.+\-]*\.o\z")?;
    let mut records = BTreeMap::<String, Vec<PathBuf>>::new();
    source::visit_files(out, &mut |path| {
        if let Some(name) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".native-v1.json"))
            && members.contains(name)
        {
            records
                .entry(name.to_owned())
                .or_default()
                .push(path.to_owned());
        }
        Ok(())
    })?;
    let mut resolved = BTreeMap::new();
    for member in members {
        ensure!(
            valid.is_match(member) && counts.get(member.as_str()) == Some(&1),
            "expected exactly one supported archive member {}({member})",
            archive.display()
        );
        let hash = sha256(ar("p", archive, Some(member))?.as_slice())?;
        let mut sources = BTreeSet::new();
        for path in records.get(member).into_iter().flatten() {
            let record: Record = read_json(path)?;
            ensure!(
                record.schema_version == 1,
                "{}: unsupported compile evidence",
                path.display()
            );
            if record.object_sha256 != hash {
                continue;
            }
            ensure!(
                record.source.is_absolute() && file_hash(&record.source)? == record.source_sha256,
                "{}: invalid or changed recorded source {}",
                path.display(),
                record.source.display()
            );
            sources.insert(record.source);
        }
        ensure!(
            sources.len() == 1,
            "{}({member}): missing or ambiguous compile evidence",
            archive.display()
        );
        if let Some(path) = sources.pop_first() {
            resolved.insert(member.to_owned(), path);
        }
    }
    Ok(resolved)
}

/// Identity and archive checksum from Cargo's lockfile.
#[derive(Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
}

/// Package records in a Cargo lockfile.
#[derive(Deserialize)]
struct Lock {
    package: Vec<LockPackage>,
}

type ArchiveMembers = BTreeMap<PathBuf, BTreeSet<String>>;

fn components(
    owner: &str,
    archive_members: ArchiveMembers,
    out: &Path,
    lock: &Lock,
    registry: &Path,
) -> Result<Vec<Component>> {
    const INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";
    let (crate_name, version) = owner
        .strip_prefix(INDEX)
        .and_then(|s| s.strip_prefix('#'))
        .and_then(|s| s.split_once('@'))
        .with_context(|| format!("unsupported Cargo source: {owner}"))?;
    let package = Regex::new(r"\A[A-Za-z0-9_-]+\z")?;
    let semver = Regex::new(r"\A[0-9A-Za-z.+-]+\z")?;
    ensure!(
        package.is_match(crate_name) && semver.is_match(version),
        "invalid registry package identity: {owner}"
    );
    let matching = lock
        .package
        .iter()
        .filter(|p| {
            p.name == crate_name && p.version == version && p.source.as_deref() == Some(INDEX)
        })
        .collect::<Vec<_>>();
    let [package] = matching.as_slice() else {
        anyhow::bail!("expected one checksum-locked package for {owner}")
    };
    let checksum = package
        .checksum
        .as_deref()
        .context("missing registry checksum")?;
    let crate_dir = format!("{crate_name}-{version}");
    let mut roots = Vec::new();
    for dir in fs::read_dir(registry.join("src"))? {
        let dir = dir?;
        let root = dir.path().join(&crate_dir);
        if root.is_dir() {
            roots.push((root.canonicalize()?, dir.file_name()));
        }
    }
    let [(root, cache)] = roots.as_slice() else {
        anyhow::bail!("expected one unpacked source for {owner}")
    };
    let crate_archive = registry
        .join("cache")
        .join(cache)
        .join(format!("{crate_dir}.crate"));
    let mut groups = BTreeMap::<usize, Vec<String>>::new();
    for (archive, members) in archive_members {
        for (member, source) in resolve_archive(&archive, &members, out)? {
            let relative = source.strip_prefix(root).with_context(|| {
                format!(
                    "compiled source outside the locked crate: {}",
                    source.display()
                )
            })?;
            groups
                .entry(source::identify(crate_name, relative)?)
                .or_default()
                .push(format!("{}({member})", archive.display()));
        }
    }
    groups
        .into_iter()
        .map(|(rule, mut members)| {
            members.sort();
            source::resolve(rule, version, checksum, &crate_archive, root, members)
        })
        .collect()
}

/// Collect retained native inputs from exactly one supported release build.
pub(crate) fn collect(args: &Args) -> Result<Inventory> {
    revision(&args.revision)?;
    let cargo = cargo_build(&args.cargo_messages)?;
    let digest = file_hash(&args.binary)?;
    let expected = match args.edition {
        Edition::Standard => &["trustify-ui", "ui-console"][..],
        Edition::Pm => &["bundled", "garage-door", "pm", "trustify-ui", "ui-console"][..],
    };
    ensure!(
        cargo.features == expected && file_hash(&cargo.executable)? == digest,
        "expected the executable from the {:?} release build with {expected:?}",
        args.edition
    );
    let lock: Lock = toml::from_str(&fs::read_to_string(&args.lock)?)?;
    let allowed = Regex::new(
        r"\A/usr/lib/(?:x86_64-linux-gnu/(?:Scrt1\.o|crti\.o|crtn\.o|libc_nonshared\.a\((?:atexit|pthread_atfork)\.oS\))|gcc/x86_64-linux-gnu/[0-9]+/crt(?:begin|end)S\.o)\z",
    )?;
    let mut owners = BTreeMap::<String, ArchiveMembers>::new();
    let mut issues = Vec::new();
    for input in retained(&args.map)? {
        let archive = input
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once('('))
            .filter(|(path, _)| path.ends_with(".rlib"));
        if archive
            .map_or(input.as_str(), |(_, member)| member)
            .ends_with(".rcgu.o")
        {
            continue;
        }
        if let Some((path, member)) = archive
            && let Some(owner) = cargo.archives.get(Path::new(path))
        {
            owners
                .entry(owner.clone())
                .or_default()
                .entry(PathBuf::from(path))
                .or_default()
                .insert(member.to_owned());
        } else if !toolchain(&input, &allowed) {
            issues.push(format!("unclassified retained input: {input}"));
        }
    }
    let mut inventory = Vec::new();
    for (owner, members) in owners {
        let result = cargo
            .outputs
            .get(&owner)
            .context("missing target build output")
            .and_then(|out| components(&owner, members, out, &lock, &args.registry));
        match result {
            Ok(found) => inventory.extend(found),
            Err(error) => issues.push(format!("{owner}: {error:#}")),
        }
    }
    if inventory.is_empty() {
        issues.push("no components".to_owned());
    }
    ensure!(
        issues.is_empty(),
        "unverified native attribution:\n{}",
        issues.join("\n")
    );
    Ok(Inventory {
        schema_version: 1,
        build: Build {
            binary_sha256: digest,
            revision: args.revision.clone(),
            target: TARGET.to_owned(),
            edition: args.edition,
            features: cargo.features,
        },
        link_map_sha256: file_hash(&args.map)?,
        components: inventory,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;

    /// Exercise the same-build join with a real compiler and archive, including nested identity.
    #[test]
    fn collects_retained_object_and_rejects_missing_evidence() -> Result<()> {
        // Given a locked source snapshot, a recorded object, and the Cargo/linker records.
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let registry = root.join("registry");
        let name = "libgit2-sys-0.1.0";
        let relative = "libgit2/deps/llhttp";
        let crate_root = registry.join("src/index").join(name);
        let source = crate_root.join(relative).join("http.c");
        fs::create_dir_all(source.parent().context("source parent")?)?;
        fs::write(&source, "int bundled(void) { return 42; }\n")?;
        fs::write(
            source.with_file_name("llhttp.h"),
            "#define LLHTTP_VERSION_MAJOR 9\n#define LLHTTP_VERSION_MINOR 2\n#define LLHTTP_VERSION_PATCH 1\n",
        )?;
        let archive = registry.join("cache/index").join(format!("{name}.crate"));
        fs::create_dir_all(archive.parent().context("cache parent")?)?;
        let mut tar = tar::Builder::new(GzEncoder::new(
            File::create(&archive)?,
            Compression::default(),
        ));
        for path in [&source, &source.with_file_name("llhttp.h")] {
            tar.append_path_with_name(path, Path::new(name).join(path.strip_prefix(&crate_root)?))?;
        }
        tar.into_inner()?.finish()?;
        let lock = root.join("Cargo.lock");
        let index = "registry+https://github.com/rust-lang/crates.io-index";
        fs::write(
            &lock,
            format!(
                "[[package]]\nname = \"libgit2-sys\"\nversion = \"0.1.0\"\nsource = \"{index}\"\nchecksum = \"{}\"\n",
                file_hash(&archive)?
            ),
        )?;

        let release = root.join(TARGET).join("release");
        let out = release.join("build/libgit2-sys/out");
        fs::create_dir_all(&out)?;
        fs::create_dir_all(release.join("deps"))?;
        let object = out.join("http.o");
        let compile = [
            OsString::from("-c"),
            source.into_os_string(),
            OsString::from("-o"),
            object.clone().into_os_string(),
        ];
        assert_eq!(record(Path::new("cc"), &compile)?, ExitCode::SUCCESS);
        let rlib = release.join("deps/liblibgit2_sys.rlib");
        ensure!(
            Command::new("ar")
                .arg("rcs")
                .arg(&rlib)
                .arg(&object)
                .status()?
                .success(),
            "ar fixture failed"
        );
        let binary = release.join("trustd");
        fs::copy(&object, &binary)?;
        let owner = format!("{index}#libgit2-sys@0.1.0");
        let messages = root.join("cargo.jsonl");
        let events = [
            json!({"reason":"build-script-executed","package_id":owner,"out_dir":out}),
            json!({"reason":"compiler-artifact","package_id":owner,"target":{"name":"libgit2_sys"},"filenames":[rlib],"fresh":true}),
            json!({"reason":"compiler-artifact","target":{"name":"trustd"},"executable":binary,"features":["trustify-ui","ui-console"],"filenames":[binary]}),
            json!({"reason":"build-finished","success":true}),
        ];
        fs::write(
            &messages,
            events
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let map = root.join("trustd.map");
        let map_row = |label: &str| {
            format!(
                "{:>16} {:>16} {:>8} {:>5} {label}\n",
                "1000", "1000", "8", "4"
            )
        };
        let live = format!("{}(http.o)", rlib.display());
        fs::write(
            &map,
            format!(
                "VMA LMA Size Align Out In Symbol\n{}{}",
                map_row(".text"),
                map_row(&format!("        {live}:(.text)"))
            ),
        )?;
        let args = Args {
            binary,
            map,
            cargo_messages: messages,
            lock,
            registry,
            revision: "a".repeat(40),
            edition: Edition::Standard,
            output: root.join("inventory.json"),
        };

        // When collecting the linked members, then use the nested library's header.
        let inventory = collect(&args)?;
        let [component] = inventory.components.as_slice() else {
            anyhow::bail!("expected only llhttp")
        };
        assert_eq!(component.name, "llhttp");
        assert_eq!(component.version.as_deref(), Some("9.2.1"));
        assert_eq!(component.members, [live]);

        // Removing a required sidecar must stop attribution, not drop llhttp.
        fs::remove_file(object.with_extension("o.native-v1.json"))?;
        assert!(collect(&args).is_err_and(|err| {
            err.to_string()
                .contains("missing or ambiguous compile evidence")
        }));
        Ok(())
    }
}
