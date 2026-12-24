//! Join retained LLD inputs to target Cargo archives and compiler records.

use crate::error::{Context, Result, bail, ensure};
use crate::{
    Build, Component, Edition, Inventory, TARGET, file_hash, link, parse_revision, read_json,
    sha256, source, write_json,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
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
    vendor: Option<PathBuf>,
    #[arg(long, value_parser = parse_revision)]
    revision: String,
    #[arg(long, default_value = "standard")]
    edition: Edition,
    #[arg(long = "feature")]
    features: Vec<String>,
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
        return Ok(link::exit_code(status));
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

fn retained(map: &[u8]) -> Result<BTreeSet<String>> {
    let mut lines = map.lines();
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
            bail!("line {}: malformed ELF LLD row", line + 2);
        };
        let size = u64::from_str_radix(size.trim(), 16)
            .with_context(|| format!("line {}: malformed ELF LLD size", line + 2))?;
        ensure!(
            !label.is_empty(),
            "line {}: malformed ELF LLD row",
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
        {
            let (name, _) = input
                .strip_suffix(')')
                .and_then(|label| label.rsplit_once(":("))
                .filter(|(name, section)| !name.is_empty() && !section.is_empty())
                .with_context(|| {
                    format!(
                        "line {}: unrecognized retained ELF LLD input: {input}",
                        line + 2
                    )
                })?;
            if name != "<internal>" {
                inputs.insert(name.to_owned());
            }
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

/// The Cargo message kinds needed to reconcile the final link with its build.
#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum CargoMessage {
    BuildFinished {
        success: bool,
    },
    CompilerArtifact {
        package_id: String,
        target: CargoTarget,
        executable: Option<PathBuf>,
        features: Vec<String>,
        filenames: Vec<PathBuf>,
    },
    BuildScriptExecuted {
        package_id: String,
        out_dir: PathBuf,
    },
    #[serde(other)]
    Other,
}

/// Cargo's artifact target identity.
#[derive(Deserialize)]
struct CargoTarget {
    name: String,
}

/// Cargo evidence before restricting paths to the target's output directory.
#[derive(Default)]
struct CargoCapture {
    archives: BTreeMap<PathBuf, String>,
    outputs: Vec<(String, PathBuf)>,
    executable: Option<(PathBuf, Vec<String>)>,
    finished: Option<bool>,
}

fn record_archives(
    archives: &mut BTreeMap<PathBuf, String>,
    filenames: &[PathBuf],
    target: &str,
    owner: &str,
) -> Result<()> {
    let staged_name = format!("lib{target}.rlib");
    for path in filenames {
        let archive = match path.extension().and_then(|ext| ext.to_str()) {
            Some("rlib") => path.clone(),
            Some("rmeta") => {
                // Cargo can report a workspace library's staging alias plus its hashed
                // metadata. The linker uses the archive next to that metadata instead.
                let Some(deps) = path.parent().filter(|dir| dir.ends_with("deps")) else {
                    continue;
                };
                let Some(release) = deps.parent() else {
                    continue;
                };
                let prefix = format!("lib{target}-");
                if !filenames.contains(&release.join(&staged_name))
                    || !path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .and_then(|name| name.strip_prefix(&prefix))
                        .is_some_and(|hash| crate::hex(hash, 16))
                {
                    continue;
                }
                let archive = path.with_extension("rlib");
                if !archive.is_file() {
                    continue;
                }
                archive
            }
            _ => continue,
        };
        ensure!(
            archives
                .entry(archive.clone())
                .or_insert_with(|| owner.to_owned())
                == owner,
            "ambiguous Cargo owner for {}",
            archive.display()
        );
    }
    Ok(())
}

fn read_cargo_capture(path: &Path) -> Result<CargoCapture> {
    let mut capture = CargoCapture::default();
    for (line, event) in BufReader::new(File::open(path)?).lines().enumerate() {
        let event: CargoMessage = serde_json::from_str(&event?)
            .with_context(|| format!("invalid Cargo JSON at {}:{}", path.display(), line + 1))?;
        ensure!(
            capture.finished.is_none(),
            "Cargo capture contains records after build-finished"
        );
        match event {
            CargoMessage::BuildFinished { success } => capture.finished = Some(success),
            CargoMessage::CompilerArtifact {
                package_id,
                target,
                executable,
                features,
                filenames,
            } => {
                ensure!(
                    !package_id.is_empty() && !target.name.is_empty(),
                    "missing Cargo package or target name"
                );
                if target.name == "trustd"
                    && let Some(path) = executable
                {
                    ensure!(
                        capture.executable.replace((path, features)).is_none(),
                        "multiple trustd executables in Cargo evidence"
                    );
                }
                record_archives(&mut capture.archives, &filenames, &target.name, &package_id)?;
            }
            CargoMessage::BuildScriptExecuted {
                package_id,
                out_dir,
            } => capture.outputs.push((package_id, out_dir)),
            CargoMessage::Other => (),
        }
    }
    Ok(capture)
}

fn cargo_build(path: &Path) -> Result<CargoBuild> {
    let CargoCapture {
        mut archives,
        outputs,
        executable,
        finished,
    } = read_cargo_capture(path)?;
    let (executable, mut features) =
        executable.context("missing trustd executable in Cargo evidence")?;
    ensure!(
        finished == Some(true) && executable.is_absolute(),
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

/// Archive operations needed to verify retained linker members.
enum ArchiveOperation<'a> {
    List,
    Read(&'a str),
}

// macOS's default ar treats the trailing slash in GNU archive member names as
// part of the name. Linux's ar and llvm-ar both read GNU archives correctly.
const AR: &str = if cfg!(target_os = "macos") {
    "llvm-ar"
} else {
    "ar"
};

fn ar(operation: ArchiveOperation<'_>, archive: &Path) -> Result<Vec<u8>> {
    let (command, member) = match operation {
        ArchiveOperation::List => ("t", None),
        ArchiveOperation::Read(member) => ("p", Some(member)),
    };
    let output = Command::new(AR)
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
    let listed = String::from_utf8(ar(ArchiveOperation::List, archive)?)?;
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
        let hash = sha256(ar(ArchiveOperation::Read(member), archive)?.as_slice())?;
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

impl Lock {
    fn package(&self, owner: &str) -> Result<&LockPackage> {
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
        let matching = self
            .package
            .iter()
            .filter(|p| {
                p.name == crate_name && p.version == version && p.source.as_deref() == Some(INDEX)
            })
            .collect::<Vec<_>>();
        let [package] = matching.as_slice() else {
            bail!("expected one checksum-locked package for {owner}")
        };
        Ok(package)
    }
}

/// The archive authenticates either the original registry tree or a vendored copy.
struct LockedSource {
    root: PathBuf,
    archive: PathBuf,
}

fn locked_source(
    package: &LockPackage,
    registry: &Path,
    vendor: Option<&Path>,
) -> Result<LockedSource> {
    let crate_dir = format!("{}-{}", package.name, package.version);
    let archive_name = format!("{crate_dir}.crate");
    let mut roots = Vec::new();
    let mut archives = Vec::new();
    if let Some(vendor) = vendor {
        for root in [vendor.join(&crate_dir), vendor.join(&package.name)] {
            if root.is_dir() {
                roots.push(root.canonicalize()?);
            }
        }
    } else {
        for dir in fs::read_dir(registry.join("src"))? {
            let root = dir?.path().join(&crate_dir);
            if root.is_dir() {
                roots.push(root.canonicalize()?);
            }
        }
    }
    for dir in fs::read_dir(registry.join("cache"))? {
        let archive = dir?.path().join(&archive_name);
        if archive.is_file() {
            archives.push(archive.canonicalize()?);
        }
    }
    let [root] = roots.as_slice() else {
        bail!("expected one unpacked or vendored source for {crate_dir}")
    };
    let [archive] = archives.as_slice() else {
        bail!(
            "expected one prefetched {archive_name} under {}/cache",
            registry.display()
        )
    };
    Ok(LockedSource {
        root: root.clone(),
        archive: archive.clone(),
    })
}

fn components(
    package: &LockPackage,
    archive_members: ArchiveMembers,
    out: &Path,
    locked: &LockedSource,
) -> Result<Vec<Component>> {
    let checksum = package
        .checksum
        .as_deref()
        .context("missing registry checksum")?;
    let mut groups = BTreeMap::<source::RuleId, Vec<String>>::new();
    for (archive, members) in archive_members {
        for (member, source) in resolve_archive(&archive, &members, out)? {
            let relative = source.strip_prefix(&locked.root).with_context(|| {
                format!(
                    "compiled source outside the locked crate: {}",
                    source.display()
                )
            })?;
            groups
                .entry(source::identify(&package.name, relative)?)
                .or_default()
                .push(format!("{}({member})", archive.display()));
        }
    }
    groups
        .into_iter()
        .map(|(rule, mut members)| {
            members.sort();
            source::resolve(
                rule,
                &package.version,
                checksum,
                &locked.archive,
                &locked.root,
                members,
            )
        })
        .collect()
}

fn trusted_rust_archive(path: &Path, member: &str, cargo: &CargoBuild, sysroot: &Path) -> bool {
    if !cargo.archives.contains_key(path) && path.parent() != Some(sysroot) {
        return false;
    }
    path.file_stem()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("lib"))
        .is_some_and(|stem| link::rust_unit(stem, member))
}

fn rust_sysroot() -> Result<PathBuf> {
    let output = Command::new("rustc")
        .args(["--print", "target-libdir", "--target", TARGET])
        .output()?;
    ensure!(
        output.status.success(),
        "failed to locate installed Rust target libraries"
    );
    Ok(PathBuf::from(String::from_utf8(output.stdout)?.trim()))
}

fn attribute(
    args: &Args,
    cargo: &CargoBuild,
    inputs: BTreeSet<String>,
    rust_objects: &BTreeSet<PathBuf>,
) -> Result<Vec<Component>> {
    let lock: Lock = toml::from_str(&fs::read_to_string(&args.lock)?)?;
    let allowed = Regex::new(
        r"\A/usr/lib/(?:x86_64-linux-gnu/(?:Scrt1\.o|crti\.o|crtn\.o|libc_nonshared\.a\((?:atexit|pthread_atfork)\.oS\))|gcc/x86_64-linux-gnu/[0-9]+/crt(?:begin|end)S\.o)\z",
    )?;
    let mut owners = BTreeMap::<String, ArchiveMembers>::new();
    let mut issues = Vec::new();
    let sysroot = rust_sysroot()?;
    for input in inputs {
        let archive = input
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once('('))
            .filter(|(path, _)| path.ends_with(".rlib"));
        if rust_objects.contains(Path::new(&input))
            || archive.is_some_and(|(path, member)| {
                trusted_rust_archive(Path::new(path), member, cargo, &sysroot)
            })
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
        let result = (|| {
            let out = cargo
                .outputs
                .get(&owner)
                .context("missing target build output")?;
            let package = lock.package(&owner)?;
            let locked = locked_source(package, &args.registry, args.vendor.as_deref())?;
            components(package, members, out, &locked)
        })();
        match result {
            Ok(found) => inventory.extend(found),
            Err(error) => issues.push(format!("{owner}: {:#}", anyhow::Error::new(error))),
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
    Ok(inventory)
}

/// Collect retained native inputs from exactly one supported release build.
pub(crate) fn collect(args: &Args) -> Result<Inventory> {
    let cargo = cargo_build(&args.cargo_messages)?;
    let digest = file_hash(&args.binary)?;
    let expected = args.edition.features(&args.features)?;
    ensure!(
        cargo.features == expected && file_hash(&cargo.executable)? == digest,
        "expected the executable from the {:?} release build with {expected:?}",
        args.edition
    );
    let (map, link_map_sha256, rust_objects) =
        link::verified_map(&args.map, &digest, &args.revision)?;
    let inputs = retained(&map).with_context(|| format!("parse {}", args.map.display()))?;
    Ok(Inventory {
        components: attribute(args, &cargo, inputs, &rust_objects)?,
        schema_version: 1,
        build: Build {
            binary_sha256: digest,
            revision: args.revision.clone(),
            target: TARGET.to_owned(),
            edition: args.edition,
            features: cargo.features,
        },
        link_map_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::{Value, json};

    /// Cargo stages a workspace rlib but identifies the hashed linker artifact via its own metadata entry.
    #[test]
    fn workspace_cargo_artifact_identifies_retained_rust_archive() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let release = fixture.path().canonicalize()?.join(TARGET).join("release");
        let archive = release.join("deps/libmigration-bca80bda98890b0d.rlib");
        let messages = release.join("cargo.jsonl");
        fs::create_dir_all(archive.parent().context("fixture archive parent")?)?;
        fs::write(&archive, b"fixture")?;
        let events = [
            json!({"reason":"compiler-artifact","package_id":"path+file:///fixture#migration","target":{"name":"migration"},"features":[],"filenames":[release.join("libmigration.rlib"), archive.with_extension("rmeta")]}),
            json!({"reason":"compiler-artifact","package_id":"path+file:///fixture#trustd","target":{"name":"trustd"},"features":[],"filenames":[release.join("trustd")],"executable":release.join("trustd")}),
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
        let cargo = cargo_build(&messages)?;
        let member = "migration-bca80bda98890b0d.migration.9af80afbcb67e853-cgu.00.rcgu.o";
        assert!(trusted_rust_archive(
            &archive,
            member,
            &cargo,
            Path::new("/rust-sysroot")
        ));
        assert!(!trusted_rust_archive(
            &archive,
            "foreign.rcgu.o",
            &cargo,
            Path::new("/rust-sysroot")
        ));
        Ok(())
    }

    fn lld_flag() -> Result<OsString> {
        let info = |args: &[&str]| -> Result<String> {
            let output = Command::new("rustc").args(args).output()?;
            ensure!(output.status.success(), "rustc fixture query failed");
            Ok(String::from_utf8(output.stdout)?)
        };
        let version = info(&["-vV"])?;
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .context("missing rustc host")?;
        let sysroot = info(&["--print", "sysroot"])?;
        let linker = Path::new(sysroot.trim())
            .join("lib/rustlib")
            .join(host)
            .join("bin/gcc-ld/ld.lld");
        let mut flag = OsString::from("--ld-path=");
        flag.push(linker);
        Ok(flag)
    }

    fn dynamic_ssl(root: &Path) -> Result<OsString> {
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Ok("-lssl".into());
        }
        // Other hosts can test the ELF evidence path without Linux system libraries.
        let shared_source = root.join("system.c");
        let shared = root.join("libssl.so");
        fs::write(
            &shared_source,
            "const void *TLS_method(void) { return 0; }\n",
        )?;
        ensure!(
            Command::new("clang")
                .args([
                    "--target=x86_64-unknown-linux-gnu",
                    "-nostdlib",
                    "-shared",
                    "-fPIC"
                ])
                .arg(lld_flag()?)
                .arg(&shared_source)
                .arg("-o")
                .arg(&shared)
                .status()?
                .success(),
            "shared-library fixture failed"
        );
        Ok(shared.into_os_string())
    }

    /// Reports nested bundled code but not dynamic OpenSSL, and requires its compile evidence.
    #[test]
    fn collects_retained_object_and_rejects_missing_evidence() -> Result<()> {
        // Given a locked source snapshot, a recorded object, and the Cargo/linker records.
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let registry = root.join("registry");
        let name = "libgit2-sys-0.1.0";
        let relative = "libgit2/deps/llhttp";
        let vendor = root.join("vendor");
        let crate_root = vendor.join(name);
        let source = crate_root.join(relative).join("http.c");
        fs::create_dir_all(source.parent().context("source parent")?)?;
        fs::write(
            &source,
            "extern const void *TLS_method(void);\nconst void *bundled(void) { return TLS_method(); }\n",
        )?;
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
            OsString::from("--target=x86_64-unknown-linux-gnu"),
            OsString::from("-c"),
            source.into_os_string(),
            OsString::from("-o"),
            object.clone().into_os_string(),
        ];
        assert_eq!(record(Path::new("clang"), &compile)?, ExitCode::SUCCESS);
        let rlib = release.join("deps/liblibgit2_sys.rlib");
        ensure!(
            Command::new(AR)
                .arg("rcs")
                .arg(&rlib)
                .arg(&object)
                .status()?
                .success(),
            "ar fixture failed"
        );
        let binary = release.join("trustd");
        let map = root.join("trustd.map");
        let mut arguments = [
            "--target=x86_64-unknown-linux-gnu".into(),
            lld_flag()?,
            "-nostdlib".into(),
            "-Wl,-e,bundled".into(),
            "-Xlinker".into(),
            "-Map".into(),
            "-Xlinker".into(),
            map.clone().into_os_string(),
            "-o".into(),
            binary.clone().into_os_string(),
            "-Wl,--whole-archive".into(),
            rlib.clone().into_os_string(),
            "-Wl,--no-whole-archive".into(),
            "-Wl,-Bdynamic".into(),
            dynamic_ssl(&root)?,
        ];
        assert_eq!(
            link::record_link(Path::new("clang"), &arguments, Some(&map), || Ok(
                "a".repeat(40)
            ))?,
            ExitCode::SUCCESS
        );
        let owner = format!("{index}#libgit2-sys@0.1.0");
        let messages = root.join("cargo.jsonl");
        let events = [
            json!({"reason":"build-script-executed","package_id":owner,"out_dir":out}),
            json!({"reason":"compiler-artifact","package_id":owner,"target":{"name":"libgit2_sys"},"features":[],"filenames":[rlib],"fresh":true}),
            json!({"reason":"compiler-artifact","package_id":"path+file:///fixture#trustd","target":{"name":"trustd"},"executable":binary,"features":[],"filenames":[binary]}),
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
        let live = format!("{}(http.o)", rlib.display());
        let mut args = Args {
            binary,
            map,
            cargo_messages: messages,
            lock,
            registry,
            vendor: Some(vendor),
            revision: "a".repeat(40),
            edition: Edition::Product,
            features: Vec::new(),
            output: root.join("inventory.json"),
        };

        // When collecting the linked members, then use the nested library's header.
        let inventory = collect(&args)?;
        let [component] = inventory.components.as_slice() else {
            bail!("expected only llhttp")
        };
        assert_eq!(component.name, "llhttp");
        assert_eq!(component.version.as_deref(), Some("9.2.1"));
        assert_eq!(component.members, [live]);

        // Relink against the same cached archive and compiler sidecar, using a new map path.
        let warm_map = root.join("warm.map");
        let old_map = arguments
            .iter_mut()
            .find(|arg| *arg == args.map.as_os_str())
            .context("expected the previous linker map argument")?;
        *old_map = warm_map.clone().into_os_string();
        assert_eq!(
            link::record_link(Path::new("clang"), &arguments, Some(&warm_map), || Ok(
                "a".repeat(40)
            ))?,
            ExitCode::SUCCESS
        );
        args.map = warm_map;
        assert_eq!(
            serde_json::to_value(collect(&args)?.components)?,
            serde_json::to_value(&inventory.components)?
        );

        // A changed vendor header cannot supply a different native identity.
        let header = crate_root.join(relative).join("llhttp.h");
        let original_header = fs::read(&header)?;
        fs::write(&header, "#define LLHTTP_VERSION_MAJOR 10\n")?;
        assert!(
            collect(&args).is_err_and(|error| error.to_string().contains("build source differs"))
        );
        fs::write(&header, original_header)?;

        // Removing a required sidecar must stop attribution, not drop llhttp.
        fs::remove_file(object.with_extension("o.native-v1.json"))?;
        assert!(collect(&args).is_err_and(|err| {
            err.to_string()
                .contains("missing or ambiguous compile evidence")
        }));
        Ok(())
    }
}
