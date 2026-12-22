//! Capture the complete map and executable from the same successful linker invocation.

use crate::error::{Context, Result, ensure};
use crate::{file_hash, parse_revision, read_json, sha256, write_json};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    env::var_os,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode, ExitStatus},
};

/// The hashes recorded before Cargo stages the executable from the linker's output path.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema_version: u32,
    binary_sha256: String,
    link_map_sha256: String,
    revision: String,
    rust_objects: BTreeSet<PathBuf>,
}

fn receipt_path(map: &Path) -> PathBuf {
    let mut path = map.as_os_str().to_owned();
    path.push(".native-v2.json");
    path.into()
}

fn captured_output<'a>(map: &Path, arguments: &'a [OsString]) -> Result<Option<&'a Path>> {
    if !arguments.windows(4).any(|args| {
        args[0] == "-Xlinker"
            && args[1] == "-Map"
            && args[2] == "-Xlinker"
            && args[3] == map.as_os_str()
    }) {
        return Ok(None);
    }
    let mut outputs = arguments.windows(2).filter(|args| args[0] == "-o");
    let output = outputs.next().context("expected linker -o output path")?;
    ensure!(outputs.next().is_none(), "multiple linker -o output paths");
    Ok(Some(Path::new(&output[1])))
}

/// Forward an unmodified command, writing evidence only for the selected link map.
pub(crate) fn record(linker: &Path, arguments: &[OsString]) -> Result<ExitCode> {
    let map = var_os("TRUSTD_LINK_MAP_V1").map(PathBuf::from);
    record_link(linker, arguments, map.as_deref(), checkout_revision)
}

fn checkout_revision() -> Result<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--verify", "HEAD"])
        .output()?;
    ensure!(
        output.status.success(),
        "capture requires the source checkout's Git revision"
    );
    let revision = String::from_utf8(output.stdout)?;
    parse_revision(revision.trim())
        .ok()
        .context("invalid Git checkout revision")
}

fn rust_objects(output: &Path, arguments: &[OsString]) -> Result<BTreeSet<PathBuf>> {
    let stem = output
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid linker output filename")?;
    let mut objects = BTreeSet::new();
    for path in arguments.iter().map(Path::new) {
        if path.parent() != output.parent()
            || !path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| rust_unit(stem, name) || rust_allocator(stem, name))
        {
            continue;
        }
        let metadata = Command::new("readelf")
            .args(["--string-dump=.comment"])
            .arg(path)
            .output()?;
        if metadata.status.success()
            && String::from_utf8(metadata.stdout)?.lines().any(|line| {
                line.split_once(']')
                    .is_some_and(|(_, comment)| comment.trim_start().starts_with("rustc version "))
            })
        {
            objects.insert(path.to_owned());
        }
    }
    Ok(objects)
}

// rustc emits its allocator shim as <output>.<base36-work-product-id>.rcgu.o.
fn rust_allocator(stem: &str, member: &str) -> bool {
    member
        .strip_prefix(stem)
        .and_then(|tail| tail.strip_prefix('.'))
        .and_then(|tail| tail.strip_suffix(".rcgu.o"))
        .is_some_and(|id| {
            (24..=25).contains(&id.len())
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        })
}

/// Match rustc's qualified codegen-unit name against its owning output stem.
pub(crate) fn rust_unit(stem: &str, member: &str) -> bool {
    let crate_name = stem.split('-').next().unwrap_or_default();
    member
        .strip_prefix(stem)
        .and_then(|tail| tail.strip_prefix('.'))
        .and_then(|tail| tail.strip_prefix(crate_name))
        .and_then(|tail| tail.strip_prefix('.'))
        .and_then(|tail| tail.strip_suffix(".rcgu.o"))
        .and_then(|tail| tail.split_once("-cgu."))
        .is_some_and(|(hash, unit)| {
            !hash.is_empty()
                && hash.len() <= 16
                && crate::hex(hash, hash.len())
                && !unit.is_empty()
                && unit.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Run the linker and write a receipt when its arguments select the requested map.
pub(crate) fn record_link(
    linker: &Path,
    arguments: &[OsString],
    map: Option<&Path>,
    revision: impl FnOnce() -> Result<String>,
) -> Result<ExitCode> {
    let capture = map
        .map(|map| captured_output(map, arguments).map(|output| output.map(|o| (map, o))))
        .transpose()?
        .flatten();
    let evidence = if let Some((map, output)) = capture {
        ensure!(
            !map.try_exists()? && !receipt_path(map).try_exists()?,
            "link evidence path already exists: {} (use a fresh TRUSTD_LINK_MAP_V1 path)",
            map.display()
        );
        Some((map, output, revision()?, rust_objects(output, arguments)?))
    } else {
        None
    };
    let status = Command::new(linker)
        .args(arguments)
        .status()
        .with_context(|| format!("run linker {}", linker.display()))?;
    if status.success()
        && let Some((map, output, revision, rust_objects)) = evidence
    {
        seal(map, output, revision, rust_objects)?;
    }
    Ok(exit_code(status))
}

/// Preserve an external tool's exit code, or return failure if killed by a signal.
pub(crate) fn exit_code(status: ExitStatus) -> ExitCode {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from)
}

fn seal(
    map: &Path,
    output: &Path,
    revision: String,
    rust_objects: BTreeSet<PathBuf>,
) -> Result<()> {
    write_json(
        &receipt_path(map),
        &Receipt {
            schema_version: 2,
            binary_sha256: file_hash(output)?,
            link_map_sha256: file_hash(map)?,
            revision,
            rust_objects,
        },
    )
}

/// Read and verify the map before parsing those same bytes for retained inputs.
pub(crate) fn verified_map(
    path: &Path,
    binary_sha256: &str,
    revision: &str,
) -> Result<(Vec<u8>, String, BTreeSet<PathBuf>)> {
    let receipt: Receipt = read_json(&receipt_path(path))?;
    ensure!(
        receipt.schema_version == 2
            && receipt.binary_sha256 == binary_sha256
            && receipt.revision == revision,
        "link receipt does not match the build executable and revision: {}",
        path.display()
    );
    let map = fs::read(path).with_context(|| format!("read linker map {}", path.display()))?;
    let digest = sha256(map.as_slice())?;
    ensure!(
        receipt.link_map_sha256 == digest,
        "link map is incomplete or differs from its receipt: {}",
        path.display()
    );
    Ok((map, digest, receipt.rust_objects))
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;

    /// A suffix alone cannot identify a Rust codegen unit or its owner.
    #[test]
    fn rust_unit_requires_its_exact_output_identity() {
        let name = "example-123.example.0123456789abcdef-cgu.0.rcgu.o";
        assert!(rust_unit("example-123", name));
        assert!(rust_unit(
            "panic_unwind-de60adb9058f5162",
            "panic_unwind-de60adb9058f5162.panic_unwind.efa3340ef767f86-cgu.0.rcgu.o"
        ));
        assert!(!rust_unit("example-456", name));
        assert!(!rust_unit("example-123", "foreign.rcgu.o"));
    }

    /// Rejects a stale executable and a map truncated after a valid row.
    #[test]
    fn receipt_binds_the_complete_map_to_the_output() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let binary = fixture.path().join("trustd");
        let map = fixture.path().join("trustd.map");
        fs::write(&binary, b"linker output")?;
        fs::write(&map, b"header\nfirst row\nsecond row\n")?;
        let revision = "a".repeat(40);
        seal(&map, &binary, revision.clone(), BTreeSet::new())?;
        let digest = file_hash(&binary)?;
        assert_eq!(verified_map(&map, &digest, &revision)?.0, fs::read(&map)?);
        assert!(verified_map(&map, &digest, &"b".repeat(40)).is_err());

        fs::write(&binary, b"different linker output")?;
        assert!(verified_map(&map, &file_hash(&binary)?, &revision).is_err());
        fs::write(&map, b"header\nfirst row\n")?;
        assert!(verified_map(&map, &digest, &revision).is_err());
        Ok(())
    }
}
