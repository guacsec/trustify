//! Capture the complete map and executable from the same successful linker invocation.

use crate::error::{Context, Result, ensure};
use crate::{file_hash, read_json, sha256, write_json};
use serde::{Deserialize, Serialize};
use std::{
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
}

fn receipt_path(map: &Path) -> PathBuf {
    let mut path = map.as_os_str().to_owned();
    path.push(".native-v1.json");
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
    record_link(linker, arguments, map.as_deref())
}

/// Run the linker and write a receipt when its arguments select the requested map.
pub(crate) fn record_link(
    linker: &Path,
    arguments: &[OsString],
    map: Option<&Path>,
) -> Result<ExitCode> {
    let capture = map
        .map(|map| captured_output(map, arguments).map(|output| output.map(|o| (map, o))))
        .transpose()?
        .flatten();
    if let Some((map, _)) = capture {
        ensure!(
            !map.try_exists()? && !receipt_path(map).try_exists()?,
            "link evidence path already exists: {} (use a fresh TRUSTD_LINK_MAP_V1 path)",
            map.display()
        );
    }
    let status = Command::new(linker)
        .args(arguments)
        .status()
        .with_context(|| format!("run linker {}", linker.display()))?;
    if status.success()
        && let Some((map, output)) = capture
    {
        seal(map, output)?;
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

fn seal(map: &Path, output: &Path) -> Result<()> {
    write_json(
        &receipt_path(map),
        &Receipt {
            schema_version: 1,
            binary_sha256: file_hash(output)?,
            link_map_sha256: file_hash(map)?,
        },
    )
}

/// Read and verify the map before parsing those same bytes for retained inputs.
pub(crate) fn verified_map(path: &Path, binary_sha256: &str) -> Result<(Vec<u8>, String)> {
    let receipt: Receipt = read_json(&receipt_path(path))?;
    ensure!(
        receipt.schema_version == 1 && receipt.binary_sha256 == binary_sha256,
        "link receipt does not match the build executable: {}",
        path.display()
    );
    let map = fs::read(path).with_context(|| format!("read linker map {}", path.display()))?;
    let digest = sha256(map.as_slice())?;
    ensure!(
        receipt.link_map_sha256 == digest,
        "link map is incomplete or differs from its receipt: {}",
        path.display()
    );
    Ok((map, digest))
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;

    /// Rejects a stale executable and a map truncated after a valid row.
    #[test]
    fn receipt_binds_the_complete_map_to_the_output() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let binary = fixture.path().join("trustd");
        let map = fixture.path().join("trustd.map");
        fs::write(&binary, b"linker output")?;
        fs::write(&map, b"header\nfirst row\nsecond row\n")?;
        seal(&map, &binary)?;
        let digest = file_hash(&binary)?;
        assert_eq!(verified_map(&map, &digest)?.0, fs::read(&map)?);

        fs::write(&binary, b"different linker output")?;
        assert!(verified_map(&map, &file_hash(&binary)?).is_err());
        fs::write(&map, b"header\nfirst row\n")?;
        assert!(verified_map(&map, &digest).is_err());
        Ok(())
    }
}
