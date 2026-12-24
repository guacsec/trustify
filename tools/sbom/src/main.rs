//! Build-bound native inventory and offline SBOM composition.

mod compose;
mod error;
mod inventory;
mod link;
mod source;

use clap::{Parser, Subcommand, ValueEnum};
use error::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// Release edition used for build binding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum Edition {
    Standard,
    Pm,
    Product,
}

impl Edition {
    /// Resolve the effective Cargo features expected for this build profile.
    fn features(self, explicit: &[String]) -> Result<Vec<String>> {
        let mut features = match self {
            Self::Standard => vec!["trustify-ui".to_owned(), "ui-console".to_owned()],
            Self::Pm => ["bundled", "garage-door", "pm", "trustify-ui", "ui-console"]
                .map(str::to_owned)
                .to_vec(),
            Self::Product => explicit.to_vec(),
        };
        ensure!(
            explicit.is_empty() || self == Self::Product,
            "--feature is only supported for --edition product"
        );
        features.sort();
        features.dedup();
        Ok(features)
    }
}

/// CLI operations; build capture and composition remain separately runnable.
#[derive(Subcommand)]
enum Operation {
    /// Forward compiler arguments and record supported source/object pairs.
    RecordCc {
        compiler: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<OsString>,
    },
    /// Forward linker arguments; capture a receipt for the opted-in trustd link.
    RecordLink {
        linker: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<OsString>,
    },
    /// Collect the native inventory from an existing release build.
    Inventory(inventory::Args),
    /// Compose the inventory into CycloneDX 1.5 or supplemental SPDX 2.3.
    Enrich(compose::Args),
}

/// Standalone CLI entry point.
#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    operation: Operation,
}

/// Identifies the exact executable and release lane described by an inventory.
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Build {
    binary_sha256: String,
    revision: String,
    target: String,
    edition: Edition,
    features: Vec<String>,
}

/// Versioned native evidence shared by the collector and SBOM composers.
#[derive(Deserialize, Serialize)]
struct Inventory {
    schema_version: u32,
    build: Build,
    link_map_sha256: String,
    components: Vec<Component>,
}

/// One native source identity with corresponding retained linker members.
#[derive(Deserialize, Serialize)]
struct Component {
    name: String,
    version: Option<String>,
    source_path: String,
    source_sha256: String,
    #[serde(default)]
    source_qualified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crate_vcs: Option<Map<String, Value>>,
    description: String,
    members: Vec<String>,
}

fn sha256(reader: impl io::Read) -> Result<String> {
    use std::{fmt::Write as _, io::BufRead as _};
    let mut reader = BufReader::new(reader);
    let mut digest = Sha256::new();
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        digest.update(bytes);
        let len = bytes.len();
        reader.consume(len);
    }
    let mut result = String::with_capacity(64);
    for byte in digest.finalize() {
        write!(&mut result, "{byte:02x}")?;
    }
    Ok(result)
}

fn file_hash(path: &Path) -> Result<String> {
    sha256(File::open(path).with_context(|| format!("open {}", path.display()))?)
}

fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_revision(value: &str) -> std::result::Result<String, &'static str> {
    if hex(value, 40) || hex(value, 64) {
        Ok(value.to_owned())
    } else {
        Err("expected a full source revision")
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let read = || Ok(serde_json::from_reader(BufReader::new(File::open(path)?))?);
    let result: Result<T> = read();
    result.with_context(|| format!("read {}", path.display()))
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut out =
        BufWriter::new(File::create(path).with_context(|| format!("create {}", path.display()))?);
    serde_json::to_writer_pretty(&mut out, value)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn run() -> anyhow::Result<ExitCode> {
    match Cli::parse().operation {
        Operation::RecordCc {
            compiler,
            arguments,
        } => Ok(inventory::record(&compiler, &arguments)?),
        Operation::RecordLink { linker, arguments } => Ok(link::record(&linker, &arguments)?),
        Operation::Inventory(args) => {
            let inventory = inventory::collect(&args)?;
            write_json(&args.output, &inventory)?;
            Ok(ExitCode::SUCCESS)
        }
        Operation::Enrich(args) => {
            let document = compose::enrich(&args)?;
            write_json(&args.output, &document)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("native SBOM: {error:#}");
            ExitCode::FAILURE
        }
    }
}
