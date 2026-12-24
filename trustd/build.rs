use std::{
    env::{var, var_os},
    error,
    io::{Error, ErrorKind},
    path::PathBuf,
};

// Opt-in v1 capture. Pass a fresh path for each evidence run so Cargo cannot
// silently reuse a final link for which the caller no longer has the map.
const MAP_ENV: &str = "TRUSTD_LINK_MAP_V1";

fn main() -> Result<(), Box<dyn error::Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed={MAP_ENV}");
    let Some(path) = var_os(MAP_ENV).map(PathBuf::from) else {
        return Ok(());
    };
    let path = path
        .to_str()
        .filter(|value| !value.contains(['\r', '\n']))
        .filter(|_| path.is_absolute())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "expected an absolute UTF-8 map path",
            )
        })?;

    let target = var("TARGET")?;
    if target != "x86_64-unknown-linux-gnu" {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!("{MAP_ENV} does not yet support {target}"),
        )
        .into());
    }

    // Pass the map path as its own argument through the C compiler driver.
    for arg in ["-Xlinker", "-Map", "-Xlinker", path] {
        println!("cargo::rustc-link-arg-bin=trustd={arg}");
    }
    Ok(())
}
