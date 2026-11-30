use anyhow::{Context, Result, ensure};
use std::{env, fs, path::PathBuf};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let metadata = args.next().context("Expected Cargo metadata JSON")?;
    let sysroot = args.next().context("Expected Rust sysroot")?;
    let output = args.next().context("Expected output notice file")?;
    ensure!(args.next().is_none(), "Too many arguments");
    zapret_core::third_party::write_dependency_notices(
        &fs::read(metadata)?,
        &sysroot,
        &output,
        &["zapret-linux"],
        "Rust dependencies for the Linux native application",
    )
}
