//! Queries complete store closures through the selected source-built Nix tool.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use aos_core::io::{BoundedReadError, read_bounded};

const CLOSURE_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn closure_paths(
    command: &mut Command,
    roots: &BTreeSet<PathBuf>,
) -> Result<BTreeSet<PathBuf>> {
    let mut child = command
        .args(["--query", "--requisites"])
        .args(roots)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child.stdout.take().context("closure query has no stdout")?;
    let bytes = match read_bounded(stdout, CLOSURE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            match error {
                BoundedReadError::ExceedsLimit { .. } => {
                    anyhow::bail!("store closure exceeds its bounded inventory");
                }
                BoundedReadError::Io(io_err) => return Err(io_err.into()),
            }
        }
    };
    ensure!(
        child.wait()?.success(),
        "selected store closure query failed"
    );
    let mut paths = BTreeSet::new();
    for line in std::str::from_utf8(&bytes)?.lines() {
        aos_release_format::artifact::require_store_path(line, line.ends_with(".drv"))?;
        let root = PathBuf::from(line);
        paths.insert(root);
    }
    ensure!(
        roots.is_subset(&paths),
        "closure query omitted an admitted root"
    );
    Ok(paths)
}
