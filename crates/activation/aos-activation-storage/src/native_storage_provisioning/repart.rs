//! Bounded `systemd-repart`, `blkid`, `lsblk`, `sfdisk`, and `udevadm` execution helpers.

use std::path::Path;
use std::process::Output;

use anyhow::{Context as _, Result, ensure};
use aos_activation::provider::Deadline;
use aos_storage_layout::normalize_marker_uuid;
use serde_json::Value;

use crate::process::{CommandDeadlineExpired, run_native};
use crate::resolve_root_disk;

use super::plan::RenderedTarget;
use super::{Context, run_success};

/// Relocates a grown GPT disk's backup header to the end of the device before
/// `systemd-repart` computes free space.
pub(super) fn relocate_backup_gpt(
    context: &Context,
    device: &str,
    deadline: Deadline,
) -> Result<()> {
    relocate_backup_gpt_with(context, device, deadline, run_native, run_success)
}

pub(super) fn relocate_backup_gpt_with(
    context: &Context,
    device: &str,
    deadline: Deadline,
    mut probe: impl FnMut(&Path, &[&str], u64) -> Result<Output>,
    mut execute: impl FnMut(&Path, &[&str], u64, &str) -> Result<()>,
) -> Result<()> {
    let output = probe(
        &context.blkid,
        &["-p", "-s", "PTTYPE", "-o", "value", "--", device],
        deadline.remaining_ms()?.min(5_000),
    )?;
    if output.status.code() == Some(2) {
        return Ok(());
    }
    ensure!(
        output.status.success(),
        "storage partition-table inspection failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let table_type =
        String::from_utf8(output.stdout).context("decoding storage partition-table type")?;
    if !table_type.trim().eq_ignore_ascii_case("gpt") {
        return Ok(());
    }

    // Raw images instantiated onto larger cloud volumes keep the original PMBR
    // size and backup GPT header location. Relocating the backup header updates
    // last_usable_lba without asking the kernel to reread partitions while
    // root-a is mounted.
    execute(
        &context.sfdisk,
        &[
            "--no-reread",
            "--no-tell-kernel",
            "--relocate",
            "gpt-bak-std",
            "--",
            device,
        ],
        deadline.remaining_ms()?.min(5_000),
        "relocating backup GPT header",
    )
}

/// Checks a timed-out write without ever dispatching that write again.
pub(super) fn apply_repart(
    deadline: Deadline,
    mut execute: impl FnMut(bool, bool, u64) -> Result<Value>,
) -> Result<()> {
    // A completed partition write can stall while notifying the kernel.
    // Only a deadline expiry permits the original bounded read-only check.
    match execute(false, false, deadline.remaining_ms()?.min(30_000)) {
        Ok(_) => Ok(()),
        Err(error) if error.is::<CommandDeadlineExpired>() => {
            let observed = execute(true, true, deadline.remaining_ms()?.min(15_000))?;
            ensure!(
                all_unchanged(&observed)?,
                "timed-out repart layout is incomplete"
            );
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub(super) fn repart_seed(context: &Context, device: &str, deadline: Deadline) -> Result<String> {
    let seed = inspect_value(
        &context.blkid,
        &["-p", "-s", "PTUUID", "-o", "value", "--"],
        Path::new(device),
        deadline,
    )?;
    normalize_marker_uuid(&seed).context("validating GPT repart seed")?;
    Ok(seed)
}

pub(super) fn run_repart(
    context: &Context,
    target: &RenderedTarget,
    cached_seed: Option<&str>,
    dry_run: bool,
    json_output: bool,
    remaining_millis: u64,
) -> Result<Value> {
    let deadline = Deadline::from_timeout_ms(remaining_millis)?;
    let seed = match cached_seed {
        Some(seed) => seed.to_owned(),
        None => repart_seed(context, &target.device, deadline)?,
    };
    let dry_run = if dry_run {
        "--dry-run=yes"
    } else {
        "--dry-run=no"
    };
    let definitions = format!("--definitions={}", target.definitions);
    let seed = format!("--seed={seed}");
    let mut arguments = vec![
        definitions.as_str(),
        dry_run,
        "--empty=allow",
        seed.as_str(),
    ];
    if json_output {
        arguments.push("--json=short");
    }
    arguments.push("--");
    arguments.push(&target.device);
    let output = run_native(
        &context.systemd_repart,
        &arguments,
        deadline.remaining_ms()?,
    )?;
    ensure!(
        output.status.success(),
        "systemd-repart failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if json_output {
        serde_json::from_slice(&output.stdout).context("decoding systemd-repart observation")
    } else {
        Ok(Value::Null)
    }
}

pub(super) fn all_unchanged(value: &Value) -> Result<bool> {
    let rows = value
        .as_array()
        .context("systemd-repart JSON result is not an array")?;
    Ok(!rows.is_empty()
        && rows.iter().all(|row| {
            row.as_object()
                .and_then(|row| row.get("activity"))
                .and_then(Value::as_str)
                == Some("unchanged")
        }))
}

pub(super) fn root_disk(lsblk: &Path, root_device: &str, deadline: Deadline) -> Result<String> {
    resolve_root_disk(lsblk, root_device, deadline.remaining_ms()?.min(5_000))
}

pub(super) fn inspect_value(
    executable: &Path,
    prefix: &[&str],
    path: &Path,
    deadline: Deadline,
) -> Result<String> {
    let path = path.to_string_lossy();
    let mut arguments = prefix.to_vec();
    arguments.push(&path);
    let output = run_native(executable, &arguments, deadline.remaining_ms()?.min(5_000))?;
    ensure!(
        output.status.success(),
        "storage inspection failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = String::from_utf8(output.stdout)
        .context("decoding storage inspection output")?
        .trim()
        .to_string();
    ensure!(!value.is_empty(), "storage inspection returned no value");
    Ok(value)
}

pub(super) fn settle(udevadm: &Path, remaining_millis: u64) -> Result<()> {
    let seconds = (remaining_millis / 1_000).clamp(1, 10).to_string();
    let timeout = format!("--timeout={seconds}");
    run_success(
        udevadm,
        &["settle", &timeout],
        remaining_millis,
        "settling device events",
    )
}
