//! Local VM inventory, stop signaling, and state-directory removal.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use serde::Serialize;

use crate::cli::{VmListArgs, VmRmArgs, VmStopArgs};

use super::pid::{pid_record_matches_live, read_live_pid, read_live_pid_record};
use super::{
    GIB, MANIFEST_FILE_NAME, MAX_VM_STATE_MANIFEST_BYTES, PID_FILE_NAME, VmStateManifest,
    resolve_named_state_dir, resolve_vms_root, validate_vm_name,
};

/// Summary of one local VM state directory.
#[derive(Debug, Serialize)]
pub(super) struct VmSummary {
    pub(super) name: String,
    pub(super) state_dir: PathBuf,
    pub(super) status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) base_image: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) disk_size_bytes: Option<u64>,
}

pub(super) fn list_vms(args: &VmListArgs, printer: &Printer) -> Result<()> {
    let root = resolve_vms_root(args.state_root.as_deref())?;
    let mut entries = Vec::new();

    if root.is_dir() {
        for entry in fs::read_dir(&root)
            .with_context(|| format!("reading VM state root {}", root.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push(inspect_vm_dir(&name, &path));
        }
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));

    if printer.json_if_active(&serde_json::to_value(&entries)?) {
        return Ok(());
    }

    if entries.is_empty() {
        printer.info(&format!("No local VMs found in {}.", root.display()));
        return Ok(());
    }

    printer.header(&format!(
        "{:<24} {:<10} {:<8} {:<10} {:>10}  {}",
        "NAME", "STATUS", "PID", "ARCH", "DISK", "BASE IMAGE"
    ));
    for vm in &entries {
        let pid_str = vm
            .pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "-".to_string());
        let arch = vm.architecture.as_deref().unwrap_or("-");
        let disk = vm
            .disk_size_bytes
            .map(|bytes| format!("{} GiB", bytes / GIB))
            .unwrap_or_else(|| "-".to_string());
        let base = vm
            .base_image
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "-".to_string());
        printer.plain(&format!(
            "{:<24} {:<10} {:<8} {:<10} {:>10}  {}",
            vm.name, vm.status, pid_str, arch, disk, base
        ));
    }

    Ok(())
}

pub(super) fn stop_vm(args: &VmStopArgs, printer: &Printer) -> Result<()> {
    validate_vm_name(&args.name)?;
    let state_dir = resolve_named_state_dir(args.state_dir.as_deref(), &args.name)?;
    if !state_dir.is_dir() {
        bail!(
            "VM '{}' not found (state directory {} does not exist)",
            args.name,
            state_dir.display()
        );
    }

    let pid_path = state_dir.join(PID_FILE_NAME);
    let Some(record) = read_live_pid_record(&pid_path) else {
        if pid_path.exists() {
            let _ = fs::remove_file(&pid_path);
        }
        bail!("VM '{}' is not running", args.name);
    };
    let pid = record.pid;

    #[cfg(unix)]
    {
        // Re-verify process start time immediately before signalling so a
        // recycled PID cannot receive our signal.
        if !pid_record_matches_live(&record) {
            let _ = fs::remove_file(&pid_path);
            bail!("VM '{}' is no longer running", args.name);
        }
        let raw = i32::try_from(pid).context("VM PID exceeds signed process ID range")?;
        let target = rustix::process::Pid::from_raw(raw)
            .ok_or_else(|| anyhow::anyhow!("invalid VM PID {pid}"))?;
        let signal = if args.force {
            rustix::process::Signal::KILL
        } else {
            rustix::process::Signal::TERM
        };
        rustix::process::kill_process(target, signal)
            .with_context(|| format!("sending signal to VM '{}' (pid {pid})", args.name))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, args.force);
        bail!("stopping VMs by PID is only supported on Unix hosts");
    }

    let signal_name = if args.force { "SIGKILL" } else { "SIGTERM" };
    if printer.json_if_active(&serde_json::json!({
        "action": "stop",
        "name": args.name,
        "state_dir": state_dir,
        "pid": pid,
        "signal": signal_name,
    })) {
        return Ok(());
    }

    printer.success(&format!(
        "Sent {signal_name} to VM '{}' (pid {pid})",
        args.name
    ));
    Ok(())
}

pub(super) fn remove_vm(args: &VmRmArgs, printer: &Printer) -> Result<()> {
    validate_vm_name(&args.name)?;
    let state_dir = resolve_named_state_dir(args.state_dir.as_deref(), &args.name)?;
    if !state_dir.is_dir() {
        bail!(
            "VM '{}' not found (state directory {} does not exist)",
            args.name,
            state_dir.display()
        );
    }

    let pid_path = state_dir.join(PID_FILE_NAME);
    if let Some(pid) = read_live_pid(&pid_path) {
        bail!(
            "VM '{}' is currently running (pid {pid}); stop it first with `aos vm stop {}`",
            args.name,
            args.name
        );
    }

    let looks_like_vm_state = state_dir.join(MANIFEST_FILE_NAME).is_file()
        || state_dir.join("disk.img").is_file()
        || state_dir.join("OVMF_VARS.fd").is_file()
        || state_dir.join("AAVMF_VARS.json").is_file();
    if !looks_like_vm_state && !args.force {
        bail!(
            "refusing to remove {}: directory does not look like AOS VM state (pass --force to remove anyway)",
            state_dir.display()
        );
    }

    fs::remove_dir_all(&state_dir)
        .with_context(|| format!("removing VM state directory {}", state_dir.display()))?;

    if printer.json_if_active(&serde_json::json!({
        "action": "rm",
        "name": args.name,
        "state_dir": state_dir,
        "removed": true,
    })) {
        return Ok(());
    }

    printer.success(&format!(
        "Removed VM '{}' ({})",
        args.name,
        state_dir.display()
    ));
    Ok(())
}

pub(super) fn inspect_vm_dir(name: &str, state_dir: &Path) -> VmSummary {
    let manifest_path = state_dir.join(MANIFEST_FILE_NAME);
    let manifest = crate::commands::input::read_bounded_file(
        &manifest_path,
        MAX_VM_STATE_MANIFEST_BYTES,
        "VM state metadata",
    )
    .ok()
    .and_then(|bytes| serde_json::from_slice::<VmStateManifest>(&bytes).ok());
    let pid = read_live_pid(&state_dir.join(PID_FILE_NAME));
    let status = if pid.is_some() { "running" } else { "stopped" }.to_string();
    VmSummary {
        name: name.to_string(),
        state_dir: state_dir.to_path_buf(),
        status,
        pid,
        architecture: manifest.as_ref().and_then(|m| m.architecture.clone()),
        base_image: manifest.as_ref().map(|m| m.base_image.clone()),
        disk_size_bytes: manifest.as_ref().map(|m| m.disk_size_bytes),
    }
}
