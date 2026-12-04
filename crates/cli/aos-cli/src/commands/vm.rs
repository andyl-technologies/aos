//! Local QEMU lifecycle for downloaded AOS UEFI disk images.
//!
//! The runner preserves the downloaded image as an immutable input. It creates
//! a sparse raw working disk, extends its GPT to the requested capacity, keeps
//! writable UEFI variable state per VM, and optionally delivers literal
//! `host.nix` through QEMU's native fw_cfg metadata channel.
//!
//! Persistent state records bind a disk to its source image and architecture:
//!
//! ```json
//! {
//!   "schema_version": 2,
//!   "architecture": "x86_64",
//!   "base_image": "/var/lib/aos/images/aos.qcow2",
//!   "base_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
//!   "disk_size_bytes": 34359738368
//! }
//! ```

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufReader, Read};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cli::{VmAcceleration, VmCommand, VmListArgs, VmRmArgs, VmRunArgs, VmStopArgs};
use crate::error::CliError;

const GIB: u64 = 1024 * 1024 * 1024;
const COPY_BUFFER_SIZE: usize = 1024 * 1024;
const PID_FILE_NAME: &str = "qemu.pid";
const MANIFEST_FILE_NAME: &str = "vm-state.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VmArchitecture {
    X86_64,
    Aarch64,
}

impl VmArchitecture {
    fn current() -> Result<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            architecture => bail!("aos vm does not support the {architecture} host architecture"),
        }
    }

    fn qemu_executable(self) -> &'static str {
        match self {
            Self::X86_64 => "qemu-system-x86_64",
            Self::Aarch64 => "qemu-system-aarch64",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

#[derive(Deserialize, Serialize)]
struct VmStateManifest {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    architecture: Option<String>,
    base_image: PathBuf,
    base_sha256: String,
    disk_size_bytes: u64,
}

/// Runs an `aos vm` command.
///
/// # Errors
///
/// Returns an error when an input is unsafe, a required host tool or firmware
/// image is unavailable, VM state cannot be prepared, or QEMU exits
/// unsuccessfully.
pub fn run(command: &VmCommand, printer: &Printer) -> Result<()> {
    match command {
        VmCommand::Run(args) => run_image(args, printer),
        VmCommand::List(args) => list_vms(args, printer),
        VmCommand::Stop(args) => stop_vm(args, printer),
        VmCommand::Rm(args) => remove_vm(args, printer),
    }
}

/// Removes the VM PID file when QEMU exits or fails.
struct PidFileGuard {
    path: PathBuf,
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Summary of one local VM state directory.
#[derive(Debug, Serialize)]
struct VmSummary {
    name: String,
    state_dir: PathBuf,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_image: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_size_bytes: Option<u64>,
}

fn list_vms(args: &VmListArgs, printer: &Printer) -> Result<()> {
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

fn stop_vm(args: &VmStopArgs, printer: &Printer) -> Result<()> {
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

fn remove_vm(args: &VmRmArgs, printer: &Printer) -> Result<()> {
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

fn inspect_vm_dir(name: &str, state_dir: &Path) -> VmSummary {
    let manifest = fs::read(state_dir.join(MANIFEST_FILE_NAME))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PidRecord {
    pid: u32,
    start_time: Option<u64>,
}

/// Parses field 22 (`starttime`) from Linux `/proc/<pid>/stat` contents.
///
/// Field 2 is `(comm)`, which may contain spaces and parentheses, so parsing
/// locates the last `)` and indexes field 22 relative to field 3 (`state`).
fn parse_proc_stat_start_time(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let after_comm = stat.get(rparen + 1..)?;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn read_process_start_time(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_proc_stat_start_time(&stat)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

fn parse_pid_record(contents: &str) -> Option<PidRecord> {
    let mut parts = contents.split_whitespace();
    let pid: u32 = parts.next()?.parse().ok()?;
    if pid == 0 {
        return None;
    }
    let start_time = match parts.next() {
        Some(raw) => Some(raw.parse::<u64>().ok()?),
        None => None,
    };
    Some(PidRecord { pid, start_time })
}

fn pid_record_matches_live(record: &PidRecord) -> bool {
    #[cfg(unix)]
    {
        let Ok(raw) = i32::try_from(record.pid) else {
            return false;
        };
        let Some(target) = rustix::process::Pid::from_raw(raw) else {
            return false;
        };
        if rustix::process::test_kill_process(target).is_err() {
            return false;
        }
    }
    if let Some(expected_start) = record.start_time {
        #[cfg(target_os = "linux")]
        {
            return read_process_start_time(record.pid) == Some(expected_start);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = expected_start;
        }
    }
    true
}

fn read_live_pid_record(pid_path: &Path) -> Option<PidRecord> {
    let contents = fs::read_to_string(pid_path).ok()?;
    let record = parse_pid_record(&contents)?;
    pid_record_matches_live(&record).then_some(record)
}

fn read_live_pid(pid_path: &Path) -> Option<u32> {
    read_live_pid_record(pid_path).map(|record| record.pid)
}

fn write_pid_file(pid_path: &Path, pid: u32) -> Result<PidFileGuard> {
    use std::io::Write as _;

    let payload = match read_process_start_time(pid) {
        Some(start_time) => format!("{pid} {start_time}\n"),
        None => format!("{pid}\n"),
    };

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let mut file = options
        .open(pid_path)
        .with_context(|| format!("opening VM PID file {}", pid_path.display()))?;
    file.write_all(payload.as_bytes())
        .with_context(|| format!("writing VM PID file {}", pid_path.display()))?;
    set_private_file_permissions(pid_path)?;
    Ok(PidFileGuard {
        path: pid_path.to_path_buf(),
    })
}

fn run_image(args: &VmRunArgs, printer: &Printer) -> Result<()> {
    validate_args(args)?;
    if printer.mode() == OutputMode::Json && !args.dry_run {
        return Err(CliError::invalid_argument(
            "--json requires --dry-run because an interactive guest console is not JSON",
        ));
    }
    let architecture = VmArchitecture::current()?;
    let image = canonical_regular_file(&args.image, "image")?;
    let host_config = args
        .host_config
        .as_deref()
        .map(|path| canonical_regular_file(path, "host configuration"))
        .transpose()?;
    let host_config_signature = args
        .host_config_signature
        .as_deref()
        .map(|path| canonical_regular_file(path, "host configuration signature"))
        .transpose()?;
    let name = resolve_name(args, &image)?;
    let state_dir = resolve_state_dir(args, &name)?;
    let acceleration = resolve_acceleration(args.accel, printer)?;
    let qemu = resolve_executable(args.qemu.as_deref(), architecture.qemu_executable())?;
    let qemu_img = resolve_executable(args.qemu_img.as_deref(), "qemu-img")?;
    let sgdisk = resolve_executable(args.sgdisk.as_deref(), "sgdisk")?;
    let firmware_code = resolve_firmware_code(args, architecture)?;
    let firmware_vars_template = resolve_firmware_vars_template(args, architecture)?;
    let disk = state_dir.join("disk.img");
    let partial_disk = state_dir.join(".disk.img.aos-part");
    let firmware_vars = state_dir.join(match architecture {
        VmArchitecture::X86_64 => "OVMF_VARS.fd",
        VmArchitecture::Aarch64 => "AAVMF_VARS.json",
    });
    let manifest_path = state_dir.join("vm-state.json");
    let disk_bytes = args
        .disk_size_gib
        .checked_mul(GIB)
        .ok_or_else(|| CliError::invalid_argument("virtual disk size overflow"))?;

    print_plan(
        args,
        &image,
        &state_dir,
        &disk,
        &qemu,
        &qemu_img,
        &sgdisk,
        &firmware_code,
        &firmware_vars,
        host_config.as_deref(),
        host_config_signature.as_deref(),
        architecture,
        acceleration,
        printer,
    );
    if args.dry_run {
        return Ok(());
    }

    fs::create_dir_all(&state_dir)
        .with_context(|| format!("creating VM state directory {}", state_dir.display()))?;
    set_private_directory_permissions(&state_dir)?;
    let base_sha256 = hash_file(&image, printer)?;
    if !disk.exists() {
        if manifest_path.exists() {
            bail!(
                "VM state {} has metadata but no disk; remove that state directory or choose another --name",
                state_dir.display()
            );
        }
        let activity = printer.activity("Converting the verified image to a writable disk...");
        run_checked(
            Command::new(&qemu_img)
                .arg("convert")
                .arg("-O")
                .arg("raw")
                .arg(&image)
                .arg(&partial_disk),
            "converting the downloaded image",
        )?;
        fs::OpenOptions::new()
            .write(true)
            .open(&partial_disk)
            .with_context(|| format!("opening {}", partial_disk.display()))?
            .set_len(disk_bytes)
            .with_context(|| format!("extending {}", partial_disk.display()))?;
        run_checked(
            Command::new(&sgdisk).arg("-e").arg(&partial_disk),
            "relocating the backup GPT",
        )?;
        fs::rename(&partial_disk, &disk).with_context(|| {
            format!(
                "installing prepared disk {} as {}",
                partial_disk.display(),
                disk.display()
            )
        })?;
        set_private_file_permissions(&disk)?;
        write_manifest(
            &manifest_path,
            &VmStateManifest {
                schema_version: 2,
                architecture: Some(architecture.name().to_owned()),
                base_image: image.clone(),
                base_sha256,
                disk_size_bytes: disk_bytes,
            },
        )?;
        activity.finish();
        printer.success("Prepared writable VM disk");
    } else {
        validate_existing_state(
            &manifest_path,
            &image,
            &base_sha256,
            disk_bytes,
            architecture,
        )?;
        set_private_file_permissions(&disk)?;
        set_private_file_permissions(&manifest_path)?;
        printer.info(&format!("Reusing writable disk {}", disk.display()));
    }
    prepare_firmware_vars(firmware_vars_template.as_deref(), &firmware_vars)?;

    printer.success(&format!(
        "Starting {name}; SSH forwards from 127.0.0.1:{}",
        args.ssh_port
    ));
    let mut command = qemu_command(
        args,
        &qemu,
        &disk,
        &firmware_code,
        &firmware_vars,
        host_config.as_deref(),
        host_config_signature.as_deref(),
        architecture,
        acceleration,
    );
    let mut child = command.spawn().context("starting QEMU")?;
    let _pid_guard = write_pid_file(&state_dir.join(PID_FILE_NAME), child.id())?;
    let status = child.wait().context("waiting for QEMU")?;
    if !status.success() {
        bail!("QEMU exited with {}", display_status(status));
    }
    Ok(())
}

fn validate_args(args: &VmRunArgs) -> Result<()> {
    if args.disk_size_gib < 8 {
        return Err(CliError::invalid_argument(
            "--disk-size-gib must be at least 8 for AOS first-boot state",
        ));
    }
    if args.memory_mib < 512 {
        return Err(CliError::invalid_argument(
            "--memory-mib must be at least 512",
        ));
    }
    if args.cpus == 0 {
        return Err(CliError::invalid_argument(
            "--cpus must be greater than zero",
        ));
    }
    if let Some(name) = args.name.as_deref() {
        validate_vm_name(name)?;
    }
    Ok(())
}

fn validate_vm_name(candidate: &str) -> Result<()> {
    if candidate.is_empty()
        || candidate.len() > 64
        || !candidate
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(CliError::invalid_argument(
            "VM name must contain only ASCII letters, digits, '-' or '_'",
        ));
    }
    Ok(())
}

fn resolve_name(args: &VmRunArgs, image: &Path) -> Result<String> {
    let candidate = args.name.as_deref().unwrap_or_else(|| {
        image
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or("aos-vm")
    });
    validate_vm_name(candidate)?;
    Ok(candidate.to_string())
}

fn resolve_vms_root(explicit_root: Option<&Path>) -> Result<PathBuf> {
    if let Some(root) = explicit_root {
        return absolute_path(root);
    }
    let base = if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(path)
    } else {
        let home = std::env::var_os("HOME").context(
            "HOME is unset; provide --state-dir or set XDG_STATE_HOME for persistent VM state",
        )?;
        PathBuf::from(home).join(".local/state")
    };
    Ok(base.join("aos/vms"))
}

fn resolve_named_state_dir(explicit: Option<&Path>, name: &str) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return absolute_path(path);
    }
    Ok(resolve_vms_root(None)?.join(name))
}

fn resolve_state_dir(args: &VmRunArgs, name: &str) -> Result<PathBuf> {
    resolve_named_state_dir(args.state_dir.as_deref(), name)
}

fn resolve_acceleration(requested: VmAcceleration, printer: &Printer) -> Result<&'static str> {
    if cfg!(target_os = "macos") {
        return match requested {
            VmAcceleration::Auto | VmAcceleration::Hvf => Ok("hvf"),
            VmAcceleration::Tcg => Ok("tcg"),
            VmAcceleration::Kvm => Err(CliError::invalid_argument(
                "--accel kvm is available only on Linux hosts",
            )),
        };
    }

    let kvm_available = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    match requested {
        VmAcceleration::Auto | VmAcceleration::Kvm if kvm_available => Ok("kvm"),
        VmAcceleration::Tcg => Ok("tcg"),
        VmAcceleration::Auto => {
            printer.warning(
                "KVM is unavailable because /dev/kvm is inaccessible; using slower TCG emulation",
            );
            Ok("tcg")
        }
        VmAcceleration::Kvm => bail!("--accel kvm requires an accessible /dev/kvm"),
        VmAcceleration::Hvf => Err(CliError::invalid_argument(
            "--accel hvf is available only on macOS hosts",
        )),
    }
}

fn resolve_firmware(
    explicit: Option<&Path>,
    variable: &str,
    candidates: &[&str],
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return canonical_regular_file(path, "firmware");
    }
    for candidate in candidates {
        let path = Path::new(candidate);
        if path.is_file() {
            return canonical_regular_file(path, "firmware");
        }
    }
    bail!(
        "could not find UEFI firmware; set {variable} or pass the corresponding --firmware option"
    )
}

fn resolve_firmware_code(args: &VmRunArgs, architecture: VmArchitecture) -> Result<PathBuf> {
    let candidates = match architecture {
        VmArchitecture::X86_64 => &[
            "/usr/share/OVMF/OVMF_CODE.fd",
            "/usr/share/edk2/x64/OVMF_CODE.fd",
            "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        ][..],
        VmArchitecture::Aarch64 => &[
            "/usr/share/AAVMF/AAVMF_CODE.fd",
            "/usr/share/edk2/aarch64/AAVMF_CODE.fd",
            "/usr/share/edk2/armvirt/AAVMF_CODE.fd",
        ][..],
    };

    resolve_firmware(args.firmware_code.as_deref(), "AOS_OVMF_CODE", candidates)
}

fn resolve_firmware_vars_template(
    args: &VmRunArgs,
    architecture: VmArchitecture,
) -> Result<Option<PathBuf>> {
    if architecture == VmArchitecture::Aarch64 {
        return args
            .firmware_vars
            .as_deref()
            .map(|path| canonical_regular_file(path, "firmware variable template"))
            .transpose();
    }

    resolve_firmware(
        args.firmware_vars.as_deref(),
        "AOS_OVMF_VARS",
        &[
            "/usr/share/OVMF/OVMF_VARS.fd",
            "/usr/share/edk2/x64/OVMF_VARS.fd",
            "/usr/share/edk2/ovmf/OVMF_VARS.fd",
        ],
    )
    .map(Some)
}

fn prepare_firmware_vars(template: Option<&Path>, destination: &Path) -> Result<()> {
    if !destination.exists() {
        if let Some(template) = template {
            fs::copy(template, destination).with_context(|| {
                format!(
                    "copying {} to {}",
                    template.display(),
                    destination.display()
                )
            })?;
        } else {
            // QEMU accepts an empty JSON variable store and fills it on exit.
            // Create it ourselves so private permissions are in place before
            // the emulator opens the persistent state.
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)
                .with_context(|| {
                    format!(
                        "creating empty firmware variable state {}",
                        destination.display()
                    )
                })?;
        }
    }

    set_private_file_permissions(destination)
}

#[cfg(unix)]
fn set_private_directory_permissions(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting VM state directory {}", path.display()))?;
    if !metadata.file_type().is_dir() {
        bail!("VM state path {} is not a directory", path.display());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("securing VM state directory {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn set_private_file_permissions(path: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("VM state file {} is not a regular file", path.display());
    }
    let mut permissions = metadata.permissions();
    #[cfg(unix)]
    permissions.set_mode(0o600);
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
        .with_context(|| format!("securing VM state file {}", path.display()))
}

#[allow(clippy::too_many_arguments)]
fn print_plan(
    args: &VmRunArgs,
    image: &Path,
    state_dir: &Path,
    disk: &Path,
    qemu: &Path,
    qemu_img: &Path,
    sgdisk: &Path,
    firmware_code: &Path,
    firmware_vars: &Path,
    host_config: Option<&Path>,
    host_config_signature: Option<&Path>,
    architecture: VmArchitecture,
    acceleration: &str,
    printer: &Printer,
) {
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "image": image,
            "state_dir": state_dir,
            "disk": disk,
            "disk_size_gib": args.disk_size_gib,
            "cpus": args.cpus,
            "memory_mib": args.memory_mib,
            "architecture": architecture.name(),
            "acceleration": acceleration,
            "qemu": qemu,
            "qemu_img": qemu_img,
            "sgdisk": sgdisk,
            "firmware_code": firmware_code,
            "firmware_vars": firmware_vars,
            "ssh": { "host": "127.0.0.1", "host_port": args.ssh_port, "guest_port": 22 },
            "host_config": host_config,
            "host_config_signature": host_config_signature,
            "dry_run": args.dry_run,
        }));
        return;
    }
    printer.header("AOS virtual machine");
    printer.kv("Image", &image.display().to_string());
    printer.kv("State", &state_dir.display().to_string());
    printer.kv(
        "Disk",
        &format!("{} ({} GiB)", disk.display(), args.disk_size_gib),
    );
    printer.kv("CPUs", &args.cpus.to_string());
    printer.kv("Memory", &format!("{} MiB", args.memory_mib));
    printer.kv("Architecture", architecture.name());
    printer.kv("Acceleration", acceleration);
    printer.kv("QEMU", &qemu.display().to_string());
    printer.kv("Disk converter", &qemu_img.display().to_string());
    printer.kv("GPT tool", &sgdisk.display().to_string());
    printer.kv("Firmware code", &firmware_code.display().to_string());
    printer.kv("Firmware state", &firmware_vars.display().to_string());
    printer.kv("SSH", &format!("127.0.0.1:{} -> guest:22", args.ssh_port));
    if let Some(host_config) = host_config {
        printer.kv("Configuration", &host_config.display().to_string());
    }
    if let Some(signature) = host_config_signature {
        printer.kv("Configuration signature", &signature.display().to_string());
    }
}

#[allow(clippy::too_many_arguments)]
fn qemu_command(
    args: &VmRunArgs,
    qemu: &Path,
    disk: &Path,
    firmware_code: &Path,
    firmware_vars: &Path,
    host_config: Option<&Path>,
    host_config_signature: Option<&Path>,
    architecture: VmArchitecture,
    acceleration: &str,
) -> Command {
    let mut command = Command::new(qemu);
    match architecture {
        VmArchitecture::X86_64 => {
            command
                .arg("-machine")
                .arg(format!("q35,smm=on,accel={acceleration}"))
                .arg("-global")
                .arg("driver=cfi.pflash01,property=secure,value=on")
                .arg("-global")
                .arg("ICH9-LPC.disable_s3=1")
                .arg("-drive")
                .arg(format!(
                    "if=pflash,unit=0,format=raw,readonly=on,file={}",
                    firmware_code.display()
                ))
                .arg("-drive")
                .arg(format!(
                    "if=pflash,unit=1,format=raw,file={}",
                    firmware_vars.display()
                ));
        }
        VmArchitecture::Aarch64 => {
            command
                .arg("-machine")
                .arg(format!("virt,accel={acceleration}"))
                .arg("-bios")
                .arg(firmware_code)
                .arg("-device")
                .arg(format!(
                    "uefi-vars-sysbus,jsonfile={}",
                    firmware_vars.display()
                ));
        }
    }
    command
        .arg("-cpu")
        .arg(if acceleration == "tcg" { "max" } else { "host" })
        .arg("-m")
        .arg(args.memory_mib.to_string())
        .arg("-smp")
        .arg(args.cpus.to_string())
        .arg("-nographic")
        .arg("-drive")
        .arg(format!("file={},format=raw,if=virtio", disk.display()))
        .arg("-nic")
        .arg(format!(
            "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{}-:22",
            args.ssh_port
        ))
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(host_config) = host_config {
        command.arg("-fw_cfg").arg(format!(
            "name=opt/org.andyl/host-nix,file={}",
            host_config.display()
        ));
    }
    if let Some(signature) = host_config_signature {
        command.arg("-fw_cfg").arg(format!(
            "name=opt/org.andyl/host-nix.sig,file={}",
            signature.display()
        ));
    }
    command
}

fn hash_file(path: &Path, printer: &Printer) -> Result<String> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let total = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    let progress = printer.transfer("Checking base image identity", total);
    let mut reader = BufReader::with_capacity(COPY_BUFFER_SIZE, file);
    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    let mut hasher = Sha256::new();
    loop {
        let count = reader
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        progress.inc(count as u64);
    }
    progress.finish();
    Ok(format!("{:x}", hasher.finalize()))
}

fn write_manifest(path: &Path, manifest: &VmStateManifest) -> Result<()> {
    let temporary = path.with_extension("json.aos-part");
    let encoded = serde_json::to_vec_pretty(manifest).context("encoding VM state metadata")?;
    fs::write(&temporary, encoded).with_context(|| format!("writing {}", temporary.display()))?;
    set_private_file_permissions(&temporary)?;
    fs::rename(&temporary, path)
        .with_context(|| format!("installing VM state metadata {}", path.display()))
}

fn validate_existing_state(
    manifest_path: &Path,
    image: &Path,
    image_sha256: &str,
    disk_size_bytes: u64,
    architecture: VmArchitecture,
) -> Result<()> {
    let encoded = fs::read(manifest_path).with_context(|| {
        format!(
            "reading {}; existing VM disks without identity metadata are not reused",
            manifest_path.display()
        )
    })?;
    let manifest: VmStateManifest = serde_json::from_slice(&encoded)
        .with_context(|| format!("parsing {}", manifest_path.display()))?;
    match manifest.schema_version {
        // Schema 1 predates aarch64 support, so its state is unambiguously x86_64.
        1 if architecture == VmArchitecture::X86_64 && manifest.architecture.is_none() => {}
        2 if manifest.architecture.as_deref() == Some(architecture.name()) => {}
        2 => bail!(
            "VM state architecture is {}, but this runner targets {}; choose another --name or --state-dir",
            manifest.architecture.as_deref().unwrap_or("missing"),
            architecture.name()
        ),
        schema_version => bail!(
            "VM state {} uses unsupported metadata schema {}",
            manifest_path.display(),
            schema_version
        ),
    }
    if manifest.base_sha256 != image_sha256 {
        bail!(
            "VM state is bound to a different base image (recorded {}, selected {}); choose another --name or --state-dir",
            manifest.base_image.display(),
            image.display()
        );
    }
    if manifest.disk_size_bytes != disk_size_bytes {
        bail!(
            "VM state disk size is {} bytes, but {} bytes was requested; keep the original size or choose another --name",
            manifest.disk_size_bytes,
            disk_size_bytes
        );
    }
    Ok(())
}

fn find_executable(name: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").context("PATH is unset")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    bail!("required host tool '{name}' was not found on PATH")
}

fn resolve_executable(explicit: Option<&Path>, name: &str) -> Result<PathBuf> {
    match explicit {
        Some(path) => canonical_regular_file(path, name),
        None => find_executable(name),
    }
}

fn canonical_regular_file(path: &Path, label: &str) -> Result<PathBuf> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolving {label} {}", path.display()))?;
    if !canonical.is_file() {
        bail!("{label} {} is not a regular file", canonical.display());
    }
    Ok(canonical)
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolving current directory")?
            .join(path))
    }
}

fn run_checked(command: &mut Command, operation: &str) -> Result<()> {
    let status = command.status().with_context(|| operation.to_string())?;
    if !status.success() {
        bail!("{operation} failed with {}", display_status(status));
    }
    Ok(())
}

fn display_status(status: ExitStatus) -> String {
    status
        .code()
        .map(|code| format!("exit code {code}"))
        .unwrap_or_else(|| "a signal".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_name_rejects_path_syntax() {
        let image = Path::new("/tmp/aos.qcow2");
        let mut args = test_args(image);
        args.name = Some("../escape".into());
        assert!(resolve_name(&args, image).is_err());
        args.name = Some("aos-test_1".into());
        assert_eq!(resolve_name(&args, image).unwrap(), "aos-test_1");
    }

    #[test]
    fn qemu_command_uses_uefi_disk_boot_without_kernel_arguments() {
        let args = test_args(Path::new("base.qcow2"));
        let command = qemu_command(
            &args,
            Path::new("qemu-system-x86_64"),
            Path::new("disk.img"),
            Path::new("OVMF_CODE.fd"),
            Path::new("OVMF_VARS.fd"),
            Some(Path::new("host.nix")),
            Some(Path::new("host.nix.sig")),
            VmArchitecture::X86_64,
            "kvm",
        );
        let arguments = command
            .get_args()
            .map(OsStr::to_string_lossy)
            .collect::<Vec<_>>();
        assert!(!arguments.iter().any(|argument| argument == "-kernel"));
        assert!(!arguments.iter().any(|argument| argument == "-initrd"));
        assert!(
            arguments
                .iter()
                .any(|argument| argument.contains("accel=kvm"))
        );
        assert!(
            arguments
                .iter()
                .any(|argument| argument.contains("opt/org.andyl/host-nix"))
        );
        assert!(
            arguments
                .iter()
                .any(|argument| argument.contains("opt/org.andyl/host-nix.sig"))
        );
    }

    #[test]
    fn aarch64_qemu_command_uses_virt_and_persistent_uefi_variables() {
        let args = test_args(Path::new("base.qcow2"));
        let command = qemu_command(
            &args,
            Path::new("qemu-system-aarch64"),
            Path::new("disk.img"),
            Path::new("AAVMF_CODE.fd"),
            Path::new("AAVMF_VARS.json"),
            Some(Path::new("host.nix")),
            None,
            VmArchitecture::Aarch64,
            "tcg",
        );
        let arguments = command
            .get_args()
            .map(OsStr::to_string_lossy)
            .collect::<Vec<_>>();

        assert!(
            arguments
                .iter()
                .any(|argument| argument == "virt,accel=tcg")
        );
        assert!(arguments.iter().any(|argument| argument == "-bios"));
        assert!(
            arguments
                .iter()
                .any(|argument| argument == "uefi-vars-sysbus,jsonfile=AAVMF_VARS.json")
        );
        assert!(!arguments.iter().any(|argument| argument.contains("pflash")));
    }

    #[test]
    fn existing_vm_state_is_bound_to_architecture_image_and_disk_size() {
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("base.qcow2");
        fs::write(&image, b"base image").unwrap();
        let manifest_path = directory.path().join("vm-state.json");
        write_manifest(
            &manifest_path,
            &VmStateManifest {
                schema_version: 2,
                architecture: Some("x86_64".to_owned()),
                base_image: image.clone(),
                base_sha256: "abc123".to_string(),
                disk_size_bytes: 16 * GIB,
            },
        )
        .unwrap();

        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        assert!(
            validate_existing_state(
                &manifest_path,
                &image,
                "abc123",
                16 * GIB,
                VmArchitecture::X86_64,
            )
            .is_ok()
        );
        assert!(
            validate_existing_state(
                &manifest_path,
                &image,
                "abc123",
                16 * GIB,
                VmArchitecture::Aarch64,
            )
            .is_err()
        );
        assert!(
            validate_existing_state(
                &manifest_path,
                &image,
                "different",
                16 * GIB,
                VmArchitecture::X86_64,
            )
            .is_err()
        );
        assert!(
            validate_existing_state(
                &manifest_path,
                &image,
                "abc123",
                32 * GIB,
                VmArchitecture::X86_64,
            )
            .is_err()
        );

        let legacy_manifest_path = directory.path().join("legacy-vm-state.json");
        write_manifest(
            &legacy_manifest_path,
            &VmStateManifest {
                schema_version: 1,
                architecture: None,
                base_image: image.clone(),
                base_sha256: "abc123".to_owned(),
                disk_size_bytes: 16 * GIB,
            },
        )
        .unwrap();
        assert!(
            validate_existing_state(
                &legacy_manifest_path,
                &image,
                "abc123",
                16 * GIB,
                VmArchitecture::X86_64,
            )
            .is_ok()
        );
        assert!(
            validate_existing_state(
                &legacy_manifest_path,
                &image,
                "abc123",
                16 * GIB,
                VmArchitecture::Aarch64,
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn copied_firmware_state_is_owner_writable() {
        let directory = tempfile::tempdir().unwrap();
        let template = directory.path().join("template.fd");
        let destination = directory.path().join("OVMF_VARS.fd");
        fs::write(&template, b"firmware state").unwrap();
        fs::set_permissions(&template, fs::Permissions::from_mode(0o444)).unwrap();

        prepare_firmware_vars(Some(&template), &destination).unwrap();

        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn empty_firmware_state_is_created_private() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("AAVMF_VARS.json");

        prepare_firmware_vars(None, &destination).unwrap();

        assert_eq!(fs::read(&destination).unwrap(), b"");
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn vm_list_stop_and_rm_manage_state_directories() {
        let root = tempfile::tempdir().unwrap();
        let vm_dir = root.path().join("demo");
        fs::create_dir_all(&vm_dir).unwrap();
        write_manifest(
            &vm_dir.join(MANIFEST_FILE_NAME),
            &VmStateManifest {
                schema_version: 2,
                architecture: Some("x86_64".to_string()),
                base_image: PathBuf::from("/images/aos.qcow2"),
                base_sha256: "abc".to_string(),
                disk_size_bytes: 16 * GIB,
            },
        )
        .unwrap();

        let printer = Printer::new(0, true, false);
        list_vms(
            &VmListArgs {
                state_root: Some(root.path().to_path_buf()),
            },
            &printer,
        )
        .expect("list VMs");

        let summary = inspect_vm_dir("demo", &vm_dir);
        assert_eq!(summary.status, "stopped");
        assert_eq!(summary.architecture.as_deref(), Some("x86_64"));

        // Stop fails cleanly when VM is not running.
        assert!(
            stop_vm(
                &VmStopArgs {
                    name: "demo".to_string(),
                    state_dir: Some(vm_dir.clone()),
                    force: false,
                },
                &printer,
            )
            .is_err()
        );

        // Running VM (simulated via current PID) blocks removal.
        let pid_path = vm_dir.join(PID_FILE_NAME);
        fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();
        let err = remove_vm(
            &VmRmArgs {
                name: "demo".to_string(),
                state_dir: Some(vm_dir.clone()),
                force: false,
            },
            &printer,
        )
        .expect_err("running VM must not be removed");
        assert!(err.to_string().contains("currently running"));
        fs::remove_file(&pid_path).unwrap();

        // Stopped VM is cleanly removed.
        remove_vm(
            &VmRmArgs {
                name: "demo".to_string(),
                state_dir: Some(vm_dir.clone()),
                force: false,
            },
            &printer,
        )
        .expect("remove stopped VM");
        assert!(!vm_dir.exists());

        // Path traversal in VM name is rejected.
        assert!(
            remove_vm(
                &VmRmArgs {
                    name: "../escape".to_string(),
                    state_dir: None,
                    force: false,
                },
                &printer,
            )
            .is_err()
        );
    }

    #[test]
    fn pid_record_parses_stat_and_rejects_recycled_start_time() {
        let stat = "1234 (qemu (with parens)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21";
        assert_eq!(parse_proc_stat_start_time(stat), Some(987654));

        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join(PID_FILE_NAME);
        let guard = write_pid_file(&pid_path, std::process::id()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&pid_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(read_live_pid(&pid_path), Some(std::process::id()));
        drop(guard);

        // A mismatched start time indicates PID reuse and must not match live.
        #[cfg(target_os = "linux")]
        {
            let actual = read_process_start_time(std::process::id()).unwrap();
            fs::write(
                &pid_path,
                format!("{} {}\n", std::process::id(), actual.wrapping_add(1)),
            )
            .unwrap();
            assert_eq!(read_live_pid(&pid_path), None);
        }
    }

    fn test_args(image: &Path) -> VmRunArgs {
        VmRunArgs {
            image: image.to_path_buf(),
            name: None,
            host_config: None,
            host_config_signature: None,
            disk_size_gib: 16,
            memory_mib: 4096,
            cpus: 2,
            ssh_port: 2222,
            accel: VmAcceleration::Kvm,
            state_dir: None,
            firmware_code: None,
            firmware_vars: None,
            qemu: None,
            qemu_img: None,
            sgdisk: None,
            dry_run: false,
        }
    }
}
