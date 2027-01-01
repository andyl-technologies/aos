//! `aos vm run` disk preparation, state validation, and QEMU execution.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use sha2::{Digest as _, Sha256};

use crate::cli::VmRunArgs;
use crate::error::CliError;

use super::firmware::{
    prepare_firmware_vars, resolve_firmware_code, resolve_firmware_vars_template,
};
use super::pid::write_pid_file;
use super::qemu::{QemuLaunchSpec, VmPlanSpec, print_plan, qemu_command, resolve_acceleration};
use super::{
    COPY_BUFFER_SIZE, GIB, PID_FILE_NAME, VmArchitecture, VmStateManifest, canonical_regular_file,
    display_status, resolve_named_state_dir, set_private_directory_permissions,
    set_private_file_permissions, validate_existing_state, validate_vm_name, write_manifest,
};

pub(super) fn run_image(args: &VmRunArgs, printer: &Printer) -> Result<()> {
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
        &VmPlanSpec {
            args,
            image: &image,
            state_dir: &state_dir,
            disk: &disk,
            qemu: &qemu,
            qemu_img: &qemu_img,
            sgdisk: &sgdisk,
            firmware_code: &firmware_code,
            firmware_vars: &firmware_vars,
            host_config: host_config.as_deref(),
            host_config_signature: host_config_signature.as_deref(),
            architecture,
            acceleration,
        },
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
        extend_raw_disk(&partial_disk, disk_bytes)?;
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
    let mut command = qemu_command(&QemuLaunchSpec {
        args,
        qemu: &qemu,
        disk: &disk,
        firmware_code: &firmware_code,
        firmware_vars: &firmware_vars,
        host_config: host_config.as_deref(),
        host_config_signature: host_config_signature.as_deref(),
        architecture,
        acceleration,
    });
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

pub(super) fn extend_raw_disk(path: &Path, target_bytes: u64) -> Result<()> {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let current_len = file
        .metadata()
        .with_context(|| format!("inspecting {}", path.display()))?
        .len();
    if current_len > target_bytes {
        let min_gib = current_len.div_ceil(GIB);
        bail!(
            "converted disk image {} is {} bytes, which exceeds requested --disk-size-gib ({} bytes); pass --disk-size-gib {} or larger to avoid truncating the image",
            path.display(),
            current_len,
            target_bytes,
            min_gib
        );
    }
    if current_len < target_bytes {
        file.set_len(target_bytes)
            .with_context(|| format!("extending {}", path.display()))?;
    }
    Ok(())
}

pub(super) fn resolve_name(args: &VmRunArgs, image: &Path) -> Result<String> {
    if let Some(explicit) = args.name.as_deref() {
        validate_vm_name(explicit)?;
        return Ok(explicit.to_string());
    }
    let stem = image
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("aos-vm");
    let sanitized = sanitize_vm_name(stem);
    validate_vm_name(&sanitized)?;
    Ok(sanitized)
}

/// Normalizes a filename stem into a valid VM name without weakening explicit `--name` validation.
fn sanitize_vm_name(raw: &str) -> String {
    let mut sanitized = String::with_capacity(raw.len().min(64));
    let mut prev_dash = false;
    for byte in raw.bytes() {
        if sanitized.len() == 64 {
            break;
        }
        if byte.is_ascii_alphanumeric() || byte == b'_' {
            sanitized.push(byte as char);
            prev_dash = false;
        } else if !prev_dash && !sanitized.is_empty() {
            sanitized.push('-');
            prev_dash = true;
        }
    }
    while sanitized.ends_with('-') {
        sanitized.pop();
    }
    if sanitized.is_empty() {
        "aos-vm".to_string()
    } else {
        sanitized
    }
}

fn resolve_state_dir(args: &VmRunArgs, name: &str) -> Result<PathBuf> {
    resolve_named_state_dir(args.state_dir.as_deref(), name)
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

fn run_checked(command: &mut Command, operation: &str) -> Result<()> {
    let status = command.status().with_context(|| operation.to_string())?;
    if !status.success() {
        bail!("{operation} failed with {}", display_status(status));
    }
    Ok(())
}
