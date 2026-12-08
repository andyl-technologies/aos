//! QEMU acceleration selection, launch-plan display, and command construction.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};

use crate::cli::{VmAcceleration, VmRunArgs};
use crate::error::CliError;

use super::VmArchitecture;

/// Resolved inputs rendered by the VM launch plan preview (`--dry-run` or human header).
pub(super) struct VmPlanSpec<'a> {
    pub(super) args: &'a VmRunArgs,
    pub(super) image: &'a Path,
    pub(super) state_dir: &'a Path,
    pub(super) disk: &'a Path,
    pub(super) qemu: &'a Path,
    pub(super) qemu_img: &'a Path,
    pub(super) sgdisk: &'a Path,
    pub(super) firmware_code: &'a Path,
    pub(super) firmware_vars: &'a Path,
    pub(super) host_config: Option<&'a Path>,
    pub(super) host_config_signature: Option<&'a Path>,
    pub(super) architecture: VmArchitecture,
    pub(super) acceleration: &'a str,
}

/// Resolved QEMU launch parameters for constructing the emulator `Command`.
pub(super) struct QemuLaunchSpec<'a> {
    pub(super) args: &'a VmRunArgs,
    pub(super) qemu: &'a Path,
    pub(super) disk: &'a Path,
    pub(super) firmware_code: &'a Path,
    pub(super) firmware_vars: &'a Path,
    pub(super) host_config: Option<&'a Path>,
    pub(super) host_config_signature: Option<&'a Path>,
    pub(super) architecture: VmArchitecture,
    pub(super) acceleration: &'a str,
}

pub(super) fn resolve_acceleration(
    requested: VmAcceleration,
    printer: &Printer,
) -> Result<&'static str> {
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

pub(super) fn print_plan(spec: &VmPlanSpec<'_>, printer: &Printer) {
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "image": spec.image,
            "state_dir": spec.state_dir,
            "disk": spec.disk,
            "disk_size_gib": spec.args.disk_size_gib,
            "cpus": spec.args.cpus,
            "memory_mib": spec.args.memory_mib,
            "architecture": spec.architecture.name(),
            "acceleration": spec.acceleration,
            "qemu": spec.qemu,
            "qemu_img": spec.qemu_img,
            "sgdisk": spec.sgdisk,
            "firmware_code": spec.firmware_code,
            "firmware_vars": spec.firmware_vars,
            "ssh": { "host": "127.0.0.1", "host_port": spec.args.ssh_port, "guest_port": 22 },
            "host_config": spec.host_config,
            "host_config_signature": spec.host_config_signature,
            "dry_run": spec.args.dry_run,
        }));
        return;
    }
    printer.header("AOS virtual machine");
    printer.kv("Image", &spec.image.display().to_string());
    printer.kv("State", &spec.state_dir.display().to_string());
    printer.kv(
        "Disk",
        &format!("{} ({} GiB)", spec.disk.display(), spec.args.disk_size_gib),
    );
    printer.kv("CPUs", &spec.args.cpus.to_string());
    printer.kv("Memory", &format!("{} MiB", spec.args.memory_mib));
    printer.kv("Architecture", spec.architecture.name());
    printer.kv("Acceleration", spec.acceleration);
    printer.kv("QEMU", &spec.qemu.display().to_string());
    printer.kv("Disk converter", &spec.qemu_img.display().to_string());
    printer.kv("GPT tool", &spec.sgdisk.display().to_string());
    printer.kv("Firmware code", &spec.firmware_code.display().to_string());
    printer.kv("Firmware state", &spec.firmware_vars.display().to_string());
    printer.kv(
        "SSH",
        &format!("127.0.0.1:{} -> guest:22", spec.args.ssh_port),
    );
    if let Some(host_config) = spec.host_config {
        printer.kv("Configuration", &host_config.display().to_string());
    }
    if let Some(signature) = spec.host_config_signature {
        printer.kv("Configuration signature", &signature.display().to_string());
    }
}

pub(super) fn qemu_command(spec: &QemuLaunchSpec<'_>) -> Command {
    let mut command = Command::new(spec.qemu);
    match spec.architecture {
        VmArchitecture::X86_64 => {
            command
                .arg("-machine")
                .arg(format!("q35,smm=on,accel={}", spec.acceleration))
                .arg("-global")
                .arg("driver=cfi.pflash01,property=secure,value=on")
                .arg("-global")
                .arg("ICH9-LPC.disable_s3=1")
                .arg("-drive")
                .arg(format!(
                    "if=pflash,unit=0,format=raw,readonly=on,file={}",
                    spec.firmware_code.display()
                ))
                .arg("-drive")
                .arg(format!(
                    "if=pflash,unit=1,format=raw,file={}",
                    spec.firmware_vars.display()
                ));
        }
        VmArchitecture::Aarch64 => {
            command
                .arg("-machine")
                .arg(format!("virt,accel={}", spec.acceleration))
                .arg("-bios")
                .arg(spec.firmware_code)
                .arg("-device")
                .arg(format!(
                    "uefi-vars-sysbus,jsonfile={}",
                    spec.firmware_vars.display()
                ));
        }
    }
    command
        .arg("-cpu")
        .arg(if spec.acceleration == "tcg" {
            "max"
        } else {
            "host"
        })
        .arg("-m")
        .arg(spec.args.memory_mib.to_string())
        .arg("-smp")
        .arg(spec.args.cpus.to_string())
        .arg("-nographic")
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=virtio",
            spec.disk.display()
        ))
        .arg("-nic")
        .arg(format!(
            "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{}-:22",
            spec.args.ssh_port
        ))
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(host_config) = spec.host_config {
        command.arg("-fw_cfg").arg(format!(
            "name=opt/org.andyl/host-nix,file={}",
            host_config.display()
        ));
    }
    if let Some(signature) = spec.host_config_signature {
        command.arg("-fw_cfg").arg(format!(
            "name=opt/org.andyl/host-nix.sig,file={}",
            signature.display()
        ));
    }
    command
}
