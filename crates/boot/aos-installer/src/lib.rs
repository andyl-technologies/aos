//! Unattended installation of a signed AOS release image from boot media.
//!
//! An AOS installer stick boots a signed installer UKI whose initrd runs the
//! same detect, acquire, authorize, and evaluate operations as a normal first
//! boot, against the `host.nix` on the stick's `AOS-META` partition. Instead
//! of provisioning storage, it hands the evaluated plans to this handler,
//! which:
//!
//! 1. requires `aos.provisioning.install.mode = "unattended"`;
//! 2. verifies the db-signed release payload on the `aos-payload` partition;
//! 3. checks the target disk ([`target`]) and every secondary storage device;
//! 4. counts down on the console, then streams the decompressed image onto
//!    the target and verifies it by reading it back;
//! 5. relocates the backup GPT header to the end of the target; and
//! 6. makes the installed disk the next firmware boot target ([`firmware`]).
//!
//! The installer never partitions or formats storage. The installed system's
//! own first boot does that from the same `host.nix`, which it reads from the
//! still-attached stick.
//!
//! # Modules
//!
//! - [`payload`] verifies the signed release payload.
//! - [`target`] resolves and checks the disk that is erased.
//! - [`firmware`] creates the boot entry and sets `BootNext`.
//! - [`console`] reports progress to the operator.

#![forbid(unsafe_code)]

pub mod console;
pub mod firmware;
pub mod payload;
pub mod target;

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_boot_media::process::run_bounded_output;
use aos_boot_media::trust::DbTrust;
use aos_boot_media::{Tools, block, device};
use aos_storage_layout::CanonicalProvisioningPlan;
use aos_storage_layout::install::{InstallPlan, validate_install_intent};
use serde::Deserialize;
use serde_json::json;

/// GPT label of the installer media's release payload partition.
pub const PAYLOAD_LABEL: &str = "aos-payload";

const WORK_DIR: &str = "/run/aos-installer";
const PAYLOAD_MOUNT: &str = "/run/aos-installer/payload";
const MAX_ZSTD_STDERR_BYTES: u64 = 64 * 1024;
const HELPER_TIMEOUT: Duration = Duration::from_secs(60);
const HELPER_MAX_STDOUT: usize = 256 * 1024;
const HELPER_MAX_STDERR: usize = 64 * 1024;
pub(crate) const MAX_SYSFS_UEVENT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SYSFS_ATTR_BYTES: usize = 4096;

/// Exact helper executables, supplied as store paths by the installer module.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallerTools {
    blkid: PathBuf,
    mount: PathBuf,
    umount: PathBuf,
    openssl: PathBuf,
    zstd: PathBuf,
    sgdisk: PathBuf,
    udevadm: PathBuf,
    efibootmgr: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    install_plan: InstallPlan,
    provisioning_plan: CanonicalProvisioningPlan,
    trust_bundle: PathBuf,
    countdown_seconds: u64,
    tools: InstallerTools,
}

/// Executes one native invocation of the installation operation.
///
/// `action` is the controller's dispatch verb. `observe` reports whether the
/// target can safely receive a replayed installation; `apply` installs.
///
/// # Errors
///
/// Returns an error for a malformed invocation, a disabled or invalid install
/// plan, an unverifiable payload, an unsafe target, or any failed write.
pub fn handle(action: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let invocation: Invocation = serde_json::from_slice(bytes)?;
    ensure!(
        matches!(action, "apply" | "observe")
            && (action == "observe" || invocation.action == Action::Apply),
        "installation supports only apply and observe"
    );
    let input: Input = serde_json::from_value(invocation.input.clone())?;

    if action == "observe" {
        // A target that already carries AOS partitions may hold a partial
        // write from an interrupted attempt; never replay onto it.
        let status = match input.install_plan.target_device.as_deref() {
            Some(target) if target_is_untouched(target) => "retry-safe",
            _ => "indeterminate",
        };
        return Ok(serde_json::to_vec(&json!({"status": status}))?);
    }

    let outputs = install(&input, &invocation.id).inspect_err(|error| {
        console::say(&format!("installation failed: {error:#}"));
        console::say("no reboot will occur; the target disk may need to be wiped before retrying");
    })?;
    Ok(serde_json::to_vec(&outputs)?)
}

fn install(input: &Input, resource: &str) -> Result<serde_json::Value> {
    // The evaluator validated this record; installation re-checks the exact
    // value it is about to act on.
    let Some(target_path) = validate_install_intent(&input.install_plan)? else {
        bail!(
            "host.nix on the AOS-META partition does not enable unattended installation; \
             set aos.provisioning.install.mode = \"unattended\" and targetDevice"
        );
    };

    let tools = Tools {
        blkid: input.tools.blkid.clone(),
        openssl: input.tools.openssl.clone(),
        // Payload verification checks a detached signature only.
        sbverify: PathBuf::new(),
    };
    let trust = DbTrust {
        bundle: input.trust_bundle.clone(),
        work_dir: PathBuf::from(WORK_DIR).join("trust"),
    };

    console::say("verifying the signed release payload");
    let payload_partition = device::unique_device(&tools.blkid, "PARTLABEL", PAYLOAD_LABEL)?;
    let mut media_disks = vec![device::disk_of(&payload_partition)?];
    for metadata in device::matching_devices(&tools.blkid, "LABEL", "AOS-META")? {
        media_disks.push(device::disk_of(&metadata)?);
    }
    mount_read_only(
        &input.tools.mount,
        &payload_partition,
        Path::new(PAYLOAD_MOUNT),
    )?;
    let result = install_from_payload(input, &tools, &trust, target_path, &media_disks, resource);
    let unmounted = Command::new(&input.tools.umount)
        .arg(PAYLOAD_MOUNT)
        .status();
    let outputs = result?;
    ensure!(
        unmounted.is_ok_and(|status| status.success()),
        "the payload partition could not be unmounted"
    );
    Ok(outputs)
}

fn install_from_payload(
    input: &Input,
    tools: &Tools,
    trust: &DbTrust,
    target_path: &str,
    media_disks: &[PathBuf],
    resource: &str,
) -> Result<serde_json::Value> {
    // Release platforms are named `<architecture>-linux`, as in Nix.
    let platform = format!("{}-linux", std::env::consts::ARCH);
    let payload = payload::verify(tools, trust, Path::new(PAYLOAD_MOUNT), &platform)?;
    target::require_secondary_devices(&input.provisioning_plan)?;
    let required = target::required_bytes(payload.disk_byte_size, &input.provisioning_plan)?;
    let target = target::resolve(target_path, media_disks, required)?;

    console::say(&format!(
        "release {} will be installed to {} ({}, {} bytes)",
        payload.release,
        target.stable_path,
        if target.model.is_empty() {
            "unknown model"
        } else {
            &target.model
        },
        target.capacity,
    ));
    console::say("every partition and file on that disk will be destroyed");
    console::countdown(input.countdown_seconds, "erasing the target disk");

    console::say("writing the release image");
    let mut decompressor = Command::new(&input.tools.zstd)
        .arg("-dc")
        .arg(&payload.disk_image)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting zstd")?;
    let stream = decompressor
        .stdout
        .take()
        .context("zstd stdout was not created")?;
    let stderr = decompressor
        .stderr
        .take()
        .context("zstd stderr was not created")?;
    // Drain stderr concurrently so zstd cannot block on a full stderr pipe while
    // block::write_verified consumes stdout.
    let stderr_reader = thread::spawn(move || drain_bounded_stderr(stderr, MAX_ZSTD_STDERR_BYTES));
    let mut stream = console::Progress::new(stream, payload.disk_byte_size);
    let written = block::write_verified(
        tools,
        &mut stream,
        &target.device,
        payload.disk_byte_size,
        &payload.disk_sha256,
    );
    drop(stream);
    if written.is_err() {
        let _ = decompressor.kill();
    }
    let status = decompressor.wait()?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("zstd stderr reader panicked"))?
        .context("reading zstd stderr")?;
    written?;
    ensure!(
        status.success(),
        "zstd failed: {}",
        String::from_utf8_lossy(&stderr).trim()
    );
    console::say("image written and verified by read-back");

    relocate_backup_gpt(&input.tools, &target.device)?;
    let esp = esp_partition_number(&target.sysfs)?;
    match firmware::boot_next(
        &input.tools.efibootmgr,
        &input.tools.mount,
        &target.device,
        esp,
    ) {
        Ok(entry) => console::say(&format!(
            "firmware entry Boot{entry} selected for the next boot"
        )),
        // The installed disk is complete. Without a firmware entry the media
        // boots again, finds the AOS layout, and refuses to reinstall.
        Err(error) => console::say(&format!(
            "could not select the installed disk in firmware ({error:#}); \
             choose it in the firmware boot menu"
        )),
    }
    console::say("installation complete; first boot reads host.nix from this media");

    Ok(json!({
        "resource": resource,
        "release": payload.release,
        "target": target.stable_path,
    }))
}

fn mount_read_only(mount: &Path, device: &Path, mountpoint: &Path) -> Result<()> {
    fs::create_dir_all(mountpoint)?;
    let mut command = Command::new(mount);
    command
        .args(["-o", "ro,nodev,nosuid,noexec"])
        .arg(device)
        .arg(mountpoint);
    let output = run_bounded_output(
        &mut command,
        HELPER_TIMEOUT,
        HELPER_MAX_STDOUT,
        HELPER_MAX_STDERR,
    )
    .context("mounting the payload partition")?;
    ensure!(
        output.status.success(),
        "the payload partition could not be mounted: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn relocate_backup_gpt(tools: &InstallerTools, disk: &Path) -> Result<()> {
    let mut command = Command::new(&tools.sgdisk);
    command.arg("-e").arg(disk);
    let output = run_bounded_output(
        &mut command,
        HELPER_TIMEOUT,
        HELPER_MAX_STDOUT,
        HELPER_MAX_STDERR,
    )
    .context("running sgdisk -e")?;
    ensure!(
        output.status.success(),
        "sgdisk could not relocate the backup GPT header: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let settled = Command::new(&tools.udevadm)
        .args(["settle", "--timeout=30"])
        .status()
        .context("running udevadm settle")?;
    ensure!(
        settled.success(),
        "udev did not settle after repartitioning"
    );
    Ok(())
}

pub(crate) fn read_bounded_sysfs_text(path: &Path, max_bytes: usize) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let bytes = aos_fs::read_bounded(&mut file, max_bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    String::from_utf8(bytes).with_context(|| format!("decoding {}", path.display()))
}

fn esp_partition_number(disk: &Path) -> Result<u32> {
    for partition in device::partitions(disk)? {
        let uevent = read_bounded_sysfs_text(&partition.join("uevent"), MAX_SYSFS_UEVENT_BYTES)?;
        if uevent.lines().any(|line| line == "PARTNAME=ESP") {
            return Ok(read_bounded_sysfs_text(
                &partition.join("partition"),
                MAX_SYSFS_ATTR_BYTES,
            )?
            .trim()
            .parse()?);
        }
    }
    bail!("the written image has no ESP partition")
}

fn drain_bounded_stderr(mut reader: impl io::Read, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    reader.by_ref().take(max_bytes).read_to_end(&mut captured)?;
    // Keep draining past the capture cap so the child never stalls on a full pipe.
    io::copy(&mut reader, &mut io::sink())?;
    Ok(captured)
}

fn target_is_untouched(stable_path: &str) -> bool {
    let Ok(device) = fs::canonicalize(stable_path) else {
        return false;
    };
    let Ok(disk) = device::whole_disk_sysfs(&device) else {
        return false;
    };
    disk_is_untouched(&disk)
}

fn disk_is_untouched(disk: &Path) -> bool {
    device::partitions(disk).is_ok_and(|partitions| {
        partitions.iter().all(|partition| {
            read_bounded_sysfs_text(&partition.join("uevent"), MAX_SYSFS_UEVENT_BYTES).is_ok_and(
                |uevent| {
                    !uevent.lines().any(|line| {
                        line.strip_prefix("PARTNAME=")
                            .is_some_and(target::is_aos_partition_label)
                    })
                },
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use anyhow::Result;
    use aos_boot_media::device::INSTALLED_PARTITION_LABELS;

    use super::{disk_is_untouched, drain_bounded_stderr};

    #[test]
    fn untouched_disk_check_rejects_installed_and_provenance_labels() -> Result<()> {
        for label in INSTALLED_PARTITION_LABELS
            .iter()
            .chain(aos_storage_layout::PROVENANCE_LABELS.iter())
        {
            let disk = tempfile::tempdir()?;
            let part = disk.path().join("nvme0n1p1");
            fs::create_dir(&part)?;
            fs::write(part.join("partition"), "1\n")?;
            fs::write(
                part.join("uevent"),
                format!("MAJOR=259\nPARTNAME={label}\n"),
            )?;

            assert!(
                !disk_is_untouched(disk.path()),
                "disk with partition label {label} must not be treated as untouched"
            );
        }

        let clean_disk = tempfile::tempdir()?;
        let part = clean_disk.path().join("nvme0n1p1");
        fs::create_dir(&part)?;
        fs::write(part.join("partition"), "1\n")?;
        fs::write(part.join("uevent"), "MAJOR=259\nPARTNAME=unrelated-data\n")?;
        assert!(disk_is_untouched(clean_disk.path()));
        Ok(())
    }

    #[test]
    fn bounded_stderr_drain_captures_prefix_and_consumes_remainder() -> Result<()> {
        let payload = vec![b'x'; 200];
        let captured = drain_bounded_stderr(payload.as_slice(), 64)?;
        assert_eq!(captured.len(), 64);
        Ok(())
    }
}
