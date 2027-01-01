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

mod firmware;
mod lifecycle;
mod pid;
mod qemu;
mod run;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use serde::{Deserialize, Serialize};

use crate::cli::VmCommand;
use crate::error::CliError;

pub(super) const GIB: u64 = 1024 * 1024 * 1024;
pub(super) const COPY_BUFFER_SIZE: usize = 1024 * 1024;
pub(super) const MAX_VM_STATE_MANIFEST_BYTES: u64 = 1024 * 1024;
pub(super) const PID_FILE_NAME: &str = "qemu.pid";
pub(super) const MANIFEST_FILE_NAME: &str = "vm-state.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum VmArchitecture {
    X86_64,
    Aarch64,
}

impl VmArchitecture {
    pub(super) fn current() -> Result<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            architecture => bail!("aos vm does not support the {architecture} host architecture"),
        }
    }

    pub(super) fn qemu_executable(self) -> &'static str {
        match self {
            Self::X86_64 => "qemu-system-x86_64",
            Self::Aarch64 => "qemu-system-aarch64",
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct VmStateManifest {
    pub(super) schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) architecture: Option<String>,
    pub(super) base_image: PathBuf,
    pub(super) base_sha256: String,
    pub(super) disk_size_bytes: u64,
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
        VmCommand::Run(args) => run::run_image(args, printer),
        VmCommand::List(args) => lifecycle::list_vms(args, printer),
        VmCommand::Stop(args) => lifecycle::stop_vm(args, printer),
        VmCommand::Rm(args) => lifecycle::remove_vm(args, printer),
    }
}

pub(super) fn validate_vm_name(candidate: &str) -> Result<()> {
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

pub(super) fn resolve_vms_root(explicit_root: Option<&Path>) -> Result<PathBuf> {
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

pub(super) fn resolve_named_state_dir(explicit: Option<&Path>, name: &str) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return absolute_path(path);
    }
    Ok(resolve_vms_root(None)?.join(name))
}

#[cfg(unix)]
pub(super) fn set_private_directory_permissions(path: &Path) -> Result<()> {
    aos_fs::open_private_dir(
        path,
        aos_fs::CustodyPolicy::system_or_user_private().enforce_leaf_mode(true),
    )
    .with_context(|| format!("securing VM state directory {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn set_private_directory_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

pub(super) fn set_private_file_permissions(path: &Path) -> Result<()> {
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

pub(super) fn write_manifest(path: &Path, manifest: &VmStateManifest) -> Result<()> {
    let encoded = serde_json::to_vec_pretty(manifest).context("encoding VM state metadata")?;
    aos_fs::write_atomic(
        path,
        &encoded,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .with_context(|| format!("installing VM state metadata {}", path.display()))
}

pub(super) fn validate_existing_state(
    manifest_path: &Path,
    image: &Path,
    image_sha256: &str,
    disk_size_bytes: u64,
    architecture: VmArchitecture,
) -> Result<()> {
    let encoded = crate::commands::input::read_bounded_file(
        manifest_path,
        MAX_VM_STATE_MANIFEST_BYTES,
        "VM state metadata",
    )
    .with_context(|| {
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

pub(super) fn canonical_regular_file(path: &Path, label: &str) -> Result<PathBuf> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolving {label} {}", path.display()))?;
    if !canonical.is_file() {
        bail!("{label} {} is not a regular file", canonical.display());
    }
    Ok(canonical)
}

pub(super) fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolving current directory")?
            .join(path))
    }
}

pub(super) fn display_status(status: ExitStatus) -> String {
    status
        .code()
        .map(|code| format!("exit code {code}"))
        .unwrap_or_else(|| "a signal".to_string())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use crate::cli::{VmAcceleration, VmListArgs, VmRmArgs, VmRunArgs, VmStopArgs};

    use super::firmware::prepare_firmware_vars;
    use super::lifecycle::{inspect_vm_dir, list_vms, remove_vm, stop_vm};
    use super::pid::{
        parse_proc_stat_start_time, read_live_pid, read_process_start_time, write_pid_file,
    };
    use super::qemu::{QemuLaunchSpec, qemu_command};
    use super::run::{extend_raw_disk, resolve_name};
    use super::*;

    #[test]
    fn vm_name_rejects_path_syntax() {
        let image = Path::new("/tmp/aos.qcow2");
        let mut args = test_args(image);
        args.name = Some("../escape".into());
        assert!(resolve_name(&args, image).is_err());
        args.name = Some("aos.2026.9".into());
        assert!(resolve_name(&args, image).is_err());
        args.name = Some("aos-test_1".into());
        assert_eq!(resolve_name(&args, image).unwrap(), "aos-test_1");
    }

    #[test]
    fn omitted_vm_name_sanitizes_semver_and_punctuation_in_image_filename() {
        let semver = Path::new("/images/aos-server-2026.9.0-x86_64.qcow2");
        assert_eq!(
            resolve_name(&test_args(semver), semver).unwrap(),
            "aos-server-2026-9-0-x86_64"
        );

        let messy = Path::new("/images/..aos++server  v1.2..img");
        assert_eq!(
            resolve_name(&test_args(messy), messy).unwrap(),
            "aos-server-v1-2"
        );

        let all_invalid = Path::new("/images/....qcow2");
        assert_eq!(
            resolve_name(&test_args(all_invalid), all_invalid).unwrap(),
            "aos-vm"
        );

        let long_name = format!("/images/{}.qcow2", "a".repeat(80));
        let long_path = Path::new(&long_name);
        let resolved = resolve_name(&test_args(long_path), long_path).unwrap();
        assert_eq!(resolved.len(), 64);
        assert!(validate_vm_name(&resolved).is_ok());
    }

    #[test]
    fn extend_raw_disk_refuses_to_truncate_larger_image_and_extends_smaller_image() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("disk.img");
        let original = vec![0x5a_u8; 4096];
        fs::write(&disk, &original).unwrap();

        let err = extend_raw_disk(&disk, 2048).expect_err("must not truncate larger disk");
        assert!(
            err.to_string()
                .contains("exceeds requested --disk-size-gib")
        );
        assert_eq!(fs::metadata(&disk).unwrap().len(), 4096);
        assert_eq!(fs::read(&disk).unwrap(), original);

        extend_raw_disk(&disk, 4096).expect("equal size succeeds as a no-op");
        assert_eq!(fs::metadata(&disk).unwrap().len(), 4096);

        extend_raw_disk(&disk, 8192).expect("larger target extends disk");
        assert_eq!(fs::metadata(&disk).unwrap().len(), 8192);
    }

    #[test]
    fn qemu_command_uses_uefi_disk_boot_without_kernel_arguments() {
        let args = test_args(Path::new("base.qcow2"));
        let command = qemu_command(&QemuLaunchSpec {
            args: &args,
            qemu: Path::new("qemu-system-x86_64"),
            disk: Path::new("disk.img"),
            firmware_code: Path::new("OVMF_CODE.fd"),
            firmware_vars: Path::new("OVMF_VARS.fd"),
            host_config: Some(Path::new("host.nix")),
            host_config_signature: Some(Path::new("host.nix.sig")),
            architecture: VmArchitecture::X86_64,
            acceleration: "kvm",
        });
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
        let command = qemu_command(&QemuLaunchSpec {
            args: &args,
            qemu: Path::new("qemu-system-aarch64"),
            disk: Path::new("disk.img"),
            firmware_code: Path::new("AAVMF_CODE.fd"),
            firmware_vars: Path::new("AAVMF_VARS.json"),
            host_config: Some(Path::new("host.nix")),
            host_config_signature: None,
            architecture: VmArchitecture::Aarch64,
            acceleration: "tcg",
        });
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
        let stat =
            "1234 (qemu (with parens)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21";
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
