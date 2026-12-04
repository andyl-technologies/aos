//! Atomically publishes a new OS configuration overlay after lower verification.

use std::fs;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};

use crate::lower::{Tools, validate};
use crate::model::Lower;

fn paths(lower: &Lower) -> (PathBuf, PathBuf, PathBuf) {
    let key = lower.image_sha256.trim_start_matches("sha256:");
    (
        PathBuf::from(format!("/run/etc/native-config-{key}/etc")),
        PathBuf::from(format!("/run/etc/native-upper-{key}")),
        PathBuf::from(format!("/run/etc/native-activation-{key}")),
    )
}

/// Determines whether the exact requested overlay is currently mounted at `/etc`.
///
/// # Errors
/// Returns an error when mount topology cannot be inspected.
pub fn current(lower: &Lower) -> Result<bool> {
    let (configuration, _, _) = paths(lower);
    mounted_at(
        Path::new("/etc"),
        "overlay",
        &configuration.to_string_lossy(),
    )
}

fn mount_id(path: &Path) -> Result<u64> {
    let stat = rustix::fs::statx(
        rustix::fs::CWD,
        path,
        rustix::fs::AtFlags::NO_AUTOMOUNT,
        rustix::fs::StatxFlags::MNT_ID,
    )?;
    ensure!(
        stat.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0,
        "kernel did not report mount identity"
    );
    Ok(stat.stx_mnt_id)
}

fn mounted_at(path: &Path, filesystem: &str, marker: &str) -> Result<bool> {
    let id = mount_id(path)?;
    let topology = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(topology.lines().any(|line| {
        let Some((fields, mounted)) = line.split_once(" - ") else {
            return false;
        };
        fields
            .split_whitespace()
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            == Some(id)
            && fields.split_whitespace().nth(4) == path.to_str()
            && mounted.split_whitespace().next() == Some(filesystem)
            && mounted.contains(marker)
    }))
}

fn erofs_mounted_at(path: &Path, image: &Path) -> Result<bool> {
    let id = mount_id(path)?;
    let topology = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(erofs_mount_matches_in(
        &topology,
        id,
        path,
        image,
        Path::new("/sys/block"),
    ))
}

/// Checks whether `mountinfo` reports `mountpoint` (with `mnt_id`) as an EROFS
/// mount backed by `image`, resolving `/dev/loopN` via `<sys_block_root>/loopN/loop/backing_file`.
fn erofs_mount_matches_in(
    mountinfo: &str,
    mnt_id: u64,
    mountpoint: &Path,
    image: &Path,
    sys_block_root: &Path,
) -> bool {
    mountinfo.lines().any(|line| {
        let Some((fields, mounted)) = line.split_once(" - ") else {
            return false;
        };
        if fields
            .split_whitespace()
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            != Some(mnt_id)
            || fields.split_whitespace().nth(4) != mountpoint.to_str()
        {
            return false;
        }
        let mut mounted_fields = mounted.split_whitespace();
        if mounted_fields.next() != Some("erofs") {
            return false;
        }
        let Some(source) = mounted_fields.next() else {
            return false;
        };
        let source_path = Path::new(source);
        if same_backing_file(source_path, image) {
            return true;
        }
        if let Some(loop_name) = loop_device_name(source_path) {
            let backing_attr = sys_block_root
                .join(loop_name)
                .join("loop")
                .join("backing_file");
            if let Ok(backing) = fs::read_to_string(backing_attr) {
                let backing = backing.trim_end_matches(['\n', '\r']);
                if !backing.is_empty() && same_backing_file(Path::new(backing), image) {
                    return true;
                }
            }
        }
        false
    })
}

fn loop_device_name(source: &Path) -> Option<&str> {
    let relative = source.strip_prefix("/dev").ok()?;
    let mut components = relative.components();
    let std::path::Component::Normal(name) = components.next()? else {
        return None;
    };
    if components.next().is_some() {
        return None;
    }
    let name = name.to_str()?;
    let suffix = name.strip_prefix("loop")?;
    (!suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())).then_some(name)
}

fn same_backing_file(candidate: &Path, target: &Path) -> bool {
    if let (Ok(left), Ok(right)) = (fs::metadata(candidate), fs::metadata(target)) {
        return (left.dev(), left.ino()) == (right.dev(), right.ino());
    }
    if let (Ok(left), Ok(right)) = (fs::canonicalize(candidate), fs::canonicalize(target)) {
        return left == right;
    }
    false
}

// PID 1 makes mounts shared again at switch-root. Only the dedicated staging
// tmpfs may change propagation; a foreign directory must never affect /run.
fn prepare_staging_mount(mount: &Path) -> Result<()> {
    let staging = Path::new("/run/etc");
    ensure!(
        fs::symlink_metadata(staging)
            .context("inspecting /run/etc staging root")?
            .is_dir(),
        "OS configuration staging root is not a real directory"
    );
    ensure!(
        mounted_at(staging, "tmpfs", "").context("checking /run/etc staging mount identity")?,
        "OS configuration staging root is not an exact mounted tmpfs"
    );

    let status = Command::new(mount)
        .env_clear()
        .args(["--make-private", "/run/etc"])
        .status()
        .context("isolating /run/etc staging mount")?;
    ensure!(
        status.success(),
        "isolating OS configuration staging mount failed: {status}"
    );
    Ok(())
}

/// Stages and switches the exact native overlay while retaining prior mounts.
///
/// The lower is immutable. A fresh upper/work pair is staged before the mount
/// moves over `/etc`, so uncertain dispatch can be observed through mountinfo.
/// Prior overlays remain covered for recovery and explicit retained rollback.
///
/// # Errors
/// Returns an error for inconsistent lower evidence, missing bootstrap layers,
/// failed mount commands, or inability to establish the requested topology.
pub fn apply(lower: &Lower, mount: &Path, tools: &Tools) -> Result<()> {
    validate(lower, &lower.receipt_effect, tools)?;
    if current(lower)? {
        publish_upper_link(&paths(lower).1)?;
        return Ok(());
    }
    ensure!(
        Path::new("/run/etc/system/metadata").is_dir()
            && Path::new("/run/etc/system/content").is_dir(),
        "image configuration layers are not mounted"
    );
    prepare_staging_mount(mount)?;
    let (configuration, upper, activation) = paths(lower);
    for path in [
        &configuration,
        &upper.join("dir"),
        &upper.join("work"),
        &activation,
    ] {
        fs::create_dir_all(path)?;
        ensure!(
            fs::symlink_metadata(path)?.is_dir(),
            "configuration staging path is not a real directory"
        );
    }
    if !erofs_mounted_at(&configuration, Path::new(&lower.image))? {
        let status = Command::new(mount)
            .env_clear()
            .args(["-t", "erofs", "-o", "ro,nodev,nosuid"])
            .arg(&lower.image)
            .arg(&configuration)
            .status()?;
        ensure!(status.success(), "mounting staged lower failed: {status}");
    }
    let options = format!(
        "nodev,nosuid,metacopy=on,redirect_dir=on,lowerdir+=/var/etc,lowerdir+={},lowerdir+=/run/etc/system/metadata,datadir+=/run/etc/system/content,upperdir={},workdir={}",
        configuration.display(),
        upper.join("dir").display(),
        upper.join("work").display()
    );
    if !mounted_at(&activation, "overlay", &configuration.to_string_lossy())? {
        preserve_user_upper(lower, &upper.join("dir"))?;
        let status = Command::new(mount)
            .env_clear()
            .args(["-t", "overlay", "overlay", "-o", &options])
            .arg(&activation)
            .status()?;
        ensure!(
            status.success(),
            "staging native /etc overlay failed: {status}"
        );
    }
    let status = Command::new(mount)
        .env_clear()
        .arg("--move")
        .arg(&activation)
        .arg("/etc")
        .status()?;
    ensure!(
        status.success(),
        "switching native /etc overlay failed: {status}"
    );
    publish_upper_link(&upper)?;
    ensure!(
        current(lower)?,
        "native /etc overlay was not observed after publication"
    );
    Ok(())
}

/// Retires the active overlay and reveals the retained prior configuration.
///
/// # Errors
/// Returns an error when unmount fails or the desired overlay remains active.
pub fn remove(lower: &Lower, umount: &Path) -> Result<()> {
    if !current(lower)? {
        return Ok(());
    }
    let status = Command::new(umount).env_clear().arg("/etc").status()?;
    ensure!(
        status.success(),
        "retiring native /etc overlay failed: {status}"
    );
    ensure!(
        !current(lower)?,
        "retired native /etc overlay is still current"
    );
    publish_upper_link(&visible_upper_root()?)?;
    Ok(())
}

fn visible_upper_root() -> Result<PathBuf> {
    let stat = rustix::fs::statx(
        rustix::fs::CWD,
        "/etc",
        rustix::fs::AtFlags::NO_AUTOMOUNT,
        rustix::fs::StatxFlags::MNT_ID,
    )?;
    let topology = fs::read_to_string("/proc/self/mountinfo")?;
    for line in topology.lines() {
        let Some((fields, mounted)) = line.split_once(" - ") else {
            continue;
        };
        if fields
            .split_whitespace()
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            != Some(stat.stx_mnt_id)
        {
            continue;
        }
        ensure!(
            mounted.split_whitespace().next() == Some("overlay"),
            "restored OS configuration is not an overlay"
        );
        let upper = mounted
            .split_whitespace()
            .nth(2)
            .and_then(|options| {
                options
                    .split(',')
                    .find_map(|option| option.strip_prefix("upperdir="))
            })
            .ok_or_else(|| anyhow::anyhow!("restored overlay has no upper directory"))?;
        let root = Path::new(upper)
            .parent()
            .ok_or_else(|| anyhow::anyhow!("restored upper has no root"))?;
        ensure!(
            root.starts_with("/run/etc"),
            "restored upper is outside the OS runtime namespace"
        );
        return Ok(root.to_owned());
    }
    anyhow::bail!("restored OS configuration mount is unavailable")
}

fn publish_upper_link(upper: &Path) -> Result<()> {
    let temporary = Path::new("/run/etc/upper.next");
    match fs::remove_file(temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    std::os::unix::fs::symlink(upper, temporary)?;
    fs::rename(temporary, "/run/etc/upper")?;
    Ok(())
}

fn preserve_user_upper(lower: &Lower, destination: &Path) -> Result<()> {
    let source = Path::new("/run/etc/upper/dir");
    ensure!(
        source.is_dir(),
        "previous OS configuration upper is unavailable"
    );
    // Persistent native entries keep their live upper; the immutable lower
    // separately retains their bytes for the next boot's empty tmpfs upper.
    let replaced = crate::lower::managed_paths(lower)?;
    copy_user_entries(
        source,
        Path::new(""),
        destination,
        &replaced,
        Path::new("/etc"),
    )
}

fn copy_user_entries(
    source: &Path,
    relative: &Path,
    destination: &Path,
    managed: &[String],
    visible: &Path,
) -> Result<()> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let relative = relative.join(entry.file_name());
        let name = relative
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("configuration upper name is not UTF-8"))?;
        if managed
            .iter()
            .any(|path| name == path || name.starts_with(&format!("{path}/")))
        {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        let target = destination.join(&relative);
        if metadata.is_dir() {
            fs::create_dir_all(&target)?;
            copy_user_entries(&entry.path(), &relative, destination, managed, visible)?;
            fs::set_permissions(
                &target,
                fs::Permissions::from_mode(metadata.mode() & 0o7777),
            )?;
            std::os::unix::fs::chown(&target, Some(metadata.uid()), Some(metadata.gid()))?;
        } else {
            if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target)?;
            }
            if metadata.file_type().is_char_device() && metadata.rdev() == 0 {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    &target,
                    rustix::fs::FileType::CharacterDevice,
                    rustix::fs::Mode::empty(),
                    0,
                )?;
            } else if metadata.file_type().is_symlink() {
                std::os::unix::fs::symlink(fs::read_link(entry.path())?, &target)?;
            } else {
                ensure!(metadata.is_file(), "unsupported configuration upper entry");
                // Reading the visible file resolves overlay metacopy data from
                // its old lower rather than copying an empty metadata inode.
                fs::copy(visible.join(&relative), &target)?;
                fs::set_permissions(
                    &target,
                    fs::Permissions::from_mode(metadata.mode() & 0o7777),
                )?;
                std::os::unix::fs::chown(&target, Some(metadata.uid()), Some(metadata.gid()))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_upper_keeps_live_and_foreign_bytes_and_mode_while_retired_paths_drop() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("upper");
        let visible = directory.path().join("visible");
        let destination = directory.path().join("next");
        for root in [&source, &visible, &destination] {
            fs::create_dir(root).unwrap();
        }
        for name in ["persistent", "foreign-changed", "instance", "retired"] {
            // Metacopy uppers retain metadata while the visible overlay supplies
            // data. Foreign bytes must remain available to custody checks.
            fs::write(source.join(name), "").unwrap();
            fs::set_permissions(source.join(name), fs::Permissions::from_mode(0o440)).unwrap();
            fs::write(visible.join(name), format!("live {name}\n")).unwrap();
        }
        let replaced = vec!["instance".into(), "retired".into()];

        copy_user_entries(&source, Path::new(""), &destination, &replaced, &visible).unwrap();

        for name in ["persistent", "foreign-changed"] {
            assert_eq!(
                fs::read(destination.join(name)).unwrap(),
                fs::read(visible.join(name)).unwrap()
            );
            let before = fs::metadata(source.join(name)).unwrap();
            let after = fs::metadata(destination.join(name)).unwrap();
            assert_eq!(after.mode() & 0o7777, before.mode() & 0o7777);
            assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        }
        assert!(!destination.join("instance").exists());
        assert!(!destination.join("retired").exists());
    }

    #[test]
    fn loop_backed_erofs_mount_is_recognized_by_sysfs_backing_file() {
        let directory = tempfile::tempdir().unwrap();
        let sys_block = directory.path().join("sys/block");
        let loop_dir = sys_block.join("loop7/loop");
        fs::create_dir_all(&loop_dir).unwrap();

        let image = directory.path().join("config.erofs");
        let other_image = directory.path().join("other.erofs");
        let image_alias = directory.path().join("config-link.erofs");
        fs::write(&image, b"erofs").unwrap();
        fs::write(&other_image, b"other").unwrap();
        std::os::unix::fs::symlink(&image, &image_alias).unwrap();

        fs::write(
            loop_dir.join("backing_file"),
            format!("{}\n", image.display()),
        )
        .unwrap();

        let mountpoint = Path::new("/run/etc/native-config-abc/etc");
        let mountinfo = format!(
            "42 17 7:7 / {} ro,nosuid,nodev - erofs /dev/loop7 ro\n",
            mountpoint.display()
        );

        assert!(erofs_mount_matches_in(
            &mountinfo, 42, mountpoint, &image, &sys_block
        ));
        assert!(erofs_mount_matches_in(
            &mountinfo,
            42,
            mountpoint,
            &image_alias,
            &sys_block
        ));
        assert!(!erofs_mount_matches_in(
            &mountinfo,
            42,
            mountpoint,
            &other_image,
            &sys_block
        ));
        assert!(!erofs_mount_matches_in(
            &mountinfo, 99, mountpoint, &image, &sys_block
        ));
        assert!(!erofs_mount_matches_in(
            &mountinfo,
            42,
            Path::new("/run/etc/other"),
            &image,
            &sys_block
        ));
    }
}
