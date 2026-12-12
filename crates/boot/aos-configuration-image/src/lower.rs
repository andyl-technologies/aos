//! Publishes deterministic native lower images and verifies retained receipts.

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context as _, Result, bail, ensure};
use aos_core::Sha256Digest;
use aos_fs::{RegularReadOptions, read_regular};
use rustix::fs::{CWD, Dir, Mode, OFlags, fchmod, mkdir, openat};
use serde::{Deserialize, Serialize};

use crate::model::{FileLifetime, Input, Lower};

/// Supplies immutable source-built tools used by lower assembly and inspection.
pub struct Tools {
    /// Names the AOS EROFS image writer.
    pub mkfs: PathBuf,
    /// Names the AOS EROFS checker.
    pub fsck: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    effect: String,
    revision: String,
    lower: Lower,
    input: Input,
}

/// Builds or reuses the exact native configuration image for one effect revision.
///
/// # Errors
/// Returns an error for invalid inputs, unsafe paths, inconsistent retained
/// state, file rendering failures, EROFS tool failures, or durability failures.
pub fn prepare(input: &Input, effect: &str, revision: &str, tools: &Tools) -> Result<Lower> {
    input.validate()?;
    validate_tool(&tools.mkfs)?;
    validate_tool(&tools.fsck)?;
    let input_sha256 = digest(&serde_json::to_value(input)?)?;
    let key = Sha256Digest::of_canonical(
        "aos.configuration-lower-key/v1",
        &(effect, revision, &input_sha256),
    )?
    .to_string();
    let directory = Path::new(&input.retained_root).join(key.trim_start_matches("sha256:"));
    if directory.exists() {
        let lower = read_receipt(&directory, effect)?.lower;
        ensure!(
            lower.input_sha256 == input_sha256,
            "lower input checksum differs"
        );
        validate(&lower, effect, tools)?;
        return Ok(lower);
    }
    fs::create_dir_all(&input.retained_root)?;
    let metadata = fs::symlink_metadata(&input.retained_root)?;
    ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == rustix::process::getuid().as_raw(),
        "lower repository is not owned by the handler"
    );
    fs::set_permissions(&input.retained_root, fs::Permissions::from_mode(0o700))?;

    let stage = create_unique_stage_dir(&directory)?;
    let tree = stage.join("etc-tree");
    fs::create_dir(&tree)?;
    let result = (|| {
        crate::render::render(input, &tree)?;
        normalize_tree_directory_modes(&tree)?;
        sync_tree(&tree)?;
        let image = stage.join("etc.erofs");
        let status = Command::new(&tools.mkfs)
            .env_clear()
            .args([
                "--all-root",
                "-T0",
                "-U",
                "44128103-9422-4cf5-97c5-3e29752228bc",
                "-L",
                "aos-config",
            ])
            .arg(&image)
            .arg(&tree)
            .stdout(diagnostic_stdout()?)
            .status()?;
        ensure!(status.success(), "AOS mkfs.erofs failed: {status}");
        sync_file(&image)?;
        run_fsck(&tools.fsck, &image)?;
        let lower = Lower {
            directory: directory
                .to_str()
                .context("lower directory is not UTF-8")?
                .into(),
            image: directory
                .join("etc.erofs")
                .to_str()
                .context("lower image is not UTF-8")?
                .into(),
            receipt_effect: effect.into(),
            input_sha256,
            image_sha256: hash_regular_file(&image)?,
            tree_sha256: hash_tree(&tree)?,
        };
        let receipt = Receipt {
            schema: "aos.configuration-lower.receipt".into(),
            effect: effect.into(),
            revision: revision.into(),
            lower: lower.clone(),
            input: input.clone(),
        };
        write_durable(&stage.join("receipt.json"), &serde_json::to_vec(&receipt)?)?;
        sync_directory(&stage)?;
        fs::rename(&stage, &directory)?;
        sync_directory(Path::new(&input.retained_root))?;
        Ok(lower)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result
}

/// Preserves persistent files and retired paths in the next generation.
///
/// Previous checked results bind the receipt carrying the earlier path set.
/// Persistent literal files retain their contents and exact owner until explicit
/// retirement. Whiteouts survive until that path is explicitly authored again.
///
/// # Errors
/// Returns an error when the previous lower or its retained receipt is invalid.
pub fn inherit_removals(input: &mut Input, previous: &Lower, tools: &Tools) -> Result<()> {
    validate(previous, &previous.receipt_effect, tools)?;
    let receipt = read_receipt(Path::new(&previous.directory), &previous.receipt_effect)?;
    inherit_previous_input(input, &receipt.input)
}

fn inherit_previous_input(input: &mut Input, previous: &Input) -> Result<()> {
    inherit_persistent_files(input, previous)?;
    let mut removed = input
        .removed_paths
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    removed.extend(previous.removed_paths.iter().cloned());
    let desired = input.desired_paths()?;
    removed.extend(
        previous
            .desired_paths()?
            .into_iter()
            .filter(|path| !desired.contains(path)),
    );
    removed.retain(|path| !desired.contains(path));
    input.removed_paths = removed.into_iter().collect();
    input.validate()
}

// Both inputs describe native declarations; the caller authenticates the prior
// receipt before inheriting anything. A new declaration of the same identity is
// an update, including a path or lifetime change, rather than an orphan.
fn inherit_persistent_files(input: &mut Input, previous: &Input) -> Result<()> {
    input.validate()?;
    previous.validate()?;
    let configured = input
        .file_effects
        .values()
        .map(|effect| effect.id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let retired = input
        .retired_effects
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    let desired = input.desired_paths()?;
    let mut inherited = input.clone();
    for (path, effect) in &previous.file_effects {
        if effect.lifetime != FileLifetime::Persistent
            || configured.contains(&effect.id)
            || retired.contains(&effect.id)
        {
            continue;
        }
        ensure!(
            !desired.contains(path) && !input.file_effects.contains_key(path),
            "retained persistent file has another claimant: {path}"
        );
        if let Some(entry @ crate::model::Entry::Text { .. }) = previous.files.get(path) {
            inherited.files.insert(path.clone(), entry.clone());
            inherited
                .ownership
                .files
                .insert(path.clone(), previous.ownership.files[path].clone());
        }
        // Live nonliteral files retain their identity for upper preservation;
        // only authenticated literal entries supply durable next-boot bytes.
        inherited.file_effects.insert(path.clone(), effect.clone());
    }
    inherited.validate()?;
    *input = inherited;
    Ok(())
}

/// Lists paths whose previous upper entries a checked lower replaces.
///
/// # Errors
/// Returns an error for mismatched retained input or receipt evidence.
pub fn managed_paths(lower: &Lower) -> Result<Vec<String>> {
    let receipt = read_receipt(Path::new(&lower.directory), &lower.receipt_effect)?;
    ensure!(
        receipt.lower == *lower,
        "managed path receipt differs from checked lower"
    );
    Ok(replaced_upper_paths(&receipt.input)?.into_iter().collect())
}

fn replaced_upper_paths(input: &Input) -> Result<std::collections::BTreeSet<String>> {
    let persistent = input
        .file_effects
        .iter()
        .filter(|(_, effect)| effect.lifetime == FileLifetime::Persistent)
        .map(|(path, _)| path)
        .collect::<std::collections::BTreeSet<_>>();
    Ok(input
        .desired_paths()?
        .into_iter()
        .chain(input.removed_paths.iter().cloned())
        .filter(|path| !persistent.contains(path))
        .collect())
}

/// Observes an existing exact lower without performing any construction.
///
/// # Errors
/// Returns an error for invalid desired inputs or inconsistent retained evidence.
pub fn observe(
    input: &Input,
    effect: &str,
    revision: &str,
    tools: &Tools,
) -> Result<Option<Lower>> {
    input.validate()?;
    let input_sha256 = digest(&serde_json::to_value(input)?)?;
    let key = Sha256Digest::of_canonical(
        "aos.configuration-lower-key/v1",
        &(effect, revision, &input_sha256),
    )?
    .to_string();
    let directory = Path::new(&input.retained_root).join(key.trim_start_matches("sha256:"));
    if !directory.exists() {
        return Ok(None);
    }
    let lower = read_receipt(&directory, effect)?.lower;
    ensure!(
        lower.input_sha256 == input_sha256,
        "retained lower input checksum differs"
    );
    validate(&lower, effect, tools)?;
    Ok(Some(lower))
}

/// Verifies a retained lower against its checked result and native effect identity.
///
/// # Errors
/// Returns an error for substituted paths, a mismatched receipt, checksum drift,
/// unsupported tree entries, or failure of the immutable AOS EROFS checker.
pub fn validate(lower: &Lower, effect: &str, tools: &Tools) -> Result<()> {
    validate_beneath(lower, effect, tools, Path::new("/"))
}

/// Checks a canonical lower result from another immutable root view.
///
/// # Errors
/// Returns an error for receipt, path, checksum, or EROFS inconsistencies.
pub fn validate_beneath(lower: &Lower, effect: &str, tools: &Tools, root: &Path) -> Result<()> {
    validate_tool(&tools.fsck)?;
    let directory = Path::new(&lower.directory);
    ensure!(
        directory.is_absolute() && directory.join("etc.erofs") == Path::new(&lower.image),
        "lower image is outside its retained directory"
    );
    let directory = root.join(
        directory
            .strip_prefix("/")
            .context("lower directory is not absolute")?,
    );
    let receipt = read_receipt(&directory, effect)?;
    ensure!(
        receipt.lower == *lower,
        "retained lower receipt differs from checked native result"
    );
    let tree = directory.join("etc-tree");
    ensure!(
        hash_tree(&tree)? == lower.tree_sha256,
        "retained lower tree checksum differs"
    );
    let image = root.join(
        Path::new(&lower.image)
            .strip_prefix("/")
            .context("lower image is not absolute")?,
    );
    ensure!(
        hash_regular_file(&image)? == lower.image_sha256,
        "retained lower image checksum differs"
    );
    run_fsck(&tools.fsck, &image)
}

fn read_receipt(directory: &Path, effect: &str) -> Result<Receipt> {
    let metadata = fs::symlink_metadata(directory)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "retained lower directory is not real"
    );
    let path = directory.join("receipt.json");
    let bytes =
        read_regular(&path, RegularReadOptions::nofollow(1024 * 1024)).with_context(|| {
            format!(
                "lower receipt {} is not a bounded regular file",
                path.display()
            )
        })?;
    let receipt: Receipt = serde_json::from_slice(&bytes)?;
    ensure!(
        digest(&serde_json::to_value(&receipt.input)?)? == receipt.lower.input_sha256,
        "receipt input checksum differs"
    );
    ensure!(
        receipt.schema == "aos.configuration-lower.receipt" && receipt.effect == effect,
        "lower receipt belongs to another effect"
    );
    Ok(receipt)
}

fn run_fsck(program: &Path, image: &Path) -> Result<()> {
    let status = Command::new(program)
        .env_clear()
        .arg(image)
        .stdout(diagnostic_stdout()?)
        .status()?;
    ensure!(status.success(), "AOS fsck.erofs rejected lower: {status}");
    Ok(())
}

// A native handler's stdout contains exactly one JSON response. Tool progress
// belongs on stderr even when upstream writes it to its ordinary stdout.
fn diagnostic_stdout() -> Result<Stdio> {
    Ok(Stdio::from(rustix::io::dup(std::io::stderr())?))
}

fn validate_tool(path: &Path) -> Result<()> {
    let text = path.to_str().context("tool path is not UTF-8")?;
    ensure!(
        text.starts_with("/nix/store/")
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
        "configuration tool is outside immutable store"
    );
    Ok(())
}

fn digest(value: &serde_json::Value) -> Result<String> {
    Ok(Sha256Digest::of_bytes(aos_core::json::canonical_json(value)?).to_string())
}

fn hash_regular_file(path: &Path) -> Result<String> {
    let file = aos_fs::open_regular_nofollow(path, false)
        .with_context(|| format!("opening regular file {}", path.display()))?;
    let (digest, _) =
        aos_core::io::hash_reader(file).with_context(|| format!("hashing {}", path.display()))?;
    Ok(digest.to_string())
}

fn hash_tree(root: &Path) -> Result<String> {
    let metadata = std::fs::symlink_metadata(root)
        .with_context(|| format!("inspecting configuration tree {}", root.display()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("configuration lower tree is not a real directory");
    }
    let mut records = Vec::new();
    collect_tree_records(root, root, &mut records)?;
    digest(&serde_json::Value::Array(records))
}

fn collect_tree_records(
    root: &Path,
    directory: &Path,
    records: &mut Vec<serde_json::Value>,
) -> Result<()> {
    let mut entries = std::fs::read_dir(directory)
        .with_context(|| format!("reading configuration tree {}", directory.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .context("configuration tree entry escaped its root")?;
        let relative = String::from_utf8(relative.as_os_str().as_bytes().to_vec())
            .context("configuration tree contains a non-UTF-8 path")?;
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting configuration tree entry {relative:?}"))?;
        let mode = metadata.permissions().mode() & 0o7777;
        if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .with_context(|| format!("reading configuration symlink {relative:?}"))?;
            let target = String::from_utf8(target.as_os_str().as_bytes().to_vec())
                .context("configuration tree contains a non-UTF-8 symlink target")?;
            records.push(serde_json::json!([relative, "symlink", target]));
        } else if metadata.is_dir() {
            records.push(serde_json::json!([
                relative,
                "directory",
                format!("{mode:04o}")
            ]));
            collect_tree_records(root, &path, records)?;
        } else if metadata.is_file() {
            records.push(serde_json::json!([
                relative,
                "file",
                format!("{mode:04o}"),
                hash_regular_file(&path)?
            ]));
        } else if metadata.file_type().is_char_device() && metadata.rdev() == 0 {
            records.push(serde_json::json!([relative, "whiteout"]));
        } else {
            bail!("configuration tree contains unsupported entry {relative:?}");
        }
    }
    Ok(())
}

fn sync_tree(root: &Path) -> Result<()> {
    aos_fs::tree::sync_directory_tree_options(
        root,
        aos_fs::tree::SyncTreeOptions::new(true)
            .symlinks(aos_fs::tree::SymlinkPolicy::Skip)
            .allow_overlay_whiteouts(true),
    )
    .with_context(|| format!("syncing configuration tree {}", root.display()))
}

fn create_unique_stage_dir(directory: &Path) -> Result<PathBuf> {
    const MAX_ATTEMPTS: usize = 1024;
    static NEXT_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

    let pid = std::process::id();
    for _ in 0..MAX_ATTEMPTS {
        let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = directory.with_extension(format!("stage-{pid}-{seq}"));
        match mkdir(&candidate, Mode::RWXU) {
            Ok(()) => return Ok(candidate),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("creating lower staging directory {}", candidate.display())
                });
            }
        }
    }
    bail!("exhausted unique lower staging directory names")
}

fn normalize_tree_directory_modes(root: &Path) -> Result<()> {
    let dir_fd = openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            anyhow::anyhow!("configuration lower tree is not a real directory")
        }
        other => anyhow::Error::from(other).context(format!(
            "opening configuration lower tree {}",
            root.display()
        )),
    })?;
    normalize_dir_fd_modes(&dir_fd)
}

fn normalize_dir_fd_modes(dir_fd: &OwnedFd) -> Result<()> {
    fchmod(dir_fd, Mode::from_raw_mode(0o755))
        .context("normalizing configuration lower directory mode")?;
    let stream_fd = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("reopening configuration lower directory stream")?;
    let mut names = Vec::new();
    for entry in Dir::new(stream_fd).context("reading configuration lower directory")? {
        let entry = entry.context("iterating configuration lower directory")?;
        let raw = entry.file_name().to_bytes();
        if matches!(raw, b"." | b"..") {
            continue;
        }
        names.push(OsStr::from_bytes(raw).to_os_string());
    }
    for name in names {
        match openat(
            dir_fd,
            &name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(child_fd) => normalize_dir_fd_modes(&child_fd)?,
            Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn sync_file(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .with_context(|| format!("opening {} for sync", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing {}", path.display()))
}

fn sync_directory(path: &Path) -> Result<()> {
    aos_fs::sync_directory(path).with_context(|| format!("syncing directory {}", path.display()))
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Entry, FileEffect};

    fn empty() -> Input {
        serde_json::from_value(serde_json::json!({
            "files": {}, "jobScripts": {}, "removedPaths": [], "baselinePaths": [],
            "ownership": {"etcTrees": {}, "files": {}, "jobScripts": {}},
            "storePaths": [], "retainedRoot": "/var/lib/aos/configuration-lowers"
        }))
        .unwrap()
    }

    fn declared(id: &str, lifetime: FileLifetime, path: &str) -> Input {
        let mut input = empty();
        input.files.insert(
            path.into(),
            Entry::Text {
                text: "retained worker policy\n".into(),
                mode: "0440".into(),
            },
        );
        input
            .ownership
            .files
            .insert(path.into(), "nix-daemon".into());
        input.file_effects.insert(
            path.into(),
            FileEffect {
                id: id.into(),
                lifetime,
            },
        );
        input
    }

    #[test]
    fn persistent_orphan_retains_bytes_mode_owner_and_identity_across_generations() {
        let path = "systemd/system/aos-pkg-nix-daemon-builds.slice";
        let previous = declared(&"a".repeat(64), FileLifetime::Persistent, path);
        let mut current = empty();
        // Baseline absence is classified before the authenticated prior input
        // establishes the disappeared file's persistent ownership.
        current.baseline_paths.push(path.into());
        current.removed_paths.push(path.into());

        inherit_previous_input(&mut current, &previous).unwrap();

        assert_eq!(
            serde_json::to_value(&current.files).unwrap(),
            serde_json::to_value(&previous.files).unwrap()
        );
        assert_eq!(current.ownership.files, previous.ownership.files);
        assert_eq!(current.file_effects, previous.file_effects);
        assert!(!current.removed_paths.contains(&path.into()));
        assert!(!replaced_upper_paths(&current).unwrap().contains(path));
        let reopened: Input =
            serde_json::from_slice(&serde_json::to_vec(&current).unwrap()).unwrap();
        let mut following = empty();

        inherit_previous_input(&mut following, &reopened).unwrap();

        assert_eq!(
            serde_json::to_value(&following.files).unwrap(),
            serde_json::to_value(&previous.files).unwrap()
        );
        assert_eq!(following.ownership.files, previous.ownership.files);
        assert_eq!(following.file_effects, previous.file_effects);
        assert!(following.removed_paths.is_empty());
    }

    #[test]
    fn same_effect_moves_and_lifetime_changes_replace_instead_of_orphaning() {
        let id = "a".repeat(64);
        let previous = declared(&id, FileLifetime::Persistent, "app/old");
        let mut moved = declared(&id, FileLifetime::Persistent, "app/new");
        inherit_previous_input(&mut moved, &previous).unwrap();
        assert!(!moved.files.contains_key("app/old"));
        assert_eq!(moved.removed_paths, ["app/old"]);
        assert!(moved.files.contains_key("app/new"));

        let mut changed = declared(&id, FileLifetime::Instance, "app/old");
        inherit_previous_input(&mut changed, &previous).unwrap();
        assert_eq!(
            changed.file_effects["app/old"].lifetime,
            FileLifetime::Instance
        );
        let mut absent = empty();
        inherit_previous_input(&mut absent, &changed).unwrap();
        assert!(absent.files.is_empty());
        assert_eq!(absent.removed_paths, ["app/old"]);
    }

    #[test]
    fn same_effect_becoming_nonliteral_does_not_retain_the_old_lower_seed() {
        let id = "a".repeat(64);
        let previous = declared(&id, FileLifetime::Persistent, "app/old");
        for path in ["app/old", "app/new"] {
            let mut current = empty();
            current.file_effects.insert(
                path.into(),
                FileEffect {
                    id: id.clone(),
                    lifetime: FileLifetime::Persistent,
                },
            );

            inherit_previous_input(&mut current, &previous).unwrap();

            assert!(current.files.is_empty());
            assert_eq!(current.file_effects.len(), 1);
            assert_eq!(current.removed_paths, ["app/old"]);
        }
    }

    #[test]
    fn nonliteral_persistent_orphan_keeps_upper_custody_without_inventing_boot_bytes() {
        let path = "app/live";
        let mut previous = empty();
        previous.file_effects.insert(
            path.into(),
            FileEffect {
                id: "a".repeat(64),
                lifetime: FileLifetime::Persistent,
            },
        );
        let mut current = empty();
        current.removed_paths.push(path.into());

        inherit_previous_input(&mut current, &previous).unwrap();

        assert!(current.files.is_empty());
        assert!(current.ownership.files.is_empty());
        assert_eq!(current.file_effects, previous.file_effects);
        assert!(!replaced_upper_paths(&current).unwrap().contains(path));
        let mut following = empty();
        inherit_previous_input(&mut following, &current).unwrap();
        assert_eq!(following.file_effects, previous.file_effects);
        assert!(following.files.is_empty());
    }

    #[test]
    fn persistent_orphan_refuses_other_literal_and_live_claimants_without_changes() {
        let previous = declared(&"a".repeat(64), FileLifetime::Persistent, "app/config");
        for literal in [true, false] {
            let mut current = declared(&"b".repeat(64), FileLifetime::Instance, "app/config");
            if !literal {
                current.files.clear();
                current.ownership.files.clear();
            }
            let before = serde_json::to_vec(&current).unwrap();

            assert!(inherit_previous_input(&mut current, &previous).is_err());

            assert_eq!(serde_json::to_vec(&current).unwrap(), before);
        }
    }

    #[test]
    fn explicit_retirement_whiteouts_persistent_orphans_and_allows_a_new_owner() {
        let id = "a".repeat(64);
        let previous = declared(&id, FileLifetime::Persistent, "app/config");
        let mut retired = empty();
        retired.retired_effects.push(id.clone());
        inherit_previous_input(&mut retired, &previous).unwrap();
        assert!(retired.files.is_empty());
        assert!(retired.file_effects.is_empty());
        assert_eq!(retired.removed_paths, ["app/config"]);
        assert!(
            replaced_upper_paths(&retired)
                .unwrap()
                .contains("app/config")
        );

        let mut following = empty();
        inherit_previous_input(&mut following, &retired).unwrap();
        assert_eq!(following.removed_paths, retired.removed_paths);
        let mut replacement = declared(&"b".repeat(64), FileLifetime::Instance, "app/config");
        replacement.retired_effects.push(id);
        replacement
            .ownership
            .files
            .insert("app/config".into(), "another-package".into());
        inherit_previous_input(&mut replacement, &previous).unwrap();
        assert_eq!(replacement.ownership.files["app/config"], "another-package");
        assert_eq!(replacement.file_effects["app/config"].id, "b".repeat(64));
        assert!(replacement.removed_paths.is_empty());
    }

    #[test]
    fn unique_stage_dir_is_private_and_avoids_collisions() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("0123456789abcdef");

        let first = create_unique_stage_dir(&target).unwrap();
        let second = create_unique_stage_dir(&target).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            fs::symlink_metadata(&first).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&second).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn normalize_tree_directory_modes_updates_real_dirs_without_following_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::set_permissions(outside.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let tree = root.path().join("etc-tree");
        let nested = tree.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::set_permissions(&tree, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(outside.path(), tree.join("escape")).unwrap();
        fs::write(tree.join("regular"), b"data").unwrap();

        normalize_tree_directory_modes(&tree).unwrap();

        assert_eq!(
            fs::symlink_metadata(&tree).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(outside.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}
