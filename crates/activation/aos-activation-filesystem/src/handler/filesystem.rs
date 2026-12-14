//! No-follow filesystem primitives and bounded durable records.

use super::*;

pub(super) fn write_private_record<T: Serialize>(
    _directory: &Path,
    destination: &Path,
    value: &T,
) -> Result<()> {
    let bytes = aos_core::json::to_vec(value)?;
    aos_fs::write_atomic(
        destination,
        &bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o600),
    )
    .context("writing provider record atomically")
}

pub(super) fn read_private_record<T: for<'de> Deserialize<'de>>(
    path: &Path,
    label: &str,
) -> Result<Option<T>> {
    let max_bytes = usize::try_from(ABILITY_LIMITS_V1.max_document_bytes).unwrap_or(usize::MAX);
    let Some(bytes) = aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(max_bytes).require_single_link(),
    )
    .map_err(|error| match error {
        aos_fs::FsError::NotRegularFile => anyhow::anyhow!("{label} is not a regular file"),
        aos_fs::FsError::MultipleHardLinks { .. } => anyhow::anyhow!("{label} is hard-linked"),
        aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("{label} exceeds the ability document bound")
        }
        other => anyhow::Error::new(other).context(format!("reading {label}")),
    })?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding {label}"))
        .map(Some)
}

pub(super) fn sync_parent(path: &Path) -> Result<()> {
    aos_fs::sync_parent(path).context("synchronizing storage parent")
}

pub(super) fn open_regular_nofollow(path: &Path) -> Result<File> {
    aos_fs::open_regular_nofollow(path, false).map_err(|error| match error {
        aos_fs::FsError::NotRegularFile => {
            anyhow::anyhow!("filesystem entry is not a regular file")
        }
        other => anyhow::Error::new(other).context("opening filesystem entry file"),
    })
}

pub(super) fn inspect_regular_file_nofollow(
    path: &Path,
    maximum_size_bytes: u64,
) -> Result<RegularFileObservation> {
    ensure!(
        maximum_size_bytes > 0 && maximum_size_bytes <= MAX_SAFE_INTEGER,
        "filesystem entry byte bound is outside the portable integer range"
    );
    let mut file = open_regular_nofollow(path)?;
    let initial = fstat(&file).context("inspecting filesystem entry before reading")?;
    let mut digest = Sha256::new();
    stream_file(&mut file, None, maximum_size_bytes, &mut digest)?;
    let final_metadata = fstat(&file).context("re-inspecting filesystem entry after reading")?;
    ensure_unchanged_regular_file(&initial, &final_metadata)?;
    Ok(RegularFileObservation {
        digest: Sha256Digest::from_bytes(digest.finalize().into()),
    })
}

pub(super) fn ensure_unchanged_regular_file(
    initial: &rustix::fs::Stat,
    final_metadata: &rustix::fs::Stat,
) -> Result<()> {
    ensure!(
        initial.st_dev == final_metadata.st_dev
            && initial.st_ino == final_metadata.st_ino
            && initial.st_nlink == final_metadata.st_nlink
            && initial.st_size == final_metadata.st_size
            && initial.st_mtime == final_metadata.st_mtime
            && initial.st_mtime_nsec == final_metadata.st_mtime_nsec
            && initial.st_ctime == final_metadata.st_ctime
            && initial.st_ctime_nsec == final_metadata.st_ctime_nsec,
        "filesystem entry changed while it was read"
    );
    Ok(())
}

pub(super) fn stream_file(
    source: &mut File,
    mut destination: Option<&mut File>,
    maximum_size_bytes: u64,
    digest: &mut Sha256,
) -> Result<()> {
    let mut copied = 0_u64;
    let mut buffer = [0_u8; 128 * 1024];
    loop {
        let count = source
            .read(&mut buffer)
            .context("reading filesystem entry source")?;
        if count == 0 {
            return Ok(());
        }
        copied = copied
            .checked_add(u64::try_from(count).context("filesystem entry length overflow")?)
            .context("filesystem entry length overflow")?;
        ensure!(
            copied <= maximum_size_bytes,
            "filesystem entry exceeds its declared byte bound"
        );
        digest.update(&buffer[..count]);
        if let Some(file) = destination.as_deref_mut() {
            file.write_all(&buffer[..count])?;
        }
    }
}

pub(super) fn parse_mode(mode: &str) -> Result<u32> {
    ensure!(
        (mode.len() == 3 || mode.len() == 4)
            && mode.bytes().all(|byte| (b'0'..=b'7').contains(&byte)),
        "storage mode is not canonical octal"
    );
    u32::from_str_radix(mode, 8).context("decoding storage mode")
}

pub(super) fn create_directory_nofollow(
    path: &Path,
    mode: u32,
    ownership: StorageOwnership,
    allow_existing_final: bool,
) -> Result<()> {
    let mut directory = openat(
        rustix::fs::CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let components = path.components().skip(1).collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(component) = component else {
            bail!("storage path is not normalized");
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(&directory, *component, flags, Mode::empty()) {
            Ok(next) => {
                ensure!(
                    index + 1 < components.len() || allow_existing_final,
                    "refusing to claim an existing unowned storage directory"
                );
                directory = next;
            }
            Err(error) if error == rustix::io::Errno::NOENT => {
                let created_mode = if index + 1 == components.len() {
                    mode
                } else {
                    0o700
                };
                match mkdirat(&directory, *component, Mode::from_raw_mode(created_mode)) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::EXIST)
                        if index + 1 < components.len() || allow_existing_final => {}
                    Err(rustix::io::Errno::EXIST) => {
                        bail!("storage directory appeared before its ownership claim")
                    }
                    Err(error) => return Err(error).context("creating storage directory"),
                }
                directory = openat(&directory, *component, flags, Mode::empty())
                    .context("opening newly created storage directory")?;
            }
            Err(error) => return Err(error).context("refusing storage symlink or non-directory"),
        }
    }
    if ownership.uid.is_some() || ownership.gid.is_some() {
        fchown(&directory, ownership.uid, ownership.gid)
            .context("setting storage directory ownership")?;
    }
    fchmod(&directory, Mode::from_raw_mode(mode)).context("setting storage directory mode")?;
    Ok(())
}

pub(super) fn copy_file_atomic_guarded(
    source_path: &Path,
    path: &Path,
    maximum_size_bytes: u64,
    mode: u32,
    ownership: StorageOwnership,
    expected_identity: Option<(u64, u64)>,
) -> Result<Sha256Digest> {
    ensure!(
        maximum_size_bytes > 0 && maximum_size_bytes <= MAX_SAFE_INTEGER,
        "filesystem entry byte bound is outside the portable integer range"
    );
    let mut source = open_regular_nofollow(source_path)?;
    let initial_source = fstat(&source).context("inspecting filesystem entry source")?;
    let parent_path = path.parent().context("filesystem entry has no parent")?;
    let name = path
        .file_name()
        .context("filesystem entry has no final component")?;
    let parent = open_directory_nofollow(parent_path)?;
    if let Some(claim) = expected_identity {
        let current = openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening claimed filesystem file")?;
        let metadata = fstat(&current).context("inspecting claimed filesystem file")?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(metadata.st_mode)
                == rustix::fs::FileType::RegularFile
                && (metadata.st_dev, metadata.st_ino) == claim,
            "filesystem file changed before mutation"
        );
    }

    let (temporary, descriptor) = create_staging_file(&parent, "aos-entry")?;
    let result = (|| -> Result<Sha256Digest> {
        let mut file = File::from(descriptor);
        let mut digest = Sha256::new();
        stream_file(
            &mut source,
            Some(&mut file),
            maximum_size_bytes,
            &mut digest,
        )?;
        let final_source = fstat(&source).context("re-inspecting filesystem entry source")?;
        ensure_unchanged_regular_file(&initial_source, &final_source)?;
        apply_metadata(&file, mode, ownership)?;
        file.sync_all()?;
        drop(file);
        rustix::fs::renameat_with(
            &parent,
            &temporary,
            &parent,
            name,
            if expected_identity.is_some() {
                rustix::fs::RenameFlags::empty()
            } else {
                rustix::fs::RenameFlags::NOREPLACE
            },
        )
        .context("publishing filesystem entry atomically")?;
        File::from(parent.try_clone()?).sync_all()?;
        let published = openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(fstat(&published)?.st_mode)
                == rustix::fs::FileType::RegularFile,
            "published filesystem entry is not a regular file"
        );
        Ok(Sha256Digest::from_bytes(digest.finalize().into()))
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&parent, &temporary, rustix::fs::AtFlags::empty());
    }
    result
}

/// Allocates a regular file or updates a claimed file's metadata without truncation.
pub(super) fn allocate_file_nofollow(
    path: &Path,
    mode: u32,
    ownership: StorageOwnership,
    existing: Option<(u64, u64)>,
) -> Result<()> {
    let parent = open_directory_nofollow(path.parent().context("file has no parent")?)?;
    let name = path.file_name().context("file has no basename")?;
    let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let descriptor = match existing {
        Some(_) => openat(&parent, name, flags, Mode::empty()),
        None => openat(
            &parent,
            name,
            flags | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        ),
    }
    .context("opening owned mutable file")?;

    let metadata = fstat(&descriptor)?;
    ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::RegularFile,
        "mutable file is not a regular file"
    );
    if let Some(identity) = existing {
        ensure!(
            (metadata.st_dev, metadata.st_ino) == identity,
            "mutable file changed before mutation"
        );
    }

    apply_metadata(&descriptor, mode, ownership)?;
    File::from(descriptor).sync_all()?;
    Ok(())
}

pub(super) fn open_directory_nofollow(path: &Path) -> Result<OwnedFd> {
    let mut directory = openat(
        rustix::fs::CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for component in path.components().skip(1) {
        let Component::Normal(component) = component else {
            bail!("filesystem entry parent is not normalized");
        };
        directory = openat(
            &directory,
            component,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening filesystem entry parent")?;
    }
    Ok(directory)
}

/// Removes an owned tree without requiring a directory rename.
///
/// Relative operations stay bound to opened directories and never follow links.
/// The caller retains its durable claim until removal and parent sync complete.
///
/// # Errors
/// Returns an error for changed identities, a child on another filesystem,
/// invalid parent paths, or failed directory enumeration and removal.
pub(super) fn remove_directory_guarded(path: &Path, expected: (u64, u64)) -> Result<()> {
    let parent = open_directory_nofollow(path.parent().context("directory has no parent")?)?;
    let name = path.file_name().context("directory has no name")?;
    let directory = openat(
        &parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let metadata = fstat(&directory)?;
    ensure!(
        (metadata.st_dev, metadata.st_ino) == expected,
        "directory changed before release"
    );

    remove_directory_contents(&directory)?;
    unlink_open_directory(&parent, name, &directory)
}

fn remove_directory_contents(directory: &OwnedFd) -> Result<()> {
    let mut entries = rustix::fs::Dir::read_from(directory)?;
    while let Some(entry) = entries.read() {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }

        match openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(child) => {
                ensure!(
                    fstat(&child)?.st_dev == fstat(directory)?.st_dev,
                    "refusing to release a child on another filesystem"
                );
                remove_directory_contents(&child)?;
                unlink_open_directory(directory, name, &child)?;
            }
            Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
                rustix::fs::unlinkat(directory, name, rustix::fs::AtFlags::empty())?;
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => return Err(error).context("opening directory entry for release"),
        }
    }
    Ok(())
}

fn unlink_open_directory(
    parent: &OwnedFd,
    name: impl rustix::path::Arg + Copy,
    directory: &OwnedFd,
) -> Result<()> {
    let metadata = fstat(directory)?;
    let current = rustix::fs::statat(parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        (metadata.st_dev, metadata.st_ino) == (current.st_dev, current.st_ino),
        "directory changed before release"
    );
    rustix::fs::unlinkat(parent, name, rustix::fs::AtFlags::REMOVEDIR)?;
    Ok(())
}

pub(super) fn apply_metadata(
    descriptor: &impl std::os::fd::AsFd,
    mode: u32,
    ownership: StorageOwnership,
) -> Result<()> {
    if ownership.uid.is_some() || ownership.gid.is_some() {
        fchown(descriptor, ownership.uid, ownership.gid)
            .context("setting filesystem entry ownership")?;
    }
    fchmod(descriptor, Mode::from_raw_mode(mode)).context("setting filesystem entry mode")
}

pub(super) fn resolve_identity(path: &Path, name: &str, field: usize, label: &str) -> Result<u32> {
    let descriptor: OwnedFd = openat(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {label} identity database"))?;
    let metadata = fstat(&descriptor).context("inspecting identity database")?;
    ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::RegularFile,
        "{label} identity database is not a regular file"
    );

    let mut bytes = Vec::new();
    File::from(descriptor)
        .take(ABILITY_LIMITS_V1.max_document_bytes + 1)
        .read_to_end(&mut bytes)
        .context("reading identity database")?;
    let maximum_bytes = usize::try_from(ABILITY_LIMITS_V1.max_document_bytes)
        .context("ability document bound does not fit this platform")?;
    ensure!(
        bytes.len() <= maximum_bytes,
        "{label} identity database exceeds the ability document bound"
    );
    let document = std::str::from_utf8(&bytes).context("identity database is not UTF-8")?;
    let matches = document
        .lines()
        .filter_map(|line| {
            let fields = line.split(':').collect::<Vec<_>>();
            (fields.len() > field && fields[0] == name).then(|| fields[field])
        })
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "{label} identity must resolve exactly once"
    );
    matches[0]
        .parse::<u32>()
        .with_context(|| format!("{label} has an invalid numeric identity"))
}

/// Publishes an owned symlink through a verified parent directory descriptor.
pub(super) fn symlink_tree_atomic(
    source: &Path,
    path: &Path,
    ownership: StorageOwnership,
    expected_identity: Option<(u64, u64)>,
) -> Result<()> {
    let parent = open_directory_nofollow(path.parent().context("tree entry has no parent")?)?;
    let name = path
        .file_name()
        .context("tree entry has no final component")?;
    if let Some(identity) = expected_identity {
        let metadata = rustix::fs::statat(&parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::Symlink
                && (metadata.st_dev, metadata.st_ino) == identity,
            "tree link changed before mutation"
        );
    }
    let temporary = create_staging_symlink(&parent, source, "aos-tree")?;
    let result = (|| -> Result<()> {
        rustix::fs::chownat(
            &parent,
            &temporary,
            ownership.uid,
            ownership.gid,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )?;
        rustix::fs::renameat_with(
            &parent,
            &temporary,
            &parent,
            name,
            if expected_identity.is_some() {
                rustix::fs::RenameFlags::empty()
            } else {
                rustix::fs::RenameFlags::NOREPLACE
            },
        )?;
        File::from(parent.try_clone()?).sync_all()?;
        let metadata = rustix::fs::statat(&parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::Symlink,
            "published tree entry is not a symlink"
        );
        Ok(())
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&parent, &temporary, rustix::fs::AtFlags::empty());
    }
    result
}

const MAX_STAGING_ATTEMPTS: usize = 1024;

fn next_staging_nonce(sequence: u64) -> u64 {
    let mut entropy = [0_u8; 8];
    if let Ok(fd) = openat(
        rustix::fs::CWD,
        "/dev/urandom",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) && File::from(fd).read_exact(&mut entropy).is_ok()
    {
        return u64::from_ne_bytes(entropy) ^ sequence;
    }

    // Fall back to a per-attempt SHA-256 mix when /dev/urandom is unavailable.
    let mut digest = Sha256::new();
    digest.update(std::process::id().to_le_bytes());
    digest.update(sequence.to_le_bytes());
    let hash = digest.finalize();
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(bytes)
}

fn create_staging_file(parent: &OwnedFd, prefix: &str) -> Result<(String, OwnedFd)> {
    let pid = std::process::id();
    for _ in 0..MAX_STAGING_ATTEMPTS {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nonce = next_staging_nonce(sequence);
        let temporary = format!(".{prefix}-{pid}.{sequence}.{nonce:016x}.tmp");
        match openat(
            parent,
            &temporary,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(descriptor) => return Ok((temporary, descriptor)),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).context("creating filesystem entry temporary file");
            }
        }
    }
    bail!("exhausted temporary file names while staging filesystem entry")
}

fn create_staging_symlink(parent: &OwnedFd, source: &Path, prefix: &str) -> Result<String> {
    let pid = std::process::id();
    for _ in 0..MAX_STAGING_ATTEMPTS {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nonce = next_staging_nonce(sequence);
        let temporary = format!(".{prefix}-{pid}.{sequence}.{nonce:016x}.tmp");
        match rustix::fs::symlinkat(source, parent, &temporary) {
            Ok(()) => return Ok(temporary),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).context("creating filesystem tree temporary symlink");
            }
        }
    }
    bail!("exhausted temporary symlink names while staging filesystem tree")
}
