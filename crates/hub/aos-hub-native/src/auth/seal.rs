//! Instance-key loading for the hub's at-rest secret sealing.
//!
//! The sealing crypto — the [`SecretSealer`] trait, the production
//! [`AesGcmSealer`], the dev/test [`XorSealer`], and the [`parse_key`] decoder
//! — lives in [`aos_hub_model::auth::seal`] so the Cloudflare Worker shares it;
//! they are re-exported here so the hub's `auth::seal::…` paths are unchanged.
//! What stays native is the IO-bound [`instance_sealer`], which loads (or
//! creates) the per-instance key from the filesystem and returns a sealer bound
//! to it.
//!
//! # Instance key
//!
//! The 256-bit instance key is sourced, in order:
//!
//! 1. from the file named by the `AOS_HUB_SECRET_KEY_FILE` environment
//!    variable (32 raw bytes, or 64 hex characters), if set; otherwise
//! 2. from `{root}/secret.key`, generated with `0600` permissions on first
//!    `serve` if absent and reloaded verbatim thereafter.
//!
//! Because the key is persisted, secrets sealed by one process unseal in the
//! next. Signing-key generations use explicit external custody and never store
//! private material behind this instance sealer.

use std::fs;
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context, Result};
use rand::Rng as _;
use zeroize::Zeroizing;

pub use aos_hub_model::auth::seal::AesGcmSealer;
pub use aos_hub_model::auth::seal::DEFAULT_KEY_ID;
pub use aos_hub_model::auth::seal::KEY_LEN;
pub use aos_hub_model::auth::seal::SecretSealer;
pub use aos_hub_model::auth::seal::XorSealer;
pub use aos_hub_model::auth::seal::derived_key_id;
pub use aos_hub_model::auth::seal::dev_sealer;
pub use aos_hub_model::auth::seal::parse_key;
pub use aos_hub_model::auth::seal::parse_keyring_or_single_key;
pub use aos_hub_model::auth::seal::sealed_key_id;
pub use aos_hub_model::auth::seal::validate_key_id;

const MAX_SECRET_FILE_BYTES: u64 = 1024 * 1024;

/// Summary returned by [`reseal_database_secrets`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ResealReport {
    /// Rows re-encrypted under the active sealing key.
    pub rotated: usize,
    /// Rows already encrypted under the active sealing key ID and skipped.
    pub already_current: usize,
    /// Rows skipped because a concurrent writer modified `resource_version`.
    pub skipped_concurrent: usize,
}

/// Loads or creates the per-instance key (or multi-key keyring) and returns an
/// [`AesGcmSealer`].
///
/// The key material is read from `AOS_HUB_SECRET_KEY_FILE` if that environment
/// variable is set, otherwise from `{root}/secret.key`, which is generated with
/// `0600` permissions on first call when absent. Both legacy single-key files
/// (32 raw bytes or 64 hex characters) and JSON keyring documents
/// (`{"activeKeyId": "...", "keys": {...}}`) are supported.
///
/// # Errors
///
/// Returns an error if the configured key file cannot be read or parsed, if a
/// new key cannot be written, or if any loaded key is invalid.
pub fn instance_sealer(root: &Path) -> Result<Box<dyn SecretSealer>> {
    if let Some(path) = std::env::var_os("AOS_HUB_SECRET_KEY_FILE")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("HUB_SECRET_KEY_FILE").filter(|value| !value.is_empty()))
    {
        let path = Path::new(&path);
        return sealer_from_file(path);
    }

    let path = root.join("secret.key");
    if path.exists() {
        sealer_from_file(&path)
    } else {
        let key: [u8; KEY_LEN] = rand::rng().random();
        match write_key_0600(&path, &key) {
            Ok(()) => Ok(Box::new(AesGcmSealer::new(&key)?)),
            Err(error) if is_already_exists(&error) => sealer_from_file(&path),
            Err(error) => Err(error),
        }
    }
}

/// Loads an [`AesGcmSealer`] from an explicit single-key or keyring file.
///
/// # Errors
///
/// Returns an error if the file violates secret-file custody or does not parse
/// as a valid single 256-bit key or JSON keyring.
pub fn sealer_from_file(path: &Path) -> Result<Box<dyn SecretSealer>> {
    let raw = read_secret_file_zeroizing(path)
        .with_context(|| format!("reading sealing key at {}", path.display()))?;
    let sealer = parse_keyring_or_single_key(&raw)
        .with_context(|| format!("parsing sealing key at {}", path.display()))?;
    Ok(Box::new(sealer))
}

/// Loads or creates a persisted 256-bit HS256 JWT signing secret at
/// `{root}/jwt.key` with `0600` permissions.
///
/// Used when `aos-hub serve` is started in non-dev mode without an explicit
/// `--jwt-secret-file` so minted access tokens survive routine restarts.
///
/// # Errors
///
/// Returns an error if `{root}/jwt.key` cannot be created or read safely, or if
/// an existing file contains fewer than 32 bytes.
pub fn load_or_create_jwt_secret(root: &Path) -> Result<Vec<u8>> {
    let path = root.join("jwt.key");
    if path.exists() {
        let raw = read_secret_file(&path)
            .with_context(|| format!("reading persisted JWT secret at {}", path.display()))?;
        anyhow::ensure!(
            raw.len() >= KEY_LEN,
            "persisted JWT signing secret at {} must contain at least {KEY_LEN} bytes",
            path.display()
        );
        return Ok(raw);
    }
    let key: [u8; KEY_LEN] = rand::rng().random();
    match write_key_0600(&path, &key) {
        Ok(()) => Ok(key.to_vec()),
        Err(error) if is_already_exists(&error) => read_secret_file(&path)
            .with_context(|| format!("reading persisted JWT secret at {}", path.display())),
        Err(error) => Err(error),
    }
}

/// Atomically creates an owner-private (`0600`) file at `path` if absent.
///
/// Returns `Ok(true)` if the file was newly created, or `Ok(false)` if a file
/// already existed at `path`.
///
/// # Errors
///
/// Returns an error if parent custody checks or file creation fail for reasons
/// other than the file already existing.
pub fn write_private_file_if_missing(path: &Path, bytes: &[u8]) -> Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    match write_key_0600(path, bytes) {
        Ok(()) => Ok(true),
        Err(error) if is_already_exists(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Re-seals all at-rest sealed database secrets from `decrypt_sealer` to
/// `encrypt_sealer`.
///
/// Covers all three sealed surfaces:
/// - `org_idp_configs.client_secret_enc` (CAS on `resource_version`),
/// - `instance_config` key `draft_signing_key` (CAS on ciphertext), and
/// - live `invitations.secret_enc` rows (CAS on ciphertext and live state).
///
/// Rows already framed under `encrypt_sealer.active_key_id()` are skipped
/// unless `force` is `true`.
///
/// # Errors
///
/// Returns an error if reading/writing the database fails, or if any row
/// cannot be unsealed by `decrypt_sealer` or re-sealed by `encrypt_sealer`.
fn row_is_already_current(sealed: &str, encrypt_sealer: &dyn SecretSealer, force: bool) -> bool {
    if force {
        return false;
    }
    // Always verify that `sealed` both carries the active key ID framing AND
    // cryptographically decrypts under the current active key material, so
    // reusing a JSON keyring label (such as `"k1"`) for rotated key bytes
    // never silently skips resealing.
    encrypt_sealer.is_sealed_with_active_key(sealed)
}

pub async fn reseal_database_secrets(
    db: &crate::db::Database,
    decrypt_sealer: &dyn SecretSealer,
    encrypt_sealer: &dyn SecretSealer,
    force: bool,
) -> Result<ResealReport> {
    // When a durable sealing-key rotation record exists (`LIFE-9`), refuse to
    // seal rows under a key that has not been promoted to `active_key_id`
    // (for example, an `Announced` pending key that serving replicas have not
    // yet acknowledged holding).
    if let Some(rotation) = db.sealing_key_rotation_record().await? {
        let active = encrypt_sealer.active_key_id().unwrap_or(DEFAULT_KEY_ID);
        anyhow::ensure!(
            rotation.active_key_id == active,
            "refusing to reseal under key '{active}' while durable rotation record (gen {}, phase {:?}) has active_key_id '{}'",
            rotation.generation,
            rotation.phase,
            rotation.active_key_id
        );
    }

    let mut report = ResealReport::default();

    // 1. Re-seal OIDC IdP client secrets.
    let idp_rows = db.list_sealed_idp_secrets().await?;
    for (org_id, sealed, resource_version) in idp_rows {
        if row_is_already_current(&sealed, encrypt_sealer, force) {
            report.already_current += 1;
            continue;
        }
        let plaintext = decrypt_sealer
            .unseal(&sealed)
            .with_context(|| format!("unsealing org_idp_configs client secret for org {org_id}"))?;
        let re_sealed = encrypt_sealer.seal(&plaintext).with_context(|| {
            format!("re-sealing org_idp_configs client secret for org {org_id}")
        })?;
        if db
            .reseal_idp_secret(org_id, resource_version, &re_sealed)
            .await?
        {
            report.rotated += 1;
        } else {
            report.skipped_concurrent += 1;
        }
    }

    // 2. Re-seal the per-instance draft-signing key, if initialized.
    if let Some(sealed) = db.sealed_draft_signing_key().await? {
        if row_is_already_current(&sealed, encrypt_sealer, force) {
            report.already_current += 1;
        } else {
            let plaintext = decrypt_sealer
                .unseal(&sealed)
                .context("unsealing instance_config draft_signing_key")?;
            let re_sealed = encrypt_sealer
                .seal(&plaintext)
                .context("re-sealing instance_config draft_signing_key")?;
            if db.reseal_draft_signing_key(&sealed, &re_sealed).await? {
                report.rotated += 1;
            } else {
                report.skipped_concurrent += 1;
            }
        }
    }

    // 3. Re-seal live invitation recovery secrets.
    let invitation_rows = db.list_sealed_invitation_secrets().await?;
    for (invitation_id, sealed) in invitation_rows {
        if row_is_already_current(&sealed, encrypt_sealer, force) {
            report.already_current += 1;
            continue;
        }
        let plaintext = decrypt_sealer.unseal(&sealed).with_context(|| {
            format!("unsealing invitations.secret_enc for invitation {invitation_id}")
        })?;
        let re_sealed = encrypt_sealer.seal(&plaintext).with_context(|| {
            format!("re-sealing invitations.secret_enc for invitation {invitation_id}")
        })?;
        if db
            .reseal_invitation_secret(invitation_id, &sealed, &re_sealed)
            .await?
        {
            report.rotated += 1;
        } else {
            report.skipped_concurrent += 1;
        }
    }

    Ok(report)
}

/// Executes [`reseal_database_secrets`] against a database tracked by a durable
/// sealing-key rotation record (`LIFE-9`), transitioning `Resealing -> Stable`
/// once every live row is verified under `encrypt_sealer.active_key_id()`.
///
/// Refuses to run when no durable rotation record is in
/// [`SealingKeyRotationPhase::Resealing`](aos_hub_db::db::SealingKeyRotationPhase::Resealing),
/// when `encrypt_sealer.active_key_id()` does not match the record's
/// `active_key_id`, or when concurrent writers left unrotated rows.
///
/// # Errors
///
/// Returns an error if the durable rotation record is absent or not resealing,
/// if any secret fails to unseal/reseal, if concurrent modifications prevented
/// draining every retiring key, or on database failure.
pub async fn reseal_database_secrets_with_rotation(
    db: &crate::db::Database,
    decrypt_sealer: &dyn SecretSealer,
    encrypt_sealer: &dyn SecretSealer,
    force: bool,
    now: i64,
) -> Result<(ResealReport, aos_hub_db::db::SealingKeyRotationRecord)> {
    let rotation = db
        .sealing_key_rotation_record()
        .await?
        .ok_or_else(|| anyhow::anyhow!("durable sealing key rotation record is not initialized"))?;
    anyhow::ensure!(
        rotation.phase == aos_hub_db::db::SealingKeyRotationPhase::Resealing,
        "durable sealing key rotation must be in resealing phase (found {:?})",
        rotation.phase
    );
    let report = reseal_database_secrets(db, decrypt_sealer, encrypt_sealer, force).await?;
    anyhow::ensure!(
        report.skipped_concurrent == 0,
        "cannot settle sealing key rotation while {} row(s) experienced concurrent writes; re-run reseal",
        report.skipped_concurrent
    );
    let settled = db.complete_sealing_key_reseal(now).await?;
    Ok((report, settled))
}

/// Resolves the 32-byte instance key per the [module docs](self) ordering.
#[cfg(test)]
fn load_or_create_key(root: &Path) -> Result<Vec<u8>> {
    if let Some(path) = std::env::var_os("AOS_HUB_SECRET_KEY_FILE") {
        let path = Path::new(&path);
        let raw = read_secret_file(path)
            .with_context(|| format!("reading AOS_HUB_SECRET_KEY_FILE at {}", path.display()))?;
        return parse_key(&raw)
            .with_context(|| format!("parsing instance key at {}", path.display()));
    }

    let path = root.join("secret.key");
    if path.exists() {
        let raw = read_secret_file(&path)?;
        parse_key(&raw).with_context(|| format!("parsing instance key at {}", path.display()))
    } else {
        let key: [u8; KEY_LEN] = rand::rng().random();
        match write_key_0600(&path, &key) {
            Ok(()) => Ok(key.to_vec()),
            Err(error) if is_already_exists(&error) => {
                let raw = read_secret_file(&path)?;
                parse_key(&raw)
                    .with_context(|| format!("parsing instance key at {}", path.display()))
            }
            Err(error) => Err(error),
        }
    }
}

fn is_already_exists(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists)
            || cause
                .downcast_ref::<aos_fs::FsError>()
                .is_some_and(aos_fs::FsError::is_already_exists)
            || cause
                .downcast_ref::<rustix::io::Errno>()
                .is_some_and(|errno| *errno == rustix::io::Errno::EXIST)
    })
}

/// Reads one native secret from a non-symlink regular file in a trusted directory.
///
/// Path components are opened without following links, and custody is checked
/// on the opened descriptor. Its metadata is compared before and after reading
/// without relying on a host-specific command.
/// On Unix, access is restricted to root and the effective user. Linux ACLs
/// may encode a read-only mask in the group mode bits without granting group
/// access; those ACLs are inspected on the opened descriptor. A parent may
/// grant read or traversal access, but cannot be group/other-writable because
/// that would permit replacement. Ownership by either the effective user or
/// root is accepted so provider-delivered views can be consumed by an
/// unprivileged service.
///
/// # Errors
///
/// Returns an error for a symlink, non-regular file, replacement race,
/// insecure ownership or permissions, or I/O failure.
pub fn read_secret_file(path: &Path) -> Result<Vec<u8>> {
    Ok(read_secret_file_zeroizing(path)?.to_vec())
}

/// Reads a secret into an allocation that is zeroized on every exit path.
pub(crate) fn read_secret_file_zeroizing(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    read_secret_file_with_limit(path, MAX_SECRET_FILE_BYTES, false)
}

/// Reads strictly owner-private archive input with an explicit size cap.
///
/// It validates every ancestor, opens without following links or blocking on
/// a FIFO, and never admits the runtime systemd group-read exception.
///
/// # Errors
///
/// Rejects invalid limits, insecure custody, nonregular input, replacement,
/// excessive size or I/O failure. Callers redact contextual loader errors.
pub(crate) fn read_secret_file_zeroizing_capped(
    path: &Path,
    limit: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    anyhow::ensure!(
        limit > 0 && limit <= MAX_SECRET_FILE_BYTES,
        "invalid secret read limit"
    );
    read_secret_file_with_limit(path, limit, true)
}

fn read_secret_file_with_limit(
    path: &Path,
    limit: u64,
    strict_archive: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    {
        read_secret_file_unix(path, limit, strict_archive)
    }
    #[cfg(not(unix))]
    {
        anyhow::bail!(
            "secure secret-file loading is unsupported on this operating system: {}",
            path.display()
        )
    }
}

#[cfg(unix)]
fn read_secret_file_unix(
    path: &Path,
    limit: u64,
    strict_archive: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let (parent_fd, name) = open_secure_secret_parent_with_policy(path, strict_archive)?;
    let mut flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW;
    if strict_archive {
        flags |= rustix::fs::OFlags::NONBLOCK;
    }
    let fd = rustix::fs::openat(&parent_fd, name, flags, rustix::fs::Mode::empty()).with_context(
        || {
            format!(
                "opening secret file {} without following links",
                path.display()
            )
        },
    )?;
    let metadata = rustix::fs::fstat(&fd)
        .with_context(|| format!("inspecting secret file {}", path.display()))?;
    anyhow::ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::RegularFile,
        "secret file {} must be regular",
        path.display()
    );
    anyhow::ensure!(
        trusted_secret_owner(metadata.st_uid),
        "secret file {} is not owned by root or the effective user",
        path.display()
    );
    anyhow::ensure!(
        if strict_archive {
            metadata.st_mode & 0o077 == 0
        } else {
            let mode = u32::from(metadata.st_mode);
            secret_file_mode_is_secure(path, mode) || secret_file_acl_is_secure(&fd, mode)
        },
        "secret file {} grants group/other permissions",
        path.display()
    );
    anyhow::ensure!(
        metadata.st_nlink == 1,
        "secret file {} must not have hard links",
        path.display()
    );
    anyhow::ensure!(
        metadata.st_size >= 0 && metadata.st_size as u64 <= limit,
        "secret file {} exceeds the size limit",
        path.display()
    );
    let mut file = fs::File::from(fd);
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref()
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading secret file {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "secret file {} grew past the size limit",
        path.display()
    );
    let final_metadata = rustix::fs::fstat(&file)
        .with_context(|| format!("re-inspecting secret file {}", path.display()))?;
    anyhow::ensure!(
        metadata.st_dev == final_metadata.st_dev
            && metadata.st_ino == final_metadata.st_ino
            && metadata.st_nlink == final_metadata.st_nlink
            && metadata.st_size == final_metadata.st_size
            && metadata.st_mtime == final_metadata.st_mtime
            && metadata.st_mtime_nsec == final_metadata.st_mtime_nsec
            && metadata.st_ctime == final_metadata.st_ctime
            && metadata.st_ctime_nsec == final_metadata.st_ctime_nsec,
        "secret file {} changed while it was read",
        path.display()
    );
    Ok(bytes)
}

#[cfg(unix)]
fn open_secure_secret_parent(path: &Path) -> Result<(std::os::fd::OwnedFd, &std::ffi::OsStr)> {
    open_secure_secret_parent_with_policy(path, false)
}

#[cfg(unix)]
fn inspect_archive_ancestor(fd: &std::os::fd::OwnedFd) -> Result<()> {
    let metadata = rustix::fs::fstat(fd)?;
    let mode = metadata.st_mode;
    // A root-owned sticky ancestor permits /tmp traversal without admitting
    // writable final parents. Same-owner custody remains a trusted boundary.
    let root_sticky = metadata.st_uid == 0 && mode & 0o1000 != 0;
    anyhow::ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::Directory
            && trusted_secret_owner(metadata.st_uid)
            && (mode & 0o022 == 0 || root_sticky),
        "archive credential ancestor custody is invalid"
    );
    Ok(())
}

#[cfg(unix)]
fn open_secure_secret_parent_with_policy(
    path: &Path,
    strict_archive: bool,
) -> Result<(std::os::fd::OwnedFd, &std::ffi::OsStr)> {
    let parent = path
        .parent()
        .context("secret path has no parent directory")?;
    let name = path.file_name().context("secret path has no filename")?;
    anyhow::ensure!(name != "." && name != "..", "secret filename is invalid");
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::CLOEXEC
        | rustix::fs::OFlags::NOFOLLOW;
    let mut parent_fd = rustix::fs::openat(
        rustix::fs::CWD,
        if parent.is_absolute() {
            Path::new("/")
        } else {
            Path::new(".")
        },
        flags,
        rustix::fs::Mode::empty(),
    )
    .context("opening secret path traversal root")?;
    if strict_archive {
        inspect_archive_ancestor(&parent_fd)?;
    }
    for component in parent.components() {
        let component = match component {
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::Normal(component) => component,
            std::path::Component::ParentDir => {
                anyhow::bail!("secret parent path cannot contain '..'")
            }
            std::path::Component::Prefix(_) => {
                anyhow::bail!("secret parent path has an unsupported prefix")
            }
        };
        parent_fd = rustix::fs::openat(&parent_fd, component, flags, rustix::fs::Mode::empty())
            .with_context(|| {
                format!(
                    "walking secret parent {} without following links",
                    parent.display()
                )
            })?;
        if strict_archive {
            inspect_archive_ancestor(&parent_fd)?;
        }
    }
    let metadata = rustix::fs::fstat(&parent_fd)
        .with_context(|| format!("inspecting secret parent {}", parent.display()))?;
    anyhow::ensure!(
        rustix::fs::FileType::from_raw_mode(metadata.st_mode) == rustix::fs::FileType::Directory
            && trusted_secret_owner(metadata.st_uid)
            && secret_parent_mode_is_secure(u32::from(metadata.st_mode)),
        "secret parent {} must be a non-writable directory owned by root or the effective user",
        parent.display()
    );
    Ok((parent_fd, name))
}

#[cfg(unix)]
fn trusted_secret_owner(owner: u32) -> bool {
    trusted_secret_owner_for(owner, rustix::process::geteuid().as_raw())
}

#[cfg(unix)]
fn trusted_secret_owner_for(owner: u32, effective_user: u32) -> bool {
    owner == 0 || owner == effective_user
}

#[cfg(unix)]
fn secret_parent_mode_is_secure(mode: u32) -> bool {
    mode & 0o022 == 0
}

#[cfg(unix)]
fn secret_file_mode_is_secure(_path: &Path, mode: u32) -> bool {
    mode & 0o077 == 0
}

/// Accepts a read-only Linux ACL mask only when no additional user can read.
#[cfg(target_os = "linux")]
fn secret_file_acl_is_secure(fd: &std::os::fd::OwnedFd, mode: u32) -> bool {
    if mode & 0o077 != 0o040 {
        return false;
    }

    let mut acl = [0_u8; 128];
    let Ok(length) = rustix::fs::fgetxattr(fd, "system.posix_acl_access", &mut acl[..]) else {
        return false;
    };

    private_runtime_acl(&acl[..length], rustix::process::geteuid().as_raw())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn secret_file_acl_is_secure(_fd: &std::os::fd::OwnedFd, _mode: u32) -> bool {
    false
}

/// Checks Linux's public ACL xattr format without treating its mask as a grant.
#[cfg(target_os = "linux")]
fn private_runtime_acl(acl: &[u8], effective_user: u32) -> bool {
    // The version header is followed by eight-byte little-endian tag/permission/ID entries.
    let Some((version, entries)) = acl.split_at_checked(4) else {
        return false;
    };
    if version != [2, 0, 0, 0] || entries.len() % 8 != 0 {
        return false;
    }

    let mut required_entries = 0_u8;
    for entry in entries.as_chunks::<8>().0 {
        let tag = u16::from_le_bytes([entry[0], entry[1]]);
        let permissions = u16::from_le_bytes([entry[2], entry[3]]);
        let identity = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        if permissions & !7 != 0 {
            return false;
        }

        let (required, permitted) = match tag {
            1 => (1, identity == u32::MAX), // File owner, already validated.
            2 => (
                0,
                identity != u32::MAX
                    && (permissions == 0
                        || (permissions == 4
                            && trusted_secret_owner_for(identity, effective_user))),
            ),
            4 => (2, identity == u32::MAX && permissions == 0), // Owning group.
            8 => (0, identity != u32::MAX && permissions == 0), // Named group.
            16 => (4, identity == u32::MAX && permissions == 4), // Read-only mask.
            32 => (8, identity == u32::MAX && permissions == 0), // Other users.
            _ => return false,
        };
        if !permitted || required_entries & required != 0 {
            return false;
        }

        required_entries |= required;
    }

    required_entries == 15
}

/// Writes `key` to `path` with `0600` permissions, creating parent dirs.
///
/// # Errors
///
/// Returns an error if the parent directory or the file cannot be created or
/// its permissions cannot be set.
fn write_key_0600(path: &Path, key: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

            if !parent.exists() {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder
                    .create(parent)
                    .with_context(|| format!("creating private directory {}", parent.display()))?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).with_context(
                    || format!("setting private permissions on {}", parent.display()),
                )?;
            }
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    #[cfg(unix)]
    {
        let (parent_fd, name) = open_secure_secret_parent(path)?;
        aos_fs::write_atomic_at(
            &parent_fd,
            name,
            key,
            aos_fs::AtomicWriteOptions::new()
                .mode(0o600)
                .overwrite(aos_fs::OverwritePolicy::FailIfExists),
        )
        .with_context(|| format!("installing {} without replacement", path.display()))
    }
    #[cfg(not(unix))]
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        std::io::Write::write_all(&mut file, key)
            .with_context(|| format!("writing {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[cfg(unix)]
    #[test]
    fn secret_owner_accepts_service_and_root_custody() {
        assert!(trusted_secret_owner_for(802, 802));
        assert!(trusted_secret_owner_for(0, 802));
        assert!(!trusted_secret_owner_for(803, 802));
    }

    #[cfg(unix)]
    #[test]
    fn secret_mode_rejects_group_and_other_access() {
        let path = Path::new("/run/aos/credential-views/key");
        assert!(secret_file_mode_is_secure(path, 0o100400));
        assert!(!secret_file_mode_is_secure(path, 0o100440));
        assert!(!secret_file_mode_is_secure(path, 0o100460));
        assert!(!secret_file_mode_is_secure(path, 0o100444));
    }

    #[cfg(target_os = "linux")]
    fn credential_acl(user: u32) -> Vec<u8> {
        let entries: [(u16, u16, u32); 5] = [
            (1, 4, u32::MAX),
            (2, 4, user),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ];
        let mut bytes = 2_u32.to_le_bytes().to_vec();
        for (tag, permissions, identity) in entries {
            bytes.extend_from_slice(&tag.to_le_bytes());
            bytes.extend_from_slice(&permissions.to_le_bytes());
            bytes.extend_from_slice(&identity.to_le_bytes());
        }

        bytes
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_acl_rejects_additional_readers_and_invalid_records() {
        let acl = credential_acl(802);
        assert!(private_runtime_acl(&acl, 802));
        assert!(private_runtime_acl(&credential_acl(0), 802));
        assert!(!private_runtime_acl(&credential_acl(803), 802));

        // Group and other grants cannot hide behind a legitimate named user.
        for entry in [2, 4] {
            let mut public = acl.clone();
            public[4 + entry * 8 + 2] = 4;
            assert!(!private_runtime_acl(&public, 802));
        }

        let mut writable_mask = acl.clone();
        writable_mask[4 + 3 * 8 + 2] = 6;
        assert!(!private_runtime_acl(&writable_mask, 802));

        let mut unknown_tag = acl.clone();
        unknown_tag[4] = 64;
        assert!(!private_runtime_acl(&unknown_tag, 802));

        let mut unknown_version = acl.clone();
        unknown_version[0] = 3;
        assert!(!private_runtime_acl(&unknown_version, 802));
        assert!(!private_runtime_acl(&acl[..acl.len() - 1], 802));
        assert!(!private_runtime_acl(&acl[..acl.len() - 8], 802));

        let mut duplicate_owner = acl.clone();
        duplicate_owner.extend_from_slice(&acl[4..12]);
        assert!(!private_runtime_acl(&duplicate_owner, 802));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_reads_private_kernel_acl_but_archive_input_stays_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = private_tempdir();
        let path = directory.path().join("credential");
        fs::write(&path, b"private credential").unwrap();
        let descriptor = fs::File::open(&path).unwrap();
        let effective_user = rustix::process::geteuid().as_raw();
        if let Err(error) = rustix::fs::fsetxattr(
            &descriptor,
            "system.posix_acl_access",
            &credential_acl(effective_user),
            rustix::fs::XattrFlags::empty(),
        ) {
            if error == rustix::io::Errno::OPNOTSUPP {
                return;
            }
            panic!("setting POSIX ACL on private credential failed: {error}");
        }

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o440
        );
        assert_eq!(read_secret_file(&path).unwrap(), b"private credential");
        assert!(read_secret_file_zeroizing_capped(&path, 64).is_err());

        let untrusted_user = if effective_user == 802 { 803 } else { 802 };
        rustix::fs::fsetxattr(
            &descriptor,
            "system.posix_acl_access",
            &credential_acl(untrusted_user),
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        assert!(read_secret_file(&path).is_err());
    }

    #[test]
    fn instance_sealer_creates_and_reloads_persistent_key() {
        let dir = private_tempdir();
        let root = dir.path();
        // No env override for this test.
        // SAFETY: test-only environment mutation serialized by test setup.
        unsafe {
            std::env::remove_var("AOS_HUB_SECRET_KEY_FILE");
        }

        let first = instance_sealer(root).unwrap();
        let sealed = first.seal("persisted").unwrap();
        assert!(root.join("secret.key").exists());

        // A second sealer over the same root loads the same key and unseals.
        let second = instance_sealer(root).unwrap();
        assert_eq!(second.unseal(&sealed).unwrap(), "persisted");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(root.join("secret.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "key file must be 0600");
        }
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_rejects_symlinks_and_group_permissions() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = private_tempdir();
        let key = dir.path().join("key");
        fs::write(&key, [3_u8; KEY_LEN]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_secret_file(&key).is_err());

        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("key-link");
        symlink(&key, &link).unwrap();
        assert!(read_secret_file(&link).is_err());
        assert_eq!(read_secret_file(&key).unwrap(), [3_u8; KEY_LEN]);
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_rejects_hard_links_and_writable_parents() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_tempdir();
        let key = dir.path().join("key");
        let hard_link = dir.path().join("key-hard-link");
        fs::write(&key, [5_u8; KEY_LEN]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&key, &hard_link).unwrap();
        assert!(read_secret_file(&key).is_err());

        fs::remove_file(&hard_link).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o775)).unwrap();
        assert!(read_secret_file(&key).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_accepts_traversable_non_writable_parent() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_tempdir();
        let key = dir.path().join("key");
        fs::write(&key, [6_u8; KEY_LEN]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(read_secret_file(&key).unwrap(), [6_u8; KEY_LEN]);
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_rejects_a_symlinked_parent() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = private_tempdir();
        let private = dir.path().join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let key = private.join("key");
        fs::write(&key, [7_u8; KEY_LEN]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let linked_parent = dir.path().join("linked-parent");
        symlink(&private, &linked_parent).unwrap();
        assert!(read_secret_file(&linked_parent.join("key")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_rejects_oversized_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_tempdir();
        let secret = dir.path().join("oversized");
        fs::write(&secret, vec![0_u8; MAX_SECRET_FILE_BYTES as usize + 1]).unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_secret_file(&secret).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_rejects_an_intermediate_symlink_component() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = private_tempdir();
        let private = dir.path().join("private");
        let nested = private.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
        let key = nested.join("key");
        fs::write(&key, [13_u8; KEY_LEN]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        let linked = dir.path().join("linked");
        symlink(&private, &linked).unwrap();
        assert!(read_secret_file(&linked.join("nested/key")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_key_creation_returns_the_single_persisted_key() {
        use std::sync::{Arc, Barrier};

        // SAFETY: test-only environment mutation serialized by test setup.
        unsafe {
            std::env::remove_var("AOS_HUB_SECRET_KEY_FILE");
        }
        let dir = private_tempdir();
        let root = dir.path().to_path_buf();
        let barrier = Arc::new(Barrier::new(8));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let root = root.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                load_or_create_key(&root)
            }));
        }
        let keys = threads
            .into_iter()
            .map(|thread| thread.join().unwrap().unwrap())
            .collect::<Vec<_>>();
        assert!(keys.iter().all(|key| key == &keys[0]));
        assert_eq!(read_secret_file(&root.join("secret.key")).unwrap(), keys[0]);
    }

    #[cfg(unix)]
    #[test]
    fn secret_reader_never_follows_a_racing_symlink() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::sync::{Arc, Barrier};

        let dir = private_tempdir();
        let key = dir.path().join("key");
        let parked = dir.path().join("key.parked");
        let target = dir.path().join("attacker-target");
        fs::write(&key, [17_u8; KEY_LEN]).unwrap();
        fs::write(&target, [99_u8; KEY_LEN]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let attacker_barrier = Arc::clone(&barrier);
        let attacker_key = key.clone();
        let attacker_parked = parked.clone();
        let attacker_target = target.clone();
        let attacker = std::thread::spawn(move || {
            attacker_barrier.wait();
            for _ in 0..500 {
                if fs::rename(&attacker_key, &attacker_parked).is_ok() {
                    let _ = symlink(&attacker_target, &attacker_key);
                    let _ = fs::remove_file(&attacker_key);
                    let _ = fs::rename(&attacker_parked, &attacker_key);
                }
            }
        });
        barrier.wait();
        for _ in 0..500 {
            if let Ok(bytes) = read_secret_file(&key) {
                assert_eq!(bytes, [17_u8; KEY_LEN]);
            }
        }
        attacker.join().unwrap();
        if parked.exists() && !key.exists() {
            fs::rename(&parked, &key).unwrap();
        }
        assert_eq!(read_secret_file(&key).unwrap(), [17_u8; KEY_LEN]);
    }

    #[test]
    fn load_or_create_jwt_secret_persists_with_0600() {
        let dir = private_tempdir();
        let first = load_or_create_jwt_secret(dir.path()).unwrap();
        assert_eq!(first.len(), KEY_LEN);
        let second = load_or_create_jwt_secret(dir.path()).unwrap();
        assert_eq!(first, second);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dir.path().join("jwt.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn reseal_rotates_legacy_and_old_key_rows_without_touching_current() {
        use std::collections::BTreeMap;

        let db = crate::db::Database::open_in_memory().await.unwrap();
        let org1 = db.create_org("org-one", "Org One").await.unwrap();
        let org2 = db.create_org("org-two", "Org Two").await.unwrap();

        let key1 = [11u8; KEY_LEN];
        let key2 = [22u8; KEY_LEN];
        let k1 = AesGcmSealer::with_key_id("k1", &key1).unwrap();
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_string(), key1.to_vec());
        keys.insert("k2".to_string(), key2.to_vec());
        let keyring = AesGcmSealer::with_keyring("k2", keys).unwrap();

        let mut cfg1 = aos_hub_model::identity::IdpConfigRecord {
            org_id: org1,
            issuer: "https://idp1.example.test".into(),
            authorization_endpoint: "https://idp1.example.test/auth".into(),
            token_endpoint: "https://idp1.example.test/token".into(),
            jwks_uri: "https://idp1.example.test/jwks".into(),
            client_id: "cid-1".into(),
            client_secret_enc: Some(k1.seal("secret-one").unwrap()),
            scopes: "openid email".into(),
            groups_claim: None,
            role_map_json: "{}".into(),
            allow_jit: true,
            enforce_sso: false,
            default_role: "viewer".into(),
            resource_version: 1,
            incarnation_id: None,
            mutation_plan_id: None,
        };
        db.upsert_idp_config(&cfg1).await.unwrap();

        cfg1.org_id = org2;
        cfg1.issuer = "https://idp2.example.test".into();
        cfg1.client_secret_enc = Some(keyring.seal("secret-two").unwrap());
        db.upsert_idp_config(&cfg1).await.unwrap();

        let report = reseal_database_secrets(&db, &keyring, &keyring, false)
            .await
            .unwrap();
        assert_eq!(report.rotated, 1);
        assert_eq!(report.already_current, 1);
        assert_eq!(report.skipped_concurrent, 0);

        let updated1 = db.idp_config(org1).await.unwrap().unwrap();
        let enc1 = updated1.client_secret_enc.as_deref().unwrap();
        assert_eq!(sealed_key_id(enc1), Some("k2"));
        assert_eq!(keyring.unseal(enc1).unwrap(), "secret-one");

        // Second pass is a no-op because both rows are now under k2.
        let second = reseal_database_secrets(&db, &keyring, &keyring, false)
            .await
            .unwrap();
        assert_eq!(second.rotated, 0);
        assert_eq!(second.already_current, 2);
    }

    #[tokio::test]
    async fn reseal_rotates_draft_signing_key_and_live_invitations_so_old_key_can_retire() {
        use std::collections::BTreeMap;

        let dir = private_tempdir();
        let db_path = dir.path().join("hub.sqlite");
        let db = crate::db::Database::open(&db_path).await.unwrap();
        let org_id = db.create_org("rotate-org", "Rotate Org").await.unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();

        let key1 = [31u8; KEY_LEN];
        let key2 = [42u8; KEY_LEN];
        let k1 = AesGcmSealer::with_key_id("k1", &key1).unwrap();
        let k2_only = AesGcmSealer::with_key_id("k2", &key2).unwrap();
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_string(), key1.to_vec());
        keys.insert("k2".to_string(), key2.to_vec());
        let keyring = AesGcmSealer::with_keyring("k2", keys).unwrap();

        // 1. Seed draft_signing_key under k1.
        let (original_key, original_pub) = db.get_or_create_draft_signing_key(&k1).await.unwrap();

        // 2. Seed an org IdP secret under k1.
        let idp_cfg = aos_hub_model::identity::IdpConfigRecord {
            org_id,
            issuer: "https://idp-rotate.example.test".into(),
            authorization_endpoint: "https://idp-rotate.example.test/auth".into(),
            token_endpoint: "https://idp-rotate.example.test/token".into(),
            jwks_uri: "https://idp-rotate.example.test/jwks".into(),
            client_id: "cid-rotate".into(),
            client_secret_enc: Some(k1.seal("idp-secret").unwrap()),
            scopes: "openid email".into(),
            groups_claim: None,
            role_map_json: "{}".into(),
            allow_jit: true,
            enforce_sso: false,
            default_role: "viewer".into(),
            resource_version: 1,
            incarnation_id: None,
            mutation_plan_id: None,
        };
        db.upsert_idp_config(&idp_cfg).await.unwrap();

        // 3. Seed two live invitations (one k1, one already k2) and one expired
        //    invitation (which must not be rotated).
        let now = aos_hub_model::clock::now_unix_secs();
        let inv1 = db
            .create_invitation(
                org_id,
                "alice@example.test",
                &org.stable_id,
                "viewer",
                &"1".repeat(64),
                now + 3600,
            )
            .await
            .unwrap();
        let inv2 = db
            .create_invitation(
                org_id,
                "bob@example.test",
                &org.stable_id,
                "viewer",
                &"2".repeat(64),
                now + 3600,
            )
            .await
            .unwrap();
        let expired_inv = db
            .create_invitation(
                org_id,
                "expired@example.test",
                &org.stable_id,
                "viewer",
                &"3".repeat(64),
                now - 60,
            )
            .await
            .unwrap();
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE invitations SET secret_enc = ?1 WHERE id = ?2",
                rusqlite::params![k1.seal("invite-secret-one").unwrap(), inv1],
            )
            .unwrap();
            conn.execute(
                "UPDATE invitations SET secret_enc = ?1 WHERE id = ?2",
                rusqlite::params![k2_only.seal("invite-secret-two").unwrap(), inv2],
            )
            .unwrap();
            conn.execute(
                "UPDATE invitations SET secret_enc = ?1 WHERE id = ?2",
                rusqlite::params![k1.seal("expired-secret").unwrap(), expired_inv],
            )
            .unwrap();
        }

        // Rotate under the k1+k2 keyring (active k2).
        let report = reseal_database_secrets(&db, &keyring, &keyring, false)
            .await
            .unwrap();
        assert_eq!(report.rotated, 3);
        assert_eq!(report.already_current, 1);
        assert_eq!(report.skipped_concurrent, 0);

        // Retire k1 completely: k2_only must unseal all live secrets identically.
        let (rotated_key, rotated_pub) =
            db.get_or_create_draft_signing_key(&k2_only).await.unwrap();
        assert_eq!(rotated_key.to_bytes(), original_key.to_bytes());
        assert_eq!(rotated_pub, original_pub);

        let inv1_sealed = db
            .recoverable_invitation_sealed_secret(inv1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sealed_key_id(&inv1_sealed), Some("k2"));
        assert_eq!(k2_only.unseal(&inv1_sealed).unwrap(), "invite-secret-one");

        let inv2_sealed = db
            .recoverable_invitation_sealed_secret(inv2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sealed_key_id(&inv2_sealed), Some("k2"));
        assert_eq!(k2_only.unseal(&inv2_sealed).unwrap(), "invite-secret-two");

        let idp_after = db.idp_config(org_id).await.unwrap().unwrap();
        let idp_enc = idp_after.client_secret_enc.as_deref().unwrap();
        assert_eq!(sealed_key_id(idp_enc), Some("k2"));
        assert_eq!(k2_only.unseal(idp_enc).unwrap(), "idp-secret");

        // Stale CAS updates must return false and preserve persisted secrets.
        assert!(
            !db.reseal_draft_signing_key("stale-ciphertext", "clobber")
                .await
                .unwrap()
        );
        assert!(
            !db.reseal_invitation_secret(inv1, "stale-ciphertext", "clobber")
                .await
                .unwrap()
        );

        // Second reseal pass is a complete no-op across all 3 tables.
        let second = reseal_database_secrets(&db, &k2_only, &k2_only, false)
            .await
            .unwrap();
        assert_eq!(second.rotated, 0);
        assert_eq!(second.already_current, 4);
        assert_eq!(second.skipped_concurrent, 0);
    }

    #[tokio::test]
    async fn single_key_rotation_reseals_legacy_default_and_old_fingerprint_rows_without_skipping()
    {
        let dir = private_tempdir();
        let db_path = dir.path().join("single-key-rotate.sqlite");
        let db = crate::db::Database::open(&db_path).await.unwrap();
        let org1 = db
            .create_org("legacy-default", "Legacy Default")
            .await
            .unwrap();
        let org2 = db.create_org("old-single", "Old Single").await.unwrap();

        let old_key = [51u8; KEY_LEN];
        let new_key = [62u8; KEY_LEN];
        let legacy_default_sealer = AesGcmSealer::with_key_id(DEFAULT_KEY_ID, &old_key).unwrap();
        let old_single_sealer = AesGcmSealer::new(&old_key).unwrap();
        let new_single_sealer = AesGcmSealer::new(&new_key).unwrap();

        assert_ne!(
            old_single_sealer.active_key_id(),
            new_single_sealer.active_key_id()
        );
        assert_ne!(new_single_sealer.active_key_id(), Some(DEFAULT_KEY_ID));

        let make_cfg =
            |org_id: i64, issuer: &str, secret: String| aos_hub_model::identity::IdpConfigRecord {
                org_id,
                issuer: issuer.into(),
                authorization_endpoint: format!("{issuer}/auth"),
                token_endpoint: format!("{issuer}/token"),
                jwks_uri: format!("{issuer}/jwks"),
                client_id: format!("cid-{org_id}"),
                client_secret_enc: Some(secret),
                scopes: "openid email".into(),
                groups_claim: None,
                role_map_json: "{}".into(),
                allow_jit: true,
                enforce_sso: false,
                default_role: "viewer".into(),
                resource_version: 1,
                incarnation_id: None,
                mutation_plan_id: None,
            };

        // Row 1: sealed with legacy `"v1:default:..."` under old_key.
        db.upsert_idp_config(&make_cfg(
            org1,
            "https://idp-legacy.example.test",
            legacy_default_sealer.seal("legacy-default-secret").unwrap(),
        ))
        .await
        .unwrap();

        // Row 2: sealed with single-key derived fingerprint under old_key.
        db.upsert_idp_config(&make_cfg(
            org2,
            "https://idp-old-single.example.test",
            old_single_sealer.seal("old-single-secret").unwrap(),
        ))
        .await
        .unwrap();

        // Rotate from old single key -> new single key with force = false:
        // neither row may be skipped.
        let report = reseal_database_secrets(&db, &old_single_sealer, &new_single_sealer, false)
            .await
            .unwrap();
        assert_eq!(report.rotated, 2);
        assert_eq!(report.already_current, 0);
        assert_eq!(report.skipped_concurrent, 0);

        let expected_new_kid = derived_key_id(&new_key);
        let enc1 = db
            .idp_config(org1)
            .await
            .unwrap()
            .unwrap()
            .client_secret_enc
            .unwrap();
        assert_eq!(sealed_key_id(&enc1), Some(expected_new_kid.as_str()));
        assert_eq!(
            new_single_sealer.unseal(&enc1).unwrap(),
            "legacy-default-secret"
        );

        let enc2 = db
            .idp_config(org2)
            .await
            .unwrap()
            .unwrap()
            .client_secret_enc
            .unwrap();
        assert_eq!(sealed_key_id(&enc2), Some(expected_new_kid.as_str()));
        assert_eq!(
            new_single_sealer.unseal(&enc2).unwrap(),
            "old-single-secret"
        );

        // Second pass against the new single key skips both rows cleanly.
        let second = reseal_database_secrets(&db, &new_single_sealer, &new_single_sealer, false)
            .await
            .unwrap();
        assert_eq!(second.rotated, 0);
        assert_eq!(second.already_current, 2);
        assert_eq!(second.skipped_concurrent, 0);
    }

    #[tokio::test]
    async fn reused_json_keyring_label_with_rotated_material_is_resealed_not_skipped() {
        let dir = private_tempdir();
        let db_path = dir.path().join("reused-label-rotate.sqlite");
        let db = crate::db::Database::open(&db_path).await.unwrap();
        let org = db.create_org("reused-label", "Reused Label").await.unwrap();

        let old_k1_hex = hex::encode([0x11u8; KEY_LEN]);
        let new_k1_hex = hex::encode([0x22u8; KEY_LEN]);
        let old_keyring_json = format!(r#"{{"activeKeyId":"k1","keys":{{"k1":"{old_k1_hex}"}}}}"#);
        let new_keyring_json = format!(r#"{{"activeKeyId":"k1","keys":{{"k1":"{new_k1_hex}"}}}}"#);

        let old_sealer = parse_keyring_or_single_key(old_keyring_json.as_bytes()).unwrap();
        let new_sealer = parse_keyring_or_single_key(new_keyring_json.as_bytes()).unwrap();
        assert_eq!(old_sealer.active_key_id(), Some("k1"));
        assert_eq!(new_sealer.active_key_id(), Some("k1"));

        let initial_sealed = old_sealer.seal("oidc-secret-under-old-k1").unwrap();
        assert_eq!(sealed_key_id(&initial_sealed), Some("k1"));
        assert!(old_sealer.is_sealed_with_active_key(&initial_sealed));
        assert!(!new_sealer.is_sealed_with_active_key(&initial_sealed));

        db.upsert_idp_config(&aos_hub_model::identity::IdpConfigRecord {
            org_id: org,
            issuer: "https://idp-reused-label.example.test".into(),
            authorization_endpoint: "https://idp-reused-label.example.test/auth".into(),
            token_endpoint: "https://idp-reused-label.example.test/token".into(),
            jwks_uri: "https://idp-reused-label.example.test/jwks".into(),
            client_id: "cid-reused".into(),
            client_secret_enc: Some(initial_sealed.clone()),
            scopes: "openid email".into(),
            groups_claim: None,
            role_map_json: "{}".into(),
            allow_jit: true,
            enforce_sso: false,
            default_role: "viewer".into(),
            resource_version: 1,
            incarnation_id: None,
            mutation_plan_id: None,
        })
        .await
        .unwrap();

        // Even with force=false and identical label `"k1"`, resealing MUST NOT
        // skip the row because the ciphertext does not decrypt under new_sealer.
        let report = reseal_database_secrets(&db, &old_sealer, &new_sealer, false)
            .await
            .unwrap();
        assert_eq!(report.rotated, 1);
        assert_eq!(report.already_current, 0);
        assert_eq!(report.skipped_concurrent, 0);

        let updated = db
            .idp_config(org)
            .await
            .unwrap()
            .unwrap()
            .client_secret_enc
            .unwrap();
        assert_ne!(updated, initial_sealed);
        assert_eq!(sealed_key_id(&updated), Some("k1"));
        assert_eq!(
            new_sealer.unseal(&updated).unwrap(),
            "oidc-secret-under-old-k1"
        );
        assert!(old_sealer.unseal(&updated).is_err());

        // Subsequent pass with new_sealer skips the now-current row.
        let second = reseal_database_secrets(&db, &new_sealer, &new_sealer, false)
            .await
            .unwrap();
        assert_eq!(second.rotated, 0);
        assert_eq!(second.already_current, 1);
        assert_eq!(second.skipped_concurrent, 0);
    }

    #[tokio::test]
    async fn reseal_database_secrets_enforces_durable_rotation_state_machine() {
        use std::collections::BTreeSet;

        let db = crate::db::Database::open_in_memory().await.unwrap();
        let k1 = AesGcmSealer::with_key_id("k1", &[0x11; 32]).unwrap();
        let k2 = AesGcmSealer::with_key_id("k2", &[0x22; 32]).unwrap();
        let mut both = std::collections::BTreeMap::new();
        both.insert("k1".to_string(), vec![0x11; 32]);
        both.insert("k2".to_string(), vec![0x22; 32]);
        let dual_k2 = AesGcmSealer::with_keyring("k2", both).unwrap();

        let sealed = k1.seal("draft-signing-secret").unwrap();
        db.instance_config_set("draft_signing_key", &sealed)
            .await
            .unwrap();

        db.init_sealing_key_rotation("k1", 100).await.unwrap();
        db.register_sealing_replica("replica-1", 100).await.unwrap();
        db.announce_sealing_key_rotation("k2", 101).await.unwrap();

        // While Announced (replicas have not acknowledged k2), resealing under k2 is refused.
        assert!(
            reseal_database_secrets(&db, &dual_k2, &dual_k2, false)
                .await
                .is_err()
        );
        assert!(
            reseal_database_secrets_with_rotation(&db, &dual_k2, &dual_k2, false, 102)
                .await
                .is_err()
        );

        let held: BTreeSet<String> = ["k1", "k2"].into_iter().map(str::to_owned).collect();
        db.acknowledge_sealing_replica_keyring("replica-1", &held, 102)
            .await
            .unwrap();
        db.begin_sealing_key_reseal(103).await.unwrap();

        let (report, settled) =
            reseal_database_secrets_with_rotation(&db, &dual_k2, &dual_k2, false, 104)
                .await
                .unwrap();
        assert_eq!(report.rotated, 1);
        assert_eq!(
            settled.phase,
            aos_hub_db::db::SealingKeyRotationPhase::Stable
        );
        assert_eq!(settled.active_key_id, "k2");
        assert!(settled.retiring_key_ids.contains("k1"));
        let current = db.sealed_draft_signing_key().await.unwrap().unwrap();
        assert_eq!(k2.unseal(&current).unwrap(), "draft-signing-secret");
    }
}
