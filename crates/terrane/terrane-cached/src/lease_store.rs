//! Durable canonical-CBOR persistence for `state/leases`, anchored to the
//! Linux kernel boot ID (`/proc/sys/kernel/random/boot_id`).
//!
//! # On-disk format
//!
//! ```text
//! state/leases = [version(uint = 3), boot_id(text), [lease, ...]]
//! lease        = [id(uint), [key(bytes32), ...], expiry(uint), released(uint 0|1), owner_uid([] | [uint])]
//! ```
//!
//! Schema v3 requires an explicit `owner_uid` on every persisted lease. Legacy
//! v1 (lacking `boot_id`) and v2 (ownerless 4-field) files are discarded on
//! load so no ownerless leases can survive upgrades.
//!
//! Lease expiries are `CLOCK_BOOTTIME` timestamps which reset to zero across
//! host reboots. Persisting the kernel boot ID alongside the lease table
//! allows startup recovery to discard leases recorded on a previous boot so
//! stale expiries can never wedge eviction for months.
//!
//! Every update writes a fresh temporary file under `state/`, calls `fsync` on
//! the file, atomically renames it over `state/leases`, and calls `fsync` on
//! the `state/` directory before answering the lease RPC.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, RawDir, fsync, mkdirat, openat, renameat, unlinkat};
use rustix::io::Errno;
use terrane_cbor::{CborValue, decode, encode};
use terrane_core::base::Digest;
use terrane_host_model::cache::Lease;
use terrane_host_model::seal::Dir;

use crate::error::CacheDaemonError;

const LEASE_SCHEMA_VERSION_LEGACY: u64 = 1;
const LEASE_SCHEMA_VERSION_V2: u64 = 2;
const LEASE_SCHEMA_VERSION: u64 = 3;
const LEASE_FILE_NAME: &str = "leases";
const PROC_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const DIR_READ_BUF_LEN: usize = 8 * 1024;

/// Reads the current Linux kernel boot UUID from
/// `/proc/sys/kernel/random/boot_id`.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] if `/proc/sys/kernel/random/boot_id`
/// cannot be read or is empty.
pub fn read_host_boot_id() -> Result<String, CacheDaemonError> {
    let raw = fs::read_to_string(PROC_BOOT_ID_PATH).map_err(|source| CacheDaemonError::Io {
        operation: "read /proc/sys/kernel/random/boot_id",
        source,
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CacheDaemonError::Io {
            operation: "read /proc/sys/kernel/random/boot_id",
            source: std::io::Error::other("kernel boot_id is empty"),
        });
    }
    Ok(trimmed.to_owned())
}

/// A persisted lease paired with its optional owning peer UID (`SO_PEERCRED`).
pub type OwnedLease = (Lease<Digest>, Option<u32>);

/// Atomic durable store for the host cache lease table (`state/leases`).
#[derive(Debug)]
pub struct LeaseStore {
    state_dir: OwnedFd,
    boot_id: String,
    temp_seq: AtomicU64,
}

impl LeaseStore {
    /// Opens (creating if needed) the `state/` directory under `root`,
    /// anchoring leases to the live kernel boot ID from
    /// `/proc/sys/kernel/random/boot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if the boot ID cannot be read or
    /// `state/` cannot be opened.
    pub fn open(root: &Path) -> Result<Self, CacheDaemonError> {
        let boot_id = read_host_boot_id()?;
        Self::open_with_boot_id(root, boot_id)
    }

    /// Opens `state/` under `root` anchored to an explicit `boot_id` (for
    /// deterministic reboot-handling tests).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if `state/` cannot be opened.
    pub fn open_with_boot_id(root: &Path, boot_id: String) -> Result<Self, CacheDaemonError> {
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root_fd =
            openat(CWD, root, dir_flags, Mode::empty()).map_err(|errno| CacheDaemonError::Io {
                operation: "open cache root for lease store",
                source: errno.into(),
            })?;
        match mkdirat(&root_fd, Dir::State.name(), Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "create state directory",
                    source: errno.into(),
                });
            }
        }
        let state_dir =
            openat(&root_fd, Dir::State.name(), dir_flags, Mode::empty()).map_err(|errno| {
                CacheDaemonError::Io {
                    operation: "open state directory",
                    source: errno.into(),
                }
            })?;
        Ok(Self {
            state_dir,
            boot_id,
            temp_seq: AtomicU64::new(1),
        })
    }

    /// Returns the boot ID this store anchors persisted leases to.
    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Unlinks any stale `leases.*.tmp` temporary files left behind in `state/`
    /// by a prior crash and fsyncs `state/` if any were removed.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] if directory traversal or fsync fails.
    pub fn sweep_stale_temps(&self) -> Result<(), CacheDaemonError> {
        let iter_fd = openat(
            self.state_dir.as_fd(),
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| CacheDaemonError::Io {
            operation: "open state directory for temp sweep",
            source: errno.into(),
        })?;

        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); DIR_READ_BUF_LEN];
        let mut raw_dir = RawDir::new(&iter_fd, &mut buf);
        let mut stale_names: Vec<Vec<u8>> = Vec::new();
        while let Some(entry_res) = raw_dir.next() {
            let entry = entry_res.map_err(|errno| CacheDaemonError::Io {
                operation: "read state directory entries",
                source: errno.into(),
            })?;
            let raw_name = entry.file_name().to_bytes();
            if let Ok(name) = std::str::from_utf8(raw_name)
                && name.starts_with("leases.")
                && name.ends_with(".tmp")
            {
                stale_names.push(raw_name.to_vec());
            }
        }

        if !stale_names.is_empty() {
            for raw_name in &stale_names {
                let _ = unlinkat(
                    self.state_dir.as_fd(),
                    OsStr::from_bytes(raw_name),
                    AtFlags::empty(),
                );
            }
            fsync(self.state_dir.as_fd()).map_err(|errno| CacheDaemonError::Io {
                operation: "fsync state directory after temp sweep",
                source: errno.into(),
            })?;
        }
        Ok(())
    }

    /// Loads the durable lease table from `state/leases`, sweeping stale
    /// `leases.*.tmp` files first and returning an empty vector if no lease
    /// file exists yet or if the persisted leases belong to a different kernel
    /// boot (or legacy v1 un-anchored file).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] or [`CacheDaemonError::Cbor`] /
    /// [`CacheDaemonError::IntegrityFailed`] if the file exists but is unreadable
    /// or malformed.
    pub fn load(&self) -> Result<Vec<Lease<Digest>>, CacheDaemonError> {
        Ok(self
            .load_with_owners()?
            .into_iter()
            .map(|(lease, _)| lease)
            .collect())
    }

    /// Loads the durable lease table together with per-lease `owner_uid`
    /// metadata from `state/leases`, sweeping stale `leases.*.tmp` files first.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`], [`CacheDaemonError::Cbor`], or
    /// [`CacheDaemonError::IntegrityFailed`] if sweeping, reading, or decoding
    /// fails.
    pub fn load_with_owners(&self) -> Result<Vec<OwnedLease>, CacheDaemonError> {
        self.sweep_stale_temps()?;
        let fd = match openat(
            self.state_dir.as_fd(),
            LEASE_FILE_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(Vec::new()),
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "open state/leases",
                    source: errno.into(),
                });
            }
        };
        let mut file = File::from(fd);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| CacheDaemonError::Io {
                operation: "read state/leases",
                source,
            })?;
        let (stored_boot_id, leases) = decode_leases(&bytes)?;
        match stored_boot_id {
            Some(ref bid) if bid == &self.boot_id => Ok(leases),
            Some(old_bid) => {
                tracing::info!(
                    previous_boot_id = %old_bid,
                    current_boot_id = %self.boot_id,
                    discarded = leases.len(),
                    "discarding state/leases from prior host boot"
                );
                Ok(Vec::new())
            }
            None => {
                tracing::warn!(
                    current_boot_id = %self.boot_id,
                    discarded = leases.len(),
                    "discarding legacy v1/v2 state/leases lacking boot_id or owner_uid"
                );
                Ok(Vec::new())
            }
        }
    }

    /// Atomically persists `leases` anchored to `self.boot_id` into
    /// `state/leases` (`temp` + `fsync` + `rename` + `fsync(state/)`), assigning
    /// root UID `0` as the explicit owner.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if CBOR encoding, writing, fsyncing, or
    /// renaming fails.
    pub fn save(&self, leases: &[Lease<Digest>]) -> Result<(), CacheDaemonError> {
        let pairs: Vec<OwnedLease> = leases.iter().cloned().map(|l| (l, Some(0))).collect();
        self.save_with_owners(&pairs)
    }

    /// Atomically persists `(lease, owner_uid)` records anchored to
    /// `self.boot_id` into `state/leases`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if CBOR encoding, writing, fsyncing, or
    /// renaming fails.
    pub fn save_with_owners(&self, leases: &[OwnedLease]) -> Result<(), CacheDaemonError> {
        let encoded = encode_leases(&self.boot_id, leases)?;
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("leases.{}.{seq:016x}.tmp", std::process::id());

        let fd = openat(
            self.state_dir.as_fd(),
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|errno| CacheDaemonError::Io {
            operation: "create temporary leases file",
            source: errno.into(),
        })?;

        let write_result = (|| -> Result<(), CacheDaemonError> {
            let mut file = File::from(fd);
            file.write_all(&encoded)
                .map_err(|source| CacheDaemonError::Io {
                    operation: "write temporary leases file",
                    source,
                })?;
            fsync(&file).map_err(|errno| CacheDaemonError::Io {
                operation: "fsync temporary leases file",
                source: errno.into(),
            })?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = unlinkat(self.state_dir.as_fd(), &tmp_name, AtFlags::empty());
            return Err(err);
        }

        if let Err(errno) = renameat(
            self.state_dir.as_fd(),
            &tmp_name,
            self.state_dir.as_fd(),
            LEASE_FILE_NAME,
        ) {
            let _ = unlinkat(self.state_dir.as_fd(), &tmp_name, AtFlags::empty());
            return Err(CacheDaemonError::Io {
                operation: "rename temporary leases file over state/leases",
                source: errno.into(),
            });
        }

        fsync(self.state_dir.as_fd()).map_err(|errno| CacheDaemonError::Io {
            operation: "fsync state directory",
            source: errno.into(),
        })?;

        Ok(())
    }
}

fn encode_leases(boot_id: &str, leases: &[OwnedLease]) -> Result<Vec<u8>, CacheDaemonError> {
    let encoded_items = leases
        .iter()
        .map(|(lease, owner_uid)| {
            let keys = lease
                .keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            let owner_val = match owner_uid {
                Some(uid) => CborValue::Array(vec![CborValue::Uint(u64::from(*uid))]),
                None => CborValue::Array(Vec::new()),
            };
            CborValue::Array(vec![
                CborValue::Uint(lease.id),
                CborValue::Array(keys),
                CborValue::Uint(lease.expiry),
                CborValue::Uint(u64::from(lease.released)),
                owner_val,
            ])
        })
        .collect();
    let root = CborValue::Array(vec![
        CborValue::Uint(LEASE_SCHEMA_VERSION),
        CborValue::Text(boot_id.as_bytes().to_vec()),
        CborValue::Array(encoded_items),
    ]);
    Ok(encode(&root)?)
}

fn decode_leases(bytes: &[u8]) -> Result<(Option<String>, Vec<OwnedLease>), CacheDaemonError> {
    let value = decode(bytes)?;
    let top = value
        .as_array()
        .ok_or_else(|| CacheDaemonError::IntegrityFailed {
            detail: "state/leases root must be a CBOR array".to_owned(),
        })?;
    let version = top.first().and_then(CborValue::as_uint).ok_or_else(|| {
        CacheDaemonError::IntegrityFailed {
            detail: "state/leases missing schema version".to_owned(),
        }
    })?;
    let (boot_id, items_val) = match (version, top.len()) {
        (LEASE_SCHEMA_VERSION, 3) => {
            let bid = top[1].read_utf8_text().map(str::to_owned).map_err(|_| {
                CacheDaemonError::IntegrityFailed {
                    detail: "state/leases boot_id must be valid UTF-8 text".to_owned(),
                }
            })?;
            (Some(bid), &top[2])
        }
        (LEASE_SCHEMA_VERSION_V2, 3) => {
            // Legacy v2 lease records lacked owner_uid; discard fail-closed.
            return Ok((None, Vec::new()));
        }
        (LEASE_SCHEMA_VERSION_LEGACY, 2) => return Ok((None, Vec::new())),
        _ => {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: "unsupported state/leases schema version or shape".to_owned(),
            });
        }
    };
    let items = items_val
        .as_array()
        .ok_or_else(|| CacheDaemonError::IntegrityFailed {
            detail: "state/leases entries must be a CBOR array".to_owned(),
        })?;

    let expected_fields = 5;
    let mut leases = Vec::with_capacity(items.len());
    for item in items {
        let fields = item
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease record must be a CBOR array".to_owned(),
            })?;
        if fields.len() != expected_fields {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: format!("lease record must have exactly {expected_fields} fields"),
            });
        }
        let id = fields[0]
            .as_uint()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease id must be uint".to_owned(),
            })?;
        let raw_keys = fields[1]
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease keys must be array".to_owned(),
            })?;
        let mut keys = Vec::with_capacity(raw_keys.len());
        for raw_key in raw_keys {
            let key_bytes =
                raw_key
                    .as_bytes()
                    .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                        detail: "lease key must be bytes".to_owned(),
                    })?;
            let digest =
                Digest::try_from(key_bytes).map_err(|_| CacheDaemonError::IntegrityFailed {
                    detail: "lease key must be 32 bytes".to_owned(),
                })?;
            keys.push(digest);
        }
        let expiry = fields[2]
            .as_uint()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease expiry must be uint".to_owned(),
            })?;
        let released = match fields[3].as_uint() {
            Some(0) => false,
            Some(1) => true,
            _ => {
                return Err(CacheDaemonError::IntegrityFailed {
                    detail: "lease released flag must be 0 or 1".to_owned(),
                });
            }
        };
        let opt_arr = fields[4]
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease owner_uid must be a 0- or 1-element CBOR array".to_owned(),
            })?;
        let owner_uid = match opt_arr {
            // Drop legacy ownerless v3 records fail-closed instead of granting
            // wildcard access to every authorized reader UID.
            [] => continue,
            [val] => {
                let raw = val
                    .as_uint()
                    .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                        detail: "lease owner_uid element must be uint".to_owned(),
                    })?;
                let uid = u32::try_from(raw).map_err(|_| CacheDaemonError::IntegrityFailed {
                    detail: "lease owner_uid exceeds u32".to_owned(),
                })?;
                Some(uid)
            }
            _ => {
                return Err(CacheDaemonError::IntegrityFailed {
                    detail: "lease owner_uid must be a 0- or 1-element CBOR array".to_owned(),
                });
            }
        };
        leases.push((
            Lease {
                id,
                keys,
                expiry,
                released,
            },
            owner_uid,
        ));
    }
    Ok((boot_id, leases))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_store_round_trips_atomically_and_discards_prior_boot() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_boot_id(dir.path(), "boot-a".to_owned())
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert!(
            store
                .load()
                .unwrap_or_else(|e| panic!("load empty: {e}"))
                .is_empty()
        );

        let leases = vec![
            Lease {
                id: 1,
                keys: vec![Digest::new([0x11; 32]), Digest::new([0x22; 32])],
                expiry: 500,
                released: false,
            },
            Lease {
                id: 2,
                keys: vec![Digest::new([0x33; 32])],
                expiry: 250,
                released: true,
            },
        ];
        store.save(&leases).unwrap_or_else(|e| panic!("save: {e}"));
        let loaded = store.load().unwrap_or_else(|e| panic!("load: {e}"));
        assert_eq!(loaded, leases);

        // After host reboot (new kernel boot_id), stale CLOCK_BOOTTIME leases are discarded.
        let after_reboot = LeaseStore::open_with_boot_id(dir.path(), "boot-b".to_owned())
            .unwrap_or_else(|e| panic!("open after reboot: {e}"));
        let reloaded = after_reboot
            .load()
            .unwrap_or_else(|e| panic!("load after reboot: {e}"));
        assert!(reloaded.is_empty());
    }

    #[test]
    fn lease_store_sweeps_stale_tmp_files_and_persists_owner_uid() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_boot_id(dir.path(), "boot-x".to_owned())
            .unwrap_or_else(|e| panic!("open: {e}"));
        let stale_tmp = dir.path().join("state/leases.9999.0000000000000001.tmp");
        assert!(fs::write(&stale_tmp, b"partial-write").is_ok());
        assert!(stale_tmp.exists());

        let owned = vec![(
            Lease {
                id: 7,
                keys: vec![Digest::new([0x44; 32])],
                expiry: 900,
                released: false,
            },
            Some(1000u32),
        )];
        store
            .save_with_owners(&owned)
            .unwrap_or_else(|e| panic!("save_with_owners: {e}"));

        let loaded = store
            .load_with_owners()
            .unwrap_or_else(|e| panic!("load_with_owners: {e}"));
        assert_eq!(loaded, owned);
        assert!(
            !stale_tmp.exists(),
            "stale leases.*.tmp must be swept on load"
        );
    }

    #[test]
    fn lease_store_discards_legacy_v2_and_ownerless_v3_records() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let store = LeaseStore::open_with_boot_id(dir.path(), "boot-z".to_owned())
            .unwrap_or_else(|e| panic!("open: {e}"));

        // Legacy v2 file (no owner_uid field) must be discarded fail-closed.
        let v2 = CborValue::Array(vec![
            CborValue::Uint(LEASE_SCHEMA_VERSION_V2),
            CborValue::Text(b"boot-z".to_vec()),
            CborValue::Array(vec![CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Array(vec![CborValue::Bytes(vec![0x55; 32])]),
                CborValue::Uint(999),
                CborValue::Uint(0),
            ])]),
        ]);
        let v2_bytes = encode(&v2).unwrap_or_else(|e| panic!("encode v2: {e}"));
        fs::write(dir.path().join("state/leases"), v2_bytes)
            .unwrap_or_else(|e| panic!("write v2: {e}"));
        assert!(
            store
                .load_with_owners()
                .unwrap_or_else(|e| panic!("load v2: {e}"))
                .is_empty()
        );

        // v3 file containing one ownerless record and one owned record keeps
        // only the owned record.
        let owned = vec![
            (
                Lease {
                    id: 10,
                    keys: vec![Digest::new([0x66; 32])],
                    expiry: 500,
                    released: false,
                },
                None,
            ),
            (
                Lease {
                    id: 11,
                    keys: vec![Digest::new([0x77; 32])],
                    expiry: 500,
                    released: false,
                },
                Some(424u32),
            ),
        ];
        store
            .save_with_owners(&owned)
            .unwrap_or_else(|e| panic!("save mixed: {e}"));
        let loaded = store
            .load_with_owners()
            .unwrap_or_else(|e| panic!("load mixed: {e}"));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0.id, 11);
        assert_eq!(loaded[0].1, Some(424));
    }
}
