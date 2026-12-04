//! Durable canonical-CBOR persistence for `state/leases`, anchored to the
//! Linux kernel boot ID (`/proc/sys/kernel/random/boot_id`).
//!
//! # On-disk format
//!
//! ```text
//! state/leases = [version(uint = 2), boot_id(text), [lease, ...]]
//! lease        = [id(uint), [key(bytes32), ...], expiry(uint), released(uint 0|1)]
//! ```
//!
//! Lease expiries are `CLOCK_BOOTTIME` timestamps which reset to zero across
//! host reboots. Persisting the kernel boot ID alongside the lease table
//! allows startup recovery to discard leases recorded on a previous boot so
//! stale expiries can never wedge eviction for months.
//!
//! Every update writes a fresh temporary file under `state/`, calls `fsync` on
//! the file, atomically renames it over `state/leases`, and calls `fsync` on
//! the `state/` directory before answering the lease RPC.

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, fsync, mkdirat, openat, renameat, unlinkat};
use rustix::io::Errno;
use terrane_cbor::{CborValue, decode, encode};
use terrane_core::base::Digest;
use terrane_host_model::cache::Lease;
use terrane_host_model::seal::Dir;

use crate::error::CacheDaemonError;

const LEASE_SCHEMA_VERSION_LEGACY: u64 = 1;
const LEASE_SCHEMA_VERSION: u64 = 2;
const LEASE_FILE_NAME: &str = "leases";
const PROC_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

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

    /// Loads the durable lease table from `state/leases`, returning an empty
    /// vector if no lease file exists yet or if the persisted leases belong to
    /// a different kernel boot (or legacy v1 un-anchored file).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError::Io`] or [`CacheDaemonError::Cbor`] /
    /// [`CacheDaemonError::IntegrityFailed`] if the file exists but is unreadable
    /// or malformed.
    pub fn load(&self) -> Result<Vec<Lease<Digest>>, CacheDaemonError> {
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
                    "discarding legacy v1 state/leases lacking boot_id"
                );
                Ok(Vec::new())
            }
        }
    }

    /// Atomically persists `leases` anchored to `self.boot_id` into
    /// `state/leases` (`temp` + `fsync` + `rename` + `fsync(state/)`).
    ///
    /// # Errors
    ///
    /// Returns [`CacheDaemonError`] if CBOR encoding, writing, fsyncing, or
    /// renaming fails.
    pub fn save(&self, leases: &[Lease<Digest>]) -> Result<(), CacheDaemonError> {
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

fn encode_leases(boot_id: &str, leases: &[Lease<Digest>]) -> Result<Vec<u8>, CacheDaemonError> {
    let encoded_items = leases
        .iter()
        .map(|lease| {
            let keys = lease
                .keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            CborValue::Array(vec![
                CborValue::Uint(lease.id),
                CborValue::Array(keys),
                CborValue::Uint(lease.expiry),
                CborValue::Uint(u64::from(lease.released)),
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

fn decode_leases(bytes: &[u8]) -> Result<(Option<String>, Vec<Lease<Digest>>), CacheDaemonError> {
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
        (LEASE_SCHEMA_VERSION_LEGACY, 2) => (None, &top[1]),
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

    let mut leases = Vec::with_capacity(items.len());
    for item in items {
        let fields = item
            .as_array()
            .ok_or_else(|| CacheDaemonError::IntegrityFailed {
                detail: "lease record must be a 4-element CBOR array".to_owned(),
            })?;
        if fields.len() != 4 {
            return Err(CacheDaemonError::IntegrityFailed {
                detail: "lease record must have exactly 4 fields".to_owned(),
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
        leases.push(Lease {
            id,
            keys,
            expiry,
            released,
        });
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
}
