//! Producer mutations for the registry's `store/` realisation graph.
//!
//! Consumer reads and verification types (`StoreMap`, `TrustContext`,
//! `Realisation`, `NarBytes`, `DepEdge`) live in
//! [`aos_registry_client::registry::store`] and are re-exported here alongside
//! the producer mutators [`upsert_realisation`] and [`remove_realisations`].

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};

pub use aos_registry_client::registry::store::*;

const MAX_STORE_RECORD_BYTES: usize = 4 * 1024 * 1024;

/// Outcome of [`upsert_realisation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// The path had no record; one was created with this realisation.
    Created,
    /// An identical realisation was already present; nothing changed.
    AlreadyPresent,
    /// A new realisation was added alongside existing ones (`bless` set).
    Blessed,
    /// The path is mapped to different content and `bless` was not set;
    /// nothing was written. Carries the existing realisations for diagnostics.
    Conflict(Vec<Realisation>),
}

/// Insert a realisation for `ia_hash` into the registry's `store/` graph.
///
/// An identical realisation is a no-op. A realisation that differs from what
/// is recorded is only added when `bless` is explicitly set; otherwise the
/// conflict is reported and the file is left untouched.
///
/// # Errors
///
/// Returns an error if the record file cannot be read, parsed, or written, or
/// if `ia_hash` cannot be sharded.
pub fn upsert_realisation(
    registry_dir: &Path,
    ia_hash: &str,
    mut realisation: Realisation,
    bless: bool,
) -> Result<UpsertOutcome> {
    let path = entry_path(registry_dir, ia_hash)?;
    let mut entry = if let Some(content) =
        crate::fs_io::read_bounded_utf8_optional(&path, MAX_STORE_RECORD_BYTES)
            .with_context(|| format!("reading store record {}", path.display()))?
    {
        parse_entry(&content).with_context(|| format!("parsing store record {}", path.display()))?
    } else {
        StoreEntry::default()
    };

    realisation.deps.sort();
    realisation.deps.dedup();

    if entry.realisations.contains(&realisation) {
        return Ok(UpsertOutcome::AlreadyPresent);
    }
    let outcome = if entry.realisations.is_empty() {
        UpsertOutcome::Created
    } else {
        let same_bytes = entry.realisations.iter().any(|r| r.nar == realisation.nar);
        if !same_bytes && !bless {
            return Ok(UpsertOutcome::Conflict(entry.realisations.clone()));
        }
        UpsertOutcome::Blessed
    };
    entry.realisations.push(realisation);

    write_entry(&path, &entry)?;
    Ok(outcome)
}

/// Remove one realisation (by CA hash, or all when `ca` is `None`).
///
/// Returns `true` when something was removed. Removing the last realisation
/// removes the record file.
///
/// # Errors
///
/// Returns an error if the record file cannot be read, parsed, written, or
/// removed, or if `ia_hash` cannot be sharded.
pub fn remove_realisations(registry_dir: &Path, ia_hash: &str, ca: Option<&str>) -> Result<bool> {
    let path = entry_path(registry_dir, ia_hash)?;
    let Some(content) = crate::fs_io::read_bounded_utf8_optional(&path, MAX_STORE_RECORD_BYTES)
        .with_context(|| format!("reading store record {}", path.display()))?
    else {
        return Ok(false);
    };
    let mut entry = parse_entry(&content)
        .with_context(|| format!("parsing store record {}", path.display()))?;

    let before = entry.realisations.len();
    match ca {
        None => entry.realisations.clear(),
        Some(target) => {
            let target = target.strip_prefix("sha256:").unwrap_or(target);
            entry
                .realisations
                .retain(|r| r.ca.as_deref() != Some(target));
        }
    }
    if entry.realisations.len() == before {
        return Ok(false);
    }

    if entry.realisations.is_empty() {
        std::fs::remove_file(&path)
            .with_context(|| format!("removing empty store record {}", path.display()))?;
    } else {
        write_entry(&path, &entry)?;
    }
    Ok(true)
}

/// Race-free, deduplicated in-memory batch writer for `store/` realisation
/// records during concurrent release authoring.
///
/// Concurrent package entries share heavily overlapping Nix closures (such as
/// libc, shells, and libraries). Reading and rewriting the same
/// `store/<shard>/<ia_hash>` file from multiple workers would both race on
/// read-modify-write and perform redundant disk I/O. [`StoreGraphBatch`] loads
/// each existing record once on first access, merges realisations in memory
/// with identical conflict detection to [`upsert_realisation`], and flushes
/// each modified shard file atomically once when [`Self::flush`] is called.
#[derive(Debug, Default)]
pub struct StoreGraphBatch {
    entries: Mutex<HashMap<String, BatchStoreRecord>>,
}

#[derive(Debug)]
struct BatchStoreRecord {
    entry: StoreEntry,
    dirty: bool,
}

impl StoreGraphBatch {
    /// Creates an empty store-graph batch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `realisation` for `ia_hash` into the in-memory batch, loading
    /// any existing on-disk record from `registry_dir` once on first access.
    ///
    /// # Errors
    ///
    /// Returns an error when `ia_hash` cannot be sharded or an existing
    /// on-disk store record cannot be read or parsed.
    pub fn upsert_realisation(
        &self,
        registry_dir: &Path,
        ia_hash: &str,
        mut realisation: Realisation,
        bless: bool,
    ) -> Result<UpsertOutcome> {
        // Validate sharding up front so malformed hashes never enter the cache.
        let path = entry_path(registry_dir, ia_hash)?;
        realisation.deps.sort();
        realisation.deps.dedup();

        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = match entries.entry(ia_hash.to_owned()) {
            std::collections::hash_map::Entry::Occupied(occupied) => occupied.into_mut(),
            std::collections::hash_map::Entry::Vacant(vacant) => {
                let entry = if let Some(content) =
                    crate::fs_io::read_bounded_utf8_optional(&path, MAX_STORE_RECORD_BYTES)
                        .with_context(|| format!("reading store record {}", path.display()))?
                {
                    parse_entry(&content)
                        .with_context(|| format!("parsing store record {}", path.display()))?
                } else {
                    StoreEntry::default()
                };
                vacant.insert(BatchStoreRecord {
                    entry,
                    dirty: false,
                })
            }
        };

        if record.entry.realisations.contains(&realisation) {
            return Ok(UpsertOutcome::AlreadyPresent);
        }
        let outcome = if record.entry.realisations.is_empty() {
            UpsertOutcome::Created
        } else {
            let same_bytes = record
                .entry
                .realisations
                .iter()
                .any(|existing| existing.nar == realisation.nar);
            if !same_bytes && !bless {
                return Ok(UpsertOutcome::Conflict(record.entry.realisations.clone()));
            }
            UpsertOutcome::Blessed
        };
        record.entry.realisations.push(realisation);
        record.dirty = true;
        Ok(outcome)
    }

    /// Writes every modified `store/<shard>/<ia_hash>` record atomically once
    /// in sorted hash order and clears dirty flags.
    ///
    /// # Errors
    ///
    /// Returns an error if any shard path cannot be derived or atomically
    /// written.
    pub fn flush(&self, registry_dir: &Path) -> Result<usize> {
        let mut dirty = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut dirty = Vec::new();
            for (ia_hash, record) in entries.iter_mut() {
                if record.dirty {
                    dirty.push((ia_hash.clone(), record.entry.clone()));
                    record.dirty = false;
                }
            }
            dirty
        };
        dirty.sort_by(|left, right| left.0.cmp(&right.0));

        let count = dirty.len();
        for (ia_hash, entry) in dirty {
            let path = entry_path(registry_dir, &ia_hash)?;
            write_entry(&path, &entry)?;
        }
        Ok(count)
    }
}

fn write_entry(path: &Path, entry: &StoreEntry) -> Result<()> {
    let serialized = serialize_entry(entry);
    aos_fs::write_atomic(
        path,
        serialized.as_bytes(),
        aos_fs::AtomicWriteOptions::new()
            .mode(0o644)
            .create_parents(true),
    )
    .with_context(|| format!("writing store record {}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const D_A: &str = "1b8m6vizwgzrbq6ks7yk3pnjnj91xbcrz0v6dyqgxqkj3ka2lkfy";
    const D_B: &str = "0c7n5whyvfyqap5jr6xj21mimi80wabqy9v5cxpfwpji2j91kjcx";
    const D_C: &str = "47xzgayn52idl4q3660qphz1wibz372fiv3q7jz8k7njhsdsfiwv";

    fn nar(d: &str, size: u64) -> NarBytes {
        NarBytes {
            sha256_nix32: d.to_string(),
            size,
        }
    }

    #[test]
    fn upsert_load_roundtrip_and_conflict() {
        let tmp = TempDir::new().unwrap();
        let ia = "r4q1m2kp8v3x";
        let r1 = Realisation {
            nar: nar(D_A, 10),
            ca: Some(D_C.to_string()),
            deps: vec![],
        };

        assert_eq!(
            upsert_realisation(tmp.path(), ia, r1.clone(), false).unwrap(),
            UpsertOutcome::Created
        );
        assert_eq!(
            upsert_realisation(tmp.path(), ia, r1.clone(), false).unwrap(),
            UpsertOutcome::AlreadyPresent
        );

        let r1_bad = Realisation {
            nar: nar(D_B, 11),
            ca: Some(D_C.to_string()),
            deps: vec![],
        };
        assert!(matches!(
            upsert_realisation(tmp.path(), ia, r1_bad.clone(), false).unwrap(),
            UpsertOutcome::Conflict(_)
        ));
        assert_eq!(
            upsert_realisation(tmp.path(), ia, r1_bad, true).unwrap(),
            UpsertOutcome::Blessed
        );

        let r2 = Realisation {
            nar: nar(D_A, 10),
            ca: Some(D_A.to_string()),
            deps: vec![],
        };
        assert_eq!(
            upsert_realisation(tmp.path(), ia, r2, false).unwrap(),
            UpsertOutcome::Blessed
        );

        let map = StoreMap::load(tmp.path()).unwrap();
        assert!(map.is_present());
        assert_eq!(map.len(), 1);
        assert!(tmp.path().join(STORE_DIR).join("r4").join(ia).exists());
        assert_eq!(map.get(ia).unwrap().realisations.len(), 3);
    }

    #[test]
    fn upsert_treats_reordered_dependency_edges_as_identical() {
        let tmp = TempDir::new().unwrap();
        let ia = "r4q1m2kp8v3x";
        let dependency_a = DepEdge {
            dep_ia: "a4q1m2kp8v3x".to_string(),
            dep_ca: None,
        };
        let dependency_b = DepEdge {
            dep_ia: "b4q1m2kp8v3x".to_string(),
            dep_ca: Some(D_C.to_string()),
        };
        let first = Realisation {
            nar: nar(D_A, 10),
            ca: None,
            deps: vec![dependency_b.clone(), dependency_a.clone()],
        };

        assert_eq!(
            upsert_realisation(tmp.path(), ia, first, false).unwrap(),
            UpsertOutcome::Created
        );
        let path = entry_path(tmp.path(), ia).unwrap();
        let before = std::fs::read(&path).unwrap();

        let reordered_with_duplicate = Realisation {
            nar: nar(D_A, 10),
            ca: None,
            deps: vec![dependency_a.clone(), dependency_b, dependency_a],
        };
        assert_eq!(
            upsert_realisation(tmp.path(), ia, reordered_with_duplicate, false).unwrap(),
            UpsertOutcome::AlreadyPresent
        );
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn remove_revokes_and_cleans_up() {
        let tmp = TempDir::new().unwrap();
        let ia = "r4q1m2kp8v3x";
        upsert_realisation(
            tmp.path(),
            ia,
            Realisation {
                nar: nar(D_A, 10),
                ca: Some(D_C.to_string()),
                deps: vec![],
            },
            false,
        )
        .unwrap();
        upsert_realisation(
            tmp.path(),
            ia,
            Realisation {
                nar: nar(D_B, 20),
                ca: Some(D_A.to_string()),
                deps: vec![],
            },
            true,
        )
        .unwrap();

        assert!(remove_realisations(tmp.path(), ia, Some(&format!("sha256:{D_C}"))).unwrap());
        let map = StoreMap::load(tmp.path()).unwrap();
        assert_eq!(map.get(ia).unwrap().realisations.len(), 1);

        assert!(remove_realisations(tmp.path(), ia, None).unwrap());
        assert!(!tmp.path().join(STORE_DIR).join("r4").join(ia).exists());
        assert!(!remove_realisations(tmp.path(), ia, None).unwrap());
    }

    #[test]
    fn concurrent_store_graph_batch_with_overlapping_closures_is_race_free_and_deterministic() {
        let seq_dir = TempDir::new().unwrap();
        let par_dir = TempDir::new().unwrap();

        let shared_hashes: Vec<String> = (0..8)
            .map(|i| format!("{i:02}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
            .collect();
        let pkg_hashes: Vec<String> = (0..16)
            .map(|i| format!("{:02}bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", i + 20))
            .collect();

        // Build identical sequential baseline using direct `upsert_realisation`.
        for (pkg_idx, pkg_hash) in pkg_hashes.iter().enumerate() {
            let pkg_deps: Vec<DepEdge> = shared_hashes
                .iter()
                .map(|dep| DepEdge {
                    dep_ia: dep.clone(),
                    dep_ca: None,
                })
                .collect();
            upsert_realisation(
                seq_dir.path(),
                pkg_hash,
                Realisation {
                    nar: nar(D_A, 100 + pkg_idx as u64),
                    ca: Some(D_C.to_string()),
                    deps: pkg_deps,
                },
                false,
            )
            .unwrap();
            for (dep_idx, dep_hash) in shared_hashes.iter().enumerate() {
                // Mix IA-only and CA realisations for the same shared dep NAR
                // across workers to mirror root vs transitive closure writes.
                let ca = (pkg_idx == dep_idx).then(|| D_C.to_string());
                upsert_realisation(
                    seq_dir.path(),
                    dep_hash,
                    Realisation {
                        nar: nar(D_B, 50 + dep_idx as u64),
                        ca,
                        deps: vec![],
                    },
                    false,
                )
                .unwrap();
            }
        }

        // Run all 16 packages concurrently into one shared `StoreGraphBatch`.
        let batch = StoreGraphBatch::new();
        std::thread::scope(|scope| {
            for (pkg_idx, pkg_hash) in pkg_hashes.iter().enumerate() {
                let batch = &batch;
                let shared_hashes = &shared_hashes;
                let par_path = par_dir.path();
                scope.spawn(move || {
                    let mut pkg_deps: Vec<DepEdge> = shared_hashes
                        .iter()
                        .map(|dep| DepEdge {
                            dep_ia: dep.clone(),
                            dep_ca: None,
                        })
                        .collect();
                    if pkg_idx % 2 == 1 {
                        pkg_deps.reverse();
                    }
                    batch
                        .upsert_realisation(
                            par_path,
                            pkg_hash,
                            Realisation {
                                nar: nar(D_A, 100 + pkg_idx as u64),
                                ca: Some(D_C.to_string()),
                                deps: pkg_deps,
                            },
                            false,
                        )
                        .unwrap();
                    for (dep_idx, dep_hash) in shared_hashes.iter().enumerate() {
                        let ca = (pkg_idx == dep_idx).then(|| D_C.to_string());
                        batch
                            .upsert_realisation(
                                par_path,
                                dep_hash,
                                Realisation {
                                    nar: nar(D_B, 50 + dep_idx as u64),
                                    ca,
                                    deps: vec![],
                                },
                                false,
                            )
                            .unwrap();
                    }
                });
            }
        });
        let flushed = batch.flush(par_dir.path()).unwrap();
        assert_eq!(flushed, pkg_hashes.len() + shared_hashes.len());

        // Second flush is a clean no-op.
        assert_eq!(batch.flush(par_dir.path()).unwrap(), 0);

        // Every single shard file must be byte-for-byte identical to sequential.
        for ia in pkg_hashes.iter().chain(shared_hashes.iter()) {
            let seq_file = entry_path(seq_dir.path(), ia).unwrap();
            let par_file = entry_path(par_dir.path(), ia).unwrap();
            assert_eq!(
                std::fs::read(&par_file).unwrap(),
                std::fs::read(&seq_file).unwrap(),
                "store shard mismatch for {ia}"
            );
        }

        // Conflicting NAR for a shared hash must still fail closed.
        let conflict = batch
            .upsert_realisation(
                par_dir.path(),
                &shared_hashes[0],
                Realisation {
                    nar: nar(D_A, 999),
                    ca: None,
                    deps: vec![],
                },
                false,
            )
            .unwrap();
        assert!(matches!(conflict, UpsertOutcome::Conflict(_)));
    }
}
