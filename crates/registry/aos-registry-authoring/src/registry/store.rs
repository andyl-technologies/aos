//! Producer mutations for the registry's `store/` realisation graph.
//!
//! Consumer reads and verification types (`StoreMap`, `TrustContext`,
//! `Realisation`, `NarBytes`, `DepEdge`) live in
//! [`aos_registry_client::registry::store`] and are re-exported here alongside
//! the producer mutators [`upsert_realisation`] and [`remove_realisations`].

use std::path::Path;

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
}
