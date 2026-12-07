//! The `store/` realisation graph: blessed bytes, content addresses, and
//! dependency edges for every published store path.
//!
//! A registry's signed tree names store paths by their input-addressed (IA)
//! hashes, which promise *how* a path was built but not *what bits* it
//! contains. The `store/` graph closes that gap: one file per IA
//! store path records, for every blessed build, its exact NAR bytes, its
//! content-addressed (CA) realisation, and the realisations of its direct
//! dependencies. The node is a Nix-style realisation, so the realisation
//! graph *is* the closure graph - content addresses on the nodes, dependency
//! CA pins on the edges - and a consumer validates exact bytes against signed
//! data instead of trusting cache-served narinfos.
//!
//! # Layout
//!
//! One file per IA store path, named by the IA hash, sharded git-style:
//!
//! ```text
//! store/<first-2-of-ia>/<ia-hash>
//! ```
//!
//! # File format
//!
//! A sequence of realisation records. A header line (`ca:`/`nar:`) starts a
//! record; `ia:` lines are its dependency edges:
//!
//! ```text
//! ca:sha256:<ca-hash> nar:sha256:<nar-hash>:<size>
//!   ia:sha256:<dep-ia>/ca:sha256:<dep-ca>
//!   ia:sha256:<dep-ia>/ca:sha256:<dep-ca>
//! ```
//!
//! An input-addressed-only path carries no content address - the header is
//! just the NAR and edges are bare IA hashes:
//!
//! ```text
//! nar:sha256:<nar-hash>:<size>
//!   ia:sha256:<dep-ia>
//! ```
//!
//! The token prefix (`ca:`/`nar:` vs `ia:`) disambiguates header from edge, so
//! indentation is conventional, not significant. Blank/whitespace-only lines
//! and trailing whitespace are ignored; `#` starts a comment. All hashes are
//! nixbase32 SHA-256; the path's own IA hash is the filename, not repeated.
//!
//! [`StoreMap`] is the consumer read model (loaded with the registry cache);
//! producer mutators (`upsert_realisation` / `remove_realisations`) live in
//! `aos-registry-authoring`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

pub use aos_registry_format::store::{
    DepEdge, NarBytes, Realisation, STORE_DIR, StoreEntry, normalize_digest, parse_entry,
    serialize_entry, shard,
};

/// Absolute path of the `store/` file for `ia_hash` under `registry_dir`.
///
/// # Errors
///
/// Returns an error if `ia_hash` cannot be sharded (see [`shard`]).
pub fn entry_path(registry_dir: &Path, ia_hash: &str) -> Result<PathBuf> {
    Ok(registry_dir
        .join(STORE_DIR)
        .join(shard(ia_hash)?)
        .join(ia_hash))
}

// ---------------------------------------------------------------------------
// Consumer read model
// ---------------------------------------------------------------------------

/// The loaded realisation graph of one registry.
///
/// Distinguishes "the registry publishes no graph at all" (legacy;
/// [`StoreMap::is_present`] is `false`) from "the graph exists but has no
/// record for a hash" (malformed or downgrade-stripped - a hard failure when
/// enforcement is on).
#[derive(Debug, Default)]
pub struct StoreMap {
    entries: BTreeMap<String, StoreEntry>,
    present: bool,
}

impl StoreMap {
    /// Load the full graph from a registry's `store/` directory.
    ///
    /// A missing `store/` directory yields an absent map. The filename of
    /// each `store/<prefix>/<ia>` file is its key, and must live under the
    /// shard its hash maps to (a misfiled record would be consumer-trusted
    /// but invisible to producer mutations, so it is rejected).
    ///
    /// # Errors
    ///
    /// Returns an error if the directory or a record file cannot be read, a
    /// record is malformed, or a file is misfiled relative to its shard.
    pub fn load(registry_dir: &Path) -> Result<Self> {
        let store_dir = registry_dir.join(STORE_DIR);
        if !store_dir.is_dir() {
            return Ok(Self::default());
        }

        let mut entries = BTreeMap::new();
        for shard_entry in std::fs::read_dir(&store_dir)
            .with_context(|| format!("reading {}", store_dir.display()))?
        {
            let shard_path = shard_entry?.path();
            if !shard_path.is_dir() {
                continue;
            }
            let shard_name = shard_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            for file_entry in std::fs::read_dir(&shard_path)
                .with_context(|| format!("reading {}", shard_path.display()))?
            {
                let path = file_entry?.path();
                if path.is_dir() {
                    continue;
                }
                let Some(ia) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if ia.starts_with('.') {
                    continue;
                }
                match shard(ia) {
                    Ok(expected) if expected == shard_name => {}
                    Ok(expected) => bail!(
                        "store record {} is misfiled; '{ia}' belongs in shard '{expected}'",
                        path.display(),
                    ),
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("invalid record name {}", path.display()));
                    }
                }
                let content = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading store record {}", path.display()))?;
                let entry = parse_entry(&content)
                    .with_context(|| format!("parsing store record {}", path.display()))?;
                entries.insert(ia.to_string(), entry);
            }
        }

        Ok(Self {
            entries,
            present: true,
        })
    }

    /// Reconstructs a closed graph retained from an authenticated release.
    ///
    /// Authentication of the supplied records belongs to the caller. This
    /// constructor checks canonical identities and requires every dependency
    /// edge to name a retained record; it never loads a mutable registry view.
    ///
    /// # Errors
    /// Returns an error for invalid hashes, empty records, or missing edges.
    pub fn from_authenticated_entries(entries: BTreeMap<String, StoreEntry>) -> Result<Self> {
        for (hash, entry) in &entries {
            shard(hash)?;
            anyhow::ensure!(
                !entry.realisations.is_empty(),
                "retained store record is empty"
            );
            for dependency in entry.dep_ias() {
                anyhow::ensure!(
                    entries.contains_key(&dependency),
                    "retained store graph is not closed"
                );
            }
        }
        Ok(Self {
            entries,
            present: true,
        })
    }

    /// Whether the registry publishes a `store/` graph at all.
    pub fn is_present(&self) -> bool {
        self.present
    }

    /// The record for an IA store-path hash, if published.
    pub fn get(&self, ia_hash: &str) -> Option<&StoreEntry> {
        self.entries.get(ia_hash)
    }

    /// Direct dependency IA hashes for a path (empty if absent or leaf).
    pub fn direct_deps(&self, ia_hash: &str) -> Vec<String> {
        self.entries
            .get(ia_hash)
            .map(StoreEntry::dep_ias)
            .unwrap_or_default()
    }

    /// Blessed NAR byte-sets for a path (empty if absent).
    pub fn blessed_nars(&self, ia_hash: &str) -> Vec<NarBytes> {
        self.entries
            .get(ia_hash)
            .map(StoreEntry::blessed_nars)
            .unwrap_or_default()
    }

    /// Every store-path hash reachable from `root` by walking dependency
    /// edges (root included), in no particular order.
    ///
    /// This is the **whole closure** the graph records — including anonymous,
    /// non-package members (system libraries, intermediate paths) — so it is
    /// the correct basis for trust enforcement and totality, which must cover
    /// every byte that gets imported, not just the published packages.
    pub fn reachable(&self, root: &str) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![root.to_string()];
        let mut out = Vec::new();
        while let Some(hash) = stack.pop() {
            if !seen.insert(hash.clone()) {
                continue;
            }
            stack.extend(self.direct_deps(&hash));
            out.push(hash);
        }
        out
    }

    /// Number of published store paths.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the graph has no records.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over `(ia_hash, entry)` in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &StoreEntry)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }
}

// ---------------------------------------------------------------------------
// Per-transaction trust context
// ---------------------------------------------------------------------------

/// Per-path blessed-bytes lookup for one install/upgrade transaction.
///
/// Each closure member is attributed to the registry that resolved it, and
/// trust decisions are made per path against *that* registry's graph - never
/// a cross-registry union. Enforcement is therefore per-source-registry:
///
/// - The path's registry publishes a graph → the path is **enforced**: a
///   missing record/`nar:` is a hard failure (a gap in a published graph is
///   indistinguishable from a stripping attack), independent of
///   what any *other* involved registry does.
/// - The path's registry publishes no graph (legacy) → the path falls back to
///   the unauthenticated narinfo hash with a warning.
///
/// Built via [`RegistrySet::trust_context`](crate::registry::RegistrySet::trust_context).
#[derive(Debug, Default)]
pub struct TrustContext<'a> {
    /// Member store-path hash → every registry graph that attributed it.
    ///
    /// A hash may be contributed by more than one registry (IA hashes are
    /// shared content). Tracking *all* of them - not a single last-write-wins
    /// slot - keeps enforcement from being disabled by a legacy (no-graph)
    /// registry that also carries a path a mapped registry blesses: presence
    /// is sticky across attributions.
    by_hash: BTreeMap<String, Vec<&'a StoreMap>>,
}

impl<'a> TrustContext<'a> {
    /// Create an empty context.
    pub fn new() -> Self {
        Self {
            by_hash: BTreeMap::new(),
        }
    }

    /// Attribute a closure-member store-path hash to a source registry's
    /// graph. Multiple registries may attribute the same hash.
    pub fn insert(&mut self, store_path_hash: String, map: &'a StoreMap) {
        self.by_hash.entry(store_path_hash).or_default().push(map);
    }

    /// Whether *any* registry that carries this path publishes a graph, so a
    /// missing record is a hard failure. Sticky: a legacy registry attributing
    /// the same hash cannot turn this off.
    pub fn enforced(&self, store_path_hash: &str) -> bool {
        self.by_hash
            .get(store_path_hash)
            .map(|maps| maps.iter().any(|m| m.is_present()))
            .unwrap_or(false)
    }

    /// Iterates over every store-path hash attributed to this transaction.
    ///
    /// Callers can use this closed set to constrain metadata discovery before
    /// downloading objects. Legacy registries contribute no hashes.
    pub fn attributed_hashes(&self) -> impl Iterator<Item = &str> {
        self.by_hash.keys().map(String::as_str)
    }

    /// The blessed NAR byte-sets for a path, unioned across the attributing
    /// registries that publish a graph. Empty when none maps it.
    pub fn blessed_nars(&self, store_path_hash: &str) -> Vec<NarBytes> {
        let mut out: Vec<NarBytes> = Vec::new();
        if let Some(maps) = self.by_hash.get(store_path_hash) {
            for map in maps {
                for nar in map.blessed_nars(store_path_hash) {
                    if !out.contains(&nar) {
                        out.push(nar);
                    }
                }
            }
        }
        out
    }

    /// Enforce closure totality: every member that any mapped
    /// registry carries must have a blessed NAR. Runs over the **whole
    /// closure**, not just downloaded members, so a stripped or partial graph
    /// fails loudly even when the gap falls on an already-local path.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first member with no blessed NAR.
    pub fn enforce_totality(&self) -> Result<()> {
        for hash in self.by_hash.keys() {
            if self.enforced(hash) && self.blessed_nars(hash).is_empty() {
                bail!(
                    "no store/ record for closure member {hash}; refusing to proceed \
                     (the registry may be malformed or its realisation graph stripped)"
                );
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // 52-char nixbase32 SHA-256 content digests (nar:/ca:).
    pub const D_A: &str = "1b8m6vizwgzrbq6ks7yk3pnjnj91xbcrz0v6dyqgxqkj3ka2lkfy";
    pub const D_B: &str = "0c7n5whyvfyqap5jr6xj21mimi80wabqy9v5cxpfwpji2j91kjcx";
    pub const D_C: &str = "47xzgayn52idl4q3660qphz1wibz372fiv3q7jz8k7njhsdsfiwv";
    // Store-path hashes (ia:, filenames) - short nixbase32, as in fixtures.
    const DEP_IA: &str = "r4q1m2kp8v3x";

    fn nar(d: &str, size: u64) -> NarBytes {
        NarBytes {
            sha256_nix32: d.to_string(),
            size,
        }
    }

    #[test]
    fn parse_ia_only_record() {
        let text = format!("nar:sha256:{D_A}:1024\n\tia:sha256:{DEP_IA}\n");
        let e = parse_entry(&text).unwrap();
        assert_eq!(e.realisations.len(), 1);
        assert_eq!(e.realisations[0].nar, nar(D_A, 1024));
        assert!(e.realisations[0].ca.is_none());
        assert_eq!(e.realisations[0].deps.len(), 1);
        assert_eq!(e.realisations[0].deps[0].dep_ia, DEP_IA);
        assert!(e.realisations[0].deps[0].dep_ca.is_none());
        assert_eq!(e.dep_ias(), vec![DEP_IA.to_string()]);
    }

    #[test]
    fn parse_ca_record_with_pinned_edges_and_comments() {
        let text = format!(
            "# header comment\n\
             ca:sha256:{D_C} nar:sha256:{D_A}:1024   # the build\n\
             \tia:sha256:{DEP_IA}/ca:sha256:{D_A}\n\
             \n\
             ca:sha256:{D_A} nar:sha256:{D_B}:1088\n\
             \tia:sha256:{DEP_IA}/ca:sha256:{D_C}\n"
        );
        let e = parse_entry(&text).unwrap();
        assert_eq!(e.realisations.len(), 2);
        let r0 = &e.realisations[0];
        assert_eq!(r0.ca.as_deref(), Some(D_C));
        assert_eq!(r0.nar, nar(D_A, 1024));
        assert_eq!(r0.deps[0].dep_ia, DEP_IA);
        assert_eq!(r0.deps[0].dep_ca.as_deref(), Some(D_A));
        // Round-trip (sorted).
        let reparsed = parse_entry(&serialize_entry(&e)).unwrap();
        let mut sorted = e.clone();
        sorted.realisations.sort();
        assert_eq!(reparsed, sorted);
    }

    #[test]
    fn parse_rejects_edge_without_header() {
        let text = format!("\tia:sha256:{DEP_IA}\n");
        assert!(parse_entry(&text).is_err());
    }

    #[test]
    fn parse_rejects_bad_tokens() {
        assert!(parse_entry("nar:sha256:short:1\n").is_err());
        assert!(parse_entry(&format!("nar:md5:{D_A}:1\n")).is_err());
        assert!(parse_entry(&format!("nar:sha256:{D_A}:notanumber\n")).is_err());
        assert!(parse_entry("bogus:token\n").is_err());
    }

    #[test]
    fn shard_takes_two_nixbase32_chars() {
        assert_eq!(shard("r4q1m2kp8v3x").unwrap(), "r4");
        assert!(shard("r").is_err()); // too short
        assert!(shard("Euppercase").is_err()); // 'E'/'u' are not nixbase32
        assert!(shard("hello000000000000").is_err()); // 'e'/'o' are not nixbase32
        assert!(shard("../escape").is_err()); // path traversal
        assert!(shard("a/b").is_err());
    }

    #[test]
    fn load_rejects_misfiled_record() {
        let tmp = TempDir::new().unwrap();
        // Write a record under the wrong shard.
        let wrong = tmp.path().join(STORE_DIR).join("zz");
        std::fs::create_dir_all(&wrong).unwrap();
        std::fs::write(wrong.join("r4q1m2kp8v3x"), format!("nar:sha256:{D_A}:1\n")).unwrap();
        assert!(
            StoreMap::load(tmp.path())
                .unwrap_err()
                .to_string()
                .contains("misfiled")
        );
    }

    #[test]
    fn absent_dir_is_not_present() {
        let tmp = TempDir::new().unwrap();
        let map = StoreMap::load(tmp.path()).unwrap();
        assert!(!map.is_present());
        assert!(map.is_empty());
        assert!(map.get("anything").is_none());
    }

    #[test]
    fn trust_context_enforces_per_source_registry() {
        let mapped = TempDir::new().unwrap();
        let path = entry_path(mapped.path(), "r4q1m2kp8v3x").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            serialize_entry(&StoreEntry {
                realisations: vec![Realisation {
                    nar: nar(D_A, 10),
                    ca: None,
                    deps: vec![],
                }],
            }),
        )
        .unwrap();
        let legacy = TempDir::new().unwrap();
        std::fs::create_dir_all(legacy.path()).unwrap();

        let present = StoreMap::load(mapped.path()).unwrap();
        let absent = StoreMap::load(legacy.path()).unwrap();

        // Enforced + blessed for a mapped path; not enforced for a legacy one.
        let mut ctx = TrustContext::new();
        ctx.insert("r4q1m2kp8v3x".to_string(), &present);
        ctx.insert("legacypath000".to_string(), &absent);
        assert!(ctx.enforced("r4q1m2kp8v3x"));
        assert_eq!(ctx.blessed_nars("r4q1m2kp8v3x"), vec![nar(D_A, 10)]);
        assert!(!ctx.enforced("legacypath000"));
        ctx.enforce_totality().unwrap();

        // A legacy registry attributing the same hash cannot shadow a mapped
        // one (presence is sticky), regardless of insert order.
        let mut sticky = TrustContext::new();
        sticky.insert("r4q1m2kp8v3x".to_string(), &absent);
        sticky.insert("r4q1m2kp8v3x".to_string(), &present);
        assert!(sticky.enforced("r4q1m2kp8v3x"));
        sticky.enforce_totality().unwrap();

        // A mapped registry missing a record for one of its members is a
        // stripping signature - totality fails.
        let mut stripped = TrustContext::new();
        stripped.insert("unmapped00000".to_string(), &present);
        assert!(stripped.enforced("unmapped00000"));
        assert!(stripped.enforce_totality().is_err());
    }
}
