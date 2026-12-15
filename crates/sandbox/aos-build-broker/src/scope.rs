//! Immutable per-socket capability envelope (`BuildScope`) and Terrane
//! disclosure lattice taint enforcement.
//!
//! Every listening broker Unix socket binds exactly one [`BuildScope`]
//! constructed by the host supervisor before the guest sandbox starts. The
//! guest cannot widen `domain`, `closure_paths`, `allow_fod_network`,
//! `allow_on_demand_substitute`, `max_active_builds`, or
//! `max_add_to_store_bytes`.
//!
//! # Disclosure lattice
//!
//! ```text
//!               private/team-a     private/team-b     ...
//!                      \                 /
//!                       \   (disjoint)  /
//!                        \             /
//!                         +--> public <--+
//! ```
//!
//! - `public <= public` and `public <= private/<name>`.
//! - `private/<name> <= private/<name>`.
//! - `private/A` and `private/B` (`A != B`) are incomparable and have no join:
//!   any build attempting to combine inputs from two distinct private domains
//!   fails closed with [`ScopeError::DisjointPrivateDomains`].
//! - Output taint `D_drv = join(D(p) for p in inputs)` must satisfy
//!   `D_drv <= self.domain`: a `public` sandbox can never read `private/*`
//!   inputs, and a build reading `private/<name>` inputs can never produce a
//!   `public` output.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aos_sandbox_core::spec::{valid_store_path, valid_terrane_domain};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Failure modes for [`BuildScope`] membership, provenance, and taint checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeError {
    /// Disclosure domain string is not `"public"` or a valid `"private/<name>"`.
    #[error("invalid Terrane disclosure domain `{domain}`")]
    InvalidDomain {
        /// Offending domain string.
        domain: String,
    },

    /// Requested path is malformed or absent from `closure_paths ∪ session_built`.
    ///
    /// Returns a uniform error regardless of whether the path exists anywhere
    /// else on the host or in Terrane (zero existence oracle).
    #[error("store path `{path}` is not visible in sandbox scope")]
    PathNotInScope {
        /// Requested store path.
        path: String,
    },

    /// Operation attempted to combine inputs from two distinct private domains.
    #[error("cannot combine disjoint private disclosure domains `{left}` and `{right}`")]
    DisjointPrivateDomains {
        /// First private domain.
        left: String,
        /// Conflicting private domain.
        right: String,
    },

    /// Operation attempted to read or write outside the sandbox's domain bound.
    #[error("disclosure domain `{requested}` is not permitted within sandbox domain `{bound}`")]
    DomainEscalation {
        /// Computed or requested domain.
        requested: String,
        /// Immutable upper bound of the sandbox scope.
        bound: String,
    },

    /// Store path failed Nix store path validation.
    #[error("invalid Nix store path `{path}`")]
    InvalidStorePath {
        /// Offending store path.
        path: String,
    },
}

/// Validates that `domain` is `"public"` or a canonical `"private/<name>"`
/// Terrane disclosure domain (rejecting `"private/public"`, traversal, and
/// uppercase characters).
///
/// # Errors
///
/// Returns [`ScopeError::InvalidDomain`] if `domain` is malformed.
pub fn validate_domain(domain: &str) -> Result<(), ScopeError> {
    if domain == "public" {
        return Ok(());
    }
    if valid_terrane_domain(domain)
        && let Some(rest) = domain.strip_prefix("private/")
        && rest != "public"
    {
        return Ok(());
    }
    Err(ScopeError::InvalidDomain {
        domain: domain.to_string(),
    })
}

/// Returns `true` when `lhs <= rhs` in the Terrane disclosure lattice.
///
/// Both domains must satisfy [`validate_domain`]; malformed domains always
/// fail closed (`false`).
#[must_use]
pub fn domain_leq(lhs: &str, rhs: &str) -> bool {
    if validate_domain(lhs).is_err() || validate_domain(rhs).is_err() {
        return false;
    }
    if lhs == "public" {
        return true;
    }
    lhs == rhs
}

/// Computes the least upper bound (`lhs ⊔ rhs`) in the Terrane disclosure
/// lattice.
///
/// # Errors
///
/// Returns [`ScopeError::InvalidDomain`] if either input is malformed, or
/// [`ScopeError::DisjointPrivateDomains`] when combining two distinct private
/// domains.
pub fn domain_join(lhs: &str, rhs: &str) -> Result<String, ScopeError> {
    validate_domain(lhs)?;
    validate_domain(rhs)?;

    if lhs == "public" {
        return Ok(rhs.to_string());
    }
    if rhs == "public" || lhs == rhs {
        return Ok(lhs.to_string());
    }
    Err(ScopeError::DisjointPrivateDomains {
        left: lhs.to_string(),
        right: rhs.to_string(),
    })
}

/// Returns the deterministic, collision-free on-disk directory slug under
/// `/var/lib/aos-sandbox/.broker-store/` for `domain`.
///
/// - `"public"` maps to `"public"`.
/// - `"private/<name>"` maps to `"private-<64-hex-blake3>"` computed over the
///   canonical domain string so distinct private names (such as `private/a-b`
///   and `private/a_b`) can never collide on disk.
///
/// # Errors
///
/// Returns [`ScopeError::InvalidDomain`] if `domain` fails [`validate_domain`].
pub fn domain_store_slug(domain: &str) -> Result<String, ScopeError> {
    validate_domain(domain)?;
    if domain == "public" {
        return Ok("public".to_string());
    }
    let digest = blake3::hash(domain.as_bytes());
    Ok(format!("private-{}", hex::encode(digest.as_bytes())))
}

/// Inclusive-start host UID range `[first, first + span)` authorized to connect
/// to a per-sandbox `aos-build-broker` Unix domain socket via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidRange {
    /// First mapped host UID (`uid_base + slot * 65536`).
    pub first: u32,
    /// Number of consecutive UIDs owned by the sandbox user namespace.
    pub span: u32,
}

impl UidRange {
    /// Parses a `<first>:<span` CLI specification into a validated [`UidRange`].
    ///
    /// # Errors
    ///
    /// Returns an error string if the syntax is invalid, `span == 0`, or
    /// `first + span` overflows `u32::MAX` beyond the valid UID space.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let Some((first_s, span_s)) = raw.split_once(':') else {
            return Err(format!(
                "invalid UID range `{raw}`: expected `<first>:<span` (e.g. `100000:65536`)"
            ));
        };
        let first = first_s
            .parse::<u32>()
            .map_err(|e| format!("invalid UID range start `{first_s}`: {e}"))?;
        let span = span_s
            .parse::<u32>()
            .map_err(|e| format!("invalid UID range span `{span_s}`: {e}"))?;
        if span == 0 {
            return Err("UID range span must be > 0".to_string());
        }
        if u64::from(first) + u64::from(span) > u64::from(u32::MAX) + 1 {
            return Err(format!("UID range `{raw}` overflows 32-bit UID space"));
        }
        Ok(Self { first, span })
    }

    /// Returns `true` when `uid` lies within `[self.first, self.first + self.span)`.
    #[must_use]
    pub const fn contains(&self, uid: u32) -> bool {
        let u = uid as u64;
        let lo = self.first as u64;
        let hi = lo + (self.span as u64);
        u >= lo && u < hi
    }
}

/// Bounded in-memory FIFO map enforcing both maximum entry count and maximum
/// cumulative byte weight to prevent swapless-host OOM under adversarial load.
#[derive(Debug, Clone)]
pub struct BoundedMap<K, V> {
    entries: BTreeMap<K, (V, usize)>,
    order: VecDeque<K>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl<K: Ord + Clone, V> BoundedMap<K, V> {
    /// Creates an empty [`BoundedMap`] capped at `max_entries` items and
    /// `max_bytes` total weighted bytes.
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Looks up a reference to the value stored under `key`.
    #[must_use]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.get(key).map(|(v, _)| v)
    }

    /// Returns `true` when `key` is currently present in the map.
    #[must_use]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.contains_key(key)
    }

    /// Returns the current number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the map holds zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the current tracked byte weight of all stored entries.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Inserts `(key, value)` with byte `weight`, evicting oldest entries in
    /// FIFO order until both entry count and byte weight budgets hold.
    ///
    /// If `weight` alone exceeds `max_bytes`, the entry is not stored (and any
    /// previous value for `key` is removed) so the map never breaches its cap.
    pub fn insert(&mut self, key: K, value: V, weight: usize) {
        if let Some((_, old_weight)) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old_weight);
            self.order.retain(|existing| existing != &key);
        }

        if weight > self.max_bytes {
            return;
        }

        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(weight) > self.max_bytes
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, evicted_weight)) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted_weight);
            }
        }

        self.total_bytes = self.total_bytes.saturating_add(weight);
        self.order.push_back(key.clone());
        self.entries.insert(key, (value, weight));
    }
}

/// Metadata for a store path produced or uploaded inside the current broker
/// session (`SessionBuilt(S)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStoreEntry {
    /// Full `/nix/store/<hash>-<name>` store path.
    pub store_path: String,
    /// SHA-256 digest of the uncompressed canonical NAR bytes.
    pub nar_hash_sha256: [u8; 32],
    /// Uncompressed canonical NAR length in bytes.
    pub nar_size: u64,
    /// Verified direct Nix store path references inside this output.
    pub references: Vec<String>,
    /// Optional `.drv` store path that built this entry.
    pub deriver: Option<String>,
    /// Provenance disclosure domain taint (`"public"` or `"private/<name>"`).
    pub domain: String,
    /// BLAKE3 content digest of the canonical NAR bytes.
    pub content_digest: [u8; 32],
    /// Optional content-addressing assertion (e.g. `"text:sha256:..."`).
    pub ca: Option<String>,
}

/// Read-only store path metadata returned by [`BuildScope::query_path_info`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPathInfo {
    /// Full `/nix/store/<hash>-<name>` store path.
    pub store_path: String,
    /// SHA-256 digest of the uncompressed NAR (all zeros if unknown for a
    /// closure-only path without full metadata).
    pub nar_hash_sha256: [u8; 32],
    /// Uncompressed NAR byte size.
    pub nar_size: u64,
    /// Referenced store paths within scope.
    pub references: Vec<String>,
    /// Optional `.drv` store path that built this path.
    pub deriver: Option<String>,
    /// Provenance disclosure domain of this path.
    pub domain: String,
    /// BLAKE3 content digest of the canonical NAR bytes.
    pub content_digest: [u8; 32],
    /// Optional content-addressing assertion.
    pub ca: Option<String>,
}

impl From<&SessionStoreEntry> for ScopedPathInfo {
    fn from(entry: &SessionStoreEntry) -> Self {
        Self {
            store_path: entry.store_path.clone(),
            nar_hash_sha256: entry.nar_hash_sha256,
            nar_size: entry.nar_size,
            references: entry.references.clone(),
            deriver: entry.deriver.clone(),
            domain: entry.domain.clone(),
            content_digest: entry.content_digest,
            ca: entry.ca.clone(),
        }
    }
}

/// Immutable per-socket capability envelope bound to one listening broker
/// Unix domain socket.
///
/// The broker checks every query, upload, derivation build, and REAPI action
/// against this scope and never allows guest-supplied parameters to widen it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildScope {
    /// Optional numeric ID of the parent sandbox bound to this socket.
    pub parent_sandbox_id: Option<u64>,
    /// Upper-bound Terrane disclosure domain (`"public"` or `"private/<name>"`).
    pub domain: String,
    /// Initial store closure `C_S` visible to the sandbox at start.
    pub closure_paths: BTreeSet<String>,
    /// Store paths ingested or built during the current sandbox session.
    pub session_built: BTreeMap<String, SessionStoreEntry>,
    /// Provenance disclosure domain tracked per visible store path.
    pub path_domains: BTreeMap<String, String>,
    /// Terrane provenance selector tier (e.g. `"ci-main"`, `"dev"`).
    pub selector_tier: String,
    /// Whether fixed-output derivations may use mediated network fetches.
    pub allow_fod_network: bool,
    /// Whether out-of-closure store paths may be substituted on demand.
    pub allow_on_demand_substitute: bool,
    /// Maximum concurrent ephemeral child builds allowed on this socket.
    pub max_active_builds: u32,
    /// Maximum payload bytes accepted per `AddToStore*` RPC.
    pub max_add_to_store_bytes: u64,
}

impl BuildScope {
    /// Constructs a validated [`BuildScope`] with empty `closure_paths` and
    /// `session_built`.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::InvalidDomain`] if `domain` is malformed.
    pub fn new(
        parent_sandbox_id: Option<u64>,
        domain: impl Into<String>,
        selector_tier: impl Into<String>,
    ) -> Result<Self, ScopeError> {
        let domain = domain.into();
        validate_domain(&domain)?;
        Ok(Self {
            parent_sandbox_id,
            domain,
            closure_paths: BTreeSet::new(),
            session_built: BTreeMap::new(),
            path_domains: BTreeMap::new(),
            selector_tier: selector_tier.into(),
            allow_fod_network: false,
            allow_on_demand_substitute: false,
            max_active_builds: crate::DEFAULT_MAX_ACTIVE_BUILDS,
            max_add_to_store_bytes: crate::DEFAULT_MAX_ADD_TO_STORE_BYTES,
        })
    }

    /// Registers an initial closure path `path` with explicit provenance
    /// domain `path_domain` (which must satisfy `path_domain <= self.domain`).
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::InvalidStorePath`], [`ScopeError::InvalidDomain`],
    /// or [`ScopeError::DomainEscalation`] if validation fails.
    pub fn insert_closure_path(
        &mut self,
        path: impl Into<String>,
        path_domain: impl Into<String>,
    ) -> Result<(), ScopeError> {
        let path = path.into();
        let path_domain = path_domain.into();
        if !valid_store_path(&path) {
            return Err(ScopeError::InvalidStorePath { path });
        }
        validate_domain(&self.domain)?;
        validate_domain(&path_domain)?;
        if !domain_leq(&path_domain, &self.domain) {
            return Err(ScopeError::DomainEscalation {
                requested: path_domain,
                bound: self.domain.clone(),
            });
        }
        self.closure_paths.insert(path.clone());
        self.path_domains.insert(path, path_domain);
        Ok(())
    }

    /// Registers a full initial closure [`SessionStoreEntry`] (recording its
    /// path in `closure_paths`, its provenance in `path_domains`, and its
    /// verified hash metadata in `session_built`).
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError`] if the store path or domain violates scope bounds.
    pub fn insert_closure_entry(&mut self, entry: SessionStoreEntry) -> Result<(), ScopeError> {
        self.insert_closure_path(entry.store_path.clone(), entry.domain.clone())?;
        self.session_built.insert(entry.store_path.clone(), entry);
        Ok(())
    }

    /// Records a newly built or ingested [`SessionStoreEntry`] into
    /// `session_built` and `path_domains`, enforcing `entry.domain <= self.domain`.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::InvalidStorePath`], [`ScopeError::InvalidDomain`],
    /// or [`ScopeError::DomainEscalation`] if validation fails.
    pub fn record_session_entry(&mut self, entry: SessionStoreEntry) -> Result<(), ScopeError> {
        if !valid_store_path(&entry.store_path) {
            return Err(ScopeError::InvalidStorePath {
                path: entry.store_path,
            });
        }
        validate_domain(&self.domain)?;
        validate_domain(&entry.domain)?;
        if !domain_leq(&entry.domain, &self.domain) {
            return Err(ScopeError::DomainEscalation {
                requested: entry.domain,
                bound: self.domain.clone(),
            });
        }
        self.path_domains
            .insert(entry.store_path.clone(), entry.domain.clone());
        self.session_built.insert(entry.store_path.clone(), entry);
        Ok(())
    }

    /// Returns `true` when `path` belongs to `closure_paths ∪ session_built`.
    ///
    /// Never probes the host filesystem or global Terrane catalog.
    #[must_use]
    pub fn contains_path(&self, path: &str) -> bool {
        self.closure_paths.contains(path) || self.session_built.contains_key(path)
    }

    /// Returns scoped metadata for `path` if and only if it belongs to
    /// `closure_paths ∪ session_built`.
    #[must_use]
    pub fn query_path_info(&self, path: &str) -> Option<ScopedPathInfo> {
        if let Some(entry) = self.session_built.get(path) {
            return Some(ScopedPathInfo::from(entry));
        }
        if self.closure_paths.contains(path) {
            let domain = self
                .path_domains
                .get(path)
                .cloned()
                .unwrap_or_else(|| self.domain.clone());
            return Some(ScopedPathInfo {
                store_path: path.to_string(),
                nar_hash_sha256: [0u8; 32],
                nar_size: 0,
                references: Vec::new(),
                deriver: None,
                domain,
                content_digest: [0u8; 32],
                ca: None,
            });
        }
        None
    }

    /// Verifies that every path in `paths` is a valid store path present in
    /// `closure_paths ∪ session_built`, failing closed without exposing whether
    /// an out-of-scope path exists elsewhere.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::PathNotInScope`] for the first path absent from
    /// this scope.
    pub fn validate_input_closure(&self, paths: &[String]) -> Result<(), ScopeError> {
        for path in paths {
            if !valid_store_path(path) || !self.contains_path(path) {
                return Err(ScopeError::PathNotInScope { path: path.clone() });
            }
        }
        Ok(())
    }

    /// Computes the output disclosure taint `D_drv` for a build reading
    /// `input_paths` under the Terrane disclosure lattice.
    ///
    /// Rules enforced:
    /// - Every path in `input_paths` must belong to `closure_paths ∪ session_built`.
    /// - `public < private/<name>` and disjoint `private/A` vs `private/B` are
    ///   rejected ([`ScopeError::DisjointPrivateDomains`]).
    /// - Every input's provenance domain and the joined output taint `D_drv`
    ///   must satisfy `D_drv <= self.domain` ([`ScopeError::DomainEscalation`]).
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::InvalidDomain`], [`ScopeError::PathNotInScope`],
    /// [`ScopeError::DisjointPrivateDomains`], or [`ScopeError::DomainEscalation`].
    pub fn compute_output_taint(&self, input_paths: &[String]) -> Result<String, ScopeError> {
        validate_domain(&self.domain)?;
        self.validate_input_closure(input_paths)?;

        let mut taint = "public".to_string();
        for path in input_paths {
            let path_domain = self
                .path_domains
                .get(path)
                .map(String::as_str)
                .or_else(|| self.session_built.get(path).map(|e| e.domain.as_str()))
                .unwrap_or(self.domain.as_str());

            validate_domain(path_domain)?;
            if !domain_leq(path_domain, &self.domain) {
                return Err(ScopeError::DomainEscalation {
                    requested: path_domain.to_string(),
                    bound: self.domain.clone(),
                });
            }
            taint = domain_join(&taint, path_domain)?;
        }

        if !domain_leq(&taint, &self.domain) {
            return Err(ScopeError::DomainEscalation {
                requested: taint,
                bound: self.domain.clone(),
            });
        }
        Ok(taint)
    }

    /// Returns all store paths currently visible in `closure_paths ∪ session_built`.
    #[must_use]
    pub fn all_visible_paths(&self) -> BTreeSet<String> {
        let mut all = self.closure_paths.clone();
        for path in self.session_built.keys() {
            all.insert(path.clone());
        }
        all
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const PATH_PUB: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.40";
    const PATH_PRIV_A: &str = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-secret-a";
    const PATH_PRIV_B: &str = "/nix/store/cccccccccccccccccccccccccccccccc-secret-b";
    const PATH_OUTSIDE: &str = "/nix/store/dddddddddddddddddddddddddddddddd-outside";

    #[test]
    fn disclosure_lattice_order_and_join() {
        assert!(domain_leq("public", "public"));
        assert!(domain_leq("public", "private/team-a"));
        assert!(domain_leq("private/team-a", "private/team-a"));
        assert!(!domain_leq("private/team-a", "public"));
        assert!(!domain_leq("private/team-a", "private/team-b"));
        assert!(!domain_leq("private/public", "private/public"));

        assert_eq!(domain_join("public", "public").unwrap(), "public");
        assert_eq!(
            domain_join("public", "private/team-a").unwrap(),
            "private/team-a"
        );
        assert_eq!(
            domain_join("private/team-a", "public").unwrap(),
            "private/team-a"
        );
        assert_eq!(
            domain_join("private/team-a", "private/team-a").unwrap(),
            "private/team-a"
        );
        assert!(matches!(
            domain_join("private/team-a", "private/team-b"),
            Err(ScopeError::DisjointPrivateDomains { .. })
        ));
    }

    #[test]
    fn taint_propagation_and_domain_bounds() {
        let mut scope = BuildScope::new(Some(7), "private/team-a", "ci-main").unwrap();
        scope.insert_closure_path(PATH_PUB, "public").unwrap();
        scope
            .insert_closure_path(PATH_PRIV_A, "private/team-a")
            .unwrap();

        assert_eq!(
            scope.compute_output_taint(&[PATH_PUB.to_string()]).unwrap(),
            "public"
        );
        assert_eq!(
            scope
                .compute_output_taint(&[PATH_PUB.to_string(), PATH_PRIV_A.to_string()])
                .unwrap(),
            "private/team-a"
        );

        // Out-of-scope path fails closed with uniform PathNotInScope.
        assert!(matches!(
            scope.validate_input_closure(&[PATH_OUTSIDE.to_string()]),
            Err(ScopeError::PathNotInScope { .. })
        ));
        assert!(!scope.contains_path(PATH_OUTSIDE));
        assert!(scope.query_path_info(PATH_OUTSIDE).is_none());

        // Injecting a conflicting private/team-b path directly in path_domains
        // must still be rejected by compute_output_taint!
        scope.closure_paths.insert(PATH_PRIV_B.to_string());
        scope
            .path_domains
            .insert(PATH_PRIV_B.to_string(), "private/team-b".to_string());
        assert!(matches!(
            scope.compute_output_taint(&[PATH_PRIV_A.to_string(), PATH_PRIV_B.to_string()]),
            Err(ScopeError::DomainEscalation { .. })
        ));
    }

    #[test]
    fn public_sandbox_cannot_read_private_inputs() {
        let mut pub_scope = BuildScope::new(Some(1), "public", "dev").unwrap();
        assert!(matches!(
            pub_scope.insert_closure_path(PATH_PRIV_A, "private/team-a"),
            Err(ScopeError::DomainEscalation { .. })
        ));

        // Even if forced into the maps, compute_output_taint refuses.
        pub_scope.closure_paths.insert(PATH_PRIV_A.to_string());
        pub_scope
            .path_domains
            .insert(PATH_PRIV_A.to_string(), "private/team-a".to_string());
        assert!(matches!(
            pub_scope.compute_output_taint(&[PATH_PRIV_A.to_string()]),
            Err(ScopeError::DomainEscalation { .. })
        ));
    }

    #[test]
    fn domain_store_slug_is_deterministic_and_collision_free() {
        assert_eq!(domain_store_slug("public").unwrap(), "public");
        let slug_dash = domain_store_slug("private/a-b").unwrap();
        let slug_under = domain_store_slug("private/a_b").unwrap();
        assert!(slug_dash.starts_with("private-"));
        assert!(slug_under.starts_with("private-"));
        assert_ne!(slug_dash, slug_under);
        assert_eq!(slug_dash, domain_store_slug("private/a-b").unwrap());
        assert!(domain_store_slug("private/public").is_err());
        assert!(domain_store_slug("../escape").is_err());
    }

    #[test]
    fn uid_range_parses_and_checks_boundaries() {
        let range = UidRange::parse("100000:65536").unwrap();
        assert!(!range.contains(0));
        assert!(!range.contains(99_999));
        assert!(range.contains(100_000));
        assert!(range.contains(165_535));
        assert!(!range.contains(165_536));

        assert!(UidRange::parse("100000:0").is_err());
        assert!(UidRange::parse("100000").is_err());
        assert!(UidRange::parse("4294967290:100").is_err());
    }

    #[test]
    fn bounded_map_evicts_by_count_and_bytes() {
        let mut map = BoundedMap::new(2, 100);
        map.insert("a".to_string(), 1usize, 40);
        map.insert("b".to_string(), 2usize, 40);
        assert_eq!(map.len(), 2);
        assert_eq!(map.total_bytes(), 80);

        // Inserting a third entry evicts oldest ("a").
        map.insert("c".to_string(), 3usize, 40);
        assert_eq!(map.len(), 2);
        assert!(map.get(&"a".to_string()).is_none());
        assert_eq!(map.get(&"b".to_string()), Some(&2));
        assert_eq!(map.get(&"c".to_string()), Some(&3));

        // Byte budget eviction: inserting 70 bytes evicts "b" (40) leaving 40+70>100 -> evicts "c" too.
        map.insert("d".to_string(), 4usize, 70);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(&"d".to_string()), Some(&4));
        assert_eq!(map.total_bytes(), 70);

        // Single entry larger than max_bytes is dropped rather than breaching the cap.
        map.insert("huge".to_string(), 5usize, 101);
        assert!(map.get(&"huge".to_string()).is_none());
        assert_eq!(map.total_bytes(), 70);
    }
}
