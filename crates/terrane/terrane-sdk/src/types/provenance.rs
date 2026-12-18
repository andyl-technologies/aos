//! Fail-closed provenance policies, selectors, endorsements, recalls, and
//! explicit capability wrappers.
//!
//! # Fail-closed guarantees
//!
//! - [`TrustPolicy`] intentionally does **not** implement [`Default`]. Callers
//!   must supply non-empty trusted token issuer keys, an explicit
//!   [`SnapshotTrust`] model, and a bounded [`FreshnessPolicy`].
//! - [`Selector`] requires at least one [`Tier`], and
//!   `allow_fallback_on_recall` defaults strictly to `false`.
//! - [`AdminCapability`] explicitly gates permanent recall operations and
//!   verifies that the wrapped [`Credentials`] carry `Admin` authority.

use std::fmt;
use std::num::{NonZeroU64, NonZeroUsize};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use std::path::Path;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use std::sync::Arc;

use terrane_catalog::provenance::{
    DigestTarget as CatalogDigestTarget, Endorsement as CatalogEndorsement,
    QuorumPolicy as CatalogQuorumPolicy, ScopedLabel as CatalogScopedLabel,
    Selector as CatalogSelector, Tier as CatalogTier, TrustScope as CatalogTrustScope,
};
use terrane_catalog::recall::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, FreshnessMode as CatalogFreshnessMode,
    RecallEntry as CatalogRecallEntry, RecallTarget as CatalogRecallTarget,
};
use terrane_core::base::{valid_utf8, valid_utf8_name};
use terrane_format::commit::Ed25519StrictScheme;

use crate::error::{Error, ErrorKind, Result};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::crypto::SigningKeyFile;
use crate::types::crypto::{Credentials, PublicKey, SigningKey};
use crate::types::ids::{CatalogId, ObjectDigest};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::naming::WriterId;
use crate::types::naming::{Domain, Namespace};

/// Maximum permitted forward clock-skew tolerance in [`FreshnessPolicy::Strict`]
/// (30 seconds).
pub const MAX_FRESHNESS_CLOCK_SKEW_SECS: u64 = 30;

/// Disjoint trust scope of a provenance label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum TrustScope {
    /// Derived exclusively from issuer-signed root token claims on verified WAL segments.
    Origin,
    /// Derived from quorum-verified signed positive endorsements bound to immutable digests.
    Endorsed,
    /// Supplied locally by the evaluating reader's policy context.
    LocalPolicy,
}

impl TrustScope {
    /// Returns the canonical prefix (`"origin."`, `"endorsed."`, or `"local."`).
    #[must_use]
    pub const fn prefix_str(self) -> &'static str {
        match self {
            Self::Origin => "origin.",
            Self::Endorsed => "endorsed.",
            Self::LocalPolicy => "local.",
        }
    }

    pub(crate) const fn to_catalog(self) -> CatalogTrustScope {
        match self {
            Self::Origin => CatalogTrustScope::Origin,
            Self::Endorsed => CatalogTrustScope::Endorsed,
            Self::LocalPolicy => CatalogTrustScope::LocalPolicy,
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn from_catalog(scope: CatalogTrustScope) -> Self {
        match scope {
            CatalogTrustScope::Origin => Self::Origin,
            CatalogTrustScope::Endorsed => Self::Endorsed,
            CatalogTrustScope::LocalPolicy => Self::LocalPolicy,
        }
    }
}

/// Validated scoped provenance label `(scope, key, value)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ScopedLabel {
    scope: TrustScope,
    key: String,
    value: String,
}

impl ScopedLabel {
    /// Validates and constructs a [`ScopedLabel`] in `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` is not a valid Terrane
    /// UTF-8 protocol name or if `value` contains NUL bytes.
    pub fn new(
        scope: TrustScope,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self> {
        let key = key.into();
        let value = value.into();
        if !valid_utf8_name(key.as_bytes()) {
            return Err(Error::invalid_input(format!(
                "invalid provenance label key `{key}`"
            )));
        }
        if !valid_utf8(value.as_bytes()) || value.as_bytes().contains(&0x00) {
            return Err(Error::invalid_input(
                "provenance label value must be valid NUL-free UTF-8",
            ));
        }
        Ok(Self { scope, key, value })
    }

    /// Constructs a validated `origin.<key> = <value>` label.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on invalid key or NUL-containing value.
    pub fn origin(key: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        Self::new(TrustScope::Origin, key, value)
    }

    /// Constructs a validated `endorsed.<key> = <value>` label.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on invalid key or NUL-containing value.
    pub fn endorsed(key: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        Self::new(TrustScope::Endorsed, key, value)
    }

    /// Constructs a validated `local.<key> = <value>` label.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on invalid key or NUL-containing value.
    pub fn local_policy(key: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        Self::new(TrustScope::LocalPolicy, key, value)
    }

    /// Returns the label's trust scope.
    #[must_use]
    pub const fn scope(&self) -> TrustScope {
        self.scope
    }

    /// Returns the unscoped label key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the label value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Renders `<scope>.<key>` (for example `"origin.builder"`).
    #[must_use]
    pub fn qualified_key(&self) -> String {
        format!("{}{}", self.scope.prefix_str(), self.key)
    }

    pub(crate) fn to_catalog(&self) -> CatalogScopedLabel {
        CatalogScopedLabel::new(
            self.scope.to_catalog(),
            self.key.as_bytes().to_vec(),
            self.value.as_bytes().to_vec(),
        )
    }

    #[allow(dead_code)]
    pub(crate) fn from_catalog(label: &CatalogScopedLabel) -> Result<Self> {
        let key = std::str::from_utf8(&label.key)
            .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 provenance key"))?;
        let value = std::str::from_utf8(&label.value)
            .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 provenance value"))?;
        Self::new(TrustScope::from_catalog(label.scope), key, value)
    }
}

/// Validated `t`-of-`n` quorum endorsement rule for deriving `endorsed.*` labels.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuorumPolicy {
    label_key: String,
    label_value: String,
    authorized_endorsers: Vec<PublicKey>,
    threshold: NonZeroUsize,
}

impl QuorumPolicy {
    /// Validates and constructs a [`QuorumPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `label_key` or `label_value` is
    /// invalid, `authorized_endorsers` is empty, or `threshold > authorized_endorsers.len()`.
    pub fn new(
        label_key: impl Into<String>,
        label_value: impl Into<String>,
        authorized_endorsers: Vec<PublicKey>,
        threshold: NonZeroUsize,
    ) -> Result<Self> {
        let label = ScopedLabel::endorsed(label_key, label_value)?;
        if authorized_endorsers.is_empty() {
            return Err(Error::invalid_config(
                "quorum policy must specify at least one authorized endorser",
            ));
        }
        let mut unique = authorized_endorsers;
        unique.sort();
        unique.dedup();
        if threshold.get() > unique.len() {
            return Err(Error::invalid_config(format!(
                "quorum threshold {} exceeds {} distinct authorized endorsers",
                threshold.get(),
                unique.len()
            )));
        }
        Ok(Self {
            label_key: label.key,
            label_value: label.value,
            authorized_endorsers: unique,
            threshold,
        })
    }

    /// Returns the unscoped endorsed label key.
    #[must_use]
    pub fn label_key(&self) -> &str {
        &self.label_key
    }

    /// Returns the endorsed label value.
    #[must_use]
    pub fn label_value(&self) -> &str {
        &self.label_value
    }

    /// Returns the sorted, deduplicated authorized endorser public keys.
    #[must_use]
    pub fn authorized_endorsers(&self) -> &[PublicKey] {
        &self.authorized_endorsers
    }

    /// Returns the required number of distinct valid signers.
    #[must_use]
    pub const fn threshold(&self) -> NonZeroUsize {
        self.threshold
    }

    #[allow(dead_code)]
    pub(crate) fn to_catalog(&self) -> CatalogQuorumPolicy {
        CatalogQuorumPolicy {
            label_key: self.label_key.as_bytes().to_vec(),
            label_value: self.label_value.as_bytes().to_vec(),
            authorized_endorsers: self
                .authorized_endorsers
                .iter()
                .map(|k| k.as_bytes().to_vec())
                .collect(),
            threshold: self.threshold.get(),
        }
    }
}

/// Snapshot and timestamp trust model for direct object-store reads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SnapshotTrust {
    /// Production mode requiring verified Ed25519-signed L1 `Snapshot`s and
    /// short-TTL `Timestamp`s from non-empty key sets.
    Signed {
        /// Trusted Ed25519 Snapshot authority public keys (must be non-empty).
        snapshot_keys: Vec<PublicKey>,
        /// Trusted Ed25519 Timestamp authority public keys (must be non-empty).
        timestamp_keys: Vec<PublicKey>,
    },
    /// Explicit daemonless monotonic mode for local/CI stores without a
    /// timestamp daemon.
    ///
    /// Any compacted L1 `Snapshot` present in the store is still verified
    /// against `snapshot_keys`, while uncompacted WAL-only stores remain
    /// readable using `issuer_keys`.
    DaemonlessMonotonic {
        /// Trusted Ed25519 Snapshot authority public keys (must be non-empty).
        snapshot_keys: Vec<PublicKey>,
    },
}

/// Freshness and rollback-floor policy enforced on catalog reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FreshnessPolicy {
    /// Requires a signed `Timestamp` no older than `max_age` seconds, bounded
    /// forward clock skew (`0..=30` seconds), and `manifest_seq >= min_floor_seq`.
    Strict {
        /// Maximum tolerated age of a signed `Timestamp` in seconds.
        max_age: NonZeroU64,
        /// Maximum tolerated forward clock skew (`0..=30` seconds).
        max_clock_skew_secs: u64,
        /// Minimum accepted L1 manifest sequence number (rollback floor).
        min_floor_seq: u64,
    },
    /// Enforces monotonic rollback-floor progress (`manifest_seq >= min_floor_seq`)
    /// without requiring a live short-TTL `Timestamp`.
    Monotonic {
        /// Minimum accepted L1 manifest sequence number (rollback floor).
        min_floor_seq: u64,
    },
}

impl FreshnessPolicy {
    /// Constructs a [`Self::Strict`] policy with the standard 5-second clock
    /// skew bound and `min_floor_seq = 0`.
    #[must_use]
    pub const fn strict(max_age: NonZeroU64) -> Self {
        Self::Strict {
            max_age,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            min_floor_seq: 0,
        }
    }

    /// Constructs a [`Self::Monotonic`] policy with the specified rollback floor.
    #[must_use]
    pub const fn monotonic(min_floor_seq: u64) -> Self {
        Self::Monotonic { min_floor_seq }
    }

    /// Parses a CLI freshness specification (`"monotonic"` or `"strict:<positive-seconds>"`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `raw` does not match `"monotonic"`
    /// or `"strict:<positive-u64>"`.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw == "monotonic" {
            return Ok(Self::monotonic(0));
        }
        if let Some(secs_str) = raw.strip_prefix("strict:")
            && !secs_str.is_empty()
            && secs_str.bytes().all(|b| b.is_ascii_digit())
            && (secs_str.len() == 1 || !secs_str.starts_with('0'))
            && let Ok(secs) = secs_str.parse::<u64>()
            && let Some(nz) = NonZeroU64::new(secs)
        {
            return Ok(Self::strict(nz));
        }
        Err(Error::invalid_input(format!(
            "invalid freshness policy `{raw}`: expected `monotonic` or `strict:<positive-seconds>`"
        )))
    }

    /// Validates that clock skew stays within `0..=30` seconds.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `max_clock_skew_secs > 30`.
    pub fn validate(&self) -> Result<()> {
        if let Self::Strict {
            max_clock_skew_secs,
            ..
        } = *self
            && max_clock_skew_secs > MAX_FRESHNESS_CLOCK_SKEW_SECS
        {
            return Err(Error::invalid_config(format!(
                "max_clock_skew_secs ({max_clock_skew_secs}) exceeds maximum allowed \
                 {MAX_FRESHNESS_CLOCK_SKEW_SECS}s"
            )));
        }
        Ok(())
    }

    /// Returns the configured rollback floor sequence number.
    #[must_use]
    pub const fn min_floor_seq(&self) -> u64 {
        match *self {
            Self::Strict { min_floor_seq, .. } | Self::Monotonic { min_floor_seq } => min_floor_seq,
        }
    }

    /// Returns the configured clock skew tolerance in seconds.
    #[must_use]
    pub const fn max_clock_skew_secs(&self) -> u64 {
        match *self {
            Self::Strict {
                max_clock_skew_secs,
                ..
            } => max_clock_skew_secs,
            Self::Monotonic { .. } => DEFAULT_MAX_CLOCK_SKEW_SECS,
        }
    }

    pub(crate) const fn to_catalog_mode(self) -> CatalogFreshnessMode {
        match self {
            Self::Strict { max_age, .. } => CatalogFreshnessMode::Strict {
                max_age: max_age.get(),
            },
            Self::Monotonic { .. } => CatalogFreshnessMode::Monotonic,
        }
    }
}

/// Fail-closed cryptographic trust policy required for every direct object-store
/// connection.
///
/// Intentionally has **no** [`Default`] implementation so callers cannot
/// accidentally disable signature or freshness verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    issuer_keys: Vec<PublicKey>,
    snapshot_trust: SnapshotTrust,
    freshness: FreshnessPolicy,
    catalog_id: Option<CatalogId>,
    quorum_policies: Vec<QuorumPolicy>,
    allow_unverified_local_dev: bool,
}

/// Builder for constructing a validated [`TrustPolicy`].
#[derive(Debug, Clone)]
pub struct TrustPolicyBuilder {
    issuer_keys: Vec<PublicKey>,
    snapshot_trust: SnapshotTrust,
    freshness: FreshnessPolicy,
    catalog_id: Option<CatalogId>,
    quorum_policies: Vec<QuorumPolicy>,
}

impl TrustPolicy {
    /// Starts a [`TrustPolicyBuilder`] with mandatory trusted `issuer_keys`,
    /// explicit [`SnapshotTrust`], and [`FreshnessPolicy`].
    #[must_use]
    pub const fn builder(
        issuer_keys: Vec<PublicKey>,
        snapshot_trust: SnapshotTrust,
        freshness: FreshnessPolicy,
    ) -> TrustPolicyBuilder {
        TrustPolicyBuilder {
            issuer_keys,
            snapshot_trust,
            freshness,
            catalog_id: None,
            quorum_policies: Vec::new(),
        }
    }

    /// Returns the trusted token-issuer Ed25519 public keys.
    #[must_use]
    pub fn issuer_keys(&self) -> &[PublicKey] {
        &self.issuer_keys
    }

    /// Returns the configured [`SnapshotTrust`] mode.
    #[must_use]
    pub const fn snapshot_trust(&self) -> &SnapshotTrust {
        &self.snapshot_trust
    }

    /// Returns the configured [`FreshnessPolicy`].
    #[must_use]
    pub const fn freshness(&self) -> FreshnessPolicy {
        self.freshness
    }

    /// Returns the optional pinned [`CatalogId`].
    #[must_use]
    pub const fn catalog_id(&self) -> Option<CatalogId> {
        self.catalog_id
    }

    /// Returns the configured positive endorsement quorum policies.
    #[must_use]
    pub fn quorum_policies(&self) -> &[QuorumPolicy] {
        &self.quorum_policies
    }

    /// Constructs an explicit local-development [`TrustPolicy`] when no
    /// external issuer, snapshot, or timestamp trust keys are configured.
    ///
    /// Still enforces `STORE` descriptor presence, WAL segment self-signature
    /// and Merkle root checks, BLAKE3 content verification, canonical Prolly
    /// validation, and fail-closed recall decoding, while relaxing trusted
    /// issuer/snapshot/timestamp key pins for local daemonless stores.
    #[must_use]
    pub const fn unverified_local_dev() -> Self {
        Self {
            issuer_keys: Vec::new(),
            snapshot_trust: SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: Vec::new(),
            },
            freshness: FreshnessPolicy::monotonic(0),
            catalog_id: None,
            quorum_policies: Vec::new(),
            allow_unverified_local_dev: true,
        }
    }

    /// Loads a strict [`TrustPolicy`] from optional environment trust-root
    /// variables (`TERRANE_ISSUER_KEYS`, `TERRANE_SNAPSHOT_KEYS`, and
    /// `TERRANE_TS_KEYS`, each comma-separated 64-character lowercase hex
    /// Ed25519 public keys).
    ///
    /// Returns `Ok(None)` when none of those variables are set or non-empty.
    /// Whenever `TERRANE_ISSUER_KEYS` is configured, issuer verification is
    /// strictly enforced (`require_trusted_issuers = true`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if any key is malformed or weak,
    /// if `TERRANE_SNAPSHOT_KEYS` or `TERRANE_TS_KEYS` is set without
    /// `TERRANE_ISSUER_KEYS`, or if `TERRANE_TS_KEYS` is set without
    /// `TERRANE_SNAPSHOT_KEYS`.
    pub fn from_env() -> Result<Option<Self>> {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    /// Loads a [`TrustPolicy`] from environment trust-root variables via
    /// [`Self::from_env`], falling back to [`Self::unverified_local_dev`] only
    /// when no trust-root environment variables are configured.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if any configured environment key
    /// variable is malformed or inconsistent.
    pub fn from_env_or_local_dev() -> Result<Self> {
        Ok(Self::from_env()?.unwrap_or_else(Self::unverified_local_dev))
    }

    /// Optionally loads an Ed25519 signing key from `path` via
    /// [`SigningKeyFile::load`] and adds its public key to this policy's
    /// trusted token-issuer keys.
    ///
    /// If `path` does not exist ([`ErrorKind::NotFound`]), `self` is returned
    /// unchanged. Any other I/O, permission, symlink, or format error fails
    /// closed.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if `path` exists but fails [`SigningKeyFile::load`]
    /// security or format checks.
    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub fn with_optional_key_file(mut self, path: impl AsRef<Path>) -> Result<Self> {
        match SigningKeyFile::load(path) {
            Ok(key) => {
                let pk = key.public_key();
                if !self.issuer_keys.contains(&pk) {
                    self.issuer_keys.push(pk);
                }
                if let SnapshotTrust::DaemonlessMonotonic {
                    ref mut snapshot_keys,
                } = self.snapshot_trust
                    && !snapshot_keys.contains(&pk)
                {
                    snapshot_keys.push(pk);
                }
                Ok(self)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(self),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn from_env_lookup<F>(lookup: F) -> Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let issuer_keys = parse_env_public_keys("TERRANE_ISSUER_KEYS", &lookup)?;
        let snapshot_keys = parse_env_public_keys("TERRANE_SNAPSHOT_KEYS", &lookup)?;
        let timestamp_keys = parse_env_public_keys("TERRANE_TS_KEYS", &lookup)?;

        if issuer_keys.is_empty() && snapshot_keys.is_empty() && timestamp_keys.is_empty() {
            return Ok(None);
        }
        if issuer_keys.is_empty() {
            return Err(Error::invalid_config(
                "TERRANE_ISSUER_KEYS must be set when TERRANE_SNAPSHOT_KEYS or TERRANE_TS_KEYS is configured",
            ));
        }
        if !timestamp_keys.is_empty() && snapshot_keys.is_empty() {
            return Err(Error::invalid_config(
                "TERRANE_SNAPSHOT_KEYS must be set when TERRANE_TS_KEYS is configured",
            ));
        }

        let snapshot_trust = if !timestamp_keys.is_empty() {
            SnapshotTrust::Signed {
                snapshot_keys,
                timestamp_keys,
            }
        } else {
            SnapshotTrust::DaemonlessMonotonic { snapshot_keys }
        };

        Ok(Some(Self {
            issuer_keys,
            snapshot_trust,
            freshness: FreshnessPolicy::monotonic(0),
            catalog_id: None,
            quorum_policies: Vec::new(),
            allow_unverified_local_dev: false,
        }))
    }

    #[allow(dead_code)]
    pub(crate) const fn is_unverified_local_dev(&self) -> bool {
        self.allow_unverified_local_dev
    }
}

fn parse_env_public_keys<F>(var_name: &str, lookup: &F) -> Result<Vec<PublicKey>>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = lookup(var_name) else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let pk = PublicKey::parse(item).map_err(|err| {
            Error::invalid_config(format!("invalid Ed25519 public key in {var_name}: {err}"))
        })?;
        keys.push(pk);
    }
    Ok(keys)
}

impl TrustPolicyBuilder {
    /// Pins the expected 16-byte [`CatalogId`] stored in the target store's
    /// `STORE` record.
    #[must_use]
    pub const fn catalog_id(mut self, catalog_id: CatalogId) -> Self {
        self.catalog_id = Some(catalog_id);
        self
    }

    /// Appends a [`QuorumPolicy`] evaluated during catalog provenance selection.
    #[must_use]
    pub fn add_quorum_policy(mut self, policy: QuorumPolicy) -> Self {
        self.quorum_policies.push(policy);
        self
    }

    /// Optionally loads an Ed25519 signing key from `path` via
    /// [`SigningKeyFile::load`] and adds its public key to this builder's
    /// trusted token-issuer keys (and snapshot keys when using
    /// [`SnapshotTrust::DaemonlessMonotonic`]).
    ///
    /// If `path` does not exist ([`ErrorKind::NotFound`]), `self` is returned
    /// unchanged so [`Self::build`] still fails closed when no other issuer
    /// keys were configured. Any permission, symlink, or format error fails
    /// closed immediately.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if `path` exists but fails [`SigningKeyFile::load`]
    /// security or format checks.
    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub fn with_optional_key_file(mut self, path: impl AsRef<Path>) -> Result<Self> {
        match SigningKeyFile::load(path) {
            Ok(key) => {
                let pk = key.public_key();
                if !self.issuer_keys.contains(&pk) {
                    self.issuer_keys.push(pk);
                }
                if let SnapshotTrust::DaemonlessMonotonic {
                    ref mut snapshot_keys,
                } = self.snapshot_trust
                    && !snapshot_keys.contains(&pk)
                {
                    snapshot_keys.push(pk);
                }
                Ok(self)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(self),
            Err(err) => Err(err),
        }
    }

    /// Validates all trust roots and builds a [`TrustPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `issuer_keys` is empty, any
    /// required snapshot/timestamp key list is empty, `Strict` freshness is
    /// combined with `DaemonlessMonotonic`, or clock skew exceeds 30 seconds.
    pub fn build(self) -> Result<TrustPolicy> {
        if self.issuer_keys.is_empty() {
            return Err(Error::invalid_config(
                "TrustPolicy requires at least one trusted token issuer public key",
            ));
        }

        self.freshness.validate()?;

        match &self.snapshot_trust {
            SnapshotTrust::Signed {
                snapshot_keys,
                timestamp_keys,
            } => {
                if snapshot_keys.is_empty() {
                    return Err(Error::invalid_config(
                        "SnapshotTrust::Signed requires non-empty snapshot_keys",
                    ));
                }
                if timestamp_keys.is_empty() {
                    return Err(Error::invalid_config(
                        "SnapshotTrust::Signed requires non-empty timestamp_keys",
                    ));
                }
            }
            SnapshotTrust::DaemonlessMonotonic { snapshot_keys } => {
                if snapshot_keys.is_empty() {
                    return Err(Error::invalid_config(
                        "SnapshotTrust::DaemonlessMonotonic requires non-empty snapshot_keys",
                    ));
                }
                if matches!(self.freshness, FreshnessPolicy::Strict { .. }) {
                    return Err(Error::invalid_config(
                        "FreshnessPolicy::Strict cannot be combined with \
                         SnapshotTrust::DaemonlessMonotonic (signed timestamp_keys are required)",
                    ));
                }
            }
        }

        Ok(TrustPolicy {
            issuer_keys: self.issuer_keys,
            snapshot_trust: self.snapshot_trust,
            freshness: self.freshness,
            catalog_id: self.catalog_id,
            quorum_policies: self.quorum_policies,
            allow_unverified_local_dev: false,
        })
    }
}

/// One prioritized provenance routing tier inside a [`Selector`].
///
/// `allow_fallback_on_recall` defaults strictly to `false` so recalled entries
/// in a higher tier fail closed rather than silently falling back to a lower
/// trust tier.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tier {
    name: String,
    required_labels: Vec<ScopedLabel>,
    priority: u64,
    allow_fallback_on_miss: bool,
    allow_fallback_on_recall: bool,
}

impl Tier {
    /// Creates a new validated [`Tier`] with `allow_fallback_on_miss = false`
    /// and `allow_fallback_on_recall = false`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `name` is empty or contains NUL.
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        if name.is_empty() || name.as_bytes().contains(&0x00) {
            return Err(Error::invalid_input(
                "selector tier name must be non-empty NUL-free UTF-8",
            ));
        }
        Ok(Self {
            name,
            required_labels: Vec::new(),
            priority: 0,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        })
    }

    /// Requires `label` on every candidate variant admitted by this tier.
    #[must_use]
    pub fn require_label(mut self, label: ScopedLabel) -> Self {
        self.required_labels.push(label);
        self
    }

    /// Sets the numeric priority of this tier (higher priorities are evaluated first).
    #[must_use]
    pub const fn priority(mut self, priority: u64) -> Self {
        self.priority = priority;
        self
    }

    /// Configures whether a miss in this tier may fall back to lower-priority tiers.
    #[must_use]
    pub const fn allow_fallback_on_miss(mut self, allow: bool) -> Self {
        self.allow_fallback_on_miss = allow;
        self
    }

    /// Configures whether a recall in this tier may fall back to lower-priority
    /// tiers (defaults strictly to `false`).
    #[must_use]
    pub const fn allow_fallback_on_recall(mut self, allow: bool) -> Self {
        self.allow_fallback_on_recall = allow;
        self
    }

    /// Returns the tier's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the required provenance labels for this tier.
    #[must_use]
    pub fn required_labels(&self) -> &[ScopedLabel] {
        &self.required_labels
    }

    /// Returns the tier priority.
    #[must_use]
    pub const fn priority_value(&self) -> u64 {
        self.priority
    }

    /// Returns whether miss fallback is enabled.
    #[must_use]
    pub const fn allows_fallback_on_miss(&self) -> bool {
        self.allow_fallback_on_miss
    }

    /// Returns whether recall fallback is enabled.
    #[must_use]
    pub const fn allows_fallback_on_recall(&self) -> bool {
        self.allow_fallback_on_recall
    }

    pub(crate) fn to_catalog(&self) -> CatalogTier {
        CatalogTier {
            name: self.name.as_bytes().to_vec(),
            required_labels: self
                .required_labels
                .iter()
                .map(ScopedLabel::to_catalog)
                .collect(),
            priority: self.priority,
            allow_fallback_on_miss: self.allow_fallback_on_miss,
            allow_fallback_on_recall: self.allow_fallback_on_recall,
        }
    }
}

/// Validated provenance routing selector sent with catalog queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    tiers: Vec<Tier>,
    required_local: Vec<ScopedLabel>,
    freshness: FreshnessPolicy,
}

/// Builder for constructing a validated [`Selector`].
#[derive(Debug, Clone)]
pub struct SelectorBuilder {
    tiers: Vec<Tier>,
    required_local: Vec<ScopedLabel>,
    freshness: FreshnessPolicy,
}

impl Selector {
    /// Starts a [`SelectorBuilder`] enforcing `freshness`.
    #[must_use]
    pub const fn builder(freshness: FreshnessPolicy) -> SelectorBuilder {
        SelectorBuilder {
            tiers: Vec::new(),
            required_local: Vec::new(),
            freshness,
        }
    }

    /// Constructs a single-tier monotonic selector (`floor = 0`) with
    /// `allow_fallback_on_recall = false`.
    #[must_use]
    pub fn default_monotonic() -> Self {
        Self {
            tiers: vec![Tier {
                name: "default".to_owned(),
                required_labels: Vec::new(),
                priority: 0,
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            }],
            required_local: Vec::new(),
            freshness: FreshnessPolicy::monotonic(0),
        }
    }

    /// Constructs a single-tier strict selector with `max_age`, standard 5-second
    /// clock skew tolerance, and `allow_fallback_on_recall = false`.
    #[must_use]
    pub fn strict(max_age: NonZeroU64) -> Self {
        Self {
            tiers: vec![Tier {
                name: "default".to_owned(),
                required_labels: Vec::new(),
                priority: 0,
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            }],
            required_local: Vec::new(),
            freshness: FreshnessPolicy::strict(max_age),
        }
    }

    /// Returns the selector's non-empty priority tiers.
    #[must_use]
    pub fn tiers(&self) -> &[Tier] {
        &self.tiers
    }

    /// Returns the locally required policy labels.
    #[must_use]
    pub fn required_local(&self) -> &[ScopedLabel] {
        &self.required_local
    }

    /// Returns the selector's [`FreshnessPolicy`].
    #[must_use]
    pub const fn freshness(&self) -> FreshnessPolicy {
        self.freshness
    }

    /// Parses a structured CLI `--selector SPEC` string into a validated
    /// [`Selector`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `raw` violates the selector
    /// specification grammar or contains non-UTF-8 tier/label names.
    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub fn parse_spec(raw: &str) -> Result<Self> {
        let parsed = terrane_config::parse_selector_spec(raw)
            .ok_or_else(|| Error::invalid_input(format!("invalid selector spec `{raw}`")))?;
        let freshness = match parsed.freshness {
            CatalogFreshnessMode::Monotonic => FreshnessPolicy::monotonic(parsed.local_floor_seq),
            CatalogFreshnessMode::Strict { max_age } => {
                let nz = NonZeroU64::new(max_age).ok_or_else(|| {
                    Error::invalid_input("strict freshness max_age must be positive")
                })?;
                FreshnessPolicy::Strict {
                    max_age: nz,
                    max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
                    min_floor_seq: parsed.local_floor_seq,
                }
            }
        };

        let mut tiers = Vec::with_capacity(parsed.tiers.len());
        for t in &parsed.tiers {
            let name = std::str::from_utf8(&t.name)
                .map_err(|_| Error::invalid_input("selector tier name must be valid UTF-8"))?;
            let mut tier = Tier::new(name)?
                .priority(t.priority)
                .allow_fallback_on_miss(t.allow_fallback_on_miss)
                .allow_fallback_on_recall(t.allow_fallback_on_recall);
            for lbl in &t.required_labels {
                tier = tier.require_label(ScopedLabel::from_catalog(lbl)?);
            }
            tiers.push(tier);
        }

        let mut required_local = Vec::with_capacity(parsed.required_local.len());
        for lbl in &parsed.required_local {
            required_local.push(ScopedLabel::from_catalog(lbl)?);
        }

        let mut builder = Self::builder(freshness);
        for tier in tiers {
            builder = builder.tier(tier);
        }
        builder.required_local = required_local;
        builder.build()
    }

    /// Returns a copy of this selector with its freshness mode updated to
    /// `freshness`, preserving any existing rollback floor when `freshness`
    /// carries `min_floor_seq == 0`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `freshness` fails validation.
    pub fn with_freshness(mut self, freshness: FreshnessPolicy) -> Result<Self> {
        freshness.validate()?;
        let floor = if freshness.min_floor_seq() > 0 {
            freshness.min_floor_seq()
        } else {
            self.freshness.min_floor_seq()
        };
        self.freshness = match freshness {
            FreshnessPolicy::Monotonic { .. } => FreshnessPolicy::Monotonic {
                min_floor_seq: floor,
            },
            FreshnessPolicy::Strict {
                max_age,
                max_clock_skew_secs,
                ..
            } => FreshnessPolicy::Strict {
                max_age,
                max_clock_skew_secs,
                min_floor_seq: floor,
            },
        };
        Ok(self)
    }

    #[allow(dead_code)]
    pub(crate) fn to_catalog(&self) -> CatalogSelector {
        CatalogSelector {
            tiers: self.tiers.iter().map(Tier::to_catalog).collect(),
            required_local: self
                .required_local
                .iter()
                .map(ScopedLabel::to_catalog)
                .collect(),
            freshness: self.freshness.to_catalog_mode(),
            local_floor_seq: self.freshness.min_floor_seq(),
        }
    }
}

impl SelectorBuilder {
    /// Adds a routing [`Tier`] to the selector.
    #[must_use]
    pub fn tier(mut self, tier: Tier) -> Self {
        self.tiers.push(tier);
        self
    }

    /// Adds a `LocalPolicy` label required by the local reader context.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` or `value` fails label validation.
    pub fn require_local_label(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self> {
        self.required_local
            .push(ScopedLabel::local_policy(key, value)?);
        Ok(self)
    }

    /// Validates and builds the [`Selector`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if no tiers were added or freshness
    /// configuration is invalid.
    pub fn build(self) -> Result<Selector> {
        if self.tiers.is_empty() {
            return Err(Error::invalid_config(
                "Selector requires at least one routing tier",
            ));
        }
        self.freshness.validate()?;
        Ok(Selector {
            tiers: self.tiers,
            required_local: self.required_local,
            freshness: self.freshness,
        })
    }
}

/// Immutable target bound by a positive [`SignedEndorsement`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndorsementTarget {
    /// 16-byte catalog identity from `STORE`.
    pub catalog_id: CatalogId,
    /// Disclosure domain owning the catalog entry.
    pub domain: Domain,
    /// Catalog namespace containing the key.
    pub namespace: Namespace,
    /// Namespace-scoped catalog key bytes.
    pub key: Vec<u8>,
    /// Immutable content digest being endorsed.
    pub content_id: ObjectDigest,
    /// Optional closure digest binding the entire reachable payload closure.
    pub closure_digest: Option<ObjectDigest>,
}

impl EndorsementTarget {
    /// Constructs a new [`EndorsementTarget`].
    #[must_use]
    pub fn new(
        catalog_id: CatalogId,
        domain: Domain,
        namespace: Namespace,
        key: impl Into<Vec<u8>>,
        content_id: ObjectDigest,
    ) -> Self {
        Self {
            catalog_id,
            domain,
            namespace,
            key: key.into(),
            content_id,
            closure_digest: None,
        }
    }

    /// Binds an optional closure digest to this endorsement target.
    #[must_use]
    pub const fn with_closure_digest(mut self, closure_digest: ObjectDigest) -> Self {
        self.closure_digest = Some(closure_digest);
        self
    }

    pub(crate) fn to_catalog(&self) -> CatalogDigestTarget {
        CatalogDigestTarget {
            catalog_id: self.catalog_id.as_bytes().to_vec(),
            domain: self.domain.to_format(),
            ns: self.namespace.as_bytes().to_vec(),
            key: self.key.clone(),
            content_id: self.content_id.to_core(),
            closure_digest: self.closure_digest.map(ObjectDigest::to_core),
        }
    }
}

/// Cryptographically signed positive endorsement asserting
/// `endorsed.<label_key> = <label_value>` for an immutable [`EndorsementTarget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEndorsement {
    inner: CatalogEndorsement,
    target: EndorsementTarget,
    label_key: String,
    label_value: String,
    endorser: PublicKey,
}

impl SignedEndorsement {
    /// Signs a positive endorsement over `target` with `signer`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `target.key` is empty or the
    /// label is invalid, or [`ErrorKind::Internal`] if signing fails.
    pub fn sign(
        target: EndorsementTarget,
        label_key: impl Into<String>,
        label_value: impl Into<String>,
        expires_at: Option<u64>,
        signer: &SigningKey,
    ) -> Result<Self> {
        if target.key.is_empty() {
            return Err(Error::invalid_input(
                "endorsement target key must be non-empty",
            ));
        }
        let label = ScopedLabel::endorsed(label_key, label_value)?;
        let endorser = signer.public_key();
        let mut inner = CatalogEndorsement {
            target: target.to_catalog(),
            label_key: label.key.as_bytes().to_vec(),
            label_value: label.value.as_bytes().to_vec(),
            expires_at,
            endorser: endorser.as_bytes().to_vec(),
            signature: Vec::new(),
        };
        let seed = signer.as_dalek().to_bytes();
        inner.sign(&Ed25519StrictScheme, &seed).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("sign endorsement: {err}"))
                .with_operation("sign_endorsement")
                .with_source(err)
        })?;
        if !inner.is_well_formed() {
            return Err(Error::invalid_input(
                "signed endorsement is not well-formed",
            ));
        }
        Ok(Self {
            inner,
            target,
            label_key: label.key,
            label_value: label.value,
            endorser,
        })
    }

    /// Returns the immutable target bound by this endorsement.
    #[must_use]
    pub const fn target(&self) -> &EndorsementTarget {
        &self.target
    }

    /// Returns the unscoped endorsed label key.
    #[must_use]
    pub fn label_key(&self) -> &str {
        &self.label_key
    }

    /// Returns the endorsed label value.
    #[must_use]
    pub fn label_value(&self) -> &str {
        &self.label_value
    }

    /// Returns the optional expiry timestamp in Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> Option<u64> {
        self.inner.expires_at
    }

    /// Returns the endorser's Ed25519 [`PublicKey`].
    #[must_use]
    pub const fn endorser(&self) -> PublicKey {
        self.endorser
    }

    /// Computes the canonical content-addressed endorsement identifier
    /// (`BLAKE3(canonical_cbor)`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if canonical CBOR encoding fails.
    pub fn id(&self) -> Result<ObjectDigest> {
        let bytes = self.inner.encode().map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode endorsement: {err}"))
                .with_operation("endorsement_id")
                .with_source(err)
        })?;
        Ok(ObjectDigest::from_bytes(*blake3::hash(&bytes).as_bytes()))
    }

    #[allow(dead_code)]
    pub(crate) fn as_catalog(&self) -> &CatalogEndorsement {
        &self.inner
    }
}

/// Target of a permanent negative exclusion (recall or token revocation).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecallTarget {
    /// Recall every variant carrying `content_id`.
    ContentDigest(ObjectDigest),
    /// Recall every variant matching the timestamp-invariant unsigned payload hash.
    UnsignedPayload(ObjectDigest),
    /// Revoke every variant produced by `token_id`, recording its issuer-bound
    /// `token_expiry` for oracle-free tombstone drain.
    TokenId {
        /// Content-addressed root token identifier.
        id: ObjectDigest,
        /// Issuer-signed expiry timestamp of the revoked token.
        token_expiry: u64,
    },
}

impl RecallTarget {
    #[allow(dead_code)]
    pub(crate) const fn to_catalog(&self) -> CatalogRecallTarget {
        match *self {
            Self::ContentDigest(d) => CatalogRecallTarget::ContentDigest(d.to_core()),
            Self::UnsignedPayload(d) => CatalogRecallTarget::UnsignedPayload(d.to_core()),
            Self::TokenId { id, token_expiry } => CatalogRecallTarget::TokenId {
                id: id.to_core(),
                token_expiry,
            },
        }
    }
}

/// Request payload for a domain-scoped or store-wide permanent recall.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecallRequest {
    /// Excluded content digest, unsigned payload digest, or revoked token ID.
    pub target: RecallTarget,
    /// Human- or machine-readable reason recorded on the recall tombstone.
    pub reason: String,
    /// Optional explicit Unix timestamp when the recall occurred (defaults to
    /// the observed store clock when `None`).
    pub recalled_at: Option<u64>,
    root_block: Option<terrane_authz::RootBlock>,
}

impl RecallRequest {
    /// Creates a new [`RecallRequest`] for `target` and `reason`.
    #[must_use]
    pub fn new(target: RecallTarget, reason: impl Into<String>) -> Self {
        Self {
            target,
            reason: reason.into(),
            recalled_at: None,
            root_block: None,
        }
    }

    /// Sets an explicit `recalled_at` Unix timestamp on the recall entry.
    #[must_use]
    pub const fn recalled_at(mut self, unix_secs: u64) -> Self {
        self.recalled_at = Some(unix_secs);
        self
    }

    /// Attaches the issuer-signed root capability token CBOR for a
    /// [`RecallTarget::TokenId`] recall so gateways can verify the revoked
    /// token's authentic `token_expiry`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `token_cbor` is not a valid
    /// capability token or if its ID / expiry disagrees with a
    /// [`RecallTarget::TokenId`] target.
    pub fn with_root_token_cbor(mut self, token_cbor: &[u8]) -> Result<Self> {
        let token = terrane_authz::token::decode_token(token_cbor).map_err(|err| {
            Error::invalid_input(format!("invalid root token CBOR: {err}")).with_source(err)
        })?;
        let computed_id = token.id().map_err(|err| {
            Error::invalid_input(format!("compute root token id: {err}")).with_source(err)
        })?;
        if let RecallTarget::TokenId { id, token_expiry } = self.target {
            if ObjectDigest::from_core(computed_id) != id {
                return Err(Error::invalid_input(format!(
                    "root token ID {} does not match recall target {id}",
                    ObjectDigest::from_core(computed_id)
                )));
            }
            if token.root.expiry != token_expiry {
                return Err(Error::invalid_input(format!(
                    "root token expiry {} does not match recall target expiry {token_expiry}",
                    token.root.expiry
                )));
            }
        }
        self.root_block = Some(token.root);
        Ok(self)
    }

    /// Computes the canonical content-addressed recall identifier
    /// (`BLAKE3(canonical_cbor)`) using `self.recalled_at.unwrap_or(fallback_now)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if canonical CBOR encoding fails.
    pub fn id(&self, fallback_now: u64) -> Result<ObjectDigest> {
        let entry = self.to_catalog_entry(fallback_now);
        let bytes = entry.encode().map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode recall: {err}"))
                .with_operation("recall_id")
                .with_source(err)
        })?;
        Ok(ObjectDigest::from_bytes(*blake3::hash(&bytes).as_bytes()))
    }

    #[allow(dead_code)]
    pub(crate) fn root_block(&self) -> Option<&terrane_authz::RootBlock> {
        self.root_block.as_ref()
    }

    #[allow(dead_code)]
    pub(crate) fn to_catalog_entry(&self, fallback_now: u64) -> CatalogRecallEntry {
        CatalogRecallEntry {
            target: self.target.to_catalog(),
            reason: self.reason.as_bytes().to_vec(),
            recalled_at: self.recalled_at.unwrap_or(fallback_now),
        }
    }
}

/// Explicit opt-in administrative capability required to submit permanent
/// domain or global recalls.
///
/// Wrapping [`Credentials`] in [`AdminCapability`] prevents accidental recall
/// invocations and validates locally that the wrapped token actually carries
/// `Admin` authority.
#[derive(Clone)]
pub struct AdminCapability {
    credentials: Credentials,
}

impl AdminCapability {
    /// Validates that `credentials` carry `Admin` verb authority and wraps them
    /// in an [`AdminCapability`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] if `credentials` do not include an
    /// `Admin` grant across the root block and every attenuation link.
    pub fn new(credentials: Credentials) -> Result<Self> {
        if !credentials.has_admin_grant() {
            return Err(Error::new(
                ErrorKind::Unauthorized,
                "AdminCapability requires credentials carrying the `admin` verb grant",
            )
            .with_operation("admin_capability_new"));
        }
        Ok(Self { credentials })
    }

    /// Returns a shared reference to the underlying admin [`Credentials`].
    #[must_use]
    pub const fn credentials(&self) -> &Credentials {
        &self.credentials
    }
}

impl fmt::Debug for AdminCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminCapability")
            .field("subject", &self.credentials.subject())
            .finish()
    }
}

/// Bounded writer-ID pool (`<prefix>-00`..`<prefix>-{N-1}`) wrapping
/// `BoundedWriterPool` to bound `Manifest.watermarks` growth under ephemeral
/// worker churn.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug, Clone)]
pub struct WriterPool {
    inner: Arc<terrane_store::BoundedWriterPool>,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl WriterPool {
    /// Creates a [`WriterPool`] with `pool_size` slots (`1..=4096`) prefixed by
    /// `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `pool_size` is out of range or
    /// `prefix` yields invalid WAL writer names.
    pub fn new(prefix: impl Into<String>, pool_size: usize) -> Result<Self> {
        let inner = terrane_store::BoundedWriterPool::new(prefix, pool_size).map_err(|err| {
            Error::invalid_config(format!("invalid writer pool: {err}")).with_source(err)
        })?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Creates a [`WriterPool`] using the default `"writer"` prefix.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `pool_size` is out of range.
    pub fn with_default_prefix(pool_size: usize) -> Result<Self> {
        Self::new("writer", pool_size)
    }

    /// Returns the configured slot prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        self.inner.prefix()
    }

    /// Returns the fixed number of writer slots in this pool.
    #[must_use]
    pub fn size(&self) -> usize {
        self.inner.pool_size()
    }

    /// Returns all canonical [`WriterId`] slots in ascending order.
    #[must_use]
    pub fn all_slots(&self) -> Vec<WriterId> {
        self.inner
            .all_slots()
            .iter()
            .filter_map(|raw| std::str::from_utf8(raw).ok())
            .filter_map(|s| WriterId::parse(s).ok())
            .collect()
    }

    /// Selects the next [`WriterId`] in lock-free round-robin order.
    #[must_use]
    pub fn next_slot(&self) -> WriterId {
        let raw = self.inner.next_slot();
        // `BoundedWriterPool::new` validates every slot with `valid_writer_name`.
        let text = String::from_utf8(raw).unwrap_or_else(|_| "writer-00".to_owned());
        WriterId::parse(&text).unwrap_or_else(|_| unreachable_writer_fallback())
    }

    /// Deterministically maps an arbitrary affinity key to one bounded pool slot.
    #[must_use]
    pub fn slot_for_key(&self, affinity_key: &[u8]) -> WriterId {
        let raw = self.inner.slot_for_key(affinity_key);
        let text = String::from_utf8(raw).unwrap_or_else(|_| "writer-00".to_owned());
        WriterId::parse(&text).unwrap_or_else(|_| unreachable_writer_fallback())
    }

    #[allow(dead_code)]
    pub(crate) fn inner(&self) -> &Arc<terrane_store::BoundedWriterPool> {
        &self.inner
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
fn unreachable_writer_fallback() -> WriterId {
    // Only invoked if an already-validated pool slot somehow failed UTF-8;
    // keep panic-free by parsing a statically valid literal.
    match WriterId::parse("writer-00") {
        Ok(id) => id,
        Err(_) => {
            // Statically impossible: "writer-00" satisfies `valid_writer_name`.
            unreachable!("static writer literal is always valid")
        }
    }
}

/// Write identity configuration supplied to direct object-store writers.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WriteCapability {
    /// Single dedicated WAL writer identity paired with its signing [`Credentials`].
    TokenBound {
        /// Capability token and matching holder signing key.
        credentials: Credentials,
        /// Dedicated WAL writer identifier.
        writer_id: WriterId,
    },
    /// Bounded pool of WAL writer slots shared across ephemeral tasks.
    Pool {
        /// Default capability token and matching holder signing key.
        credentials: Credentials,
        /// Bounded writer pool (`Arc`-backed).
        pool: Arc<WriterPool>,
        /// Optional per-slot [`Credentials`] keyed by slot [`WriterId`] so each
        /// pooled slot signs its WAL segments with a token bound to that slot's
        /// `writer_id` claim.
        slot_credentials: std::collections::BTreeMap<WriterId, Credentials>,
    },
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl WriteCapability {
    /// Constructs a [`Self::TokenBound`] capability by extracting the
    /// issuer-bound `writer_id` claim from `credentials`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `credentials` do not carry a
    /// valid `writer_id` root claim.
    pub fn from_credentials(credentials: Credentials) -> Result<Self> {
        let writer_id = credentials.writer_id().ok_or_else(|| {
            Error::invalid_config(
                "credentials lack a valid `writer_id` claim; pass WriteCapability::token_bound \
                 or WriteCapability::pool explicitly",
            )
        })?;
        Ok(Self::TokenBound {
            credentials,
            writer_id,
        })
    }

    /// Constructs a [`Self::TokenBound`] capability, failing closed if the
    /// token carries a conflicting `writer_id` claim.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if the token carries a `writer_id`
    /// claim that differs from `writer_id`.
    pub fn token_bound(credentials: Credentials, writer_id: WriterId) -> Result<Self> {
        if let Some(bound) = credentials.writer_id()
            && bound != writer_id
        {
            return Err(Error::invalid_config(format!(
                "writer_id `{writer_id}` conflicts with token-bound writer_id `{bound}`"
            )));
        }
        Ok(Self::TokenBound {
            credentials,
            writer_id,
        })
    }

    /// Constructs a [`Self::Pool`] capability backed by `pool` and shared
    /// default `credentials`.
    #[must_use]
    pub fn pool(credentials: Credentials, pool: Arc<WriterPool>) -> Self {
        Self::Pool {
            credentials,
            pool,
            slot_credentials: std::collections::BTreeMap::new(),
        }
    }

    /// Constructs a [`Self::Pool`] capability with explicit per-slot
    /// [`Credentials`] bound to each slot's `writer_id` claim.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if any slot in `pool` is missing
    /// from `slot_credentials` or carries a mismatched `writer_id` claim.
    pub fn pool_with_slot_credentials(
        pool: Arc<WriterPool>,
        slot_credentials: std::collections::BTreeMap<WriterId, Credentials>,
    ) -> Result<Self> {
        let slots = pool.all_slots();
        let mut default_creds: Option<Credentials> = None;
        for slot in &slots {
            let creds = slot_credentials.get(slot).ok_or_else(|| {
                Error::invalid_config(format!(
                    "missing slot credentials for pooled writer `{slot}`"
                ))
            })?;
            if let Some(bound) = creds.writer_id()
                && &bound != slot
            {
                return Err(Error::invalid_config(format!(
                    "slot credentials for `{slot}` carry conflicting writer_id `{bound}`"
                )));
            }
            if default_creds.is_none() {
                default_creds = Some(creds.clone());
            }
        }
        let credentials = default_creds
            .ok_or_else(|| Error::invalid_config("writer pool must contain at least one slot"))?;
        Ok(Self::Pool {
            credentials,
            pool,
            slot_credentials,
        })
    }

    /// Returns the default signing [`Credentials`] carried by this capability.
    #[must_use]
    pub const fn credentials(&self) -> &Credentials {
        match self {
            Self::TokenBound { credentials, .. } | Self::Pool { credentials, .. } => credentials,
        }
    }

    /// Returns the signing [`Credentials`] for `writer_id`, preferring
    /// per-slot credentials when configured.
    #[must_use]
    pub fn credentials_for(&self, writer_id: &WriterId) -> &Credentials {
        match self {
            Self::TokenBound { credentials, .. } => credentials,
            Self::Pool {
                credentials,
                slot_credentials,
                ..
            } => slot_credentials.get(writer_id).unwrap_or(credentials),
        }
    }

    /// Returns every [`WriterId`] addressable under this write capability.
    #[must_use]
    pub fn writer_ids(&self) -> Vec<WriterId> {
        match self {
            Self::TokenBound { writer_id, .. } => vec![writer_id.clone()],
            Self::Pool { pool, .. } => pool.all_slots(),
        }
    }

    /// Selects a [`WriterId`] for a new write session.
    #[must_use]
    pub fn select_writer(&self) -> WriterId {
        match self {
            Self::TokenBound { writer_id, .. } => writer_id.clone(),
            Self::Pool { pool, .. } => pool.next_slot(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_policy_validates_non_empty_keys_and_skew_bounds() {
        let pk1 = SigningKey::from_bytes([0x01; 32]).public_key();
        let pk2 = SigningKey::from_bytes([0x02; 32]).public_key();
        let pk3 = SigningKey::from_bytes([0x03; 32]).public_key();
        let Some(max_age) = NonZeroU64::new(300) else {
            panic!("non-zero");
        };

        // Empty issuer_keys fails closed.
        assert!(
            TrustPolicy::builder(
                Vec::new(),
                SnapshotTrust::Signed {
                    snapshot_keys: vec![pk2],
                    timestamp_keys: vec![pk3],
                },
                FreshnessPolicy::strict(max_age),
            )
            .build()
            .is_err()
        );

        // Skew > 30s fails closed.
        assert!(
            TrustPolicy::builder(
                vec![pk1],
                SnapshotTrust::Signed {
                    snapshot_keys: vec![pk2],
                    timestamp_keys: vec![pk3],
                },
                FreshnessPolicy::Strict {
                    max_age,
                    max_clock_skew_secs: 31,
                    min_floor_seq: 0,
                },
            )
            .build()
            .is_err()
        );

        // Strict freshness + DaemonlessMonotonic fails closed.
        assert!(
            TrustPolicy::builder(
                vec![pk1],
                SnapshotTrust::DaemonlessMonotonic {
                    snapshot_keys: vec![pk2],
                },
                FreshnessPolicy::strict(max_age),
            )
            .build()
            .is_err()
        );

        // Valid signed policy succeeds.
        assert!(
            TrustPolicy::builder(
                vec![pk1],
                SnapshotTrust::Signed {
                    snapshot_keys: vec![pk2],
                    timestamp_keys: vec![pk3],
                },
                FreshnessPolicy::Strict {
                    max_age,
                    max_clock_skew_secs: 30,
                    min_floor_seq: 4,
                },
            )
            .catalog_id(CatalogId::from_bytes([0xAA; 16]))
            .build()
            .is_ok()
        );
    }

    #[test]
    fn selector_requires_non_empty_tiers_and_disables_recall_fallback_by_default() {
        assert!(
            Selector::builder(FreshnessPolicy::monotonic(0))
                .build()
                .is_err()
        );
        let Ok(tier) = Tier::new("prod") else {
            panic!("valid tier");
        };
        assert!(!tier.allows_fallback_on_recall());
        assert!(!tier.allows_fallback_on_miss());

        let sel = Selector::default_monotonic();
        assert_eq!(sel.tiers().len(), 1);
        assert!(!sel.tiers()[0].allows_fallback_on_recall());
    }

    #[test]
    fn trust_policy_from_env_lookup_enforces_keys_and_combinations() {
        let pk1 = SigningKey::from_bytes([0x11; 32]).public_key();
        let pk2 = SigningKey::from_bytes([0x22; 32]).public_key();
        let pk3 = SigningKey::from_bytes([0x33; 32]).public_key();

        // Unset env returns None.
        assert_eq!(TrustPolicy::from_env_lookup(|_| None).ok(), Some(None));

        // Snapshot key without issuer key fails closed.
        let missing_issuer = TrustPolicy::from_env_lookup(|k| {
            (k == "TERRANE_SNAPSHOT_KEYS").then(|| pk2.to_string())
        });
        assert!(missing_issuer.is_err());

        // TS key without snapshot key fails closed.
        let missing_snap = TrustPolicy::from_env_lookup(|k| match k {
            "TERRANE_ISSUER_KEYS" => Some(pk1.to_string()),
            "TERRANE_TS_KEYS" => Some(pk3.to_string()),
            _ => None,
        });
        assert!(missing_snap.is_err());

        // Issuer-only policy is strict on issuers and daemonless on snapshots.
        let Ok(Some(issuer_only)) =
            TrustPolicy::from_env_lookup(|k| (k == "TERRANE_ISSUER_KEYS").then(|| pk1.to_string()))
        else {
            panic!("expected issuer-only trust policy");
        };
        assert!(!issuer_only.is_unverified_local_dev());
        assert_eq!(issuer_only.issuer_keys(), &[pk1]);

        // Full issuer + snapshot + timestamp keys build SnapshotTrust::Signed.
        let Ok(Some(signed)) = TrustPolicy::from_env_lookup(|k| match k {
            "TERRANE_ISSUER_KEYS" => Some(pk1.to_string()),
            "TERRANE_SNAPSHOT_KEYS" => Some(pk2.to_string()),
            "TERRANE_TS_KEYS" => Some(pk3.to_string()),
            _ => None,
        }) else {
            panic!("expected signed trust policy");
        };
        assert!(!signed.is_unverified_local_dev());
        assert!(matches!(
            signed.snapshot_trust(),
            SnapshotTrust::Signed { .. }
        ));

        // Local dev opt-in is explicitly flagged.
        let local = TrustPolicy::unverified_local_dev();
        assert!(local.is_unverified_local_dev());
    }

    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    #[test]
    fn trust_policy_with_optional_key_file_adds_existing_and_ignores_missing() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let missing = tmp.path().join("does-not-exist.key");
        let pk1 = SigningKey::from_bytes([0x41; 32]).public_key();

        let base = TrustPolicy::builder(
            vec![pk1],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![pk1],
            },
            FreshnessPolicy::monotonic(0),
        )
        .with_optional_key_file(&missing)
        .unwrap_or_else(|e| panic!("{e}"))
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(base.issuer_keys(), &[pk1]);

        // Missing key file with no other issuers still fails closed on build().
        let empty = TrustPolicy::builder(
            Vec::new(),
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: Vec::new(),
            },
            FreshnessPolicy::monotonic(0),
        )
        .with_optional_key_file(&missing)
        .unwrap_or_else(|e| panic!("{e}"))
        .build();
        assert!(empty.is_err());

        // Existing valid 0600 key file is loaded and trusted.
        let key_path = tmp.path().join("signer.key");
        let created = SigningKeyFile::load_or_create(&key_path).unwrap_or_else(|e| panic!("{e}"));
        let with_key = base
            .with_optional_key_file(&key_path)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(with_key.issuer_keys().contains(&pk1));
        assert!(with_key.issuer_keys().contains(&created.public_key()));
    }
}
