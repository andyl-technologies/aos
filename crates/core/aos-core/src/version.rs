//! Canonical AOS release version and identifier grammar.
//!
//! All release-facing surfaces — `aos-release-format`, `aos-registry-format`,
//! `aos-oci-types`, `aos-hub-db`, and `aos-release-engine` — share this single
//! strict, bijective, `Ord`-consistent grammar so release versions, release
//! identifiers, Git source tags, and OCI release tags never drift across
//! parsers.
//!
//! # Grammar
//!
//! ```text
//! ReleaseVersion   := <YYYY>.<M>.<P> [ -rc.<N> | -dev.<YYYYMMDD>.<N> ]
//! ReleaseId        := "release-" <ReleaseVersion>
//! ReleaseSourceTag := "release/" <ReleaseVersion>
//! OciReleaseTag    := <ReleaseVersion>
//! ```
//!
//! Constraints enforced on every [`ReleaseVersion`]:
//! - No leading `v` / `V` prefix.
//! - No zero-padded numeric components (`2026.1.0`, never `2026.01.0`).
//! - No SemVer `+build` metadata (ensuring strict `Ord`/`Eq` bijection and
//!   unconditional OCI Distribution tag validity).
//! - Calendar bounds: `year` in `2026..=9999`, `month` in `1..=12`, and valid
//!   `YYYYMMDD` dates on `-dev.<YYYYMMDD>.<N>` snapshots (`N >= 1`).
//! - Strict SemVer 2.0.0 precedence for [`Ord`] across both [`ReleaseVersion`]
//!   and [`ReleaseId`].
//!
//! Historical database rows written before the canonical grammar (`aos-*`,
//! zero-padded CalVer, or bare SemVer) remain readable through the read-only
//! [`LegacyChannelFloor`] shim without weakening strict construction of new
//! [`ReleaseId`] values.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Prefix shared by every canonical [`ReleaseId`].
pub const RELEASE_ID_PREFIX: &str = "release-";

/// Prefix shared by every canonical [`ReleaseSourceTag`].
pub const RELEASE_SOURCE_TAG_PREFIX: &str = "release/";

/// Minimum supported calendar year for canonical AOS releases.
pub const MIN_RELEASE_YEAR: u64 = 2026;

/// Maximum supported calendar year for canonical AOS releases.
pub const MAX_RELEASE_YEAR: u64 = 9999;

/// Maximum byte length of an OCI Distribution tag.
const MAX_OCI_TAG_BYTES: usize = 128;

/// Error produced when parsing a canonical release version, identifier, tag,
/// or historical channel floor.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum VersionError {
    /// Input began with a forbidden `v` or `V` prefix.
    #[error("release version '{input}' must not have a leading 'v' prefix")]
    LeadingV {
        /// Original rejected input string.
        input: String,
    },

    /// Input used a zero-padded numeric component such as `2026.01.0`.
    #[error("release version '{input}' must not use zero-padded numeric components")]
    ZeroPaddedComponent {
        /// Original rejected input string.
        input: String,
    },

    /// Input included SemVer `+build` metadata, which is forbidden on canonical
    /// release versions and invalid in OCI tags.
    #[error("release version '{input}' must not include '+build' metadata")]
    BuildMetadataForbidden {
        /// Original rejected input string.
        input: String,
    },

    /// Input failed strict SemVer 2.0.0 parsing.
    #[error("invalid release version '{input}': {detail}")]
    InvalidSemver {
        /// Original rejected input string.
        input: String,
        /// Underlying SemVer parser diagnostic.
        detail: String,
    },

    /// Calendar year or month was outside `2026..=9999` / `1..=12`.
    #[error(
        "release version '{input}' has out-of-range calendar components ({year}.{month}); expected YYYY in {MIN_RELEASE_YEAR}..={MAX_RELEASE_YEAR} and M in 1..=12"
    )]
    CalendarOutOfRange {
        /// Original rejected input string.
        input: String,
        /// Parsed major (year) component.
        year: u64,
        /// Parsed minor (month) component.
        month: u64,
    },

    /// Prerelease identifier did not match `-rc.<N>` or `-dev.<YYYYMMDD>.<N>`.
    #[error(
        "release version '{input}' prerelease must be empty, '-rc.<N>', or '-dev.<YYYYMMDD>.<N>'"
    )]
    InvalidPrerelease {
        /// Original rejected input string.
        input: String,
    },

    /// Input did not match canonical `release-<ReleaseVersion>`.
    #[error(
        "invalid canonical release id '{input}': expected 'release-<ReleaseVersion>' (never 'aos-*' or bare version)"
    )]
    InvalidReleaseId {
        /// Original rejected input string.
        input: String,
    },

    /// Input did not match canonical `release/<ReleaseVersion>`.
    #[error("invalid release source tag '{input}': expected 'release/<ReleaseVersion>'")]
    InvalidSourceTag {
        /// Original rejected input string.
        input: String,
    },

    /// Input did not form a valid canonical OCI release tag.
    #[error("invalid OCI release tag '{input}': {detail}")]
    InvalidOciTag {
        /// Original rejected input string.
        input: String,
        /// Rejection reason.
        detail: String,
    },

    /// Input could not be parsed even as a historical channel floor.
    #[error("invalid channel floor '{input}': {detail}")]
    InvalidLegacyFloor {
        /// Original rejected input string.
        input: String,
        /// Rejection reason.
        detail: String,
    },
}

/// Strict SemVer-compatible CalVer release version without leading `v`,
/// zero-padded numeric components, or `+build` metadata.
///
/// Examples: `2026.12.0`, `2026.12.1`, `2026.12.0-rc.1`,
/// `2026.12.0-dev.20261217.1`.
#[derive(Clone, Debug)]
pub struct ReleaseVersion {
    semver: semver::Version,
    raw: String,
}

impl ReleaseVersion {
    /// Parses and validates a canonical AOS release version.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] if `input` has a leading `v`, zero-padded
    /// numeric components, `+build` metadata, invalid SemVer syntax,
    /// out-of-range calendar year/month bounds, or an unsupported prerelease
    /// form.
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        if input.starts_with('v') || input.starts_with('V') {
            return Err(VersionError::LeadingV {
                input: input.to_owned(),
            });
        }
        if input.contains('+') {
            return Err(VersionError::BuildMetadataForbidden {
                input: input.to_owned(),
            });
        }
        if has_zero_padded_numeric_component(input) {
            return Err(VersionError::ZeroPaddedComponent {
                input: input.to_owned(),
            });
        }

        let version =
            semver::Version::parse(input).map_err(|error| VersionError::InvalidSemver {
                input: input.to_owned(),
                detail: error.to_string(),
            })?;
        if !version.build.is_empty() {
            return Err(VersionError::BuildMetadataForbidden {
                input: input.to_owned(),
            });
        }
        if !(MIN_RELEASE_YEAR..=MAX_RELEASE_YEAR).contains(&version.major)
            || !(1..=12).contains(&version.minor)
        {
            return Err(VersionError::CalendarOutOfRange {
                input: input.to_owned(),
                year: version.major,
                month: version.minor,
            });
        }
        validate_prerelease(input, version.pre.as_str())?;

        // Enforce exact canonical bijection: re-formatting must reproduce input byte-for-byte.
        let canonical = version.to_string();
        if canonical != input {
            return Err(VersionError::InvalidSemver {
                input: input.to_owned(),
                detail: format!("non-canonical spelling; expected '{canonical}'"),
            });
        }

        Ok(Self {
            semver: version,
            raw: canonical,
        })
    }

    /// Returns the exact canonical version string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the underlying strict [`semver::Version`].
    #[must_use]
    pub const fn semver(&self) -> &semver::Version {
        &self.semver
    }

    /// Returns the calendar year (`major`).
    #[must_use]
    pub const fn year(&self) -> u64 {
        self.semver.major
    }

    /// Returns the calendar month (`minor`, `1..=12`).
    #[must_use]
    pub const fn month(&self) -> u64 {
        self.semver.minor
    }

    /// Returns the release patch counter (`patch`).
    #[must_use]
    pub const fn patch(&self) -> u64 {
        self.semver.patch
    }

    /// Returns `true` when this version has no prerelease component (`stable`).
    #[must_use]
    pub fn is_stable(&self) -> bool {
        self.semver.pre.is_empty()
    }

    /// Returns `true` when this version is a release candidate (`-rc.<N>`).
    #[must_use]
    pub fn is_candidate(&self) -> bool {
        self.semver.pre.as_str().starts_with("rc.")
    }

    /// Returns `true` when this version is an edge snapshot (`-dev.<YYYYMMDD>.<N>`).
    #[must_use]
    pub fn is_edge(&self) -> bool {
        self.semver.pre.as_str().starts_with("dev.")
    }

    /// Derives the canonical [`ReleaseId`] (`release-<version>`).
    #[must_use]
    pub fn release_id(&self) -> ReleaseId {
        ReleaseId::from_version(self.clone())
    }

    /// Derives the canonical [`ReleaseSourceTag`] (`release/<version>`).
    #[must_use]
    pub fn source_tag(&self) -> ReleaseSourceTag {
        ReleaseSourceTag::from_version(self.clone())
    }

    /// Derives the canonical [`OciReleaseTag`] (`<version>`).
    #[must_use]
    pub fn oci_tag(&self) -> OciReleaseTag {
        OciReleaseTag {
            version: self.clone(),
        }
    }
}

impl PartialEq for ReleaseVersion {
    fn eq(&self, other: &Self) -> bool {
        self.semver == other.semver
    }
}

impl Eq for ReleaseVersion {}

impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.semver.cmp(&other.semver)
    }
}

impl Hash for ReleaseVersion {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl FromStr for ReleaseVersion {
    type Err = VersionError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl AsRef<str> for ReleaseVersion {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Serialize for ReleaseVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ReleaseVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical release identifier in exact `release-<ReleaseVersion>` form.
///
/// Rejects `aos-*`, bare versions, leading `v`, and zero-padded numeric
/// components. Ordering strictly matches [`ReleaseVersion`].
#[derive(Clone, Debug)]
pub struct ReleaseId {
    version: ReleaseVersion,
    raw: String,
}

impl ReleaseId {
    /// Parses a strict canonical release identifier (`release-<ReleaseVersion>`).
    ///
    /// # Errors
    ///
    /// Returns [`VersionError::InvalidReleaseId`] if `input` does not begin
    /// with `"release-"`, or returns the underlying [`VersionError`] if the
    /// suffix is not a valid canonical [`ReleaseVersion`].
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let Some(rest) = input.strip_prefix(RELEASE_ID_PREFIX) else {
            return Err(VersionError::InvalidReleaseId {
                input: input.to_owned(),
            });
        };
        let version = ReleaseVersion::parse(rest)?;
        Ok(Self::from_version(version))
    }

    /// Constructs the canonical [`ReleaseId`] for `version`.
    #[must_use]
    pub fn from_version(version: ReleaseVersion) -> Self {
        let raw = format!("{RELEASE_ID_PREFIX}{version}");
        Self { version, raw }
    }

    /// Parses either a canonical [`ReleaseId`] (`release-<ReleaseVersion>`) or
    /// a bare canonical [`ReleaseVersion`] (`<ReleaseVersion>`) into its strict
    /// [`semver::Version`] for monotonic channel-floor ordering.
    ///
    /// Rejects legacy `aos-*` prefixes, leading `v`, zero-padded CalVer, and
    /// non-CalVer strings. To read historical database rows that may still hold
    /// legacy prefixes or bare SemVer, use [`LegacyChannelFloor::parse`].
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] if `input` is neither a canonical [`ReleaseId`]
    /// nor a canonical [`ReleaseVersion`].
    pub fn parse_monotonic(input: &str) -> Result<semver::Version, VersionError> {
        if input.starts_with(RELEASE_ID_PREFIX) {
            return Ok(Self::parse(input)?.version.semver);
        }
        Ok(ReleaseVersion::parse(input)?.semver)
    }

    /// Returns the exact canonical string (`release-<ReleaseVersion>`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the underlying canonical [`ReleaseVersion`].
    #[must_use]
    pub const fn version(&self) -> &ReleaseVersion {
        &self.version
    }

    /// Consumes this identifier and returns its [`ReleaseVersion`].
    #[must_use]
    pub fn into_version(self) -> ReleaseVersion {
        self.version
    }
}

impl PartialEq for ReleaseId {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
    }
}

impl Eq for ReleaseId {}

impl PartialOrd for ReleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.version.cmp(&other.version)
    }
}

impl Hash for ReleaseId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Display for ReleaseId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl FromStr for ReleaseId {
    type Err = VersionError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl AsRef<str> for ReleaseId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ReleaseVersion> for ReleaseId {
    fn from(version: ReleaseVersion) -> Self {
        Self::from_version(version)
    }
}

impl Serialize for ReleaseId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ReleaseId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Classification of a read-only [`LegacyChannelFloor`] value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyFloorKind {
    /// Canonical `release-<ReleaseVersion>` identifier.
    CanonicalReleaseId,
    /// Canonical bare `<ReleaseVersion>`.
    CanonicalVersion,
    /// Historical `aos-*` identifier retained in pre-migration rows.
    LegacyAosPrefix,
    /// Historical `release-*` identifier with zero-padded or non-CalVer core.
    LegacyReleasePrefix,
    /// Bare SemVer (for third-party registries) or zero-padded CalVer.
    LegacyBare,
}

/// Read-only compatibility shim for historical `channel_floors` database rows.
///
/// Accepts canonical [`ReleaseId`] and [`ReleaseVersion`] values as well as
/// historical `aos-*` identifiers, zero-padded CalVer triples (`2026.03.0`,
/// `release-2026.03.0`), and bare SemVer versions (`1.2.3`) so existing rows
/// remain readable and monotonically comparable during transitions.
///
/// This type intentionally does not implement `Serialize`: new canonical writes
/// must construct [`ReleaseId`] or [`ReleaseVersion`].
#[derive(Clone, Debug)]
pub struct LegacyChannelFloor {
    semver: semver::Version,
    raw: String,
    kind: LegacyFloorKind,
}

impl LegacyChannelFloor {
    /// Parses a stored channel floor or legacy frontier string for monotonic
    /// comparison.
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] if `input` is empty, begins with `v`/`V`,
    /// stacks multiple prefixes, or cannot be normalized into a valid SemVer
    /// version.
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        if input.is_empty() {
            return Err(VersionError::InvalidLegacyFloor {
                input: input.to_owned(),
                detail: "channel floor must not be empty".to_owned(),
            });
        }
        if input.starts_with('v') || input.starts_with('V') {
            return Err(VersionError::LeadingV {
                input: input.to_owned(),
            });
        }

        if let Ok(id) = ReleaseId::parse(input) {
            return Ok(Self {
                semver: id.version.semver,
                raw: id.raw,
                kind: LegacyFloorKind::CanonicalReleaseId,
            });
        }
        if let Ok(version) = ReleaseVersion::parse(input) {
            return Ok(Self {
                semver: version.semver,
                raw: version.raw,
                kind: LegacyFloorKind::CanonicalVersion,
            });
        }

        let (kind, candidate) = if let Some(rest) = input.strip_prefix("aos-") {
            (LegacyFloorKind::LegacyAosPrefix, rest)
        } else if let Some(rest) = input.strip_prefix(RELEASE_ID_PREFIX) {
            (LegacyFloorKind::LegacyReleasePrefix, rest)
        } else {
            (LegacyFloorKind::LegacyBare, input)
        };

        if candidate.is_empty()
            || candidate.starts_with('v')
            || candidate.starts_with('V')
            || candidate.starts_with(RELEASE_ID_PREFIX)
            || candidate.starts_with("aos-")
        {
            return Err(VersionError::InvalidLegacyFloor {
                input: input.to_owned(),
                detail: "malformed or stacked version prefix".to_owned(),
            });
        }

        let semver =
            parse_legacy_semver(candidate).map_err(|detail| VersionError::InvalidLegacyFloor {
                input: input.to_owned(),
                detail,
            })?;
        Ok(Self {
            semver,
            raw: input.to_owned(),
            kind,
        })
    }

    /// Returns the normalized [`semver::Version`] used for monotonic ordering.
    #[must_use]
    pub const fn semver(&self) -> &semver::Version {
        &self.semver
    }

    /// Consumes this floor and returns its normalized [`semver::Version`].
    #[must_use]
    pub fn into_semver(self) -> semver::Version {
        self.semver
    }

    /// Returns the original stored string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns how this floor was classified when parsed.
    #[must_use]
    pub const fn kind(&self) -> LegacyFloorKind {
        self.kind
    }

    /// Returns `true` if this value used a legacy non-canonical form.
    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        !matches!(
            self.kind,
            LegacyFloorKind::CanonicalReleaseId | LegacyFloorKind::CanonicalVersion
        )
    }

    /// Returns `true` if this value used the retired `aos-` prefix.
    #[must_use]
    pub const fn is_aos_prefix(&self) -> bool {
        matches!(self.kind, LegacyFloorKind::LegacyAosPrefix)
    }
}

impl PartialEq for LegacyChannelFloor {
    fn eq(&self, other: &Self) -> bool {
        self.semver.cmp_precedence(&other.semver) == Ordering::Equal
    }
}

impl Eq for LegacyChannelFloor {}

impl PartialOrd for LegacyChannelFloor {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LegacyChannelFloor {
    fn cmp(&self, other: &Self) -> Ordering {
        self.semver.cmp_precedence(&other.semver)
    }
}

impl fmt::Display for LegacyChannelFloor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

/// Canonical Git source tag in exact `release/<ReleaseVersion>` form.
#[derive(Clone, Debug)]
pub struct ReleaseSourceTag {
    version: ReleaseVersion,
    raw: String,
}

impl ReleaseSourceTag {
    /// Parses a strict canonical source tag (`release/<ReleaseVersion>`).
    ///
    /// # Errors
    ///
    /// Returns [`VersionError::InvalidSourceTag`] if `input` does not begin
    /// with `"release/"`, or returns the underlying [`VersionError`] if the
    /// suffix is not a valid canonical [`ReleaseVersion`].
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let Some(rest) = input.strip_prefix(RELEASE_SOURCE_TAG_PREFIX) else {
            return Err(VersionError::InvalidSourceTag {
                input: input.to_owned(),
            });
        };
        let version = ReleaseVersion::parse(rest)?;
        Ok(Self::from_version(version))
    }

    /// Constructs the canonical [`ReleaseSourceTag`] for `version`.
    #[must_use]
    pub fn from_version(version: ReleaseVersion) -> Self {
        let raw = format!("{RELEASE_SOURCE_TAG_PREFIX}{version}");
        Self { version, raw }
    }

    /// Returns the exact canonical string (`release/<ReleaseVersion>`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the underlying canonical [`ReleaseVersion`].
    #[must_use]
    pub const fn version(&self) -> &ReleaseVersion {
        &self.version
    }
}

impl PartialEq for ReleaseSourceTag {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
    }
}

impl Eq for ReleaseSourceTag {}

impl PartialOrd for ReleaseSourceTag {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReleaseSourceTag {
    fn cmp(&self, other: &Self) -> Ordering {
        self.version.cmp(&other.version)
    }
}

impl Hash for ReleaseSourceTag {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Display for ReleaseSourceTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl FromStr for ReleaseSourceTag {
    type Err = VersionError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl AsRef<str> for ReleaseSourceTag {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ReleaseVersion> for ReleaseSourceTag {
    fn from(version: ReleaseVersion) -> Self {
        Self::from_version(version)
    }
}

impl Serialize for ReleaseSourceTag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ReleaseSourceTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical OCI release tag, identical to [`ReleaseVersion`] and guaranteed to
/// satisfy the OCI Distribution tag grammar (`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OciReleaseTag {
    version: ReleaseVersion,
}

impl OciReleaseTag {
    /// Parses a strict canonical OCI release tag (`<ReleaseVersion>`).
    ///
    /// # Errors
    ///
    /// Returns [`VersionError`] if `input` is not a valid canonical
    /// [`ReleaseVersion`] or violates OCI Distribution tag constraints.
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let version = ReleaseVersion::parse(input)?;
        Self::from_version(version)
    }

    /// Wraps a canonical [`ReleaseVersion`] as an [`OciReleaseTag`].
    ///
    /// # Errors
    ///
    /// Returns [`VersionError::InvalidOciTag`] if the serialized version
    /// exceeds the 128-byte OCI Distribution tag limit or contains disallowed
    /// characters.
    pub fn from_version(version: ReleaseVersion) -> Result<Self, VersionError> {
        let raw = version.as_str();
        if raw.is_empty() || raw.len() > MAX_OCI_TAG_BYTES {
            return Err(VersionError::InvalidOciTag {
                input: raw.to_owned(),
                detail: format!("OCI tag length must be within 1..={MAX_OCI_TAG_BYTES} bytes"),
            });
        }
        let valid_first = raw
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        let valid_rest = raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if !valid_first || !valid_rest {
            return Err(VersionError::InvalidOciTag {
                input: raw.to_owned(),
                detail: "OCI tag contains characters outside [a-zA-Z0-9._-]".to_owned(),
            });
        }
        Ok(Self { version })
    }

    /// Returns the exact canonical OCI tag string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.version.as_str()
    }

    /// Returns the underlying canonical [`ReleaseVersion`].
    #[must_use]
    pub const fn version(&self) -> &ReleaseVersion {
        &self.version
    }
}

impl fmt::Display for OciReleaseTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for OciReleaseTag {
    type Err = VersionError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl AsRef<str> for OciReleaseTag {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Serialize for OciReleaseTag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for OciReleaseTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn has_zero_padded_numeric_component(input: &str) -> bool {
    let (core, pre) = match input.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (input, None),
    };
    let core_has_leading_zero = core.split('.').any(is_zero_padded_digits);
    if core_has_leading_zero {
        return true;
    }
    let Some(pre) = pre else {
        return false;
    };
    pre.split('.').any(is_zero_padded_digits)
}

fn is_zero_padded_digits(component: &str) -> bool {
    component.len() > 1
        && component.starts_with('0')
        && component.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_prerelease(input: &str, prerelease: &str) -> Result<(), VersionError> {
    if prerelease.is_empty() {
        return Ok(());
    }

    let parts: Vec<&str> = prerelease.split('.').collect();
    match parts.as_slice() {
        ["rc", number] if is_positive_unpadded_integer(number) => Ok(()),
        ["dev", date, number]
            if is_valid_calendar_yyyymmdd(date) && is_positive_unpadded_integer(number) =>
        {
            Ok(())
        }
        _ => Err(VersionError::InvalidPrerelease {
            input: input.to_owned(),
        }),
    }
}

fn is_positive_unpadded_integer(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok_and(|number| number >= 1)
}

fn is_valid_calendar_yyyymmdd(value: &str) -> bool {
    if value.len() != 8 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(year) = value[0..4].parse::<u64>() else {
        return false;
    };
    let Ok(month) = value[4..6].parse::<u32>() else {
        return false;
    };
    let Ok(day) = value[6..8].parse::<u32>() else {
        return false;
    };
    if !(MIN_RELEASE_YEAR..=MAX_RELEASE_YEAR).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn parse_legacy_semver(candidate: &str) -> Result<semver::Version, String> {
    if let Ok(version) = semver::Version::parse(candidate) {
        return Ok(version);
    }

    let (core_and_pre, build) = match candidate.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (candidate, None),
    };
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("expected major.minor.patch numeric components".to_owned());
    };
    let normalize = |component: &str| -> Result<u64, String> {
        if component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("invalid numeric version component '{component}'"));
        }
        component
            .parse::<u64>()
            .map_err(|error| format!("version component '{component}' overflowed: {error}"))
    };
    let mut normalized = format!(
        "{}.{}.{}",
        normalize(major)?,
        normalize(minor)?,
        normalize(patch)?
    );
    if let Some(pre) = pre {
        normalized.push('-');
        normalized.push_str(pre);
    }
    if let Some(build) = build {
        normalized.push('+');
        normalized.push_str(build);
    }
    semver::Version::parse(&normalized).map_err(|error| error.to_string())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_canonical_versions_ids_and_tags() {
        for raw in [
            "2026.1.0",
            "2026.12.0",
            "2026.12.1",
            "2026.12.0-rc.1",
            "2026.12.0-rc.10",
            "2026.12.0-dev.20261217.1",
            "2028.2.0-dev.20280229.3",
        ] {
            let version = ReleaseVersion::parse(raw).expect("valid canonical version");
            assert_eq!(version.as_str(), raw);
            assert_eq!(version.to_string(), raw);

            let id = version.release_id();
            assert_eq!(id.as_str(), format!("release-{raw}"));
            assert_eq!(ReleaseId::parse(id.as_str()).expect("parse id"), id);
            assert_eq!(
                ReleaseId::parse_monotonic(id.as_str()).expect("monotonic id"),
                *version.semver()
            );
            assert_eq!(
                ReleaseId::parse_monotonic(raw).expect("monotonic bare version"),
                *version.semver()
            );

            let source_tag = version.source_tag();
            assert_eq!(source_tag.as_str(), format!("release/{raw}"));
            assert_eq!(
                ReleaseSourceTag::parse(source_tag.as_str()).expect("parse source tag"),
                source_tag
            );

            let oci_tag = version.oci_tag();
            assert_eq!(oci_tag.as_str(), raw);
            assert_eq!(
                OciReleaseTag::parse(oci_tag.as_str()).expect("parse oci tag"),
                oci_tag
            );

            let json = serde_json::to_string(&version).expect("serialize version");
            let decoded: ReleaseVersion = serde_json::from_str(&json).expect("deserialize version");
            assert_eq!(decoded, version);
        }
    }

    #[test]
    fn rejects_non_canonical_versions() {
        for invalid in [
            "",
            "v2026.12.0",
            "V2026.12.0",
            "2026.01.0",
            "2026.12.00",
            "2026.12.0-rc.0",
            "2026.12.0-rc.01",
            "2026.12.0-dev.20261217.0",
            "2026.12.0-dev.20261217.01",
            "2026.12.0-dev.20261301.1",
            "2026.12.0-dev.20260229.1",
            "2026.12.0-alpha.1",
            "2026.12.0+build.1",
            "2025.12.0",
            "2026.0.0",
            "2026.13.0",
            "1.2.3",
            "release-2026.12.0",
            "aos-2026.12.0",
        ] {
            assert!(
                ReleaseVersion::parse(invalid).is_err(),
                "expected ReleaseVersion::parse({invalid:?}) to fail"
            );
        }
    }

    #[test]
    fn rejects_non_canonical_release_ids() {
        for invalid in [
            "",
            "2026.12.0",
            "aos-2026.12.0",
            "aos-2026.9.0-rc.1",
            "release-",
            "release-v2026.12.0",
            "release-2026.01.0",
            "release-release-2026.12.0",
            "release-1.0.0",
        ] {
            assert!(
                ReleaseId::parse(invalid).is_err(),
                "expected ReleaseId::parse({invalid:?}) to fail"
            );
        }
    }

    #[test]
    fn strict_ord_equivalence_between_release_version_and_release_id() {
        let ordered = [
            "2026.9.0-dev.20260928.1",
            "2026.9.0-dev.20260928.2",
            "2026.9.0-dev.20260928.10",
            "2026.9.0-dev.20260929.1",
            "2026.9.0-rc.1",
            "2026.9.0-rc.2",
            "2026.9.0-rc.10",
            "2026.9.0",
            "2026.9.1",
            "2026.10.0-dev.20261001.1",
            "2026.10.0",
            "2026.12.0",
            "2026.12.1",
        ];

        let versions: Vec<ReleaseVersion> = ordered
            .iter()
            .map(|raw| ReleaseVersion::parse(raw).expect("valid version"))
            .collect();
        let ids: Vec<ReleaseId> = versions.iter().map(ReleaseVersion::release_id).collect();
        let tags: Vec<ReleaseSourceTag> = versions.iter().map(ReleaseVersion::source_tag).collect();
        let oci: Vec<OciReleaseTag> = versions.iter().map(ReleaseVersion::oci_tag).collect();

        for i in 0..versions.len() {
            for j in 0..versions.len() {
                let expected = i.cmp(&j);
                assert_eq!(versions[i].cmp(&versions[j]), expected);
                assert_eq!(ids[i].cmp(&ids[j]), expected);
                assert_eq!(tags[i].cmp(&tags[j]), expected);
                assert_eq!(oci[i].cmp(&oci[j]), expected);
            }
        }
    }

    #[test]
    fn legacy_channel_floor_reads_historical_rows_and_orders_consistently() {
        let bare_old = LegacyChannelFloor::parse("1.2.3").expect("bare semver");
        assert!(bare_old.is_legacy());
        assert!(!bare_old.is_aos_prefix());

        let padded = LegacyChannelFloor::parse("2026.03.0").expect("zero-padded calver");
        let padded_rel = LegacyChannelFloor::parse("release-2026.03.0").expect("padded release");
        assert_eq!(padded, padded_rel);
        assert!(padded.is_legacy());

        let aos_rc = LegacyChannelFloor::parse("aos-2026.9.0-rc.1").expect("legacy aos prefix");
        assert!(aos_rc.is_legacy());
        assert!(aos_rc.is_aos_prefix());

        let canonical_final =
            LegacyChannelFloor::parse("release-2026.9.0").expect("canonical release id");
        assert!(!canonical_final.is_legacy());
        assert!(!canonical_final.is_aos_prefix());

        let canonical_next = LegacyChannelFloor::parse("2026.12.0").expect("canonical version");
        assert!(!canonical_next.is_legacy());

        assert!(bare_old < padded);
        assert!(padded < aos_rc);
        assert!(aos_rc < canonical_final);
        assert!(canonical_final < canonical_next);

        // SemVer +build metadata must not skew channel-floor precedence.
        let with_build_a = LegacyChannelFloor::parse("1.2.3+meta.a").expect("build meta a");
        let with_build_b = LegacyChannelFloor::parse("1.2.3+meta.b").expect("build meta b");
        assert_eq!(with_build_a, with_build_b);
        assert_eq!(with_build_a.cmp(&bare_old), Ordering::Equal);

        for invalid in [
            "",
            "v2026.12.0",
            "release-",
            "aos-",
            "release-release-2026.03.0",
            "aos-aos-2026.9.0",
            "release-aos-2026.9.0",
            "release-2026.03",
            "release-2026.03.0.1",
        ] {
            assert!(
                LegacyChannelFloor::parse(invalid).is_err(),
                "expected LegacyChannelFloor::parse({invalid:?}) to fail"
            );
        }
    }
}
