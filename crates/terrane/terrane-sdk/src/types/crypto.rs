//! Cryptographic identities, hardened secret-file loaders, and attenuated
//! capability [`Credentials`].
//!
//! # Security invariants
//!
//! - [`PublicKey`] validates RFC 8032 canonical point encoding and rejects
//!   small-order / weak Ed25519 keys on construction.
//! - [`SigningKey`] and [`TokenBundle`] zeroize secret material on drop, print
//!   `[REDACTED]` from [`fmt::Debug`], and intentionally omit [`fmt::Display`]
//!   and `serde::Serialize`.
//! - [`Credentials`] validates token well-formedness, wire DoS bounds, and
//!   holder-key binding on construction, and supports strictly monotonic
//!   attenuation via [`Credentials::attenuate`]. Root token minting is
//!   **never** exposed in the production SDK API.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use ed25519_dalek::{SigningKey as DalekSigningKey, VerifyingKey};
use terrane_authz::pattern::Pattern;
use terrane_authz::token::{
    TokenBundle as AuthzTokenBundle, attenuate_token_ed25519, decode_token, encode_token,
    issue_token_ed25519, parse_authorization_header,
};
use terrane_authz::{
    Block, Caveat, Grant, RootBlock, Token, Verb, WRITER_ID_CLAIM_KEY, well_formed, within_limits,
};
use terrane_core::ident::{hex_decode, hex_encode};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, ErrorKind, Result};
use crate::types::ids::ObjectDigest;
use crate::types::naming::{Domain, WriterId};
use crate::types::provenance::{ScopedLabel, TrustScope};

/// Validated non-weak 32-byte Ed25519 public verifying key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey {
    bytes: [u8; 32],
}

impl PublicKey {
    /// Validates and constructs a [`PublicKey`] from 32 raw Ed25519 bytes.
    ///
    /// Rejects malformed curve encodings and weak/small-order public keys.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `bytes` is not a valid non-weak
    /// Ed25519 verifying key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let vk = VerifyingKey::from_bytes(&bytes)
            .map_err(|err| Error::invalid_input(format!("invalid Ed25519 public key: {err}")))?;
        if vk.is_weak() {
            return Err(Error::invalid_input(
                "refusing weak / small-order Ed25519 public key",
            ));
        }
        Ok(Self { bytes })
    }

    /// Validates and constructs a [`PublicKey`] from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `bytes.len() != 32` or the key is
    /// invalid or weak.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; 32] = bytes.try_into().map_err(|_| {
            Error::invalid_input(format!(
                "expected 32-byte Ed25519 public key, got {} bytes",
                bytes.len()
            ))
        })?;
        Self::from_bytes(raw)
    }

    /// Parses a canonical 64-character lowercase hexadecimal [`PublicKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `text` is not valid lowercase
    /// hex or does not represent a non-weak Ed25519 public key.
    pub fn parse(text: &str) -> Result<Self> {
        let raw = hex_decode(text)
            .map_err(|err| Error::invalid_input(format!("invalid public key hex: {err}")))?;
        Self::from_slice(&raw)
    }

    /// Returns the raw 32-byte Ed25519 public key array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Consumes the public key and returns its 32-byte array.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.bytes
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_encode(&self.bytes))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex_encode(&self.bytes))
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Ed25519 private signing key whose seed is zeroized on drop and redacted in
/// [`fmt::Debug`].
///
/// Intentionally does **not** implement [`fmt::Display`] or `serde::Serialize`
/// so secret seeds cannot accidentally be logged or serialized.
#[derive(Clone)]
pub struct SigningKey {
    inner: DalekSigningKey,
}

impl SigningKey {
    /// Constructs a [`SigningKey`] from a 32-byte Ed25519 secret seed.
    #[must_use]
    pub fn from_bytes(mut seed: [u8; 32]) -> Self {
        let inner = DalekSigningKey::from_bytes(&seed);
        seed.zeroize();
        Self { inner }
    }

    /// Validates and constructs a [`SigningKey`] from a 32-byte secret slice.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `seed.len() != 32`.
    pub fn from_slice(seed: &[u8]) -> Result<Self> {
        let raw: [u8; 32] = seed.try_into().map_err(|_| {
            Error::invalid_input(format!(
                "expected 32-byte Ed25519 signing seed, got {} bytes",
                seed.len()
            ))
        })?;
        Ok(Self::from_bytes(raw))
    }

    /// Generates a fresh Ed25519 [`SigningKey`] from OS cryptographic entropy
    /// (`getrandom(2)`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if OS entropy acquisition fails.
    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub fn generate() -> Result<Self> {
        let seed = fill_os_random_32()?;
        Ok(Self::from_bytes(seed))
    }

    /// Derives the corresponding non-weak Ed25519 [`PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            bytes: self.inner.verifying_key().to_bytes(),
        }
    }

    pub(crate) fn as_dalek(&self) -> &DalekSigningKey {
        &self.inner
    }

    #[allow(dead_code)]
    pub(crate) fn clone_dalek(&self) -> DalekSigningKey {
        self.inner.clone()
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

// `ed25519_dalek::SigningKey` (with the workspace `zeroize` feature) zeroizes
// its secret seed in its own `Drop` implementation and implements `ZeroizeOnDrop`.
impl ZeroizeOnDrop for SigningKey {}

/// Hardened POSIX loader and atomic create-if-absent helper for Ed25519 signing
/// key files (`0o600`, `O_NOFOLLOW`, regular file only).
///
/// Never silently falls back to an ephemeral in-memory key when a file is
/// unreadable, has insecure permissions, or is a symlink.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug, Clone, Copy)]
pub struct SigningKeyFile;

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl SigningKeyFile {
    /// Loads an existing Ed25519 [`SigningKey`] from `path`, enforcing
    /// `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, regular-file type, and strict
    /// `(mode & 0o077) == 0` permissions.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the file does not exist,
    /// [`ErrorKind::Unauthorized`] if permissions are wider than `0o600` or the
    /// path is a symlink / non-regular file, [`ErrorKind::InvalidInput`] on
    /// malformed seed contents, or [`ErrorKind::Io`] on OS I/O failure.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<SigningKey> {
        let path = path.as_ref();
        let seed = terrane_config::secret::SecretSeed::load_ed25519_file(path).map_err(|err| {
            Error::from_secret_error("signing_key_load", path.display().to_string(), err)
        })?;
        Ok(SigningKey::from_bytes(*seed.as_bytes()))
    }

    /// Loads an existing Ed25519 [`SigningKey`] from `path`, or atomically
    /// creates a new `0o600` key file using `linkat` create-if-absent when
    /// `path` does not exist.
    ///
    /// Concurrent callers racing to initialize the same path converge on the
    /// single winning key file without overwriting it. Any pre-existing
    /// symlink, non-regular file, or file with insecure permissions fails
    /// closed without overwriting or falling back to an ephemeral key.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if loading an existing key fails for any reason other
    /// than `NotFound`, OS entropy fails, or atomic `0o600` creation fails.
    pub fn load_or_create(path: impl AsRef<std::path::Path>) -> Result<SigningKey> {
        use std::fs::File;
        use std::io::Write as _;
        use std::os::fd::AsFd as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        use rustix::fs::{AtFlags, CWD, Mode, OFlags, fchmod, fsync, linkat, openat, unlinkat};
        use terrane_config::secret::SECRET_FILE_MODE;

        static KEY_CREATE_COUNTER: AtomicU64 = AtomicU64::new(0);

        let path = path.as_ref();
        match Self::load(path) {
            Ok(key) => return Ok(key),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let leaf = path.file_name().ok_or_else(|| {
            Error::invalid_input(format!(
                "invalid signing key path `{}`: missing leaf file name",
                path.display()
            ))
            .with_operation("signing_key_load_or_create")
        })?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };

        let parent_fd = openat(
            CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| {
            Error::from_io(
                "signing_key_load_or_create",
                Some(parent.display().to_string()),
                std::io::Error::from_raw_os_error(errno.raw_os_error()),
            )
        })?;

        let mut raw_seed = fill_os_random_32()?;
        let pid = std::process::id();
        let leaf_str = leaf.to_string_lossy();

        let (tmp_name, tmp_fd) = loop {
            let seq = KEY_CREATE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = format!(".{leaf_str}.{pid}.{seq}.keytmp");
            match openat(
                parent_fd.as_fd(),
                candidate.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(SECRET_FILE_MODE),
            ) {
                Ok(fd) => break (candidate, fd),
                Err(rustix::io::Errno::EXIST) => continue,
                Err(errno) => {
                    raw_seed.zeroize();
                    return Err(Error::from_io(
                        "signing_key_load_or_create",
                        Some(path.display().to_string()),
                        std::io::Error::from_raw_os_error(errno.raw_os_error()),
                    ));
                }
            }
        };

        let stage_res = (|| -> Result<bool> {
            fchmod(&tmp_fd, Mode::from_raw_mode(SECRET_FILE_MODE)).map_err(|errno| {
                Error::from_io(
                    "signing_key_load_or_create",
                    Some(path.display().to_string()),
                    std::io::Error::from_raw_os_error(errno.raw_os_error()),
                )
            })?;

            let mut file = File::from(tmp_fd);
            file.write_all(&raw_seed).map_err(|err| {
                Error::from_io(
                    "signing_key_load_or_create",
                    Some(path.display().to_string()),
                    err,
                )
            })?;
            fsync(&file).map_err(|errno| {
                Error::from_io(
                    "signing_key_load_or_create",
                    Some(path.display().to_string()),
                    std::io::Error::from_raw_os_error(errno.raw_os_error()),
                )
            })?;
            drop(file);

            match linkat(
                parent_fd.as_fd(),
                tmp_name.as_str(),
                parent_fd.as_fd(),
                leaf,
                AtFlags::empty(),
            ) {
                Ok(()) => {
                    fsync(&parent_fd).map_err(|errno| {
                        Error::from_io(
                            "signing_key_load_or_create",
                            Some(parent.display().to_string()),
                            std::io::Error::from_raw_os_error(errno.raw_os_error()),
                        )
                    })?;
                    Ok(true)
                }
                Err(rustix::io::Errno::EXIST) => Ok(false),
                Err(errno) => Err(Error::from_io(
                    "signing_key_load_or_create",
                    Some(path.display().to_string()),
                    std::io::Error::from_raw_os_error(errno.raw_os_error()),
                )),
            }
        })();

        // Always remove the staging link name regardless of whether we won or lost the race.
        let _ = unlinkat(parent_fd.as_fd(), tmp_name.as_str(), AtFlags::empty());

        match stage_res {
            Ok(true) => Ok(SigningKey::from_bytes(raw_seed)),
            Ok(false) => {
                raw_seed.zeroize();
                Self::load(path)
            }
            Err(err) => {
                raw_seed.zeroize();
                Err(err)
            }
        }
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
fn fill_os_random_32() -> Result<[u8; 32]> {
    use rustix::io::Errno;
    use rustix::rand::{GetRandomFlags, getrandom};

    let mut buf = [0u8; 32];
    let mut filled = 0usize;
    while filled < buf.len() {
        match getrandom(&mut buf[filled..], GetRandomFlags::empty()) {
            Ok(0) => {
                buf.zeroize();
                return Err(
                    Error::new(ErrorKind::Internal, "OS getrandom returned 0 bytes")
                        .with_operation("generate_signing_key"),
                );
            }
            Ok(n) => {
                filled = filled.saturating_add(n);
            }
            Err(Errno::INTR) => continue,
            Err(errno) => {
                buf.zeroize();
                return Err(Error::new(
                    ErrorKind::Internal,
                    format!("OS getrandom failed with errno {}", errno.raw_os_error()),
                )
                .with_operation("generate_signing_key"));
            }
        }
    }
    Ok(buf)
}

/// Validated capability token paired with its Ed25519 holder private seed.
///
/// Secret key bytes are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct TokenBundle {
    inner: AuthzTokenBundle,
}

impl TokenBundle {
    /// Decodes and validates a canonical CBOR [`TokenBundle`].
    ///
    /// Enforces token well-formedness, wire DoS limits, non-weak Ed25519
    /// verifying key, and exact holder-key binding.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] or [`ErrorKind::InvalidInput`] if
    /// decoding or any cryptographic binding check fails.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let bundle = AuthzTokenBundle::decode(bytes).map_err(|err| {
            Error::new(
                ErrorKind::Unauthorized,
                format!("invalid token bundle: {err}"),
            )
            .with_operation("token_bundle_decode")
            .with_source(err)
        })?;
        Self::validate_bundle(bundle)
    }

    /// Encodes this [`TokenBundle`] into canonical CBOR bytes for secure handoff.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if canonical CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        self.inner.encode().map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode token bundle: {err}"))
                .with_operation("token_bundle_encode")
                .with_source(err)
        })
    }

    /// Loads a canonical CBOR [`TokenBundle`] from `path` using strict POSIX
    /// hardening (`O_NOFOLLOW`, regular file, `(mode & 0o077) == 0`).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on file permission/symlink refusal, I/O error, or
    /// invalid bundle contents.
    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub fn load_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        let secret = terrane_config::secret::load_secret_file(path).map_err(|err| {
            Error::from_secret_error("token_bundle_load", path.display().to_string(), err)
        })?;
        Self::from_cbor(secret.as_slice())
    }

    /// Converts this bundle into validated [`Credentials`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] if validation fails.
    pub fn into_credentials(self) -> Result<Credentials> {
        Credentials::from_bundle(self)
    }

    /// Clones this bundle into validated [`Credentials`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] if validation fails.
    pub fn to_credentials(&self) -> Result<Credentials> {
        Credentials::from_bundle(self.clone())
    }

    fn validate_bundle(bundle: AuthzTokenBundle) -> Result<Self> {
        let seed: [u8; 32] = bundle.secret_key.as_slice().try_into().map_err(|_| {
            Error::new(
                ErrorKind::Unauthorized,
                "token bundle secret key must be 32 bytes",
            )
        })?;
        let signing_key = SigningKey::from_bytes(seed);
        validate_token_and_holder(&bundle.token, &signing_key)?;
        Ok(Self { inner: bundle })
    }
}

impl fmt::Debug for TokenBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenBundle")
            .field(
                "subject",
                &String::from_utf8_lossy(&self.inner.token.root.subject),
            )
            .field("expiry", &self.inner.token.root.expiry)
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for TokenBundle {
    fn zeroize(&mut self) {
        self.inner.secret_key.zeroize();
    }
}

impl ZeroizeOnDrop for TokenBundle {}

/// Authorization verb used inside an [`Attenuation`] [`GrantSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum GrantVerb {
    /// Read objects, blobs, and catalog entries.
    Read,
    /// Fork / read baseline refs for job isolation.
    Fork,
    /// Append WAL segments and publish commits/catalog entries.
    Commit,
    /// Create immutable tags.
    Tag,
    /// Perform administrative operations such as recalls.
    Admin,
}

impl GrantVerb {
    pub(crate) const fn to_authz(self) -> Verb {
        match self {
            Self::Read => Verb::Read,
            Self::Fork => Verb::Fork,
            Self::Commit => Verb::Commit,
            Self::Tag => Verb::Tag,
            Self::Admin => Verb::Admin,
        }
    }
}

/// Narrowed domain + ref-pattern + verb grant included in an [`Attenuation`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GrantSpec {
    /// Disclosure domain covered by this grant.
    pub domain: Domain,
    /// Canonical ref/catalog pattern (e.g. `"heads/ci/*"`, `"catalog/my-app/**"`, `"**"`).
    pub pattern: String,
    /// Verbs permitted under this domain and pattern.
    pub verbs: Vec<GrantVerb>,
}

impl GrantSpec {
    /// Creates a new [`GrantSpec`] for `domain`, `pattern`, and `verbs`.
    #[must_use]
    pub fn new(domain: Domain, pattern: impl Into<String>, verbs: Vec<GrantVerb>) -> Self {
        Self {
            domain,
            pattern: pattern.into(),
            verbs,
        }
    }

    pub(crate) fn to_authz(&self) -> Result<Grant> {
        let pattern = Pattern::parse_utf8(&self.pattern).ok_or_else(|| {
            Error::invalid_input(format!("invalid grant pattern `{}`", self.pattern))
        })?;
        if self.verbs.is_empty() {
            return Err(Error::invalid_input(
                "grant specification must include at least one verb",
            ));
        }
        Ok(Grant {
            domain: self.domain.to_format(),
            pattern,
            verbs: self
                .verbs
                .iter()
                .copied()
                .map(GrantVerb::to_authz)
                .collect(),
        })
    }
}

/// Specification for monotonically attenuating [`Credentials`] to a delegated
/// holder key with narrower grants and additional caveats.
#[derive(Clone)]
#[non_exhaustive]
pub struct Attenuation {
    /// Narrowed grants intersected with all preceding token blocks.
    pub grants: Vec<GrantSpec>,
    /// Optional tighter expiry timestamp (`now < before`).
    pub before: Option<u64>,
    /// Optional additional ref-pattern caveats.
    pub ref_patterns: Vec<String>,
    /// Optional provenance label caveats (`Origin` or `Endorsed` scopes only).
    pub provenance: Vec<ScopedLabel>,
    /// Ed25519 signing key of the delegated holder receiving the attenuated token.
    pub delegate_key: SigningKey,
}

impl Attenuation {
    /// Starts an [`Attenuation`] delegating to `delegate_key` with `grants`.
    #[must_use]
    pub const fn new(delegate_key: SigningKey, grants: Vec<GrantSpec>) -> Self {
        Self {
            grants,
            before: None,
            ref_patterns: Vec::new(),
            provenance: Vec::new(),
            delegate_key,
        }
    }

    /// Adds a `Before(expiry)` time caveat tightening token lifetime.
    #[must_use]
    pub const fn before(mut self, unix_secs: u64) -> Self {
        self.before = Some(unix_secs);
        self
    }

    /// Adds a ref-pattern caveat restricting addressed refs.
    #[must_use]
    pub fn with_ref_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.ref_patterns.push(pattern.into());
        self
    }

    /// Adds a provenance label caveat (`Origin` or `Endorsed` only).
    #[must_use]
    pub fn with_provenance(mut self, label: ScopedLabel) -> Self {
        self.provenance.push(label);
        self
    }
}

impl fmt::Debug for Attenuation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attenuation")
            .field("grants", &self.grants)
            .field("before", &self.before)
            .field("ref_patterns", &self.ref_patterns)
            .field("provenance", &self.provenance)
            .field("delegate_key", &"[REDACTED]")
            .finish()
    }
}

struct CredentialsInner {
    token: Token,
    holder_key: SigningKey,
}

/// Validated Terrane capability token paired with its matching Ed25519 holder
/// signing key.
///
/// Cheaply [`Clone`]able (`Arc`-backed), `Send + Sync + 'static`, redacted in
/// [`fmt::Debug`], and guaranteed to satisfy:
///
/// 1. `well_formed(&token)`
/// 2. `within_limits(&token, encoded_len)`
/// 3. `token.holder() == holder_key.public_key().as_bytes()`
#[derive(Clone)]
pub struct Credentials {
    inner: Arc<CredentialsInner>,
}

impl Credentials {
    /// Constructs validated [`Credentials`] from a [`TokenBundle`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] if the token or holder key fails
    /// validation.
    pub fn from_bundle(bundle: TokenBundle) -> Result<Self> {
        let seed: [u8; 32] = bundle.inner.secret_key.as_slice().try_into().map_err(|_| {
            Error::new(
                ErrorKind::Unauthorized,
                "token bundle secret key must be 32 bytes",
            )
        })?;
        let holder_key = SigningKey::from_bytes(seed);
        Self::from_token_and_key_internal(bundle.inner.token.clone(), holder_key)
    }

    /// Constructs validated [`Credentials`] from canonical CBOR token bytes and
    /// its matching holder [`SigningKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] if CBOR decoding, DoS bounds, or
    /// holder-key binding fail.
    pub fn from_cbor_token_and_key(token_cbor: &[u8], holder_key: SigningKey) -> Result<Self> {
        let token = decode_token(token_cbor).map_err(|err| {
            Error::new(
                ErrorKind::Unauthorized,
                format!("invalid token CBOR: {err}"),
            )
            .with_operation("credentials_from_cbor")
            .with_source(err)
        })?;
        Self::from_token_and_key_internal(token, holder_key)
    }

    /// Constructs validated [`Credentials`] from an `Authorization: Terrane ...`
    /// header value and its matching holder [`SigningKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Unauthorized`] if header parsing, DoS bounds, or
    /// holder-key binding fail.
    pub fn from_authorization_header_and_key(header: &str, holder_key: SigningKey) -> Result<Self> {
        let token = parse_authorization_header(header.as_bytes()).map_err(|err| {
            Error::new(
                ErrorKind::Unauthorized,
                format!("invalid Authorization header: {err}"),
            )
            .with_operation("credentials_from_header")
            .with_source(err)
        })?;
        Self::from_token_and_key_internal(token, holder_key)
    }

    /// Loads a `0o600` [`TokenBundle`] file from `path` and converts it into
    /// validated [`Credentials`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on file hardening/I/O errors or invalid bundle data.
    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub fn load_bundle_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        TokenBundle::load_file(path)?.into_credentials()
    }

    /// Constructs self-signed direct-store WAL [`Credentials`] for `domain` and
    /// `writer_id` using `signing_key` as both issuer and holder.
    ///
    /// Intended for local `--key-file` or ephemeral direct-store execution when
    /// no external capability token bundle was supplied. Gateways and verified
    /// direct stores only accept WAL segments signed with these credentials if
    /// `signing_key.public_key()` is explicitly trusted in
    /// [`crate::TrustPolicy::issuer_keys`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if signing or validating the self-issued
    /// token fails.
    pub fn self_signed_for_direct(
        signing_key: SigningKey,
        domain: &Domain,
        writer_id: &WriterId,
    ) -> Result<Self> {
        let all_pat = Pattern::parse(b"**").ok_or_else(|| {
            Error::new(
                ErrorKind::Internal,
                "static wildcard pattern failed to parse",
            )
            .with_operation("credentials_self_signed")
        })?;
        let root = RootBlock {
            subject: writer_id.as_bytes().to_vec(),
            grants: vec![Grant {
                domain: domain.to_format(),
                pattern: all_pat,
                verbs: vec![Verb::Read, Verb::Fork, Verb::Commit, Verb::Tag, Verb::Admin],
            }],
            expiry: u64::MAX - 1,
            holder: signing_key.public_key().as_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer_id.as_bytes().to_vec())],
        };
        let token = issue_token_ed25519(signing_key.as_dalek(), root).map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("issue self-signed direct WAL token: {err}"),
            )
            .with_operation("credentials_self_signed")
            .with_source(err)
        })?;
        Self::from_token_and_key_internal(token, signing_key)
    }

    /// Monotonically attenuates these credentials into a narrower [`Credentials`]
    /// bound to `spec.delegate_key`.
    ///
    /// Attenuation can only narrow grants, shorten expiry, or add caveats; it
    /// never mints new root authority.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if any grant pattern, verb list, or
    /// provenance caveat is invalid, or [`ErrorKind::Unauthorized`] if the
    /// resulting attenuated token exceeds wire DoS limits.
    pub fn attenuate(&self, spec: Attenuation) -> Result<Self> {
        if spec.grants.is_empty() {
            return Err(Error::invalid_input(
                "attenuation must specify at least one grant",
            ));
        }

        let mut grants = Vec::with_capacity(spec.grants.len());
        for g in &spec.grants {
            grants.push(g.to_authz()?);
        }

        let mut caveats = Vec::new();
        if let Some(before) = spec.before {
            caveats.push(Caveat::Before(before));
        }
        for pat_str in &spec.ref_patterns {
            let pat = Pattern::parse_utf8(pat_str).ok_or_else(|| {
                Error::invalid_input(format!("invalid ref caveat pattern `{pat_str}`"))
            })?;
            caveats.push(Caveat::Ref(pat));
        }
        if !spec.provenance.is_empty() {
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(spec.provenance.len());
            for label in &spec.provenance {
                if matches!(label.scope(), TrustScope::LocalPolicy) {
                    return Err(Error::invalid_input(
                        "provenance caveats only permit `origin.*` or `endorsed.*` labels",
                    ));
                }
                pairs.push((
                    label.qualified_key().into_bytes(),
                    label.value().as_bytes().to_vec(),
                ));
            }
            pairs.sort();
            pairs.dedup();
            caveats.push(Caveat::Provenance(pairs));
        }

        let block = Block {
            grants,
            caveats,
            holder: spec.delegate_key.public_key().as_bytes().to_vec(),
        };

        let attenuated =
            attenuate_token_ed25519(&self.inner.token, self.inner.holder_key.as_dalek(), block)
                .map_err(|err| {
                    Error::new(
                        ErrorKind::Unauthorized,
                        format!("failed to sign token attenuation: {err}"),
                    )
                    .with_operation("credentials_attenuate")
                    .with_source(err)
                })?;

        Self::from_token_and_key_internal(attenuated, spec.delegate_key)
    }

    /// Exports these credentials as a [`TokenBundle`] for secure handoff.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if bundle validation fails.
    pub fn to_bundle(&self) -> Result<TokenBundle> {
        let bundle = AuthzTokenBundle {
            token: self.inner.token.clone(),
            secret_key: self.inner.holder_key.as_dalek().to_bytes().to_vec(),
        };
        TokenBundle::validate_bundle(bundle)
    }

    /// Returns the UTF-8 subject recorded on the root authority block.
    #[must_use]
    pub fn subject(&self) -> &str {
        std::str::from_utf8(&self.inner.token.root.subject).unwrap_or("")
    }

    /// Returns the root authority expiry timestamp in Unix seconds.
    #[must_use]
    pub fn expiry(&self) -> u64 {
        self.inner.token.root.expiry
    }

    /// Returns the current holder's Ed25519 [`PublicKey`].
    #[must_use]
    pub fn holder_public_key(&self) -> PublicKey {
        self.inner.holder_key.public_key()
    }

    /// Returns the number of attenuation links chained onto the root token.
    #[must_use]
    pub fn attenuation_depth(&self) -> usize {
        self.inner.token.links.len()
    }

    /// Returns the issuer-bound `writer_id` claim if present and valid.
    #[must_use]
    pub fn writer_id(&self) -> Option<WriterId> {
        self.inner
            .token
            .root
            .claims
            .iter()
            .find(|(k, _)| k.as_slice() == WRITER_ID_CLAIM_KEY)
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
            .and_then(|s| WriterId::parse(s).ok())
    }

    /// Computes the content-addressed [`ObjectDigest`] identifying this token's
    /// root authority block (stable across attenuation).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if canonical token hashing fails.
    pub fn token_id(&self) -> Result<ObjectDigest> {
        let digest = self.inner.token.id().map_err(|err| {
            Error::new(ErrorKind::Internal, format!("compute token id: {err}")).with_source(err)
        })?;
        Ok(ObjectDigest::from_core(digest))
    }

    pub(crate) fn from_token_and_key_internal(
        token: Token,
        holder_key: SigningKey,
    ) -> Result<Self> {
        validate_token_and_holder(&token, &holder_key)?;
        Ok(Self {
            inner: Arc::new(CredentialsInner { token, holder_key }),
        })
    }

    #[allow(dead_code)]
    pub(crate) fn token(&self) -> &Token {
        &self.inner.token
    }

    #[allow(dead_code)]
    pub(crate) fn holder_key(&self) -> &SigningKey {
        &self.inner.holder_key
    }

    pub(crate) fn has_admin_grant(&self) -> bool {
        let root_has_admin = self
            .inner
            .token
            .root
            .grants
            .iter()
            .any(|g| g.verbs.contains(&Verb::Admin));
        if !root_has_admin {
            return false;
        }
        self.inner.token.links.iter().all(|link| {
            link.block
                .grants
                .iter()
                .any(|g| g.verbs.contains(&Verb::Admin))
        })
    }

    #[allow(dead_code)]
    pub(crate) fn granted_domains(&self) -> Vec<Domain> {
        let mut out = Vec::new();
        for grant in &self.inner.token.root.grants {
            if let Ok(dom) = Domain::from_format(&grant.domain)
                && !out.contains(&dom)
            {
                out.push(dom);
            }
        }
        if out.is_empty() {
            out.push(Domain::public());
        }
        out
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("subject", &self.subject())
            .field("expiry", &self.expiry())
            .field("writer_id", &self.writer_id())
            .field("attenuation_depth", &self.attenuation_depth())
            .field("holder_key", &"[REDACTED]")
            .finish()
    }
}

fn validate_token_and_holder(token: &Token, holder_key: &SigningKey) -> Result<()> {
    if !well_formed(token) {
        return Err(Error::new(
            ErrorKind::Unauthorized,
            "capability token is not well-formed",
        ));
    }

    let encoded = encode_token(token).map_err(|err| {
        Error::new(
            ErrorKind::Unauthorized,
            format!("capability token failed canonical CBOR encoding: {err}"),
        )
        .with_source(err)
    })?;
    if !within_limits(token, encoded.len()) {
        return Err(Error::new(
            ErrorKind::Unauthorized,
            "capability token exceeds wire DoS bounds",
        ));
    }

    let expected_pk = PublicKey::from_bytes(holder_key.public_key().into_bytes())?;
    if token.holder() != expected_pk.as_bytes() {
        return Err(Error::new(
            ErrorKind::Unauthorized,
            "capability token holder public key does not match provided SigningKey",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use terrane_authz::RootBlock;
    use terrane_authz::token::issue_token_ed25519;

    use super::*;

    fn sample_credentials() -> (SigningKey, Credentials) {
        let issuer = SigningKey::from_bytes([0x11; 32]);
        let holder = SigningKey::from_bytes([0x22; 32]);
        let Some(pat) = Pattern::parse_utf8("**") else {
            panic!("valid pattern");
        };
        let root = RootBlock {
            subject: b"sdk-unit-test".to_vec(),
            grants: vec![Grant {
                domain: Domain::public().to_format(),
                pattern: pat,
                verbs: vec![Verb::Read, Verb::Commit],
            }],
            expiry: 2_000_000_000,
            holder: holder.public_key().as_bytes().to_vec(),
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"writer-01".to_vec())],
        };
        let Ok(tok) = issue_token_ed25519(issuer.as_dalek(), root) else {
            panic!("issue token");
        };
        let Ok(creds) = Credentials::from_token_and_key_internal(tok, holder) else {
            panic!("valid credentials");
        };
        (issuer, creds)
    }

    #[test]
    fn public_key_rejects_weak_zero_point() {
        assert!(PublicKey::from_bytes([0u8; 32]).is_err());
        let sk = SigningKey::from_bytes([0x33; 32]);
        let pk = sk.public_key();
        assert_eq!(PublicKey::parse(&pk.to_string()).ok(), Some(pk));
        assert_eq!(format!("{sk:?}"), "SigningKey([REDACTED])");
    }

    #[test]
    fn credentials_validate_holder_binding_and_support_attenuation() {
        let (_issuer, creds) = sample_credentials();
        assert_eq!(creds.subject(), "sdk-unit-test");
        assert_eq!(
            creds.writer_id().as_ref().map(WriterId::as_str),
            Some("writer-01")
        );
        assert_eq!(creds.attenuation_depth(), 0);
        assert!(!format!("{creds:?}").contains("2222"));

        // Mismatched holder key must be refused.
        let Ok(tok_bytes) = encode_token(creds.token()) else {
            panic!("encode");
        };
        let wrong_holder = SigningKey::from_bytes([0x99; 32]);
        assert!(Credentials::from_cbor_token_and_key(&tok_bytes, wrong_holder).is_err());

        // Bundle roundtrip preserves credentials and redacts Debug.
        let Ok(bundle) = creds.to_bundle() else {
            panic!("to_bundle");
        };
        assert!(format!("{bundle:?}").contains("[REDACTED]"));
        let Ok(cbor) = bundle.to_cbor() else {
            panic!("cbor");
        };
        let Ok(decoded) = TokenBundle::from_cbor(&cbor) else {
            panic!("decode bundle");
        };
        assert!(decoded.into_credentials().is_ok());

        // Attenuation narrows scope and binds a new delegate key.
        let delegate = SigningKey::from_bytes([0x44; 32]);
        let Ok(origin_label) = ScopedLabel::origin("env", "ci") else {
            panic!("origin label");
        };
        let att = Attenuation::new(
            delegate.clone(),
            vec![GrantSpec::new(
                Domain::public(),
                "catalog/custom/**",
                vec![GrantVerb::Read],
            )],
        )
        .before(1_900_000_000)
        .with_provenance(origin_label);
        let Ok(narrowed) = creds.attenuate(att) else {
            panic!("attenuate");
        };
        assert_eq!(narrowed.attenuation_depth(), 1);
        assert_eq!(narrowed.holder_public_key(), delegate.public_key());
        assert_eq!(narrowed.token_id().ok(), creds.token_id().ok());
    }

    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    #[test]
    fn signing_key_file_enforces_0600_nofollow_and_atomic_create() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let key_path = dir.path().join("writer.key");

        let Ok(created) = SigningKeyFile::load_or_create(&key_path) else {
            panic!("create key");
        };
        let Ok(reloaded) = SigningKeyFile::load_or_create(&key_path) else {
            panic!("reload key");
        };
        assert_eq!(created.public_key(), reloaded.public_key());

        let Ok(meta) = std::fs::symlink_metadata(&key_path) else {
            panic!("metadata");
        };
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Insecure permissions must fail closed (never overwrite or ephemeral fallback).
        assert!(
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).is_ok()
        );
        assert!(SigningKeyFile::load(&key_path).is_err());
        assert!(SigningKeyFile::load_or_create(&key_path).is_err());
        assert!(
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).is_ok()
        );

        // Symlink must fail closed under O_NOFOLLOW.
        let link = dir.path().join("symlink.key");
        assert!(symlink(&key_path, &link).is_ok());
        assert!(SigningKeyFile::load(&link).is_err());
        assert!(SigningKeyFile::load_or_create(&link).is_err());
    }
}
