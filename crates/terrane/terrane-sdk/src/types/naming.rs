//! Validated naming types: [`Domain`], [`RefName`], [`Namespace`],
//! [`CacheNamespace`], [`WriterId`], [`EntryPath`], and `EndpointUrl`.
//!
//! Every type validates its grammar on construction so downstream SDK calls
//! cannot pass malformed path segments, reserved namespaces, or insecure
//! plaintext remote endpoints.

use std::fmt;
use std::str::FromStr;

use terrane_core::base::{EntryName, valid_name};
use terrane_core::refs::{RefName as CoreRefName, RefSpace};
use terrane_format::domain::Domain as FormatDomain;
use terrane_format::keys::{valid_catalog_namespace, valid_writer_name};
#[cfg(feature = "auth")]
use url::{Host, Url};

#[cfg(feature = "auth")]
use crate::error::ErrorKind;
use crate::error::{Error, Result};

/// Built-in Terrane catalog namespaces reserved by the protocol and refused by
/// [`CacheNamespace::parse`].
pub const RESERVED_BUILT_IN_NAMESPACES: &[&str] = &[
    "nix",
    "reapi-cas",
    "reapi-ac",
    "oci",
    "actions",
    "refs",
    "jobs",
    "access",
    "_manifest",
];

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum DomainInner {
    Public,
    Private(Box<str>),
}

/// Validated Terrane disclosure domain (`public` or `private/<name>`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Domain {
    inner: DomainInner,
}

impl Domain {
    /// Returns the shared `public` disclosure domain.
    #[must_use]
    pub const fn public() -> Self {
        Self {
            inner: DomainInner::Public,
        }
    }

    /// Validates and constructs a `private/<name>` disclosure domain.
    ///
    /// A private domain name must be `1..=63` ASCII bytes of `[a-z0-9.-]`,
    /// distinct from `"public"`, and not `.` or `..`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `name` violates private domain rules.
    pub fn private(name: impl AsRef<str>) -> Result<Self> {
        let name = name.as_ref();
        FormatDomain::private_from_str(name).map_err(|err| {
            Error::invalid_input(format!("invalid private domain `{name}`: {err}"))
        })?;
        Ok(Self {
            inner: DomainInner::Private(name.into()),
        })
    }

    /// Parses a canonical domain string (`"public"` or `"private/<name>"`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` is neither `"public"` nor
    /// a valid `"private/<name>"`.
    pub fn parse(text: &str) -> Result<Self> {
        if text == "public" {
            return Ok(Self::public());
        }
        if let Some(name) = text.strip_prefix("private/") {
            return Self::private(name);
        }
        Err(Error::invalid_input(format!(
            "invalid domain `{text}`: expected `public` or `private/<name>`"
        )))
    }

    /// Parses a sandbox domain specification accepting canonical `"public"` /
    /// `"private/<name>"` as well as legacy `"private:<name>"`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` is malformed or the
    /// private domain name fails validation.
    pub fn parse_sandbox(text: &str) -> Result<Self> {
        if text == "public" {
            return Ok(Self::public());
        }
        if let Some(name) = text
            .strip_prefix("private/")
            .or_else(|| text.strip_prefix("private:"))
        {
            return Self::private(name);
        }
        Err(Error::invalid_input(format!(
            "invalid sandbox domain `{text}`: expected `public`, `private/<name>`, or `private:<name>`"
        )))
    }

    /// Returns `true` if this is the `public` domain.
    #[must_use]
    pub const fn is_public(&self) -> bool {
        matches!(self.inner, DomainInner::Public)
    }

    /// Returns `true` if this is a `private/<name>` domain.
    #[must_use]
    pub const fn is_private(&self) -> bool {
        matches!(self.inner, DomainInner::Private(_))
    }

    /// Returns the private domain name when private, or `None` for `public`.
    #[must_use]
    pub fn private_name(&self) -> Option<&str> {
        match &self.inner {
            DomainInner::Public => None,
            DomainInner::Private(name) => Some(name),
        }
    }

    /// Returns whether content in `self` is permitted to reference objects in
    /// `target` (`public` or `self` only).
    #[must_use]
    pub fn may_reference(&self, target: &Self) -> bool {
        target.is_public() || self == target
    }

    #[allow(dead_code)]
    pub(crate) fn to_format(&self) -> FormatDomain {
        match &self.inner {
            DomainInner::Public => FormatDomain::Public,
            DomainInner::Private(name) => FormatDomain::Private(name.as_bytes().to_vec()),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn from_format(domain: &FormatDomain) -> Result<Self> {
        match domain {
            FormatDomain::Public => Ok(Self::public()),
            FormatDomain::Private(bytes) => {
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| Error::invalid_input("non-UTF-8 private domain name"))?;
                Self::private(text)
            }
        }
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            DomainInner::Public => f.write_str("public"),
            DomainInner::Private(name) => write!(f, "private/{name}"),
        }
    }
}

impl fmt::Debug for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Domain({self})")
    }
}

impl FromStr for Domain {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Domain {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Domain {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Validated Terrane ref name (`heads/<path>`, `tags/<path>`, or `jobs/<path>`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefName {
    rendered: Box<str>,
    inner: CoreRefName,
}

impl RefName {
    /// Parses and validates a canonical Terrane ref name.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` does not start with
    /// `heads/`, `tags/`, or `jobs/` or contains invalid path components.
    pub fn parse(text: &str) -> Result<Self> {
        let inner = CoreRefName::parse(text)
            .map_err(|err| Error::invalid_input(format!("invalid ref name `{text}`: {err}")))?;
        let rendered = inner.render().into_boxed_str();
        Ok(Self { rendered, inner })
    }

    /// Returns the canonical rendered ref name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }

    /// Returns `true` if this ref lives under `heads/`.
    #[must_use]
    pub const fn is_head(&self) -> bool {
        matches!(self.inner.space(), RefSpace::Heads)
    }

    /// Returns `true` if this ref lives under `tags/`.
    #[must_use]
    pub const fn is_tag(&self) -> bool {
        matches!(self.inner.space(), RefSpace::Tags)
    }

    /// Returns `true` if this ref lives under `jobs/`.
    #[must_use]
    pub const fn is_job(&self) -> bool {
        matches!(self.inner.space(), RefSpace::Jobs)
    }

    #[allow(dead_code)]
    pub(crate) const fn to_core(&self) -> &CoreRefName {
        &self.inner
    }

    #[allow(dead_code)]
    pub(crate) fn from_core(inner: CoreRefName) -> Self {
        let rendered = inner.render().into_boxed_str();
        Self { rendered, inner }
    }
}

impl fmt::Display for RefName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rendered)
    }
}

impl fmt::Debug for RefName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RefName({})", self.rendered)
    }
}

impl FromStr for RefName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<str> for RefName {
    fn as_ref(&self) -> &str {
        &self.rendered
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for RefName {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.rendered)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for RefName {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Validated Terrane catalog namespace (including built-in and custom namespaces,
/// excluding `_manifest` and wildcards).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace {
    inner: Box<str>,
}

impl Namespace {
    /// Validates and constructs a catalog [`Namespace`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` fails Terrane catalog
    /// namespace rules (invalid UTF-8 protocol name, `*`, `**`, or `_manifest`).
    pub fn parse(text: &str) -> Result<Self> {
        if !valid_catalog_namespace(text.as_bytes()) {
            return Err(Error::invalid_input(format!(
                "invalid catalog namespace `{text}`"
            )));
        }
        Ok(Self { inner: text.into() })
    }

    /// Returns the namespace string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner
    }

    /// Returns the namespace as UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

impl fmt::Debug for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Namespace({})", self.inner)
    }
}

impl FromStr for Namespace {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<str> for Namespace {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl AsRef<[u8]> for Namespace {
    fn as_ref(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Namespace {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.inner)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Namespace {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Validated custom application cache namespace.
///
/// Enforces all [`Namespace`] grammar rules and additionally rejects all nine
/// reserved built-in namespaces (`nix`, `reapi-cas`, `reapi-ac`, `oci`,
/// `actions`, `refs`, `jobs`, `access`, `_manifest`) so custom cache traffic
/// cannot collide with built-in protocol surfaces.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheNamespace {
    inner: Namespace,
}

impl CacheNamespace {
    /// Validates and constructs a custom [`CacheNamespace`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` is not a valid catalog
    /// namespace or matches one of [`RESERVED_BUILT_IN_NAMESPACES`].
    pub fn parse(text: &str) -> Result<Self> {
        if RESERVED_BUILT_IN_NAMESPACES.contains(&text) {
            return Err(Error::invalid_input(format!(
                "namespace `{text}` is reserved for a built-in Terrane surface"
            )));
        }
        let inner = Namespace::parse(text)?;
        Ok(Self { inner })
    }

    /// Returns the cache namespace string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Returns the cache namespace UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    /// Borrows this custom cache namespace as a general [`Namespace`].
    #[must_use]
    pub const fn as_namespace(&self) -> &Namespace {
        &self.inner
    }

    /// Converts this custom cache namespace into a general [`Namespace`].
    #[must_use]
    pub fn into_namespace(self) -> Namespace {
        self.inner
    }
}

impl From<CacheNamespace> for Namespace {
    fn from(ns: CacheNamespace) -> Self {
        ns.inner
    }
}

impl fmt::Display for CacheNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for CacheNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CacheNamespace({})", self.as_str())
    }
}

impl FromStr for CacheNamespace {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<str> for CacheNamespace {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for CacheNamespace {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CacheNamespace {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Validated WAL writer identifier (`<domain>/wal/<writer>/`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WriterId {
    inner: Box<str>,
}

impl WriterId {
    /// Validates and constructs a [`WriterId`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` fails WAL writer naming
    /// rules (empty, > 255 bytes, control chars, `/`, NUL, `.`, `..`, `*`, `**`).
    pub fn parse(text: &str) -> Result<Self> {
        if !valid_writer_name(text.as_bytes()) {
            return Err(Error::invalid_input(format!("invalid writer ID `{text}`")));
        }
        Ok(Self { inner: text.into() })
    }

    /// Returns the writer ID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner
    }

    /// Returns the writer ID as UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl fmt::Display for WriterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

impl fmt::Debug for WriterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WriterId({})", self.inner)
    }
}

impl FromStr for WriterId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<str> for WriterId {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for WriterId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.inner)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for WriterId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Validated relative path inside a Terrane filesystem tree.
///
/// Rejects leading or trailing slashes, empty segments (`a//b`), `.`, `..`,
/// NUL bytes, and segments longer than 255 bytes. An empty component list
/// represents the tree root.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryPath {
    components: Vec<Box<str>>,
}

impl EntryPath {
    /// Returns the empty root [`EntryPath`].
    #[must_use]
    pub const fn root() -> Self {
        Self {
            components: Vec::new(),
        }
    }

    /// Parses and validates a relative `/`-separated UTF-8 entry path.
    ///
    /// Pass `""` to represent the root path.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if any path component is empty,
    /// `.`, `..`, contains NUL, or exceeds 255 bytes.
    pub fn parse(text: &str) -> Result<Self> {
        if text.is_empty() {
            return Ok(Self::root());
        }
        let mut components = Vec::new();
        for part in text.split('/') {
            if !valid_name(part.as_bytes()) {
                return Err(Error::invalid_input(format!(
                    "invalid entry path component `{part}` in `{text}`"
                )));
            }
            components.push(part.into());
        }
        Ok(Self { components })
    }

    /// Returns `true` when this path represents the tree root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.components.is_empty()
    }

    /// Returns the validated path components from root downward.
    #[must_use]
    pub fn components(&self) -> &[Box<str>] {
        &self.components
    }

    /// Converts this path into core `EntryName` components.
    #[allow(dead_code)]
    pub(crate) fn to_core_path(&self) -> Result<Vec<EntryName>> {
        self.components
            .iter()
            .map(|part| {
                EntryName::new(part.as_bytes().to_vec())
                    .map_err(|err| Error::invalid_input(format!("invalid entry name: {err}")))
            })
            .collect()
    }

    /// Converts this path into raw byte segments.
    #[allow(dead_code)]
    pub(crate) fn to_raw_segments(&self) -> Vec<Vec<u8>> {
        self.components
            .iter()
            .map(|part| part.as_bytes().to_vec())
            .collect()
    }

    /// Constructs an [`EntryPath`] from raw UTF-8 path segments.
    #[allow(dead_code)]
    pub(crate) fn from_raw_segments(segments: &[Vec<u8>]) -> Result<Self> {
        let mut components = Vec::with_capacity(segments.len());
        for seg in segments {
            if !valid_name(seg) {
                return Err(Error::invalid_input("invalid entry path segment"));
            }
            let text = std::str::from_utf8(seg)
                .map_err(|_| Error::invalid_input("non-UTF-8 entry path segment"))?;
            components.push(text.into());
        }
        Ok(Self { components })
    }
}

impl fmt::Display for EntryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, comp) in self.components.iter().enumerate() {
            if idx > 0 {
                f.write_str("/")?;
            }
            f.write_str(comp)?;
        }
        Ok(())
    }
}

impl fmt::Debug for EntryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntryPath({self})")
    }
}

impl FromStr for EntryPath {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for EntryPath {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for EntryPath {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "auth")]
/// Validated HTTP(S) endpoint URL enforcing transport security by default.
///
/// [`EndpointUrl::parse`] requires `https://` for every non-loopback host,
/// permitting plaintext `http://` only for loopback targets (`localhost`,
/// `127.0.0.0/8`, `::1`). Non-HTTP(S) schemes, missing hosts, query strings,
/// fragments, and embedded URL credentials (`user:pass@host`) are always
/// rejected.
///
/// Call [`EndpointUrl::parse_insecure_http_for_dev`] only when intentionally
/// connecting to a non-loopback plaintext HTTP endpoint in development.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointUrl {
    canonical: Box<str>,
    is_https: bool,
    is_loopback: bool,
}

#[cfg(feature = "auth")]
impl EndpointUrl {
    /// Parses an endpoint URL, requiring `https://` unless the host is loopback.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `raw` is malformed, uses a
    /// non-HTTP(S) scheme, embeds credentials, includes query/fragment parts,
    /// or uses plaintext `http://` for a non-loopback host.
    pub fn parse(raw: &str) -> Result<Self> {
        Self::parse_inner(raw, false)
    }

    /// Parses an endpoint URL while explicitly permitting plaintext `http://`
    /// on non-loopback hosts for local development or private test networks.
    ///
    /// Non-HTTP(S) schemes, missing hosts, and embedded userinfo remain rejected.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `raw` is malformed or violates
    /// scheme/host/userinfo checks.
    pub fn parse_insecure_http_for_dev(raw: &str) -> Result<Self> {
        Self::parse_inner(raw, true)
    }

    fn parse_inner(raw: &str, allow_insecure_http: bool) -> Result<Self> {
        let parsed = Url::parse(raw)
            .map_err(|err| Error::invalid_config(format!("invalid endpoint URL `{raw}`: {err}")))?;

        if parsed.host().is_none() {
            return Err(Error::invalid_config(format!(
                "endpoint URL `{raw}` is missing a host"
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Error::invalid_config(
                "endpoint URL must not contain embedded userinfo credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(Error::invalid_config(format!(
                "endpoint URL `{raw}` must not contain query parameters or fragments"
            )));
        }

        let is_loopback = url_is_loopback(&parsed);
        let is_https = match parsed.scheme() {
            "https" => true,
            "http" => {
                if !is_loopback && !allow_insecure_http {
                    return Err(Error::new(
                        ErrorKind::InvalidConfig,
                        format!(
                            "refusing plaintext http:// endpoint `{raw}` for non-loopback host \
                             (use https:// or EndpointUrl::parse_insecure_http_for_dev)"
                        ),
                    ));
                }
                false
            }
            other => {
                return Err(Error::invalid_config(format!(
                    "unsupported endpoint URL scheme `{other}` in `{raw}`"
                )));
            }
        };

        let canonical = parsed.as_str().trim_end_matches('/').into();
        Ok(Self {
            canonical,
            is_https,
            is_loopback,
        })
    }

    /// Returns the normalized endpoint URL string without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns `true` if this endpoint uses `https://`.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        self.is_https
    }

    /// Returns `true` if this endpoint targets a loopback host.
    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        self.is_loopback
    }

    #[allow(dead_code)]
    pub(crate) fn to_url(&self) -> Result<Url> {
        Url::parse(&self.canonical)
            .map_err(|err| Error::invalid_config(format!("invalid endpoint URL: {err}")))
    }
}

#[cfg(feature = "auth")]
fn url_is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(Host::Domain(domain)) => {
            domain.eq_ignore_ascii_case("localhost") || domain.eq_ignore_ascii_case("localhost.")
        }
        None => false,
    }
}

#[cfg(feature = "auth")]
impl fmt::Display for EndpointUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

#[cfg(feature = "auth")]
impl fmt::Debug for EndpointUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EndpointUrl({})", self.canonical)
    }
}

#[cfg(feature = "auth")]
impl FromStr for EndpointUrl {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(feature = "auth")]
impl AsRef<str> for EndpointUrl {
    fn as_ref(&self) -> &str {
        &self.canonical
    }
}

#[cfg(all(feature = "auth", feature = "serde"))]
impl serde::Serialize for EndpointUrl {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

#[cfg(all(feature = "auth", feature = "serde"))]
impl<'de> serde::Deserialize<'de> for EndpointUrl {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_and_ref_name_validation() {
        assert_eq!(Domain::parse("public").ok(), Some(Domain::public()));
        assert_eq!(Domain::parse_sandbox("public").ok(), Some(Domain::public()));
        let priv_dom = Domain::parse("private/team-a.1");
        assert!(priv_dom.is_ok());
        assert_eq!(
            Domain::parse_sandbox("private:team-a.1").ok(),
            priv_dom.ok()
        );
        assert!(Domain::parse_sandbox("private:public").is_err());
        assert!(Domain::parse_sandbox("private:").is_err());
        assert!(Domain::parse("private/public").is_err());
        assert!(Domain::parse("private/BadUpper").is_err());
        assert!(Domain::parse("team-a").is_err());

        assert!(RefName::parse("heads/main").is_ok());
        assert!(RefName::parse("tags/v1.0.0").is_ok());
        assert!(RefName::parse("jobs/ci/42").is_ok());
        assert!(RefName::parse("main").is_err());
        assert!(RefName::parse("heads/..").is_err());
    }

    #[test]
    fn cache_namespace_rejects_all_reserved_built_ins() {
        for reserved in RESERVED_BUILT_IN_NAMESPACES {
            assert!(
                CacheNamespace::parse(reserved).is_err(),
                "reserved namespace `{reserved}` must be rejected"
            );
        }
        assert!(CacheNamespace::parse("custom-ml-weights").is_ok());
        assert!(CacheNamespace::parse("*").is_err());
        assert!(CacheNamespace::parse("**").is_err());
        assert!(CacheNamespace::parse("bad/ns").is_err());
    }

    #[cfg(feature = "auth")]
    #[test]
    fn endpoint_url_enforces_https_unless_loopback() {
        assert!(EndpointUrl::parse("https://terrane.example.com/gw/").is_ok());
        assert!(EndpointUrl::parse("http://127.0.0.1:8080").is_ok());
        assert!(EndpointUrl::parse("http://localhost:9000").is_ok());
        assert!(EndpointUrl::parse("http://[::1]:8080").is_ok());

        assert!(EndpointUrl::parse("http://terrane.example.com:8080").is_err());
        assert!(EndpointUrl::parse("http://10.0.0.5:8080").is_err());
        assert!(EndpointUrl::parse("https://user:pass@terrane.example.com").is_err());
        assert!(EndpointUrl::parse("ftp://127.0.0.1/path").is_err());

        assert!(EndpointUrl::parse_insecure_http_for_dev("http://10.0.0.5:8080").is_ok());
        assert!(EndpointUrl::parse_insecure_http_for_dev("ftp://10.0.0.5").is_err());
    }

    #[test]
    fn entry_path_validation() {
        assert!(EntryPath::root().is_root());
        assert_eq!(EntryPath::parse("").ok(), Some(EntryPath::root()));
        let p = EntryPath::parse("src/lib.rs");
        assert!(p.is_ok());
        assert!(EntryPath::parse("/abs/path").is_err());
        assert!(EntryPath::parse("a//b").is_err());
        assert!(EntryPath::parse("a/../b").is_err());
        assert!(EntryPath::parse(".").is_err());
    }
}
