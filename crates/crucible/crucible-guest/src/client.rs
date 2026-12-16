//! Idiomatic Rust guest SDK for Crucible typed decisions, markers, and
//! app-controlled randomness.
//!
//! [`Client`] manages monotonic registration and request sequence tracking,
//! canonical domain validation, typed selectable handles
//! ([`BoolSelectable`], [`U64Selectable`], [`I64Selectable`],
//! [`DiscreteSelectable`], [`GroupSelectable`]), and automatic fallback to
//! declared defaults when running outside Crucible.
//!
//! # Quick start
//!
//! ```no_run
//! use crucible_guest::{Client, DiscreteChoice, DiscreteSpec, U64Spec};
//!
//! let mut client = Client::open();
//! let fast_path = client.register_bool("feature.fast_path", false)?;
//! let retries = client.register_u64_spec(
//!     U64Spec::new("retry.limit", 1..=9, 3)
//!         .with_step(2)
//!         .with_unit("quanta"),
//! )?;
//! let policy = client.register_discrete_spec(DiscreteSpec::new(
//!     "recovery.policy",
//!     DiscreteChoice::parse(
//!         "0202020202020202020202020202020202020202020202020202020202020202",
//!         "safe",
//!     )?
//!     .id(),
//!     vec![
//!         DiscreteChoice::parse(
//!             "0101010101010101010101010101010101010101010101010101010101010101",
//!             "fast",
//!         )?,
//!         DiscreteChoice::parse(
//!             "0202020202020202020202020202020202020202020202020202020202020202",
//!             "safe",
//!         )?,
//!     ],
//! ))?;
//!
//! client.setup_complete()?;
//!
//! let use_fast = fast_path.choose(&mut client, "request/1")?;
//! let max_retries = retries.choose(&mut client, "request/1")?;
//! let chosen_policy = policy.choose(&mut client, "request/1")?;
//! client.event(
//!     "request.configured",
//!     [
//!         ("fast", use_fast.to_string()),
//!         ("retries", max_retries.to_string()),
//!         ("policy", policy.label_for(chosen_policy).unwrap_or("unknown").to_owned()),
//!     ],
//! )?;
//! client.test_done()?;
//! # Ok::<(), crucible_guest::ClientError>(())
//! ```
//!
//! # Outside-Crucible fallback
//!
//! Under [`FallbackPolicy::DefaultOutsideCrucible`] (the default of
//! [`Client::open`] and [`Client::builder`]):
//!
//! - Domain and argument validation always runs eagerly and fails closed on
//!   invalid declarations, even outside Crucible.
//! - If the doorbell is unavailable (`IoPermission`, `UnsupportedTarget`),
//!   `CRUCIBLE_GUEST_DISABLE=1` is set, or a selection ring returns an
//!   untouched request buffer (no Crucible plugin listening), the client
//!   latches into fallback mode: markers become no-ops, `choose` returns the
//!   registered default, and randomness reads `/dev/urandom`.
//! - Explicit typed rejections from a live Crucible host
//!   (`SelectionReplyStatus` other than `Selected`) always return an error so
//!   scenario catalog mismatches are never silently hidden.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::ops::RangeInclusive;

use crucible_qemu_protocol::{
    AlternativeId, BooleanDomain, ChoiceCodecError, ChoiceDomain, ChoiceValue, DiscreteAlternative,
    DiscreteDomain, ExactRational, GuestChoiceGroup, IntegerDomain, IntegerRepresentation,
    IntegerValue, SELECTABLE_MESSAGE_KIND_REQUEST, SelectableMessageKind, SelectableProtocolError,
    SelectionRequest, WhiteboxMeasurementValue, WhiteboxSemanticMarkerDetail,
};
use thiserror::Error;

use crate::group::{
    GuestGroupError, build_group_registration, build_guest_group, request_group_selection,
};
use crate::selectable::{
    GuestSelectableError, build_selectable_registration, emit_selectable_registration,
    request_typed_selection,
};
use crate::{
    CRUCIBLE_GUEST_DEFAULT_RANDOM_STREAM_TAG, DoorbellTransport, GuestCommand, GuestCommandOutcome,
    GuestEmitterError, InstructionDoorbellTransport, WhiteboxMarkerDetail, emit_command,
};

const SCALAR_REPLY_CAPACITY: usize = 512;
const GROUP_REPLY_CAPACITY: usize = 4096;

/// Policy controlling how [`Client`] reacts when no Crucible host is attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackPolicy {
    /// Fall back to declared defaults, no-op markers, and OS randomness when
    /// running outside Crucible.
    DefaultOutsideCrucible,
    /// Fail closed on every doorbell transport or host availability error.
    Strict,
}

/// Configuration options for constructing a [`Client`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientOptions {
    /// Behavior when the doorbell or Crucible host is unavailable.
    pub fallback: FallbackPolicy,
    /// Whether `CRUCIBLE_GUEST_DISABLE=1|true|yes` forces fallback mode at
    /// construction time (ignored under [`FallbackPolicy::Strict`]).
    pub respect_disable_env: bool,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            fallback: FallbackPolicy::DefaultOutsideCrucible,
            respect_disable_env: true,
        }
    }
}

/// Native doorbell transport wrapper that defers unsupported-target errors
/// until the first ring so [`Client::open`] stays infallible everywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeDoorbellTransport {
    inner: Result<InstructionDoorbellTransport, GuestEmitterError>,
}

impl NativeDoorbellTransport {
    /// Captures the native Linux doorbell transport if supported on this build
    /// target.
    #[must_use]
    pub fn detect() -> Self {
        Self {
            inner: InstructionDoorbellTransport::native(),
        }
    }
}

impl DoorbellTransport for NativeDoorbellTransport {
    fn ring(&mut self, frame: &mut [u8]) -> Result<(), GuestEmitterError> {
        match &mut self.inner {
            Ok(transport) => transport.ring(frame),
            Err(error) => Err(error.clone()),
        }
    }
}

/// Fluent builder for [`Client`].
#[derive(Debug)]
pub struct ClientBuilder<T = NativeDoorbellTransport> {
    transport: T,
    options: ClientOptions,
}

impl ClientBuilder<NativeDoorbellTransport> {
    /// Starts a builder using the auto-detected native Linux doorbell and
    /// default [`ClientOptions`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            transport: NativeDoorbellTransport::detect(),
            options: ClientOptions::default(),
        }
    }
}

impl Default for ClientBuilder<NativeDoorbellTransport> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: DoorbellTransport> ClientBuilder<T> {
    /// Replaces the doorbell transport (for example with an in-process mock in
    /// tests).
    #[must_use]
    pub fn transport<U: DoorbellTransport>(self, transport: U) -> ClientBuilder<U> {
        ClientBuilder {
            transport,
            options: self.options,
        }
    }

    /// Replaces the complete [`ClientOptions`] value.
    #[must_use]
    pub fn options(mut self, options: ClientOptions) -> Self {
        self.options = options;
        self
    }

    /// Sets the outside-Crucible [`FallbackPolicy`].
    #[must_use]
    pub const fn fallback(mut self, policy: FallbackPolicy) -> Self {
        self.options.fallback = policy;
        self
    }

    /// Configures strict fail-closed mode ([`FallbackPolicy::Strict`]).
    #[must_use]
    pub const fn strict(mut self) -> Self {
        self.options.fallback = FallbackPolicy::Strict;
        self
    }

    /// Controls whether `CRUCIBLE_GUEST_DISABLE` is consulted on build.
    #[must_use]
    pub const fn respect_disable_env(mut self, respect: bool) -> Self {
        self.options.respect_disable_env = respect;
        self
    }

    /// Finalizes the builder and returns a ready [`Client`].
    #[must_use]
    pub fn build(self) -> Client<T> {
        let fallback_active = matches!(
            self.options.fallback,
            FallbackPolicy::DefaultOutsideCrucible
        ) && self.options.respect_disable_env
            && env_disables_crucible();
        Client {
            transport: self.transport,
            policy: self.options.fallback,
            fallback_active,
            next_register_sequence: 1,
            next_request_sequence: 1,
            next_random_request_id: 1,
            scalars: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }
}

/// One discrete selectable alternative combining a stable 32-byte ID and label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteChoice {
    id: AlternativeId,
    label: String,
}

impl DiscreteChoice {
    /// Constructs a discrete alternative from an already-parsed identifier.
    #[must_use]
    pub fn new(id: AlternativeId, label: impl Into<String>) -> Self {
        Self {
            id,
            label: label.into(),
        }
    }

    /// Parses a 64-character lowercase hex identifier and constructs a choice.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Codec`] when `id_hex` is not a canonical
    /// 64-character lowercase hexadecimal alternative identifier.
    pub fn parse(id_hex: &str, label: impl Into<String>) -> Result<Self, ClientError> {
        let id = AlternativeId::parse(id_hex)?;
        Ok(Self::new(id, label))
    }

    /// Returns the stable 32-byte alternative identifier.
    #[must_use]
    pub const fn id(&self) -> AlternativeId {
        self.id
    }

    /// Returns the human-readable alternative label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }
}

/// Builder-style declaration for an unsigned 64-bit stepped selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct U64Spec {
    id: String,
    minimum: u64,
    maximum: u64,
    step: u64,
    default: u64,
    unit: Option<String>,
    semantic_tags: Vec<String>,
}

impl U64Spec {
    /// Declares an unsigned 64-bit selectable over `range` with `default` and
    /// step `1`.
    #[must_use]
    pub fn new(id: impl Into<String>, range: RangeInclusive<u64>, default: u64) -> Self {
        Self {
            id: id.into(),
            minimum: *range.start(),
            maximum: *range.end(),
            step: 1,
            default,
            unit: None,
            semantic_tags: Vec::new(),
        }
    }

    /// Sets the positive step size between legal values.
    #[must_use]
    pub const fn with_step(mut self, step: u64) -> Self {
        self.step = step;
        self
    }

    /// Sets the optional physical unit label (for example `"ms"` or `"quanta"`).
    #[must_use]
    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    /// Attaches semantic tags to the registration (sorted and deduplicated).
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.semantic_tags = tags.into_iter().map(Into::into).collect();
        self
    }
}

/// Builder-style declaration for a signed 64-bit stepped selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct I64Spec {
    id: String,
    minimum: i64,
    maximum: i64,
    step: u64,
    default: i64,
    unit: Option<String>,
    semantic_tags: Vec<String>,
}

impl I64Spec {
    /// Declares a signed 64-bit selectable over `range` with `default` and
    /// step `1`.
    #[must_use]
    pub fn new(id: impl Into<String>, range: RangeInclusive<i64>, default: i64) -> Self {
        Self {
            id: id.into(),
            minimum: *range.start(),
            maximum: *range.end(),
            step: 1,
            default,
            unit: None,
            semantic_tags: Vec::new(),
        }
    }

    /// Sets the positive step size between legal values.
    #[must_use]
    pub const fn with_step(mut self, step: u64) -> Self {
        self.step = step;
        self
    }

    /// Sets the optional physical unit label.
    #[must_use]
    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    /// Attaches semantic tags to the registration.
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.semantic_tags = tags.into_iter().map(Into::into).collect();
        self
    }
}

/// Builder-style declaration for a discrete selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteSpec {
    id: String,
    default: AlternativeId,
    alternatives: Vec<DiscreteChoice>,
    semantic_tags: Vec<String>,
}

impl DiscreteSpec {
    /// Declares a discrete selectable with a default alternative and closed
    /// list of choices.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        default: AlternativeId,
        alternatives: Vec<DiscreteChoice>,
    ) -> Self {
        Self {
            id: id.into(),
            default,
            alternatives,
            semantic_tags: Vec::new(),
        }
    }

    /// Attaches semantic tags to the registration.
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.semantic_tags = tags.into_iter().map(Into::into).collect();
        self
    }
}

/// Declaration of one member inside an atomic guest choice group.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupMemberSpec {
    /// Boolean group member with a default value.
    Boolean {
        /// Member declaration name inside the group.
        name: String,
        /// Default value used for catalog initialization and fallback.
        default: bool,
    },
    /// Unsigned 64-bit stepped integer group member.
    U64 {
        /// Member declaration name inside the group.
        name: String,
        /// Inclusive lower bound.
        minimum: u64,
        /// Inclusive upper bound.
        maximum: u64,
        /// Positive step size.
        step: u64,
        /// Legal default value within the stepped range.
        default: u64,
        /// Optional physical unit string.
        unit: Option<String>,
    },
    /// Signed 64-bit stepped integer group member.
    I64 {
        /// Member declaration name inside the group.
        name: String,
        /// Inclusive lower bound.
        minimum: i64,
        /// Inclusive upper bound.
        maximum: i64,
        /// Positive step size.
        step: u64,
        /// Legal default value within the stepped range.
        default: i64,
        /// Optional physical unit string.
        unit: Option<String>,
    },
    /// Discrete group member with a closed set of stable alternatives.
    Discrete {
        /// Member declaration name inside the group.
        name: String,
        /// Default alternative identifier (must appear in `alternatives`).
        default: AlternativeId,
        /// Distinct legal alternatives.
        alternatives: Vec<DiscreteChoice>,
    },
}

impl GroupMemberSpec {
    /// Declares a boolean member inside a choice group.
    #[must_use]
    pub fn boolean(name: impl Into<String>, default: bool) -> Self {
        Self::Boolean {
            name: name.into(),
            default,
        }
    }

    /// Declares an unsigned 64-bit stepped integer member inside a choice group.
    #[must_use]
    pub fn u64(
        name: impl Into<String>,
        minimum: u64,
        maximum: u64,
        step: u64,
        default: u64,
        unit: Option<&str>,
    ) -> Self {
        Self::U64 {
            name: name.into(),
            minimum,
            maximum,
            step,
            default,
            unit: unit.map(str::to_owned),
        }
    }

    /// Declares a signed 64-bit stepped integer member inside a choice group.
    #[must_use]
    pub fn i64(
        name: impl Into<String>,
        minimum: i64,
        maximum: i64,
        step: u64,
        default: i64,
        unit: Option<&str>,
    ) -> Self {
        Self::I64 {
            name: name.into(),
            minimum,
            maximum,
            step,
            default,
            unit: unit.map(str::to_owned),
        }
    }

    /// Declares a discrete alternative member inside a choice group.
    #[must_use]
    pub fn discrete(
        name: impl Into<String>,
        default: AlternativeId,
        alternatives: Vec<DiscreteChoice>,
    ) -> Self {
        Self::Discrete {
            name: name.into(),
            default,
            alternatives,
        }
    }
}

/// Typed handle to a registered boolean selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoolSelectable {
    id: String,
    default: bool,
}

impl BoolSelectable {
    /// Returns the registered selectable identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the declared default value.
    #[must_use]
    pub const fn default_value(&self) -> bool {
        self.default
    }

    /// Queries this boolean selectable at `instance` using `client`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as [`Client::choose_bool`].
    pub fn choose<T: DoorbellTransport>(
        &self,
        client: &mut Client<T>,
        instance: &str,
    ) -> Result<bool, ClientError> {
        client.choose_bool(&self.id, instance)
    }
}

/// Typed handle to a registered unsigned 64-bit selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct U64Selectable {
    id: String,
    minimum: u64,
    maximum: u64,
    step: u64,
    default: u64,
    unit: Option<String>,
}

impl U64Selectable {
    /// Returns the registered selectable identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the inclusive lower bound.
    #[must_use]
    pub const fn min(&self) -> u64 {
        self.minimum
    }

    /// Returns the inclusive upper bound.
    #[must_use]
    pub const fn max(&self) -> u64 {
        self.maximum
    }

    /// Returns the positive step size.
    #[must_use]
    pub const fn step(&self) -> u64 {
        self.step
    }

    /// Returns the declared default value.
    #[must_use]
    pub const fn default_value(&self) -> u64 {
        self.default
    }

    /// Returns the optional physical unit label.
    #[must_use]
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Queries this `u64` selectable at `instance` using `client`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as [`Client::choose_u64`].
    pub fn choose<T: DoorbellTransport>(
        &self,
        client: &mut Client<T>,
        instance: &str,
    ) -> Result<u64, ClientError> {
        client.choose_u64(&self.id, instance)
    }
}

/// Typed handle to a registered signed 64-bit selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct I64Selectable {
    id: String,
    minimum: i64,
    maximum: i64,
    step: u64,
    default: i64,
    unit: Option<String>,
}

impl I64Selectable {
    /// Returns the registered selectable identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the inclusive lower bound.
    #[must_use]
    pub const fn min(&self) -> i64 {
        self.minimum
    }

    /// Returns the inclusive upper bound.
    #[must_use]
    pub const fn max(&self) -> i64 {
        self.maximum
    }

    /// Returns the positive step size.
    #[must_use]
    pub const fn step(&self) -> u64 {
        self.step
    }

    /// Returns the declared default value.
    #[must_use]
    pub const fn default_value(&self) -> i64 {
        self.default
    }

    /// Returns the optional physical unit label.
    #[must_use]
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Queries this `i64` selectable at `instance` using `client`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as [`Client::choose_i64`].
    pub fn choose<T: DoorbellTransport>(
        &self,
        client: &mut Client<T>,
        instance: &str,
    ) -> Result<i64, ClientError> {
        client.choose_i64(&self.id, instance)
    }
}

/// Typed handle to a registered discrete selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteSelectable {
    id: String,
    default: AlternativeId,
    labels: BTreeMap<AlternativeId, String>,
}

impl DiscreteSelectable {
    /// Returns the registered selectable identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the declared default alternative identifier.
    #[must_use]
    pub const fn default_value(&self) -> AlternativeId {
        self.default
    }

    /// Returns the map of registered alternative identifiers to labels.
    #[must_use]
    pub const fn alternatives(&self) -> &BTreeMap<AlternativeId, String> {
        &self.labels
    }

    /// Looks up the human-readable label for a selected alternative identifier.
    #[must_use]
    pub fn label_for(&self, id: AlternativeId) -> Option<&str> {
        self.labels.get(&id).map(String::as_str)
    }

    /// Queries this discrete selectable at `instance` using `client`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as
    /// [`Client::choose_discrete`].
    pub fn choose<T: DoorbellTransport>(
        &self,
        client: &mut Client<T>,
        instance: &str,
    ) -> Result<AlternativeId, ClientError> {
        client.choose_discrete(&self.id, instance)
    }
}

/// Typed handle to a registered atomic choice group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSelectable {
    id: String,
}

impl GroupSelectable {
    /// Returns the registered group selectable identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Queries this atomic choice group at `instance` using `client`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as
    /// [`Client::choose_group`].
    pub fn choose<T: DoorbellTransport>(
        &self,
        client: &mut Client<T>,
        instance: &str,
    ) -> Result<BTreeMap<String, ChoiceValue>, ClientError> {
        client.choose_group(&self.id, instance)
    }
}

/// Error returned by [`Client`] operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientError {
    /// Marker encoding or low-level doorbell emission failed.
    #[error("guest emitter failed: {0}")]
    Emitter(#[from] GuestEmitterError),
    /// Typed scalar selectable registration or request failed.
    #[error("guest selectable failed: {0}")]
    Selectable(#[from] GuestSelectableError),
    /// Atomic choice group construction, registration, or request failed.
    #[error("guest choice group failed: {0}")]
    Group(#[from] GuestGroupError),
    /// Canonical selectable wire protocol validation failed.
    #[error("selectable protocol validation failed: {0}")]
    Protocol(#[from] SelectableProtocolError),
    /// Canonical choice domain or value construction failed.
    #[error("choice domain validation failed: {0}")]
    Codec(#[from] ChoiceCodecError),
    /// A choice was requested for a selectable ID not registered in this client.
    #[error("selectable `{id}` was not registered in this guest client")]
    UnknownSelectable {
        /// Unregistered selectable identifier.
        id: String,
    },
    /// A selectable ID was registered more than once in the same client.
    #[error("selectable `{id}` is already registered in this guest client")]
    DuplicateSelectable {
        /// Duplicate selectable identifier.
        id: String,
    },
    /// A typed choice method did not match the selectable's registered kind.
    #[error("selectable `{id}` has kind {actual}, expected {expected}")]
    SelectableKindMismatch {
        /// Registered selectable identifier.
        id: String,
        /// Kind required by the called method.
        expected: &'static str,
        /// Kind recorded at registration time.
        actual: &'static str,
    },
    /// A discrete domain declaration listed the same alternative ID twice.
    #[error("discrete alternative ID `{}` was specified more than once", id.to_hex())]
    DuplicateDiscreteAlternative {
        /// Duplicated alternative identifier.
        id: AlternativeId,
    },
    /// A caller supplied an invalid argument before protocol encoding.
    #[error("invalid guest client argument: {message}")]
    InvalidArgument {
        /// Validation diagnostic.
        message: String,
    },
    /// Outside-Crucible OS fallback randomness failed.
    #[error("fallback OS randomness failed: {message}")]
    FallbackRandom {
        /// I/O error diagnostic.
        message: String,
    },
}

#[derive(Clone, Debug)]
struct RegisteredScalar {
    domain: ChoiceDomain,
    default: ChoiceValue,
}

impl RegisteredScalar {
    const fn kind_name(&self) -> &'static str {
        match &self.default {
            ChoiceValue::Boolean(_) => "bool",
            ChoiceValue::Discrete(_) => "discrete",
            ChoiceValue::Integer(IntegerValue::Unsigned(_)) => "u64",
            ChoiceValue::Integer(IntegerValue::Signed(_)) => "i64",
        }
    }
}

#[derive(Clone, Debug)]
struct RegisteredGroup {
    group: GuestChoiceGroup,
    defaults: BTreeMap<String, ChoiceValue>,
}

/// High-level Crucible guest client for typed decisions, markers, and seeded
/// randomness.
#[derive(Debug)]
pub struct Client<T = NativeDoorbellTransport> {
    transport: T,
    policy: FallbackPolicy,
    fallback_active: bool,
    next_register_sequence: u64,
    next_request_sequence: u64,
    next_random_request_id: u32,
    scalars: BTreeMap<String, RegisteredScalar>,
    groups: BTreeMap<String, RegisteredGroup>,
}

impl Client<NativeDoorbellTransport> {
    /// Returns a [`ClientBuilder`] using the native Linux doorbell and default
    /// [`ClientOptions`].
    #[must_use]
    pub fn builder() -> ClientBuilder<NativeDoorbellTransport> {
        ClientBuilder::new()
    }

    /// Opens a guest client on the native Linux doorbell with automatic
    /// fallback to declared defaults when running outside Crucible.
    #[must_use]
    pub fn open() -> Self {
        Self::builder().build()
    }

    /// Opens a guest client using explicit [`ClientOptions`].
    #[must_use]
    pub fn with_options(options: ClientOptions) -> Self {
        Self::builder().options(options).build()
    }
}

impl Client<InstructionDoorbellTransport> {
    /// Opens a strict guest client on the native Linux doorbell that fails
    /// closed when the doorbell or Crucible host is unavailable.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Emitter`] when the current target has no native
    /// doorbell ABI.
    pub fn strict() -> Result<Self, ClientError> {
        let transport = InstructionDoorbellTransport::native()?;
        Ok(ClientBuilder::new()
            .transport(transport)
            .strict()
            .respect_disable_env(false)
            .build())
    }
}

impl<T: DoorbellTransport> Client<T> {
    /// Creates a guest client over a custom [`DoorbellTransport`] and
    /// [`FallbackPolicy`] without consulting environment variables.
    #[must_use]
    pub fn with_transport(transport: T, policy: FallbackPolicy) -> Self {
        ClientBuilder::new()
            .transport(transport)
            .fallback(policy)
            .respect_disable_env(false)
            .build()
    }

    /// Returns the fallback policy configured on this client.
    #[must_use]
    pub const fn policy(&self) -> FallbackPolicy {
        self.policy
    }

    /// Returns `true` once the client has detected that no Crucible host is
    /// attached and has latched into local fallback mode.
    #[must_use]
    pub const fn is_fallback_active(&self) -> bool {
        self.fallback_active
    }

    /// Returns the next monotonic registration sequence number to be issued.
    #[must_use]
    pub const fn next_register_sequence(&self) -> u64 {
        self.next_register_sequence
    }

    /// Returns the next monotonic selection-request sequence number to be issued.
    #[must_use]
    pub const fn next_request_sequence(&self) -> u64 {
        self.next_request_sequence
    }

    /// Signals `setup-complete` to freeze the guest selectable catalog and
    /// satisfy `ReadyPoint::AgentSignal`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when encoding fails or, under
    /// [`FallbackPolicy::Strict`], when the doorbell transport fails.
    pub fn setup_complete(&mut self) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::setup_complete())
    }

    /// Signals `test-done` to indicate clean workload completion.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when encoding fails or, under
    /// [`FallbackPolicy::Strict`], when the doorbell transport fails.
    pub fn test_done(&mut self) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::test_done())
    }

    /// Emits a named diagnostic event with structured key/value details.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when any detail key is empty, payload encoding
    /// fails, or the transport fails under [`FallbackPolicy::Strict`].
    pub fn event<I, K, V>(&mut self, name: &str, details: I) -> Result<(), ClientError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut parsed_details = Vec::new();
        for (key, value) in details {
            let key = key.into();
            if key.is_empty() {
                return Err(ClientError::InvalidArgument {
                    message: String::from("event detail key must not be empty"),
                });
            }
            parsed_details.push(WhiteboxMarkerDetail::new(key, value.into()));
        }
        self.emit_observational(&GuestCommand::event(name, parsed_details))
    }

    /// Emits a semantic coverage marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn coverage(&mut self, point: &str) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::coverage(point))
    }

    /// Emits an `always` assertion marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn assert_always(
        &mut self,
        id: &str,
        message: &str,
        condition: bool,
    ) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::always(id, message, condition))
    }

    /// Emits a `sometimes` assertion marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn assert_sometimes(
        &mut self,
        id: &str,
        message: &str,
        condition: bool,
    ) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::sometimes(id, message, condition))
    }

    /// Emits a `reachable` assertion marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn reachable(&mut self, id: &str, message: &str) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::reachable(id, message))
    }

    /// Emits an `unreachable` assertion marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn unreachable(&mut self, id: &str, message: &str) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::unreachable(id, message))
    }

    /// Emits a `measurement-begin` window marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn measurement_begin(
        &mut self,
        measurement: &str,
        instance: &str,
    ) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::measurement_begin(measurement, instance))
    }

    /// Emits one typed `metric-sample` marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn metric_sample(
        &mut self,
        measurement: &str,
        instance: &str,
        metric: &str,
        value: WhiteboxMeasurementValue,
    ) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::metric_sample(
            measurement,
            instance,
            metric,
            value,
        ))
    }

    /// Emits a `measurement-end` window marker.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when payload encoding fails or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn measurement_end(
        &mut self,
        measurement: &str,
        instance: &str,
    ) -> Result<(), ClientError> {
        self.emit_observational(&GuestCommand::measurement_end(measurement, instance))
    }

    /// Emits a `semantic-marker` with canonical typed details.
    ///
    /// Details are sorted by key and checked for duplicate keys before encoding.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when detail keys are duplicated, payload
    /// encoding fails, or the transport fails under [`FallbackPolicy::Strict`].
    pub fn semantic_marker(
        &mut self,
        marker: &str,
        instance: &str,
        mut details: Vec<WhiteboxSemanticMarkerDetail>,
    ) -> Result<(), ClientError> {
        details.sort_by(|left, right| left.key.cmp(&right.key));
        if details.windows(2).any(|pair| pair[0].key == pair[1].key) {
            return Err(ClientError::InvalidArgument {
                message: String::from("semantic marker detail keys must be unique"),
            });
        }
        self.emit_observational(&GuestCommand::semantic_marker(marker, instance, details))
    }

    /// Registers a boolean selectable and returns its typed [`BoolSelectable`]
    /// handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `id` is already registered or invalid, or
    /// when the doorbell transport fails under [`FallbackPolicy::Strict`].
    pub fn register_bool(
        &mut self,
        id: &str,
        default: bool,
    ) -> Result<BoolSelectable, ClientError> {
        let domain = ChoiceDomain::Boolean(BooleanDomain::new(1)?);
        self.register_scalar(id, domain, ChoiceValue::Boolean(default), Vec::new())?;
        Ok(BoolSelectable {
            id: id.to_owned(),
            default,
        })
    }

    /// Queries a registered boolean selectable by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `id` is unregistered or not boolean,
    /// `instance` is invalid, the Crucible host rejects the selection, or the
    /// transport fails under [`FallbackPolicy::Strict`].
    pub fn choose_bool(&mut self, id: &str, instance: &str) -> Result<bool, ClientError> {
        match self.choose_scalar(id, instance, "bool")? {
            ChoiceValue::Boolean(value) => Ok(value),
            _ => Err(ClientError::SelectableKindMismatch {
                id: id.to_owned(),
                expected: "bool",
                actual: "non-bool",
            }),
        }
    }

    /// Registers an unsigned 64-bit stepped integer selectable from a
    /// [`U64Spec`] and returns its typed [`U64Selectable`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when bounds, step, default, tags, or identifier
    /// are invalid, or when the transport fails under [`FallbackPolicy::Strict`].
    pub fn register_u64_spec(&mut self, spec: U64Spec) -> Result<U64Selectable, ClientError> {
        let domain = build_u64_domain(spec.minimum, spec.maximum, spec.step, spec.unit.as_deref())?;
        let tags = canonicalize_tags(spec.semantic_tags)?;
        self.register_scalar(
            &spec.id,
            domain,
            ChoiceValue::Integer(IntegerValue::Unsigned(spec.default)),
            tags,
        )?;
        Ok(U64Selectable {
            id: spec.id,
            minimum: spec.minimum,
            maximum: spec.maximum,
            step: spec.step,
            default: spec.default,
            unit: spec.unit,
        })
    }

    /// Registers an unsigned 64-bit stepped integer selectable directly.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as
    /// [`Self::register_u64_spec`].
    pub fn register_u64(
        &mut self,
        id: &str,
        minimum: u64,
        maximum: u64,
        step: u64,
        default: u64,
        unit: Option<&str>,
    ) -> Result<U64Selectable, ClientError> {
        let mut spec = U64Spec::new(id, minimum..=maximum, default).with_step(step);
        if let Some(u) = unit {
            spec = spec.with_unit(u);
        }
        self.register_u64_spec(spec)
    }

    /// Queries a registered unsigned 64-bit selectable by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `id` is unregistered or not `u64`,
    /// `instance` is invalid, the Crucible host rejects the selection, or the
    /// transport fails under [`FallbackPolicy::Strict`].
    pub fn choose_u64(&mut self, id: &str, instance: &str) -> Result<u64, ClientError> {
        match self.choose_scalar(id, instance, "u64")? {
            ChoiceValue::Integer(IntegerValue::Unsigned(value)) => Ok(value),
            _ => Err(ClientError::SelectableKindMismatch {
                id: id.to_owned(),
                expected: "u64",
                actual: "non-u64",
            }),
        }
    }

    /// Registers a signed 64-bit stepped integer selectable from an [`I64Spec`]
    /// and returns its typed [`I64Selectable`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when bounds, step, default, tags, or identifier
    /// are invalid, or when the transport fails under [`FallbackPolicy::Strict`].
    pub fn register_i64_spec(&mut self, spec: I64Spec) -> Result<I64Selectable, ClientError> {
        let domain = build_i64_domain(spec.minimum, spec.maximum, spec.step, spec.unit.as_deref())?;
        let tags = canonicalize_tags(spec.semantic_tags)?;
        self.register_scalar(
            &spec.id,
            domain,
            ChoiceValue::Integer(IntegerValue::Signed(spec.default)),
            tags,
        )?;
        Ok(I64Selectable {
            id: spec.id,
            minimum: spec.minimum,
            maximum: spec.maximum,
            step: spec.step,
            default: spec.default,
            unit: spec.unit,
        })
    }

    /// Registers a signed 64-bit stepped integer selectable directly.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as
    /// [`Self::register_i64_spec`].
    pub fn register_i64(
        &mut self,
        id: &str,
        minimum: i64,
        maximum: i64,
        step: u64,
        default: i64,
        unit: Option<&str>,
    ) -> Result<I64Selectable, ClientError> {
        let mut spec = I64Spec::new(id, minimum..=maximum, default).with_step(step);
        if let Some(u) = unit {
            spec = spec.with_unit(u);
        }
        self.register_i64_spec(spec)
    }

    /// Queries a registered signed 64-bit selectable by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `id` is unregistered or not `i64`,
    /// `instance` is invalid, the Crucible host rejects the selection, or the
    /// transport fails under [`FallbackPolicy::Strict`].
    pub fn choose_i64(&mut self, id: &str, instance: &str) -> Result<i64, ClientError> {
        match self.choose_scalar(id, instance, "i64")? {
            ChoiceValue::Integer(IntegerValue::Signed(value)) => Ok(value),
            _ => Err(ClientError::SelectableKindMismatch {
                id: id.to_owned(),
                expected: "i64",
                actual: "non-i64",
            }),
        }
    }

    /// Registers a discrete selectable from a [`DiscreteSpec`] and returns its
    /// typed [`DiscreteSelectable`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `alternatives` is empty or contains
    /// duplicate IDs, `default` is not in `alternatives`, `id` is invalid or
    /// already registered, or the transport fails under
    /// [`FallbackPolicy::Strict`].
    pub fn register_discrete_spec(
        &mut self,
        spec: DiscreteSpec,
    ) -> Result<DiscreteSelectable, ClientError> {
        let domain = build_discrete_domain(&spec.alternatives)?;
        let tags = canonicalize_tags(spec.semantic_tags)?;
        self.register_scalar(&spec.id, domain, ChoiceValue::Discrete(spec.default), tags)?;
        let labels = spec
            .alternatives
            .into_iter()
            .map(|choice| (choice.id, choice.label))
            .collect();
        Ok(DiscreteSelectable {
            id: spec.id,
            default: spec.default,
            labels,
        })
    }

    /// Registers a discrete selectable directly.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for the same conditions as
    /// [`Self::register_discrete_spec`].
    pub fn register_discrete(
        &mut self,
        id: &str,
        default: AlternativeId,
        alternatives: &[DiscreteChoice],
    ) -> Result<DiscreteSelectable, ClientError> {
        self.register_discrete_spec(DiscreteSpec::new(id, default, alternatives.to_vec()))
    }

    /// Queries a registered discrete selectable by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `id` is unregistered or not discrete,
    /// `instance` is invalid, the Crucible host rejects the selection, or the
    /// transport fails under [`FallbackPolicy::Strict`].
    pub fn choose_discrete(
        &mut self,
        id: &str,
        instance: &str,
    ) -> Result<AlternativeId, ClientError> {
        match self.choose_scalar(id, instance, "discrete")? {
            ChoiceValue::Discrete(value) => Ok(value),
            _ => Err(ClientError::SelectableKindMismatch {
                id: id.to_owned(),
                expected: "discrete",
                actual: "non-discrete",
            }),
        }
    }

    /// Registers an atomic choice group combining multiple typed members and
    /// returns its typed [`GroupSelectable`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when any member specification is invalid, `id`
    /// is invalid or already registered, the group exceeds the selectable wire
    /// envelope, or the transport fails under [`FallbackPolicy::Strict`].
    pub fn register_group(
        &mut self,
        id: &str,
        node: &str,
        adapter: &str,
        application_version: u32,
        members: &[GroupMemberSpec],
    ) -> Result<GroupSelectable, ClientError> {
        self.ensure_id_unused(id)?;

        let mut built_members = Vec::with_capacity(members.len());
        let mut defaults = BTreeMap::new();
        for member in members {
            let (name, domain, default) = build_group_member(member)?;
            defaults.insert(name.clone(), default.clone());
            built_members.push((name, domain, default));
        }

        let group = build_guest_group(
            node,
            adapter,
            application_version,
            built_members,
            BTreeSet::new(),
        )?;
        let sequence = self.next_register_sequence;
        let registration = build_group_registration(sequence, id, &group)?;
        self.emit_registration(&registration)?;

        self.next_register_sequence = sequence.saturating_add(1);
        self.groups
            .insert(id.to_owned(), RegisteredGroup { group, defaults });
        Ok(GroupSelectable { id: id.to_owned() })
    }

    /// Queries a registered atomic choice group by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `id` is unregistered or not a group,
    /// `instance` is invalid, the Crucible host rejects the group selection, or
    /// the transport fails under [`FallbackPolicy::Strict`].
    pub fn choose_group(
        &mut self,
        id: &str,
        instance: &str,
    ) -> Result<BTreeMap<String, ChoiceValue>, ClientError> {
        let Some(registered) = self.groups.get(id).cloned() else {
            if let Some(scalar) = self.scalars.get(id) {
                return Err(ClientError::SelectableKindMismatch {
                    id: id.to_owned(),
                    expected: "group",
                    actual: scalar.kind_name(),
                });
            }
            return Err(ClientError::UnknownSelectable { id: id.to_owned() });
        };

        let sequence = self.next_request_sequence;
        let request = SelectionRequest::new(sequence, id, instance, None, GROUP_REPLY_CAPACITY)?;
        self.next_request_sequence = sequence.saturating_add(1);

        if self.fallback_active {
            return Ok(registered.defaults);
        }

        match request_group_selection(&request, &registered.group, &mut self.transport) {
            Ok(selection) => Ok(selection.values().clone()),
            Err(GuestGroupError::Selectable(ref error))
                if self.should_fallback_selectable(error) =>
            {
                self.fallback_active = true;
                Ok(registered.defaults)
            }
            Err(error) => Err(ClientError::Group(error)),
        }
    }

    /// Requests `width` (`1..=8`) bytes of seeded app-controlled randomness on
    /// `stream_tag`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when `width` is outside `1..=8`, payload
    /// encoding fails, fallback OS randomness cannot be read, or the transport
    /// fails under [`FallbackPolicy::Strict`].
    pub fn random_bytes(&mut self, width: u8, stream_tag: &str) -> Result<Vec<u8>, ClientError> {
        let tag = if stream_tag.is_empty() {
            CRUCIBLE_GUEST_DEFAULT_RANDOM_STREAM_TAG
        } else {
            stream_tag
        };
        let request_id = self.next_random_request_id;
        let command = GuestCommand::get_random_with_id(request_id, width, tag)?;
        let _encoded = command.encode_frame()?;
        self.next_random_request_id = request_id.wrapping_add(1);

        if self.fallback_active {
            return fallback_os_random_bytes(usize::from(width));
        }

        match emit_command(&command, &mut self.transport) {
            Ok(GuestCommandOutcome::Random { reply, .. }) => Ok(reply),
            Ok(GuestCommandOutcome::Marker { .. }) => {
                Err(ClientError::Emitter(GuestEmitterError::ShortRandomReply {
                    expected_len: usize::from(width),
                    actual_len: 0,
                }))
            }
            Err(error) if self.should_fallback_emitter(&error) => {
                self.fallback_active = true;
                fallback_os_random_bytes(usize::from(width))
            }
            Err(error) => Err(ClientError::Emitter(error)),
        }
    }

    /// Requests a little-endian unsigned 64-bit seeded random integer on
    /// `stream_tag`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::random_bytes`].
    pub fn random_u64(&mut self, stream_tag: &str) -> Result<u64, ClientError> {
        let bytes = self.random_bytes(8, stream_tag)?;
        let array: [u8; 8] = bytes.try_into().map_err(|actual: Vec<u8>| {
            ClientError::Emitter(GuestEmitterError::ShortRandomReply {
                expected_len: 8,
                actual_len: actual.len(),
            })
        })?;
        Ok(u64::from_le_bytes(array))
    }

    fn ensure_id_unused(&self, id: &str) -> Result<(), ClientError> {
        if self.scalars.contains_key(id) || self.groups.contains_key(id) {
            return Err(ClientError::DuplicateSelectable { id: id.to_owned() });
        }
        Ok(())
    }

    fn register_scalar(
        &mut self,
        id: &str,
        domain: ChoiceDomain,
        default: ChoiceValue,
        semantic_tags: Vec<String>,
    ) -> Result<(), ClientError> {
        self.ensure_id_unused(id)?;
        let sequence = self.next_register_sequence;
        let registration =
            build_selectable_registration(sequence, id, &domain, &default, semantic_tags)?;
        self.emit_registration(&registration)?;

        self.next_register_sequence = sequence.saturating_add(1);
        self.scalars
            .insert(id.to_owned(), RegisteredScalar { domain, default });
        Ok(())
    }

    fn emit_registration(
        &mut self,
        registration: &crucible_qemu_protocol::SelectableRegister,
    ) -> Result<(), ClientError> {
        if self.fallback_active {
            let _encoded = registration.encode()?;
            return Ok(());
        }
        match emit_selectable_registration(registration, &mut self.transport) {
            Ok(_) => Ok(()),
            Err(error) if self.should_fallback_selectable(&error) => {
                self.fallback_active = true;
                Ok(())
            }
            Err(error) => Err(ClientError::Selectable(error)),
        }
    }

    fn choose_scalar(
        &mut self,
        id: &str,
        instance: &str,
        expected_kind: &'static str,
    ) -> Result<ChoiceValue, ClientError> {
        let Some(registered) = self.scalars.get(id).cloned() else {
            if self.groups.contains_key(id) {
                return Err(ClientError::SelectableKindMismatch {
                    id: id.to_owned(),
                    expected: expected_kind,
                    actual: "group",
                });
            }
            return Err(ClientError::UnknownSelectable { id: id.to_owned() });
        };

        let actual_kind = registered.kind_name();
        if actual_kind != expected_kind {
            return Err(ClientError::SelectableKindMismatch {
                id: id.to_owned(),
                expected: expected_kind,
                actual: actual_kind,
            });
        }

        let sequence = self.next_request_sequence;
        let request = SelectionRequest::new(sequence, id, instance, None, SCALAR_REPLY_CAPACITY)?;
        self.next_request_sequence = sequence.saturating_add(1);

        if self.fallback_active {
            return Ok(registered.default);
        }

        match request_typed_selection(&request, &registered.domain, &mut self.transport) {
            Ok(selection) => Ok(selection.value().clone()),
            Err(error) if self.should_fallback_selectable(&error) => {
                self.fallback_active = true;
                Ok(registered.default)
            }
            Err(error) => Err(ClientError::Selectable(error)),
        }
    }

    fn emit_observational(&mut self, command: &GuestCommand) -> Result<(), ClientError> {
        let _encoded = command.encode_frame()?;
        if self.fallback_active {
            return Ok(());
        }
        match emit_command(command, &mut self.transport) {
            Ok(_) => Ok(()),
            Err(error) if self.should_fallback_emitter(&error) => {
                self.fallback_active = true;
                Ok(())
            }
            Err(error) => Err(ClientError::Emitter(error)),
        }
    }

    const fn should_fallback_emitter(&self, error: &GuestEmitterError) -> bool {
        matches!(self.policy, FallbackPolicy::DefaultOutsideCrucible)
            && is_outside_crucible_emitter_error(error)
    }

    const fn should_fallback_selectable(&self, error: &GuestSelectableError) -> bool {
        matches!(self.policy, FallbackPolicy::DefaultOutsideCrucible)
            && is_outside_crucible_selectable_error(error)
    }
}

const fn is_outside_crucible_emitter_error(error: &GuestEmitterError) -> bool {
    matches!(
        error,
        GuestEmitterError::IoPermission { .. } | GuestEmitterError::UnsupportedTarget { .. }
    )
}

const fn is_outside_crucible_selectable_error(error: &GuestSelectableError) -> bool {
    match error {
        GuestSelectableError::Transport(inner) => is_outside_crucible_emitter_error(inner),
        GuestSelectableError::Protocol {
            source:
                SelectableProtocolError::UnexpectedMessageKind {
                    expected: SelectableMessageKind::Reply,
                    actual: SELECTABLE_MESSAGE_KIND_REQUEST,
                },
        } => true,
        _ => false,
    }
}

fn canonicalize_tags(mut tags: Vec<String>) -> Result<Vec<String>, ClientError> {
    tags.sort();
    if tags.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ClientError::InvalidArgument {
            message: String::from("semantic tags must be unique"),
        });
    }
    Ok(tags)
}

fn build_u64_domain(
    minimum: u64,
    maximum: u64,
    step: u64,
    unit: Option<&str>,
) -> Result<ChoiceDomain, ClientError> {
    let scale = ExactRational::new(1, 1)?;
    let domain = IntegerDomain::new(
        1,
        IntegerRepresentation::Unsigned64,
        IntegerValue::Unsigned(minimum),
        IntegerValue::Unsigned(maximum),
        step,
        unit.map(str::to_owned),
        scale,
        Vec::new(),
    )?;
    Ok(ChoiceDomain::Integer(domain))
}

fn build_i64_domain(
    minimum: i64,
    maximum: i64,
    step: u64,
    unit: Option<&str>,
) -> Result<ChoiceDomain, ClientError> {
    let scale = ExactRational::new(1, 1)?;
    let domain = IntegerDomain::new(
        1,
        IntegerRepresentation::Signed64,
        IntegerValue::Signed(minimum),
        IntegerValue::Signed(maximum),
        step,
        unit.map(str::to_owned),
        scale,
        Vec::new(),
    )?;
    Ok(ChoiceDomain::Integer(domain))
}

fn build_discrete_domain(alternatives: &[DiscreteChoice]) -> Result<ChoiceDomain, ClientError> {
    let mut map = BTreeMap::new();
    for choice in alternatives {
        let entry = DiscreteAlternative::new(choice.id, &choice.label, None)?;
        if map.insert(choice.id, entry).is_some() {
            return Err(ClientError::DuplicateDiscreteAlternative { id: choice.id });
        }
    }
    Ok(ChoiceDomain::Discrete(DiscreteDomain::new(1, map)?))
}

fn build_group_member(
    spec: &GroupMemberSpec,
) -> Result<(String, ChoiceDomain, ChoiceValue), ClientError> {
    match spec {
        GroupMemberSpec::Boolean { name, default } => Ok((
            name.clone(),
            ChoiceDomain::Boolean(BooleanDomain::new(1)?),
            ChoiceValue::Boolean(*default),
        )),
        GroupMemberSpec::U64 {
            name,
            minimum,
            maximum,
            step,
            default,
            unit,
        } => Ok((
            name.clone(),
            build_u64_domain(*minimum, *maximum, *step, unit.as_deref())?,
            ChoiceValue::Integer(IntegerValue::Unsigned(*default)),
        )),
        GroupMemberSpec::I64 {
            name,
            minimum,
            maximum,
            step,
            default,
            unit,
        } => Ok((
            name.clone(),
            build_i64_domain(*minimum, *maximum, *step, unit.as_deref())?,
            ChoiceValue::Integer(IntegerValue::Signed(*default)),
        )),
        GroupMemberSpec::Discrete {
            name,
            default,
            alternatives,
        } => Ok((
            name.clone(),
            build_discrete_domain(alternatives)?,
            ChoiceValue::Discrete(*default),
        )),
    }
}

fn fallback_os_random_bytes(width: usize) -> Result<Vec<u8>, ClientError> {
    let mut file = File::open("/dev/urandom").map_err(|error| ClientError::FallbackRandom {
        message: format!("open /dev/urandom: {error}"),
    })?;
    let mut bytes = vec![0_u8; width];
    file.read_exact(&mut bytes)
        .map_err(|error| ClientError::FallbackRandom {
            message: format!("read /dev/urandom: {error}"),
        })?;
    Ok(bytes)
}

fn env_disables_crucible() -> bool {
    std::env::var("CRUCIBLE_GUEST_DISABLE").is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use crucible_qemu_protocol::{
        SELECTABLE_DIGEST_BYTES, SelectableRegister, SelectionReply, SelectionReplyStatus,
        WHITEBOX_DOORBELL_X86_64_RESERVED_PORT, WhiteboxDoorbellFrame, WhiteboxMarkerPayload,
        decode_selectable_message_kind, decode_whitebox_marker_payload,
    };

    use super::*;

    const FAST_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const SAFE_HEX: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    fn must<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| panic!("unexpected error in test: {error}"))
    }

    enum MockBehavior {
        LeaveUntouched,
        WriteReply(Vec<u8>),
        WriteRandomPrefix(Vec<u8>),
        Fail(GuestEmitterError),
    }

    struct ScriptedTransport {
        steps: VecDeque<MockBehavior>,
        observed: Vec<Vec<u8>>,
    }

    impl ScriptedTransport {
        fn new(steps: Vec<MockBehavior>) -> Self {
            Self {
                steps: steps.into(),
                observed: Vec::new(),
            }
        }
    }

    impl DoorbellTransport for ScriptedTransport {
        fn ring(&mut self, frame: &mut [u8]) -> Result<(), GuestEmitterError> {
            self.observed.push(frame.to_vec());
            let behavior = self
                .steps
                .pop_front()
                .unwrap_or(MockBehavior::LeaveUntouched);
            match behavior {
                MockBehavior::LeaveUntouched => Ok(()),
                MockBehavior::WriteReply(reply) => {
                    frame.fill(0);
                    frame[..reply.len()].copy_from_slice(&reply);
                    Ok(())
                }
                MockBehavior::WriteRandomPrefix(bytes) => {
                    frame[..bytes.len()].copy_from_slice(&bytes);
                    Ok(())
                }
                MockBehavior::Fail(error) => Err(error),
            }
        }
    }

    #[test]
    fn client_builder_typed_handles_and_i64_round_trip() {
        let fast = must(AlternativeId::parse(FAST_HEX));
        let safe = must(AlternativeId::parse(SAFE_HEX));

        let reply_bool = must(SelectionReply::selected(
            1,
            [1; SELECTABLE_DIGEST_BYTES],
            [2; SELECTABLE_DIGEST_BYTES],
            ChoiceValue::Boolean(true).canonical_bytes(),
        ));
        let reply_u64 = must(SelectionReply::selected(
            2,
            [3; SELECTABLE_DIGEST_BYTES],
            [4; SELECTABLE_DIGEST_BYTES],
            ChoiceValue::Integer(IntegerValue::Unsigned(7)).canonical_bytes(),
        ));
        let reply_i64 = must(SelectionReply::selected(
            3,
            [5; SELECTABLE_DIGEST_BYTES],
            [6; SELECTABLE_DIGEST_BYTES],
            ChoiceValue::Integer(IntegerValue::Signed(-4)).canonical_bytes(),
        ));
        let reply_discrete = must(SelectionReply::selected(
            4,
            [7; SELECTABLE_DIGEST_BYTES],
            [8; SELECTABLE_DIGEST_BYTES],
            ChoiceValue::Discrete(fast).canonical_bytes(),
        ));

        let transport = ScriptedTransport::new(vec![
            MockBehavior::LeaveUntouched, // register_bool (seq 1)
            MockBehavior::LeaveUntouched, // register_u64 (seq 2)
            MockBehavior::LeaveUntouched, // register_i64 (seq 3)
            MockBehavior::LeaveUntouched, // register_discrete (seq 4)
            MockBehavior::LeaveUntouched, // setup_complete
            MockBehavior::WriteReply(must(reply_bool.encode())),
            MockBehavior::WriteReply(must(reply_u64.encode())),
            MockBehavior::WriteReply(must(reply_i64.encode())),
            MockBehavior::WriteReply(must(reply_discrete.encode())),
            MockBehavior::WriteRandomPrefix(vec![0x78, 0x56, 0x34, 0x12, 0xef, 0xcd, 0xab, 0x90]),
            MockBehavior::LeaveUntouched, // event
            MockBehavior::LeaveUntouched, // coverage
            MockBehavior::LeaveUntouched, // assert_always
            MockBehavior::LeaveUntouched, // assert_sometimes
            MockBehavior::LeaveUntouched, // reachable
            MockBehavior::LeaveUntouched, // unreachable
            MockBehavior::LeaveUntouched, // test_done
        ]);

        let mut client = Client::builder()
            .transport(transport)
            .fallback(FallbackPolicy::DefaultOutsideCrucible)
            .respect_disable_env(false)
            .build();

        let fast_handle = must(client.register_bool("feature.fast_path", false));
        let retry_handle = must(
            client.register_u64_spec(
                U64Spec::new("retry.quanta", 1..=9, 3)
                    .with_step(2)
                    .with_unit("quanta")
                    .with_tags(["network", "retry"]),
            ),
        );
        let skew_handle = must(
            client.register_i64_spec(
                I64Spec::new("clock.skew_ms", -10..=10, 0)
                    .with_step(2)
                    .with_unit("ms"),
            ),
        );
        let policy_handle = must(client.register_discrete_spec(DiscreteSpec::new(
            "recovery.policy",
            safe,
            vec![
                DiscreteChoice::new(fast, "fast"),
                DiscreteChoice::new(safe, "safe"),
            ],
        )));
        must(client.setup_complete());

        assert_eq!(client.next_register_sequence(), 5);
        assert_eq!(retry_handle.unit(), Some("quanta"));
        assert_eq!(skew_handle.min(), -10);
        assert_eq!(policy_handle.label_for(fast), Some("fast"));

        assert!(must(fast_handle.choose(&mut client, "req/1")));
        assert_eq!(must(retry_handle.choose(&mut client, "req/1")), 7);
        assert_eq!(must(skew_handle.choose(&mut client, "req/1")), -4);
        assert_eq!(must(policy_handle.choose(&mut client, "req/1")), fast);
        assert_eq!(client.next_request_sequence(), 5);

        let drawn = must(client.random_u64("backoff"));
        assert_eq!(drawn, 0x90ab_cdef_1234_5678);

        must(client.event("selection.applied", [("policy", "fast"), ("retry", "7")]));
        must(client.coverage("fast-path-hit"));
        must(client.assert_always("inv.retries", "retries in range", true));
        must(client.assert_sometimes("cov.fast", "fast path exercised", true));
        must(client.reachable("boot.ready", "guest ready"));
        must(client.unreachable("bug.impossible", "impossible branch"));
        must(client.test_done());

        let observed = &client.transport.observed;
        assert_eq!(observed.len(), 17);
        for (index, expected_seq) in [(0, 1_u64), (1, 2_u64), (2, 3_u64), (3, 4_u64)] {
            assert_eq!(
                must(decode_selectable_message_kind(&observed[index])),
                SelectableMessageKind::Register
            );
            let reg = must(SelectableRegister::decode(&observed[index]));
            assert_eq!(reg.sequence(), expected_seq);
        }

        let random_frame = must(WhiteboxDoorbellFrame::decode(&observed[9]));
        let WhiteboxMarkerPayload::RandomRequest(random_req) =
            must(decode_whitebox_marker_payload(&random_frame))
        else {
            panic!("expected random request frame");
        };
        assert_eq!(random_req.request_id, 1);
        assert_eq!(random_req.width_bytes, 8);
        assert_eq!(random_req.stream_tag, "backoff");
    }

    #[test]
    fn client_handles_groups_and_nop_fallback() {
        let fast = must(AlternativeId::parse(FAST_HEX));
        let safe = must(AlternativeId::parse(SAFE_HEX));
        let members = vec![
            GroupMemberSpec::boolean("recovery.fast_reroute", true),
            GroupMemberSpec::u64("recovery.retry_limit", 0, 12, 1, 3, Some("count")),
            GroupMemberSpec::i64("recovery.bias", -4, 4, 2, -2, Some("ms")),
            GroupMemberSpec::discrete(
                "recovery.strategy",
                safe,
                vec![
                    DiscreteChoice::new(fast, "fast"),
                    DiscreteChoice::new(safe, "safe"),
                ],
            ),
        ];

        let mut client = Client::with_transport(
            ScriptedTransport::new(Vec::new()),
            FallbackPolicy::DefaultOutsideCrucible,
        );
        let group = must(client.register_group(
            "recovery.response",
            "router-a",
            "envoy.recovery",
            1,
            &members,
        ));
        must(client.setup_complete());
        assert!(!client.is_fallback_active());

        let tuple = must(group.choose(&mut client, "transport/1"));
        assert!(client.is_fallback_active());
        assert_eq!(
            tuple.get("recovery.fast_reroute"),
            Some(&ChoiceValue::Boolean(true))
        );
        assert_eq!(
            tuple.get("recovery.retry_limit"),
            Some(&ChoiceValue::Integer(IntegerValue::Unsigned(3)))
        );
        assert_eq!(
            tuple.get("recovery.bias"),
            Some(&ChoiceValue::Integer(IntegerValue::Signed(-2)))
        );
        assert_eq!(
            tuple.get("recovery.strategy"),
            Some(&ChoiceValue::Discrete(safe))
        );
    }

    #[test]
    fn client_falls_back_on_io_permission_and_provides_os_randomness() {
        let io_err = || GuestEmitterError::IoPermission {
            port: WHITEBOX_DOORBELL_X86_64_RESERVED_PORT,
            message: String::from("Operation not permitted"),
        };
        let transport = ScriptedTransport::new(vec![MockBehavior::Fail(io_err())]);
        let mut client = Client::with_transport(transport, FallbackPolicy::DefaultOutsideCrucible);

        let flag = must(client.register_bool("feature.enabled", true));
        assert!(client.is_fallback_active());
        let retry = must(client.register_u64("retry.limit", 1, 9, 2, 5, Some("quanta")));
        let skew = must(client.register_i64("clock.skew", -10, 10, 5, -5, Some("ms")));
        must(client.setup_complete());
        assert!(must(flag.choose(&mut client, "req/1")));
        assert_eq!(must(retry.choose(&mut client, "req/1")), 5);
        assert_eq!(must(skew.choose(&mut client, "req/1")), -5);
        assert_eq!(must(client.random_bytes(4, "fallback")).len(), 4);
        let _r64 = must(client.random_u64("fallback"));
        must(client.event("done", [("status", "ok")]));
        must(client.test_done());
        assert_eq!(client.transport.observed.len(), 1);
    }

    #[test]
    fn strict_mode_and_host_rejections_fail_closed() {
        let transport = ScriptedTransport::new(vec![MockBehavior::Fail(
            GuestEmitterError::UnsupportedTarget {
                target_arch: "x86_64",
                target_os: "macos",
            },
        )]);
        let mut strict = Client::with_transport(transport, FallbackPolicy::Strict);
        assert!(strict.register_bool("feature.enabled", true).is_err());

        let rejection = must(SelectionReply::rejected(
            1,
            SelectionReplyStatus::UnknownSelectable,
            [0; SELECTABLE_DIGEST_BYTES],
            [0; SELECTABLE_DIGEST_BYTES],
        ));
        let mut live = Client::with_transport(
            ScriptedTransport::new(vec![
                MockBehavior::LeaveUntouched,
                MockBehavior::WriteReply(must(rejection.encode())),
            ]),
            FallbackPolicy::DefaultOutsideCrucible,
        );
        let flag = must(live.register_bool("feature.enabled", false));
        assert!(matches!(
            flag.choose(&mut live, "req/1"),
            Err(ClientError::Selectable(
                GuestSelectableError::SelectionRejected {
                    status: SelectionReplyStatus::UnknownSelectable
                }
            ))
        ));
        assert!(!live.is_fallback_active());
    }

    #[test]
    fn validation_errors_fail_closed_in_fallback_mode() {
        let mut client = Client::with_transport(
            ScriptedTransport::new(Vec::new()),
            FallbackPolicy::DefaultOutsideCrucible,
        );
        client.fallback_active = true;

        assert!(client.register_u64("bad.step", 1, 9, 2, 4, None).is_err());
        assert!(
            client
                .register_i64("bad.i64", -10, 10, 4, -7, None)
                .is_err()
        );
        assert!(client.register_bool("bad id!", true).is_err());
        assert_eq!(client.next_register_sequence(), 1);

        let _a = must(client.register_bool("feature.a", true));
        assert!(matches!(
            client.register_bool("feature.a", false),
            Err(ClientError::DuplicateSelectable { .. })
        ));
        assert!(matches!(
            client.choose_u64("feature.a", "req/1"),
            Err(ClientError::SelectableKindMismatch { .. })
        ));
        assert!(matches!(
            client.choose_i64("feature.a", "req/1"),
            Err(ClientError::SelectableKindMismatch { .. })
        ));
        assert!(matches!(
            client.choose_bool("missing", "req/1"),
            Err(ClientError::UnknownSelectable { .. })
        ));
        assert_eq!(client.next_request_sequence(), 1);
        assert!(client.random_bytes(0, "tag").is_err());
        assert!(client.random_bytes(9, "tag").is_err());
        assert!(client.event("ev", [("", "val")]).is_err());
    }
}
