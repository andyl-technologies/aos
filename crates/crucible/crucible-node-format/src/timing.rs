//! Superdense timeline coordinates, regular quantum grids, and exact versus
//! quantized timing capability schemas.
//!
//! ```json
//! {
//!   "time_ps": "1000000",
//!   "microstep": "0",
//!   "phase": 3
//! }
//! ```

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ContractError, Tick, U64, Validate, invalid};

/// Canonical ordering profile identifier for superdense coordinates.
pub const EXACT_ORDERING_PROFILE: &str = "superdense-v1";

/// Orders coordinator work within a single superdense microstep.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u16)]
pub enum Phase {
    /// Applies coordinator boundary controls before publication.
    BoundaryControl = 0,
    /// Publishes previously produced outputs.
    Publication = 1,
    /// Delivers canonically staged inputs.
    Delivery = 2,
    /// Executes node reactions and independent alarms.
    Reaction = 3,
}

impl Serialize for Phase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(*self as u16)
    }
}

impl<'de> Deserialize<'de> for Phase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u16::deserialize(deserializer)? {
            0 => Ok(Self::BoundaryControl),
            1 => Ok(Self::Publication),
            2 => Ok(Self::Delivery),
            3 => Ok(Self::Reaction),
            _ => Err(serde::de::Error::custom("unsupported superdense phase")),
        }
    }
}

/// Superdense coordinate on the `superdense-v1` coordinator timeline.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// Modeled instant in picoseconds.
    pub time_ps: Tick,
    /// Causal ordering index at the same picosecond instant.
    pub microstep: U64,
    /// Sub-microstep phase ordering.
    pub phase: Phase,
}

impl Position {
    /// Origin coordinate at time 0, microstep 0, boundary-control phase.
    pub const ZERO: Self = Self {
        time_ps: Tick::ZERO,
        microstep: U64::ZERO,
        phase: Phase::BoundaryControl,
    };

    /// Constructs a superdense position from checked components.
    #[must_use]
    pub const fn new(time_ps: Tick, microstep: U64, phase: Phase) -> Self {
        Self {
            time_ps,
            microstep,
            phase,
        }
    }

    /// Constructs a reaction-phase position at `time_ps` with microstep 0.
    #[must_use]
    pub const fn at_ps(time_ps: u64) -> Self {
        Self {
            time_ps: Tick::new(time_ps),
            microstep: U64::ZERO,
            phase: Phase::Reaction,
        }
    }

    /// Advances to a same-time publication in the next microstep.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] on microstep overflow or
    /// [`ContractError::Invalid`] if the next microstep exceeds
    /// `maximum_microsteps`.
    pub fn reaction_publication(self, maximum_microsteps: U64) -> Result<Self, ContractError> {
        let next_microstep = self.microstep.checked_add(U64::new(1))?;
        if next_microstep > maximum_microsteps {
            return Err(invalid(
                "microstep",
                "publication exceeds admitted maximum_microsteps",
            ));
        }
        Ok(Self {
            time_ps: self.time_ps,
            microstep: next_microstep,
            phase: Phase::Publication,
        })
    }

    /// Advances modeled time by `delta_ps`, resetting microstep to 0.
    ///
    /// # Errors
    ///
    /// Rejects zero delta or picosecond overflow.
    pub fn advance_ps(self, delta_ps: U64) -> Result<Self, ContractError> {
        if delta_ps.get() == 0 {
            return Err(invalid("delta_ps", "time advance must be positive"));
        }
        Ok(Self {
            time_ps: self.time_ps.checked_add(delta_ps)?,
            microstep: U64::ZERO,
            phase: Phase::BoundaryControl,
        })
    }
}

impl Validate for Position {
    fn validate(&self) -> Result<(), ContractError> {
        Ok(())
    }
}

/// Wire representation of a regular boundary grid `phase_ps + index * quantum_ps`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuantumGridSpec {
    /// Positive spacing between adjacent grid boundaries in picoseconds.
    pub quantum_ps: U64,
    /// Offset of the first boundary in `0..quantum_ps`.
    pub phase_ps: U64,
}

impl Validate for QuantumGridSpec {
    fn validate(&self) -> Result<(), ContractError> {
        QuantumGrid::new(self.quantum_ps, self.phase_ps)?;
        Ok(())
    }
}

/// Validated regular coordinator boundary grid `phase + index * quantum`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct QuantumGrid {
    quantum_ps: U64,
    phase_ps: U64,
}

impl QuantumGrid {
    /// Constructs a positive regular grid with `phase_ps < quantum_ps`.
    ///
    /// # Errors
    ///
    /// Rejects a zero quantum or a phase greater than or equal to the quantum.
    pub fn new(quantum_ps: U64, phase_ps: U64) -> Result<Self, ContractError> {
        if quantum_ps.get() == 0 || phase_ps >= quantum_ps {
            return Err(invalid(
                "grid",
                "require positive quantum_ps and phase_ps < quantum_ps",
            ));
        }
        Ok(Self {
            quantum_ps,
            phase_ps,
        })
    }

    /// Returns the wire specification for this grid.
    #[must_use]
    pub const fn to_spec(self) -> QuantumGridSpec {
        QuantumGridSpec {
            quantum_ps: self.quantum_ps,
            phase_ps: self.phase_ps,
        }
    }

    /// Returns the positive boundary spacing in picoseconds.
    #[must_use]
    pub const fn quantum_ps(self) -> U64 {
        self.quantum_ps
    }

    /// Returns the phase offset of the first representable boundary.
    #[must_use]
    pub const fn phase_ps(self) -> U64 {
        self.phase_ps
    }

    /// Calculates the `index`-th boundary without rounding or saturation.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] if the boundary exceeds `u64::MAX`.
    pub fn boundary(self, index: U64) -> Result<Tick, ContractError> {
        self.phase_ps
            .checked_add(index.checked_mul(self.quantum_ps)?)
    }

    /// Returns the greatest grid boundary at or before `instant`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Invalid`] if `instant` precedes `phase_ps`.
    pub fn predecessor(self, instant: Tick) -> Result<Tick, ContractError> {
        let delta = instant
            .get()
            .checked_sub(self.phase_ps.get())
            .ok_or_else(|| invalid("instant", "precedes grid phase_ps"))?;
        self.boundary(U64::new(delta / self.quantum_ps.get()))
    }

    /// Returns the least grid boundary at or after `instant`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::Overflow`] if the successor exceeds `u64::MAX`.
    pub fn successor(self, instant: Tick) -> Result<Tick, ContractError> {
        if instant <= self.phase_ps {
            return Ok(self.phase_ps);
        }
        let delta = instant.get() - self.phase_ps.get();
        let quotient = delta / self.quantum_ps.get();
        let remainder_bump = u64::from(!delta.is_multiple_of(self.quantum_ps.get()));
        let index = quotient
            .checked_add(remainder_bump)
            .ok_or(ContractError::Overflow)?;
        self.boundary(U64::new(index))
    }

    /// Reports whether `instant` lies exactly on this grid.
    #[must_use]
    pub fn contains(self, instant: Tick) -> bool {
        instant
            .get()
            .checked_sub(self.phase_ps.get())
            .is_some_and(|delta| delta.is_multiple_of(self.quantum_ps.get()))
    }
}

/// Timing capability schema for nodes that stop at exact instruction or event
/// boundaries (such as QEMU TCG icount or gem5 SE/FS).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactTiming {
    /// Ordering profile name, fixed to [`EXACT_ORDERING_PROFILE`].
    pub ordering_profile: String,
    /// Maximum causal microsteps admitted at a single picosecond instant.
    pub max_microsteps: U64,
    /// Minimum representable execution step in picoseconds (must be positive).
    pub instruction_granularity_ps: U64,
    /// Whether the node supports exact pause at arbitrary requested ceilings.
    pub supports_exact_pause: bool,
    /// Whether replay from identical inputs reproduces bit-identical state.
    pub supports_deterministic_replay: bool,
}

impl ExactTiming {
    /// Constructs a baseline deterministic `superdense-v1` exact timing profile.
    #[must_use]
    pub fn baseline(instruction_granularity_ps: u64) -> Self {
        Self {
            ordering_profile: EXACT_ORDERING_PROFILE.to_owned(),
            max_microsteps: U64::new(1024),
            instruction_granularity_ps: U64::new(instruction_granularity_ps),
            supports_exact_pause: true,
            supports_deterministic_replay: true,
        }
    }
}

impl Validate for ExactTiming {
    fn validate(&self) -> Result<(), ContractError> {
        if self.ordering_profile != EXACT_ORDERING_PROFILE {
            return Err(invalid(
                "ordering_profile",
                "expected superdense-v1 ordering profile",
            ));
        }
        if self.max_microsteps.get() == 0 {
            return Err(invalid("max_microsteps", "must be positive"));
        }
        if self.instruction_granularity_ps.get() == 0 {
            return Err(invalid("instruction_granularity_ps", "must be positive"));
        }
        Ok(())
    }
}

/// Timing capability schema for hardware-accelerated compute nodes that advance
/// in quantized time windows (such as KVM with controller-clock capping).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuantizedTiming {
    /// Regular coordinator window grid onto which step ceilings must align.
    pub grid: QuantumGridSpec,
    /// Maximum host stop-latency budget in nanoseconds for closing a window.
    pub stop_budget_ns: U64,
    /// Rational virtual-to-host clock ratio numerator (must be positive).
    pub clock_ratio_num: u32,
    /// Rational virtual-to-host clock ratio denominator (must be positive).
    pub clock_ratio_den: u32,
    /// Explicitly declares whether microarchitectural nondeterminism is admitted
    /// within a single quantized window.
    pub admitted_nondeterminism: bool,
}

impl QuantizedTiming {
    /// Returns the validated [`QuantumGrid`] for this quantized node.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the underlying grid specification is invalid.
    pub fn quantum_grid(&self) -> Result<QuantumGrid, ContractError> {
        QuantumGrid::new(self.grid.quantum_ps, self.grid.phase_ps)
    }
}

impl Validate for QuantizedTiming {
    fn validate(&self) -> Result<(), ContractError> {
        self.grid.validate()?;
        if self.stop_budget_ns.get() == 0 {
            return Err(invalid("stop_budget_ns", "must be positive"));
        }
        if self.clock_ratio_num == 0 || self.clock_ratio_den == 0 {
            return Err(invalid(
                "clock_ratio",
                "clock ratio numerator and denominator must be positive",
            ));
        }
        Ok(())
    }
}

/// Discriminates exact deterministic timing from quantized window timing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TimingModel {
    /// Node executes with exact virtual-time ceiling precision.
    Exact(ExactTiming),
    /// Node executes in quantized coordinator windows aligned to a regular grid.
    Quantized(QuantizedTiming),
}

impl TimingModel {
    /// Reports whether this timing model is exact.
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        matches!(self, Self::Exact(_))
    }

    /// Reports whether this timing model is quantized.
    #[must_use]
    pub const fn is_quantized(&self) -> bool {
        matches!(self, Self::Quantized(_))
    }

    /// Verifies that `target_ps` is an admissible step ceiling for this timing
    /// model, returning the exact ceiling (for exact nodes) or confirming exact
    /// grid membership (for quantized nodes).
    ///
    /// # Errors
    ///
    /// Rejects off-grid ceilings on quantized nodes so the coordinator never
    /// silently rounds a schedule boundary.
    pub fn verify_ceiling(&self, target_ps: Tick) -> Result<Tick, ContractError> {
        match self {
            Self::Exact(_) => Ok(target_ps),
            Self::Quantized(quantized) => {
                let grid = quantized.quantum_grid()?;
                if !grid.contains(target_ps) {
                    return Err(invalid(
                        "target_ceiling",
                        "quantized node requires a ceiling aligned to its quantum grid",
                    ));
                }
                Ok(target_ps)
            }
        }
    }

    /// Computes the earliest admissible boundary at or after `target_ps`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the quantized grid is invalid or the aligned
    /// boundary overflows `u64::MAX`.
    pub fn align_ceiling(&self, target_ps: Tick) -> Result<Tick, ContractError> {
        match self {
            Self::Exact(_) => Ok(target_ps),
            Self::Quantized(quantized) => quantized.quantum_grid()?.successor(target_ps),
        }
    }
}

impl Validate for TimingModel {
    fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::Exact(exact) => exact.validate(),
            Self::Quantized(quantized) => quantized.validate(),
        }
    }
}
