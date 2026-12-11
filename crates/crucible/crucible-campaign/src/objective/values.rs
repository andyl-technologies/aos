//! Exact numeric objective values, fixed-precision rational rewards, and components.

use super::*;

/// One exact numeric aggregate admitted as an objective component.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ObjectiveValue {
    /// Signed 64-bit integer.
    Signed(i64),
    /// Unsigned 64-bit integer.
    Unsigned(u64),
    /// Reduced signed-magnitude rational.
    Rational {
        /// Whether the nonzero value is negative.
        negative: bool,
        /// Reduced numerator magnitude.
        numerator: u128,
        /// Positive reduced denominator.
        denominator: u128,
    },
}

impl ObjectiveValue {
    /// Builds one reduced exact rational objective value.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] when `denominator` is zero.
    pub fn rational(
        negative: bool,
        numerator: u128,
        denominator: u128,
    ) -> Result<Self, CampaignCodecError> {
        if denominator == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective denominator is zero",
            });
        }
        if numerator == 0 {
            return Ok(Self::Rational {
                negative: false,
                numerator: 0,
                denominator: 1,
            });
        }
        let divisor = numerator.gcd(&denominator);
        Ok(Self::Rational {
            negative,
            numerator: numerator / divisor,
            denominator: denominator / divisor,
        })
    }

    fn fraction(&self) -> (BigInt, BigUint) {
        match self {
            Self::Signed(value) => (BigInt::from(*value), BigUint::from(1_u8)),
            Self::Unsigned(value) => (BigInt::from(*value), BigUint::from(1_u8)),
            Self::Rational {
                negative,
                numerator,
                denominator,
            } => {
                let sign = if *negative && *numerator != 0 {
                    Sign::Minus
                } else {
                    Sign::Plus
                };
                (
                    BigInt::from_biguint(sign, BigUint::from(*numerator)),
                    BigUint::from(*denominator),
                )
            }
        }
    }

    pub(super) fn exact_cmp(&self, other: &Self) -> Ordering {
        let (left_numerator, left_denominator) = self.fraction();
        let (right_numerator, right_denominator) = other.fraction();
        (left_numerator * BigInt::from_biguint(Sign::Plus, right_denominator))
            .cmp(&(right_numerator * BigInt::from_biguint(Sign::Plus, left_denominator)))
    }
}

impl Canonical for ObjectiveValue {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Signed(value) => {
                encoder.u8(0);
                value.encode(encoder);
            }
            Self::Unsigned(value) => {
                encoder.u8(1);
                value.encode(encoder);
            }
            Self::Rational {
                negative,
                numerator,
                denominator,
            } => {
                encoder.u8(2);
                negative.encode(encoder);
                numerator.encode(encoder);
                denominator.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Signed(i64::decode(decoder)?)),
            1 => Ok(Self::Unsigned(u64::decode(decoder)?)),
            2 => Self::rational(
                bool::decode(decoder)?,
                u128::decode(decoder)?,
                u128::decode(decoder)?,
            ),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "objective-value",
                tag,
            }),
        }
    }
}

/// One arbitrary-precision reduced fixed reward.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FixedReward {
    pub(super) negative: bool,
    pub(super) numerator: Vec<u8>,
    pub(super) denominator: Vec<u8>,
}

impl FixedReward {
    fn from_fraction(numerator: BigInt, denominator: BigUint) -> Result<Self, CampaignCodecError> {
        if denominator.is_zero() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "fixed reward denominator is zero",
            });
        }
        let negative = numerator.sign() == Sign::Minus;
        let magnitude = numerator.magnitude();
        let divisor = magnitude.gcd(&denominator);
        let reduced_numerator = magnitude / &divisor;
        let reduced_denominator = denominator / divisor;
        let numerator = canonical_magnitude_bytes(&reduced_numerator);
        let denominator = canonical_magnitude_bytes(&reduced_denominator);
        if numerator.len() > MAX_FIXED_REWARD_MAGNITUDE_BYTES
            || denominator.len() > MAX_FIXED_REWARD_MAGNITUDE_BYTES
        {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "objective-fixed-reward-magnitude-bytes",
            });
        }
        Ok(Self {
            negative: negative && numerator != [0],
            numerator,
            denominator,
        })
    }

    pub(super) fn from_parts(
        negative: bool,
        numerator: Vec<u8>,
        denominator: Vec<u8>,
    ) -> Result<Self, CampaignCodecError> {
        validate_magnitude(&numerator, "objective fixed-reward numerator is invalid")?;
        validate_magnitude(
            &denominator,
            "objective fixed-reward denominator is invalid",
        )?;
        let numerator_value = BigUint::from_bytes_be(&numerator);
        let denominator_value = BigUint::from_bytes_be(&denominator);
        if denominator_value.is_zero() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "fixed reward denominator is zero",
            });
        }
        if numerator_value.gcd(&denominator_value) != BigUint::from(1_u8) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "fixed reward is not reduced",
            });
        }
        if numerator_value.is_zero() && negative {
            return Err(CampaignCodecError::InvalidValue {
                reason: "zero fixed reward is negative",
            });
        }
        Ok(Self {
            negative,
            numerator,
            denominator,
        })
    }

    /// Returns whether the nonzero reward is negative.
    #[must_use]
    pub const fn is_negative(&self) -> bool {
        self.negative
    }

    /// Returns the canonical numerator magnitude bytes.
    #[must_use]
    pub fn numerator(&self) -> &[u8] {
        &self.numerator
    }

    /// Returns the canonical positive denominator bytes.
    #[must_use]
    pub fn denominator(&self) -> &[u8] {
        &self.denominator
    }

    /// Converts this exact rational reward to signed millionths.
    ///
    /// The conversion multiplies by `1_000_000`, divides with truncation toward
    /// zero, and saturates to the signed 64-bit range. This is the canonical
    /// bridge from arbitrary-precision objective ranking to fixed-point PUCT.
    #[must_use]
    pub fn to_micros_saturating(&self) -> i64 {
        let numerator = BigUint::from_bytes_be(&self.numerator) * BigUint::from(1_000_000_u64);
        let denominator = BigUint::from_bytes_be(&self.denominator);
        let quotient = numerator / denominator;
        let digits = quotient.to_u64_digits();
        let magnitude = match digits.as_slice() {
            [] => 0,
            [value] => *value,
            [_, ..] => u64::MAX,
        };
        if self.negative {
            if magnitude >= (1_u64 << 63) {
                i64::MIN
            } else {
                -(magnitude as i64)
            }
        } else {
            magnitude.min(i64::MAX as u64) as i64
        }
    }

    fn fraction(&self) -> (BigInt, BigUint) {
        let magnitude = BigUint::from_bytes_be(&self.numerator);
        let sign = if self.negative {
            Sign::Minus
        } else {
            Sign::Plus
        };
        (
            BigInt::from_biguint(sign, magnitude),
            BigUint::from_bytes_be(&self.denominator),
        )
    }
}

impl Ord for FixedReward {
    fn cmp(&self, other: &Self) -> Ordering {
        let (left_numerator, left_denominator) = self.fraction();
        let (right_numerator, right_denominator) = other.fraction();
        (left_numerator * BigInt::from_biguint(Sign::Plus, right_denominator))
            .cmp(&(right_numerator * BigInt::from_biguint(Sign::Plus, left_denominator)))
    }
}

impl PartialOrd for FixedReward {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Canonical for FixedReward {
    fn encode(&self, encoder: &mut Encoder) {
        self.negative.encode(encoder);
        self.numerator.encode(encoder);
        self.denominator.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::from_parts(
            bool::decode(decoder)?,
            decoder.sequence_bounded(
                MAX_FIXED_REWARD_MAGNITUDE_BYTES,
                "objective-fixed-reward-numerator-bytes",
                u8::decode,
            )?,
            decoder.sequence_bounded(
                MAX_FIXED_REWARD_MAGNITUDE_BYTES,
                "objective-fixed-reward-denominator-bytes",
                u8::decode,
            )?,
        )
    }
}

/// One policy-bound metric component in canonical objective-name order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObjectiveComponent {
    pub(super) measurement: String,
    pub(super) goal: ObjectiveGoal,
    pub(super) weight_micros: u64,
    pub(super) value: Option<ObjectiveValue>,
}

impl ObjectiveComponent {
    pub(super) fn new(
        measurement: String,
        objective: &Objective,
        value: Option<ObjectiveValue>,
    ) -> Result<Self, CampaignCodecError> {
        validate_identifier(&measurement, "objective component name is invalid")?;
        if measurement != objective.measurement() || objective.weight_micros() == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective component disagrees with policy objective",
            });
        }
        Ok(Self {
            measurement,
            goal: objective.goal(),
            weight_micros: objective.weight_micros(),
            value,
        })
    }

    /// Returns the stable qualified measurement name.
    #[must_use]
    pub fn measurement(&self) -> &str {
        &self.measurement
    }

    /// Returns the policy direction retained with this component.
    #[must_use]
    pub const fn goal(&self) -> ObjectiveGoal {
        self.goal
    }

    /// Returns the exact fixed-point policy weight in millionths.
    #[must_use]
    pub const fn weight_micros(&self) -> u64 {
        self.weight_micros
    }

    /// Returns the exact aggregate value, or `None` when it was missing.
    #[must_use]
    pub const fn value(&self) -> Option<&ObjectiveValue> {
        self.value.as_ref()
    }
}

impl Canonical for ObjectiveComponent {
    fn encode(&self, encoder: &mut Encoder) {
        self.measurement.encode(encoder);
        self.goal.encode(encoder);
        self.weight_micros.encode(encoder);
        self.value.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let measurement = decoder.string_bounded(
            MAX_IDENTIFIER_BYTES,
            "objective-component-measurement-bytes",
        )?;
        validate_identifier(&measurement, "objective component name is invalid")?;
        let goal = ObjectiveGoal::decode(decoder)?;
        let weight_micros = u64::decode(decoder)?;
        if weight_micros == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective component weight is zero",
            });
        }
        Ok(Self {
            measurement,
            goal,
            weight_micros,
            value: Option::decode(decoder)?,
        })
    }
}

pub(super) fn compute_scalar_reward<'a>(
    components: impl Iterator<Item = &'a ObjectiveComponent>,
) -> Result<FixedReward, CampaignCodecError> {
    let mut numerator = BigInt::zero();
    let mut denominator = BigUint::from(1_u8);
    let mut charged_work = 0usize;
    for component in components {
        let Some(value) = component.value() else {
            return Err(CampaignCodecError::InvalidValue {
                reason: "admissible objective vector contains a missing value",
            });
        };
        let (mut term_numerator, mut term_denominator) = value.fraction();
        term_numerator *= component.weight_micros;
        term_denominator *= 1_000_000_u64;
        if component.goal == ObjectiveGoal::Minimize {
            term_numerator = -term_numerator;
        }
        let common = denominator.gcd(&term_denominator);
        let left_scale = &term_denominator / &common;
        let right_scale = &denominator / &common;
        charged_work = charged_work
            .checked_add(
                numerator
                    .magnitude()
                    .to_bytes_be()
                    .len()
                    .saturating_add(denominator.to_bytes_be().len())
                    .saturating_add(term_numerator.magnitude().to_bytes_be().len())
                    .saturating_add(term_denominator.to_bytes_be().len()),
            )
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "objective-fixed-reward-work-bytes",
            })?;
        if charged_work > MAX_FIXED_REWARD_WORK_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "objective-fixed-reward-work-bytes",
            });
        }
        numerator = numerator * BigInt::from_biguint(Sign::Plus, left_scale.clone())
            + term_numerator * BigInt::from_biguint(Sign::Plus, right_scale);
        denominator *= left_scale;
        let divisor = numerator.magnitude().gcd(&denominator);
        numerator /= BigInt::from_biguint(Sign::Plus, divisor.clone());
        denominator /= divisor;
        if numerator.magnitude().to_bytes_be().len() > MAX_FIXED_REWARD_MAGNITUDE_BYTES
            || denominator.to_bytes_be().len() > MAX_FIXED_REWARD_MAGNITUDE_BYTES
        {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "objective-fixed-reward-magnitude-bytes",
            });
        }
    }
    FixedReward::from_fraction(numerator, denominator)
}
