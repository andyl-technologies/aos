//! Shared `serde` default and `skip_serializing_if` predicate helpers.
//!
//! Centralizes the small boolean and zero-value predicates used across AOS
//! wire-format structs so format crates do not re-define identical private
//! helpers.

/// Returns `true` when `value` is `false`, for use with
/// `#[serde(skip_serializing_if = "aos_core::serde_helpers::is_false")]`.
#[must_use]
pub const fn is_false(value: &bool) -> bool {
    !*value
}

/// Returns `true`, for use with
/// `#[serde(default = "aos_core::serde_helpers::default_true")]`.
#[must_use]
pub const fn default_true() -> bool {
    true
}

/// Returns `true` when `value` is `0`, for use with
/// `#[serde(skip_serializing_if = "aos_core::serde_helpers::is_zero_u64")]`.
#[must_use]
pub const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Returns `true` when `value` is `0`, for use with
/// `#[serde(skip_serializing_if = "aos_core::serde_helpers::is_zero_usize")]`.
#[must_use]
pub const fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predicates_and_defaults_match_expected_values() {
        assert!(is_false(&false));
        assert!(!is_false(&true));
        assert!(default_true());
        assert!(is_zero_u64(&0));
        assert!(!is_zero_u64(&1));
        assert!(is_zero_usize(&0));
        assert!(!is_zero_usize(&1));
    }
}
