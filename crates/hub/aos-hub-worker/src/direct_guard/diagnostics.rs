//! Fixed refusal categories for physical reservation diagnostics.
//!
//! Error payloads can contain provider coordinates or credentials. Only exact
//! source-owned messages select these labels; all other errors stay redacted.

/// Classifies a refusal without returning any part of its error payload.
pub(super) fn refusal_reason(error: &anyhow::Error) -> &'static str {
    match error.root_cause().to_string().as_str() {
        "direct physical guard originals changed" => "originals_changed",
        "direct reservation source changed" => "source_changed",
        "direct guard provider effect remains unknown" => "provider_unknown",
        "external physical effect remains unknown" => "external_unknown",
        "direct guard prior physical effect unknown" => "prior_unknown",
        "external baseline provider effect remains unknown" => "baseline_unknown",
        "external former destination session remains active" => "destination_active",
        "direct baseline already published" => "already_published",
        "direct guard session reservation already closed" => "reservation_closed",
        "direct publication reservation remains held" => "reservation_held",
        "direct expired reservation already published" => "expired_already_published",
        "direct expired reservation still has final record key" => "expired_final_key_present",
        "direct expired reservation still has publish effect" => "expired_publish_effect_present",
        "direct retained record malformed" => "record_malformed",
        "direct guard closure record conflicts with prior outcome" => "closure_conflict",
        "direct independent source verification absent" => "source_verification_absent",
        "direct guard independently retained source differs" => "source_differs",
        "direct reservation baseline incarnation changed" => "baseline_incarnation_changed",
        "direct original held witness changed" => "witness_changed",
        "direct reservation physical owner differs" => "owner_differs",
        "direct guard request noncanonical" => "request_noncanonical",
        "lease not yet valid or expired under qualified uncertainty" => "lease_time",
        "unqualified or rolled-back clock" => "clock_regressed",
        "cohort is not independently configured" => "cohort_absent",
        "configured scope mismatch" => "scope_changed",
        "key or effect exceeds cohort scope" => "lease_scope",
        "original renewal is unavailable" => "renewal_unavailable",
        "issuer renewal refused" => "issuer_refused",
        "issuer request is stale" => "issuer_request_expired",
        "direct baseline observation expired" => "observation_expired",
        "external baseline authorization expired" => "authorization_expired",
        "external baseline GET not positively acknowledged" => "provider_refused",
        "direct guard original admission expired" => "admission_expired",
        "original renewal window expired" => "renewal_expired",
        "original renewal window expired or rolled back" => "renewal_clock",
        "direct inline original changed" => "inline_original_changed",
        "direct inline write excluded by a held reservation" => "inline_reservation_held",
        "direct inline write excluded by a staged effect" => "inline_staged_effect",
        "direct inline external placement unsupported" => "inline_external",
        "direct inline dispatch authorization expired" => "inline_expired",
        _ => "other",
    }
}

/// Carries the fixed refusal label across the Durable Object boundary.
#[cfg(target_arch = "wasm32")]
pub(super) const REFUSAL_HEADER: &str = "x-aos-direct-guard-refusal";

/// Reports whether a refusal label means a retained provider effect is unknown.
///
/// Such a refusal is not transient: retrying the same control cannot settle it,
/// so callers report `BlockedUnknown` rather than a retryable refusal.
pub(super) fn blocks_unknown(label: &str) -> bool {
    matches!(
        label,
        "provider_unknown" | "external_unknown" | "prior_unknown" | "baseline_unknown"
    )
}

/// Identifies a preparation boundary without exposing its nested error.
pub(super) fn refusal_phase(error: &anyhow::Error) -> &'static str {
    const PHASES: &[(&str, &str)] = &[
        ("direct baseline: binding", "binding"),
        ("direct baseline: profile", "profile"),
        ("direct baseline: lease", "lease"),
        ("direct baseline: initialize floor", "initialize_floor"),
        ("direct baseline: validate floor", "validate_floor"),
        ("direct baseline: persist floor", "persist_floor"),
        ("direct baseline: provider", "provider"),
    ];

    PHASES
        .iter()
        .find(|(message, _)| error.chain().any(|cause| cause.to_string() == *message))
        .map_or("other", |(_, phase)| phase)
}

#[cfg(test)]
mod tests {
    use super::{blocks_unknown, refusal_phase, refusal_reason};

    #[test]
    fn nested_refusals_keep_only_the_fixed_category() {
        let error =
            anyhow::anyhow!("configured scope mismatch").context("private request coordinates");

        assert_eq!(refusal_reason(&error), "scope_changed");
        assert_eq!(refusal_phase(&error), "other");
    }

    #[test]
    fn unknown_errors_and_message_suffixes_remain_redacted() {
        for message in [
            "private provider credentials",
            "configured scope mismatch: private provider coordinates",
        ] {
            assert_eq!(refusal_reason(&anyhow::anyhow!(message)), "other");
        }
    }

    #[test]
    fn preparation_boundaries_do_not_expose_nested_payloads() {
        let error =
            anyhow::anyhow!("private provider credentials").context("direct baseline: lease");

        assert_eq!(refusal_phase(&error), "lease");
        assert_eq!(refusal_reason(&error), "other");
        assert_eq!(
            refusal_phase(&anyhow::anyhow!("direct baseline: lease private suffix")),
            "other"
        );
    }

    #[test]
    fn only_unknown_effect_labels_block_retries() {
        for message in [
            "direct guard provider effect remains unknown",
            "external physical effect remains unknown",
            "direct guard prior physical effect unknown",
            "external baseline provider effect remains unknown",
        ] {
            assert!(blocks_unknown(refusal_reason(&anyhow::anyhow!(message))));
        }
        for message in [
            "direct baseline observation expired",
            "direct guard original admission expired",
            "private provider credentials",
        ] {
            assert!(!blocks_unknown(refusal_reason(&anyhow::anyhow!(message))));
        }
    }

    #[test]
    fn reserve_and_takeover_refusals_emit_distinct_fixed_labels() {
        let cases = [
            (
                "direct publication reservation remains held",
                "reservation_held",
            ),
            (
                "direct expired reservation already published",
                "expired_already_published",
            ),
            (
                "direct expired reservation still has final record key",
                "expired_final_key_present",
            ),
            (
                "direct expired reservation still has publish effect",
                "expired_publish_effect_present",
            ),
            ("direct retained record malformed", "record_malformed"),
            (
                "direct guard closure record conflicts with prior outcome",
                "closure_conflict",
            ),
            (
                "direct independent source verification absent",
                "source_verification_absent",
            ),
            (
                "direct guard independently retained source differs",
                "source_differs",
            ),
            (
                "direct reservation baseline incarnation changed",
                "baseline_incarnation_changed",
            ),
            ("direct original held witness changed", "witness_changed"),
            ("direct reservation physical owner differs", "owner_differs"),
            ("direct guard request noncanonical", "request_noncanonical"),
        ];
        for (message, expected) in cases {
            let label = refusal_reason(&anyhow::anyhow!(message));
            assert_eq!(label, expected);
            assert!(!blocks_unknown(label));
        }
    }
}
