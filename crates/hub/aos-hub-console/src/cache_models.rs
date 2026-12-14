//! Cross-target validation, status classification, and presentation helpers
//! for cache, GC, retention, population, and integration workflows.
//!
//! Keeping these pure rules outside `#[cfg(target_arch = "wasm32")]` lets both
//! the browser console and native `cargo test` share one source of truth for
//! server-parity validation, state-badge semantics, and action gating.

use crate::formatting::{format_bytes, nonempty, parse_datetime_local_to_unix_secs};

/// Maximum number of GC plan candidates or placement actions rendered per batch
/// so very large candidate plans do not freeze the browser DOM.
pub const GC_PLAN_PREVIEW_LIMIT: usize = 50;

/// Supported population validation gates accepted by the Hub control plane.
pub const POPULATION_VALIDATION_GATES: &[(&str, &str)] = &[
    ("integrity", "Integrity (verify NAR and file hashes)"),
    ("presence", "Presence (verify object exists)"),
    ("none", "None (skip validation)"),
];

/// Returns whether a [`aos_hub_api::CacheGcRun`] state is healthy/complete.
#[must_use]
pub fn gc_run_is_positive(state: &str) -> bool {
    state == "succeeded"
}

/// Returns whether a [`aos_hub_api::CacheGcDeletionJob`] state is complete.
#[must_use]
pub fn deletion_job_is_positive(state: &str) -> bool {
    state == "succeeded"
}

/// Returns whether a [`aos_hub_api::RetentionSubscription`] refresh state is fresh.
#[must_use]
pub fn retention_refresh_is_positive(state: &str) -> bool {
    state == "fresh"
}

/// Returns whether a [`aos_hub_api::PopulationTarget`] state is active.
#[must_use]
pub fn population_target_is_positive(state: &str) -> bool {
    state == "enabled"
}

/// Classifies a cache GC generation state into a human label and badge tone.
#[must_use]
pub fn gc_generation_status(state: &str) -> (&'static str, bool) {
    match state {
        "first_sweep_required" => ("First sweep needs acknowledgement", false),
        "enabled" => ("Sweeps enabled", true),
        _ => ("Unknown GC state", false),
    }
}

/// Raw text inputs from the GC policy editor form.
#[derive(Clone, Copy, Debug)]
pub struct GcPolicyDraft<'a> {
    /// Seconds an unreferenced object stays protected before collection.
    pub grace: &'a str,
    /// Optional soft maximum cache size in bytes.
    pub max_bytes: &'a str,
    /// Optional soft maximum cache object count.
    pub max_objects: &'a str,
    /// Optional automatic sweep interval in seconds.
    pub schedule: &'a str,
    /// Maximum concurrent physical placement deletions.
    pub concurrency: &'a str,
    /// Initial retry backoff in seconds.
    pub retry_initial: &'a str,
    /// Maximum retry backoff in seconds.
    pub retry_max: &'a str,
    /// Maximum retry attempts per deletion job.
    pub retry_attempts: &'a str,
    /// Seconds to retain logical tombstones after deletion.
    pub tombstone: &'a str,
}

/// Parses and validates GC policy inputs with server-side parity.
///
/// Mirrors `validate_gc_policy` in `aos-hub-db`: grace, tombstone retention,
/// and soft limits allow `0`, soft limits are bounded to `0..=i64::MAX` so the
/// server does not silently drop overflowing `u64` values, and
/// `retry_max_seconds` must be at least `retry_initial_seconds`.
///
/// # Errors
///
/// Returns a user-facing validation message when any field is malformed or
/// violates server invariants.
pub fn parse_gc_policy(draft: &GcPolicyDraft<'_>) -> Result<aos_hub_api::CacheGcPolicy, String> {
    let schedule = draft.schedule.trim();
    if !schedule.is_empty() {
        positive_i64(schedule, "Sweep interval")?;
    }

    let unreferenced_grace_seconds = non_negative_i64(draft.grace, "Unreferenced grace")?;
    let soft_max_bytes = optional_non_negative_i64_as_u64(draft.max_bytes, "Soft maximum bytes")?;
    let soft_max_objects =
        optional_non_negative_i64_as_u64(draft.max_objects, "Soft maximum objects")?;
    let deletion_concurrency = positive_u32(draft.concurrency, "Deletion concurrency")?;
    let retry_initial_seconds = positive_i64(draft.retry_initial, "Initial retry delay")?;
    let retry_max_seconds = positive_i64(draft.retry_max, "Maximum retry delay")?;

    if retry_max_seconds < retry_initial_seconds {
        return Err(
            "Maximum retry delay must be greater than or equal to initial retry delay".to_string(),
        );
    }

    let retry_max_attempts = positive_u32(draft.retry_attempts, "Maximum retry attempts")?;
    let tombstone_retention_seconds = non_negative_i64(draft.tombstone, "Tombstone retention")?;

    Ok(aos_hub_api::CacheGcPolicy {
        unreferenced_grace_seconds,
        soft_max_bytes,
        soft_max_objects,
        schedule: schedule.to_string(),
        deletion_concurrency,
        retry_initial_seconds,
        retry_max_seconds,
        retry_max_attempts,
        tombstone_retention_seconds,
        policy_version: 0,
        resource_version: String::new(),
    })
}

/// Execution readiness for a planned cache GC sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GcSweepGate {
    /// The plan can be applied with `RunCacheGc`.
    Ready,
    /// Destructive GC is blocked until the first-sweep acknowledgement is applied.
    AcknowledgementRequired,
    /// The plan reports required-coverage failures that block deletion.
    CoverageFailures(usize),
}

/// Evaluates whether a planned GC sweep may expose the destructive apply action.
#[must_use]
pub fn evaluate_gc_sweep_gate(
    acknowledgement_required: bool,
    plan: &aos_hub_api::CacheGcPlan,
) -> GcSweepGate {
    if acknowledgement_required {
        GcSweepGate::AcknowledgementRequired
    } else if !plan.coverage_failures.is_empty() {
        GcSweepGate::CoverageFailures(plan.coverage_failures.len())
    } else {
        GcSweepGate::Ready
    }
}

/// Returns whether a deletion job may be retried via `PlanRetryCacheGcDeletionJob`.
///
/// The server only allows retrying jobs in the `"failed"` state whose attempt
/// count is strictly less than the configured maximum attempts.
#[must_use]
pub fn deletion_job_can_retry(
    job: &aos_hub_api::CacheGcDeletionJob,
    max_attempts: Option<u32>,
) -> bool {
    job.state == "failed" && max_attempts.is_none_or(|limit| job.attempts < limit)
}

/// Returns whether a deletion job may be abandoned via `PlanAbandonCacheGcDeletionJob`.
///
/// The server accepts abandonment only for non-terminal active jobs in
/// `"pending"`, `"failed"`, or `"blocked"`.
#[must_use]
pub fn deletion_job_can_abandon(job: &aos_hub_api::CacheGcDeletionJob) -> bool {
    matches!(job.state.as_str(), "pending" | "failed" | "blocked")
}

/// Derived UI state and allowed actions for a manual retention root card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManualRootPresentation {
    /// Text shown in the status badge.
    pub badge_state: String,
    /// Whether the status badge uses positive styling.
    pub badge_positive: bool,
    /// Whether the manual root has been logically deleted.
    pub is_deleted: bool,
    /// Whether the operator can renew the root's active lease.
    pub can_renew: bool,
    /// Whether the operator can revoke the root's active lease.
    pub can_revoke: bool,
    /// Whether the operator can delete the manual root.
    pub can_delete: bool,
    /// Display string for the creating actor, accounting for audit redaction.
    pub created_by_display: String,
}

/// Computes status and mutation gating for a [`aos_hub_api::ManualRetentionRoot`].
#[must_use]
pub fn describe_manual_root(root: &aos_hub_api::ManualRetentionRoot) -> ManualRootPresentation {
    let created_by_display = if root.created_by.trim().is_empty() {
        "Restricted".to_string()
    } else {
        root.created_by.clone()
    };

    if root.deleted_at.is_some() {
        return ManualRootPresentation {
            badge_state: "deleted".to_string(),
            badge_positive: false,
            is_deleted: true,
            can_renew: false,
            can_revoke: false,
            can_delete: false,
            created_by_display,
        };
    }

    match root.current_lease.as_ref() {
        Some(lease) => {
            let active = lease.state == "active";
            let badge_state = if lease.state.is_empty() {
                "leased".to_string()
            } else {
                lease.state.clone()
            };
            ManualRootPresentation {
                badge_state,
                badge_positive: active,
                is_deleted: false,
                can_renew: active,
                can_revoke: active,
                can_delete: true,
                created_by_display,
            }
        }
        None => ManualRootPresentation {
            badge_state: "permanent".to_string(),
            badge_positive: true,
            is_deleted: false,
            can_renew: false,
            can_revoke: false,
            can_delete: true,
            created_by_display,
        },
    }
}

/// Parses an optional lease expiry timestamp (UTC `datetime-local` or Unix epoch seconds).
///
/// # Errors
///
/// Returns an error when the input is non-empty and malformed or non-positive.
pub fn optional_lease_timestamp(value: &str) -> Result<Option<i64>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(timestamp) = value.parse::<i64>() {
        return (timestamp > 0)
            .then_some(Some(timestamp))
            .ok_or_else(|| "Lease expiry must be after the Unix epoch".to_string());
    }
    parse_datetime_local_to_unix_secs(value)
        .ok()
        .filter(|timestamp| *timestamp > 0)
        .map(Some)
        .ok_or_else(|| "Choose a valid UTC date and time for lease expiry".to_string())
}

/// Parses a required lease expiry timestamp.
///
/// # Errors
///
/// Returns an error when the input is empty, malformed, or non-positive.
pub fn required_lease_timestamp(value: &str) -> Result<i64, String> {
    optional_lease_timestamp(value)?.ok_or_else(|| "Lease expiry is required".to_string())
}

/// Raw inputs from the retention subscription editor form.
#[derive(Clone, Copy, Debug)]
pub struct RetentionDraft<'a> {
    /// Whether to retain the registry's current signed catalog.
    pub current_catalog: bool,
    /// Whether to retain all channels.
    pub all_channels: bool,
    /// Comma-separated channel names (mutually exclusive with `all_channels`).
    pub channels: &'a str,
    /// Optional recent release count (`1..=100`).
    pub recent_count: &'a str,
    /// Whether `recent_releases` includes prereleases.
    pub recent_prereleases: bool,
    /// Comma-separated exact release tags.
    pub release_tags: &'a str,
    /// Optional semantic-version requirement string.
    pub semver: &'a str,
    /// Whether `semver` includes prereleases.
    pub semver_prereleases: bool,
    /// Whether to retain all signed releases.
    pub all_releases: bool,
    /// Non-negative removal grace period in seconds (`0` allowed).
    pub removal_grace: &'a str,
}

/// Parses and validates a retention subscription specification with server parity.
///
/// Enforces `channel_targets.all` XOR non-empty `channel_targets.names`,
/// `recent_releases.count` in `1..=100`, non-negative `removal_grace_seconds`
/// (allowing `0`), and at least one selected release source.
///
/// # Errors
///
/// Returns a user-facing validation message when any selector constraint fails.
pub fn parse_retention_spec(
    draft: &RetentionDraft<'_>,
) -> Result<aos_hub_api::RetentionSubscriptionSpec, String> {
    let channel_names = comma_values(draft.channels);
    if draft.all_channels && !channel_names.is_empty() {
        return Err("Choose either all channels or specific channel names, not both".to_string());
    }

    let release_tags = comma_values(draft.release_tags);
    let recent = parse_recent_release_count(draft.recent_count)?;
    let semver = nonempty(draft.semver);

    let channel_targets = if draft.all_channels {
        Some(aos_hub_api::ChannelTargetSelector {
            all: true,
            names: Vec::new(),
        })
    } else if !channel_names.is_empty() {
        Some(aos_hub_api::ChannelTargetSelector {
            all: false,
            names: channel_names,
        })
    } else {
        None
    };

    let selector = aos_hub_api::RetentionSelector {
        current_catalog: draft.current_catalog,
        channel_targets,
        recent_releases: recent.map(|count| aos_hub_api::RecentReleaseSelector {
            count,
            include_prereleases: draft.recent_prereleases,
        }),
        release_tags,
        semver: semver.map(|requirement| aos_hub_api::SemverRetentionSelector {
            requirement,
            include_prereleases: draft.semver_prereleases,
        }),
        all_releases: draft.all_releases,
    };

    if selector_is_empty(&selector) {
        return Err("Select at least one signed release source".to_string());
    }

    Ok(aos_hub_api::RetentionSubscriptionSpec {
        selector: Some(selector),
        removal_grace_seconds: non_negative_i64(draft.removal_grace, "Removal grace")?,
    })
}

/// Parses an optional recent-release count enforcing the server range `1..=100`.
///
/// # Errors
///
/// Returns an error when non-empty input is not an integer in `1..=100`.
pub fn parse_recent_release_count(value: &str) -> Result<Option<u32>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|count| (1..=100).contains(count))
        .map(Some)
        .ok_or_else(|| "Recent release count must be an integer from 1 to 100".to_string())
}

/// Splits a comma-separated string into trimmed non-empty values.
#[must_use]
pub fn comma_values(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

/// Returns whether a retention selector enables no union terms.
#[must_use]
pub fn selector_is_empty(selector: &aos_hub_api::RetentionSelector) -> bool {
    !selector.current_catalog
        && selector.channel_targets.is_none()
        && selector.recent_releases.is_none()
        && selector.release_tags.is_empty()
        && selector.semver.is_none()
        && !selector.all_releases
}

/// Produces concise human-readable rule descriptions for a retention subscription.
#[must_use]
pub fn summarize_retention_spec(
    spec: Option<&aos_hub_api::RetentionSubscriptionSpec>,
) -> Vec<String> {
    let Some(selector) = spec.and_then(|item| item.selector.as_ref()) else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    if selector.current_catalog {
        rules.push("Current signed catalog".to_string());
    }
    if let Some(channels) = selector.channel_targets.as_ref() {
        if channels.all {
            rules.push("All channels".to_string());
        } else if !channels.names.is_empty() {
            rules.push(format!("Channels: {}", channels.names.join(", ")));
        }
    }
    if let Some(recent) = selector.recent_releases.as_ref() {
        let suffix = if recent.count == 1 { "" } else { "s" };
        let pre = if recent.include_prereleases {
            " (incl. prereleases)"
        } else {
            ""
        };
        rules.push(format!("Recent {} release{suffix}{pre}", recent.count));
    }
    if !selector.release_tags.is_empty() {
        rules.push(format!("Tags: {}", selector.release_tags.join(", ")));
    }
    if let Some(semver) = selector.semver.as_ref() {
        let pre = if semver.include_prereleases {
            " (incl. prereleases)"
        } else {
            ""
        };
        rules.push(format!("SemVer {}{pre}", semver.requirement));
    }
    if selector.all_releases {
        rules.push("All signed releases".to_string());
    }
    rules
}

/// Formats a retention removal grace window for display.
#[must_use]
pub fn format_removal_grace(seconds: i64) -> String {
    if seconds <= 0 {
        "0 seconds (immediate)".to_string()
    } else {
        format!("{seconds} seconds")
    }
}

/// Summarizes a cache integration's retention subscription for overview cards.
#[must_use]
pub fn summarize_retention_subscription(
    subscription: Option<&aos_hub_api::RetentionSubscription>,
) -> String {
    let Some(subscription) = subscription else {
        return "none".to_string();
    };
    let rules = summarize_retention_spec(subscription.desired.as_ref());
    let summary = if rules.is_empty() {
        "configured".to_string()
    } else {
        rules.join(" · ")
    };
    let state = if subscription.refresh_state.is_empty() {
        "not refreshed"
    } else {
        subscription.refresh_state.as_str()
    };
    format!("{summary} ({state})")
}

/// Summarizes a cache integration's population target for overview cards.
#[must_use]
pub fn summarize_population_target(target: Option<&aos_hub_api::PopulationTarget>) -> String {
    let Some(target) = target else {
        return "none".to_string();
    };
    let desired = target.desired.as_ref();
    let guarantee = if desired.is_some_and(|spec| spec.required) {
        "required"
    } else {
        "best effort"
    };
    let trigger = desired
        .map(|spec| spec.trigger.as_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("release");
    let state = if target.state.is_empty() {
        "unknown"
    } else {
        target.state.as_str()
    };
    format!("{guarantee} · {trigger} ({state})")
}

/// Returns an inline error message when a synchronous operation response reports failure.
#[must_use]
pub fn operation_failure_message(
    response: &aos_hub_api::OperationResponse,
    context: &str,
) -> Option<String> {
    let operation = response.operation.as_ref()?;
    (operation.state == "failed").then(|| {
        format!(
            "{context} failed (operation {}). Inspect the Operations page for details.",
            operation.operation_id
        )
    })
}

/// Validates population target trigger and validation gate values.
///
/// # Errors
///
/// Returns an error when `trigger` or `validation_gate` is unsupported.
pub fn validate_population_spec(trigger: &str, validation_gate: &str) -> Result<(), String> {
    if !matches!(trigger, "release" | "manual" | "continuous") {
        return Err("Population trigger must be release, manual, or continuous".to_string());
    }
    if !matches!(validation_gate, "none" | "presence" | "integrity") {
        return Err("Validation gate must be none, presence, or integrity".to_string());
    }
    Ok(())
}

/// Formats observed population coverage so `0 / 0` explains the absence of retention roots.
#[must_use]
pub fn describe_coverage(response: &aos_hub_api::CoverageResponse) -> (String, String, bool) {
    if response.required_objects == 0 && response.missing_store_hashes.is_empty() {
        (
            "0 / 0 required objects — no active retention subscription roots exist for this registry yet"
                .to_string(),
            "no roots".to_string(),
            true,
        )
    } else {
        (
            format!(
                "{} / {} required objects present",
                response.present_objects, response.required_objects
            ),
            if response.state.is_empty() {
                if response.missing_store_hashes.is_empty() {
                    "complete".to_string()
                } else {
                    "incomplete".to_string()
                }
            } else {
                response.state.clone()
            },
            response.missing_store_hashes.is_empty(),
        )
    }
}

/// Builds a registry settings URL only when `registry_id` is a navigable slug.
///
/// Stable IDs such as `registry:01...` are not valid URL path slugs and return `None`.
#[must_use]
pub fn registry_settings_href(registry_id: &str, page: &str) -> Option<String> {
    let trimmed = registry_id.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("registry:")
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(format!("/{trimmed}/-/settings/{page}"))
}

/// Builds a binary-cache settings URL from a cache slug.
#[must_use]
pub fn cache_settings_href(cache_id: &str, page: &str) -> String {
    let base = cache_root_href(cache_id);
    if page.is_empty() {
        base
    } else {
        format!("{base}/{page}")
    }
}

/// Builds the base settings URL for a binary cache slug.
#[must_use]
pub fn cache_root_href(cache_id: &str) -> String {
    match cache_id.split_once('/') {
        Some((organization, cache)) => format!("/-/org/{organization}/caches/{cache}"),
        None => format!("/-/caches/{cache_id}"),
    }
}

/// Resolves the existing resource version for a cache/registry retention subscription.
#[must_use]
pub fn find_existing_retention_version(
    subscriptions: &[aos_hub_api::RetentionSubscription],
    registry_id: &str,
    resolved_slug: Option<&str>,
) -> String {
    subscriptions
        .iter()
        .find(|item| {
            item.registry_id == registry_id
                || resolved_slug.is_some_and(|slug| item.registry_id == slug)
        })
        .map(|item| item.resource_version.clone())
        .unwrap_or_default()
}

/// Resolves the existing resource version for a cache/registry population target.
#[must_use]
pub fn find_existing_population_version(
    targets: &[aos_hub_api::PopulationTarget],
    registry_id: &str,
    resolved_slug: Option<&str>,
) -> String {
    targets
        .iter()
        .find(|item| {
            item.registry_id == registry_id
                || resolved_slug.is_some_and(|slug| item.registry_id == slug)
        })
        .map(|item| item.resource_version.clone())
        .unwrap_or_default()
}

/// Picks the preferred enabled canonical delivery URL for a binary cache.
#[must_use]
pub fn primary_cache_delivery_url(
    routes: &[aos_hub_api::Route],
    advertisements: &[aos_hub_api::RouteAdvertisement],
) -> Option<String> {
    let enabled = routes
        .iter()
        .filter(|route| {
            route.spec.as_ref().is_some_and(|spec| spec.enabled)
                && !route.canonical_rendered_url.trim().is_empty()
        })
        .collect::<Vec<_>>();
    if let Some(advertised) = enabled.iter().find(|route| {
        advertisements
            .iter()
            .any(|advertisement| advertisement.route_id == route.stable_id)
    }) {
        return Some(advertised.canonical_rendered_url.clone());
    }
    enabled
        .first()
        .map(|route| route.canonical_rendered_url.clone())
}

/// Formats a copyable `aos cache push` command for a cache URL.
#[must_use]
pub fn cache_cli_push_command(cache_url: &str) -> String {
    format!("aos cache push --to {cache_url} <store-path-or-package>")
}

/// Formats a copyable `nix.conf` `extra-substituters` line for a cache URL.
#[must_use]
pub fn nix_substituter_hint(cache_url: &str) -> String {
    format!("extra-substituters = {cache_url}")
}

/// Validates an external consumer-cache HTTP(S) URL.
///
/// # Errors
///
/// Returns an error if the URL is malformed, uses a non-HTTP(S) scheme, lacks
/// a host, or includes credentials, query parameters, or fragments.
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_external_cache_url(value: &str) -> Result<String, String> {
    let parsed =
        url::Url::parse(value).map_err(|_| "External cache URL is malformed".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("External cache URLs must use HTTP or HTTPS".to_string());
    }
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(
            "External cache URLs need a host and cannot contain credentials, query, or fragment"
                .to_string(),
        );
    }
    Ok(parsed.to_string())
}

#[cfg(target_arch = "wasm32")]
pub fn validate_external_cache_url(value: &str) -> Result<String, String> {
    let parsed =
        leptos::web_sys::Url::new(value).map_err(|_| "External cache URL is malformed".to_string())?;
    if !matches!(parsed.protocol().as_str(), "http:" | "https:") {
        return Err("External cache URLs must use HTTP or HTTPS".to_string());
    }
    if parsed.hostname().is_empty()
        || !parsed.username().is_empty()
        || !parsed.password().is_empty()
        || !parsed.search().is_empty()
        || !parsed.hash().is_empty()
    {
        return Err(
            "External cache URLs need a host and cannot contain credentials, query, or fragment"
                .to_string(),
        );
    }
    Ok(parsed.href())
}

/// Classifies an object's signature presence into a dedicated badge label and tone.
#[must_use]
pub fn object_signature_badge(signature: &str) -> (&'static str, bool) {
    if signature.trim().is_empty() {
        ("unsigned", false)
    } else {
        ("signed", true)
    }
}

/// Explains the relationship between cache-wide `ExplainRetention` and filtered `ListRootReasons`.
#[must_use]
pub fn explain_retention_summary(
    response: &aos_hub_api::ExplainRetentionResponse,
    registry_filter: &str,
    filtered_reason_count: usize,
) -> String {
    let filter = registry_filter.trim();
    if response.retained {
        if !filter.is_empty() && filtered_reason_count == 0 {
            format!(
                "Retained across the cache by {} active root reason(s) outside registry filter '{filter}' (for example, another registry subscription or a manual root).",
                response.reasons.len()
            )
        } else {
            format!(
                "Retained across the cache by {} active root reason(s).",
                response.reasons.len()
            )
        }
    } else {
        "Not currently protected by any active retention root in this cache (eligible for GC after the unreferenced grace period).".to_string()
    }
}

/// Summarizes a capped candidate slice for `GcPlanDetail`.
#[must_use]
pub fn format_plan_candidates_summary(candidates: &[aos_hub_api::CacheGcCandidate]) -> String {
    let total_bytes: u64 = candidates
        .iter()
        .fold(0_u64, |acc, item| acc.saturating_add(item.logical_bytes));
    format!(
        "{} object candidate{} · {} logical total",
        candidates.len(),
        if candidates.len() == 1 { "" } else { "s" },
        format_bytes(total_bytes)
    )
}

fn non_negative_i64(value: &str, label: &str) -> Result<i64, String> {
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|parsed| *parsed >= 0)
        .ok_or_else(|| format!("{label} must be a non-negative integer"))
}

fn positive_i64(value: &str, label: &str) -> Result<i64, String> {
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|parsed| *parsed > 0)
        .ok_or_else(|| format!("{label} must be a positive integer"))
}

fn positive_u32(value: &str, label: &str) -> Result<u32, String> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|parsed| *parsed > 0)
        .ok_or_else(|| format!("{label} must be a positive integer"))
}

fn optional_non_negative_i64_as_u64(value: &str, label: &str) -> Result<Option<u64>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<i64>()
        .ok()
        .filter(|number| *number >= 0)
        .ok_or_else(|| format!("{label} must be an integer between 0 and {}", i64::MAX))?;
    u64::try_from(parsed)
        .map(Some)
        .map_err(|_| format!("{label} must be a non-negative integer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gc_policy_draft() -> GcPolicyDraft<'static> {
        GcPolicyDraft {
            grace: "86400",
            max_bytes: "1048576",
            max_objects: "1000",
            schedule: "3600",
            concurrency: "4",
            retry_initial: "30",
            retry_max: "300",
            retry_attempts: "5",
            tombstone: "604800",
        }
    }

    #[test]
    fn status_badge_classifiers_match_server_state_values() {
        assert!(gc_run_is_positive("succeeded"));
        assert!(!gc_run_is_positive("completed"));
        assert!(!gc_run_is_positive("failed"));

        assert!(deletion_job_is_positive("succeeded"));
        assert!(!deletion_job_is_positive("completed"));
        assert!(!deletion_job_is_positive("failed"));

        assert!(retention_refresh_is_positive("fresh"));
        assert!(!retention_refresh_is_positive("ready"));
        assert!(!retention_refresh_is_positive("stale"));

        assert!(population_target_is_positive("enabled"));
        assert!(!population_target_is_positive("ready"));
        assert!(!population_target_is_positive("disabled"));

        assert_eq!(
            gc_generation_status("first_sweep_required"),
            ("First sweep needs acknowledgement", false)
        );
        assert_eq!(gc_generation_status("enabled"), ("Sweeps enabled", true));
        assert_eq!(gc_generation_status("other"), ("Unknown GC state", false));
    }

    #[test]
    fn parse_gc_policy_matches_server_ranges() {
        let valid = parse_gc_policy(&sample_gc_policy_draft()).unwrap();
        assert_eq!(valid.unreferenced_grace_seconds, 86_400);
        assert_eq!(valid.soft_max_bytes, Some(1_048_576));
        assert_eq!(valid.soft_max_objects, Some(1000));

        // Zero is valid for grace, tombstone, and soft limits; empty schedule is manual.
        let zero_draft = GcPolicyDraft {
            grace: "0",
            max_bytes: "0",
            max_objects: "0",
            schedule: "",
            tombstone: "0",
            retry_initial: "60",
            retry_max: "60",
            ..sample_gc_policy_draft()
        };
        let parsed = parse_gc_policy(&zero_draft).unwrap();
        assert_eq!(parsed.unreferenced_grace_seconds, 0);
        assert_eq!(parsed.soft_max_bytes, Some(0));
        assert_eq!(parsed.soft_max_objects, Some(0));
        assert_eq!(parsed.tombstone_retention_seconds, 0);
        assert!(parsed.schedule.is_empty());

        // retry_max < retry_initial must fail.
        let bad_retry = GcPolicyDraft {
            retry_initial: "120",
            retry_max: "60",
            ..sample_gc_policy_draft()
        };
        assert!(parse_gc_policy(&bad_retry).is_err());

        // Values above i64::MAX must fail instead of silently turning into None.
        let overflow = (i64::MAX as u64 + 1).to_string();
        let overflow_bytes = GcPolicyDraft {
            max_bytes: &overflow,
            ..sample_gc_policy_draft()
        };
        assert!(parse_gc_policy(&overflow_bytes).is_err());
        let overflow_objects = GcPolicyDraft {
            max_objects: &overflow,
            ..sample_gc_policy_draft()
        };
        assert!(parse_gc_policy(&overflow_objects).is_err());

        // Negative values must fail.
        let negative_grace = GcPolicyDraft {
            grace: "-1",
            ..sample_gc_policy_draft()
        };
        assert!(parse_gc_policy(&negative_grace).is_err());
    }

    #[test]
    fn gc_sweep_gate_blocks_first_sweep_and_coverage_failures() {
        let clean_plan = aos_hub_api::CacheGcPlan::default();
        assert_eq!(
            evaluate_gc_sweep_gate(true, &clean_plan),
            GcSweepGate::AcknowledgementRequired
        );
        assert_eq!(
            evaluate_gc_sweep_gate(false, &clean_plan),
            GcSweepGate::Ready
        );

        let failing_plan = aos_hub_api::CacheGcPlan {
            coverage_failures: vec!["missing required object".to_string()],
            ..Default::default()
        };
        assert_eq!(
            evaluate_gc_sweep_gate(false, &failing_plan),
            GcSweepGate::CoverageFailures(1)
        );
        assert_eq!(
            evaluate_gc_sweep_gate(true, &failing_plan),
            GcSweepGate::AcknowledgementRequired
        );
    }

    #[test]
    fn deletion_job_action_gating_enforces_server_preconditions() {
        let mut job = aos_hub_api::CacheGcDeletionJob {
            state: "failed".to_string(),
            attempts: 2,
            ..Default::default()
        };
        assert!(deletion_job_can_retry(&job, Some(5)));
        assert!(deletion_job_can_retry(&job, None));
        assert!(!deletion_job_can_retry(&job, Some(2)));
        assert!(deletion_job_can_abandon(&job));

        job.state = "pending".to_string();
        assert!(!deletion_job_can_retry(&job, Some(5)));
        assert!(deletion_job_can_abandon(&job));

        job.state = "blocked".to_string();
        assert!(!deletion_job_can_retry(&job, Some(5)));
        assert!(deletion_job_can_abandon(&job));

        for terminal in ["succeeded", "abandoned", "running"] {
            job.state = terminal.to_string();
            assert!(!deletion_job_can_retry(&job, Some(5)));
            assert!(!deletion_job_can_abandon(&job));
        }
    }

    #[test]
    fn manual_root_presentation_handles_deleted_permanent_and_leased_states() {
        // Live permanent root with redacted actor.
        let permanent = aos_hub_api::ManualRetentionRoot {
            created_by: String::new(),
            deleted_at: None,
            current_lease: None,
            ..Default::default()
        };
        let p = describe_manual_root(&permanent);
        assert_eq!(p.badge_state, "permanent");
        assert!(p.badge_positive);
        assert!(!p.can_renew);
        assert!(!p.can_revoke);
        assert!(p.can_delete);
        assert_eq!(p.created_by_display, "Restricted");

        // Live root with active lease.
        let active_leased = aos_hub_api::ManualRetentionRoot {
            created_by: "alice".to_string(),
            deleted_at: None,
            current_lease: Some(aos_hub_api::RetentionLease {
                state: "active".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let a = describe_manual_root(&active_leased);
        assert_eq!(a.badge_state, "active");
        assert!(a.badge_positive);
        assert!(a.can_renew);
        assert!(a.can_revoke);
        assert!(a.can_delete);
        assert_eq!(a.created_by_display, "alice");

        // Live root with revoked/expired lease.
        let expired_leased = aos_hub_api::ManualRetentionRoot {
            created_by: "alice".to_string(),
            deleted_at: None,
            current_lease: Some(aos_hub_api::RetentionLease {
                state: "revoked".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let e = describe_manual_root(&expired_leased);
        assert_eq!(e.badge_state, "revoked");
        assert!(!e.badge_positive);
        assert!(!e.can_renew);
        assert!(!e.can_revoke);
        assert!(e.can_delete);

        // Deleted root hides all actions even if a lease record is attached.
        let deleted = aos_hub_api::ManualRetentionRoot {
            deleted_at: Some(1_700_000_000),
            current_lease: Some(aos_hub_api::RetentionLease {
                state: "active".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let d = describe_manual_root(&deleted);
        assert_eq!(d.badge_state, "deleted");
        assert!(!d.badge_positive);
        assert!(d.is_deleted);
        assert!(!d.can_renew);
        assert!(!d.can_revoke);
        assert!(!d.can_delete);
    }

    #[test]
    fn retention_spec_enforces_channel_xor_recent_bounds_and_zero_grace() {
        let base = RetentionDraft {
            current_catalog: true,
            all_channels: false,
            channels: "",
            recent_count: "5",
            recent_prereleases: false,
            release_tags: "",
            semver: "",
            semver_prereleases: false,
            all_releases: false,
            removal_grace: "0",
        };
        let parsed = parse_retention_spec(&base).unwrap();
        assert_eq!(parsed.removal_grace_seconds, 0);
        assert_eq!(
            summarize_retention_spec(Some(&parsed)),
            vec!["Current signed catalog", "Recent 5 releases"]
        );

        // all_channels + names violates XOR.
        let both_channels = RetentionDraft {
            all_channels: true,
            channels: "stable, beta",
            ..base
        };
        assert!(parse_retention_spec(&both_channels).is_err());

        // recent_count outside 1..=100 fails.
        assert!(parse_recent_release_count("0").is_err());
        assert!(parse_recent_release_count("101").is_err());
        assert_eq!(parse_recent_release_count("100"), Ok(Some(100)));
        assert_eq!(parse_recent_release_count(""), Ok(None));

        // Negative grace fails.
        let neg_grace = RetentionDraft {
            removal_grace: "-5",
            ..base
        };
        assert!(parse_retention_spec(&neg_grace).is_err());

        // Empty selector fails.
        let empty = RetentionDraft {
            current_catalog: false,
            recent_count: "",
            ..base
        };
        assert!(parse_retention_spec(&empty).is_err());
    }

    #[test]
    fn population_validation_and_coverage_summary_cover_edge_cases() {
        assert!(validate_population_spec("release", "integrity").is_ok());
        assert!(validate_population_spec("manual", "presence").is_ok());
        assert!(validate_population_spec("continuous", "none").is_ok());
        assert!(validate_population_spec("scheduled", "integrity").is_err());
        assert!(validate_population_spec("release", "strict").is_err());

        let zero = aos_hub_api::CoverageResponse {
            state: "complete".to_string(),
            required_objects: 0,
            present_objects: 0,
            missing_store_hashes: Vec::new(),
            ..Default::default()
        };
        let (summary, badge, positive) = describe_coverage(&zero);
        assert!(summary.contains("no active retention subscription roots"));
        assert_eq!(badge, "no roots");
        assert!(positive);

        let incomplete = aos_hub_api::CoverageResponse {
            state: "incomplete".to_string(),
            required_objects: 10,
            present_objects: 8,
            missing_store_hashes: vec!["aaa".to_string(), "bbb".to_string()],
            ..Default::default()
        };
        let (summary, badge, positive) = describe_coverage(&incomplete);
        assert_eq!(summary, "8 / 10 required objects present");
        assert_eq!(badge, "incomplete");
        assert!(!positive);
    }

    #[test]
    fn operation_failure_and_version_resolution_helpers_work() {
        let failed = aos_hub_api::OperationResponse {
            operation: Some(aos_hub_api::OperationRef {
                operation_id: "op-123".to_string(),
                state: "failed".to_string(),
                ..Default::default()
            }),
        };
        assert!(
            operation_failure_message(&failed, "Retention refresh")
                .unwrap()
                .contains("op-123")
        );

        let succeeded = aos_hub_api::OperationResponse {
            operation: Some(aos_hub_api::OperationRef {
                operation_id: "op-456".to_string(),
                state: "succeeded".to_string(),
                ..Default::default()
            }),
        };
        assert!(operation_failure_message(&succeeded, "Retention refresh").is_none());

        let subs = vec![aos_hub_api::RetentionSubscription {
            registry_id: "acme/core".to_string(),
            resource_version: "7".to_string(),
            ..Default::default()
        }];
        assert_eq!(
            find_existing_retention_version(&subs, "acme/core", None),
            "7"
        );
        assert_eq!(
            find_existing_retention_version(&subs, "registry:01abc", Some("acme/core")),
            "7"
        );
        assert_eq!(
            find_existing_retention_version(&subs, "acme/other", None),
            ""
        );
    }

    #[test]
    fn registry_href_rejects_stable_ids_and_external_url_validation_works() {
        assert_eq!(
            registry_settings_href("acme/core", "change-requests"),
            Some("/acme/core/-/settings/change-requests".to_string())
        );
        assert_eq!(
            registry_settings_href("registry:01JABCDEF", "change-requests"),
            None
        );
        assert_eq!(registry_settings_href("", "caches"), None);

        assert!(validate_external_cache_url("https://cache.example.test/nix").is_ok());
        assert!(validate_external_cache_url("ftp://cache.example.test").is_err());
        assert!(validate_external_cache_url("https://user@cache.example.test").is_err());
        assert!(validate_external_cache_url("https://cache.example.test?q=one").is_err());
        assert!(validate_external_cache_url("https://cache.example.test#part").is_err());
    }

    #[test]
    fn explain_retention_clarifies_filtered_vs_cache_wide_roots() {
        let retained = aos_hub_api::ExplainRetentionResponse {
            retained: true,
            reasons: vec![aos_hub_api::RootReason::default()],
        };
        let msg = explain_retention_summary(&retained, "acme/empty", 0);
        assert!(msg.contains("outside registry filter 'acme/empty'"));

        let collectible = aos_hub_api::ExplainRetentionResponse {
            retained: false,
            reasons: Vec::new(),
        };
        assert!(explain_retention_summary(&collectible, "", 0).contains("Not currently protected"));
    }

    #[test]
    fn object_signature_badge_and_lease_timestamps_behave_as_expected() {
        assert_eq!(object_signature_badge(""), ("unsigned", false));
        assert_eq!(object_signature_badge("   "), ("unsigned", false));
        assert_eq!(object_signature_badge("cache-1:abc=="), ("signed", true));

        assert_eq!(optional_lease_timestamp(""), Ok(None));
        assert_eq!(optional_lease_timestamp("100"), Ok(Some(100)));
        assert!(optional_lease_timestamp("0").is_err());
        assert!(required_lease_timestamp("").is_err());
    }
}
