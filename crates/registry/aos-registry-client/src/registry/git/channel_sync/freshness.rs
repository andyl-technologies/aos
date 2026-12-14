//! Channel freshness policy, staleness diagnostics, and immutable-pin classification.

use anyhow::{Context, Result, bail};
use aos_core::time::{format_iso8601_utc, parse_iso8601_utc_secs, unix_now_secs};

use crate::registry::git::DEFAULT_CHANNEL_MAX_STALENESS_SECONDS;
use crate::types::{RegistryConfig, RegistryState, TrackingMode};

/// Returns whether a tracking mode deliberately selects one frozen release.
pub fn tracking_mode_is_immutable_pin(tracking_mode: &TrackingMode) -> bool {
    match tracking_mode {
        TrackingMode::Commit(_) | TrackingMode::Tag(_) => true,
        TrackingMode::Version(req) => version_req_is_exact(req),
        TrackingMode::Default | TrackingMode::Branch(_) | TrackingMode::Channel(_) => false,
    }
}

pub(in crate::registry::git) fn version_req_is_exact(req: &semver::VersionReq) -> bool {
    matches!(
        req.comparators.as_slice(),
        [comparator]
            if matches!(comparator.op, semver::Op::Exact)
                && comparator.minor.is_some()
                && comparator.patch.is_some()
    )
}

/// Decide whether a successful channel resolution counts as a fresh
/// observation (and should update `last_update`).
///
/// A first sync or an advanced release is always fresh. An unchanged
/// release is acceptable only while the previous successful observation is
/// within the staleness window: a frozen-but-valid channel pointer must not
/// keep renewing its own freshness forever. A release below the previous
/// floor is rejected outright.
pub(in crate::registry::git) fn channel_success_freshness_at(
    config: &RegistryConfig,
    state: &RegistryState,
    previous_floor: Option<&str>,
    resolved: &semver::Version,
    now_secs: u64,
) -> Result<bool> {
    let Some(previous_floor) = previous_floor else {
        return Ok(true);
    };
    let previous_floor = semver::Version::parse(previous_floor)
        .with_context(|| format!("parsing registry semver floor {previous_floor}"))?;
    if resolved > &previous_floor {
        return Ok(true);
    }
    if resolved < &previous_floor {
        bail!(
            "registry '{}' channel resolved release {resolved} below monotonic floor {previous_floor}",
            config.name,
        );
    }

    let max_staleness = config
        .max_staleness_seconds
        .unwrap_or(DEFAULT_CHANNEL_MAX_STALENESS_SECONDS);
    let Some(last_update) = state.last_update.as_deref() else {
        bail!(
            "registry '{}' channel refresh resolved unchanged release {resolved}, but no previous \
             successful freshness observation exists",
            config.name,
        );
    };
    let last_update_secs = parse_iso8601_utc_secs(last_update).with_context(|| {
        format!(
            "registry '{}' channel refresh resolved unchanged release {resolved}, but \
             last_update '{last_update}' could not be parsed for freshness evaluation",
            config.name,
        )
    })?;
    let age = now_secs.saturating_sub(last_update_secs);
    if age > max_staleness {
        bail!(
            "registry '{}' channel refresh resolved unchanged release {resolved}; last successful \
             freshness observation is stale ({age}s old, max_staleness_seconds={max_staleness}); \
             refusing to accept a frozen-but-valid channel pointer",
            config.name,
        );
    }

    Ok(false)
}

pub(in crate::registry::git) fn channel_refresh_error(
    config: &RegistryConfig,
    state: &RegistryState,
    phase: &str,
    err: anyhow::Error,
) -> anyhow::Error {
    channel_refresh_error_at(config, state, phase, err, unix_now_secs())
}

/// Build the channel refresh failure message, annotating it with the age of
/// the last successful freshness observation relative to `now_secs` so
/// operators can tell a transient failure from a dangerously stale channel.
pub(in crate::registry::git) fn channel_refresh_error_at(
    config: &RegistryConfig,
    state: &RegistryState,
    phase: &str,
    err: anyhow::Error,
    now_secs: u64,
) -> anyhow::Error {
    let max_staleness = config
        .max_staleness_seconds
        .unwrap_or(DEFAULT_CHANNEL_MAX_STALENESS_SECONDS);
    let cause = format!("{err:#}");

    let Some(last_update) = state.last_update.as_deref() else {
        return anyhow::anyhow!(
            "registry '{}' channel refresh failed while {phase}, and no previous successful \
             freshness observation exists: {cause}",
            config.name,
        );
    };

    let last_update_secs = match parse_iso8601_utc_secs(last_update) {
        Ok(secs) => secs,
        Err(parse_err) => {
            return anyhow::anyhow!(
                "registry '{}' channel refresh failed while {phase}, and last_update '{}' \
                 could not be parsed for freshness evaluation: {parse_err:#}; original error: {cause}",
                config.name,
                last_update,
            );
        }
    };
    let age = now_secs.saturating_sub(last_update_secs);

    if age > max_staleness {
        anyhow::anyhow!(
            "registry '{}' channel refresh failed while {phase}; last successful freshness \
             observation is stale ({age}s old, max_staleness_seconds={max_staleness}): {cause}",
            config.name,
        )
    } else {
        anyhow::anyhow!(
            "registry '{}' channel refresh failed while {phase}; last successful freshness \
             observation is {age}s old (max_staleness_seconds={max_staleness}): {cause}",
            config.name,
        )
    }
}

/// Return the current timestamp in ISO 8601 format.
pub(in crate::registry::git) fn chrono_now() -> String {
    format_iso8601_utc(unix_now_secs())
}
