//! The versioned settings bundle behind the instance editors.
//!
//! All instance settings share one resource version. Each editor sends only
//! the keys it owns, so saving one never resets another:
//!
//! ```text
//! signup_policy  signup_domains                    who may start an organization
//! password_login  session_lifetime_secs            how people sign in
//! default_crawl_policy  max_upload_bytes  caches_public
//! site_title  tagline  announcement  tos_url  privacy_url  support_url
//! ```

use aos_hub_api as pb;

use crate::service::{MAX_UPLOAD_BYTES, RpcError};
use crate::web::console::manage::action::{Confirmed, confirm};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::pages::access::outdated;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui;

/// Settings together with the version a change must be planned against.
pub(super) struct Current {
    /// Effective values, with defaults filled in by the service.
    pub(super) values: pb::InstanceSettings,
    /// Digest of the values, which changes whenever any of them does.
    pub(super) version: String,
}

/// Loads the effective settings.
///
/// # Errors
///
/// Returns permission or service failures.
pub(super) async fn load(cx: &Cx) -> Result<Current, PageError> {
    let response = cx
        .svc
        .get_instance_settings(cx.auth(), pb::GetInstanceSettingsRequest {})
        .await?;
    Ok(Current {
        values: response.settings.unwrap_or_default(),
        version: response.resource_version,
    })
}

/// Plans new values for exactly the named keys. A blank value restores the
/// Hub's default.
///
/// # Errors
///
/// Returns validation, permission, stale-version, or service failures.
pub(super) async fn plan(
    cx: &Cx,
    current: &Current,
    key: &str,
    values: &[(&str, String)],
) -> Result<pb::TopologyPlanResponse, RpcError> {
    cx.svc
        .plan_set_instance_settings(
            cx.auth(),
            pb::PlanSetInstanceSettingsRequest {
                values: values
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), value.clone()))
                    .collect(),
                clear: Vec::new(),
                expected_resource_version: current.version.clone(),
                idempotency_key: key.to_string(),
            },
        )
        .await
}

/// Applies a reviewed settings plan.
///
/// # Errors
///
/// Returns an expired, stale, or service failure.
pub(super) async fn apply(cx: &Cx, confirmed: &Confirmed) -> Result<(), RpcError> {
    cx.svc
        .apply_set_instance_settings(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await
        .map_err(outdated)?;
    Ok(())
}

/// Encodes a switch the way the service stores it.
pub(super) fn switch(on: bool) -> String {
    if on { "on" } else { "off" }.to_string()
}

/// Largest single upload the service honours, whatever the setting says.
pub(super) fn largest_upload() -> i64 {
    i64::try_from(MAX_UPLOAD_BYTES).unwrap_or(i64::MAX)
}

/// Describes an upload limit, where zero means the built-in limit.
pub(super) fn upload_label(bytes: i64) -> String {
    if bytes <= 0 {
        format!("{} (Hub default)", size(largest_upload()))
    } else {
        size(bytes)
    }
}

/// Describes a session lifetime, where zero means the built-in lifetime.
pub(super) fn session_label(seconds: i64) -> String {
    let default = aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS;
    if seconds <= 0 {
        format!("{} (Hub default)", ui::duration(default))
    } else {
        ui::duration(seconds)
    }
}

/// Formats bytes in the largest unit that keeps at most one decimal exact
/// enough to recognize, such as "20 MiB" or "1.5 GiB".
pub(super) fn size(bytes: i64) -> String {
    const UNITS: &[(i64, &str)] = &[
        (1 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ];
    let Some((unit, name)) = UNITS.iter().find(|(unit, _)| bytes >= *unit) else {
        return format!("{bytes} byte{}", if bytes == 1 { "" } else { "s" });
    };
    let tenths = i128::from(bytes) * 10 / i128::from(*unit);
    if tenths % 10 == 0 {
        format!("{} {name}", tenths / 10)
    } else {
        format!("{}.{} {name}", tenths / 10, tenths % 10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_readable_and_never_overflow() {
        assert_eq!(size(1), "1 byte");
        assert_eq!(size(20 * 1024 * 1024), "20 MiB");
        assert_eq!(size(1_610_612_736), "1.5 GiB");
        assert!(size(i64::MAX).ends_with(" TiB"));
    }

    #[test]
    fn zero_names_the_built_in_limit_instead_of_saying_zero() {
        assert_eq!(upload_label(0), "20 MiB (Hub default)");
        assert_eq!(session_label(0), "30 days (Hub default)");
        assert_eq!(session_label(3_600), "1 hour");
    }
}
