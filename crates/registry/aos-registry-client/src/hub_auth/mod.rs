//! Persistent Hub profiles and rotating OAuth credentials.
//!
//! The profile file contains bearer material and is therefore created with
//! user-only permissions. Commands resolve explicit flags and environment
//! values first; otherwise they use the active normalized Hub origin prepared
//! here at process startup.

mod profiles;
mod store;

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};

pub use profiles::{
    ProfileInventory, ProfileSummary, RemovedProfile, install_device_grant, list_profiles, logout,
    logout_with_options, remove_profile, show_profile, use_profile,
};

use profiles::update_profile_from_grant;
use store::{
    StoredProfile, acquire_profile_lock, load_store_async, normalize_origin, now_secs,
    profile_path, save_store_async,
};

#[cfg(test)]
use profiles::{
    list_profiles_at, logout_with_options_at, remove_profile_at, show_profile_at, use_profile_at,
};
#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use store::{PROFILE_SCHEMA, ProfileStore, save_store};

// Resolving a profile consumes a rotating refresh credential. All adapters share
// this lock so parallel transfers cannot refresh the same credential twice.
static PROFILE_RESOLUTION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const REFRESH_SKEW_SECS: i64 = 60;

#[derive(Clone, Debug)]
struct ResolvedProfile {
    origin: String,
    access_token: String,
}

static ACTIVE_PROFILE: Mutex<Option<ResolvedProfile>> = Mutex::new(None);

/// Resolves renewable profile credentials and connects to one selected Hub.
///
/// # Errors
///
/// Returns an error when the origin, stored profile, refresh grant, or client
/// configuration is invalid, or when refreshed credentials cannot be saved.
pub async fn hub_client(
    hub: Option<&str>,
    token: Option<&str>,
) -> Result<aos_hub_client::HubClient> {
    let _guard = PROFILE_RESOLUTION.lock().await;
    prepare_hub_access(hub, token).await?;
    let (origin, token) = resolve_access(hub, token)?;
    match token {
        Some(token) => aos_hub_client::HubClient::connect_with_token(&origin, &token),
        None => aos_hub_client::HubClient::connect_anonymous(&origin),
    }
}

/// Resolves authenticated renewable credentials for a pinned release destination.
///
/// # Errors
///
/// Returns an error when no explicit or matching profile credential is available,
/// or when profile refresh or client configuration fails.
pub async fn authenticated_hub_client(
    origin: &str,
    token: Option<&str>,
) -> Result<aos_hub_client::HubClient> {
    let _guard = PROFILE_RESOLUTION.lock().await;
    prepare_hub_access(Some(origin), token).await?;
    let (origin, token) = resolve_access(Some(origin), token)?;
    let token = token.context("release publication requires authenticated Hub credentials")?;
    aos_hub_client::HubClient::connect_with_token(&origin, &token)
}

/// Refreshes one stored profile under a cross-process advisory lock if its
/// cached access token is still near expiry after re-reading from disk.
async fn refresh_profile_if_needed(path: &Path, origin: &str) -> Result<StoredProfile> {
    let _lock = acquire_profile_lock(path).await?;
    let mut store = load_store_async(path).await?;
    let mut profile = store
        .profiles
        .get(origin)
        .cloned()
        .with_context(|| format!("stored Hub profile '{origin}' is missing"))?;
    let now = now_secs();
    if profile.access_expires_at <= now.saturating_add(REFRESH_SKEW_SECS) {
        let grant = aos_hub_client::refresh_token(origin, &profile.refresh_token)
            .await
            .with_context(|| format!("refreshing Hub profile {origin}"))?;
        update_profile_from_grant(&mut profile, grant, now)?;
        store.profiles.insert(origin.to_owned(), profile.clone());
        save_store_async(path, &store).await?;
    }
    Ok(profile)
}

/// Loads the active profile and refreshes it when its access JWT is near expiry.
///
/// # Errors
///
/// Returns an error when the profile file is malformed, its origin is invalid,
/// credential refresh fails, or the rotated profile cannot be persisted.
pub async fn prepare_active_profile() -> Result<()> {
    let Some(path) = profile_path()? else {
        replace_active(None)?;
        return Ok(());
    };
    let store = load_store_async(&path).await?;
    let Some(origin) = store.active_origin.clone() else {
        replace_active(None)?;
        return Ok(());
    };
    let Some(mut profile) = store.profiles.get(&origin).cloned() else {
        anyhow::bail!("active Hub profile '{origin}' is missing");
    };
    let now = now_secs();
    if profile.access_expires_at <= now.saturating_add(REFRESH_SKEW_SECS) {
        profile = refresh_profile_if_needed(&path, &origin).await?;
    }
    replace_active(Some(ResolvedProfile {
        origin,
        access_token: profile.access_token,
    }))
}

/// Prepares the selected Hub profile without refreshing superseded credentials.
///
/// An explicit token bypasses stored credentials. When the origin is omitted,
/// only the active profile's origin is retained alongside that explicit token.
///
/// # Errors
/// Returns an error for an unreadable profile, invalid origin, or failed refresh
/// when the command actually needs the stored credential.
pub async fn prepare_hub_access(hub: Option<&str>, token: Option<&str>) -> Result<()> {
    if let Some(token) = token {
        if hub.is_some() {
            return replace_active(None);
        }
        let store = match profile_path()? {
            Some(path) => Some(load_store_async(&path).await?),
            None => None,
        };
        let origin = store
            .and_then(|store| store.active_origin)
            .context("provide --hub or run `aos hub login --hub URL`")?;
        return replace_active(Some(ResolvedProfile {
            origin: normalize_origin(&origin)?,
            access_token: token.to_owned(),
        }));
    }
    match hub {
        Some(origin) => prepare_registry_profile(origin).await,
        None => prepare_active_profile().await,
    }
}

/// Loads and refreshes the stored profile matching a Hub or registry origin.
///
/// Any matching stored profile is resolved directly even when another Hub is
/// currently active. An origin with no stored profile leaves credentials unset,
/// so an unrelated Hub login cannot block anonymous access to a public OCI
/// registry.
///
/// # Errors
///
/// Returns an error when the matching profile is malformed, refresh fails, or
/// rotated credentials cannot be persisted.
pub async fn prepare_registry_profile(origin: &str) -> Result<()> {
    let Some(path) = profile_path()? else {
        return replace_active(None);
    };
    prepare_registry_profile_at(&path, origin).await
}

async fn prepare_registry_profile_at(path: &Path, origin: &str) -> Result<()> {
    let origin = normalize_origin(origin)?;
    let store = load_store_async(path).await?;
    let Some(mut profile) = store.profiles.get(&origin).cloned() else {
        return replace_active(None);
    };
    let now = now_secs();
    if profile.access_expires_at <= now.saturating_add(REFRESH_SKEW_SECS) {
        profile = refresh_profile_if_needed(path, &origin).await?;
    }
    replace_active(Some(ResolvedProfile {
        origin,
        access_token: profile.access_token,
    }))
}

/// Resolves explicit connection flags against the prepared active profile.
///
/// Explicit `hub` and `token` values win independently. A matching active
/// profile supplies a missing token; omitting the Hub selects the active
/// profile completely.
///
/// # Errors
///
/// Returns an error when no Hub was supplied and no active profile exists, the
/// explicit origin is invalid, or the in-process profile lock is poisoned.
pub fn resolve_access(hub: Option<&str>, token: Option<&str>) -> Result<(String, Option<String>)> {
    let active = ACTIVE_PROFILE
        .lock()
        .map_err(|_| anyhow::anyhow!("Hub profile lock is poisoned"))?
        .clone();
    match hub {
        Some(hub) => {
            let origin = normalize_origin(hub)?;
            let resolved_token = token.map(str::to_owned).or_else(|| {
                active
                    .as_ref()
                    .filter(|profile| profile.origin == origin)
                    .map(|profile| profile.access_token.clone())
            });
            Ok((origin, resolved_token))
        }
        None => {
            let profile = active.context("provide --hub or run `aos hub login --hub URL`")?;
            Ok((
                profile.origin,
                token.map(str::to_owned).or(Some(profile.access_token)),
            ))
        }
    }
}

/// Resolves registry flags against the active profile or a reference-derived origin.
///
/// Explicit `hub` and `token` values still win independently. When neither an
/// explicit Hub nor an active profile supplies an origin, `default_origin` is
/// used; this lets public OCI pulls work with a standard registry reference and
/// no stored AOS profile.
///
/// # Errors
///
/// Returns an error when an explicit or default origin is invalid or the
/// in-process profile lock is poisoned.
pub fn resolve_registry_access(
    hub: Option<&str>,
    token: Option<&str>,
    default_origin: &str,
) -> Result<(String, Option<String>)> {
    let active = ACTIVE_PROFILE
        .lock()
        .map_err(|_| anyhow::anyhow!("Hub profile lock is poisoned"))?
        .clone();
    if let Some(hub) = hub {
        let origin = normalize_origin(hub)?;
        let resolved_token = token.map(str::to_owned).or_else(|| {
            active
                .as_ref()
                .filter(|profile| profile.origin == origin)
                .map(|profile| profile.access_token.clone())
        });
        return Ok((origin, resolved_token));
    }
    let default_origin = normalize_origin(default_origin)?;
    if let Some(profile) = active.filter(|profile| profile.origin == default_origin) {
        return Ok((
            profile.origin,
            token.map(str::to_owned).or(Some(profile.access_token)),
        ));
    }
    Ok((default_origin, token.map(str::to_owned)))
}

fn replace_active(profile: Option<ResolvedProfile>) -> Result<()> {
    *ACTIVE_PROFILE
        .lock()
        .map_err(|_| anyhow::anyhow!("Hub profile lock is poisoned"))? = profile;
    Ok(())
}

#[cfg(test)]
#[path = "../hub_auth_tests.rs"]
mod tests;
