//! Local Hub profile inventory, switching, device-grant installation, and logout.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use super::store::{
    ProfileFileLock, StoredProfile, acquire_profile_lock, load_store, load_store_async,
    normalize_origin, now_secs, profile_path, required_profile_path, save_store, save_store_async,
};
use super::{ResolvedProfile, replace_active};

/// Public non-secret metadata describing one stored Hub authentication profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileSummary {
    /// Canonical normalized Hub origin URL.
    pub origin: String,
    /// Whether this profile is currently selected as the default active profile.
    pub active: bool,
    /// Unix timestamp in seconds when the cached access JWT expires.
    pub access_expires_at: i64,
    /// Unix timestamp in seconds when the refresh credential expires.
    pub refresh_expires_at: i64,
}

/// Summary of all stored local Hub profiles and the active selection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileInventory {
    /// Currently active Hub origin, if any.
    pub active_origin: Option<String>,
    /// Stored profiles sorted by normalized origin.
    pub profiles: Vec<ProfileSummary>,
}

/// Result returned when removing a stored local Hub profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RemovedProfile {
    /// Normalized Hub origin that was removed.
    pub origin: String,
    /// Replacement active Hub origin, if another stored profile remains.
    pub active_origin: Option<String>,
}

/// Lists all locally stored Hub profiles without exposing bearer secrets.
///
/// # Errors
///
/// Returns an error when the profile store cannot be read or decoded.
pub fn list_profiles() -> Result<ProfileInventory> {
    let Some(path) = profile_path()? else {
        return Ok(ProfileInventory {
            active_origin: None,
            profiles: Vec::new(),
        });
    };
    list_profiles_at(&path)
}

pub(super) fn list_profiles_at(path: &Path) -> Result<ProfileInventory> {
    let store = load_store(path)?;
    let active_origin = store.active_origin.clone();
    let profiles = store
        .profiles
        .iter()
        .map(|(origin, profile)| summarize_profile(origin, profile, active_origin.as_deref()))
        .collect();
    Ok(ProfileInventory {
        active_origin,
        profiles,
    })
}

/// Returns non-secret metadata for one stored profile, or the active profile when omitted.
///
/// # Errors
///
/// Returns an error when the origin is invalid, no matching profile exists, or
/// the profile store cannot be read.
pub fn show_profile(origin: Option<&str>) -> Result<ProfileSummary> {
    let path = required_profile_path()?;
    show_profile_at(&path, origin)
}

pub(super) fn show_profile_at(path: &Path, origin: Option<&str>) -> Result<ProfileSummary> {
    let store = load_store(path)?;
    let selected = match origin {
        Some(origin) => normalize_origin(origin)?,
        None => store
            .active_origin
            .clone()
            .context("no active Hub profile")?,
    };
    let profile = store
        .profiles
        .get(&selected)
        .with_context(|| format!("no stored Hub profile for {selected}"))?;
    Ok(summarize_profile(
        &selected,
        profile,
        store.active_origin.as_deref(),
    ))
}

/// Selects one already-stored Hub profile as the default active profile.
///
/// # Errors
///
/// Returns an error when the origin is invalid, no stored profile matches it,
/// or the updated store cannot be locked and written.
pub fn use_profile(origin: &str) -> Result<ProfileSummary> {
    let path = required_profile_path()?;
    use_profile_at(&path, origin)
}

pub(super) fn use_profile_at(path: &Path, origin: &str) -> Result<ProfileSummary> {
    let origin = normalize_origin(origin)?;
    let _lock = ProfileFileLock::lock_for(path)?;
    let mut store = load_store(path)?;
    let profile = store
        .profiles
        .get(&origin)
        .cloned()
        .with_context(|| format!("no stored Hub profile for {origin}"))?;
    store.active_origin = Some(origin.clone());
    save_store(path, &store)?;
    replace_active(Some(ResolvedProfile {
        origin: origin.clone(),
        access_token: profile.access_token.clone(),
    }))?;
    Ok(summarize_profile(&origin, &profile, Some(origin.as_str())))
}

/// Removes one stored Hub profile locally without contacting the Hub.
///
/// If the removed profile was active, the next stored profile (if any) becomes
/// active. Use [`logout`] to revoke the refresh credential on the Hub before
/// removing it locally.
///
/// # Errors
///
/// Returns an error when the origin is invalid, no stored profile matches it,
/// or the updated store cannot be locked and written.
pub fn remove_profile(origin: &str) -> Result<RemovedProfile> {
    let path = required_profile_path()?;
    remove_profile_at(&path, origin)
}

pub(super) fn remove_profile_at(path: &Path, origin: &str) -> Result<RemovedProfile> {
    let origin = normalize_origin(origin)?;
    let _lock = ProfileFileLock::lock_for(path)?;
    let mut store = load_store(path)?;
    if store.profiles.remove(&origin).is_none() {
        anyhow::bail!("no stored Hub profile for {origin}");
    }
    if store.active_origin.as_deref() == Some(origin.as_str()) {
        store.active_origin = store.profiles.keys().next().cloned();
    }
    save_store(path, &store)?;
    replace_active(store.active_origin.as_ref().and_then(|active| {
        store.profiles.get(active).map(|profile| ResolvedProfile {
            origin: active.clone(),
            access_token: profile.access_token.clone(),
        })
    }))?;
    Ok(RemovedProfile {
        origin,
        active_origin: store.active_origin,
    })
}

fn summarize_profile(
    origin: &str,
    profile: &StoredProfile,
    active_origin: Option<&str>,
) -> ProfileSummary {
    ProfileSummary {
        origin: origin.to_string(),
        active: active_origin == Some(origin),
        access_expires_at: profile.access_expires_at,
        refresh_expires_at: profile.refresh_expires_at,
    }
}

/// Persists an interactive device grant and makes its origin active.
///
/// # Errors
///
/// Returns an error when the origin is invalid, the grant lacks a refresh
/// credential, or the user-only profile file cannot be written atomically.
pub fn install_device_grant(origin: &str, grant: aos_hub_client::TokenGrant) -> Result<i64> {
    let origin = normalize_origin(origin)?;
    let path = required_profile_path()?;
    let _lock = ProfileFileLock::lock_for(&path)?;
    let mut store = load_store(&path)?;
    let now = now_secs();
    let mut profile = StoredProfile {
        access_token: String::new(),
        access_expires_at: 0,
        refresh_token: String::new(),
        refresh_expires_at: 0,
    };
    update_profile_from_grant(&mut profile, grant, now)?;
    let expires_at = profile.access_expires_at;
    store.profiles.insert(origin.clone(), profile.clone());
    store.active_origin = Some(origin.clone());
    save_store(&path, &store)?;
    replace_active(Some(ResolvedProfile {
        origin,
        access_token: profile.access_token,
    }))?;
    Ok(expires_at)
}

/// Revokes and removes one stored profile, or the active profile when omitted.
///
/// # Errors
///
/// Returns an error when no selected profile exists, revocation fails, or the
/// updated profile store cannot be persisted.
pub async fn logout(origin: Option<&str>) -> Result<String> {
    let (selected, _) = logout_with_options(origin, false).await?;
    Ok(selected)
}

/// Removes one stored profile, optionally skipping remote OAuth revocation.
///
/// When `local_only` is `true`, the local profile entry is removed even if the
/// remote Hub is unreachable or retired, returning `(origin, false)`. Otherwise
/// the refresh credential is revoked remotely first and `(origin, true)` is
/// returned on success.
///
/// # Errors
///
/// Returns an error when no selected profile exists, remote revocation fails
/// while `local_only` is `false`, or the updated store cannot be persisted.
pub async fn logout_with_options(origin: Option<&str>, local_only: bool) -> Result<(String, bool)> {
    let path = required_profile_path()?;
    logout_with_options_at(&path, origin, local_only).await
}

pub(super) async fn logout_with_options_at(
    path: &Path,
    origin: Option<&str>,
    local_only: bool,
) -> Result<(String, bool)> {
    let _lock = acquire_profile_lock(path).await?;
    let mut store = load_store_async(path).await?;
    let selected = match origin {
        Some(origin) => normalize_origin(origin)?,
        None => store
            .active_origin
            .clone()
            .context("no active Hub profile")?,
    };
    let profile = store
        .profiles
        .get(&selected)
        .cloned()
        .with_context(|| format!("no stored Hub profile for {selected}"))?;
    let revoked = if local_only {
        false
    } else {
        aos_hub_client::revoke_refresh_token(&selected, &profile.refresh_token)
            .await
            .with_context(|| format!("revoking Hub profile {selected}"))?;
        true
    };

    store.profiles.remove(&selected);
    if store.active_origin.as_deref() == Some(selected.as_str()) {
        store.active_origin = store.profiles.keys().next().cloned();
    }
    save_store_async(path, &store).await?;
    replace_active(store.active_origin.as_ref().and_then(|origin| {
        store.profiles.get(origin).map(|profile| ResolvedProfile {
            origin: origin.clone(),
            access_token: profile.access_token.clone(),
        })
    }))?;
    Ok((selected, revoked))
}

pub(super) fn update_profile_from_grant(
    profile: &mut StoredProfile,
    grant: aos_hub_client::TokenGrant,
    now: i64,
) -> Result<()> {
    let refresh_token = grant
        .refresh_token
        .context("Hub token grant did not include a refresh credential")?;
    let refresh_ttl = grant
        .refresh_token_expires_in
        .context("Hub token grant did not include refresh expiry")?;
    anyhow::ensure!(grant.expires_in > 0, "Hub returned an expired access grant");
    anyhow::ensure!(refresh_ttl > 0, "Hub returned an expired refresh grant");
    profile.access_token = grant.access_token;
    profile.access_expires_at = now.saturating_add(grant.expires_in);
    profile.refresh_token = refresh_token;
    profile.refresh_expires_at = now.saturating_add(refresh_ttl);
    Ok(())
}
