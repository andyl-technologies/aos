//! Persistent Hub profiles and rotating OAuth credentials.
//!
//! The profile file contains bearer material and is therefore created with
//! user-only permissions. Commands resolve explicit flags and environment
//! values first; otherwise they use the active normalized Hub origin prepared
//! here at process startup.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// Resolving a profile consumes a rotating refresh credential. All adapters share
// this lock so parallel transfers cannot refresh the same credential twice.
static PROFILE_RESOLUTION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

const PROFILE_SCHEMA: &str = "aos.hub.profiles/v1";
const REFRESH_SKEW_SECS: i64 = 60;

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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredProfile {
    access_token: String,
    access_expires_at: i64,
    refresh_token: String,
    refresh_expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfileStore {
    schema_version: String,
    active_origin: Option<String>,
    profiles: BTreeMap<String, StoredProfile>,
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            schema_version: PROFILE_SCHEMA.into(),
            active_origin: None,
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct ResolvedProfile {
    origin: String,
    access_token: String,
}

static ACTIVE_PROFILE: OnceLock<Mutex<Option<ResolvedProfile>>> = OnceLock::new();

fn active_slot() -> &'static Mutex<Option<ResolvedProfile>> {
    ACTIVE_PROFILE.get_or_init(|| Mutex::new(None))
}

/// Exclusive cross-process advisory file lock guarding `hub-profiles.json`.
///
/// Releasing the file descriptor automatically drops the `flock` lock even if
/// the process exits abnormally.
struct ProfileFileLock {
    _file: fs::File,
}

impl ProfileFileLock {
    fn lock_for(profile_path: &Path) -> Result<Self> {
        let parent = profile_path
            .parent()
            .context("Hub profile path has no parent")?;
        create_private_dir(parent)?;
        let lock_path = parent.join("hub-profiles.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&lock_path)
            .with_context(|| format!("opening {}", lock_path.display()))?;
        #[cfg(unix)]
        {
            set_private_file_permissions(&lock_path)?;
            rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
                .with_context(|| format!("locking {}", lock_path.display()))?;
        }
        Ok(Self { _file: file })
    }
}

async fn acquire_profile_lock(profile_path: &Path) -> Result<ProfileFileLock> {
    let path = profile_path.to_path_buf();
    tokio::task::spawn_blocking(move || ProfileFileLock::lock_for(&path))
        .await
        .context("joining Hub profile lock task")?
}

/// Refreshes one stored profile under a cross-process advisory lock if its
/// cached access token is still near expiry after re-reading from disk.
async fn refresh_profile_if_needed(path: &Path, origin: &str) -> Result<StoredProfile> {
    let _lock = acquire_profile_lock(path).await?;
    let mut store = load_store(path)?;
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
        save_store(path, &store)?;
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
    let store = load_store(&path)?;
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
        let origin = profile_path()?
            .map(|path| load_store(&path))
            .transpose()?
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
    let store = load_store(path)?;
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

fn list_profiles_at(path: &Path) -> Result<ProfileInventory> {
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

fn show_profile_at(path: &Path, origin: Option<&str>) -> Result<ProfileSummary> {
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

fn use_profile_at(path: &Path, origin: &str) -> Result<ProfileSummary> {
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

fn remove_profile_at(path: &Path, origin: &str) -> Result<RemovedProfile> {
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

async fn logout_with_options_at(
    path: &Path,
    origin: Option<&str>,
    local_only: bool,
) -> Result<(String, bool)> {
    let _lock = acquire_profile_lock(path).await?;
    let mut store = load_store(path)?;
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
    save_store(path, &store)?;
    replace_active(store.active_origin.as_ref().and_then(|origin| {
        store.profiles.get(origin).map(|profile| ResolvedProfile {
            origin: origin.clone(),
            access_token: profile.access_token.clone(),
        })
    }))?;
    Ok((selected, revoked))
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
    let active = active_slot()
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
    let active = active_slot()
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

fn update_profile_from_grant(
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

fn replace_active(profile: Option<ResolvedProfile>) -> Result<()> {
    *active_slot()
        .lock()
        .map_err(|_| anyhow::anyhow!("Hub profile lock is poisoned"))? = profile;
    Ok(())
}

fn normalize_origin(value: &str) -> Result<String> {
    let mut url = url::Url::parse(value).context("Hub URL is invalid")?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "Hub URL must use HTTP or HTTPS"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "Hub URL cannot contain credentials"
    );
    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "Hub URL cannot contain a query or fragment"
    );
    anyhow::ensure!(
        url.path() == "/" || url.path().is_empty(),
        "Hub URL must be an origin without a path"
    );
    url.set_path("");
    Ok(url.to_string().trim_end_matches('/').to_string())
}

fn profile_path() -> Result<Option<PathBuf>> {
    if let Some(root) = std::env::var_os("AOS_CONFIG_HOME") {
        return Ok(Some(PathBuf::from(root).join("hub-profiles.json")));
    }
    if let Some(root) = std::env::var_os("XDG_CONFIG_HOME") {
        return Ok(Some(PathBuf::from(root).join("aos/hub-profiles.json")));
    }
    Ok(std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join(".config/aos/hub-profiles.json")))
}

fn required_profile_path() -> Result<PathBuf> {
    profile_path()?
        .context("HOME, XDG_CONFIG_HOME, or AOS_CONFIG_HOME is required for Hub profiles")
}

fn load_store(path: &Path) -> Result<ProfileStore> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ProfileStore::default());
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let store: ProfileStore =
        serde_json::from_slice(&bytes).with_context(|| format!("decoding {}", path.display()))?;
    anyhow::ensure!(
        store.schema_version == PROFILE_SCHEMA,
        "unsupported Hub profile schema '{}'; expected {PROFILE_SCHEMA}",
        store.schema_version
    );
    Ok(store)
}

fn save_store(path: &Path, store: &ProfileStore) -> Result<()> {
    let parent = path.parent().context("Hub profile path has no parent")?;
    create_private_dir(parent)?;
    let bytes = serde_json::to_vec_pretty(store)?;
    let temp = parent.join(format!(
        ".hub-profiles.{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .with_context(|| format!("creating {}", temp.display()))?;
    let write_result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        set_private_file_permissions(path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result.with_context(|| format!("writing {}", path.display()))
}

fn create_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)?;
    Ok(())
}

fn set_private_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_canonical_and_reject_non_origin_components() {
        assert_eq!(
            normalize_origin("https://hub.example/").unwrap(),
            "https://hub.example"
        );
        assert!(normalize_origin("ftp://hub.example").is_err());
        assert!(normalize_origin("https://user@hub.example").is_err());
        assert!(normalize_origin("https://hub.example/path").is_err());
    }

    #[test]
    fn profile_schema_is_strict_and_versioned() {
        let encoded = serde_json::to_vec(&ProfileStore::default()).unwrap();
        let decoded: ProfileStore = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.schema_version, PROFILE_SCHEMA);
        assert!(
            serde_json::from_str::<ProfileStore>(
                r#"{"schema_version":"other","active_origin":null,"profiles":{},"extra":true}"#
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn profile_store_is_written_with_user_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("aos/hub-profiles.json");
        save_store(&path, &ProfileStore::default()).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    fn seeded_two_profile_store() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("aos/hub-profiles.json");
        let far_future = now_secs().saturating_add(3600);
        let mut store = ProfileStore {
            schema_version: PROFILE_SCHEMA.into(),
            active_origin: Some("https://hub.staging.example".into()),
            profiles: BTreeMap::new(),
        };
        store.profiles.insert(
            "https://hub.staging.example".into(),
            StoredProfile {
                access_token: "staging-jwt".into(),
                access_expires_at: far_future,
                refresh_token: "aosr_staging".into(),
                refresh_expires_at: far_future + 86_400,
            },
        );
        store.profiles.insert(
            "https://hub.prod.example".into(),
            StoredProfile {
                access_token: "prod-jwt".into(),
                access_expires_at: far_future,
                refresh_token: "aosr_prod".into(),
                refresh_expires_at: far_future + 86_400,
            },
        );
        save_store(&path, &store).unwrap();
        (temp, path)
    }

    #[tokio::test]
    async fn explicit_hub_resolves_matching_non_active_stored_profile() {
        let _guard = PROFILE_RESOLUTION.lock().await;
        let (_temp, path) = seeded_two_profile_store();

        // Staging is active, yet requesting production by explicit --hub must
        // resolve production's stored profile directly.
        prepare_registry_profile_at(&path, "https://hub.prod.example/")
            .await
            .unwrap();
        let (origin, token) = resolve_access(Some("https://hub.prod.example/"), None).unwrap();
        assert_eq!(origin, "https://hub.prod.example");
        assert_eq!(token.as_deref(), Some("prod-jwt"));

        // An unrelated public origin without a stored profile remains anonymous.
        prepare_registry_profile_at(&path, "https://public.oci.example")
            .await
            .unwrap();
        let (origin, token) = resolve_access(Some("https://public.oci.example"), None).unwrap();
        assert_eq!(origin, "https://public.oci.example");
        assert!(token.is_none());
    }

    #[tokio::test]
    async fn profile_management_lists_shows_switches_and_removes_profiles() {
        let _guard = PROFILE_RESOLUTION.lock().await;
        let (_temp, path) = seeded_two_profile_store();

        let listed = list_profiles_at(&path).unwrap();
        assert_eq!(
            listed.active_origin.as_deref(),
            Some("https://hub.staging.example")
        );
        assert_eq!(listed.profiles.len(), 2);
        assert_eq!(listed.profiles[0].origin, "https://hub.prod.example");
        assert!(!listed.profiles[0].active);
        assert_eq!(listed.profiles[1].origin, "https://hub.staging.example");
        assert!(listed.profiles[1].active);

        let shown_active = show_profile_at(&path, None).unwrap();
        assert_eq!(shown_active.origin, "https://hub.staging.example");
        assert!(shown_active.active);

        let shown_prod = show_profile_at(&path, Some("https://hub.prod.example/")).unwrap();
        assert_eq!(shown_prod.origin, "https://hub.prod.example");
        assert!(!shown_prod.active);

        let switched = use_profile_at(&path, "https://hub.prod.example").unwrap();
        assert_eq!(switched.origin, "https://hub.prod.example");
        assert!(switched.active);
        let (origin, token) = resolve_access(None, None).unwrap();
        assert_eq!(origin, "https://hub.prod.example");
        assert_eq!(token.as_deref(), Some("prod-jwt"));

        let removed = remove_profile_at(&path, "https://hub.prod.example").unwrap();
        assert_eq!(removed.origin, "https://hub.prod.example");
        assert_eq!(
            removed.active_origin.as_deref(),
            Some("https://hub.staging.example")
        );
        assert!(show_profile_at(&path, Some("https://hub.prod.example")).is_err());
        assert!(remove_profile_at(&path, "https://hub.prod.example").is_err());
    }

    #[tokio::test]
    async fn local_logout_removes_profile_without_remote_revocation() {
        let _guard = PROFILE_RESOLUTION.lock().await;
        let (_temp, path) = seeded_two_profile_store();

        let (logged_out, revoked) =
            logout_with_options_at(&path, Some("https://hub.staging.example"), true)
                .await
                .unwrap();
        assert_eq!(logged_out, "https://hub.staging.example");
        assert!(!revoked);

        let remaining = list_profiles_at(&path).unwrap();
        assert_eq!(
            remaining.active_origin.as_deref(),
            Some("https://hub.prod.example")
        );
        assert_eq!(remaining.profiles.len(), 1);
        assert_eq!(remaining.profiles[0].origin, "https://hub.prod.example");
        assert!(remaining.profiles[0].active);
    }
}
