//! On-disk Hub profile store persistence, advisory locking, and origin normalization.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub(super) const PROFILE_SCHEMA: &str = "aos.hub.profiles/v1";
const MAX_PROFILE_STORE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredProfile {
    pub(super) access_token: String,
    pub(super) access_expires_at: i64,
    pub(super) refresh_token: String,
    pub(super) refresh_expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProfileStore {
    pub(super) schema_version: String,
    pub(super) active_origin: Option<String>,
    pub(super) profiles: BTreeMap<String, StoredProfile>,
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

/// Exclusive cross-process advisory file lock guarding `hub-profiles.json`.
///
/// Explicitly unlocks and releases the `flock` lock when dropped.
pub(super) struct ProfileFileLock {
    _lock: aos_fs::FileLock,
}

impl ProfileFileLock {
    pub(super) fn lock_for(profile_path: &Path) -> Result<Self> {
        let parent = profile_path
            .parent()
            .context("Hub profile path has no parent")?;
        create_private_dir(parent)?;
        let lock_path = parent.join("hub-profiles.lock");
        let lock = aos_fs::FileLock::open_private(&lock_path, aos_fs::LockMode::Exclusive)
            .with_context(|| format!("locking {}", lock_path.display()))?;
        Ok(Self { _lock: lock })
    }
}

pub(super) async fn acquire_profile_lock(profile_path: &Path) -> Result<ProfileFileLock> {
    let path = profile_path.to_path_buf();
    tokio::task::spawn_blocking(move || ProfileFileLock::lock_for(&path))
        .await
        .context("joining Hub profile lock task")?
}

pub(super) fn normalize_origin(value: &str) -> Result<String> {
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

pub(super) fn profile_path() -> Result<Option<PathBuf>> {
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

pub(super) fn required_profile_path() -> Result<PathBuf> {
    profile_path()?
        .context("HOME, XDG_CONFIG_HOME, or AOS_CONFIG_HOME is required for Hub profiles")
}

pub(super) fn load_store(path: &Path) -> Result<ProfileStore> {
    let Some(bytes) = aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_PROFILE_STORE_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(ProfileStore::default());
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

pub(super) async fn load_store_async(path: &Path) -> Result<ProfileStore> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || load_store(&path))
        .await
        .context("joining Hub profile store read task")?
}

pub(super) fn save_store(path: &Path, store: &ProfileStore) -> Result<()> {
    let parent = path.parent().context("Hub profile path has no parent")?;
    create_private_dir(parent)?;
    let mut bytes = serde_json::to_vec_pretty(store)?;
    bytes.push(b'\n');
    aos_fs::write_atomic(path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o600))
        .with_context(|| format!("writing {}", path.display()))
}

pub(super) async fn save_store_async(path: &Path, store: &ProfileStore) -> Result<()> {
    let path = path.to_path_buf();
    let store = store.clone();
    tokio::task::spawn_blocking(move || save_store(&path, &store))
        .await
        .context("joining Hub profile store write task")?
}

pub(super) fn create_private_dir(path: &Path) -> Result<()> {
    let policy = aos_fs::CustodyPolicy::user_private()
        .create_missing(true)
        .enforce_leaf_mode(true);
    let _dir = aos_fs::open_private_dir(path, policy)
        .with_context(|| format!("securing private directory {}", path.display()))?;
    Ok(())
}

pub(super) fn now_secs() -> i64 {
    i64::try_from(aos_core::time::unix_now_secs()).unwrap_or(i64::MAX)
}
