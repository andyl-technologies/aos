//! Native registry configuration scopes and settings.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub(crate) use aos_registry_format::consumer::*;

/// Base directory for per-user and system profiles.
const PROFILES_BASE: &str = "/var/lib/profiles";

/// Environment override for the profile root.
const PROFILES_BASE_ENV: &str = "AOS_PROFILE_ROOT";

/// Base directory for system-wide APM state.
const APM_STATE_DIR: &str = "/var/lib/apm";

/// Default system-wide APM configuration directory.
const DEFAULT_APM_SYSTEM_CONFIG_DIR: &str = "/etc/apm";

/// Environment override for the AOS target root filesystem.
const AOS_TARGET_ROOT_ENV: &str = "AOS_TARGET_ROOT";

/// Legacy environment override for the AOS root filesystem.
const AOS_ROOT_ENV: &str = "AOS_ROOT";

/// Resolve the system-wide APM configuration directory from a raw
/// environment value.
///
/// Returns `value` when it is set to a non-empty *absolute* path, and
/// [`DEFAULT_APM_SYSTEM_CONFIG_DIR`] (`/etc/apm`) otherwise. Relative or
/// empty values are ignored rather than rejected so that a stray
/// `APM_SYSTEM_CONFIG_DIR=` in the environment cannot redirect system
/// configuration to an unexpected location.
///
/// This is the pure core of [`apm_system_config_dir`], split out so it can
/// be unit-tested without mutating process-global environment state.
fn resolve_system_config_dir(value: Option<&str>) -> PathBuf {
    if let Some(value) = value {
        let path = PathBuf::from(value);
        if !value.is_empty() && path.is_absolute() {
            return path;
        }
    }
    PathBuf::from(DEFAULT_APM_SYSTEM_CONFIG_DIR)
}

/// The system-wide APM configuration directory, honoring
/// `$APM_SYSTEM_CONFIG_DIR`.
///
/// Defaults to `/etc/apm`. When the `APM_SYSTEM_CONFIG_DIR` environment
/// variable is set to a non-empty absolute path, every derived system path
/// (`registries.d`, `trusted-keys.d`, …) is rooted there instead. This is
/// the supported way to point `apm`/`apr` at a writable fixture tree when
/// developing on non-AOS hosts.
///
/// The value is resolved once per process and cached; later environment
/// changes have no effect.
fn apm_system_config_dir() -> &'static Path {
    static DIR: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(|| {
        let value = std::env::var("APM_SYSTEM_CONFIG_DIR").ok();
        resolve_system_config_dir(value.as_deref())
    });
    &DIR
}

/// Resolve system-wide APM state from `$AOS_ROOT`.
///
/// With no root override, system state stays at [`APM_STATE_DIR`]
/// (`/var/lib/apm`). When `$AOS_ROOT` is a non-empty absolute path, system
/// state is rooted under `<AOS_ROOT>/var/lib/apm`, matching the existing
/// rootfs override used for Nix store and profile integration tests.
fn resolve_apm_state_dir(root: Option<&str>) -> PathBuf {
    if let Some(root) = root {
        let path = PathBuf::from(root);
        if !root.is_empty() && path.is_absolute() {
            return path.join("var/lib/apm");
        }
    }

    PathBuf::from(APM_STATE_DIR)
}

/// The system-wide APM state directory, honoring `$AOS_TARGET_ROOT` and legacy `$AOS_ROOT`.
fn apm_state_dir() -> &'static Path {
    static DIR: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(|| {
        let value = std::env::var(AOS_TARGET_ROOT_ENV)
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var(AOS_ROOT_ENV).ok());
        resolve_apm_state_dir(value.as_deref())
    });
    &DIR
}

/// Resolve the current user's home directory.
///
/// Uses a non-empty `$HOME` when set. Otherwise falls back to `/tmp` with a
/// warning on stderr — better than silently scattering user-scoped state
/// across process-relative paths. Never panics.
fn resolve_home() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    // Last-resort fallback: construct from /tmp with a warning.  This is
    // better than silently scattering state into /tmp directly.
    eprintln!("warning: $HOME is not set; falling back to /tmp for user-scoped APM paths");
    PathBuf::from("/tmp")
}

/// Resolve an [XDG Base Directory] from a raw environment value.
///
/// Returns `value` if it is set to an *absolute* path (per the XDG
/// specification, relative paths are invalid and must be ignored). Otherwise
/// falls back to `home` joined with `default_rel` (e.g. `.config`).
///
/// This is the pure core of [`xdg_dir`], split out so it can be unit-tested
/// without mutating process-global environment state.
///
/// [XDG Base Directory]: https://specifications.freedesktop.org/basedir-spec/latest/
fn resolve_xdg(value: Option<&str>, home: &Path, default_rel: &str) -> PathBuf {
    if let Some(value) = value {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return path;
        }
    }
    home.join(default_rel)
}

/// Resolve an [XDG Base Directory] for the current user.
///
/// Reads the environment variable named by `env` and applies [`resolve_xdg`],
/// falling back to the user's home directory joined with `default_rel`.
///
/// [XDG Base Directory]: https://specifications.freedesktop.org/basedir-spec/latest/
fn xdg_dir(env: &str, default_rel: &str) -> PathBuf {
    let value = std::env::var(env).ok();
    resolve_xdg(value.as_deref(), &resolve_home(), default_rel)
}

/// `$XDG_CONFIG_HOME`, defaulting to `~/.config`.
fn xdg_config_home() -> PathBuf {
    xdg_dir("XDG_CONFIG_HOME", ".config")
}

/// `$XDG_DATA_HOME`, defaulting to `~/.local/share`.
fn xdg_data_home() -> PathBuf {
    xdg_dir("XDG_DATA_HOME", ".local/share")
}

/// `$XDG_CACHE_HOME`, defaulting to `~/.cache`.
fn xdg_cache_home() -> PathBuf {
    xdg_dir("XDG_CACHE_HOME", ".cache")
}

/// Resolve the profile root from an optional environment value.
///
/// Relative and empty overrides are ignored so profile state never lands under
/// a surprising process-relative path.
fn resolve_profiles_base(value: Option<&str>) -> PathBuf {
    if let Some(value) = value {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return path;
        }
    }

    PathBuf::from(PROFILES_BASE)
}

/// Base directory for per-user and system profiles.
fn profiles_base() -> PathBuf {
    let value = std::env::var(PROFILES_BASE_ENV).ok();
    resolve_profiles_base(value.as_deref())
}

/// User/system settings from `apm.conf`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApmSettings {
    /// Assume yes to all prompts (like `apt -y`).
    #[serde(default)]
    pub assume_yes: bool,
    /// Maximum number of parallel NAR downloads.
    #[serde(default = "default_parallel")]
    pub parallel_downloads: u32,
    /// Automatically run autoremove after remove.
    #[serde(default)]
    pub auto_autoremove: bool,
    /// Automatically run gc after autoremove.
    #[serde(default)]
    pub auto_gc: bool,
}

/// Serde default for [`ApmSettings::parallel_downloads`].
fn default_parallel() -> u32 {
    4
}

impl Default for ApmSettings {
    fn default() -> Self {
        Self {
            assume_yes: false,
            parallel_downloads: default_parallel(),
            auto_autoremove: false,
            auto_gc: false,
        }
    }
}

// Profile scope

/// Target profile for APM operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileScope {
    /// Per-user profile at `/var/lib/profiles/per-user/$USER/`.
    User,
    /// System-wide scope (requires root).
    ///
    /// Native image bootstrap and package configuration share the authoritative
    /// deployment journal at `/var/lib/profiles/system/`.
    System,
}

impl ProfileScope {
    /// Lowercase human name for this scope (`"system"` or `"user"`).
    ///
    /// Used in diagnostics that name the scope a command searched, such as the
    /// unsynced-registry warning emitted by query commands.
    pub fn name(&self) -> &'static str {
        match self {
            ProfileScope::User => "user",
            ProfileScope::System => "system",
        }
    }

    /// The opposite scope.
    ///
    /// System scope returns [`ProfileScope::User`] and vice versa. Used to
    /// point an operator at the scope they probably meant when a query finds a
    /// registry unsynced in the current one.
    pub fn other(&self) -> ProfileScope {
        match self {
            ProfileScope::User => ProfileScope::System,
            ProfileScope::System => ProfileScope::User,
        }
    }

    /// Base path for profiles of this scope.
    ///
    /// User scope resolves to `<profiles>/per-user/$USER` (with `"unknown"`
    /// when `$USER` is unset); system scope to `<profiles>/system`. The
    /// profile root honors the `AOS_PROFILE_ROOT` environment override.
    pub fn profile_path(&self) -> PathBuf {
        match self {
            ProfileScope::User => {
                let user = std::env::var("USER").unwrap_or_else(|_| String::from("unknown"));
                profiles_base().join("per-user").join(user)
            }
            ProfileScope::System => profiles_base().join("system"),
        }
    }

    /// Path for cached registry metadata.
    pub fn cache_path(&self) -> PathBuf {
        match self {
            ProfileScope::User => xdg_data_home().join("apm/remote"),
            ProfileScope::System => apm_state_dir().join("remote"),
        }
    }

    /// Path for NAR download cache.
    pub fn nar_cache_path(&self) -> PathBuf {
        match self {
            ProfileScope::User => xdg_cache_home().join("apm"),
            ProfileScope::System => apm_state_dir().join("cache"),
        }
    }

    /// Path for producer-side static-cache staging for one registry.
    ///
    /// Rooted under [`nar_cache_path`](Self::nar_cache_path) — the scope's
    /// regenerable-bytes location (`~/.cache/apm` for user,
    /// `/var/lib/apm/cache` for system) — with a `registry-static/` infix that
    /// keeps producer staging separate from the consumer NAR download cache.
    /// The per-registry leaf preserves the one-`StoreDir`-per-cache invariant.
    pub fn registry_cache_path(&self, registry: &str) -> PathBuf {
        self.nar_cache_path().join("registry-static").join(registry)
    }

    /// Path for registry config files.
    ///
    /// This is the read-only `/etc/apm` image seed (system) or `~/.config/apm`
    /// (user) — the lowest configuration layer. Use [`config_layers`] for the
    /// full ordered read set and [`writable_config_dir`] for the mutation
    /// target.
    ///
    /// [`config_layers`]: ProfileScope::config_layers
    /// [`writable_config_dir`]: ProfileScope::writable_config_dir
    pub fn config_dir(&self) -> PathBuf {
        match self {
            ProfileScope::User => xdg_config_home().join("apm"),
            ProfileScope::System => apm_system_config_dir().to_path_buf(),
        }
    }

    /// Ordered configuration layers, from lowest to highest precedence.
    ///
    /// `apm` loads `apm.conf` and `registries.d/*.toml` from each layer and
    /// merges them field by field, with higher layers overriding lower ones
    /// (see [`crate::config`]). The lowest layer is the read-only `/etc/apm`
    /// seed baked into the system image; the highest is the writable layer
    /// returned by [`ProfileScope::writable_config_dir`].
    ///
    /// - System scope: `[/etc/apm, /var/lib/apm/config]`.
    /// - User scope: `[/etc/apm, /var/lib/apm/config, ~/.config/apm]` — a user
    ///   invocation also sees system runtime deltas before applying its own.
    pub fn config_layers(&self) -> Vec<PathBuf> {
        let mut layers = vec![
            apm_system_config_dir().to_path_buf(),
            apm_state_dir().join("config"),
        ];
        if matches!(self, ProfileScope::User) {
            layers.push(xdg_config_home().join("apm"));
        }
        layers
    }

    /// Writable configuration layer where `apm` persists runtime config and
    /// state deltas.
    ///
    /// This is the highest-precedence entry of [`ProfileScope::config_layers`]:
    /// `/var/lib/apm/config` for system scope and `~/.config/apm` for user
    /// scope. The `/etc/apm` seed is never written — it is a read-only image
    /// layer whose tmpfs `/etc` upper is discarded on reboot.
    pub fn writable_config_dir(&self) -> PathBuf {
        match self {
            ProfileScope::User => xdg_config_home().join("apm"),
            ProfileScope::System => apm_state_dir().join("config"),
        }
    }

    /// Path for local registry git clones (both read-only and read-write).
    pub fn registries_path(&self) -> PathBuf {
        match self {
            ProfileScope::User => xdg_data_home().join("apm/registries"),
            ProfileScope::System => apm_state_dir().join("registries"),
        }
    }

    /// Directories searched for pinned trusted keys, in precedence order.
    ///
    /// The first directory is the writable store where new pins are persisted
    /// ([`crate::security::KeyStore`] writes its `.first()`); the rest are
    /// read-only anchors searched in order. For system scope the writable
    /// store is the persistent `/var/lib/apm/trusted-keys.d`, placed ahead of
    /// the read-only `/etc/apm/trusted-keys.d` image seed, so runtime pins
    /// survive a reboot while the seed still contributes trust anchors. The
    /// `/etc` seed is shared with user scope so user installs can trust
    /// system-provisioned keys.
    pub fn trusted_keys_dirs(&self) -> Vec<PathBuf> {
        match self {
            ProfileScope::User => vec![
                xdg_config_home().join("apm/trusted-keys.d"),
                apm_system_config_dir().join("trusted-keys.d"),
            ],
            ProfileScope::System => vec![
                apm_state_dir().join("trusted-keys.d"),
                apm_system_config_dir().join("trusted-keys.d"),
            ],
        }
    }
}

/// Top-level structure of `apm.conf`.
#[derive(Debug, Deserialize)]
pub struct ApmConfFile {
    /// The `[settings]` table; every field is optional.
    #[serde(default)]
    pub settings: ApmSettings,
}

#[cfg(test)]
mod tests;
