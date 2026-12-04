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
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let value = std::env::var("APM_SYSTEM_CONFIG_DIR").ok();
        resolve_system_config_dir(value.as_deref())
    })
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
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let value = std::env::var(AOS_TARGET_ROOT_ENV)
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var(AOS_ROOT_ENV).ok());
        resolve_apm_state_dir(value.as_deref())
    })
}

/// Resolve the current user's home directory.
///
/// Uses a non-empty `$HOME` when set. Otherwise falls back to `/tmp` with a
/// warning on stderr — better than silently scattering user-scoped state
/// across process-relative paths. Never panics.
fn resolve_home() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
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

// ---------------------------------------------------------------------------
// Profile scope
// ---------------------------------------------------------------------------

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
mod tests {
    use super::*;
    use aos_registry_format::consumer::supported_package_features;

    fn base_cfg() -> RegistryConfig {
        RegistryConfig {
            name: "test".into(),
            url: "https://example.com".into(),
            priority: 500,
            enabled: true,
            commit: None,
            branch: None,
            channel: None,
            tag: None,
            version: None,
            pin: None,
            max_staleness_seconds: None,
            caches: Vec::new(),
            cache: Default::default(),
            upload_auth: None,
            signing_keys: Default::default(),
            signing: None,
        }
    }

    fn attestation_package_meta(requires_features: Vec<&str>) -> PackageMeta {
        PackageMeta {
            named_outputs: Default::default(),
            version_requirement: None,
            os_version: None,
            module_dependencies: Vec::new(),
            name: "verity-app".into(),
            version: "1.0.0".into(),
            description: "Package root with verity attestation".into(),
            homepage: None,
            license: "MIT".into(),
            maintainer: "aos-team".into(),
            platform: "x86_64-linux".into(),
            store_path: "/var/lib/store/verityhash12-verity-app-1.0.0".into(),
            nar_hash: "sha256:abc123".into(),
            nar_size: 1024,
            references: Vec::new(),
            source_drv: String::new(),
            source_nar_hash: String::new(),
            closure_size: 1024,
            sysroot: false,
            previous: None,
            images: Vec::new(),
            min_format: Some(PACKAGE_META_FORMAT),
            requires_features: requires_features.into_iter().map(str::to_string).collect(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: AttestationMeta {
                root_digest: Some(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                ),
                root_hash: Some(
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                ),
                root_hash_sig: Some("attestation/verity-app.roothash.p7s".into()),
                provenance: Some("attestation/verity-app.provenance.jsonl".into()),
                measurement: Some(
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        .into(),
                ),
            },
        }
    }

    #[test]
    fn identifier_validators_accept_valid_and_reject_invalid_names() {
        let cases: &[(&str, fn(&str) -> anyhow::Result<()>, &[&str], &[&str])] = &[
            (
                "registry name",
                validate_registry_name,
                &["core", "aos-core", "aos_core", "AOS2026_core-1"],
                &["", "../escape", "aos/core", "aos.core", "aos core", "caf\u{00e9}"],
            ),
            (
                "branch name",
                validate_branch_name,
                &[
                    "stable",
                    "feature/host-workflow",
                    "release/2026.06",
                    "user_name/issue-123",
                ],
                &[
                    "",
                    "-feature",
                    "HEAD",
                    "@",
                    "refs/heads/stable",
                    "../stable",
                    "stable..next",
                    ".hidden",
                    "feature/.hidden",
                    "feature.lock",
                    "feature//next",
                    "feature next",
                    "feature:next",
                    "feature@{next",
                    "feature\"next",
                ],
            ),
            (
                "channel name",
                validate_channel_name,
                &["stable", "canary_2026-06", "AOS2026"],
                &[
                    "",
                    "-canary",
                    "../canary",
                    "canary/prod",
                    "canary..prod",
                    "canary prod",
                    "canary\"prod",
                ],
            ),
            (
                "commit hash",
                validate_commit_hash,
                &[
                    "0123456789abcdef0123456789abcdef01234567",
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                ],
                &[
                    "",
                    "abc123",
                    "main",
                    "HEAD",
                    "feature..bad",
                    "0123456789abcdef0123456789abcdef0123456g",
                    "0123456789abcdef0123456789abcdef012345678",
                ],
            ),
            (
                "package name",
                validate_package_name,
                &[
                    "curl",
                    "python3.12",
                    "libc++",
                    "gcc-wrapper",
                    "openssl_static",
                    "drv-debug=true",
                ],
                &[
                    "",
                    "../escape",
                    ".hidden",
                    "a/b",
                    "a\\b",
                    "a b",
                    "bad:name",
                    "drv?debug=true",
                    "\"bad\"",
                    "caf\u{00e9}",
                ],
            ),
            (
                "platform name",
                validate_platform_name,
                &[
                    "x86_64-linux",
                    "aarch64-linux",
                    "x86_64-darwin",
                    "aarch64-darwin",
                    "i686-linux",
                    "wasm32-wasi",
                ],
                &[
                    "",
                    "../linux",
                    "x86_64 linux",
                    "x86_64.linux",
                    "x86_64-linux]",
                    "caf\u{00e9}-linux",
                ],
            ),
            (
                "git ref name",
                validate_git_ref_name,
                &[
                    "main",
                    "release/2026.06",
                    "feature/apr-apm-workflow",
                    "v1.2.3",
                    "1.2.3+build.5",
                    "maintainer_key-1",
                ],
                &[
                    "",
                    "-delete",
                    "HEAD",
                    "refs/tags/release",
                    "/absolute",
                    "trailing/",
                    "double//slash",
                    "bad..ref",
                    "bad ref",
                    "bad:ref",
                    "bad^ref",
                    "bad~ref",
                    "bad?ref",
                    "bad*ref",
                    "bad[ref",
                    "bad\\ref",
                    "bad\"ref",
                    ".hidden",
                    "main/.hidden",
                    "main.lock",
                    "main/@{1}",
                    "@",
                    "trailing.",
                    "caf\u{00e9}",
                ],
            ),
        ];

        for &(label, validator, valid, invalid) in cases {
            for input in valid {
                validator(input).unwrap_or_else(|e| panic!("{label} should accept {input:?}: {e}"));
            }
            for input in invalid {
                let err = validator(input)
                    .expect_err(&format!("{label} should reject {input:?}"));
                assert!(
                    err.to_string().contains(label),
                    "expected {label:?} in error: {err}"
                );
            }
        }
    }

    #[test]
    fn package_name_bucket_uses_lowercase_first_character() {
        for (name, bucket) in [("curl", "c"), ("Zlib", "z"), ("7zip", "7"), ("", "_")] {
            assert_eq!(package_name_bucket(name), bucket);
        }
    }

    #[test]
    fn path_resolvers_honor_absolute_overrides_and_ignore_invalid_values() {
        let home = Path::new("/home/alice");
        for (override_val, default_rel, expected) in [
            (Some("/custom/config"), ".config", "/custom/config"),
            (None, ".local/share", "/home/alice/.local/share"),
            (Some("relative/cache"), ".cache", "/home/alice/.cache"),
            (Some(""), ".config", "/home/alice/.config"),
        ] {
            assert_eq!(
                resolve_xdg(override_val, home, default_rel),
                PathBuf::from(expected)
            );
        }

        for (input, expected) in [
            (Some("/tmp/apm-fixture"), "/tmp/apm-fixture"),
            (None, "/etc/apm"),
            (Some("relative/apm"), "/etc/apm"),
            (Some(""), "/etc/apm"),
        ] {
            assert_eq!(resolve_system_config_dir(input), PathBuf::from(expected));
        }

        for (input, expected) in [
            (Some("/tmp/aos-fixture"), "/tmp/aos-fixture/var/lib/apm"),
            (None, "/var/lib/apm"),
            (Some("relative/root"), "/var/lib/apm"),
            (Some(""), "/var/lib/apm"),
        ] {
            assert_eq!(resolve_apm_state_dir(input), PathBuf::from(expected));
        }

        for (input, expected) in [
            (Some("/tmp/aos-profiles"), "/tmp/aos-profiles"),
            (Some("relative/profiles"), "/var/lib/profiles"),
            (Some(""), "/var/lib/profiles"),
        ] {
            assert_eq!(resolve_profiles_base(input), PathBuf::from(expected));
        }
    }

    #[test]
    fn profile_scope_layers_paths_and_trusted_keys() {
        for scope in [ProfileScope::System, ProfileScope::User] {
            let layers = scope.config_layers();
            assert_eq!(layers.first(), Some(&ProfileScope::System.config_dir()));
            assert_eq!(layers.last(), Some(&scope.writable_config_dir()));
        }

        let sys_layers = ProfileScope::System.config_layers();
        assert_eq!(sys_layers.len(), 2);
        assert_ne!(sys_layers[0], sys_layers[1]);

        let user_layers = ProfileScope::User.config_layers();
        assert_eq!(user_layers.len(), 3);
        assert_eq!(user_layers[1], ProfileScope::System.writable_config_dir());

        let dirs = ProfileScope::System.trusted_keys_dirs();
        assert_eq!(dirs.len(), 2);
        assert_eq!(
            dirs[0].parent(),
            ProfileScope::System.writable_config_dir().parent()
        );
        assert_eq!(
            dirs[1],
            ProfileScope::System.config_dir().join("trusted-keys.d")
        );

        assert_eq!(
            ProfileScope::System.profile_path(),
            PathBuf::from("/var/lib/profiles/system")
        );
        assert_eq!(
            ProfileScope::System.cache_path(),
            PathBuf::from("/var/lib/apm/remote")
        );
        assert_eq!(
            ProfileScope::System.registry_cache_path("core"),
            PathBuf::from("/var/lib/apm/cache/registry-static/core"),
        );
        assert_eq!(ProfileScope::System.config_dir(), PathBuf::from("/etc/apm"));
        assert_eq!(ProfileScope::User.name(), "user");
        assert_eq!(ProfileScope::System.name(), "system");
        assert_eq!(ProfileScope::User.other(), ProfileScope::System);
        assert_eq!(ProfileScope::System.other(), ProfileScope::User);
    }

    #[test]
    fn transport_detection_classifies_url_schemes() {
        for (url, expected) in [
            ("https://registry.aos.dev/core", Transport::Http),
            ("http://local.dev/core", Transport::Http),
            ("git+https://github.com/andyl/registry.git", Transport::Git),
            ("git://github.com/andyl/registry.git", Transport::Git),
            ("git+ssh://git@github.com/andyl/registry.git", Transport::Git),
        ] {
            let mut cfg = base_cfg();
            cfg.url = url.into();
            assert_eq!(cfg.transport(), expected, "url={url}");
        }
    }

    #[test]
    fn parse_settings_and_registry_toml_documents() {
        let default = ApmSettings::default();
        assert!(!default.assume_yes);
        assert_eq!(default.parallel_downloads, 4);
        assert!(!default.auto_autoremove);
        assert!(!default.auto_gc);

        let full: ApmConfFile = toml::from_str(
            "[settings]\nassume_yes = true\nparallel_downloads = 8\nauto_autoremove = true\nauto_gc = false\n",
        )
        .unwrap();
        assert!(full.settings.assume_yes);
        assert_eq!(full.settings.parallel_downloads, 8);
        assert!(full.settings.auto_autoremove);
        assert!(!full.settings.auto_gc);

        let minimal: ApmConfFile = toml::from_str("[settings]\n").unwrap();
        assert!(!minimal.settings.assume_yes);
        assert_eq!(minimal.settings.parallel_downloads, 4);

        let cache_cfg: RegistryFile = toml::from_str(
            "[registry]\nurl = \"https://registry.example.com/core\"\n[registry.cache]\nmax_age_days = 7\n",
        )
        .unwrap();
        assert_eq!(cache_cfg.registry.cache.max_age_days, Some(7));
        assert_eq!(RegistryCacheConfig::default().max_age_days(), 30);

        let full_reg: RegistryFile = toml::from_str(
            r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
priority = 500
enabled = true
max_staleness_seconds = 604800

[[registry.caches]]
url = "https://client-cache.aos.dev"
priority = 1200

[registry.upload_auth]
token = "config-token"
view = "prod"
http_user = "cache-user"
http_password = "cache-pass"
headers = ["X-Registry: core"]
s3_region = "us-west-2"
s3_profile = "prod"
s3_endpoint = "https://minio.example"
ssh_key = "/etc/apm/cache_ed25519"
ssh_password = "ssh-pass"
ssh_ask_pass = true

[registry.signing]
required = true
public_key = "aos-core:Ed25519:base64keyhere"
root_owner_signers = ["release-2026"]
"#,
        )
        .unwrap();
        assert_eq!(full_reg.registry.name.as_deref(), Some("aos-core"));
        assert_eq!(full_reg.registry.priority, 500);
        assert_eq!(full_reg.registry.max_staleness_seconds, Some(604800));
        assert_eq!(full_reg.registry.caches[0].url, "https://client-cache.aos.dev");
        assert_eq!(full_reg.registry.caches[0].priority, 1200);
        let auth = full_reg.registry.upload_auth.unwrap();
        assert_eq!(auth.token.as_deref(), Some("config-token"));
        assert_eq!(auth.view.as_deref(), Some("prod"));
        assert_eq!(auth.http_user.as_deref(), Some("cache-user"));
        assert_eq!(auth.http_password.as_deref(), Some("cache-pass"));
        assert_eq!(auth.headers, vec!["X-Registry: core"]);
        assert_eq!(auth.s3_region.as_deref(), Some("us-west-2"));
        assert_eq!(auth.s3_profile.as_deref(), Some("prod"));
        assert_eq!(auth.s3_endpoint.as_deref(), Some("https://minio.example"));
        assert_eq!(auth.ssh_key.as_deref(), Some("/etc/apm/cache_ed25519"));
        assert_eq!(auth.ssh_password.as_deref(), Some("ssh-pass"));
        assert!(auth.ssh_ask_pass);
        let signing = full_reg.registry.signing.unwrap();
        assert!(signing.required);
        assert_eq!(signing.public_key.as_deref(), Some("aos-core:Ed25519:base64keyhere"));
        assert_eq!(signing.root_owner_signers, vec!["release-2026"]);

        let root_cfg: RegistryRootConfig = toml::from_str(
            "[registry]\nname = \"aos-core\"\ndescription = \"core registry\"\n[caches]\nendpoint = \"https://cache.aos.dev\"\n[registry.signing]\npublic_key = \"aos-core:Ed25519:base64keyhere\"\n",
        )
        .unwrap();
        assert_eq!(root_cfg.registry.name, "aos-core");
        assert_eq!(root_cfg.cache_entries()[0].url, "https://cache.aos.dev");

        let with_state: RegistryFile = toml::from_str(
            "[registry]\nname = \"aos-core\"\nurl = \"https://registry.aos.dev/core\"\n[registry.state]\nlast_commit = \"abc123\"\nlast_roster_commit = \"def456\"\nfloor = \"1.2.0\"\nbucket = 10\nretained = [\"1.0.0\", \"1.2.0\"]\nlast_update = \"2026-02-13T10:30:00Z\"\n",
        )
        .unwrap();
        let state = with_state.registry.state.unwrap();
        assert_eq!(state.last_commit.as_deref(), Some("abc123"));
        assert_eq!(state.last_roster_commit.as_deref(), Some("def456"));
        assert_eq!(state.floor.as_deref(), Some("1.2.0"));
        assert_eq!(state.bucket, Some(10));
        assert_eq!(state.retained, vec!["1.0.0", "1.2.0"]);

        for (field_line, check) in [
            ("branch = \"stable\"", "branch"),
            ("version = \"~2026.3\"", "version"),
            ("pin = \"v2026.02\"", "pin"),
        ] {
            let rf: RegistryFile = toml::from_str(&format!(
                "[registry]\nname = \"test\"\nurl = \"https://example.com\"\n{field_line}\n"
            ))
            .unwrap();
            match check {
                "branch" => assert_eq!(rf.registry.branch.as_deref(), Some("stable")),
                "version" => assert_eq!(rf.registry.version.as_deref(), Some("~2026.3")),
                "pin" => assert_eq!(rf.registry.pin.as_deref(), Some("v2026.02")),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn package_meta_attestation_and_feature_gate_validation() {
        let valid = attestation_package_meta(vec![FEATURE_ATTESTATION_V1]);
        validate_supported_package_meta(&valid).unwrap();

        for removed_field in ["contract", "documentation"] {
            let mut value = serde_json::to_value(&valid).unwrap();
            value
                .as_object_mut()
                .unwrap()
                .insert(removed_field.into(), serde_json::json!({}));
            assert!(serde_json::from_value::<PackageMeta>(value).is_err());
        }

        let error_cases: Vec<(&str, Box<dyn Fn(&mut PackageMeta)>, &str)> = vec![
            (
                "missing feature gate",
                Box::new(|m| m.requires_features.clear()),
                FEATURE_ATTESTATION_V1,
            ),
            (
                "incomplete root_hash",
                Box::new(|m| m.attestation.root_hash_sig = None),
                "root_hash and root_hash_sig",
            ),
            (
                "measurement without root_digest",
                Box::new(|m| {
                    m.attestation.root_digest = None;
                    m.attestation.root_hash = None;
                    m.attestation.root_hash_sig = None;
                }),
                "measurement requires root_digest",
            ),
            (
                "invalid digest",
                Box::new(|m| m.attestation.root_hash = Some("sha256:not-a-digest".into())),
                "64-character SHA-256 digest",
            ),
            (
                "unsafe artifact path",
                Box::new(|m| m.attestation.root_hash_sig = Some("../escape.p7s".into())),
                "attestation root_hash_sig path",
            ),
            (
                "cache-owned provenance path",
                Box::new(|m| {
                    m.attestation.provenance = Some("packages/w/web.provenance.jsonl".into());
                }),
                "must not target a cache-owned subtree",
            ),
        ];

        for (label, mutate, expected_msg) in error_cases {
            let mut meta = valid.clone();
            mutate(&mut meta);
            let err = validate_supported_package_meta(&meta)
                .expect_err(&format!("{label} must be rejected"));
            assert!(
                format!("{err:#}").contains(expected_msg),
                "{label}: expected {expected_msg:?} in {err:#}"
            );
        }

        let mut rollout = valid;
        rollout.name = "aos".to_string();
        rollout.sysroot = true;
        rollout.attestation = AttestationMeta::default();
        rollout.requires_features = vec![FEATURE_IMAGE_ARTIFACT_CONTRACT_V1.to_string()];
        validate_supported_package_meta(&rollout).unwrap();

        let supported = supported_package_features().unwrap();
        let pre_change: Vec<&str> = supported
            .iter()
            .map(String::as_str)
            .filter(|f| *f != FEATURE_IMAGE_ARTIFACT_CONTRACT_V1)
            .collect();
        let err = validate_supported_package_meta_with(&rollout, PACKAGE_META_FORMAT, &pre_change)
            .unwrap_err();
        assert!(err.to_string().contains(FEATURE_IMAGE_ARTIFACT_CONTRACT_V1));
    }

    #[test]
    fn tracking_mode_parses_valid_modes_displays_and_rejects_invalid_combinations() {
        assert_eq!(base_cfg().tracking_mode().unwrap(), TrackingMode::Default);
        assert_eq!(base_cfg().tracking_mode().unwrap().to_string(), "default");

        let sha = "0123456789abcdef0123456789abcdef01234567";
        let valid_cases: Vec<(Box<dyn Fn(&mut RegistryConfig)>, TrackingMode, Option<&str>)> = vec![
            (
                Box::new(|c| c.commit = Some(sha.into())),
                TrackingMode::Commit(sha.into()),
                None,
            ),
            (
                Box::new(|c| c.branch = Some("stable".into())),
                TrackingMode::Branch("stable".into()),
                Some("branch:stable"),
            ),
            (
                Box::new(|c| c.channel = Some("stable".into())),
                TrackingMode::Channel("stable".into()),
                None,
            ),
            (
                Box::new(|c| c.tag = Some("v2026.03".into())),
                TrackingMode::Tag("v2026.03".into()),
                Some("tag:v2026.03"),
            ),
            (
                Box::new(|c| c.pin = Some("v2026.02".into())),
                TrackingMode::Tag("v2026.02".into()),
                None,
            ),
            (
                Box::new(|c| {
                    c.tag = Some("v2026.03".into());
                    c.pin = Some("v2026.02".into());
                }),
                TrackingMode::Tag("v2026.03".into()),
                None,
            ),
        ];

        for (setup, expected, display) in valid_cases {
            let mut cfg = base_cfg();
            setup(&mut cfg);
            let mode = cfg.tracking_mode().unwrap();
            assert_eq!(mode, expected);
            if let Some(text) = display {
                assert_eq!(mode.to_string(), text);
            }
        }

        let version_cases: &[(&str, &[(u64, u64, u64)], &[(u64, u64, u64)])] = &[
            ("~2026.3", &[(2026, 3, 5)], &[(2026, 4, 0)]),
            ("=2026.4.0", &[(2026, 4, 0)], &[(2026, 4, 1)]),
            ("^2026", &[(2026, 0, 0), (2026, 12, 99)], &[(2027, 0, 0)]),
            (
                ">=2026.3, <2026.5",
                &[(2026, 3, 0), (2026, 4, 9)],
                &[(2026, 5, 0), (2026, 2, 0)],
            ),
        ];
        for &(spec, matches, rejects) in version_cases {
            let mut cfg = base_cfg();
            cfg.version = Some(spec.into());
            let TrackingMode::Version(req) = cfg.tracking_mode().unwrap() else {
                panic!("expected Version for {spec}");
            };
            for &(maj, min, pat) in matches {
                assert!(req.matches(&semver::Version::new(maj, min, pat)));
            }
            for &(maj, min, pat) in rejects {
                assert!(!req.matches(&semver::Version::new(maj, min, pat)));
            }
        }

        let invalid_cases: Vec<(Box<dyn Fn(&mut RegistryConfig)>, &str)> = vec![
            (Box::new(|c| c.commit = Some("main".into())), "invalid commit tracking"),
            (Box::new(|c| c.branch = Some("feature..bad".into())), "invalid branch tracking"),
            (Box::new(|c| c.channel = Some("stable/canary".into())), "invalid channel tracking"),
            (Box::new(|c| c.tag = Some("release..bad".into())), "invalid tag tracking"),
            (Box::new(|c| c.pin = Some("release@{1}".into())), "invalid tag tracking"),
            (Box::new(|c| c.version = Some("not a valid constraint!!!".into())), "invalid version constraint"),
            (
                Box::new(|c| {
                    c.branch = Some("main".into());
                    c.tag = Some("v1.0".into());
                }),
                "only one of",
            ),
            (
                Box::new(|c| {
                    c.branch = Some("main".into());
                    c.channel = Some("stable".into());
                }),
                "only one of",
            ),
            (
                Box::new(|c| {
                    c.commit = Some("abc123".into());
                    c.version = Some("^2026".into());
                }),
                "only one of",
            ),
        ];

        for (setup, expected_err) in invalid_cases {
            let mut cfg = base_cfg();
            setup(&mut cfg);
            let err = cfg.tracking_mode().unwrap_err();
            assert!(
                err.to_string().contains(expected_err),
                "expected {expected_err:?} in {err}"
            );
        }
    }
}
