//! Commands and configuration that connect a client to a registry.

use std::fmt::Write as _;

use aos_hub_db::db::{IndexStatus, RegistryRecord};
use maud::{Html, html};

use super::chrome::{hash, hash_link};

/// Split a `name:Ed25519:<base64>` trust anchor into `(name, base64)`.
///
/// Tolerates other shapes by returning the whole string for both parts.
pub(super) fn key_name_and_blob(key: &str) -> (&str, &str) {
    let name = key.split(':').next().unwrap_or(key);
    let blob = key.rsplit(':').next().unwrap_or(key);
    (name, blob)
}

/// Copy-pasteable consumer configuration shared by registry browse pages.
///
/// The canonical Git URL, signed client identity, trust anchors, and committed
/// cache stack are resolved once by the request handler so overview and package
/// pages cannot advertise different installation instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrySetup {
    registry_url: Option<String>,
    hub_url: Option<String>,
    client_name: String,
    trust_keys: Vec<String>,
    nix_cache_public_keys: Vec<String>,
    pub(super) substituters: Vec<String>,
    release: Option<String>,
}

impl RegistrySetup {
    /// Builds setup instructions from one resolved registry URL and cache stack.
    #[must_use]
    pub fn new(
        registry: &RegistryRecord,
        status: Option<&IndexStatus>,
        registry_url: Option<&str>,
        caches: &[(String, u32)],
    ) -> Self {
        let display_name = status
            .and_then(|value| value.name.as_deref())
            .unwrap_or(&registry.slug);
        let client_name = registry
            .trust_keys
            .first()
            .map(|key| key_name_and_blob(key).0)
            .filter(|name| !name.is_empty())
            .unwrap_or(display_name)
            .to_string();
        let registry_url = registry_url.map(|url| format!("{}/", url.trim_end_matches('/')));
        let substituters = if let Some(url) = &registry_url {
            // The canonical registry facade is deliberately also its Git
            // origin and Nix binary cache. Physical cache routes remain in the
            // signed topology below, but consumer setup needs only this one
            // stable URL.
            vec![url.trim_end_matches('/').to_string()]
        } else {
            // In Nix, lower priority numbers take precedence (default 40).
            let mut ordered: Vec<&(String, u32)> = caches.iter().collect();
            ordered.sort_by_key(|(_, priority)| *priority);
            ordered
                .into_iter()
                .map(|(url, _)| url.trim_end_matches('/').to_string())
                .collect()
        };

        Self {
            registry_url,
            hub_url: None,
            client_name,
            trust_keys: registry.trust_keys.clone(),
            nix_cache_public_keys: Vec::new(),
            substituters,
            release: None,
        }
    }

    /// Supplies the Hub control-plane origin used for CLI download commands.
    pub(crate) fn with_hub_url(mut self, hub_url: impl Into<String>) -> Self {
        let value = hub_url.into();
        let trimmed = value.trim();
        self.hub_url = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Returns the resolved registry delivery base URL without a trailing slash.
    pub(super) fn download_base(&self) -> Option<&str> {
        self.registry_url
            .as_deref()
            .map(|url| url.trim_end_matches('/'))
            .filter(|url| !url.is_empty())
    }

    /// Returns the Hub control-plane origin when configured.
    pub(super) fn hub_url(&self) -> Option<&str> {
        self.hub_url.as_deref()
    }

    /// Supplies the cache-specific public keys for Nix configuration.
    pub(crate) fn with_nix_cache_public_keys(mut self, keys: Vec<String>) -> Self {
        self.nix_cache_public_keys = keys;
        self
    }

    /// Builds the command that adds the registry, once its address is known.
    ///
    /// `system` configures the whole machine instead of the current user.
    pub(super) fn add_command(&self, system: bool) -> Option<String> {
        let url = self.registry_url.as_deref()?;
        let mut command = format!(
            "apm registry {}add {} --name {}",
            if system { "--system " } else { "" },
            shell_argument(url),
            shell_argument(&self.client_name)
        );
        for key in &self.trust_keys {
            let _ = write!(command, " --trust-key {}", shell_argument(key));
        }
        if let Some(release) = &self.release {
            let _ = write!(command, " --tag {}", shell_argument(release));
        }
        Some(command)
    }

    /// Builds the command that adds the registry and follows one of its channels.
    pub(super) fn channel_command(&self, channel: &str) -> Option<String> {
        let add = self.add_command(false)?;
        Some(format!("{add} --channel {}", shell_argument(channel)))
    }

    /// Returns this setup under a name that pins one release.
    ///
    /// Pinned and tracking configurations of the same registry can then coexist
    /// on one machine.
    pub(super) fn pinned(&self, release: Option<&str>) -> Self {
        let mut pinned = self.clone();
        if let Some(release) = release {
            pinned.client_name = format!("{}-{release}", self.client_name);
            pinned.release = Some(release.to_string());
        }
        pinned
    }

    /// Builds an `apm` command for a package of this registry.
    pub(super) fn package_command(&self, subcommand: &str, package: &str) -> String {
        format!(
            "apm {subcommand} {} --registry {}",
            shell_argument(package),
            shell_argument(&self.client_name)
        )
    }

    /// Builds the equivalent declarative AOS module configuration.
    pub(super) fn module_stanza(&self) -> Option<String> {
        let url = self.registry_url.as_deref()?;
        let mut stanza = format!(
            "aos.apm.registries.\"{}\" = {{\n  url = \"{url}\";\n  trustKeys = [\n",
            self.client_name,
        );
        for key in &self.trust_keys {
            let _ = writeln!(stanza, "    \"{key}\"");
        }
        stanza.push_str("  ];\n};");
        Some(stanza)
    }

    /// Builds `nix.conf` lines that use the registry as a binary cache.
    pub(super) fn plain_nix(&self) -> String {
        let mut plain = format!("substituters = {}", self.substituters.join(" "));
        if !self.nix_cache_public_keys.is_empty() {
            let _ = write!(
                plain,
                "\ntrusted-public-keys = {}",
                self.nix_cache_public_keys.join(" ")
            );
        }
        plain
    }

    /// Resolves one binary-cache object against the highest-priority
    /// configured substituter.
    pub(super) fn cache_object_url(&self, object: &str) -> Option<String> {
        self.substituters
            .first()
            .map(|base| format!("{}/{}", base.trim_end_matches('/'), object))
    }
}

/// The store hash of a store path: the basename text before the first `-`.
fn store_hash(store_path: &str) -> Option<&str> {
    aos_core::store_path::basename(store_path)
        .split_once('-')
        .map(|(hash, _)| hash)
}

/// Renders a store hash, linked to its narinfo when a cache is configured.
pub(super) fn narinfo_link(setup: &RegistrySetup, store_hash: &str) -> Html {
    match setup.cache_object_url(&format!("{store_hash}.narinfo")) {
        Some(href) => hash_link(store_hash, &href),
        None => hash(store_hash),
    }
}

/// Renders a store path, linked to its narinfo when a cache is configured.
pub(super) fn store_path_link(setup: &RegistrySetup, path: &str) -> Html {
    let narinfo =
        store_hash(path).and_then(|hash| setup.cache_object_url(&format!("{hash}.narinfo")));
    html! {
        @if let Some(href) = narinfo { a href=(href) { code { (path) } } }
        @else { code { (path) } }
    }
}

/// Quotes `value` as one shell argument.
///
/// Published metadata reaches copied commands, so anything but plainly safe
/// characters is quoted. This is separate from HTML escaping.
pub(super) fn shell_argument(value: &str) -> String {
    let is_plain = !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.:@".contains(&byte));
    if is_plain {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::registry;
    use super::*;

    #[test]
    fn registry_setup_orders_nix_substituters_by_ascending_priority() {
        let setup = RegistrySetup::new(
            &registry(),
            None,
            None,
            &[
                ("https://slow.example/".to_string(), 60),
                ("https://fast.example/".to_string(), 10),
                ("https://mid.example/".to_string(), 40),
            ],
        );
        assert_eq!(
            setup.substituters,
            vec![
                "https://fast.example".to_string(),
                "https://mid.example".to_string(),
                "https://slow.example".to_string(),
            ]
        );
    }
}
