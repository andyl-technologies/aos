//! Registry state persistence.
//!
//! `apm update` records each registry's last-synced commit and channel rollout
//! state in a `[registry.state]` table. Under the seed/state split this is
//! written to the **writable** config layer (`/var/lib/apm/config` for system
//! scope), never to the read-only `/etc/apm` seed — so for a *seeded* registry
//! the on-disk file is a minimal `[registry.state]`-only overlay whose
//! `url`/signing keep inheriting from the seed (see [`crate::config`]).
//!
//! Because the writable-layer file is apm-owned, [`save_state`] rewrites it by
//! a structured round-trip: parse, replace `registry.state`, re-serialize. The
//! producer-side `[registry.signing_keys]` / `[registry.upload_auth]` helpers
//! ([`upsert_signing_key`], [`save_upload_auth`]) still edit a single section
//! textually, leaving the rest of an operator's `apr` config untouched.
//!
//! A fully populated state section looks like:
//!
//! ```toml
//! [registry.state]
//! last_commit = "abc123def456"
//! selected_channel = "stable"
//! default_channel = "stable"
//! floor = "1.4.2"
//! bucket = 183
//! retained = ["1.0.0", "1.4.0", "1.4.2"]
//! last_update = "2026-02-13T10:30:00Z"
//! ```

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::types::{RegistryFile, RegistryState, RegistryUploadAuthConfig, SigningKeySource};

const MAX_REGISTRY_STATE_BYTES: usize = 4 * 1024 * 1024;

/// An exclusive transaction lock for one registry's consumer state.
///
/// Package refresh and image discovery acquire this lock before reading any
/// trust state and hold it through verified catalog publication and durable
/// state replacement. Callers that also acquire a cache-local lock must take
/// this registry lock first. A transaction never holds locks for two
/// registries, so independent registries remain concurrent.
#[derive(Debug)]
pub struct RegistryStateLock {
    _lock: aos_fs::FileLock,
}

impl RegistryStateLock {
    /// Acquires the transaction lock associated with `state_path`.
    ///
    /// Lock acquisition runs on Tokio's blocking pool because another process
    /// may be completing a registry transaction. The stable lock file remains
    /// beside the state file after use; removing it could split concurrent
    /// callers across different inodes.
    ///
    /// # Errors
    ///
    /// Returns an error if the state directory or lock file cannot be opened,
    /// the blocking task cannot be joined, or the operating system rejects the
    /// exclusive lock.
    pub async fn acquire(state_path: &Path) -> Result<Self> {
        let lock_path = transaction_lock_path(state_path);

        tokio::task::spawn_blocking(move || acquire_lock(&lock_path))
            .await
            .context("joining registry state lock task")?
    }
}

fn transaction_lock_path(state_path: &Path) -> PathBuf {
    let mut file_name = state_path
        .file_name()
        .map_or_else(|| OsString::from("registry-state"), OsString::from);
    file_name.push(".lock");

    state_path.with_file_name(file_name)
}

fn acquire_lock(lock_path: &Path) -> Result<RegistryStateLock> {
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }

    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    let lock = aos_fs::FileLock::lock_exclusive(file)
        .with_context(|| format!("locking {}", lock_path.display()))?;

    Ok(RegistryStateLock { _lock: lock })
}

// Load / save

/// Load state from a registry config file's `[registry.state]` section.
///
/// Returns `Ok(None)` if the file has no state section or does not exist.
///
/// # Errors
///
/// Returns an error if the file exists but cannot be read or is not valid
/// registry TOML.
pub fn load_state(path: &Path) -> Result<Option<RegistryState>> {
    let Some(bytes) = aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::follow(MAX_REGISTRY_STATE_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(None);
    };

    let content =
        String::from_utf8(bytes).with_context(|| format!("reading {} as UTF-8", path.display()))?;
    let rf: RegistryFile =
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;

    Ok(rf.registry.state)
}

/// Save or update the `[registry.state]` table in a registry config file.
///
/// The writable-layer file is apm-owned, so it is rewritten by a structured
/// round-trip: the file is parsed, its `registry.state` sub-table is replaced,
/// and the whole value is re-serialized. Unset state fields are omitted (an
/// empty `retained` renders as `[]`).
///
/// When `path` does not exist, its parent is created and a minimal
/// `[registry.state]`-only overlay is written — for a seeded registry the
/// `url`/signing keep inheriting from the lower `/etc` seed layer.
///
/// # Errors
///
/// Returns an error when an existing file cannot be read or parsed, when the
/// parent directory cannot be created, or when the atomic replacement cannot
/// be written and synchronized.
pub fn save_state(path: &Path, state: &RegistryState) -> Result<()> {
    let mut root: toml::Value = match aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_REGISTRY_STATE_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    {
        Some(bytes) => {
            let content = String::from_utf8(bytes)
                .with_context(|| format!("reading {} as UTF-8", path.display()))?;
            toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?
        }
        None => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            toml::Value::Table(toml::map::Map::new())
        }
    };

    let table = root
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("{}: top level is not a TOML table", path.display()))?;
    let registry = table
        .entry("registry".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("{}: [registry] is not a TOML table", path.display()))?;
    registry.insert("state".to_string(), toml::Value::try_from(state)?);

    let rendered = toml::to_string_pretty(&root)?;
    let temporary = prepare_state_replacement(path, rendered.as_bytes())?;
    persist_state_replacement(path, temporary)
}

fn prepare_state_replacement(path: &Path, contents: &[u8]) -> Result<aos_fs::StagedFile> {
    let mut staged = aos_fs::StagedFile::new(path, aos_fs::AtomicWriteOptions::new().mode(0o644))
        .with_context(|| format!("creating temporary state for {}", path.display()))?;
    staged
        .write_all(contents)
        .with_context(|| format!("writing temporary state for {}", path.display()))?;
    Ok(staged)
}

fn persist_state_replacement(path: &Path, temporary: aos_fs::StagedFile) -> Result<()> {
    temporary
        .persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::Full)
        .with_context(|| format!("replacing {}", path.display()))
}

/// Record a signing-key source in the `[registry.signing_keys]` section.
///
/// Reads the existing map, inserts or replaces the entry for `id`, and
/// rewrites only that section, preserving every other user-edited field
/// (mirroring [`save_state`]). Path sources render as a bare string; command
/// sources render as an inline `{ command = "..." }` table.
///
/// # Errors
///
/// Returns an error when the config file does not exist, cannot be
/// parsed, or cannot be rewritten.
pub fn upsert_signing_key(path: &Path, id: &str, source: &SigningKeySource) -> Result<()> {
    let content = aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_REGISTRY_STATE_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?;
    let rf: RegistryFile =
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;

    let mut signing_keys = rf.registry.signing_keys;
    signing_keys.insert(id.to_string(), source.clone());

    let mut section = String::from("\n[registry.signing_keys]\n");
    for (entry_id, entry_source) in &signing_keys {
        section.push_str(&format!(
            "\"{}\" = {}\n",
            escape_toml_string(entry_id),
            render_signing_key_source(entry_source),
        ));
    }

    let new_content = if let Some(start) = find_section(&content, "[registry.signing_keys]") {
        let after_header = start + "[registry.signing_keys]".len();
        let end = content[after_header..]
            .find("\n[")
            .map(|pos| after_header + pos)
            .unwrap_or(content.len());
        let before = content[..start].trim_end_matches('\n');
        let after = &content[end..];
        format!("{before}{section}{after}")
    } else {
        let trimmed = content.trim_end_matches('\n');
        format!("{trimmed}{section}")
    };

    aos_fs::write_atomic(
        path,
        new_content.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Save/update the `[registry.upload_auth]` section in a registry config
/// file.
///
/// Renders the given producer upload defaults as a fresh section and
/// replaces the existing one in place (or appends one), preserving every
/// other user-edited field (mirroring [`upsert_signing_key`]). Unset fields
/// are omitted from the rendered section, and a fully default `upload`
/// value removes the section entirely, so unsetting the last stored field
/// leaves no empty section behind.
///
/// # Errors
///
/// Returns an error when the config file does not exist, cannot be read, or
/// cannot be rewritten.
pub fn save_upload_auth(path: &Path, upload: &RegistryUploadAuthConfig) -> Result<()> {
    let content = aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_REGISTRY_STATE_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?;

    let header = "[registry.upload_auth]";
    let section = render_upload_auth_section(upload);
    let new_content = match (find_section(&content, header), section) {
        (Some(start), section) => {
            let after_header = start + header.len();
            let end = content[after_header..]
                .find("\n[")
                .map(|pos| after_header + pos)
                .unwrap_or(content.len());
            let before = content[..start].trim_end_matches('\n');
            let after = &content[end..];
            match section {
                Some(section) => format!("{before}{section}{after}"),
                None => format!("{before}\n{after}"),
            }
        }
        (None, Some(section)) => {
            let trimmed = content.trim_end_matches('\n');
            format!("{trimmed}{section}")
        }
        // Nothing stored and nothing to store — leave the file untouched.
        (None, None) => return Ok(()),
    };

    let mode = if upload.token.is_some()
        || upload.http_password.is_some()
        || upload.ssh_password.is_some()
    {
        0o600
    } else {
        0o644
    };
    aos_fs::write_atomic(
        path,
        new_content.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(mode),
    )
    .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Render a [`RegistryUploadAuthConfig`] as a `[registry.upload_auth]`
/// section, with unset fields omitted.
///
/// Returns `None` for a fully default value, signalling the caller to drop
/// the section instead of writing an empty one.
fn render_upload_auth_section(upload: &RegistryUploadAuthConfig) -> Option<String> {
    if *upload == RegistryUploadAuthConfig::default() {
        return None;
    }

    let mut section = String::from("\n[registry.upload_auth]\n");
    if !upload.upload_urls.is_empty() {
        section.push_str(&format!(
            "upload_urls = {}\n",
            render_string_array(&upload.upload_urls),
        ));
    }
    let scalar_fields = [
        ("token", &upload.token),
        ("view", &upload.view),
        ("http_user", &upload.http_user),
        ("http_password", &upload.http_password),
    ];
    for (name, value) in scalar_fields {
        if let Some(value) = value {
            section.push_str(&format!("{name} = \"{}\"\n", escape_toml_string(value)));
        }
    }
    if !upload.headers.is_empty() {
        section.push_str(&format!(
            "headers = {}\n",
            render_string_array(&upload.headers),
        ));
    }
    let scalar_fields = [
        ("s3_region", &upload.s3_region),
        ("s3_profile", &upload.s3_profile),
        ("s3_endpoint", &upload.s3_endpoint),
        ("ssh_key", &upload.ssh_key),
        ("ssh_password", &upload.ssh_password),
    ];
    for (name, value) in scalar_fields {
        if let Some(value) = value {
            section.push_str(&format!("{name} = \"{}\"\n", escape_toml_string(value)));
        }
    }
    if upload.ssh_ask_pass {
        section.push_str("ssh_ask_pass = true\n");
    }
    Some(section)
}

/// Render a list of strings as a single-line TOML string array.
fn render_string_array(values: &[String]) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|value| format!("\"{}\"", escape_toml_string(value)))
        .collect();
    format!("[{}]", items.join(", "))
}

/// Render a [`SigningKeySource`] as the right-hand side of a TOML key entry.
///
/// A path source becomes a quoted string; a command source becomes an inline
/// `{ command = "..." }` table. A degenerate entry that somehow carries both
/// (or neither) is rendered losslessly so a hand-edited file round-trips.
fn render_signing_key_source(source: &SigningKeySource) -> String {
    match (source.path(), source.command()) {
        (Some(path), None) => format!("\"{}\"", escape_toml_string(path)),
        (None, Some(command)) => {
            format!("{{ command = \"{}\" }}", escape_toml_string(command))
        }
        (Some(path), Some(command)) => format!(
            "{{ path = \"{}\", command = \"{}\" }}",
            escape_toml_string(path),
            escape_toml_string(command),
        ),
        (None, None) => "\"\"".to_string(),
    }
}

/// Escape backslashes and double quotes for a basic TOML string literal.
fn escape_toml_string(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Find the byte offset of a `[section]` header at the start of a line.
fn find_section(content: &str, header: &str) -> Option<usize> {
    for (i, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == header {
            // Calculate byte offset: sum of previous lines + newlines.
            let offset: usize = content
                .lines()
                .take(i)
                .map(|l| l.len() + 1) // +1 for newline
                .sum();
            return Some(offset);
        }
    }
    None
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
