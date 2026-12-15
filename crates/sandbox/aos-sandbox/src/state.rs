//! Persistent sandbox state store under `/var/lib/aos-sandbox/`.
//!
//! Reads and writes `next-id`, `meta.json`, `spec.json`, and `access.json`
//! directly from disk so the daemon keeps zero mutable state in memory across
//! requests.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use aos_sandbox_core::authz::{Grant, Peer, Record, Subject};
use aos_sandbox_core::daemon::ExistingSandbox;
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::layout::{
    Item, MAX_ID, POLICY_PATH, Runtime, STATE_ROOT, netns, next_id_file, sandbox_dir,
};
use aos_sandbox_core::lifecycle::Phase;
use aos_sandbox_core::report::Residue;
use aos_sandbox_core::spec::Spec;
use aos_sandbox_core::wire::{grant_to_json, parse_grant_json};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sys::atomic_write_file;

/// Creation and sticky disclosure metadata persisted in `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// Numeric sandbox identifier.
    pub id: u64,
    /// Host UID of the owner.
    pub owner: u32,
    /// Allocated slot index.
    pub slot: u64,
    /// Creation timestamp (seconds since UNIX epoch).
    pub created: u64,
    /// Sticky private disclosure domain (`"private/<name>"`) recorded whenever
    /// this sandbox was seeded, restored, attached, or forked from a private
    /// Terrane domain, preventing subsequent disclosure downgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_taint: Option<String>,
}

/// Complete on-disk record loaded for one existing sandbox directory.
#[derive(Debug, Clone)]
pub struct LoadedSandbox {
    /// Immutable creation metadata (`meta.json`).
    pub meta: Meta,
    /// Current specification (`spec.json`).
    pub spec: Spec,
    /// Grant list (`access.json`).
    pub access: Vec<Grant>,
    /// Optional host-subject to default guest-user mappings persisted alongside grants.
    pub guest_users: BTreeMap<Subject, String>,
}

impl LoadedSandbox {
    /// Converts this loaded sandbox into an `Authz::Record` paired with its live `phase`.
    #[must_use]
    pub fn authz_record(&self, phase: Phase) -> Record {
        Record {
            owner: self.meta.owner,
            phase,
            access: self.access.clone(),
        }
    }

    /// Returns the mapped default guest user (name or numeric UID) for `peer`,
    /// preferring an explicit user grant over a group grant.
    #[must_use]
    pub fn mapped_guest_user(&self, peer: &Peer) -> Option<&str> {
        if let Some(mapped) = self.guest_users.get(&Subject::User(peer.uid)) {
            return Some(mapped.as_str());
        }
        for gid in &peer.groups {
            if let Some(mapped) = self.guest_users.get(&Subject::Group(*gid)) {
                return Some(mapped.as_str());
            }
        }
        None
    }
}

/// Opens and validates the root-owned host policy file (`/etc/aos/sandbox/policy.json`).
///
/// Refuses to load if the file is not owned by root (`uid == 0`) or is writable
/// by group or others (`mode & 0o022 != 0`), or if [`HostPolicy::valid`] is false.
///
/// # Errors
/// Returns an I/O error describing why the policy could not be trusted or parsed.
pub fn load_host_policy(path: Option<&Path>) -> io::Result<HostPolicy> {
    let policy_path = path.unwrap_or_else(|| Path::new(POLICY_PATH));
    let meta = fs::metadata(policy_path)?;
    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "policy file {} must be root-owned and not group/world writable",
                policy_path.display()
            ),
        ));
    }

    let raw = fs::read_to_string(policy_path)?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let policy =
        HostPolicy::from_json(&val).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if !policy.valid() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "host policy failed validation",
        ));
    }
    Ok(policy)
}

/// Peeks the next sandbox ID that [`take_next_id`] will allocate, without advancing `next-id`.
///
/// Must be called while holding the host-wide lock.
///
/// # Errors
/// Returns an I/O error if reading `next-id` fails or if `MAX_ID` is reached.
pub fn peek_next_id() -> io::Result<u64> {
    let path = PathBuf::from(next_id_file());
    let current = match fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => 1,
        Err(err) => return Err(err),
    };
    if current >= MAX_ID {
        return Err(io::Error::other("sandbox identifier space exhausted"));
    }
    Ok(current)
}

/// Allocates and persists the next monotonically increasing sandbox ID.
///
/// Must be called while holding the host-wide lock.
///
/// # Errors
/// Returns an I/O error if reading/writing `next-id` fails or if `MAX_ID` is reached.
pub fn take_next_id() -> io::Result<u64> {
    let path = PathBuf::from(next_id_file());
    let current = match fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => 1,
        Err(err) => return Err(err),
    };

    if current >= MAX_ID {
        return Err(io::Error::other("sandbox identifier space exhausted"));
    }

    let next = current + 1;
    atomic_write_file(&path, format!("{next}\n").as_bytes(), 0o600)?;
    Ok(current)
}

/// Writes `meta.json` atomically for sandbox `meta.id`.
///
/// # Errors
/// Returns an I/O error on failure.
pub fn write_meta(meta: &Meta) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(meta)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_file(Path::new(&Item::Record.path(meta.id)), &bytes, 0o600)
}

/// Writes `spec.json` atomically for sandbox `id`.
///
/// # Errors
/// Returns an I/O error on failure.
pub fn write_spec(id: u64, spec: &Spec) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(&spec.to_json())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_file(Path::new(&Item::Spec.path(id)), &bytes, 0o600)
}

/// Writes `access.json` atomically for sandbox `id` with no guest-user mappings.
///
/// # Errors
/// Returns an I/O error on failure.
pub fn write_access(id: u64, grants: &[Grant]) -> io::Result<()> {
    write_access_with_mappings(id, grants, &BTreeMap::new())
}

/// Writes `access.json` atomically for sandbox `id`, attaching optional
/// host-to-guest user mappings (`guestUser`) on each matching grant entry.
///
/// # Errors
/// Returns an I/O error on failure.
pub fn write_access_with_mappings(
    id: u64,
    grants: &[Grant],
    guest_users: &BTreeMap<Subject, String>,
) -> io::Result<()> {
    let arr: Vec<Value> = grants
        .iter()
        .map(|grant| {
            let mut val = grant_to_json(grant);
            if let Some(guest_user) = guest_users.get(&grant.subject)
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("guestUser".to_string(), Value::String(guest_user.clone()));
            }
            val
        })
        .collect();
    let bytes = serde_json::to_vec_pretty(&arr)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    atomic_write_file(Path::new(&Item::Access.path(id)), &bytes, 0o600)
}

/// Loads one sandbox from its persistent directory if it exists.
///
/// # Errors
/// Returns an I/O error if files exist but cannot be read or parsed.
pub fn load_sandbox(id: u64) -> io::Result<Option<LoadedSandbox>> {
    let dir = PathBuf::from(sandbox_dir(id));
    if !dir.is_dir() {
        return Ok(None);
    }

    let meta_path = PathBuf::from(Item::Record.path(id));
    let spec_path = PathBuf::from(Item::Spec.path(id));
    let access_path = PathBuf::from(Item::Access.path(id));
    if !meta_path.is_file() || !spec_path.is_file() {
        return Ok(None);
    }

    let meta: Meta = serde_json::from_str(&fs::read_to_string(&meta_path)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let spec_val: Value = serde_json::from_str(&fs::read_to_string(&spec_path)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let spec =
        Spec::from_json(&spec_val).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut guest_users = BTreeMap::new();
    let access = if access_path.is_file() {
        let arr: Vec<Value> = serde_json::from_str(&fs::read_to_string(&access_path)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut parsed = Vec::with_capacity(arr.len());
        for entry in &arr {
            let grant = parse_grant_json(entry)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if let Some(guest) = entry
                .get("guestUser")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                guest_users.insert(grant.subject, guest.to_string());
            }
            parsed.push(grant);
        }
        parsed
    } else {
        Vec::new()
    };

    Ok(Some(LoadedSandbox {
        meta,
        spec,
        access,
        guest_users,
    }))
}

/// Lists all valid sandbox directories under `/var/lib/aos-sandbox/sandboxes/`.
///
/// # Errors
/// Returns an I/O error if the sandboxes directory exists but cannot be enumerated.
pub fn list_sandboxes() -> io::Result<BTreeMap<u64, LoadedSandbox>> {
    let root = PathBuf::from(STATE_ROOT).join("sandboxes");
    if !root.is_dir() {
        return Ok(BTreeMap::new());
    }

    let mut out = BTreeMap::new();
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(id) = name.parse::<u64>() else {
            continue;
        };
        if let Ok(Some(loaded)) = load_sandbox(id) {
            out.insert(id, loaded);
        }
    }
    Ok(out)
}

/// Lists all numeric sandbox directory IDs (including partial/uninitialized ones for recovery).
#[must_use]
pub fn list_sandbox_dir_ids() -> Vec<u64> {
    let root = PathBuf::from(STATE_ROOT).join("sandboxes");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        if let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids
}

/// Picks the lowest free slot in `0..capacity` given all existing sandboxes.
#[must_use]
pub fn allocate_free_slot(existing: &BTreeMap<u64, LoadedSandbox>, capacity: u64) -> Option<u64> {
    (0..capacity).find(|slot| !existing.values().any(|s| s.meta.slot == *slot))
}

/// Converts loaded sandboxes into admission summaries.
#[must_use]
pub fn existing_summaries(existing: &BTreeMap<u64, LoadedSandbox>) -> Vec<ExistingSandbox> {
    existing
        .values()
        .map(|s| ExistingSandbox {
            owner: s.meta.owner,
            disk: s.spec.limits.disk,
        })
        .collect()
}

/// Lists non-hidden entry names inside a sandbox subdirectory (e.g. `snapshots/` or `exports/`).
#[must_use]
pub fn list_named_entries(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|name| !name.starts_with('.'))
        .collect();
    names.sort();
    names
}

/// Detects leftover host resources for a stopped sandbox (no live systemd unit).
#[must_use]
pub fn detect_residue(id: u64) -> Vec<Residue> {
    detect_residue_with_units(id, &[])
}

/// Detects leftover host resources for a stopped sandbox, including any
/// lingering published-port transient units reported by systemd.
#[must_use]
pub fn detect_residue_with_units(id: u64, live_units: &[String]) -> Vec<Residue> {
    let mut out = Vec::new();
    if Path::new(&Runtime::Root.path(id)).exists() {
        out.push(Residue::Rootfs);
    }
    if Path::new(&netns(id)).exists() {
        out.push(Residue::Net);
    }
    if crate::rootfs::is_mountpoint(Path::new(&Runtime::Store.path(id))) {
        out.push(Residue::Store);
    }
    if Path::new(&Runtime::Mnt.path(id)).exists() {
        out.push(Residue::Binds);
    }
    let pub_prefix = format!("aos-sandbox-{id}-pub-");
    if live_units.iter().any(|u| u.starts_with(&pub_prefix)) {
        out.push(Residue::Publish);
    }
    out
}
