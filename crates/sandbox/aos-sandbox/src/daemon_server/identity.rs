//! Host peer resolution and guest `/etc/passwd` + `/etc/group` identity lookup.
//!
//! Resolves connecting host clients from `SO_PEERCRED` into [`Peer`] credentials,
//! and resolves sandbox execution identities and interactive login shells from a
//! sandbox root filesystem.

use std::fs;
use std::path::Path;

use aos_sandbox_core::authz::Peer;
use aos_sandbox_core::init_proto::{Account, identity};
use aos_sandbox_core::spec::Spec;
use aos_sandbox_core::wire::ExecCommand;

use crate::sys::{PeerCred, lookup_user};

/// Resolves a host client's home directory and authorization [`Peer`] from `SO_PEERCRED`.
pub(crate) fn resolve_host_peer(cred: PeerCred) -> (String, Peer) {
    let (peer_home, peer_groups) = match lookup_user(cred.uid) {
        Ok((home, _gid, groups)) => (home, groups),
        Err(_) => ("/nonexistent".to_string(), vec![cred.gid]),
    };
    let peer = Peer {
        uid: cred.uid,
        groups: peer_groups,
    };
    (peer_home, peer)
}

/// Resolved guest execution identity derived from guest `/etc/passwd` and `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGuestIdentity {
    /// Numeric guest UID.
    pub uid: u32,
    /// Numeric guest primary GID.
    pub gid: u32,
    /// Primary plus supplementary guest GIDs (primary GID first, deduplicated).
    pub groups: Vec<u32>,
    /// Account metadata (`name`, `home`, `shell`).
    pub account: Account,
}

/// Parsed entry from a sandbox's `/etc/passwd`.
pub(crate) struct PasswdEntry {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) home: String,
    pub(crate) shell: String,
}

/// Parses valid entries from `<root>/etc/passwd`.
pub(crate) fn parse_guest_passwd(root: &Path) -> Vec<PasswdEntry> {
    let mut entries = Vec::new();
    let Ok(contents) = fs::read_to_string(root.join("etc/passwd")) else {
        return entries;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) else {
            continue;
        };
        entries.push(PasswdEntry {
            name: parts[0].to_string(),
            uid,
            gid,
            home: if parts[5].is_empty() {
                "/work".to_string()
            } else {
                parts[5].to_string()
            },
            shell: if parts[6].is_empty() {
                "/bin/sh".to_string()
            } else {
                parts[6].to_string()
            },
        });
    }
    entries
}

fn lookup_guest_group_id(root: &Path, group_name: &str) -> Option<u32> {
    let contents = fs::read_to_string(root.join("etc/group")).ok()?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() >= 3 && parts[0] == group_name {
            return parts[2].parse::<u32>().ok();
        }
    }
    None
}

fn lookup_guest_supplementary_groups(root: &Path, username: &str, primary_gid: u32) -> Vec<u32> {
    let mut groups = vec![primary_gid];
    let Ok(contents) = fs::read_to_string(root.join("etc/group")) else {
        return groups;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(gid) = parts[2].parse::<u32>() else {
            continue;
        };
        if parts[3]
            .split(',')
            .any(|member| !member.is_empty() && member.trim() == username)
            && !groups.contains(&gid)
        {
            groups.push(gid);
        }
    }
    groups
}

/// Resolves guest UID, primary GID, supplementary GIDs, and account metadata
/// from a sandbox root's `/etc/passwd` and `/etc/group`.
///
/// When an explicit `--user` (name or UID) is supplied without an explicit
/// `--group`, the user's primary GID from guest `/etc/passwd` is selected
/// instead of inheriting the sandbox default GID.
///
/// # Errors
/// Returns a descriptive error string when a named guest user or group does
/// not exist in the sandbox's `/etc/passwd` or `/etc/group`.
pub fn resolve_guest_identity_from_root(
    root: &Path,
    spec: &Spec,
    command: &ExecCommand,
    user_name: Option<&str>,
    group_name: Option<&str>,
) -> Result<ResolvedGuestIdentity, String> {
    let passwd = parse_guest_passwd(root);
    let (default_uid, default_gid) = identity(spec, command);

    let (uid, passwd_entry) = if let Some(name) = user_name {
        let entry = passwd
            .into_iter()
            .find(|e| e.name == name)
            .ok_or_else(|| format!("unknown guest user `{name}`"))?;
        (entry.uid, Some(entry))
    } else {
        let entry = passwd.into_iter().find(|e| e.uid == default_uid);
        (default_uid, entry)
    };

    let explicit_user = user_name.is_some() || command.user.is_some();
    let gid = if let Some(gname) = group_name {
        lookup_guest_group_id(root, gname)
            .ok_or_else(|| format!("unknown guest group `{gname}`"))?
    } else if let Some(g) = command.group {
        g
    } else if explicit_user {
        passwd_entry.as_ref().map_or(default_gid, |e| e.gid)
    } else {
        default_gid
    };

    let account = match passwd_entry {
        Some(entry) => Account {
            name: entry.name,
            home: entry.home,
            shell: entry.shell,
        },
        None => default_account(uid),
    };

    let groups = lookup_guest_supplementary_groups(root, &account.name, gid);

    Ok(ResolvedGuestIdentity {
        uid,
        gid,
        groups,
        account,
    })
}

/// Selects the interactive login shell argv for `aos sandbox shell`.
///
/// Uses the guest account's configured login shell with `-l` when it is a
/// usable shell path, falling back to `["/bin/sh", "-i"]` for non-login shells
/// such as `/bin/false` or `/sbin/nologin`.
#[must_use]
pub fn select_login_shell_argv(account_shell: &str) -> Vec<String> {
    let trimmed = account_shell.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed,
            "/bin/false"
                | "/usr/bin/false"
                | "/sbin/nologin"
                | "/usr/sbin/nologin"
                | "/bin/nologin"
        )
    {
        return vec!["/bin/sh".to_string(), "-i".to_string()];
    }
    vec![trimmed.to_string(), "-l".to_string()]
}

/// Synthesizes fallback account metadata when a numeric guest UID has no `/etc/passwd` entry.
pub(crate) fn default_account(uid: u32) -> Account {
    if uid == 0 {
        Account {
            name: "root".to_string(),
            home: "/root".to_string(),
            shell: "/bin/sh".to_string(),
        }
    } else {
        Account {
            name: format!("u{uid}"),
            home: "/work".to_string(),
            shell: "/bin/sh".to_string(),
        }
    }
}
