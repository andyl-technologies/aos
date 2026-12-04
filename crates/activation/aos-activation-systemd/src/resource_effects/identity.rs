//! Establishes local accounts and owned additive or replacement memberships.
//!
//! Ownership records retain exact created database rows and membership deltas. Existing
//! accounts are never adopted for deletion. The standard password-database lock
//! serializes edits with system account tools; pending ownership records precede writes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_activation::activation::{Action, Invocation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{atomic_write, normalized_path, read_regular, state_path};

mod restore;
pub use restore::restore;

const LIMIT: u64 = 16_777_216;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Account {
    name: String,
    #[serde(default = "managed")]
    allocation: String,
    #[serde(default)]
    requested_id: Option<u32>,
    #[serde(default)]
    primary_group: Option<String>,
    #[serde(default)]
    supplementary_groups: Vec<String>,
    #[serde(default = "disabled")]
    login_access: String,
    #[serde(default)]
    login_shell: Option<String>,
    #[serde(default = "home")]
    home_directory: String,
    #[serde(default)]
    description: String,
}
fn managed() -> String {
    "managed".into()
}
fn disabled() -> String {
    "disabled".into()
}
fn home() -> String {
    "/var/empty".into()
}

// A login home may be the filesystem root without allocating or owning it.
fn normalized_home(value: &str) -> Result<&Path> {
    if value == "/" {
        return Ok(Path::new(value));
    }
    normalized_path(value)
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Membership {
    group: String,
    members: Vec<String>,
    #[serde(default = "add_mode")]
    mode: String,
}

fn add_mode() -> String {
    "add".into()
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MembershipReplacement {
    group: String,
    original_members: BTreeMap<String, BTreeSet<String>>,
    previous_members: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    restoring: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    owner: String,
    revision: String,
    operation: String,
    input: Value,
    /// Exact database rows created by this effect, excluding mutable membership columns.
    rows: BTreeMap<String, String>,
    previous_rows: BTreeMap<String, String>,
    /// Membership pairs added by this effect, excluding preexisting memberships.
    additions: BTreeSet<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replacement: Option<MembershipReplacement>,
    complete: bool,
}

fn name(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 31
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid local account name"
    );
    Ok(())
}

fn database(root: &Path, file: &str) -> Result<Vec<Vec<String>>> {
    let bytes = read_regular(&root.join(file), LIMIT)?.unwrap_or_default();
    let text = std::str::from_utf8(&bytes)?;
    ensure!(
        text.is_empty() || text.ends_with('\n'),
        "account database has a truncated row"
    );
    let count = match file {
        "passwd" => 7,
        "shadow" => 9,
        _ => 4,
    };
    let mut seen = BTreeSet::new();
    text.lines()
        .map(|line| {
            let row: Vec<String> = line.split(':').map(str::to_owned).collect();
            ensure!(
                row.len() == count && seen.insert(row[0].clone()),
                "account database has malformed or duplicate rows"
            );
            Ok(row)
        })
        .collect()
}

fn write_database(root: &Path, file: &str, rows: &[Vec<String>]) -> Result<()> {
    let text: String = rows
        .iter()
        .map(|row| format!("{}\n", row.join(":")))
        .collect();
    atomic_write(
        &root.join(file),
        text.as_bytes(),
        if matches!(file, "shadow" | "gshadow") {
            0o600
        } else {
            0o644
        },
    )
}

fn lookup<'a>(rows: &'a [Vec<String>], account: &str) -> Result<&'a Vec<String>> {
    rows.iter()
        .find(|row| row[0] == account)
        .context("required local account does not exist")
}

fn members(row: &[String]) -> BTreeSet<String> {
    row[3]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn owned_row(file: &str, row: &[String]) -> String {
    if matches!(file, "group" | "gshadow") {
        row[..3].join(":")
    } else {
        row.join(":")
    }
}

fn check_rows(root: &Path, owned_state: &OwnedState) -> Result<bool> {
    let mut present = true;
    for (file, expected) in &owned_state.rows {
        let rows = database(root, file)?;
        let account = expected.split(':').next().context("owned row lacks name")?;
        if let Some(row) = rows.iter().find(|row| row[0] == account) {
            ensure!(
                owned_row(file, row) == *expected
                    || (!owned_state.complete
                        && owned_state.previous_rows.get(file) == Some(&owned_row(file, row))),
                "owned account database row has changed"
            );
        } else {
            present = false;
        }
    }
    Ok(present)
}

fn reconcile_members(
    root: &Path,
    desired: &BTreeSet<(String, String)>,
    previous: &BTreeSet<(String, String)>,
) -> Result<()> {
    for file in ["group", "gshadow"] {
        let mut rows = database(root, file)?;
        if file == "gshadow" && rows.is_empty() {
            continue;
        }
        for group in desired
            .iter()
            .chain(previous)
            .map(|pair| &pair.0)
            .collect::<BTreeSet<_>>()
        {
            let Some(row) = rows.iter_mut().find(|row| &row[0] == group) else {
                // Pre-existing groups need not participate in the optional
                // shadow database. Do not create or adopt a foreign row.
                ensure!(file == "gshadow", "membership group is missing");
                continue;
            };
            let mut names = members(row);
            for (_, principal) in previous.iter().filter(|pair| &pair.0 == group) {
                names.remove(principal);
            }
            for (_, principal) in desired.iter().filter(|pair| &pair.0 == group) {
                names.insert(principal.clone());
            }
            row[3] = names.into_iter().collect::<Vec<_>>().join(",");
        }
        write_database(root, file, &rows)?;
    }
    Ok(())
}

fn memberships_current(root: &Path, additions: &BTreeSet<(String, String)>) -> Result<bool> {
    for file in ["group", "gshadow"] {
        let rows = database(root, file)?;
        if file == "gshadow" && rows.is_empty() {
            continue;
        }
        for (group, principal) in additions {
            let Some(row) = rows.iter().find(|row| &row[0] == group) else {
                if file == "gshadow" {
                    continue;
                }
                return Ok(false);
            };
            if !members(row).contains(principal) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn membership_snapshot(root: &Path, group: &str) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut result = BTreeMap::new();
    for file in ["group", "gshadow"] {
        let rows = database(root, file)?;
        if file == "gshadow" && rows.is_empty() {
            continue;
        }
        result.insert(file.into(), members(lookup(&rows, group)?));
    }
    Ok(result)
}

fn replacement_target(owned_state: &OwnedState) -> Result<BTreeSet<String>> {
    let input: Membership = serde_json::from_value(owned_state.input.clone())?;
    ensure!(
        input.mode == "replace",
        "replacement ownership record has additive input"
    );
    Ok(input.members.into_iter().collect())
}

fn replacement_state_current(root: &Path, owned_state: &OwnedState) -> Result<bool> {
    let Some(replacement) = &owned_state.replacement else {
        return Ok(true);
    };
    let target = replacement_target(owned_state)?;
    Ok(membership_snapshot(root, &replacement.group)?
        .values()
        .all(|names| names == &target))
}

fn validate_replacement_state(root: &Path, owned_state: &OwnedState) -> Result<()> {
    let Some(replacement) = &owned_state.replacement else {
        return Ok(());
    };
    let target = replacement_target(owned_state)?;
    let actual = membership_snapshot(root, &replacement.group)?;
    ensure!(
        actual.keys().eq(replacement.original_members.keys()),
        "replacement group databases have changed"
    );
    for (file, names) in actual {
        ensure!(
            names == target
                || (!owned_state.complete
                    && replacement.previous_members.get(&file) == Some(&names))
                || (replacement.restoring
                    && replacement.original_members.get(&file) == Some(&names)),
            "owned replacement membership has changed"
        );
    }
    Ok(())
}

fn write_membership_snapshot(
    root: &Path,
    group: &str,
    desired: &BTreeMap<String, BTreeSet<String>>,
) -> Result<()> {
    for (file, names) in desired {
        ensure!(
            matches!(file.as_str(), "group" | "gshadow"),
            "invalid membership database"
        );
        let mut rows = database(root, file)?;
        let row = rows
            .iter_mut()
            .find(|row| row[0] == group)
            .context("replacement group is missing")?;
        row[3] = names.iter().cloned().collect::<Vec<_>>().join(",");
        write_database(root, file, &rows)?;
    }
    Ok(())
}

// A replacement policy can consume a managed group, never adopt an external
// group merely because its name or numeric ID happens to match.
fn managed_group_current(root: &Path, group: &str, owned_state: &OwnedState) -> Result<bool> {
    Ok(owned_state.complete
        && owned_state.operation == "group"
        && owned_state
            .input
            .get("allocation")
            .and_then(Value::as_str)
            .unwrap_or("managed")
            == "managed"
        && owned_state.input.get("name").and_then(Value::as_str) == Some(group)
        && owned_state
            .rows
            .get("group")
            .is_some_and(|row| row.split(':').next() == Some(group))
        && check_rows(root, owned_state)?)
}

fn require_managed_group(root: &Path, state_directory: &Path, group: &str) -> Result<()> {
    let mut entries = 0usize;
    for entry in fs::read_dir(state_directory)? {
        let entry = entry?;
        entries += 1;
        ensure!(
            entries <= 4096,
            "identity ownership record inventory exceeds its bound"
        );
        let filename = entry.file_name();
        if !filename
            .to_str()
            .is_some_and(|name| name.ends_with("-identity.json"))
        {
            continue;
        }
        let bytes = read_regular(&entry.path(), 1_048_576)?
            .context("managed identity ownership record disappeared")?;
        let owned_state: OwnedState = serde_json::from_slice(&bytes)?;
        ensure!(
            filename.to_str()
                == Some(format!("{}-identity.json", super::key(&owned_state.owner)).as_str()),
            "identity ownership record filename differs from its owner"
        );
        if managed_group_current(root, group, &owned_state)? {
            return Ok(());
        }
    }
    anyhow::bail!("replacement membership requires an owned managed group")
}

fn numeric_id(rows: &[Vec<String>], requested: Option<u32>) -> Result<u32> {
    let used: BTreeSet<u32> = rows
        .iter()
        .map(|row| row[2].parse())
        .collect::<std::result::Result<_, _>>()?;
    if let Some(id) = requested {
        ensure!(
            id != 0 && !used.contains(&id),
            "requested numeric identity is already allocated or reserved"
        );
        return Ok(id);
    }
    (61184..65519)
        .find(|id| !used.contains(id))
        .context("managed account identity range is exhausted")
}

fn desired(
    root: &Path,
    input: &Value,
    operation: &str,
    prior: Option<&OwnedState>,
    shells: Option<(&str, &str)>,
) -> Result<OwnedState> {
    let mut owned_state = OwnedState {
        owner: String::new(),
        revision: String::new(),
        operation: operation.into(),
        input: input.clone(),
        rows: BTreeMap::new(),
        previous_rows: BTreeMap::new(),
        additions: BTreeSet::new(),
        replacement: None,
        complete: false,
    };
    if operation != "membership" {
        if let Some(old) = prior.filter(|old| old.input == *input) {
            owned_state.rows = old.rows.clone();
        }
    }
    let mut wanted = BTreeSet::new();
    let mut replace_membership = false;
    if operation == "membership" {
        let value: Membership = serde_json::from_value(input.clone())?;
        name(&value.group)?;
        ensure!(
            matches!(value.mode.as_str(), "add" | "replace"),
            "unsupported membership mode"
        );
        replace_membership = value.mode == "replace";
        lookup(&database(root, "group")?, &value.group)?;
        for principal in value.members {
            name(&principal)?;
            lookup(&database(root, "passwd")?, &principal)?;
            wanted.insert((value.group.clone(), principal));
        }
    } else {
        let value: Account = serde_json::from_value(input.clone())?;
        name(&value.name)?;
        ensure!(
            matches!(value.allocation.as_str(), "managed" | "existing"),
            "unsupported account allocation"
        );
        if operation == "principal" && value.allocation == "managed" {
            name(
                value
                    .primary_group
                    .as_deref()
                    .context("managed principal requires a primary group")?,
            )?;
            ensure!(
                matches!(value.login_access.as_str(), "enabled" | "disabled"),
                "invalid login policy"
            );
        }
        let file = if operation == "group" {
            "group"
        } else {
            "passwd"
        };
        let rows = database(root, file)?;
        let existing = rows.iter().find(|row| row[0] == value.name);
        let owns = prior.is_some_and(|old| {
            old.rows
                .get(file)
                .is_some_and(|line| line.split(':').next() == Some(value.name.as_str()))
        });
        if let Some(old) = prior.filter(|old| !old.rows.is_empty()) {
            let old_value: Account = serde_json::from_value(old.input.clone())?;
            ensure!(
                old_value.name == value.name && old_value.allocation == value.allocation,
                "owned identity name and allocation cannot change without teardown"
            );
            ensure!(
                old.complete || old.input == *input,
                "pending identity update must complete before another update"
            );
        }
        if let Some(row) = existing {
            if let Some(id) = value.requested_id {
                ensure!(
                    row[2].parse::<u32>()? == id,
                    "existing account numeric identity conflicts"
                );
            }
            if operation == "principal" && value.allocation == "managed" && !owns {
                let (login, nologin) =
                    shells.context("managed principal requires pinned shell executables")?;
                let shell = principal_shell(&value, login, nologin)?;
                ensure!(
                    row[6] == shell
                        && row[5] == value.home_directory
                        && row[4] == value.description,
                    "existing principal login, home, or description differs from managed policy"
                );
            }
            if let Some(prior) = prior {
                if prior
                    .rows
                    .get(file)
                    .is_some_and(|line| line.split(':').next() == Some(value.name.as_str()))
                {
                    owned_state.rows = prior.rows.clone();
                }
            }
        } else {
            ensure!(
                value.allocation == "managed",
                "existing-only account does not exist"
            );
            let id = if owned_state.rows.is_empty() {
                numeric_id(&rows, value.requested_id)?
            } else {
                owned_state
                    .rows
                    .get(file)
                    .context("pending account ownership record lacks identity row")?
                    .split(':')
                    .nth(2)
                    .context("pending account has no numeric ID")?
                    .parse()?
            };
            if operation == "group" {
                owned_state
                    .rows
                    .insert("group".into(), format!("{}:x:{id}", value.name));
                owned_state
                    .rows
                    .insert("gshadow".into(), format!("{}:!:", value.name));
            } else {
                let group = value
                    .primary_group
                    .as_deref()
                    .context("managed principal requires a primary group")?;
                name(group)?;
                let groups = database(root, "group")?;
                let gid: u32 = lookup(&groups, group)?[2].parse()?;
                let (login, nologin) =
                    shells.context("managed principal requires pinned shell executables")?;
                for shell in [login, nologin] {
                    ensure!(
                        normalized_path(shell)?.starts_with("/nix/store"),
                        "shell is not an immutable store executable"
                    );
                }
                ensure!(
                    matches!(value.login_access.as_str(), "enabled" | "disabled"),
                    "invalid login policy"
                );
                normalized_home(&value.home_directory)?;
                ensure!(
                    !value.description.contains([':', '\n', '\r', '\0'])
                        && !value.home_directory.contains(':'),
                    "invalid account database field"
                );
                let shell = principal_shell(&value, login, nologin)?;
                owned_state.rows.insert(
                    "passwd".into(),
                    format!(
                        "{}:x:{id}:{gid}:{}:{}:{shell}",
                        value.name, value.description, value.home_directory
                    ),
                );
                owned_state
                    .rows
                    .insert("shadow".into(), format!("{}:!:0:0:99999:7:::", value.name));
            }
        }
        if owns && operation == "principal" && existing.is_some() {
            let row = existing.context("owned principal is missing during update")?;
            let id: u32 = row[2].parse()?;
            owned_state
                .rows
                .insert("passwd".into(), principal_row(root, &value, id, shells)?);
        }
        if operation == "principal" && value.allocation == "managed" {
            if let Some(group) = &value.primary_group {
                let groups = database(root, "group")?;
                if let Some(row) = existing.filter(|_| !owns) {
                    ensure!(
                        row[3] == lookup(&groups, group)?[2],
                        "existing principal primary group conflicts"
                    );
                }
            }
            for group in value.supplementary_groups {
                name(&group)?;
                wanted.insert((group, value.name.clone()));
            }
        }
    }
    let groups = database(root, "group")?;
    for pair in wanted {
        let row = lookup(&groups, &pair.0)?;
        if replace_membership
            || !members(row).contains(&pair.1)
            || prior.is_some_and(|old| old.additions.contains(&pair))
        {
            owned_state.additions.insert(pair);
        }
    }
    Ok(owned_state)
}

// Explicit shells are immutable inputs, never mutable host PATH selections.
// Disabled login ignores the override and retains the packaged nologin tool.
fn principal_shell<'a>(value: &'a Account, login: &'a str, nologin: &'a str) -> Result<&'a str> {
    ensure!(
        matches!(value.login_access.as_str(), "enabled" | "disabled"),
        "invalid login policy"
    );
    if let Some(shell) = &value.login_shell {
        let path = normalized_path(shell)?;
        let root = shell.split('/').nth(3).unwrap_or_default();
        ensure!(
            path.starts_with("/nix/store")
                && !shell.contains(':')
                && root.len() > 33
                && root.as_bytes()[32] == b'-'
                && root.as_bytes()[..32]
                    .iter()
                    .all(|byte| b"0123456789abcdfghijklmnpqrsvwxyz".contains(byte))
                && shell.split('/').count() >= 5,
            "explicit login shell is not a normalized immutable store executable"
        );
    }
    Ok(if value.login_access == "enabled" {
        value.login_shell.as_deref().unwrap_or(login)
    } else {
        nologin
    })
}

fn principal_row(
    root: &Path,
    value: &Account,
    id: u32,
    shells: Option<(&str, &str)>,
) -> Result<String> {
    let group = value
        .primary_group
        .as_deref()
        .context("managed principal requires primary group")?;
    let groups = database(root, "group")?;
    let gid: u32 = lookup(&groups, group)?[2].parse()?;
    let (login, nologin) = shells.context("managed principal requires pinned shells")?;
    for shell in [login, nologin] {
        ensure!(
            normalized_path(shell)?.starts_with("/nix/store"),
            "shell is not immutable"
        );
    }
    normalized_home(&value.home_directory)?;
    ensure!(
        !value.description.contains([':', '\n', '\r', '\0']) && !value.home_directory.contains(':'),
        "invalid account database field"
    );
    let shell = principal_shell(value, login, nologin)?;
    Ok(format!(
        "{}:x:{id}:{gid}:{}:{}:{shell}",
        value.name, value.description, value.home_directory
    ))
}

fn install_rows(root: &Path, owned_state: &OwnedState) -> Result<()> {
    for (file, line) in &owned_state.rows {
        let mut rows = database(root, file)?;
        let account = line.split(':').next().context("owned row lacks name")?;
        if let Some(row) = rows.iter_mut().find(|row| row[0] == account) {
            let actual = owned_row(file, row);
            ensure!(
                actual == *line || owned_state.previous_rows.get(file) == Some(&actual),
                "created account row has drifted"
            );
            if actual != *line {
                let suffix = if matches!(file.as_str(), "group" | "gshadow") {
                    format!(":{}", row[3])
                } else {
                    String::new()
                };
                *row = format!("{line}{suffix}")
                    .split(':')
                    .map(str::to_owned)
                    .collect();
                write_database(root, file, &rows)?;
            }
            continue;
        }
        let complete = if matches!(file.as_str(), "group" | "gshadow") {
            format!("{line}:")
        } else {
            line.clone()
        };
        rows.push(complete.split(':').map(str::to_owned).collect());
        write_database(root, file, &rows)?;
    }
    Ok(())
}

fn remove_rows(root: &Path, owned_state: &OwnedState) -> Result<()> {
    check_rows(root, owned_state)?;
    // Validate every row before deleting any account. Foreign memberships and
    // primary users keep a group alive, even if its original creator leaves.
    if let Some(principal) = owned_state.rows.get("passwd") {
        let account = principal
            .split(':')
            .next()
            .context("principal lacks name")?;
        ensure!(
            !database(root, "group")?
                .iter()
                .any(|row| members(row).contains(account))
                && !database(root, "gshadow")?
                    .iter()
                    .any(|row| members(row).contains(account)),
            "owned principal still has external group membership"
        );
    }
    if let Some(group) = owned_state.rows.get("group") {
        let account = group.split(':').next().context("group lacks name")?;
        let groups = database(root, "group")?;
        let shadow_groups = database(root, "gshadow")?;
        if let Ok(row) = lookup(&shadow_groups, account) {
            ensure!(
                members(row).is_empty(),
                "owned group still has external shadow members"
            );
        }
        if let Ok(row) = lookup(&groups, account) {
            ensure!(
                members(row).is_empty(),
                "owned group still has external members"
            );
            ensure!(
                !database(root, "passwd")?
                    .iter()
                    .any(|user| user[3] == row[2]),
                "owned group is still a primary group"
            );
        }
    }
    for (file, line) in &owned_state.rows {
        let account = line.split(':').next().context("owned row lacks name")?;
        let mut rows = database(root, file)?;
        rows.retain(|row| row[0] != account);
        write_database(root, file, &rows)?;
    }
    Ok(())
}

/// Converges or observes a checked native local identity operation.
///
/// # Errors
/// Returns an error for missing existing accounts, identity conflicts, database drift, or failed ownership record and account writes.
pub(super) fn execute(
    invocation: &Invocation,
    action: &str,
    operation: &str,
    shells: Option<(&str, &str)>,
) -> Result<Value> {
    execute_at(Path::new("/etc"), invocation, action, operation, shells)
}

fn execute_at(
    root: &Path,
    invocation: &Invocation,
    action: &str,
    operation: &str,
    shells: Option<(&str, &str)>,
) -> Result<Value> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.join(".pwd.lock"))?;
    rustix::fs::fcntl_lock(&lock, rustix::fs::FlockOperation::LockExclusive)?;
    let path = state_path(invocation, "identity");
    let prior: Option<OwnedState> = read_regular(&path, 1_048_576)?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()?;
    if let Some(old) = &prior {
        ensure!(
            old.owner == invocation.id && old.operation == operation,
            "identity ownership record differs"
        );
        check_rows(root, old)?;
        validate_replacement_state(root, old)?;
        ensure!(
            !old.replacement
                .as_ref()
                .is_some_and(|replacement| replacement.restoring)
                || invocation.action == Action::Remove,
            "membership restoration must complete before another update",
        );
        if old.revision != invocation.revision {
            ensure!(
                action != "remove"
                    && invocation
                        .previous
                        .as_ref()
                        .is_some_and(|previous| previous.revision == old.revision
                            && previous.input == old.input),
                "identity update lacks its exact retained previous authority"
            );
        }
    }
    if action == "remove" {
        if let Some(mut old) = prior {
            if let Some(replacement) = &mut old.replacement {
                require_managed_group(
                    root,
                    path.parent().context("identity state lacks parent")?,
                    &replacement.group,
                )?;
                // Teardown can be interrupted between group and gshadow writes.
                // Persist authority for both the owned target and original rows.
                replacement.restoring = true;
                atomic_write(&path, &serde_json::to_vec(&old)?, 0o600)?;
                let replacement = old
                    .replacement
                    .as_ref()
                    .context("missing restoration ownership record")?;
                write_membership_snapshot(root, &replacement.group, &replacement.original_members)?;
            } else {
                reconcile_members(root, &BTreeSet::new(), &old.additions)?;
            }
            remove_rows(root, &old)?;
            fs::remove_file(path)?;
        }
        return Ok(json!({}));
    }
    if action == "observe" && prior.is_none() && invocation.action == Action::Remove {
        return Ok(json!({"status":"absent"}));
    }
    let mut next = desired(root, &invocation.input, operation, prior.as_ref(), shells)?;
    next.owner = invocation.id.clone();
    next.revision = invocation.revision.clone();
    if operation == "membership" {
        let input: Membership = serde_json::from_value(invocation.input.clone())?;
        let replacing = input.mode == "replace";
        if let Some(old) = &prior {
            ensure!(
                old.replacement.is_some() == replacing,
                "membership mode cannot change under an owned lease"
            );
        }
        if replacing {
            require_managed_group(
                root,
                path.parent().context("identity state lacks parent")?,
                &input.group,
            )?;
            next.replacement = Some(
                if let Some(old) = prior.as_ref().and_then(|old| old.replacement.as_ref()) {
                    ensure!(
                        old.group == input.group,
                        "replacement group cannot change under an owned lease"
                    );
                    let mut replacement = old.clone();
                    replacement.previous_members = membership_snapshot(root, &input.group)?;
                    replacement
                } else {
                    let original = membership_snapshot(root, &input.group)?;
                    MembershipReplacement {
                        group: input.group,
                        original_members: original.clone(),
                        previous_members: original,
                        restoring: false,
                    }
                },
            );
        }
    }
    let outputs = if operation == "membership" {
        json!({"resource":format!("identity:membership:{}",super::key(&invocation.id))})
    } else {
        let value: Account = serde_json::from_value(invocation.input.clone())?;
        json!({"name":value.name,"resource":format!("identity:{operation}:{}",value.name)})
    };
    if action == "observe" {
        let current = prior.as_ref().is_some_and(|old| {
            old.complete && old.revision == invocation.revision && old.input == invocation.input
        }) && check_rows(root, &next)?
            && memberships_current(root, &next.additions)?
            && replacement_state_current(root, &next)?;
        return Ok(if current {
            json!({"status":"current","outputs":outputs})
        } else {
            json!({"status":"retry-safe"})
        });
    }
    // Preserve all prior additions until both database writes have completed;
    // an interrupted replacement can therefore remove the old owned delta.
    let previous = prior
        .as_ref()
        .map(|old| old.additions.clone())
        .unwrap_or_default();
    let desired_additions = next.additions.clone();
    if let Some(old) = &prior {
        next.previous_rows = if old.complete {
            old.rows.clone()
        } else {
            old.previous_rows.clone()
        };
    }
    next.additions.extend(previous.iter().cloned());
    atomic_write(&path, &serde_json::to_vec(&next)?, 0o600)?;
    install_rows(root, &next)?;
    if let Some(replacement) = &next.replacement {
        let target = replacement_target(&next)?;
        let desired = replacement
            .original_members
            .keys()
            .map(|file| (file.clone(), target.clone()))
            .collect();
        write_membership_snapshot(root, &replacement.group, &desired)?;
    } else {
        reconcile_members(root, &desired_additions, &previous)?;
    }
    next.additions = desired_additions;
    next.complete = true;
    next.previous_rows.clear();
    if let Some(replacement) = &mut next.replacement {
        replacement.previous_members.clear();
    }
    atomic_write(&path, &serde_json::to_vec(&next)?, 0o600)?;
    Ok(outputs)
}

#[cfg(test)]
mod tests;
