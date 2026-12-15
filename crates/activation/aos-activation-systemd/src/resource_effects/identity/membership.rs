//! Additive and replacement group membership reconciliation and ownership checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::resource_effects::{key, read_regular};

use super::OwnedState;
use super::db::{check_rows, database, lookup, members, name, write_database};

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Membership {
    pub(super) group: String,
    pub(super) members: Vec<String>,
    #[serde(default = "add_mode")]
    pub(super) mode: String,
}

fn add_mode() -> String {
    "add".into()
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MembershipReplacement {
    pub(super) group: String,
    pub(super) original_members: BTreeMap<String, BTreeSet<String>>,
    pub(super) previous_members: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub(super) restoring: bool,
}

pub(super) fn reconcile_members(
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

pub(super) fn memberships_current(
    root: &Path,
    additions: &BTreeSet<(String, String)>,
) -> Result<bool> {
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

pub(super) fn membership_snapshot(
    root: &Path,
    group: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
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

pub(super) fn replacement_target(owned_state: &OwnedState) -> Result<BTreeSet<String>> {
    let input: Membership = serde_json::from_value(owned_state.input.clone())?;
    ensure!(
        input.mode == "replace",
        "replacement ownership record has additive input"
    );
    Ok(input.members.into_iter().collect())
}

pub(super) fn replacement_state_current(root: &Path, owned_state: &OwnedState) -> Result<bool> {
    let Some(replacement) = &owned_state.replacement else {
        return Ok(true);
    };
    let target = replacement_target(owned_state)?;
    Ok(membership_snapshot(root, &replacement.group)?
        .values()
        .all(|names| names == &target))
}

pub(super) fn validate_replacement_state(root: &Path, owned_state: &OwnedState) -> Result<()> {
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

pub(super) fn write_membership_snapshot(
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
pub(super) fn managed_group_current(
    root: &Path,
    group: &str,
    owned_state: &OwnedState,
) -> Result<bool> {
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

pub(super) fn require_managed_group(
    root: &Path,
    state_directory: &Path,
    group: &str,
) -> Result<()> {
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
                == Some(format!("{}-identity.json", key(&owned_state.owner)).as_str()),
            "identity ownership record filename differs from its owner"
        );
        if managed_group_current(root, group, &owned_state)? {
            return Ok(());
        }
    }
    anyhow::bail!("replacement membership requires an owned managed group")
}

pub(super) fn desired_membership(
    root: &Path,
    input: &Value,
) -> Result<(BTreeSet<(String, String)>, bool)> {
    let value: Membership = serde_json::from_value(input.clone())?;
    name(&value.group)?;
    ensure!(
        matches!(value.mode.as_str(), "add" | "replace"),
        "unsupported membership mode"
    );
    let replace_membership = value.mode == "replace";
    lookup(&database(root, "group")?, &value.group)?;
    let mut wanted = BTreeSet::new();
    for principal in value.members {
        name(&principal)?;
        lookup(&database(root, "passwd")?, &principal)?;
        wanted.insert((value.group.clone(), principal));
    }
    Ok((wanted, replace_membership))
}
