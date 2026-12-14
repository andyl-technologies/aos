//! Establishes local accounts and owned additive or replacement memberships.
//!
//! Ownership records retain exact created database rows and membership deltas. Existing
//! accounts are never adopted for deletion. The standard password-database lock
//! serializes edits with system account tools; pending ownership records precede writes.

mod account;
mod db;
mod membership;
mod restore;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::Observation;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{atomic_write, normalized_path, read_regular, state_path};

pub use restore::restore;

use account::{Account, desired_account, principal_row};
use db::{check_rows, database, install_rows, lookup, members, name, remove_rows, write_database};
#[cfg(test)]
use membership::managed_group_current;
use membership::{
    Membership, MembershipReplacement, desired_membership, membership_snapshot,
    memberships_current, reconcile_members, replacement_state_current, replacement_target,
    require_managed_group, validate_replacement_state, write_membership_snapshot,
};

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
    if operation != "membership"
        && let Some(old) = prior.filter(|old| old.input == *input)
    {
        owned_state.rows = old.rows.clone();
    }

    let (wanted, replace_membership) = if operation == "membership" {
        desired_membership(root, input)?
    } else {
        let wanted = desired_account(root, input, operation, prior, shells, &mut owned_state)?;
        (wanted, false)
    };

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
    let _lock = lock_password_database(root)?;
    let path = state_path(invocation, "identity");
    let prior = load_and_validate_prior(root, &path, invocation, action, operation)?;

    if action == "remove" {
        return execute_remove(root, &path, prior);
    }
    if action == "observe" && prior.is_none() && invocation.action == Action::Remove {
        return Ok(Observation::Absent.into_wire_json());
    }

    let next = prepare_desired_state(root, &path, invocation, operation, prior.as_ref(), shells)?;
    let outputs = build_outputs(invocation, operation)?;

    if action == "observe" {
        return execute_observe(root, invocation, prior.as_ref(), &next, outputs);
    }

    execute_apply(root, &path, prior.as_ref(), next, outputs)
}

fn lock_password_database(root: &Path) -> Result<fs::File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.join(".pwd.lock"))?;
    rustix::fs::fcntl_lock(&lock, rustix::fs::FlockOperation::LockExclusive)?;
    Ok(lock)
}

fn load_and_validate_prior(
    root: &Path,
    path: &Path,
    invocation: &Invocation,
    action: &str,
    operation: &str,
) -> Result<Option<OwnedState>> {
    let prior: Option<OwnedState> = read_regular(path, 1_048_576)?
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
                    && invocation.previous.as_ref().is_some_and(|previous| {
                        previous.revision == old.revision && previous.input == old.input
                    }),
                "identity update lacks its exact retained previous authority"
            );
        }
    }
    Ok(prior)
}

fn execute_remove(root: &Path, path: &Path, prior: Option<OwnedState>) -> Result<Value> {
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
            atomic_write(path, &serde_json::to_vec(&old)?, 0o600)?;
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
    Ok(json!({}))
}

fn prepare_desired_state(
    root: &Path,
    path: &Path,
    invocation: &Invocation,
    operation: &str,
    prior: Option<&OwnedState>,
    shells: Option<(&str, &str)>,
) -> Result<OwnedState> {
    let mut next = desired(root, &invocation.input, operation, prior, shells)?;
    next.owner = invocation.id.clone();
    next.revision = invocation.revision.clone();
    if operation == "membership" {
        let input: Membership = serde_json::from_value(invocation.input.clone())?;
        let replacing = input.mode == "replace";
        if let Some(old) = prior {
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
                if let Some(old) = prior.and_then(|old| old.replacement.as_ref()) {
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
    Ok(next)
}

fn build_outputs(invocation: &Invocation, operation: &str) -> Result<Value> {
    if operation == "membership" {
        Ok(json!({"resource": format!("identity:membership:{}", super::key(&invocation.id))}))
    } else {
        let value: Account = serde_json::from_value(invocation.input.clone())?;
        Ok(json!({"name": value.name, "resource": format!("identity:{operation}:{}", value.name)}))
    }
}

fn execute_observe(
    root: &Path,
    invocation: &Invocation,
    prior: Option<&OwnedState>,
    next: &OwnedState,
    outputs: Value,
) -> Result<Value> {
    let current = prior.is_some_and(|old| {
        old.complete && old.revision == invocation.revision && old.input == invocation.input
    }) && check_rows(root, next)?
        && memberships_current(root, &next.additions)?
        && replacement_state_current(root, next)?;
    let observation = if current {
        Observation::Current(outputs)
    } else {
        Observation::RetrySafe
    };
    Ok(observation.into_wire_json())
}

fn execute_apply(
    root: &Path,
    path: &Path,
    prior: Option<&OwnedState>,
    mut next: OwnedState,
    outputs: Value,
) -> Result<Value> {
    // Preserve all prior additions until both database writes have completed;
    // an interrupted replacement can therefore remove the old owned delta.
    let previous = prior.map(|old| old.additions.clone()).unwrap_or_default();
    let desired_additions = next.additions.clone();
    if let Some(old) = prior {
        next.previous_rows = if old.complete {
            old.rows.clone()
        } else {
            old.previous_rows.clone()
        };
    }
    next.additions.extend(previous.iter().cloned());
    atomic_write(path, &serde_json::to_vec(&next)?, 0o600)?;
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
    atomic_write(path, &serde_json::to_vec(&next)?, 0o600)?;
    Ok(outputs)
}
