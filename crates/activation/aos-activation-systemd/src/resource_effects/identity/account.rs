//! Managed and existing principal/group row derivation and policy validation.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::resource_effects::normalized_path;

use super::OwnedState;
use super::db::{database, lookup, name, numeric_id};

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Account {
    pub(super) name: String,
    #[serde(default = "managed")]
    pub(super) allocation: String,
    #[serde(default)]
    pub(super) requested_id: Option<u32>,
    #[serde(default)]
    pub(super) primary_group: Option<String>,
    #[serde(default)]
    pub(super) supplementary_groups: Vec<String>,
    #[serde(default = "disabled")]
    pub(super) login_access: String,
    #[serde(default)]
    pub(super) login_shell: Option<String>,
    #[serde(default = "home")]
    pub(super) home_directory: String,
    #[serde(default)]
    pub(super) description: String,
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

pub(super) fn desired_account(
    root: &Path,
    input: &Value,
    operation: &str,
    prior: Option<&OwnedState>,
    shells: Option<(&str, &str)>,
    owned_state: &mut OwnedState,
) -> Result<BTreeSet<(String, String)>> {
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
        validate_existing_account_row(&value, operation, row, owns, prior, shells, owned_state)?;
    } else {
        build_new_account_rows(root, &value, operation, file, &rows, shells, owned_state)?;
    }

    if owns && operation == "principal" && existing.is_some() {
        let row = existing.context("owned principal is missing during update")?;
        let id: u32 = row[2].parse()?;
        owned_state
            .rows
            .insert("passwd".into(), principal_row(root, &value, id, shells)?);
    }

    let mut wanted = BTreeSet::new();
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
    Ok(wanted)
}

fn validate_existing_account_row(
    value: &Account,
    operation: &str,
    row: &[String],
    owns: bool,
    prior: Option<&OwnedState>,
    shells: Option<(&str, &str)>,
    owned_state: &mut OwnedState,
) -> Result<()> {
    let file = if operation == "group" {
        "group"
    } else {
        "passwd"
    };
    if let Some(id) = value.requested_id {
        ensure!(
            row[2].parse::<u32>()? == id,
            "existing account numeric identity conflicts"
        );
    }
    if operation == "principal" && value.allocation == "managed" && !owns {
        let (login, nologin) =
            shells.context("managed principal requires pinned shell executables")?;
        let shell = principal_shell(value, login, nologin)?;
        ensure!(
            row[6] == shell && row[5] == value.home_directory && row[4] == value.description,
            "existing principal login, home, or description differs from managed policy"
        );
    }
    if let Some(prior) = prior
        && prior
            .rows
            .get(file)
            .is_some_and(|line| line.split(':').next() == Some(value.name.as_str()))
    {
        owned_state.rows = prior.rows.clone();
    }
    Ok(())
}

fn build_new_account_rows(
    root: &Path,
    value: &Account,
    operation: &str,
    file: &str,
    rows: &[Vec<String>],
    shells: Option<(&str, &str)>,
    owned_state: &mut OwnedState,
) -> Result<()> {
    ensure!(
        value.allocation == "managed",
        "existing-only account does not exist"
    );
    let id = if owned_state.rows.is_empty() {
        numeric_id(rows, value.requested_id)?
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
        return Ok(());
    }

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
    let shell = principal_shell(value, login, nologin)?;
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
    Ok(())
}

// Explicit shells are immutable inputs, never mutable host PATH selections.
// Disabled login ignores the override and retains the packaged nologin tool.
fn principal_shell<'a>(value: &'a Account, login: &'a str, nologin: &'a str) -> Result<&'a str> {
    ensure!(
        matches!(value.login_access.as_str(), "enabled" | "disabled"),
        "invalid login policy"
    );
    if let Some(shell) = &value.login_shell {
        let _path = normalized_path(shell)?;
        ensure!(
            !shell.contains(':') && aos_core::nix_base32::validate_store_subpath(shell),
            "explicit login shell is not a normalized immutable store executable"
        );
    }
    Ok(if value.login_access == "enabled" {
        value.login_shell.as_deref().unwrap_or(login)
    } else {
        nologin
    })
}

pub(super) fn principal_row(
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
