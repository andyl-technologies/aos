//! Reads, validates, and atomically updates local Unix account databases.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, ensure};

use crate::resource_effects::{atomic_write, read_regular};

use super::OwnedState;

const LIMIT: u64 = 16_777_216;

pub(super) fn name(value: &str) -> Result<()> {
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

pub(super) fn database(root: &Path, file: &str) -> Result<Vec<Vec<String>>> {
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

pub(super) fn write_database(root: &Path, file: &str, rows: &[Vec<String>]) -> Result<()> {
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

pub(super) fn lookup<'a>(rows: &'a [Vec<String>], account: &str) -> Result<&'a Vec<String>> {
    rows.iter()
        .find(|row| row[0] == account)
        .context("required local account does not exist")
}

pub(super) fn members(row: &[String]) -> BTreeSet<String> {
    row[3]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn owned_row(file: &str, row: &[String]) -> String {
    if matches!(file, "group" | "gshadow") {
        row[..3].join(":")
    } else {
        row.join(":")
    }
}

pub(super) fn check_rows(root: &Path, owned_state: &OwnedState) -> Result<bool> {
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

pub(super) fn numeric_id(rows: &[Vec<String>], requested: Option<u32>) -> Result<u32> {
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

pub(super) fn install_rows(root: &Path, owned_state: &OwnedState) -> Result<()> {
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

pub(super) fn remove_rows(root: &Path, owned_state: &OwnedState) -> Result<()> {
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
