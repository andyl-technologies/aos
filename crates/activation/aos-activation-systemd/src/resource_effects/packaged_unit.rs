//! Installs an immutable upstream unit and an owned augmentation without starting it.
//!
//! A private ownership record records both definitions before replacing files. A reference
//! operation never stops a template's instances or removes another owner's drop-ins.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::Observation;
use aos_systemd_client::PinnedSystemdManager;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::fs;

use super::{atomic_write, normalized_path, read_regular, reject_symlink_ancestors, state_path};

const UNIT_ROOT: &str = "/etc/systemd/system";
const LIMIT: u64 = 262_144;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    source: String,
    activation: String,
    accepted_exit_statuses: Vec<u8>,
    search_path: Vec<String>,
    reload_triggers: Vec<String>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    unit: String,
    contents: Vec<u8>,
    drop_in: Vec<u8>,
    revision: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    owner: String,
    desired: Definition,
    previous: Option<Definition>,
    complete: bool,
}

async fn definition(invocation: &Invocation) -> Result<Definition> {
    let input: Input = serde_json::from_value(invocation.input.clone())?;
    ensure!(
        input.activation == "reference",
        "only reference activation is supported"
    );
    let source = normalized_path(&input.source)?;
    ensure!(
        input.source.starts_with("/nix/store/"),
        "unit source must be immutable"
    );
    let unit = source
        .file_name()
        .and_then(|name| name.to_str())
        .context("unit source has no UTF-8 basename")?;
    ensure!(
        unit.ends_with(".service")
            && unit.len() <= 255
            && unit
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@:".contains(&byte)),
        "invalid packaged service basename"
    );
    let source_path = source.to_path_buf();
    let max_bytes = usize::try_from(LIMIT).unwrap_or(usize::MAX);
    let contents = tokio::task::spawn_blocking(move || {
        aos_fs::read_regular(&source_path, aos_fs::RegularReadOptions::follow(max_bytes))
    })
    .await
    .context("joining packaged unit source read task")?
    .map_err(|error| match error {
        aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("unit source is oversized or contains NUL")
        }
        other => anyhow::Error::new(other).context("reading packaged unit source"),
    })?;
    ensure!(
        !contents.contains(&0),
        "unit source is oversized or contains NUL"
    );
    std::str::from_utf8(&contents)?;
    let mut drop_in = String::from("[Service]\n");
    if !input.accepted_exit_statuses.is_empty() {
        drop_in.push_str("SuccessExitStatus=\nSuccessExitStatus=");
        drop_in.push_str(
            &input
                .accepted_exit_statuses
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(" "),
        );
        drop_in.push('\n');
    }
    if !input.search_path.is_empty() {
        drop_in.push_str("ExecSearchPath=\nExecSearchPath=");
        for (index, directory) in input.search_path.iter().enumerate() {
            normalized_path(directory)?;
            ensure!(
                directory.starts_with("/nix/store/")
                    && !directory.contains([':', ' ', '\t', '%', '"', '\\']),
                "search directory is not an immutable unambiguous path"
            );
            if index > 0 {
                drop_in.push(':');
            }
            drop_in.push_str(directory);
        }
        drop_in.push('\n');
    }
    for trigger in &input.reload_triggers {
        normalized_path(trigger)?;
    }
    // Trigger references contribute to the admitted revision, even when they
    // are not systemd directives. A changed trigger repeats daemon-reload.
    Ok(Definition {
        unit: unit.into(),
        contents,
        drop_in: drop_in.into_bytes(),
        revision: invocation.revision.clone(),
    })
}

fn paths(definition: &Definition) -> (PathBuf, PathBuf) {
    let root = Path::new(UNIT_ROOT);
    (
        root.join(&definition.unit),
        root.join(format!("{}.d", definition.unit))
            .join("90-aos-packaged-unit.conf"),
    )
}

fn owned_or_missing(
    path: &Path,
    desired: &[u8],
    previous: Option<&[u8]>,
) -> Result<Option<Vec<u8>>> {
    let actual = read_regular(path, LIMIT)?;
    if let Some(bytes) = &actual {
        ensure!(
            bytes == desired || previous.is_some_and(|old| bytes == old),
            "packaged unit file differs from ownership record"
        );
    }
    Ok(actual)
}

fn check(owned_state: &OwnedState) -> Result<bool> {
    let (unit, drop_in) = paths(&owned_state.desired);
    let current_unit = owned_or_missing(
        &unit,
        &owned_state.desired.contents,
        owned_state
            .previous
            .as_ref()
            .map(|old| old.contents.as_slice()),
    )?;
    let current_drop = owned_or_missing(
        &drop_in,
        &owned_state.desired.drop_in,
        owned_state
            .previous
            .as_ref()
            .map(|old| old.drop_in.as_slice()),
    )?;
    Ok(
        current_unit.as_deref() == Some(owned_state.desired.contents.as_slice())
            && current_drop.as_deref() == Some(owned_state.desired.drop_in.as_slice()),
    )
}

async fn directory(path: &Path) -> Result<()> {
    reject_symlink_ancestors(&path.join("entry"))?;
    fs::create_dir_all(path).await?;
    ensure!(
        fs::symlink_metadata(path).await?.is_dir(),
        "unit directory is not real"
    );
    Ok(())
}

/// Converges an upstream template reference while preserving its original body.
///
/// # Errors
/// Returns an error for invalid immutable sources, foreign files, interrupted
/// changes to a different resource, or failed manager reloads.
pub(super) async fn execute(invocation: &Invocation, action: &str) -> Result<Value> {
    let desired = definition(invocation).await?;
    let path = state_path(invocation, "packaged-unit");
    let previous: Option<OwnedState> = read_regular(&path, 1_048_576)?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()?;
    if let Some(owned_state) = &previous {
        ensure!(
            owned_state.owner == invocation.id && owned_state.desired.unit == desired.unit,
            "packaged unit ownership or basename changed"
        );
        check(owned_state)?;
    } else {
        let (unit, drop_in) = paths(&desired);
        ensure!(
            read_regular(&unit, LIMIT)?.is_none() && read_regular(&drop_in, LIMIT)?.is_none(),
            "packaged unit exists without ownership record"
        );
    }
    if action == "observe" {
        let observation = match &previous {
            None if invocation.action == Action::Remove => Observation::Absent,
            Some(owned_state)
                if invocation.action == Action::Apply
                    && owned_state.complete
                    && owned_state.desired == desired
                    && check(owned_state)? =>
            {
                Observation::Current(json!({"resource": desired.unit}))
            }
            _ => Observation::RetrySafe,
        };
        return Ok(observation.into_wire_json());
    }
    let manager = PinnedSystemdManager::connect().await?;
    if action == "remove" {
        if let Some(owned_state) = previous {
            let (unit, drop_in) = paths(&owned_state.desired);
            for file in [unit, drop_in] {
                if read_regular(&file, LIMIT)?.is_some() {
                    fs::remove_file(file).await?;
                }
            }
            manager.daemon_reload().await?;
            fs::remove_file(path).await?;
        }
        return Ok(json!({}));
    }
    let mut owned_state = match previous {
        Some(owned_state) if owned_state.desired == desired => owned_state,
        Some(owned_state) => {
            ensure!(
                owned_state.previous.is_none() && owned_state.complete,
                "finish prior packaged unit update first"
            );
            OwnedState {
                owner: invocation.id.clone(),
                desired: desired.clone(),
                previous: Some(owned_state.desired),
                complete: false,
            }
        }
        None => OwnedState {
            owner: invocation.id.clone(),
            desired: desired.clone(),
            previous: None,
            complete: false,
        },
    };
    atomic_write(&path, &serde_json::to_vec(&owned_state)?, 0o600)?;
    let (unit, drop_in) = paths(&desired);
    directory(Path::new(UNIT_ROOT)).await?;
    directory(drop_in.parent().context("drop-in has no parent")?).await?;
    atomic_write(&unit, &desired.contents, 0o644)?;
    atomic_write(&drop_in, &desired.drop_in, 0o644)?;
    manager.daemon_reload().await?;
    owned_state.complete = true;
    owned_state.previous = None;
    atomic_write(&path, &serde_json::to_vec(&owned_state)?, 0o600)?;
    Ok(json!({"resource":desired.unit}))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn partial_replacement_accepts_only_the_two_recorded_definitions() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("unit");
        fs::write(&path, b"old").unwrap();
        assert!(owned_or_missing(&path, b"new", Some(b"old")).is_ok());
        fs::write(&path, b"foreign").unwrap();
        assert!(owned_or_missing(&path, b"new", Some(b"old")).is_err());
    }
}
