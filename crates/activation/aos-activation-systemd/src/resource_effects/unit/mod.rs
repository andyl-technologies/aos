//! Realizes mount, swap, timer, and package slice units with pinned manager jobs.
//!
//! Private JSON ownership records retain both sides of interrupted transitions:
//!
//! ```json
//! {"owner":"effect-id","desired":{"unit":"dev-swap.swap","text":"...",
//! "target":"swap.target","enabled":true,"revision":"sha256:...",
//! "swap_source":"/dev/swap","trigger":null},"retiring":null,"complete":true}
//! ```

mod dbus;
mod observe;
#[cfg(all(test, feature = "systemd-parser-tests"))]
mod parser_tests;
mod render;
mod resource_group;
#[cfg(test)]
mod tests;

#[cfg(test)]
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::Observation;
use aos_fs::{AtomicWriteOptions, OverwritePolicy, sync_directory, write_atomic};
use aos_systemd_client::PinnedSystemdManager;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{atomic_write, private_directory, read_regular, state_path};

pub use resource_group::render_resource_groups;

use dbus::{
    check_link, image_manager_owned, manager_absent, optional_mount_source_missing, owned_file,
    owned_identity, resource_converged, retire,
};
use observe::observe;
use render::{
    Definition, ResourceGroup, UNIT_ROOT, definition, link_path, resource_group_name,
    resource_outputs, scalar, unit_path,
};

#[cfg(test)]
use dbus::owned_file_at;
#[cfg(test)]
use render::{definition_for, path_unit, revision_uri};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    owner: String,
    desired: Definition,
    retiring: Option<Definition>,
    complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image: Option<resource_group::AdoptedImageAlias>,
}

/// Converges or observes one exact owned unit through a pinned manager.
///
/// # Errors
/// Returns an error for malformed inputs, foreign resource state, lost manager
/// identity, or unsuccessful unit jobs.
pub(super) async fn execute(invocation: &Invocation, action: &str, ability: &str) -> Result<Value> {
    let desired = definition(invocation, ability)?;
    let path = state_path(invocation, "unit");
    let previous: Option<OwnedState> = read_regular(&path, 1_048_576)?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()?;
    if let Some(owned_state) = &previous {
        ensure!(
            owned_state.owner == invocation.id,
            "unit ownership record owner differs"
        );
    }

    let manager = PinnedSystemdManager::connect().await?;
    let group = if ability == "resourceGroup" {
        Some(serde_json::from_value::<ResourceGroup>(
            invocation.input.clone(),
        )?)
    } else {
        None
    };
    let seed = group.as_ref().map(resource_group::seed_text).transpose()?;
    let initial_image = verify_image_alias_context(
        &manager,
        invocation,
        action,
        &desired,
        previous.as_ref(),
        group.as_ref(),
        seed.as_deref(),
    )
    .await?;

    if action == "observe" {
        if initial_image.is_some()
            || previous
                .as_ref()
                .is_some_and(|owned_state| owned_state.image.is_some())
        {
            return Ok(Observation::RetrySafe.into_wire_json());
        }
        return Ok(
            match observe(&manager, invocation, &desired, previous.as_ref()).await {
                Ok(observation) => observation.into_wire_json(),
                Err(_) => Observation::Indeterminate.into_wire_json(),
            },
        );
    }
    if action == "remove" {
        return execute_remove(&manager, &path, &desired, previous, seed.as_deref()).await;
    }

    if let Some(trigger) = &desired.trigger {
        // A deferred service result is canonical; aliases must not redirect a timer.
        manager.unit_identity(trigger).await?;
    }
    let parent = path.parent().context("ownership record has no parent")?;
    private_directory(parent)?;

    let mut owned_state =
        prepare_owned_state(&manager, invocation, &desired, previous, initial_image).await?;
    converge_unit(&manager, &path, &desired, &mut owned_state, seed.as_deref()).await
}

async fn verify_image_alias_context(
    manager: &PinnedSystemdManager,
    invocation: &Invocation,
    action: &str,
    desired: &Definition,
    previous: Option<&OwnedState>,
    group: Option<&ResourceGroup>,
    seed: Option<&str>,
) -> Result<Option<resource_group::AdoptedImageAlias>> {
    if let Some(owned_state) = previous
        && let Some(image) = &owned_state.image
    {
        ensure!(
            !owned_state.complete
                && owned_state.retiring.is_none()
                && owned_state.desired == *desired
                && group.is_some_and(|input| input.bootstrap),
            "finish pending image group conversion before changing policy"
        );
        resource_group::alias_at(
            &unit_path(desired),
            image,
            seed.context("adopted image alias is not a group")?,
            &desired.text,
            resource_group::read_member,
        )?;
    }

    let initial_image = if previous.is_none()
        && action != "remove"
        && invocation.action == Action::Apply
    {
        group
            .map(|input| {
                resource_group::initial_at(&unit_path(desired), input, resource_group::read_member)
            })
            .transpose()?
            .flatten()
    } else {
        None
    };

    if initial_image.is_some() || previous.is_some_and(|owned_state| owned_state.image.is_some()) {
        image_manager_owned(manager, desired).await?;
    }

    Ok(initial_image)
}

async fn execute_remove(
    manager: &PinnedSystemdManager,
    path: &Path,
    desired: &Definition,
    previous: Option<OwnedState>,
    seed: Option<&str>,
) -> Result<Value> {
    let Some(owned_state) = previous else {
        ensure!(
            read_regular(&unit_path(desired), 262_144)?.is_none() && !check_link(desired).await?,
            "resource exists without ownership record"
        );
        ensure!(
            manager_absent(manager, desired).await?,
            "manager resource exists without ownership record"
        );
        return Ok(json!({}));
    };

    if let Some(image) = &owned_state.image {
        let enabled = check_link(desired).await?;
        let identity = image_manager_owned(manager, desired).await?;
        let job = manager.stop_unit_exact(&desired.unit, &identity).await?;
        ensure!(job.result.is_done(), "image group stop failed");
        if resource_group::alias_at(
            &unit_path(desired),
            image,
            seed.context("missing group seed")?,
            &desired.text,
            resource_group::read_member,
        )? || owned_file(desired)?
        {
            tokio::fs::remove_file(unit_path(desired)).await?;
        }
        if enabled {
            tokio::fs::remove_file(link_path(desired)).await?;
        }
        sync_directory(Path::new(UNIT_ROOT))?;
        manager.daemon_reload().await?;
        tokio::fs::remove_file(path).await?;
        return Ok(json!({}));
    }

    if let Some(retiring) = &owned_state.retiring {
        retire(manager, retiring).await?;
    }
    retire(manager, &owned_state.desired).await?;
    tokio::fs::remove_file(path).await?;
    Ok(json!({}))
}

async fn prepare_owned_state(
    manager: &PinnedSystemdManager,
    invocation: &Invocation,
    desired: &Definition,
    previous: Option<OwnedState>,
    initial_image: Option<resource_group::AdoptedImageAlias>,
) -> Result<OwnedState> {
    match previous {
        Some(owned_state) if owned_state.desired == *desired => Ok(owned_state),
        Some(owned_state) => {
            ensure!(
                owned_state.retiring.is_none(),
                "finish interrupted prior transition before changing desired state"
            );
            Ok(OwnedState {
                owner: invocation.id.clone(),
                desired: desired.clone(),
                retiring: Some(owned_state.desired),
                complete: false,
                image: None,
            })
        }
        None => {
            if initial_image.is_none() {
                ensure!(
                    read_regular(&unit_path(desired), 262_144)?.is_none()
                        && !check_link(desired).await?,
                    "resource name is already owned"
                );
                ensure!(
                    manager_absent(manager, desired).await?,
                    "manager resource is already owned"
                );
            } else {
                ensure!(
                    !check_link(desired).await?,
                    "image group has unowned enablement"
                );
            }
            Ok(OwnedState {
                owner: invocation.id.clone(),
                desired: desired.clone(),
                retiring: None,
                complete: false,
                image: initial_image,
            })
        }
    }
}

async fn converge_unit(
    manager: &PinnedSystemdManager,
    path: &Path,
    desired: &Definition,
    owned_state: &mut OwnedState,
    seed: Option<&str>,
) -> Result<Value> {
    atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    if let Some(image) = &owned_state.image
        && resource_group::alias_at(
            &unit_path(desired),
            image,
            seed.context("missing group seed")?,
            &desired.text,
            resource_group::read_member,
        )?
    {
        // The adopted alias is recorded durably before the alias disappears. A crash
        // in this gap is recoverable; installing uses no-clobber below.
        tokio::fs::remove_file(unit_path(desired)).await?;
        sync_directory(Path::new(UNIT_ROOT))?;
    }
    if let Some(retiring) = &owned_state.retiring {
        retire(manager, retiring).await?;
        owned_state.retiring = None;
        atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    }

    if !owned_file(desired)? {
        write_atomic(
            &unit_path(desired),
            desired.text.as_bytes(),
            AtomicWriteOptions::new()
                .mode(0o644)
                .overwrite(OverwritePolicy::FailIfExists),
        )?;
    }

    let enabled = check_link(desired).await?;
    if desired.enabled && !enabled {
        tokio::fs::create_dir_all(link_path(desired).parent().context("link parent missing")?)
            .await?;
        tokio::fs::symlink(unit_path(desired), link_path(desired)).await?;
    } else if !desired.enabled && enabled {
        tokio::fs::remove_file(link_path(desired)).await?;
    }

    manager.daemon_reload().await?;
    manager.load_unit(&desired.unit).await?;
    let identity = owned_identity(manager, desired).await?;
    if owned_state.image.take().is_some() {
        sync_directory(Path::new(UNIT_ROOT))?;
        atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    }

    let source_missing = optional_mount_source_missing(desired)?;
    let job = if desired.enabled && !source_missing {
        Some(
            manager
                .start_unit_exact_revision(&desired.unit, &identity, &desired.revision)
                .await?,
        )
    } else if !desired.enabled {
        Some(
            manager
                .stop_unit_exact_revision(&desired.unit, &identity, &desired.revision)
                .await?,
        )
    } else {
        None
    };
    if let Some(job) = job {
        ensure!(
            job.result.is_done(),
            "owned unit convergence failed: {}",
            job.result.label()
        );
    }

    let active = manager
        .active_state_exact_revision(&desired.unit, &identity, &desired.revision)
        .await?;
    ensure!(
        resource_converged(desired, &active, source_missing),
        "owned resource did not reach its requested availability"
    );
    owned_state.complete = true;
    atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    Ok(resource_outputs(desired, &active))
}
