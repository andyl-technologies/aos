//! Pinned systemd manager D-Bus queries, unit file checks, and retirement.

use std::fs;
use std::path::Path;

use anyhow::{Result, ensure};
use aos_systemd_client::PinnedSystemdManager;

use crate::resource_effects::read_regular;

use super::render::{Definition, link_path, unit_path};

pub(super) fn owned_file(definition: &Definition) -> Result<bool> {
    owned_file_at(&unit_path(definition), definition)
}

pub(super) fn owned_file_at(path: &Path, definition: &Definition) -> Result<bool> {
    match read_regular(path, 262_144)? {
        Some(bytes) => {
            ensure!(
                bytes == definition.text.as_bytes(),
                "installed unit differs from ownership record"
            );
            Ok(true)
        }
        None => Ok(false),
    }
}

pub(super) async fn check_link(definition: &Definition) -> Result<bool> {
    let link = link_path(definition);
    match tokio::fs::symlink_metadata(&link).await {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_symlink()
                    && tokio::fs::read_link(&link).await? == unit_path(definition),
                "enablement link is foreign"
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn owned_identity(
    manager: &PinnedSystemdManager,
    definition: &Definition,
) -> Result<String> {
    let identity = manager
        .unit_identity_at_revision(&definition.unit, &definition.revision)
        .await?;
    let (fragment, dropins) = manager
        .unit_definition_paths_exact(&definition.unit, &identity)
        .await?;
    ensure!(
        Path::new(&fragment) == unit_path(definition) && dropins.is_empty(),
        "manager unit definition is foreign or extended"
    );
    Ok(identity)
}

pub(super) async fn manager_absent(
    manager: &PinnedSystemdManager,
    definition: &Definition,
) -> Result<bool> {
    match manager.unit_identity(&definition.unit).await {
        Err(error) if error.is_no_such_unit() => Ok(true),
        Ok(identity) => {
            let (fragment, dropins) = manager
                .unit_definition_paths_exact(&definition.unit, &identity)
                .await?;
            let active = manager
                .active_state_exact(&definition.unit, &identity)
                .await?;
            Ok(fragment.is_empty()
                && dropins.is_empty()
                && active == aos_systemd_client::UnitActiveState::Inactive)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn image_manager_owned(
    manager: &PinnedSystemdManager,
    desired: &Definition,
) -> Result<String> {
    let identity = manager.unit_identity(&desired.unit).await?;
    let (fragment, dropins) = manager
        .unit_definition_paths_exact(&desired.unit, &identity)
        .await?;
    ensure!(
        Path::new(&fragment) == unit_path(desired) && dropins.is_empty(),
        "image group manager definition is foreign or extended"
    );
    Ok(identity)
}

pub(super) async fn retire(manager: &PinnedSystemdManager, definition: &Definition) -> Result<()> {
    if !owned_file(definition)? {
        ensure!(
            !check_link(definition).await?,
            "owned unit disappeared while enablement remains"
        );
        if manager_absent(manager, definition).await? {
            return Ok(());
        }
        match manager.unit_identity(&definition.unit).await {
            Err(error) if error.is_no_such_unit() => return Ok(()),
            Ok(identity) => {
                let exact = owned_identity(manager, definition).await?;
                ensure!(
                    identity == exact
                        && manager
                            .active_state_exact_revision(
                                &definition.unit,
                                &identity,
                                &definition.revision
                            )
                            .await?
                            == aos_systemd_client::UnitActiveState::Inactive,
                    "missing unit remains active or differs from ownership record"
                );
                manager.daemon_reload().await?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
    if !manager_absent(manager, definition).await? {
        let identity = owned_identity(manager, definition).await?;
        let job = manager
            .stop_unit_exact_revision(&definition.unit, &identity, &definition.revision)
            .await?;
        ensure!(
            job.result.is_done(),
            "owned unit stop failed: {}",
            job.result.label()
        );
    }
    if check_link(definition).await? {
        tokio::fs::remove_file(link_path(definition)).await?;
    }
    tokio::fs::remove_file(unit_path(definition)).await?;
    manager.daemon_reload().await?;
    Ok(())
}

/// Distinguishes an absent optional source from inaccessible or invalid paths.
pub(super) fn optional_mount_source_missing(desired: &Definition) -> Result<bool> {
    let Some(source) = &desired.optional_mount_source else {
        return Ok(false);
    };
    match fs::metadata(source) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn resource_converged(
    desired: &Definition,
    active: &aos_systemd_client::UnitActiveState,
    source_missing: bool,
) -> bool {
    if !desired.enabled {
        *active == aos_systemd_client::UnitActiveState::Inactive
    } else {
        active.is_active()
            || (desired.optional_mount_source.is_some()
                && source_missing
                && *active == aos_systemd_client::UnitActiveState::Inactive)
    }
}
