//! Read-only observation of owned systemd unit resources and kernel swap state.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use anyhow::{Result, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::Observation;
use aos_systemd_client::PinnedSystemdManager;

use crate::resource_effects::read_regular;

use super::OwnedState;
use super::dbus::{
    check_link, manager_absent, optional_mount_source_missing, owned_file, owned_identity,
    resource_converged,
};
use super::render::{Definition, resource_outputs, unit_path};

pub(super) async fn observe(
    manager: &PinnedSystemdManager,
    invocation: &Invocation,
    desired: &Definition,
    owned_state: Option<&OwnedState>,
) -> Result<Observation> {
    let Some(owned_state) = owned_state else {
        ensure!(
            read_regular(&unit_path(desired), 262_144)?.is_none() && !check_link(desired).await?,
            "unowned unit exists"
        );
        ensure!(
            manager_absent(manager, desired).await?,
            "unowned manager unit exists"
        );
        return Ok(if invocation.action == Action::Remove {
            Observation::Absent
        } else {
            Observation::RetrySafe
        });
    };

    let mut needs_reload = false;
    let same_unit_transition = owned_state
        .retiring
        .as_ref()
        .is_some_and(|old| old.unit == owned_state.desired.unit);
    for definition in owned_state
        .retiring
        .iter()
        .chain((!same_unit_transition).then_some(&owned_state.desired))
    {
        if owned_file(definition)? {
            if manager_absent(manager, definition).await? {
                needs_reload = true;
            } else {
                owned_identity(manager, definition).await?;
            }
        } else {
            ensure!(!check_link(definition).await?, "orphan enablement link");
            if manager_absent(manager, definition).await? {
                // Unit files live in the volatile /etc upper. A retained ownership record
                // can outlive them across boot; proven manager absence permits
                // recreating the exact definition rather than claiming current.
                needs_reload = true;
                continue;
            }
            match manager.unit_identity(&definition.unit).await {
                Err(error) if error.is_no_such_unit() => {}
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
                        "orphan manager resource is active or foreign"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    if invocation.action == Action::Remove
        || owned_state.retiring.is_some()
        || owned_state.desired != *desired
        || !owned_state.complete
        || needs_reload
    {
        return Ok(Observation::RetrySafe);
    }

    ensure!(
        owned_file(desired)? && check_link(desired).await? == desired.enabled,
        "owned resource is incomplete"
    );
    if let Some(trigger) = &desired.trigger {
        manager.unit_identity(trigger).await?;
    }
    let identity = owned_identity(manager, desired).await?;
    let active = manager
        .active_state_exact_revision(&desired.unit, &identity, &desired.revision)
        .await?;
    let converged = resource_converged(desired, &active, optional_mount_source_missing(desired)?);
    if !converged {
        return Ok(Observation::RetrySafe);
    }

    if let Some(source) = &desired.swap_source {
        verify_swap_kernel_state(source, desired.enabled)?;
    }

    Ok(Observation::Current(resource_outputs(desired, &active)))
}

const MAX_PROC_SWAPS_BYTES: usize = 256 * 1024;

fn verify_swap_kernel_state(source: &str, desired_enabled: bool) -> Result<()> {
    let swaps_file = fs::File::open("/proc/swaps")?;
    let swaps_bytes = aos_core::io::read_bounded(swaps_file, MAX_PROC_SWAPS_BYTES)?;
    let swaps = String::from_utf8(swaps_bytes)?;
    let expected = fs::metadata(source)?;
    let matches = swaps
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .any(|path| {
            if path == source {
                return true;
            }
            fs::metadata(path).is_ok_and(|actual| {
                if expected.file_type().is_block_device() {
                    actual.file_type().is_block_device() && actual.rdev() == expected.rdev()
                } else {
                    actual.is_file()
                        && actual.dev() == expected.dev()
                        && actual.ino() == expected.ino()
                }
            })
        });
    ensure!(
        matches == desired_enabled,
        "owned swap kernel state differs from desired activation"
    );
    Ok(())
}
