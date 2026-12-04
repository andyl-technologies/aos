//! Inactive-slot root filesystem and dm-verity block-device writing.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use aos_boot_media::{Tools, block};

use super::{Component, RestoreError, VerifiedBundle, destination_error};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StorageBoundary {
    RootWritten,
    VerityWritten,
}

fn write_block_component(component: &Component, destination: &Path) -> Result<(), RestoreError> {
    let mut input = File::open(&component.path)?;
    block::write_verified(
        &Tools::initrd(),
        &mut input,
        destination,
        component.byte_size,
        &component.sha256,
    )
    .map_err(destination_error)
}

pub(super) fn write_slot_storage(
    bundle: &VerifiedBundle,
    root: &Path,
    hash: &Path,
) -> Result<(), RestoreError> {
    write_slot_storage_with(
        &bundle.components,
        root,
        hash,
        write_block_component,
        |_| Ok(()),
    )
}

pub(super) fn write_slot_storage_with<F, C>(
    components: &BTreeMap<String, Component>,
    root: &Path,
    hash: &Path,
    mut writer: F,
    mut checkpoint: C,
) -> Result<(), RestoreError>
where
    F: FnMut(&Component, &Path) -> Result<(), RestoreError>,
    C: FnMut(StorageBoundary) -> Result<(), RestoreError>,
{
    let root_component = components
        .get("root-image")
        .ok_or_else(|| RestoreError::Manifest("component root-image disappeared".into()))?;
    let verity_component = components
        .get("root-verity")
        .ok_or_else(|| RestoreError::Manifest("component root-verity disappeared".into()))?;
    writer(root_component, root)?;
    checkpoint(StorageBoundary::RootWritten)?;
    writer(verity_component, hash)?;
    checkpoint(StorageBoundary::VerityWritten)
}
