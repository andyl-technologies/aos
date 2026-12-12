//! Staging intent publication, interrupted-stage recovery, and receipt admission.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_package_manager::types::{ImageGeneration, ImageGenerationState};

use crate::sysroot::{IMAGE_STATE_FILE, remove_file_durable, sync_directory, write_atomic_durable};

use super::types::{MAX_RECEIPT_BYTES, StageIntent, StageReceipt};

pub(super) fn check_existing_intent_or_reusable(
    state: &ImageGenerationState,
    candidate: &ImageGeneration,
    intent_path: &Path,
    intent: &StageIntent,
) -> Result<Option<ImageGeneration>> {
    match aos_fs::read_regular_optional(
        intent_path,
        aos_fs::RegularReadOptions::nofollow(MAX_RECEIPT_BYTES as usize),
    )? {
        Some(bytes) => {
            let pending: StageIntent = serde_json::from_slice(&bytes)?;
            if let Some(committed) = recover_committed(state, candidate, &pending, intent)? {
                remove_file_durable(intent_path)?;
                return Ok(Some(committed));
            }
            ensure!(
                pending == *intent,
                "an interrupted staging intent names another image; reconcile it before staging"
            );
            Ok(None)
        }
        None => reusable_candidate(state, candidate),
    }
}

pub(super) fn publish_or_verify_intent(intent_path: &Path, intent: &StageIntent) -> Result<()> {
    match aos_fs::read_regular_optional(
        intent_path,
        aos_fs::RegularReadOptions::nofollow(MAX_RECEIPT_BYTES as usize),
    )? {
        Some(bytes) => ensure!(
            serde_json::from_slice::<StageIntent>(&bytes)? == *intent,
            "another candidate acquired staging authority during retirement"
        ),
        None => write_atomic_durable(intent_path, &serde_json::to_vec(intent)?)?,
    }
    Ok(())
}

pub(super) fn recover_committed(
    state: &ImageGenerationState,
    candidate: &ImageGeneration,
    pending: &StageIntent,
    expected: &StageIntent,
) -> Result<Option<ImageGeneration>> {
    ensure!(
        pending.schema == expected.schema
            && pending.toplevel == expected.toplevel
            && pending.source_sha256 == expected.source_sha256
            && pending.stage_executable == expected.stage_executable,
        "interrupted stage names another authenticated candidate or executor"
    );
    let Some(committed) = state
        .generations
        .iter()
        .find(|image| image.number == pending.generation)
    else {
        return Ok(None);
    };
    ensure!(
        native_image_identity(committed)? == native_image_identity(candidate)?,
        "committed stage metadata differs from authenticated candidate"
    );
    Ok(Some(committed.clone()))
}

pub(super) fn native_image_identity(image: &ImageGeneration) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(image)?;
    let object = value
        .as_object_mut()
        .context("image identity is not an object")?;
    for field in ["number", "created_at", "boot_provider_state"] {
        object.remove(field);
    }
    Ok(value)
}

pub(super) fn reusable_candidate(
    state: &ImageGenerationState,
    candidate: &ImageGeneration,
) -> Result<Option<ImageGeneration>> {
    let mut matching = Vec::new();
    for indexed in &state.generations {
        if indexed.number != state.running && indexed.toplevel == candidate.toplevel {
            ensure!(
                native_image_identity(indexed)? == native_image_identity(candidate)?,
                "indexed candidate metadata differs from its authenticated package"
            );
            matching.push(indexed.clone());
        }
    }
    ensure!(
        matching.len() <= 1,
        "candidate has ambiguous retained generation identities"
    );
    // The selected rollout handler authenticates its own physical receipt and
    // retirement status; the frontend does not interpret provider evidence.
    Ok(matching.pop())
}

pub(super) fn admit_receipt(
    profile: &Path,
    state: &mut ImageGenerationState,
    mut candidate: ImageGeneration,
    receipt: StageReceipt,
) -> Result<ImageGeneration> {
    ensure!(
        receipt.schema == "aos.image-candidate-staged"
            && receipt.generation == candidate.number
            && receipt.toplevel == candidate.toplevel
            && receipt.boot_artifact_contract == candidate.boot_artifact_contract,
        "physical staging receipt names another candidate"
    );
    candidate.boot_provider_state = receipt.boot_provider_state;
    let mut prepared = state.clone();
    prepared.generations.push(candidate.clone());
    prepared.validate()?;
    let roots = profile.join(format!("image-gen-{}", candidate.number));
    aos_package_manager::store::create_image_gc_roots(&roots, &candidate)?;
    sync_directory(profile)?;
    write_atomic_durable(
        &profile.join(IMAGE_STATE_FILE),
        &serde_json::to_vec_pretty(&prepared)?,
    )?;
    *state = prepared;
    Ok(candidate)
}
