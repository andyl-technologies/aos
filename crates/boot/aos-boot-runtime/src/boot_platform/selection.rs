//! Boot entry selection, boot-count exhaustion, and EFI variable parsing.

use std::fs;
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use aos_core::Sha256Digest;
use aos_fs::{RegularReadOptions, open_regular_nofollow, read_regular, read_regular_optional};
use serde::Serialize;

use super::storage::{retention_directory, validate_retention};
use super::success;
use super::{
    BOOT_ROOT, MAX_MANIFEST_BYTES, RetentionManifest, RolloutRequest, generation_for, image_state,
    installed_entry, stable_entry, value,
};

const MAX_EFI_ENTRY_BYTES: usize = 4096;

#[derive(Debug, Serialize)]
struct SelectionObservation<'a> {
    schema: &'a str,
    state: &'static str,
    entry: Option<String>,
}

pub(super) fn selection_observation(
    observation_schema: &str,
    rollout: &RolloutRequest,
    expected: Option<&str>,
) -> Result<serde_json::Value> {
    let selected = selected_entry()?;
    let candidate = resolve_candidate_entry(rollout)?;
    let requested = expected.unwrap_or(&candidate);
    value(&SelectionObservation {
        schema: observation_schema,
        state: if selected.as_deref() == Some(requested) {
            "selected"
        } else {
            "unselected"
        },
        entry: selected,
    })
}

pub(super) fn resolve_candidate_entry(rollout: &RolloutRequest) -> Result<String> {
    stable_entry(&installed_entry(&rollout.candidate)?)
}

// A counted filename alone does not authorize fallback: bind the exact bytes,
// firmware preference, actually booted entry, immutable root, and physical slot.
pub(super) fn exhausted_candidate_boot(rollout: &RolloutRequest) -> Result<bool> {
    let state = image_state()?;
    let predecessor = generation_for(&state, &rollout.predecessor)?;
    let candidate = generation_for(&state, &rollout.candidate)?;
    if state.running != predecessor.number {
        return Ok(false);
    }
    let expected = stable_entry(&installed_entry(&rollout.candidate)?)?;
    if firmware_entry("LoaderEntryPreferred")?.as_deref() != Some(&expected) {
        return Ok(false);
    }
    let stem = expected
        .strip_suffix(".efi")
        .context("candidate entry has no suffix")?;
    let directory = Path::new(BOOT_ROOT).join("EFI/Linux");
    let mut entries = Vec::new();
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("boot filename is not UTF-8"))?;
        if name.ends_with(".efi") && (name == expected || name.starts_with(&format!("{stem}+"))) {
            ensure!(
                stable_entry(&name)? == expected,
                "counted candidate filename changed"
            );
            entries.push(name);
        }
    }
    ensure!(
        entries.len() == 1,
        "candidate counted entry is absent or ambiguous"
    );
    if !exhausted_entry(&entries[0])? {
        return Ok(false);
    }
    let running_entry = stable_entry(&installed_entry(&rollout.predecessor)?)?;
    ensure!(
        firmware_entry("LoaderEntrySelected")?.as_deref() == Some(&running_entry),
        "exhausted candidate did not boot the retained predecessor"
    );
    ensure!(
        fs::read_link("/run/current-system")? == Path::new(&rollout.predecessor.toplevel),
        "running immutable root differs from retained predecessor"
    );
    let cmdline =
        crate::read_bounded_proc_or_sys_text(Path::new("/proc/cmdline"), crate::MAX_CMDLINE_BYTES)?;
    let active = aos_boot_identity::parse_normal(&cmdline)?;
    let slot = match active.slot {
        aos_boot_identity::BootSlot::A => "A",
        aos_boot_identity::BootSlot::B => "B",
    };
    ensure!(
        predecessor.boot_provider_state.evidence.slot.as_deref() == Some(slot)
            && candidate
                .boot_provider_state
                .evidence
                .slot
                .as_deref()
                .is_some_and(|candidate_slot| candidate_slot != slot),
        "exhausted boot slot differs from retained physical pair"
    );
    let manifest_path = retention_directory(rollout)?.join("manifest.json");
    let manifest_bytes = read_regular(
        &manifest_path,
        RegularReadOptions::nofollow(MAX_MANIFEST_BYTES),
    )
    .with_context(|| format!("reading {}", manifest_path.display()))?;
    let retained: RetentionManifest = serde_json::from_slice(&manifest_bytes)?;
    validate_retention(rollout, &manifest_path, &retained)?;
    for (path, digest) in [
        (directory.join(&entries[0]), retained.candidate_sha256),
        (
            directory.join(installed_entry(&rollout.predecessor)?),
            retained.predecessor_sha256,
        ),
    ] {
        let mut file = open_regular_nofollow(&path, false)
            .with_context(|| format!("opening exhausted boot payload {}", path.display()))?;
        ensure!(
            Sha256Digest::from_reader(&mut file)? == digest,
            "exhausted boot payload differs from authenticated retention"
        );
    }
    Ok(true)
}

pub(super) fn exhausted_entry(entry: &str) -> Result<bool> {
    stable_entry(entry)?;
    let stem = entry
        .strip_suffix(".efi")
        .context("boot entry has no suffix")?;
    let Some((_, count)) = stem.rsplit_once('+') else {
        return Ok(false);
    };
    let Some((left, done)) = count.split_once('-') else {
        return Ok(false);
    };
    let left: u32 = left.parse().context("boot tries exceed their bound")?;
    let done: u32 = done
        .parse()
        .context("completed boot tries exceed their bound")?;
    Ok(left == 0 && done > 0)
}

pub(super) fn running_entry(rollout: &RolloutRequest) -> Result<String> {
    let state = image_state()?;
    let running = state
        .generations
        .iter()
        .filter(|generation| generation.number == state.running)
        .collect::<Vec<_>>();
    let [running] = running.as_slice() else {
        bail!("running image generation is absent or ambiguous");
    };
    let identity = if generation_for(&state, &rollout.candidate)?.number == running.number {
        &rollout.candidate
    } else if generation_for(&state, &rollout.predecessor)?.number == running.number {
        &rollout.predecessor
    } else {
        bail!("running image is outside the checked rollout pair");
    };
    stable_entry(&installed_entry(identity)?)
}

// A clean status alone cannot distinguish an uncounted boot from a failed
// counter-variable write. Require the actual stable payload and running root.
pub(super) fn validate_clean_running_boot(rollout: &RolloutRequest, stable: &str) -> Result<()> {
    let state = image_state()?;
    let candidate = generation_for(&state, &rollout.candidate)?;
    let predecessor = generation_for(&state, &rollout.predecessor)?;
    let (identity, generation) = if state.running == candidate.number {
        (&rollout.candidate, candidate)
    } else if state.running == predecessor.number {
        (&rollout.predecessor, predecessor)
    } else {
        bail!("clean boot is outside the checked rollout pair");
    };
    let selected = firmware_entry("LoaderEntrySelected")?;
    let current = fs::read_link("/run/current-system")?;
    let cmdline =
        crate::read_bounded_proc_or_sys_text(Path::new("/proc/cmdline"), crate::MAX_CMDLINE_BYTES)?;
    let active = aos_boot_identity::parse_normal(&cmdline)?;
    let slot = match active.slot {
        aos_boot_identity::BootSlot::A => "A",
        aos_boot_identity::BootSlot::B => "B",
    };
    success::validate_identity(
        stable,
        selected.as_deref(),
        Path::new(&identity.toplevel),
        &current,
        generation.boot_provider_state.evidence.slot.as_deref(),
        slot,
    )?;

    let manifest_path = retention_directory(rollout)?.join("manifest.json");
    let manifest_bytes = read_regular(
        &manifest_path,
        RegularReadOptions::nofollow(MAX_MANIFEST_BYTES),
    )
    .with_context(|| format!("reading {}", manifest_path.display()))?;
    let retained: RetentionManifest = serde_json::from_slice(&manifest_bytes)?;
    validate_retention(rollout, &manifest_path, &retained)?;
    let digest = if state.running == candidate.number {
        retained.candidate_sha256
    } else {
        retained.predecessor_sha256
    };
    success::validate_clean_payload(&Path::new(BOOT_ROOT).join("EFI/Linux"), stable, digest)
}

pub(super) fn selected_entry() -> Result<Option<String>> {
    // bootctl stores the preferred/default selection in firmware, overriding
    // loader.conf. Preferred honors boot counts, preserving exhausted-entry fallback.
    for name in [
        "LoaderEntryOneShot",
        "LoaderEntryPreferred",
        "LoaderEntryDefault",
    ] {
        let path = Path::new("/sys/firmware/efi/efivars")
            .join(format!("{name}-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"));
        if let Some(bytes) =
            read_regular_optional(&path, RegularReadOptions::nofollow(MAX_EFI_ENTRY_BYTES))
                .context("reading selected boot entry EFI variable")?
        {
            return Ok(Some(parse_efi_entry(&bytes)?));
        }
    }
    Ok(None)
}

pub(super) fn firmware_entry(name: &str) -> Result<Option<String>> {
    let path = Path::new("/sys/firmware/efi/efivars")
        .join(format!("{name}-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"));
    read_regular_optional(&path, RegularReadOptions::nofollow(MAX_EFI_ENTRY_BYTES))
        .context("reading actual boot entry EFI variable")?
        .map(|bytes| parse_efi_entry(&bytes))
        .transpose()
}

pub(super) fn parse_efi_entry(bytes: &[u8]) -> Result<String> {
    ensure!(
        bytes.len() >= 6 && bytes.len() <= 4096 && bytes.len().is_multiple_of(2),
        "boot entry EFI variable has an invalid length"
    );
    let words = bytes[4..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|part| u16::from_le_bytes(*part))
        .collect::<Vec<_>>();
    ensure!(
        words.last() == Some(&0) && !words[..words.len() - 1].contains(&0),
        "boot entry EFI variable is not one terminated string"
    );
    let entry = String::from_utf16(&words[..words.len() - 1])?;
    ensure!(
        !entry.is_empty()
            && matches!(
                Path::new(&entry)
                    .components()
                    .collect::<Vec<_>>()
                    .as_slice(),
                [Component::Normal(_)]
            ),
        "EFI selected entry is malformed"
    );
    // systemd may expose a type-2 ID with or without its filename suffix.
    stable_entry(&if entry.ends_with(".efi") {
        entry
    } else {
        format!("{entry}.efi")
    })
}
