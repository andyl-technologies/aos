//! Stages authenticated systemd images into the opposite immutable root slot.
//!
//! The source disk and every published artifact must match signed delivery
//! metadata. Storage is read-back verified before durable profile publication;
//! staging never exposes a discoverable normal boot entry or selects a boot.

mod artifacts;
mod authority;
mod block_io;
mod commit;
mod copy_up;
#[cfg(test)]
mod tests;
mod verity;

use std::io::{self, Read, Write};
use std::path::PathBuf;

use anyhow::{Result, ensure};
use aos_boot_media::device::{InstalledLayout, ensure_unused};
use aos_nix::executable::validate_store_executable;
use serde::Deserialize;
use serde_json::{Value, json};

use artifacts::{decompress_and_verify_disk, load_and_verify_metadata, verify_efi_artifacts};
use authority::{validate_candidate_root, validate_esp_mount, validate_stage_authority};
use block_io::{string, validate_block_capacity};
use commit::commit_stage;

#[derive(Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum StageAction {
    Preflight,
    Stage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    action: StageAction,
    generation: u32,
    source: PathBuf,
    metadata: PathBuf,
    artifacts: PathBuf,
    delivery: Value,
    candidate: Value,
    running: Value,
    retained_generations: Vec<Value>,
    retained_store_roots: Vec<String>,
    initrd_state_directory: PathBuf,
    initrd_storage_root: PathBuf,
    retained_initrd_store_roots: Vec<String>,
}

struct Tools {
    mount: PathBuf,
    umount: PathBuf,
    blkid: PathBuf,
    veritysetup: PathBuf,
    nix_store: PathBuf,
}

/// Executes physical staging with exact tool paths supplied by the retained wrapper.
///
/// # Errors
/// Returns an error for invalid input, active-slot or retained-slot conflicts,
/// unsafe device topology, hash or boot identity drift, write/read-back failure,
/// or failure to durably publish authenticated profile payloads.
pub(crate) fn run_from_process() -> Result<()> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    ensure!(
        arguments.len() == 10,
        "image stage requires five exact retained tools"
    );
    let names = [
        "--mount",
        "--umount",
        "--blkid",
        "--veritysetup",
        "--nix-store",
    ];
    let mut paths = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        ensure!(
            arguments[index * 2] == name,
            "noncanonical image stage tool arguments"
        );
        let path = PathBuf::from(&arguments[index * 2 + 1]);
        validate_store_executable(&path, name)?;
        paths.push(path);
    }
    let tools = Tools {
        mount: paths[0].clone(),
        umount: paths[1].clone(),
        blkid: paths[2].clone(),
        veritysetup: paths[3].clone(),
        nix_store: paths[4].clone(),
    };
    let mut bytes = Vec::new();
    io::stdin().take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 1024 * 1024,
        "staging request exceeds its boundary"
    );
    let request: Request = serde_json::from_slice(&bytes)?;
    let receipt = stage(&request, &tools)?;
    io::stdout().write_all(&serde_json::to_vec(&receipt)?)?;
    Ok(())
}

fn stage(request: &Request, tools: &Tools) -> Result<Value> {
    let authority = validate_stage_authority(request)?;
    let metadata = load_and_verify_metadata(request, authority.candidate_version)?;

    let scratch = tempfile::Builder::new()
        .prefix("aos-image-stage-")
        .tempdir_in("/var/tmp")?;
    let disk = decompress_and_verify_disk(request, &metadata, scratch.path())?;
    let efi = verify_efi_artifacts(request, &metadata, &authority, &disk.root_hash)?;

    let devices = InstalledLayout::discover(&tools.blkid)?;
    let (destination, hash_destination) = if authority.target == "a" {
        (&devices.root_a, &devices.root_a_hash)
    } else {
        (&devices.root_b, &devices.root_b_hash)
    };
    ensure_unused(destination)?;
    ensure_unused(hash_destination)?;
    validate_block_capacity(destination, disk.root_size)?;
    validate_block_capacity(hash_destination, disk.hash_size)?;
    validate_esp_mount(&devices.esp)?;
    validate_candidate_root(
        &disk.raw_path,
        disk.root_offset,
        disk.root_size,
        request,
        tools,
        scratch.path(),
    )?;

    if request.action == StageAction::Preflight {
        return Ok(json!({
            "schema": "aos.image-candidate-stage-preflight",
            "generation": request.generation,
            "retirement_required": authority.retirement_required,
        }));
    }

    commit_stage(
        request,
        tools,
        &authority,
        &disk,
        &efi,
        destination,
        hash_destination,
    )
}
