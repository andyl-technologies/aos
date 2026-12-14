//! Stage authority validation, slot occupancy checks, ESP verification, and candidate root inspection.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use aos_boot_identity::{BootSlot, NormalBootIdentity, parse_normal};
use serde_json::Value;

use super::block_io::{integer, read_bounded, string, successful};
use super::{Request, StageAction, Tools, copy_up};

pub(super) struct StageAuthority<'a> {
    pub(super) active: NormalBootIdentity,
    pub(super) target: &'static str,
    pub(super) candidate_version: &'a str,
    pub(super) retirement_required: bool,
}

pub(super) fn validate_stage_authority(request: &Request) -> Result<StageAuthority<'_>> {
    ensure!(
        request.schema == "aos.image-candidate-stage" && request.generation > 0,
        "invalid stage identity"
    );
    ensure!(
        integer(&request.candidate, "number")? == u64::from(request.generation),
        "candidate generation differs from staging intent"
    );
    let index: Value = serde_json::from_slice(&read_bounded(
        Path::new("/var/lib/profiles/image/state.json"),
        1024 * 1024,
    )?)?;
    ensure!(
        index.get("generations") == Some(&Value::Array(request.retained_generations.clone()))
            && integer(&index, "running")? == integer(&request.running, "number")?
            && index.get("pending").is_none_or(Value::is_null)
            && index.get("active_rollout").is_none_or(Value::is_null),
        "physical staging request differs from current retained image authority"
    );
    ensure!(
        request
            .retained_generations
            .iter()
            .any(|image| image == &request.running),
        "physical staging running identity is absent from the retained index"
    );

    let cmdline =
        crate::read_bounded_proc_or_sys_text(Path::new("/proc/cmdline"), crate::MAX_CMDLINE_BYTES)?;
    let active = parse_normal(&cmdline)?;
    let target = match active.slot {
        BootSlot::A => "b",
        BootSlot::B => "a",
    };
    let candidate_version = string(&request.candidate, "version")?;
    ensure!(
        candidate_version == string(&request.delivery, "release")?,
        "candidate version differs from signed delivery"
    );
    ensure!(
        string(&request.candidate, "state_version")? == string(&request.running, "state_version")?,
        "candidate state format differs from running image"
    );
    let retirement_required = slot_occupied(&request.retained_generations, target)?;
    if request.action == StageAction::Stage {
        ensure!(
            !retirement_required,
            "inactive slot remains referenced by a retained image; retire it before staging"
        );
    }

    Ok(StageAuthority {
        active,
        target,
        candidate_version,
        retirement_required,
    })
}

pub(super) fn slot_occupied(generations: &[Value], target: &str) -> Result<bool> {
    let mut occupied = false;
    for generation in generations {
        if generation
            .pointer("/boot_provider_state/evidence/retired")
            .and_then(Value::as_bool)
            == Some(true)
        {
            continue;
        }
        let slot = generation
            .pointer("/boot_provider_state/evidence/slot")
            .and_then(Value::as_str)
            .context("retained image lacks a physical slot identity")?;
        ensure!(
            matches!(slot, "A" | "B" | "a" | "b"),
            "retained image has an unknown physical slot"
        );
        occupied |= slot.eq_ignore_ascii_case(target);
    }
    Ok(occupied)
}

pub(super) fn validate_candidate_root(
    raw_image: &Path,
    offset: u64,
    size: u64,
    request: &Request,
    tools: &Tools,
    scratch: &Path,
) -> Result<()> {
    let mounted = scratch.join("root");
    fs::create_dir(&mounted)?;
    let options = format!("loop,ro,nodev,nosuid,noexec,offset={offset},sizelimit={size}");
    let mut mount = Command::new(&tools.mount);
    mount
        .args(["-t", "erofs", "-o", &options])
        .arg(raw_image)
        .arg(&mounted);
    successful(mount)?;
    let validation = validate_candidate_metadata(&mounted, &request.candidate);
    let mut umount = Command::new(&tools.umount);
    umount.arg(&mounted);
    let unmount = successful(umount);
    validation?;
    unmount
}

pub(super) fn validate_candidate_metadata(mounted: &Path, candidate: &Value) -> Result<()> {
    let toplevel_value = string(candidate, "toplevel")?;
    let toplevel = Path::new(toplevel_value);
    ensure!(
        copy_up::store_root(toplevel_value)? == toplevel,
        "candidate toplevel is not an exact store root"
    );
    ensure!(
        fs::read_link(mounted.join("usr/lib/aos/toplevel"))
            .context("reading candidate root toplevel link")?
            == toplevel,
        "candidate root embeds another toplevel"
    );

    // /nix is an empty overlay mountpoint in the unbooted image. Inspect its
    // immutable lower directly instead of resolving paths through the host.
    let metadata = mounted
        .join("usr/lib/aos")
        .join(toplevel.strip_prefix("/")?)
        .join("meta");
    for (file, field) in [
        ("package-name", "package_name"),
        ("version", "version"),
        ("state-version", "state_version"),
        ("native-executor-ref", "native_executor_ref"),
        ("boot-artifact-contract", "boot_artifact_contract"),
        ("evaluation-descriptor", "evaluation_descriptor"),
    ] {
        let path = metadata.join(file);
        let bytes = read_bounded(&path, 64 * 1024)
            .with_context(|| format!("reading candidate root metadata {}", path.display()))?;
        ensure!(
            std::str::from_utf8(&bytes)?.trim() == string(candidate, field)?,
            "candidate root metadata differs at {file}"
        );
    }

    let library_path = metadata.join("module-library.json");
    let library: Value =
        serde_json::from_slice(&read_bounded(&library_path, 64 * 1024).with_context(|| {
            format!("reading candidate root metadata {}", library_path.display())
        })?)?;
    ensure!(
        candidate.get("module_library") == Some(&library),
        "candidate root module library differs"
    );
    Ok(())
}

pub(super) fn validate_esp_mount(esp: &Path) -> Result<()> {
    let name = esp.file_name().context("ESP node has no name")?;
    let id = crate::read_bounded_proc_or_sys_text(
        &Path::new("/sys/class/block").join(name).join("dev"),
        crate::MAX_SYSFS_ATTR_BYTES,
    )?;
    let mounts = aos_boot_media::mountinfo::read_current()?;
    let matches = aos_boot_media::mountinfo::find_by_mount_point(&mounts, "/boot");
    ensure!(
        matches.len() == 1
            && matches[0].dev_major_minor == id.trim()
            && matches[0].fs_type == "vfat",
        "boot mount is not the authenticated ESP"
    );
    Ok(())
}
