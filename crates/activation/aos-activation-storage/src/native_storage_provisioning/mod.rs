//! `systemd-repart` backed one-time storage provisioning.
//!
//! The provider renders the same checked provisioning plan used by image
//! metadata, preflights every target, and records completion by relabeling the
//! GPT marker created in the root-disk transaction. A pending marker always
//! stops automatic replay.
//!
//! - `plan` validates desired storage plans and renders `systemd-repart` definitions.
//! - `repart` invokes `systemd-repart`, `lsblk`, and `udevadm` under bounded deadlines.
//! - `marker` verifies and publishes the durable GPT provenance sentinel partition.

mod marker;
mod plan;
mod repart;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::{Deadline, Observation, validate_purpose_action};
use aos_storage_layout::{ArraySpec, FALLBACK_LABEL, OPERATOR_LABEL, PENDING_LABEL};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::PROVISIONING_MARKER_TYPE_GUID as SENTINEL_TYPE_GUID;
use crate::native_state;
use crate::process::run_native;

use marker::{checked_marker, publish_marker, wait_for_label};
use plan::{render, render_pending, rendered_targets, shared_plan, validate_desired};
use repart::{
    all_unchanged, apply_repart, inspect_value, relocate_backup_gpt, repart_seed, root_disk,
    run_repart, settle,
};

const SCRATCH_ROOT: &str = "/run/aos/storage-provisioning";
const REPART_DIR: &str = "repart.d";
const REPART_TARGETS_FILE: &str = "repart-targets";
const STORAGE_PLAN_FILE: &str = "provisioning-plan.json";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Desired {
    request: ProvisioningRequest,
    plan: DesiredPlan,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProvisioningRequest {
    name: String,
    enabled: bool,
    root_device: String,
    measured_boot: bool,
    policy: ProvisioningPolicy,
    prerequisites: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ProvisioningPolicy {
    initialize: String,
    committed_divergence: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredPlan {
    schema: String,
    source: Source,
    marker_uuid: String,
    measured_boot: bool,
    partitions: BTreeMap<String, DesiredPartition>,
    #[serde(default)]
    arrays: BTreeMap<String, ArraySpec>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Source {
    Operator,
    Fallback,
}

impl Source {
    const fn label(self) -> &'static str {
        match self {
            Self::Operator => OPERATOR_LABEL,
            Self::Fallback => FALLBACK_LABEL,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Fallback => "fallback",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredPartition {
    target: PartitionTarget,
    label: String,
    partition_type: String,
    size_min: String,
    #[serde(default)]
    size_max: Option<String>,
    weight: i64,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    grow: bool,
    grow_fs: bool,
    priority: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum PartitionTarget {
    RootDisk,
    Device { path: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Context {
    systemd_repart: PathBuf,
    blkid: PathBuf,
    lsblk: PathBuf,
    sfdisk: PathBuf,
    udevadm: PathBuf,
    mdadm: PathBuf,
    mkfs_ext4: PathBuf,
    mkfs_xfs: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DiskState {
    Absent,
    Completed(Source),
    Drifted(Source),
    Pending,
    Unknown(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    request: ProvisioningRequest,
    plan: DesiredPlan,
    tools: Context,
}

/// Executes the native one-time provisioning transaction.
///
/// # Errors
/// Returns an error for invalid plans, pending or conflicting durable markers,
/// unsupported teardown, or failed exact native block-device operations.
pub fn handle(action: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let invocation: Invocation = serde_json::from_slice(bytes)?;
    validate_purpose_action(action, invocation.action)?;
    let input: Input = serde_json::from_value(invocation.input.clone())?;
    let desired = Desired {
        request: input.request,
        plan: input.plan,
    };
    validate_desired(&desired)?;
    let _lock = native_state::Lock::acquire(Path::new(SCRATCH_ROOT))?;
    let deadline = Deadline::from_timeout_ms(invocation.effect.timeout_ms)
        .context("storage-provisioning deadline")?;
    ensure!(
        action != "remove" && invocation.action != Action::Remove,
        "persistent provisioning transactions do not support removal; factory reset is required"
    );
    if action == "observe" {
        let observation = match inspect_state(&desired, &input.tools, &invocation.id, deadline)? {
            DiskState::Completed(source) if source == desired.plan.source => {
                Observation::Current(outputs(&desired, &invocation.id))
            }
            DiskState::Absent => Observation::RetrySafe,
            DiskState::Completed(_)
            | DiskState::Drifted(_)
            | DiskState::Pending
            | DiskState::Unknown(_) => Observation::Indeterminate,
        };
        return Ok(serde_json::to_vec(&observation.into_wire_json())?);
    }
    ensure!(
        desired.request.enabled,
        "disabled provisioning request cannot commit"
    );
    converge(&desired, &input.tools, &invocation.id, deadline)?;
    Ok(serde_json::to_vec(&outputs(&desired, &invocation.id))?)
}

fn outputs(desired: &Desired, id: &str) -> Value {
    json!({"source":desired.plan.source.name(),"marker_uuid":desired.plan.marker_uuid,"resource":id})
}

fn converge(desired: &Desired, context: &Context, target: &str, deadline: Deadline) -> Result<()> {
    match inspect_state(desired, context, target, deadline)? {
        DiskState::Completed(source) if source == desired.plan.source => return Ok(()),
        DiskState::Absent => {}
        DiskState::Pending => bail!("pending provisioning marker requires explicit recovery"),
        DiskState::Completed(_) | DiskState::Drifted(_) => {
            bail!("committed storage layout is immutable; factory reset is required")
        }
        DiskState::Unknown(reason) => {
            bail!("storage provisioning state is indeterminate: {reason}")
        }
    }

    let rendered = render_pending(desired, target, Path::new(SCRATCH_ROOT))?;
    let root_disk = root_disk(&context.lsblk, &desired.request.root_device, deadline)?;
    let targets = rendered_targets(&rendered, &root_disk)?;

    let mut seeds = BTreeMap::new();
    for target in &targets {
        relocate_backup_gpt(context, &target.device, deadline)?;
        let seed = repart_seed(context, &target.device, deadline)?;
        seeds.insert(target.device.clone(), seed);
    }
    for target in &targets {
        let seed = seeds.get(&target.device).map(String::as_str);
        run_repart(
            context,
            target,
            seed,
            true,
            false,
            deadline.remaining_ms()?.min(15_000),
        )?;
    }
    for target in &targets {
        let seed = seeds.get(&target.device).map(String::as_str);
        apply_repart(deadline, |dry_run, json_output, budget| {
            run_repart(context, target, seed, dry_run, json_output, budget)
        })?;
    }

    let _ = settle(&context.udevadm, deadline.remaining_ms()?);
    prepare_topology(desired, context, deadline)?;
    let pending = wait_for_label(PENDING_LABEL, deadline)?;
    let marker = checked_marker(desired, context, &pending, &root_disk, deadline, true)?;
    publish_marker(
        context,
        &marker,
        &root_disk,
        desired.plan.source.label(),
        deadline,
        run_success,
    )?;
    let _ = settle(&context.udevadm, deadline.remaining_ms()?);
    let committed = wait_for_label(desired.plan.source.label(), deadline)?;
    ensure!(
        committed == marker.device,
        "committed label resolves to another partition"
    );

    ensure!(
        matches!(
            inspect_state_cached(desired, context, target, deadline, Some(&root_disk), &seeds)?,
            DiskState::Completed(source) if source == desired.plan.source
        ),
        "committed provisioning layout did not verify"
    );
    Ok(())
}

/// Creates the upper storage layers before publishing the durable GPT marker.
/// A failure leaves the pending marker intact; replay requires explicit recovery.
fn prepare_topology(desired: &Desired, context: &Context, deadline: Deadline) -> Result<()> {
    use aos_storage_layout::topology::{
        Encryption, VolumeSource, render_topology, resolve_topology,
    };

    let topology = resolve_topology(&shared_plan(&desired.plan), desired.plan.measured_boot)?;
    let stash = Path::new("/run/aos-metadata");
    fs::create_dir_all(stash)?;
    render_topology(stash, &topology)?;
    let mut mutated_devices = false;
    for array in &topology.arrays {
        mutated_devices = true;
        let device = format!("/dev/md/{}", array.name);
        ensure!(
            !Path::new(&device).exists(),
            "refusing to adopt an ambient MD array {}",
            array.name
        );
        for member in &array.members {
            wait_for_path(Path::new(member), deadline)?;
            let signature = run_native(
                &context.blkid,
                &["-p", "-s", "TYPE", "-o", "value", member],
                deadline.remaining_ms()?,
            )?;
            ensure!(
                signature.status.success() || signature.status.code() == Some(2),
                "failed to inspect MD member {member}"
            );
            ensure!(
                signature.stdout.iter().all(u8::is_ascii_whitespace),
                "MD member {member} already carries a storage signature"
            );
        }
        let count = array.members.len().to_string();
        let mut arguments = vec![
            "--create",
            device.as_str(),
            "--run",
            "--metadata=1.2",
            "--homehost=aos",
            "--name",
            array.name.as_str(),
            "--level",
            array.level.as_str(),
            "--raid-devices",
            count.as_str(),
        ];
        arguments.extend(array.members.iter().map(String::as_str));
        run_success(
            &context.mdadm,
            &arguments,
            deadline.remaining_ms()?,
            "creating declared MD array",
        )?;
        settle(&context.udevadm, deadline.remaining_ms()?)?;
        wait_for_path(Path::new(&device), deadline)?;
    }
    for volume in &topology.volumes {
        if volume.source != VolumeSource::Array || volume.encryption != Encryption::None {
            continue;
        }
        let Some(filesystem) = volume.filesystem.as_deref() else {
            continue;
        };
        let formatter = match filesystem {
            "ext4" => &context.mkfs_ext4,
            "xfs" => &context.mkfs_xfs,
            _ => bail!("unsupported array filesystem {filesystem}"),
        };
        run_success(
            formatter,
            &["-q", "-L", &volume.label, &volume.device],
            deadline.remaining_ms()?,
            "formatting declared MD volume",
        )?;
        mutated_devices = true;
    }
    if mutated_devices {
        settle(&context.udevadm, deadline.remaining_ms()?)?;
    }
    Ok(())
}

fn wait_for_path(path: &Path, deadline: Deadline) -> Result<()> {
    while !path.exists() {
        let _ = deadline.remaining_ms()?;
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn inspect_state(
    desired: &Desired,
    context: &Context,
    target: &str,
    deadline: Deadline,
) -> Result<DiskState> {
    inspect_state_cached(desired, context, target, deadline, None, &BTreeMap::new())
}

fn inspect_state_cached(
    desired: &Desired,
    context: &Context,
    target: &str,
    deadline: Deadline,
    known_root_disk: Option<&str>,
    known_seeds: &BTreeMap<String, String>,
) -> Result<DiskState> {
    if label_path(PENDING_LABEL).exists() {
        return Ok(DiskState::Pending);
    }
    let operator = label_path(OPERATOR_LABEL).exists();
    let fallback = label_path(FALLBACK_LABEL).exists();
    let source = match (operator, fallback) {
        (false, false) => return Ok(DiskState::Absent),
        (true, false) => Source::Operator,
        (false, true) => Source::Fallback,
        (true, true) => {
            return Ok(DiskState::Unknown(
                "both operator and fallback provisioning markers exist".into(),
            ));
        }
    };
    let marker = fs::canonicalize(label_path(source.label()))
        .context("resolving committed provisioning marker")?;
    let identity = inspect_value(
        &context.lsblk,
        &["-ndo", "PKNAME,PARTUUID,PARTTYPE", "--"],
        &marker,
        deadline,
    )?;
    let fields: Vec<&str> = identity.split_ascii_whitespace().collect();
    ensure!(
        fields.len() == 3,
        "provisioning marker identity is incomplete"
    );
    if source != desired.plan.source || !fields[1].eq_ignore_ascii_case(&desired.plan.marker_uuid) {
        return Ok(DiskState::Drifted(source));
    }

    let rendered = render(desired, target, Path::new(SCRATCH_ROOT), source.label())?;
    let root_disk = match known_root_disk {
        Some(disk) => disk.to_owned(),
        None => root_disk(&context.lsblk, &desired.request.root_device, deadline)?,
    };
    marker::checked_marker_with_identity(desired, &marker, &root_disk, &identity, false)?;
    let targets = rendered_targets(&rendered, &root_disk)?;
    for target in &targets {
        let seed = known_seeds.get(&target.device).map(String::as_str);
        match run_repart(
            context,
            target,
            seed,
            true,
            true,
            deadline.remaining_ms()?.min(15_000),
        ) {
            Ok(value) if all_unchanged(&value)? => {}
            Ok(_) => return Ok(DiskState::Drifted(source)),
            Err(error) => {
                return Ok(DiskState::Unknown(format!(
                    "inspecting committed layout on {}: {error:#}",
                    target.device
                )));
            }
        }
    }
    match topology_matches(desired, context, deadline) {
        Ok(true) => Ok(DiskState::Completed(source)),
        Ok(false) => Ok(DiskState::Drifted(source)),
        Err(error) => Ok(DiskState::Unknown(format!(
            "inspecting committed storage topology: {error:#}"
        ))),
    }
}

/// Checks stored member superblocks without requiring arrays to be assembled.
/// Missing members remain compatible with the degraded-boot assembly policy.
fn topology_matches(desired: &Desired, context: &Context, deadline: Deadline) -> Result<bool> {
    let topology = aos_storage_layout::topology::resolve_topology(
        &shared_plan(&desired.plan),
        desired.plan.measured_boot,
    )?;
    for array in &topology.arrays {
        let mut uuid = None;
        for member in &array.members {
            if !Path::new(member).exists() {
                continue;
            }
            let output = run_native(
                &context.mdadm,
                &["--examine", "--export", member],
                deadline.remaining_ms()?.min(15_000),
            )?;
            if !output.status.success() {
                return Ok(false);
            }
            let values = std::str::from_utf8(&output.stdout)?
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect::<BTreeMap<_, _>>();
            let count = array.members.len().to_string();
            let name = format!("aos:{}", array.name);
            if values.get("MD_LEVEL") != Some(&array.level.as_str())
                || values.get("MD_DEVICES") != Some(&count.as_str())
                || !matches!(values.get("MD_NAME"), Some(value) if *value == name || *value == array.name)
            {
                return Ok(false);
            }
            let found = values
                .get("MD_UUID")
                .context("MD member lacks array identity")?
                .to_string();
            if uuid.as_ref().is_some_and(|previous| previous != &found) {
                return Ok(false);
            }
            uuid = Some(found);
        }
        if uuid.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn label_path(label: &str) -> PathBuf {
    Path::new("/dev/disk/by-partlabel").join(label)
}

fn run_success(
    executable: &Path,
    arguments: &[&str],
    remaining_millis: u64,
    operation: &str,
) -> Result<()> {
    let output = run_native(executable, arguments, remaining_millis)?;
    ensure!(
        output.status.success(),
        "{operation} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
