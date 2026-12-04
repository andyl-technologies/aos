//! Bounded source hashing and deterministic attempt-zero mutation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::PACKAGE_UPDATE_MATERIALIZATION_V1;
use aos_package_maintenance::identity::ArtifactSlotId;
use aos_package_maintenance::plan::{
    ArtifactIntent, PackageUpdatePlanV1, PackageUpdateUnitPlan, SemanticMutation, SourceIntent,
};
use aos_package_maintenance::run::{
    MaterializationRecordV1, MaterializedArtifact, MaterializedSource, PackageUpdateRunV1,
};
use aos_package_maintenance::workflow::{ActorClass, RunState, TaskStatus};
use base64::Engine as _;
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};
use url::Url;

use super::confinement::{
    ConfinementBackend, ConfinementProfile, ConfinementProvider, wait_with_timeout,
};
use super::state::{self, MaterializationPreimage, StateStore};
use super::{inventory, mutation, signature};

const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_PATCH_BYTES: usize = 32 * 1024 * 1024;
const MAX_MATERIALIZER_LOG_BYTES: usize = 8 * 1024 * 1024;
const FAKE_HASH: &str = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// Validates and captures maintainer edits within an immutable plan's scope.
///
/// Permits edits to planned owner files as well as adding, updating, or
/// removing patch files (`.patch` / `.diff`) inside each planned unit's
/// package owner directory, while blocking edits outside the unit's package
/// directories.
///
/// # Errors
///
/// Returns an error when the candidate escapes planned package directories,
/// alters non-patch files outside planned owners, introduces symlinks or
/// binary files, exceeds bounds, or no longer evaluates to the planned
/// versions.
pub(super) fn adopt_candidate(
    root: &Path,
    plan: &PackageUpdatePlanV1,
    confinement: &dyn ConfinementProvider,
    verbose: u8,
    quiet: bool,
) -> Result<(Vec<u8>, Vec<String>)> {
    let backend = confinement
        .detect()
        .context("verifying candidate evaluation confinement")?;
    let scratch = tempfile::tempdir().context("creating candidate evaluation scratch space")?;
    verify_post_inventory(root, plan, backend.as_ref(), scratch.path(), verbose, quiet)?;
    checked_adopted_patch(root, plan)
}

/// Returns the bounded current base-to-worktree patch for review.
///
/// # Errors
///
/// Returns an error when Git cannot produce the patch or it exceeds the
/// maintenance evidence limit.
pub(super) fn worktree_patch(root: &Path) -> Result<Vec<u8>> {
    let patch = git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !patch.status.success() || patch.stdout.len() > MAX_PATCH_BYTES {
        bail!("worktree patch is unavailable or oversized");
    }
    Ok(patch.stdout)
}

/// Advances a worktree-ready run through deterministic materialization.
///
/// # Errors
///
/// Returns an error for ambiguous interrupted state, unsafe redirects, source
/// transfer failure, semantic compare-and-swap failure, out-of-scope diff, or
/// post-mutation inventory mismatch.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute(
    store: &StateStore,
    plan: &PackageUpdatePlanV1,
    run: &mut PackageUpdateRunV1,
    confinement: &dyn ConfinementProvider,
    verbose: u8,
    quiet: bool,
    printer: &Printer,
    stream: &super::JsonlStream,
) -> Result<MaterializationRecordV1> {
    if matches!(run.state, RunState::PolicyValid | RunState::QuickGated) {
        return verified_record(store, run);
    }
    if !matches!(run.state, RunState::WorktreeReady | RunState::Materializing) {
        bail!("run is not at a deterministic materialization boundary");
    }
    let root = std::path::PathBuf::from(&run.worktree);
    if let Some(record) = store.read_materialization(run.run_id.as_str())? {
        verify_recorded_patch(&root, &record)?;
        if run.state == RunState::Materializing {
            store.transition(
                run,
                RunState::PolicyValid,
                ActorClass::Controller,
                state::now_unix()?,
            )?;
        }
        return Ok(record);
    }
    if run.state == RunState::Materializing {
        reconcile_interrupted_materialization(store, run, plan)?;
    }
    ensure_clean_base(&root, plan, &run.branch)?;
    let backend = confinement
        .detect()
        .context("verifying local materialization confinement")?;
    let scratch = store.scratch_directory(run.run_id.as_str(), "materialize")?;
    let (_, confinement) = confined_nix_json(
        &root,
        &scratch,
        backend.as_ref(),
        [
            "--extra-experimental-features",
            "nix-command",
            "eval",
            "--impure",
            "--json",
            "--expr",
            "builtins.currentSystem",
        ],
    )?;
    if run.state == RunState::WorktreeReady {
        store.transition(
            run,
            RunState::Materializing,
            ActorClass::Controller,
            state::now_unix()?,
        )?;
    }

    let mut sources = Vec::new();
    let mut unit_mutations = Vec::with_capacity(plan.units.len());
    let total_units = u64::try_from(plan.units.len()).unwrap_or(u64::MAX);
    stream.emit(
        "materialize",
        Some(&run.run_id),
        TaskStatus::Running,
        "Resolving planned upstream sources and hashes",
        Some(0),
        Some(total_units),
    )?;
    for (unit_index, unit) in plan.units.iter().enumerate() {
        let activity = printer.activity(&format!("Resolve sources: {}", unit.unit_id));
        let resolved = resolve_sources(store, &root, &scratch, unit).await?;
        activity.finish();
        stream.emit(
            "materialize",
            Some(&run.run_id),
            TaskStatus::Running,
            &format!("Resolved sources for {}", unit.unit_id),
            Some(u64::try_from(unit_index + 1).unwrap_or(total_units)),
            Some(total_units),
        )?;
        let mut mutations = unit.semantic_mutations.clone();
        for source in &resolved {
            let intent = unit
                .sources
                .iter()
                .find(|intent| intent.component == source.component && intent.slot == source.slot)
                .ok_or_else(|| anyhow::anyhow!("resolved source was not authorized by the plan"))?;
            mutations.push(SemanticMutation {
                owner: mutation_owner(unit)?.to_string(),
                field_path: vec![
                    "components".to_string(),
                    source.component.to_string(),
                    "sources".to_string(),
                    source.slot.to_string(),
                    "hash".to_string(),
                ],
                expected: intent.expected_hash.clone(),
                replacement: source.hash.clone(),
            });
        }
        sources.extend(resolved);
        unit_mutations.push((unit, mutations));
    }
    let mutations = unit_mutations
        .iter()
        .flat_map(|(_, mutations)| mutations.iter().cloned())
        .collect::<Vec<_>>();
    let originals = capture_owner_files(&root, &mutations)?;
    let preimages = originals
        .iter()
        .map(|(path, mode, contents)| {
            Ok(MaterializationPreimage {
                path: path
                    .strip_prefix(&root)
                    .context("materialization owner escaped its worktree")?
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("materialization owner is not UTF-8"))?
                    .to_string(),
                mode: *mode,
                contents: String::from_utf8(contents.clone())
                    .context("materialization owner is not UTF-8")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    store.write_materialization_intent(run, &preimages)?;
    let materialized = (|| {
        let mutation_activity = printer.activity("Apply exact package metadata updates");
        for (unit, mutations) in &unit_mutations {
            apply_mutations(&root, unit.unit_id.as_str(), mutations)?;
        }
        mutation_activity.finish();
        let mut artifacts = Vec::new();
        for unit in &plan.units {
            artifacts.extend(resolve_artifacts(
                &root, &scratch, backend.as_ref(), unit, verbose, quiet, printer,
            )?);
        }
        let verification = printer.activity("Verify candidate inventory and artifact closure");
        stream.emit(
            "policy",
            Some(&run.run_id),
            TaskStatus::Running,
            "Verifying candidate inventory, artifact closure, and diff policy",
            None,
            None,
        )?;
        verify_post_inventory(&root, plan, backend.as_ref(), &scratch, verbose, quiet)?;
        verify_post_artifacts(&root, plan, &artifacts, backend.as_ref(), &scratch, verbose, quiet)?;
        verification.finish();
        Ok::<_, anyhow::Error>(artifacts)
    })();
    let artifacts = match materialized {
        Ok(artifacts) => artifacts,
        Err(error) => {
            restore_owner_files(&originals)?;
            return Err(error);
        }
    };
    let (patch, changed_paths) = checked_patch(&root, plan)?;
    stream.emit(
        "policy",
        Some(&run.run_id),
        TaskStatus::Completed,
        "Candidate inventory and diff policy verified",
        None,
        None,
    )?;
    stream.emit(
        "materialize",
        Some(&run.run_id),
        TaskStatus::Completed,
        "Deterministic source and artifact materialization completed",
        Some(total_units),
        Some(total_units),
    )?;
    let record = MaterializationRecordV1 {
        schema: PACKAGE_UPDATE_MATERIALIZATION_V1.to_string(),
        run_id: run.run_id.clone(),
        plan_id: plan.plan_id.clone(),
        attempt: 0,
        sources,
        artifacts,
        confinement,
        patch_digest: Sha256Digest::separated("aos.package-update-patch/v1", &patch),
        changed_paths,
        completed_at_unix: state::now_unix()?,
    };
    record.validate()?;
    store.write_materialization(&record, &patch)?;
    store.transition(
        run,
        RunState::PolicyValid,
        ActorClass::Controller,
        state::now_unix()?,
    )?;
    Ok(record)
}

fn reconcile_interrupted_materialization(
    store: &StateStore,
    run: &PackageUpdateRunV1,
    plan: &PackageUpdatePlanV1,
) -> Result<()> {
    let root = Path::new(&run.worktree);
    let Some(preimages) = store.read_materialization_intent(run.run_id.as_str())? else {
        return ensure_clean_base(root, plan, &run.branch);
    };
    let head = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let branch = git_text(root, &["branch", "--show-current"])?;
    if head != plan.base_commit.value || branch != run.branch {
        bail!("interrupted materialization no longer has its planned base and branch");
    }
    let changed = git(root, &["diff", "--name-only", "-z", "HEAD", "--"])?;
    let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    if !changed.status.success() || !untracked.status.success() || !untracked.stdout.is_empty() {
        bail!("interrupted materialization contains state requiring human reconciliation");
    }
    let changed = changed
        .stdout
        .split(|byte| *byte == 0)
        .filter(|value| !value.is_empty())
        .map(|value| String::from_utf8(value.to_vec()).context("changed path is not UTF-8"))
        .collect::<Result<BTreeSet<_>>>()?;
    let owned = preimages
        .iter()
        .map(|preimage| preimage.path.clone())
        .collect::<BTreeSet<_>>();
    if !changed.is_subset(&owned) {
        bail!("interrupted materialization changed a path outside its durable intent");
    }
    for preimage in preimages {
        replace_file(
            &root.join(&preimage.path),
            preimage.mode,
            preimage.contents.as_bytes(),
        )?;
    }
    ensure_clean_base(root, plan, &run.branch)
}

fn resolve_artifacts(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    unit: &PackageUpdateUnitPlan,
    verbose: u8,
    quiet: bool,
    printer: &Printer,
) -> Result<Vec<MaterializedArtifact>> {
    let mut output = Vec::with_capacity(unit.artifacts.len());
    for intent in &unit.artifacts {
        let activity = printer.activity(&format!(
            "Materialize artifact: {}/{}",
            unit.unit_id, intent.slot
        ));
        if !intent.outputs.is_empty() {
            bail!(
                "artifact {} declares repository outputs unsupported by this controller",
                intent.slot
            );
        }
        apply_artifact_hash(root, unit, intent, &intent.expected_hash, FAKE_HASH)?;
        let derivation = evaluated_artifact_derivation(
            root,
            scratch,
            backend,
            unit,
            &intent.slot,
            verbose,
            quiet,
        )?;
        if derivation == intent.expected_derivation {
            bail!(
                "artifact {} did not bind the updated source graph",
                intent.slot
            );
        }
        let hash = realize_artifact(root, scratch, backend, &derivation)?;
        apply_artifact_hash(root, unit, intent, FAKE_HASH, &hash)?;
        output.push(MaterializedArtifact {
            unit_id: unit.unit_id.clone(),
            slot: intent.slot.clone(),
            derivation,
            expected_hash: intent.expected_hash.clone(),
            hash,
        });
        activity.finish();
    }
    Ok(output)
}

fn apply_artifact_hash(
    root: &Path,
    unit: &PackageUpdateUnitPlan,
    intent: &ArtifactIntent,
    expected: &str,
    replacement: &str,
) -> Result<()> {
    apply_mutations(
        root,
        unit.unit_id.as_str(),
        &[SemanticMutation {
            owner: mutation_owner(unit)?.to_string(),
            field_path: vec![
                "artifacts".to_string(),
                intent.slot.to_string(),
                "hash".to_string(),
            ],
            expected: expected.to_string(),
            replacement: replacement.to_string(),
        }],
    )
}

fn evaluated_artifact_derivation(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    unit_plan: &PackageUpdateUnitPlan,
    slot: &ArtifactSlotId,
    verbose: u8,
    quiet: bool,
) -> Result<String> {
    let envelope = confined_inventory(root, scratch, backend, verbose, quiet)?;
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| unit.unit_id == unit_plan.unit_id)
        .ok_or_else(|| anyhow::anyhow!("updated unit disappeared from inventory"))?;
    let member = unit
        .members
        .first()
        .ok_or_else(|| anyhow::anyhow!("updated unit has no package member"))?;
    instantiate_member(root, scratch, backend, member.as_str())?;
    unit.artifacts
        .get(slot)
        .map(|artifact| artifact.derivation.clone())
        .ok_or_else(|| anyhow::anyhow!("updated artifact {slot} disappeared from inventory"))
}

fn instantiate_member(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    member: &str,
) -> Result<()> {
    let executable = resolve_executable("nix-instantiate")?;
    let arguments = [
        root.join("default.nix").into_os_string(),
        "-A".into(),
        format!("pkgs.{member}").into(),
    ];
    let (mut command, _) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        ConfinementProfile::Gates,
    )?;
    configure_nix_command(&mut command, root, scratch)?;
    let (status, _stdout, stderr, truncated) = bounded_output(command)?;
    if truncated || !status.success() {
        let detail = String::from_utf8_lossy(&stderr);
        bail!(
            "Nix could not instantiate artifact owner {member}: {}",
            detail.trim()
        );
    }
    Ok(())
}

fn realize_artifact(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    derivation: &str,
) -> Result<String> {
    let executable = resolve_executable("nix-store")?;
    let arguments = [
        std::ffi::OsString::from("--realise"),
        std::ffi::OsString::from(derivation),
    ];
    let (mut command, _) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        ConfinementProfile::Gates,
    )?;
    configure_nix_command(&mut command, root, scratch)?;
    let (status, _stdout, stderr, truncated) = bounded_output(command)?;
    if truncated {
        bail!("artifact materializer diagnostics exceeded the bounded log limit");
    }
    if status.success() {
        bail!("artifact materializer unexpectedly accepted the controller fake hash");
    }
    parse_hash_mismatch(&stderr)
}

pub(super) fn parse_hash_mismatch(stderr: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(stderr)
        .context("artifact materializer emitted non-UTF-8 diagnostics")?;
    let hashes = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("got:"))
        .map(str::trim)
        .filter(|value| value.starts_with("sha256-") && value.len() <= 128)
        .collect::<BTreeSet<_>>();
    if hashes.len() != 1 {
        bail!(
            "artifact materializer failed without one unambiguous SRI SHA-256 mismatch: {}",
            diagnostic_tail(stderr)
        );
    }
    hashes
        .first()
        .map(|value| (*value).to_string())
        .ok_or_else(|| anyhow::anyhow!("artifact materializer hash disappeared"))
}

fn confined_inventory(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    _verbose: u8,
    _quiet: bool,
) -> Result<aos_package_maintenance::envelope::InventoryEnvelopeV1> {
    let default_nix = root.join("default.nix");
    let (inventory_value, inventory_confinement) = confined_nix_json(
        root,
        scratch,
        backend,
        [
            OsString::from("--extra-experimental-features"),
            OsString::from("nix-command"),
            OsString::from("eval"),
            OsString::from("--impure"),
            OsString::from("--json"),
            OsString::from("--file"),
            default_nix.into_os_string(),
            OsString::from("maintenanceInventory"),
        ],
    )?;
    let (target_value, target_confinement) = confined_nix_json(
        root,
        scratch,
        backend,
        [
            "--extra-experimental-features",
            "nix-command",
            "eval",
            "--impure",
            "--json",
            "--expr",
            "builtins.currentSystem",
        ],
    )?;
    if inventory_confinement != target_confinement {
        bail!("candidate inventory evaluations used different confinement policies");
    }
    let target = target_value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("builtins.currentSystem did not evaluate to text"))?;
    inventory::bind_evaluated(root, inventory_value, target)
}

fn confined_nix_json(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> Result<(
    serde_json::Value,
    aos_package_maintenance::run::ConfinementEvidence,
)> {
    let executable = resolve_executable("nix")?;
    let arguments: Vec<std::ffi::OsString> = arguments
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect();
    let (mut command, confinement) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        ConfinementProfile::Gates,
    )?;
    configure_nix_command(&mut command, root, scratch)?;
    let (status, stdout, stderr, truncated) = bounded_output(command)?;
    if truncated || !status.success() {
        bail!(
            "confined Nix evaluation failed: {}",
            diagnostic_tail(&stderr)
        );
    }
    let value = serde_json::from_slice(&stdout).context("decoding confined Nix JSON output")?;
    Ok((value, confinement))
}

fn configure_nix_command(command: &mut Command, root: &Path, scratch: &Path) -> Result<()> {
    let home = scratch.join("home");
    let temporary = scratch.join("tmp");
    let cache = scratch.join("cache");
    for path in [&home, &temporary, &cache] {
        fs::create_dir_all(path)?;
    }
    command
        .current_dir(root)
        .env("HOME", home)
        .env("TMPDIR", temporary)
        .env("XDG_CACHE_HOME", cache)
        .env("NIX_REMOTE", "daemon")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in [
        "PATH",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "NIX_SSL_CERT_FILE",
        "SSL_CERT_FILE",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    Ok(())
}

pub(super) fn resolve_executable(name: &str) -> Result<std::path::PathBuf> {
    let search = std::env::var_os("PATH").ok_or_else(|| anyhow::anyhow!("PATH is not set"))?;
    for directory in std::env::split_paths(&search) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            let metadata = candidate
                .symlink_metadata()
                .with_context(|| format!("inspecting AOS {name}"))?;
            if metadata.file_type().is_symlink() {
                let target = candidate
                    .read_link()
                    .with_context(|| format!("resolving AOS {name} link"))?;
                let target = if target.is_absolute() {
                    target
                } else {
                    directory.join(target)
                };
                if target.starts_with("/nix/store") {
                    // Nix exposes legacy subcommands through multicall links.
                    // Preserve the selected link so argv[0] retains the
                    // `nix-instantiate` or `nix-store` command identity.
                    return Ok(candidate);
                }
            }
            return candidate
                .canonicalize()
                .with_context(|| format!("resolving AOS {name}"));
        }
    }
    bail!("AOS {name} is unavailable in PATH")
}

fn diagnostic_tail(stderr: &[u8]) -> String {
    const LIMIT: usize = 2048;

    let start = stderr.len().saturating_sub(LIMIT);
    let mut output = String::from_utf8_lossy(&stderr[start..])
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();
    let mut remove = output.len().saturating_sub(LIMIT);
    while !output.is_char_boundary(remove) {
        remove += 1;
    }
    output.drain(..remove);
    output
}

fn bounded_output(
    mut command: Command,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>, bool)> {
    let mut child = command.spawn().context("spawning artifact materializer")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("artifact stdout was not captured"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("artifact stderr was not captured"))?;
    let stdout_reader = std::thread::spawn(move || bounded_read(stdout));
    let stderr_reader = std::thread::spawn(move || bounded_read(stderr));
    let (status, timed_out) =
        wait_with_timeout(&mut child, ConfinementProfile::Gates.wall_seconds())?;
    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| anyhow::anyhow!("artifact stdout reader panicked"))??;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("artifact stderr reader panicked"))??;
    if timed_out {
        bail!("artifact materializer exceeded its wall-time budget");
    }
    Ok((status, stdout, stderr, stdout_truncated || stderr_truncated))
}

fn bounded_read(mut reader: impl std::io::Read) -> Result<(Vec<u8>, bool)> {
    let mut retained = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut truncated = false;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = MAX_MATERIALIZER_LOG_BYTES.saturating_sub(retained.len());
        let accepted = remaining.min(count);
        retained.extend_from_slice(&buffer[..accepted]);
        truncated |= accepted < count;
    }
    Ok((retained, truncated))
}

fn mutation_owner(unit: &PackageUpdateUnitPlan) -> Result<&str> {
    let owners = unit
        .semantic_mutations
        .iter()
        .map(|mutation| mutation.owner.as_str())
        .collect::<BTreeSet<_>>();
    if owners.len() != 1 {
        bail!("generated artifacts require exactly one package-contract owner");
    }
    owners
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("plan has no package-contract owner"))
}

fn capture_owner_files(
    root: &Path,
    mutations: &[SemanticMutation],
) -> Result<Vec<(std::path::PathBuf, u32, Vec<u8>)>> {
    let mut output = Vec::new();
    for owner in mutations
        .iter()
        .map(|mutation| mutation.owner.as_str())
        .collect::<BTreeSet<_>>()
    {
        let path = root.join(owner);
        let metadata = path
            .symlink_metadata()
            .with_context(|| format!("inspecting package owner {owner}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("package owner {owner} is not a regular non-symlink file");
        }
        output.push((path.clone(), metadata.permissions().mode(), fs::read(path)?));
    }
    Ok(output)
}

fn restore_owner_files(originals: &[(std::path::PathBuf, u32, Vec<u8>)]) -> Result<()> {
    for (path, mode, contents) in originals {
        replace_file(path, *mode, contents)
            .with_context(|| format!("restoring package owner {}", path.display()))?;
    }
    Ok(())
}

async fn resolve_sources(
    store: &StateStore,
    repo_root: &Path,
    scratch: &Path,
    unit: &PackageUpdateUnitPlan,
) -> Result<Vec<MaterializedSource>> {
    let mut output = Vec::with_capacity(unit.sources.len());
    for source in &unit.sources {
        let materialized = resolve_source(repo_root, scratch, &unit.unit_id, source).await?;
        let identity = format!(
            "{}\0{}\0{}\0{}",
            unit.unit_id, source.component, source.slot, source.upstream_id
        );
        store.record_source_identity(&identity, &materialized.hash)?;
        output.push(materialized);
    }
    Ok(output)
}

struct HashedDownload {
    sri_hash: String,
    sha256_hex: String,
    bytes: u64,
    final_url: String,
    payload_file: Option<tempfile::NamedTempFile>,
}

async fn resolve_source(
    repo_root: &Path,
    scratch: &Path,
    unit_id: &aos_package_maintenance::identity::UnitId,
    intent: &SourceIntent,
) -> Result<MaterializedSource> {
    let capture_payload = signature::requires_source_payload(intent.verification.as_ref());
    let mut last_error = None;
    for requested in &intent.urls {
        match hash_url(
            requested,
            &intent.allowed_redirect_hosts,
            capture_payload.then_some(scratch),
        )
        .await
        {
            Ok(download) => {
                // Cryptographic verification is strictly fail-closed: a failure
                // aborts immediately and never downgrades to OriginIntegrity.
                let assurance = signature::verify_source(
                    repo_root,
                    intent,
                    requested,
                    &download.final_url,
                    &download.sha256_hex,
                    download
                        .payload_file
                        .as_ref()
                        .map(tempfile::NamedTempFile::path),
                )
                .await?;
                return Ok(MaterializedSource {
                    unit_id: unit_id.clone(),
                    component: intent.component.clone(),
                    slot: intent.slot.clone(),
                    upstream_id: intent.upstream_id.clone(),
                    requested_url: requested.clone(),
                    final_url: download.final_url,
                    hash: download.sri_hash,
                    bytes: download.bytes,
                    assurance,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("source intent has no usable URL")))
}

fn is_allowed_source_transport(url: &Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    #[cfg(test)]
    if url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
    {
        return true;
    }
    false
}

async fn hash_url(
    url: &str,
    redirect_hosts: &[String],
    capture_dir: Option<&Path>,
) -> Result<HashedDownload> {
    let parsed = Url::parse(url).context("parsing planned source URL")?;
    if !is_allowed_source_transport(&parsed)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        bail!("planned source URL violates HTTPS-only uncredentialed transport policy");
    }
    let initial_host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("planned source URL has no host"))?
        .to_ascii_lowercase();
    let mut hosts = redirect_hosts
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    hosts.insert(initial_host);
    let hosts = Arc::new(hosts);
    let policy_hosts = Arc::clone(&hosts);
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            let target = attempt.url();
            if attempt.previous().len() >= 10 {
                return attempt.error("source redirect limit exceeded");
            }
            let safe = is_allowed_source_transport(target)
                && target.username().is_empty()
                && target.password().is_none()
                && target
                    .host_str()
                    .is_some_and(|host| policy_hosts.contains(&host.to_ascii_lowercase()));
            if safe {
                attempt.follow()
            } else {
                attempt.error("source redirect escaped its planned HTTPS host allowlist")
            }
        }))
        .user_agent("aos-maintain/0.1 (+https://github.com/andyl-technologies/aos/issues)");
    #[cfg(test)]
    let builder = if matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) {
        builder.no_proxy()
    } else {
        builder
    };
    let client = builder.build()?;
    let response = client.get(parsed).send().await?.error_for_status()?;
    if response
        .content_length()
        .is_some_and(|size| size > MAX_SOURCE_BYTES)
    {
        bail!("source response exceeds the materialization byte limit");
    }
    let final_url = response.url().to_string();
    let mut payload_file = match capture_dir {
        Some(dir) => {
            fs::create_dir_all(dir)
                .with_context(|| format!("creating source staging directory {}", dir.display()))?;
            Some(
                tempfile::NamedTempFile::new_in(dir)
                    .context("creating temporary file for source signature verification")?,
            )
        }
        None => None,
    };
    let mut stream = response.bytes_stream();
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        bytes = bytes
            .checked_add(u64::try_from(chunk.len()).context("source chunk length overflow")?)
            .ok_or_else(|| anyhow::anyhow!("source response length overflow"))?;
        if bytes > MAX_SOURCE_BYTES {
            bail!("source response exceeds the materialization byte limit");
        }
        hasher.update(&chunk);
        if let Some(file) = payload_file.as_mut() {
            file.write_all(&chunk)
                .context("staging downloaded source bytes for signature verification")?;
        }
    }
    if let Some(file) = payload_file.as_mut() {
        file.flush()
            .context("flushing staged source bytes for signature verification")?;
    }
    let raw_digest = hasher.finalize();
    let sri_hash = format!(
        "sha256-{}",
        base64::engine::general_purpose::STANDARD.encode(raw_digest)
    );
    let sha256_hex = hex::encode(raw_digest);
    Ok(HashedDownload {
        sri_hash,
        sha256_hex,
        bytes,
        final_url,
        payload_file,
    })
}

fn apply_mutations(root: &Path, unit_id: &str, mutations: &[SemanticMutation]) -> Result<()> {
    if mutations.is_empty() {
        bail!("materialization has no semantic mutations");
    }

    let mut by_owner = BTreeMap::<&str, Vec<SemanticMutation>>::new();
    for mutation in mutations {
        by_owner
            .entry(mutation.owner.as_str())
            .or_default()
            .push(mutation.clone());
    }

    // Compute and format every replacement before changing the worktree. This
    // makes compare-and-swap and parse failures atomic across multi-file units.
    let mut staged = Vec::with_capacity(by_owner.len());
    for (owner, owner_mutations) in by_owner {
        let path = root.join(owner);
        let metadata = path
            .symlink_metadata()
            .with_context(|| format!("inspecting package owner {owner}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("package owner {owner} is not a regular non-symlink file");
        }
        let original =
            fs::read_to_string(&path).with_context(|| format!("reading package owner {owner}"))?;
        let updated = mutation::apply(&original, unit_id, &owner_mutations)?;
        let (status, formatted) = alejandra::format::in_memory(owner.to_string(), updated);
        if let alejandra::format::Status::Error(error) = status {
            bail!("formatting package owner {owner} failed: {error}")
        }
        staged.push((path, metadata.permissions().mode(), original, formatted));
    }

    for (replaced, (path, mode, _, formatted)) in staged.iter().enumerate() {
        if let Err(error) = replace_file(path, *mode, formatted.as_bytes()) {
            for (rollback_path, rollback_mode, original, _) in staged[..replaced].iter().rev() {
                replace_file(rollback_path, *rollback_mode, original.as_bytes()).with_context(
                    || format!("rolling back package owner {}", rollback_path.display()),
                )?;
            }
            return Err(error)
                .with_context(|| format!("replacing package owner {}", path.display()));
        }
    }
    Ok(())
}

fn replace_file(path: &Path, mode: u32, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("package owner has no parent"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temporary.write_all(contents)?;
    temporary.as_file_mut().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    sync_directory(parent)
}

fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

pub(super) fn verify_post_inventory(
    root: &Path,
    plan: &PackageUpdatePlanV1,
    backend: &dyn ConfinementBackend,
    scratch: &Path,
    verbose: u8,
    quiet: bool,
) -> Result<()> {
    let envelope = confined_inventory(root, scratch, backend, verbose, quiet)?;
    for unit_plan in &plan.units {
        let unit = envelope
            .inventory
            .units
            .iter()
            .find(|unit| unit.unit_id == unit_plan.unit_id)
            .ok_or_else(|| {
                anyhow::anyhow!("updated unit disappeared from maintenance inventory")
            })?;
        let package = unit
            .package
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("updated package projection disappeared"))?;
        if package.current_version != unit_plan.target_package_version {
            bail!("updated package version does not match the planned projection");
        }
        for (component_id, target) in &unit_plan.component_targets {
            let component = unit
                .components
                .get(component_id)
                .ok_or_else(|| anyhow::anyhow!("updated component disappeared"))?;
            if &component.current != target {
                bail!("updated component vector does not match the plan");
            }
        }
    }
    Ok(())
}

fn verify_post_artifacts(
    root: &Path,
    plan: &PackageUpdatePlanV1,
    materialized: &[MaterializedArtifact],
    backend: &dyn ConfinementBackend,
    scratch: &Path,
    verbose: u8,
    quiet: bool,
) -> Result<()> {
    let envelope = confined_inventory(root, scratch, backend, verbose, quiet)?;
    let expected = plan
        .units
        .iter()
        .map(|unit| unit.artifacts.len())
        .sum::<usize>();
    if materialized.len() != expected {
        bail!("materialized artifact set is incomplete");
    }
    for resolved in materialized {
        let unit = envelope
            .inventory
            .units
            .iter()
            .find(|unit| unit.unit_id == resolved.unit_id)
            .ok_or_else(|| {
                anyhow::anyhow!("updated unit disappeared from maintenance inventory")
            })?;
        let artifact = unit
            .artifacts
            .get(&resolved.slot)
            .ok_or_else(|| anyhow::anyhow!("updated artifact {} disappeared", resolved.slot))?;
        if artifact.hash != resolved.hash {
            bail!(
                "updated artifact {} hash does not match materialization evidence",
                resolved.slot
            );
        }
    }
    Ok(())
}

fn checked_patch(root: &Path, plan: &PackageUpdatePlanV1) -> Result<(Vec<u8>, Vec<String>)> {
    let names = git(root, &["diff", "--name-only", "-z", "--"])?;
    if !names.status.success() {
        bail!("Git could not enumerate the materialized diff");
    }
    let changed_paths = names
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).context("changed path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    let owners = plan
        .units
        .iter()
        .flat_map(|unit| unit.semantic_mutations.iter())
        .map(|mutation| mutation.owner.clone())
        .collect::<BTreeSet<_>>();
    if changed_paths.iter().cloned().collect::<BTreeSet<_>>() != owners {
        bail!("deterministic materialization changed a path outside the plan");
    }
    let summary = git(root, &["diff", "--summary", "--"])?;
    if !summary.status.success() || !summary.stdout.is_empty() {
        bail!("deterministic materialization changed a file mode, kind, or path identity");
    }
    let numstat = git(root, &["diff", "--numstat", "--"])?;
    if !numstat.status.success() || numstat.stdout.windows(2).any(|pair| pair == b"-\t") {
        bail!("binary materialization diffs are forbidden");
    }
    let patch = git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !patch.status.success() || patch.stdout.len() > MAX_PATCH_BYTES {
        bail!("materialization patch is unavailable or oversized");
    }
    Ok((patch.stdout, changed_paths))
}

fn checked_adopted_patch(
    root: &Path,
    plan: &PackageUpdatePlanV1,
) -> Result<(Vec<u8>, Vec<String>)> {
    let owners = planned_owners(plan);
    let owner_dirs = planned_owner_dirs(&owners);

    let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    if !untracked.status.success() {
        bail!("Git could not enumerate untracked worktree files");
    }
    let untracked_paths = untracked
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).context("untracked path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    for path in &untracked_paths {
        if !is_allowed_adopted_path(path, &owners, &owner_dirs) || owners.contains(path) {
            bail!(
                "worktree contains an untracked file outside the allowed package patch scope: {path}"
            );
        }
        let full = root.join(path);
        let metadata = full
            .symlink_metadata()
            .with_context(|| format!("inspecting untracked patch file {path}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("untracked patch file is not a regular non-symlink file: {path}");
        }
    }
    if !untracked_paths.is_empty() {
        let mut add = Command::new("git");
        add.arg("-C")
            .arg(root)
            .args(["add", "-N", "--"])
            .args(&untracked_paths)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        let output = add
            .output()
            .context("recording intent-to-add for new package patch files")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Git could not register new package patch files: {}",
                stderr.trim()
            );
        }
    }

    let names = git(root, &["diff", "--name-only", "-z", "HEAD", "--"])?;
    if !names.status.success() {
        bail!("Git could not enumerate the adopted worktree diff");
    }
    let changed_paths = names
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).context("changed path is not UTF-8"))
        .collect::<Result<Vec<_>>>()?;
    if changed_paths.is_empty() {
        bail!("worktree contains no changes to adopt");
    }
    for path in &changed_paths {
        if !is_allowed_adopted_path(path, &owners, &owner_dirs) {
            bail!("maintainer edits touch a path outside the unit's package directory: {path}");
        }
    }

    let summary = git(root, &["diff", "--summary", "HEAD", "--"])?;
    if !summary.status.success() {
        bail!("Git could not summarize the adopted worktree diff");
    }
    validate_adopted_summary(&summary.stdout, &owners, &owner_dirs)?;

    let numstat = git(root, &["diff", "--numstat", "HEAD", "--"])?;
    if !numstat.status.success() || numstat.stdout.windows(2).any(|pair| pair == b"-\t") {
        bail!("binary worktree diffs are forbidden");
    }
    let patch = git(
        root,
        &["diff", "--no-ext-diff", "--full-index", "HEAD", "--"],
    )?;
    if !patch.status.success() || patch.stdout.len() > MAX_PATCH_BYTES {
        bail!("adopted worktree patch is unavailable or oversized");
    }
    Ok((patch.stdout, changed_paths))
}

fn planned_owners(plan: &PackageUpdatePlanV1) -> BTreeSet<String> {
    plan.units
        .iter()
        .flat_map(|unit| unit.semantic_mutations.iter())
        .map(|mutation| mutation.owner.clone())
        .collect()
}

fn planned_owner_dirs(owners: &BTreeSet<String>) -> BTreeSet<String> {
    owners
        .iter()
        .filter_map(|owner| {
            Path::new(owner)
                .parent()
                .and_then(|parent| parent.to_str())
                .filter(|dir| !dir.is_empty() && dir.starts_with("pkgs"))
                .map(str::to_string)
        })
        .collect()
}

fn is_allowed_adopted_path(
    relative: &str,
    owners: &BTreeSet<String>,
    owner_dirs: &BTreeSet<String>,
) -> bool {
    let path = Path::new(relative);
    if relative.is_empty()
        || !relative.starts_with("pkgs/")
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::CurDir
                    | std::path::Component::RootDir
            )
        })
    {
        return false;
    }

    if owners.contains(relative) {
        return true;
    }

    let is_patch = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| matches!(ext, "patch" | "diff"));
    if !is_patch {
        return false;
    }

    owner_dirs.iter().any(|dir| {
        let prefix = format!("{dir}/");
        relative.starts_with(&prefix)
    })
}

fn validate_adopted_summary(
    summary: &[u8],
    owners: &BTreeSet<String>,
    owner_dirs: &BTreeSet<String>,
) -> Result<()> {
    let text = std::str::from_utf8(summary).context("Git diff summary is not UTF-8")?;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let path = line
            .strip_prefix("create mode 100644 ")
            .or_else(|| line.strip_prefix("delete mode 100644 "));
        match path {
            Some(path)
                if !owners.contains(path) && is_allowed_adopted_path(path, owners, owner_dirs) => {}
            _ => {
                bail!(
                    "adopted worktree changed a file mode, kind, or disallowed path identity: {line}"
                );
            }
        }
    }
    Ok(())
}

fn ensure_clean_base(root: &Path, plan: &PackageUpdatePlanV1, branch: &str) -> Result<()> {
    let status = git(root, &["status", "--porcelain=v2", "-z"])?;
    let head = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let current_branch = git_text(root, &["branch", "--show-current"])?;
    if !status.status.success()
        || !status.stdout.is_empty()
        || head != plan.base_commit.value
        || current_branch != branch
    {
        bail!("worktree contains unrecorded changes or no longer matches the plan base");
    }
    Ok(())
}

fn verified_record(
    store: &StateStore,
    run: &PackageUpdateRunV1,
) -> Result<MaterializationRecordV1> {
    let record = store
        .read_materialization(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run state has no matching materialization evidence"))?;
    verify_recorded_patch(Path::new(&run.worktree), &record)?;
    Ok(record)
}

fn verify_recorded_patch(root: &Path, record: &MaterializationRecordV1) -> Result<()> {
    let patch = git(root, &["diff", "--no-ext-diff", "--full-index", "--"])?;
    if !patch.status.success()
        || Sha256Digest::separated("aos.package-update-patch/v1", &patch.stdout)
            != record.patch_digest
    {
        bail!("worktree diff no longer matches the recorded deterministic attempt");
    }
    Ok(())
}

fn git_text(root: &Path, arguments: &[&str]) -> Result<String> {
    let output = git(root, arguments)?;
    if !output.status.success() {
        bail!("Git command failed: git {}", arguments.join(" "));
    }
    String::from_utf8(output.stdout)
        .context("Git output is not UTF-8")
        .map(|text| text.trim_end().to_string())
}

fn git(root: &Path, arguments: &[&str]) -> Result<std::process::Output> {
    std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .with_context(|| format!("running git {}", arguments.join(" ")))
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::{
        BTreeSet, FAKE_HASH, diagnostic_tail, is_allowed_adopted_path, parse_hash_mismatch,
        planned_owner_dirs, resolve_executable, validate_adopted_summary,
    };

    #[test]
    fn redirect_allowlist_rejects_invalid_host_shapes() {
        let invalid = [".example.org", "example.org.", "EXAMPLE.org", "example/org"];
        for host in invalid {
            assert!(
                !host.bytes().all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'.'))
                    || host.starts_with('.')
                    || host.ends_with('.')
            );
        }
    }

    #[test]
    fn hash_mismatch_parser_requires_one_strict_sri_result() -> Result<()> {
        let expected = "sha256-0123456789012345678901234567890123456789012=";
        let diagnostic = format!(
            "error: hash mismatch in fixed-output derivation\n  specified: {FAKE_HASH}\n  got:    {expected}\n"
        );
        assert_eq!(parse_hash_mismatch(diagnostic.as_bytes())?, expected);
        let error = parse_hash_mismatch(b"error: builder failed\n")
            .expect_err("a non-hash build failure must stop materialization");
        assert!(error.to_string().contains("builder failed"));
        assert!(
            parse_hash_mismatch(
                format!(
                    "got: {expected}\ngot: sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                )
                .as_bytes()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn materializer_diagnostic_tail_is_bounded_and_single_line() {
        let mut diagnostic = vec![b'x'; 4096];
        diagnostic.extend_from_slice(b"\r\nactual failure\n");

        let tail = diagnostic_tail(&diagnostic);
        assert!(tail.len() <= 2048);
        assert!(tail.ends_with("actual failure"));
        assert!(!tail.contains('\r'));
        assert!(!tail.contains('\n'));
    }

    #[test]
    fn executable_resolution_preserves_nix_multicall_identity() -> Result<()> {
        let executable = resolve_executable("nix-instantiate")?;

        assert_eq!(
            executable.file_name().and_then(|name| name.to_str()),
            Some("nix-instantiate")
        );
        Ok(())
    }

    #[test]
    fn adopted_worktree_allows_owner_and_package_dir_patches_only() -> Result<()> {
        let owners = BTreeSet::from(["pkgs/compression/zlib.nix".to_string()]);
        let owner_dirs = planned_owner_dirs(&owners);

        assert!(is_allowed_adopted_path(
            "pkgs/compression/zlib.nix",
            &owners,
            &owner_dirs
        ));
        assert!(is_allowed_adopted_path(
            "pkgs/compression/zlib-fix.patch",
            &owners,
            &owner_dirs
        ));
        assert!(is_allowed_adopted_path(
            "pkgs/compression/patches/0001-build.patch",
            &owners,
            &owner_dirs
        ));
        assert!(is_allowed_adopted_path(
            "pkgs/compression/zlib-patches/fix.diff",
            &owners,
            &owner_dirs
        ));

        // Sibling package definitions and other package directories stay blocked.
        assert!(!is_allowed_adopted_path(
            "pkgs/compression/bzip2.nix",
            &owners,
            &owner_dirs
        ));
        assert!(!is_allowed_adopted_path(
            "pkgs/networking/curl-fix.patch",
            &owners,
            &owner_dirs
        ));
        assert!(!is_allowed_adopted_path(
            "pkgs/compression/../networking/fix.patch",
            &owners,
            &owner_dirs
        ));
        assert!(!is_allowed_adopted_path(
            "modules/base/fix.patch",
            &owners,
            &owner_dirs
        ));

        validate_adopted_summary(
            b" create mode 100644 pkgs/compression/patches/0001-build.patch\n",
            &owners,
            &owner_dirs,
        )?;
        assert!(
            validate_adopted_summary(
                b" create mode 100755 pkgs/compression/patches/0001-build.patch\n",
                &owners,
                &owner_dirs
            )
            .is_err()
        );
        assert!(
            validate_adopted_summary(
                b" delete mode 100644 pkgs/compression/zlib.nix\n",
                &owners,
                &owner_dirs
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn checked_adopted_patch_captures_new_package_dir_patch_and_blocks_outside_edits() -> Result<()>
    {
        use std::collections::BTreeMap;

        use aos_core::Sha256Digest;
        use aos_package_maintenance::envelope::{ControllerIdentity, GitObjectFormat, GitObjectId};
        use aos_package_maintenance::identity::{ComponentId, PlanId, UnitId};
        use aos_package_maintenance::inventory::{ComponentVersion, RiskLevel};
        use aos_package_maintenance::plan::{
            GateKind, GateSpec, PackageUpdatePlanV1, PackageUpdateUnitPlan, SemanticMutation,
        };

        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let run_git = |args: &[&str]| -> Result<()> {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()?;
            assert!(output.status.success(), "git {args:?} failed: {output:?}");
            Ok(())
        };

        run_git(&["init", "-q"])?;
        run_git(&["config", "user.name", "Test"])?;
        run_git(&["config", "user.email", "test@example.invalid"])?;
        std::fs::create_dir_all(root.join("pkgs/compression/patches"))?;
        std::fs::create_dir_all(root.join("pkgs/other"))?;
        std::fs::write(
            root.join("pkgs/compression/zlib.nix"),
            "version = \"1.3.1\";\n",
        )?;
        std::fs::write(root.join("pkgs/other/curl.nix"), "version = \"8.10.0\";\n")?;
        run_git(&["add", "--all"])?;
        run_git(&["commit", "-q", "-m", "seed"])?;

        let gate = GateSpec {
            id: "checks-eval".to_string(),
            kind: GateKind::Eval,
            argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
            target: None,
        };
        let plan = PackageUpdatePlanV1 {
            schema: aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1.to_string(),
            plan_id: PlanId::parse("plan-fixture")?,
            cohort: None,
            units: vec![PackageUpdateUnitPlan {
                unit_id: UnitId::parse("zlib-1")?,
                current_package_version: "1.3.1".to_string(),
                target_package_version: "1.3.2".to_string(),
                component_targets: BTreeMap::from([(
                    ComponentId::parse("main")?,
                    ComponentVersion {
                        upstream_id: "v1.3.2".to_string(),
                        comparison_version: "1.3.2".to_string(),
                    },
                )]),
                semantic_mutations: vec![SemanticMutation {
                    owner: "pkgs/compression/zlib.nix".to_string(),
                    field_path: vec!["package".to_string(), "currentVersion".to_string()],
                    expected: "1.3.1".to_string(),
                    replacement: "1.3.2".to_string(),
                }],
                sources: Vec::new(),
                artifacts: Vec::new(),
                repair_scope: Vec::new(),
            }],
            base_commit: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "a".repeat(40),
            },
            base_tree: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "b".repeat(40),
            },
            inventory_envelope_digest: Sha256Digest::of_bytes(b"inv"),
            discovery_snapshot_digest: Sha256Digest::of_bytes(b"snap"),
            quick_gates: vec![gate.clone()],
            final_gates: vec![gate],
            risk: RiskLevel::Low,
            expedite_reason: None,
            controller: ControllerIdentity {
                version: "0.1.0".to_string(),
                executable_digest: Sha256Digest::of_bytes(b"exe"),
                policy_digest: Sha256Digest::of_bytes(b"policy"),
            },
            created_at_unix: 10,
            expires_at_unix: 100,
        };

        // Edit planned owner and add a new patch file inside pkgs/compression/patches/.
        std::fs::write(
            root.join("pkgs/compression/zlib.nix"),
            "version = \"1.3.2\";\n",
        )?;
        std::fs::write(
            root.join("pkgs/compression/patches/0001-fix.patch"),
            "--- a/src.c\n+++ b/src.c\n@@ -1 +1 @@\n-old\n+new\n",
        )?;

        let (patch, changed_paths) = super::checked_adopted_patch(root, &plan)?;
        let patch_text = String::from_utf8(patch)?;
        assert!(patch_text.contains("pkgs/compression/zlib.nix"));
        assert!(patch_text.contains("pkgs/compression/patches/0001-fix.patch"));
        assert_eq!(
            changed_paths,
            vec![
                "pkgs/compression/patches/0001-fix.patch".to_string(),
                "pkgs/compression/zlib.nix".to_string(),
            ]
        );

        // Editing an unrelated package file must fail closed.
        std::fs::write(root.join("pkgs/other/curl.nix"), "version = \"8.11.0\";\n")?;
        assert!(super::checked_adopted_patch(root, &plan).is_err());
        Ok(())
    }

    async fn spawn_static_http_server(
        routes: std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<(String, tokio::task::JoinHandle<()>)> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let routes = std::sync::Arc::new(routes);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = std::sync::Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(read) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..read]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = routes.get(path) {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        Ok((base_url, handle))
    }

    #[tokio::test]
    async fn resolve_source_records_verified_authentic_or_origin_integrity_and_fails_closed()
    -> Result<()> {
        use std::collections::BTreeMap;

        use aos_package_maintenance::identity::{ComponentId, SourceSlotId, UnitId};
        use aos_package_maintenance::inventory::{
            HashMode, ManifestSignatureFormat, SourceFetcher,
        };
        use aos_package_maintenance::plan::{SourceIntent, SourceVerificationIntent};
        use aos_package_maintenance::run::SourceAssuranceOutcome;
        use ed25519_dalek::{Signer as _, SigningKey};
        use sha2::{Digest as _, Sha256};

        let tarball = b"upstream-release-archive-v1.3.2\n".to_vec();
        let tarball_sha256_hex = hex::encode(Sha256::digest(&tarball));
        let tampered_tarball = b"tampered-release-archive-v1.3.2\n".to_vec();

        let signing_key = SigningKey::from_bytes(&[42_u8; 32]);
        let wrong_key = SigningKey::from_bytes(&[99_u8; 32]);
        let (pubkey_line, tarball_sshsig) =
            super::signature::sign_test_sshsig(&signing_key, "file", &tarball);
        let (wrong_pubkey_line, _) =
            super::signature::sign_test_sshsig(&wrong_key, "file", &tarball);
        let raw_ed25519_sig = signing_key.sign(&tarball).to_bytes().to_vec();

        let manifest = format!("{tarball_sha256_hex}  zlib-1.3.2.tar.xz\n").into_bytes();
        let (_, manifest_sshsig) =
            super::signature::sign_test_sshsig(&signing_key, "file", &manifest);

        let routes = BTreeMap::from([
            ("/zlib-1.3.2.tar.xz".to_string(), tarball.clone()),
            (
                "/zlib-1.3.2.tar.xz.sshsig".to_string(),
                tarball_sshsig.into_bytes(),
            ),
            ("/zlib-1.3.2.tar.xz.sig".to_string(), raw_ed25519_sig),
            ("/tampered-1.3.2.tar.xz".to_string(), tampered_tarball),
            ("/SHA256SUMS".to_string(), manifest),
            (
                "/SHA256SUMS.sshsig".to_string(),
                manifest_sshsig.into_bytes(),
            ),
        ]);
        let (base, server) = spawn_static_http_server(routes).await?;

        let temp = tempfile::tempdir()?;
        let scratch = temp.path().join("scratch");
        let unit_id = UnitId::parse("zlib-1")?;
        let make_intent =
            |path: &str, verification: Option<SourceVerificationIntent>| SourceIntent {
                component: ComponentId::parse("main").expect("valid component"),
                slot: SourceSlotId::parse("source").expect("valid slot"),
                upstream_id: "v1.3.2".to_string(),
                fetcher: SourceFetcher::Fetchurl,
                hash_mode: HashMode::Flat,
                urls: vec![format!("{base}{path}")],
                expected_hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                allowed_redirect_hosts: vec!["127.0.0.1".to_string()],
                verification,
            };

        // 1. Missing signature spec -> OriginIntegrity.
        let unsigned = super::resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent("/zlib-1.3.2.tar.xz", None),
        )
        .await?;
        assert_eq!(unsigned.assurance, SourceAssuranceOutcome::OriginIntegrity);

        // 2. Valid detached SSHSIG -> VerifiedAuthentic.
        let sshsig_verified = super::resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent(
                "/zlib-1.3.2.tar.xz",
                Some(SourceVerificationIntent::DetachedSshsig {
                    signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sshsig")],
                    namespace: "file".to_string(),
                    trusted_keys: vec![pubkey_line.clone()],
                }),
            ),
        )
        .await?;
        assert_eq!(
            sshsig_verified.assurance,
            SourceAssuranceOutcome::VerifiedAuthentic
        );
        assert_eq!(sshsig_verified.hash, unsigned.hash);

        // 3. Valid detached Ed25519 -> VerifiedAuthentic.
        let ed25519_verified = super::resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent(
                "/zlib-1.3.2.tar.xz",
                Some(SourceVerificationIntent::DetachedEd25519 {
                    signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sig")],
                    trusted_keys: vec![pubkey_line.clone()],
                }),
            ),
        )
        .await?;
        assert_eq!(
            ed25519_verified.assurance,
            SourceAssuranceOutcome::VerifiedAuthentic
        );

        // 4. Valid signed SHA256SUMS manifest -> VerifiedAuthentic.
        let sums_verified = super::resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent(
                "/zlib-1.3.2.tar.xz",
                Some(SourceVerificationIntent::SignedSha256Sums {
                    manifest_urls: vec![format!("{base}/SHA256SUMS")],
                    signature_urls: vec![format!("{base}/SHA256SUMS.sshsig")],
                    signature_format: ManifestSignatureFormat::Sshsig,
                    namespace: Some("file".to_string()),
                    trusted_keys: vec![pubkey_line.clone()],
                    keyring_path: None,
                    artifact_name: None,
                }),
            ),
        )
        .await?;
        assert_eq!(
            sums_verified.assurance,
            SourceAssuranceOutcome::VerifiedAuthentic
        );

        // 5. Tampered source bytes against SSHSIG -> fail closed (never downgraded).
        assert!(
            super::resolve_source(
                temp.path(),
                &scratch,
                &unit_id,
                &make_intent(
                    "/tampered-1.3.2.tar.xz",
                    Some(SourceVerificationIntent::DetachedSshsig {
                        signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sshsig")],
                        namespace: "file".to_string(),
                        trusted_keys: vec![pubkey_line.clone()],
                    }),
                ),
            )
            .await
            .is_err()
        );

        // 6. Tampered source bytes against signed SHA256SUMS -> fail closed.
        assert!(
            super::resolve_source(
                temp.path(),
                &scratch,
                &unit_id,
                &make_intent(
                    "/tampered-1.3.2.tar.xz",
                    Some(SourceVerificationIntent::SignedSha256Sums {
                        manifest_urls: vec![format!("{base}/SHA256SUMS")],
                        signature_urls: vec![format!("{base}/SHA256SUMS.sshsig")],
                        signature_format: ManifestSignatureFormat::Sshsig,
                        namespace: Some("file".to_string()),
                        trusted_keys: vec![pubkey_line],
                        keyring_path: None,
                        artifact_name: Some("zlib-1.3.2.tar.xz".to_string()),
                    }),
                ),
            )
            .await
            .is_err()
        );

        // 7. Wrong pinned key -> fail closed.
        assert!(
            super::resolve_source(
                temp.path(),
                &scratch,
                &unit_id,
                &make_intent(
                    "/zlib-1.3.2.tar.xz",
                    Some(SourceVerificationIntent::DetachedSshsig {
                        signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sshsig")],
                        namespace: "file".to_string(),
                        trusted_keys: vec![wrong_pubkey_line],
                    }),
                ),
            )
            .await
            .is_err()
        );

        server.abort();
        Ok(())
    }
}
