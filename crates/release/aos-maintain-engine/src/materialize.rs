//! Bounded source hashing and deterministic attempt-zero mutation.

mod artifacts;
mod patch;
mod sources;
mod verify;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::PACKAGE_UPDATE_MATERIALIZATION_V1;
use aos_package_maintenance::plan::{PackageUpdatePlanV1, PackageUpdateUnitPlan, SemanticMutation};
use aos_package_maintenance::run::{MaterializationRecordV1, PackageUpdateRunV1};
use aos_package_maintenance::workflow::{ActorClass, RunState, TaskStatus};

use super::confinement::ConfinementProvider;
use super::mutation;
use super::state::{self, MaterializationPreimage, StateStore};

pub(super) use artifacts::{parse_hash_mismatch, resolve_executable};
pub(super) use patch::worktree_patch;
pub(super) use verify::verify_post_inventory;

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
    verify::verify_post_inventory(root, plan, backend.as_ref(), scratch.path(), verbose, quiet)?;
    patch::checked_adopted_patch(root, plan)
}

/// Execution context for deterministic candidate materialization.
pub(super) struct MaterializeContext<'a> {
    pub(super) store: &'a StateStore,
    pub(super) plan: &'a PackageUpdatePlanV1,
    pub(super) confinement: &'a dyn ConfinementProvider,
    pub(super) verbose: u8,
    pub(super) quiet: bool,
    pub(super) printer: &'a Printer,
    pub(super) stream: &'a super::JsonlStream,
}

/// Advances a worktree-ready run through deterministic materialization.
///
/// # Errors
///
/// Returns an error for ambiguous interrupted state, unsafe redirects, source
/// transfer failure, semantic compare-and-swap failure, out-of-scope diff, or
/// post-mutation inventory mismatch.
pub(super) async fn execute(
    ctx: &MaterializeContext<'_>,
    run: &mut PackageUpdateRunV1,
) -> Result<MaterializationRecordV1> {
    let MaterializeContext {
        store,
        plan,
        confinement,
        stream,
        ..
    } = *ctx;
    if matches!(run.state, RunState::PolicyValid | RunState::QuickGated) {
        return patch::verified_record(store, run);
    }
    if !matches!(run.state, RunState::WorktreeReady | RunState::Materializing) {
        bail!("run is not at a deterministic materialization boundary");
    }
    let root = std::path::PathBuf::from(&run.worktree);
    if let Some(record) = resume_recorded_materialization(store, run, &root)? {
        return Ok(record);
    }
    if run.state == RunState::Materializing {
        reconcile_interrupted_materialization(store, run, plan)?;
    }
    patch::ensure_clean_base(&root, plan, &run.branch)?;
    let backend = confinement
        .detect()
        .context("verifying local materialization confinement")?;
    let scratch = store.scratch_directory(run.run_id.as_str(), "materialize")?;
    let (_, confinement_record) = artifacts::confined_nix_json(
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

    let total_units = u64::try_from(plan.units.len()).unwrap_or(u64::MAX);
    let (sources, unit_mutations) =
        resolve_plan_sources(ctx, run, &root, &scratch, total_units).await?;
    let mutations = unit_mutations
        .iter()
        .flat_map(|(_, mutations)| mutations.iter().cloned())
        .collect::<Vec<_>>();
    let originals = capture_owner_files(&root, &mutations)?;
    let preimages = build_preimages(&root, &originals)?;
    store.write_materialization_intent(run, &preimages)?;

    let resolved_artifacts = match apply_and_verify_materialization(
        ctx,
        run,
        &root,
        &scratch,
        backend.as_ref(),
        &unit_mutations,
    ) {
        Ok(artifacts) => artifacts,
        Err(error) => {
            restore_owner_files(&originals)?;
            return Err(error);
        }
    };
    let (patch_bytes, changed_paths) = patch::checked_patch(&root, plan)?;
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
        artifacts: resolved_artifacts,
        confinement: confinement_record,
        patch_digest: Sha256Digest::separated("aos.package-update-patch/v1", &patch_bytes),
        changed_paths,
        completed_at_unix: state::now_unix()?,
    };
    record.validate()?;
    store.write_materialization(&record, &patch_bytes)?;
    store.transition(
        run,
        RunState::PolicyValid,
        ActorClass::Controller,
        state::now_unix()?,
    )?;
    Ok(record)
}

fn resume_recorded_materialization(
    store: &StateStore,
    run: &mut PackageUpdateRunV1,
    root: &Path,
) -> Result<Option<MaterializationRecordV1>> {
    let Some(record) = store.read_materialization(run.run_id.as_str())? else {
        return Ok(None);
    };
    patch::verify_recorded_patch(root, &record)?;
    if run.state == RunState::Materializing {
        store.transition(
            run,
            RunState::PolicyValid,
            ActorClass::Controller,
            state::now_unix()?,
        )?;
    }
    Ok(Some(record))
}

async fn resolve_plan_sources<'a>(
    ctx: &MaterializeContext<'a>,
    run: &PackageUpdateRunV1,
    root: &Path,
    scratch: &Path,
    total_units: u64,
) -> Result<(
    Vec<aos_package_maintenance::run::MaterializedSource>,
    Vec<(&'a PackageUpdateUnitPlan, Vec<SemanticMutation>)>,
)> {
    let mut sources = Vec::new();
    let mut unit_mutations = Vec::with_capacity(ctx.plan.units.len());
    ctx.stream.emit(
        "materialize",
        Some(&run.run_id),
        TaskStatus::Running,
        "Resolving planned upstream sources and hashes",
        Some(0),
        Some(total_units),
    )?;
    for (unit_index, unit) in ctx.plan.units.iter().enumerate() {
        let activity = ctx
            .printer
            .activity(&format!("Resolve sources: {}", unit.unit_id));
        let resolved = sources::resolve_sources(ctx.store, root, scratch, unit).await?;
        activity.finish();
        ctx.stream.emit(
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
    Ok((sources, unit_mutations))
}

fn build_preimages(
    root: &Path,
    originals: &[(std::path::PathBuf, u32, Vec<u8>)],
) -> Result<Vec<MaterializationPreimage>> {
    originals
        .iter()
        .map(|(path, mode, contents)| {
            Ok(MaterializationPreimage {
                path: path
                    .strip_prefix(root)
                    .context("materialization owner escaped its worktree")?
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("materialization owner is not UTF-8"))?
                    .to_string(),
                mode: *mode,
                contents: String::from_utf8(contents.clone())
                    .context("materialization owner is not UTF-8")?,
            })
        })
        .collect()
}

fn apply_and_verify_materialization(
    ctx: &MaterializeContext<'_>,
    run: &PackageUpdateRunV1,
    root: &Path,
    scratch: &Path,
    backend: &dyn super::confinement::ConfinementBackend,
    unit_mutations: &[(&PackageUpdateUnitPlan, Vec<SemanticMutation>)],
) -> Result<Vec<aos_package_maintenance::run::MaterializedArtifact>> {
    let mutation_activity = ctx.printer.activity("Apply exact package metadata updates");
    for (unit, mutations) in unit_mutations {
        apply_mutations(root, unit.unit_id.as_str(), mutations)?;
    }
    mutation_activity.finish();

    let mut resolved_artifacts = Vec::new();
    for unit in &ctx.plan.units {
        resolved_artifacts.extend(artifacts::resolve_artifacts(
            root,
            scratch,
            backend,
            unit,
            ctx.verbose,
            ctx.quiet,
            ctx.printer,
        )?);
    }

    let verification = ctx
        .printer
        .activity("Verify candidate inventory and artifact closure");
    ctx.stream.emit(
        "policy",
        Some(&run.run_id),
        TaskStatus::Running,
        "Verifying candidate inventory, artifact closure, and diff policy",
        None,
        None,
    )?;
    verify::verify_post_inventory(root, ctx.plan, backend, scratch, ctx.verbose, ctx.quiet)?;
    verify::verify_post_artifacts(
        root,
        ctx.plan,
        &resolved_artifacts,
        backend,
        scratch,
        ctx.verbose,
        ctx.quiet,
    )?;
    verification.finish();
    Ok(resolved_artifacts)
}

fn reconcile_interrupted_materialization(
    store: &StateStore,
    run: &PackageUpdateRunV1,
    plan: &PackageUpdatePlanV1,
) -> Result<()> {
    let root = Path::new(&run.worktree);
    let Some(preimages) = store.read_materialization_intent(run.run_id.as_str())? else {
        return patch::ensure_clean_base(root, plan, &run.branch);
    };
    let head = crate::git::git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let branch = crate::git::git_text(root, &["branch", "--show-current"])?;
    if head != plan.base_commit.value || branch != run.branch {
        bail!("interrupted materialization no longer has its planned base and branch");
    }
    let changed = crate::git::run_git(root, &["diff", "--name-only", "-z", "HEAD", "--"])?;
    let untracked =
        crate::git::run_git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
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
    patch::ensure_clean_base(root, plan, &run.branch)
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

const MAX_OWNER_FILE_BYTES: usize = 8 * 1024 * 1024;

fn read_owner_file(path: &Path, owner: &str) -> Result<(u32, Vec<u8>)> {
    let mut file = aos_fs::open_regular_nofollow(path, false).map_err(|error| match error {
        aos_fs::FsError::NotRegularFile => {
            anyhow::anyhow!("package owner {owner} is not a regular non-symlink file")
        }
        other => anyhow::Error::new(other).context(format!("inspecting package owner {owner}")),
    })?;
    let mode = file
        .metadata()
        .with_context(|| format!("inspecting package owner {owner}"))?
        .permissions()
        .mode();
    let bytes = aos_fs::read_bounded(&mut file, MAX_OWNER_FILE_BYTES)
        .with_context(|| format!("reading package owner {owner}"))?;
    Ok((mode, bytes))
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
        let (mode, bytes) = read_owner_file(&path, owner)?;
        output.push((path, mode, bytes));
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
        let (mode, original_bytes) = read_owner_file(&path, owner)?;
        let original = String::from_utf8(original_bytes)
            .with_context(|| format!("reading package owner {owner}"))?;
        let updated = mutation::apply(&original, unit_id, &owner_mutations)?;
        let (status, formatted) = alejandra::format::in_memory(owner.to_string(), updated);
        if let alejandra::format::Status::Error(error) = status {
            bail!("formatting package owner {owner} failed: {error}")
        }
        staged.push((path, mode, original, formatted));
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
    aos_fs::write_atomic(path, contents, aos_fs::AtomicWriteOptions::new().mode(mode))
        .with_context(|| format!("replacing package owner {}", path.display()))
}
