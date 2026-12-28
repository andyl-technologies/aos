//! `aos maintain release new`: derive the plan request and freeze the plan.
//!
//! The request (`aos.release.plan-request/v1`) comes from the maintainer
//! configuration (plus optional `--hub` and `--tier` CLI flags) and live state
//! behind [`LiveState`]:
//!
//! - the exported qualification contract (the `step contract` leaf over Nix);
//! - every configured surface's identity (Hub `/.well-known/aos-deployment`,
//!   or a static surface's `.aos-surface`); `[surfaces.staging]` is required
//!   for `production`-tier registries and optional for `testing`-tier
//!   registries publishing directly to `[surfaces.production]`;
//! - the registry base read from `[surfaces.staging]` when configured, or from
//!   `[surfaces.production]` for a single-surface `testing`-tier configuration:
//!   the current ready publication through Hub RPC, or `<readback>/HEAD`
//!   resolved through `info/refs` on a static surface (static surfaces always
//!   plan generation 0 and compare-and-swap on the commit alone).
//!
//! A registry's first release has no prior published release:
//!
//! - When the base surface holds no ready publication (including a Hub whose
//!   only prior publications are `failed`), `--first-release --source-registry
//!   <clone>` plans the root commit of the clean, single-commit authoring
//!   clone at generation 0 and records `first_release` in the request.
//!   `advance` then refuses to publish to a surface until `step bootstrap` has
//!   installed that base there.
//! - When a Hub base surface already holds a ready publication at
//!   generation > 0 with a `fresh` index at that commit and zero published
//!   releases (verified fail-closed via `RegistryService.GetRegistry` and
//!   `RegistryService.ListReleases`; on a two-surface config, `production`
//!   must also be bootstrapped at the same base commit with a fresh index and
//!   zero published releases), `--first-release` plans from that bootstrapped
//!   base directly (`--source-registry` is optional and, if supplied, must
//!   match the served base commit and registry name). Because every configured
//!   surface already holds the base, `advance` requires no `step bootstrap`
//!   evidence and still compare-and-swaps against `registry_base_commit`.
//! - Without `--first-release`, an empty base surface is an error; with
//!   `--first-release`, a surface that already has one or more published
//!   releases is an error, so neither path can substitute for the other.
//!
//! Hub reads authenticate with the surface's `token_credential`, else
//! `AOS_TOKEN`, else the active `aos hub login` profile for the surface
//! origin.
//!
//! The destinations are the contract's destinations for the registry tier
//! whose channel kind the version's class allows. The predecessor bundle is
//! verified offline and names the qualification predecessor; the `step plan`
//! leaf derives the change scope against its manifest and verifies any
//! `--override` envelopes before it writes `plan.json`.

mod assemble;
mod inputs;

use anyhow::Result;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_release_format::canonical;
use aos_release_format::plan::SurfaceRole;
use aos_release_format::signing::SignerRole;

use super::super::capture;
use super::super::config::MaintainerConfig;
use super::super::plan;
use super::super::tooling::ToolingEnvironment;
use super::keys;
use super::workdir::digest_string;
use crate::options::{ReleaseNewArgs, ReleasePlanArgs};

use self::assemble::prepare;
use self::inputs::Live;
pub(super) use self::inputs::predecessor_manifest;

#[cfg(test)]
use anyhow::{Context as _, bail};
#[cfg(test)]
use aos_registry_authoring::registry::release::RootRegistryBase;
#[cfg(test)]
use aos_release_format::digest::Sha256Digest;
#[cfg(test)]
use aos_release_format::plan::ReleasePlanRequest;
#[cfg(test)]
use aos_release_format::qualification::QualificationContract;
#[cfg(test)]
use async_trait::async_trait;

#[cfg(test)]
use self::inputs::{
    LiveState, RegistryBase, UnsignedImageAssembly, first_release_base, hub_has_published_releases,
    hub_served_base,
};
#[cfg(test)]
use super::workdir;

/// Starts a release and freezes its plan.
///
/// # Errors
/// Returns an error for a registry other than the configured one, a work
/// directory that already holds a plan, a failed live lookup, or a plan the
/// planner rejects.
pub(super) async fn run(args: &ReleaseNewArgs, nix: &NixRunner, printer: &Printer) -> Result<()> {
    // A plan frozen by a development build would bind no tooling closure;
    // refuse before reading anything else.
    let tooling = ToolingEnvironment::require()?;
    let explicit_tier = args
        .tier
        .as_deref()
        .map(str::parse::<aos_release_format::registry::RegistryTier>)
        .transpose()?;
    let (config_path, config) =
        MaintainerConfig::load_with_tier(args.config.as_deref(), explicit_tier)?;
    // Suppress inner leaf JSON emission when `--json` is active so stdout
    // carries exactly one `aos.release.porcelain-new/v1` document.
    let quiet_printer = Printer::new(0, true, false);
    let leaf_printer = if printer.mode() == OutputMode::Json {
        &quiet_printer
    } else {
        printer
    };
    let live = Live {
        nix,
        printer: leaf_printer,
    };
    let prepared = prepare(args, &config_path, &config, &live).await?;
    for (label, value) in &prepared.summary {
        printer.kv(label, value);
    }
    printer.kv("tooling", &tooling.closure().display().to_string());

    let work = &prepared.work;
    if args.request_only {
        if printer.json_if_active(&serde_json::json!({
            "schema_version": "aos.release.porcelain-new/v1",
            "release_id": prepared.request.release_id,
            "version": prepared.request.version,
            "registry": prepared.request.registry,
            "request_only": true,
            "first_release": prepared.request.first_release,
            "work_dir": work.root(),
            "request": work.request(),
            "tooling": tooling.closure(),
        })) {
            return Ok(());
        }
        printer.success(&format!(
            "Derived {}; rerun without --request-only to freeze the plan",
            work.request().display()
        ));
        return Ok(());
    }
    printer.info(&format!(
        "Planning {} destination(s) for {}",
        prepared.request.destinations.len(),
        prepared.request.release_id
    ));
    let branch_prefix = args
        .branch_prefix
        .clone()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var(plan::BRANCH_PREFIX_ENV)
                .ok()
                .filter(|value| !value.is_empty())
        })
        .or_else(|| config.branch_prefix.clone());
    plan::run(
        &ReleasePlanArgs {
            request: work.request(),
            contributor_authorization: work.contributor_authorization(),
            predecessor_manifest: predecessor_manifest(&config),
            overrides: args.override_dir.iter().cloned().collect(),
            override_keys: if args.override_dir.is_some() {
                keys::role_specs(&config, SignerRole::ReleaseEvidence)?
            } else {
                Vec::new()
            },
            branch_prefix,
            output: work.plan(),
        },
        nix,
        leaf_printer,
    )?;
    if !work.index_path().exists() {
        work.create_index(&prepared.index)?;
    }

    let plan_bytes = capture::control_file(&work.plan(), "release plan")?;
    let plan: aos_release_format::plan::ReleasePlan =
        canonical::from_slice(&plan_bytes, "release plan")?;
    let plan_digest_typed = aos_release_format::digest::Sha256Digest::of_bytes(&plan_bytes);
    let _ = super::state_db::StateDb::open_or_init(
        &work.state_db(),
        &plan,
        plan_digest_typed,
        &prepared.index.created_at,
    )?;
    let plan_digest = digest_string(&plan_bytes);
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-new/v1",
        "release_id": plan.release_id,
        "version": plan.version,
        "registry": plan.registry,
        "request_only": false,
        "first_release": prepared.request.first_release,
        "plan_digest": plan_digest,
        "change_scope": plan.change_scope,
        "destinations": plan.destinations.iter().map(|destination| serde_json::json!({
            "name": destination.name,
            "profile": destination.profile,
            "profile_digest": destination.profile_digest,
            "soak_seconds": destination.soak_seconds,
            "rings": destination.rings.len(),
        })).collect::<Vec<_>>(),
        "work_dir": work.root(),
        "plan": work.plan(),
        "tooling": tooling.closure(),
    })) {
        return Ok(());
    }
    printer.kv("Plan digest", &plan_digest);
    if let Some(scope) = &plan.change_scope {
        printer.kv("Change scope", &scope.reason);
    }
    for destination in &plan.destinations {
        printer.kv(
            &destination.name,
            &format!(
                "profile {} ({}), soak {}s, {} ring(s)",
                destination.profile,
                destination.profile_digest,
                destination.soak_seconds,
                destination.rings.len()
            ),
        );
    }
    if prepared.request.first_release {
        if plan.registry_base_generation == 0 {
            if plan.has_surface(SurfaceRole::Staging) {
                printer.info(&format!(
                    "First release: before advancing, install base {} on each surface with \
                     signed registry-bootstrap intents for this plan digest and \
                     aos maintain release step bootstrap --output {} (staging first, then {})",
                    plan.registry_base_commit,
                    work.bootstrap(SurfaceRole::Staging).display(),
                    work.bootstrap(SurfaceRole::Production).display(),
                ));
            } else {
                printer.info(&format!(
                    "First release: before advancing, install base {} on the production surface with \
                     signed registry-bootstrap intents for this plan digest and \
                     aos maintain release step bootstrap --environment production --output {}",
                    plan.registry_base_commit,
                    work.bootstrap(SurfaceRole::Production).display(),
                ));
            }
        } else {
            printer.info(&format!(
                "First release on bootstrapped base {} (generation {}): no surface bootstrap step required",
                plan.registry_base_commit, plan.registry_base_generation,
            ));
        }
    }
    printer.success(&format!(
        "Started {} in {}",
        plan.release_id,
        work.root().display()
    ));
    Ok(())
}

#[cfg(test)]
#[path = "../new_tests.rs"]
mod tests;
