//! Release-wide next-step ordering between build, finalization, and verification.

use anyhow::{Result, bail};
use aos_release_format::state::ReleaseState;

use super::{
    FinalizeContainerTarget, FinalizeImageTarget, Next, Options, Output, ReleaseFacts, Step,
};

/// Returns the ordered registry and cache preparation steps that can overlap
/// with pending image finalizations without crossing any manual gate.
///
/// Linux `finalize-image` targets depend only on `plan.json` and the built
/// assemblies, while `prepare-registry -> [accept-transaction ->]
/// finalize-registry -> finalize-cache` depend only on `plan.json`, `build/`,
/// `inputs/source-registry`, and `inputs/container`. Returns an empty vector
/// when no images are pending, any image output is incomplete, a manual gate
/// blocks the next registry step, or the cache is already finalized.
pub(in super::super) fn overlap_registry_steps(
    release: &ReleaseFacts,
    options: &Options,
) -> Vec<Step> {
    if release.global != Some(ReleaseState::Built) {
        return Vec::new();
    }
    if release
        .images
        .iter()
        .any(|image| image.output == Output::Incomplete)
    {
        return Vec::new();
    }
    if !release
        .images
        .iter()
        .any(|image| image.output == Output::Absent)
    {
        return Vec::new();
    }
    if release
        .containers
        .iter()
        .any(|container| container.output != Output::Complete)
    {
        return Vec::new();
    }
    if release.containers.is_empty() && release.container_required && !release.container_input {
        return Vec::new();
    }

    let mut steps = Vec::new();
    let mut prepared = release.registry_prepared;
    let mut finalized = release.registry_finalized;

    if !prepared {
        if !release.source_registry_input {
            return steps;
        }
        steps.push(Step::PrepareRegistry);
        prepared = true;
    }
    if prepared && !finalized {
        if release.transaction_review_required && !release.transaction_accepted {
            if options.accept_transaction {
                steps.push(Step::AcceptTransaction);
            } else {
                return steps;
            }
        }
        steps.push(Step::FinalizeRegistry);
        finalized = true;
    }
    if finalized && !release.cache {
        steps.push(Step::FinalizeCache);
    }
    steps
}

/// Returns the next release-wide step, or `None` once the bundle is verified.
pub(in super::super) fn next_release_step(
    release: &ReleaseFacts,
    options: &Options,
) -> Result<Option<Next>> {
    let Some(global) = release.global else {
        return Ok(Some(Next::Run(Step::Build)));
    };
    match global {
        ReleaseState::Failed => bail!("the release journal records a terminal failure"),
        ReleaseState::Planned => bail!("the build journal has not recorded a completed build"),
        ReleaseState::Built => built_step(release, options).map(Some),
        _ if !release.verified => Ok(Some(Next::Run(Step::Verify))),
        _ => Ok(None),
    }
}

/// Orders the signing and assembly steps between `built` and `finalized`.
fn built_step(release: &ReleaseFacts, options: &Options) -> Result<Next> {
    // Fail closed if any image directory holds a retained failed attempt before
    // launching any remaining image targets.
    for image in &release.images {
        if image.output == Output::Incomplete {
            bail!(
                "images/{}/{} holds a failed finalization attempt without finalized/; \
                 retain it elsewhere, remove it from the work directory, and rerun",
                image.platform,
                image.system_variant
            );
        }
    }
    let pending_images: Vec<FinalizeImageTarget> = release
        .images
        .iter()
        .filter(|image| image.output == Output::Absent)
        .map(|image| FinalizeImageTarget {
            system_variant: image.system_variant.clone(),
            platform: image.platform,
        })
        .collect();
    if !pending_images.is_empty() {
        return Ok(Next::Run(Step::FinalizeImages(pending_images)));
    }
    for container in &release.containers {
        if container.output == Output::Incomplete {
            bail!(
                "containers/{} holds a failed finalization attempt without finalized/; \
                 retain it elsewhere, remove it from the work directory, and rerun",
                container.image
            );
        }
    }
    let pending_containers: Vec<FinalizeContainerTarget> = release
        .containers
        .iter()
        .filter(|container| container.output == Output::Absent)
        .map(|container| FinalizeContainerTarget {
            repository: container.repository.clone(),
            image: container.image.clone(),
        })
        .collect();
    if !pending_containers.is_empty() {
        return Ok(Next::Run(Step::FinalizeContainers(pending_containers)));
    }
    if release.containers.is_empty() && release.container_required && !release.container_input {
        return Ok(Next::Wait(
            "this legacy plan lacks ReleasePlan.containers; declare planned containers in \
             plan.json (recommended) or place a signed OCI release bundle at inputs/container/, \
             then rerun advance"
                .to_owned(),
        ));
    }
    if !release.registry_prepared {
        if !release.source_registry_input {
            return Ok(Next::Wait(
                "place a clean authoring registry clone at the planned base commit at \
                 inputs/source-registry/, then rerun advance"
                    .to_owned(),
            ));
        }
        return Ok(Next::Run(Step::PrepareRegistry));
    }
    if !release.registry_finalized {
        if release.transaction_review_required && !release.transaction_accepted {
            if options.accept_transaction {
                return Ok(Next::Run(Step::AcceptTransaction));
            }
            return Ok(Next::Wait(
                "review registry/transaction.json with registry/prepared/, then rerun \
                 advance with --accept-transaction"
                    .to_owned(),
            ));
        }
        return Ok(Next::Run(Step::FinalizeRegistry));
    }
    if !release.cache {
        return Ok(Next::Run(Step::FinalizeCache));
    }
    if !release.advisory_input {
        return Ok(Next::Run(Step::GenerateAdvisoryDisposition));
    }
    if !release.assembled {
        return Ok(Next::Run(Step::Assemble));
    }
    if release.finalize_signing.multiparty || release.finalize_signing.prepared {
        if !release.finalize_signing.prepared {
            return Ok(Next::Run(Step::PrepareFinalizeSigning));
        }
        if release.finalize_signing.collected_shares < release.finalize_signing.threshold {
            let missing =
                release.finalize_signing.threshold - release.finalize_signing.collected_shares;
            return Ok(Next::Wait(format!(
                "collect {missing} more signature share(s) for release-manifest \
                 ({}/{} collected) via aos maintain release sign contribute \
                 --request finalized/signing/signing-request.json and \
                 aos maintain release sign collect --share <PATH>",
                release.finalize_signing.collected_shares, release.finalize_signing.threshold
            )));
        }
    }
    Ok(Next::Run(Step::Finalize))
}
