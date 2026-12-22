//! Release-wide next-step ordering between build, finalization, and verification.

use anyhow::{Result, bail};
use aos_release_format::state::ReleaseState;

use super::{FinalizeImageTarget, Next, Options, Output, ReleaseFacts, Step};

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
    if release.container_required && !release.container_input {
        return Ok(Next::Wait(
            "place the externally signed OCI release bundle (container-release.json, \
             signature-input.json, layout/) at inputs/container/, then rerun advance"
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
        return Ok(Next::Wait(
            "write the reviewed advisory disposition for build/evidence/sbom.spdx.json to \
             inputs/advisory-disposition.json, then rerun advance"
                .to_owned(),
        ));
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
