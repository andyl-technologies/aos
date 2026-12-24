//! Per-destination next-step ordering across publication, TUF metadata, ring rollout, and completion.

use std::time::{Duration, SystemTime};

use anyhow::{Result, bail};
use aos_release_format::plan::SurfaceRole;
use aos_release_format::state::ReleaseState;

use crate::workflow::workdir::{Phase, destination_slug};

use super::{
    DestinationFacts, Next, Options, PhaseFacts, Step, TIMESTAMP_RENEWAL_MARGIN, UploadedCandidate,
    format_time,
};

/// Orders one destination's publication, rollout, and completion.
pub(super) fn next_destination_step(
    destination: &DestinationFacts,
    options: &Options,
) -> Result<Next> {
    let name = destination.name.as_str();
    if let Some(reason) = &destination.halt_blocker {
        return Ok(Next::Wait(format!(
            "rollout halted for {name}: {reason}; prepare a fix-forward release with \
             aos maintain release revert --bad <release-id> --to-commit <sha>"
        )));
    }
    match destination.state {
        Some(ReleaseState::Complete) => Ok(Next::Done(format!("{name} is complete"))),
        None => Ok(publication_step(destination, options)),
        Some(ReleaseState::Published | ReleaseState::Rolling) => {
            if let Some(next) = surface_metadata_step(destination, options, true) {
                return Ok(next);
            }
            if let Some(next) = rollout_step(destination, options)? {
                return Ok(next);
            }
            completion_step(destination, options)
        }
        Some(state) => bail!("destination {name} is in unexpected state {state}"),
    }
}

/// Steps before a destination's publication.
fn publication_step(destination: &DestinationFacts, options: &Options) -> Next {
    if let Some(blocker) = &destination.after_blocker {
        return Next::Wait(blocker.clone());
    }
    // Nothing may reach a first release's surface, not even its qualification
    // reads or TUF state, before the signed bootstrap installed the base.
    if let Some(instruction) = &destination.bootstrap_blocker {
        return Next::Wait(instruction.clone());
    }
    if destination.surface == SurfaceRole::Production {
        // Publication always admits a signed staging decision, even when the
        // profile selects no staging case.
        let mut staging = phase_facts(destination, Phase::Staging);
        staging.has_cases = true;
        if let Some(next) = phase_step(destination, Phase::Staging, staging) {
            return next;
        }
    }
    if let Some(blocker) = &destination.fitness_blocker {
        return Next::Wait(fitness_instruction(blocker));
    }
    // Short-lived timestamps are signed only once nothing else can hold the
    // publication back.
    if let Some(next) = surface_metadata_step(destination, options, false) {
        return next;
    }
    // Enforce strict --stop-after-upload boundary: an active uploaded candidate
    // must be explicitly published or discarded rather than silently released
    // by a plain `advance` invocation.
    if !options.allow_uploaded_candidate
        && let Some(candidate) = &destination.uploaded_candidate
    {
        return Next::Wait(uploaded_candidate_instruction(&destination.name, candidate));
    }
    Next::Run(Step::Publish)
}

/// Renders the human instruction when an active uploaded candidate blocks plain `advance`.
fn uploaded_candidate_instruction(destination: &str, candidate: &UploadedCandidate) -> String {
    match (candidate.revision, candidate.diagnostic.as_deref()) {
        (Some(revision), _) => format!(
            "run aos maintain release publish --to {destination} --stage-revision {revision} \
             (or aos maintain release discard --to {destination} --stage-revision {revision} to cancel)"
        ),
        (None, Some(diagnostic)) => format!(
            "publish/{}/uploaded/ holds an incomplete or unreadable candidate ({diagnostic}); \
             inspect it, discard it, or rerun aos maintain release advance --to {destination} \
             --stop-after-upload",
            destination_slug(destination)
        ),
        (None, None) => format!(
            "run aos maintain release publish --to {destination} \
             (or aos maintain release discard --to {destination} to cancel)"
        ),
    }
}

/// The next surface-metadata step, or `None` when nothing is pending.
///
/// Before publication (`published == false`) this prepares the record, TUF
/// metadata, timestamp, and composed surface; afterwards it publishes the
/// timestamp, renewing and recomposing it first if it expired meanwhile.
fn surface_metadata_step(
    destination: &DestinationFacts,
    options: &Options,
    published: bool,
) -> Option<Next> {
    let metadata = destination.surface_metadata.as_ref()?;
    if metadata.timestamp_published {
        return None;
    }
    if let Some(key) = &metadata.missing_config {
        return Some(Next::Wait(format!(
            "configure {key} in the maintainer configuration; {} publishes its surface's \
             TUF metadata",
            destination.name
        )));
    }
    if !published && metadata.record_required && !metadata.record {
        return Some(Next::Run(Step::Record));
    }
    if !metadata.tuf {
        return Some(tuf_metadata_step(&destination.name, metadata));
    }
    if let Some(next) = timestamp_metadata_step(&destination.name, metadata, options) {
        return Some(next);
    }
    if !metadata.composed {
        return Some(Next::Run(Step::ComposeSurface));
    }
    published.then_some(Next::Run(Step::PublishTimestamp))
}

fn tuf_metadata_step(destination_name: &str, metadata: &super::SurfaceMetadataFacts) -> Next {
    let multiparty_tuf = metadata.multiparty
        || metadata.tuf_targets_signing.prepared
        || metadata.tuf_delegated_signing.prepared
        || metadata.tuf_snapshot_signing.prepared;
    if !multiparty_tuf {
        return Next::Run(Step::Tuf);
    }
    if !metadata.tuf_targets_signing.prepared || !metadata.tuf_delegated_signing.prepared {
        return Next::Run(Step::PrepareTufSigning);
    }
    let targets_missing = metadata
        .tuf_targets_signing
        .threshold
        .saturating_sub(metadata.tuf_targets_signing.collected_shares);
    let delegated_missing = metadata
        .tuf_delegated_signing
        .threshold
        .saturating_sub(metadata.tuf_delegated_signing.collected_shares);
    if targets_missing > 0 || delegated_missing > 0 {
        let slug = destination_slug(destination_name);
        let mut needed = Vec::new();
        if targets_missing > 0 {
            needed.push(format!(
                "{targets_missing} more tuf-targets share(s) ({}/{}) \
                 for publish/{slug}/signing/targets-signing-request.json",
                metadata.tuf_targets_signing.collected_shares,
                metadata.tuf_targets_signing.threshold
            ));
        }
        if delegated_missing > 0 {
            needed.push(format!(
                "{delegated_missing} more tuf-delegated share(s) ({}/{}) \
                 for publish/{slug}/signing/delegated-signing-request.json",
                metadata.tuf_delegated_signing.collected_shares,
                metadata.tuf_delegated_signing.threshold
            ));
        }
        return Next::Wait(format!(
            "collect {} via aos maintain release sign contribute and \
             aos maintain release sign collect --share <PATH>",
            needed.join(" and ")
        ));
    }
    if !metadata.tuf_snapshot_signing.prepared {
        return Next::Run(Step::PrepareTufSnapshotSigning);
    }
    if metadata.tuf_snapshot_signing.collected_shares < metadata.tuf_snapshot_signing.threshold {
        let missing = metadata.tuf_snapshot_signing.threshold
            - metadata.tuf_snapshot_signing.collected_shares;
        let slug = destination_slug(destination_name);
        return Next::Wait(format!(
            "collect {missing} more signature share(s) for tuf-snapshot ({}/{} collected) \
             via aos maintain release sign contribute \
             --request publish/{slug}/signing/snapshot-signing-request.json and \
             aos maintain release sign collect --share <PATH>",
            metadata.tuf_snapshot_signing.collected_shares, metadata.tuf_snapshot_signing.threshold
        ));
    }
    Next::Run(Step::Tuf)
}

fn timestamp_metadata_step(
    destination_name: &str,
    metadata: &super::SurfaceMetadataFacts,
    options: &Options,
) -> Option<Next> {
    match metadata.timestamp_expires {
        None => {
            let multiparty_ts = metadata.multiparty || metadata.timestamp_signing.prepared;
            if !multiparty_ts {
                return Some(Next::Run(Step::RefreshTimestamp));
            }
            if !metadata.timestamp_signing.prepared {
                return Some(Next::Run(Step::PrepareTimestampSigning));
            }
            if let Some(expires) = metadata.pending_timestamp_expires
                && options
                    .now
                    .checked_add(TIMESTAMP_RENEWAL_MARGIN)
                    .is_none_or(|limit| expires <= limit)
            {
                return Some(Next::Run(Step::RetireTimestamp));
            }
            if metadata.timestamp_signing.collected_shares < metadata.timestamp_signing.threshold {
                let missing = metadata.timestamp_signing.threshold
                    - metadata.timestamp_signing.collected_shares;
                let slug = destination_slug(destination_name);
                return Some(Next::Wait(format!(
                    "collect {missing} more signature share(s) for tuf-timestamp ({}/{} collected) \
                     via aos maintain release sign contribute \
                     --request publish/{slug}/signing/timestamp/timestamp-signing-request.json and \
                     aos maintain release sign collect --share <PATH>",
                    metadata.timestamp_signing.collected_shares,
                    metadata.timestamp_signing.threshold
                )));
            }
            Some(Next::Run(Step::RefreshTimestamp))
        }
        Some(expires)
            if options
                .now
                .checked_add(TIMESTAMP_RENEWAL_MARGIN)
                .is_none_or(|limit| expires <= limit) =>
        {
            Some(Next::Run(Step::RetireTimestamp))
        }
        Some(_) => None,
    }
}

/// The next ring step, or `None` when every ring has advanced.
fn rollout_step(destination: &DestinationFacts, options: &Options) -> Result<Option<Next>> {
    let name = destination.name.as_str();
    for (index, _) in destination.ring_observations.iter().enumerate() {
        let ring = u16::try_from(index + 1)?;
        if destination.advanced.iter().any(|done| done.ring == ring) {
            continue;
        }
        if let Some(limit) = options.ring_limit
            && ring > limit
        {
            return Ok(Some(Next::Done(format!(
                "stopped after ring {limit} of {name}"
            ))));
        }
        if let Some(ready) = observation_ready_at(destination, ring)?
            && ready > options.now
        {
            return Ok(Some(Next::Wait(format!(
                "ring {} of {name} observation until {}",
                ring - 1,
                format_time(ready)
            ))));
        }
        let phase = Phase::Rollout(ring);
        if let Some(next) = phase_step(destination, phase, phase_facts(destination, phase)) {
            return Ok(Some(next));
        }
        if let Some(blocker) = &destination.fitness_blocker {
            return Ok(Some(Next::Wait(fitness_instruction(blocker))));
        }
        return Ok(Some(Next::Run(Step::AdvanceRing(ring))));
    }
    Ok(None)
}

/// Steps after the final ring of a destination that is not yet complete.
fn completion_step(destination: &DestinationFacts, options: &Options) -> Result<Next> {
    let name = destination.name.as_str();
    if !destination.requires_completion {
        bail!("{name} advanced its final ring without completing; inspect its journal");
    }
    if let Some(published) = destination.published_at {
        let ready = published
            .checked_add(Duration::from_secs(destination.soak_seconds))
            .ok_or_else(|| anyhow::anyhow!("soak of {name} overflowed"))?;
        if ready > options.now {
            return Ok(Next::Wait(format!(
                "soak of {name} until {}",
                format_time(ready)
            )));
        }
    }
    let phase = Phase::Complete;
    if let Some(next) = phase_step(destination, phase, phase_facts(destination, phase)) {
        return Ok(next);
    }
    if destination.completion_approvals < destination.completion_threshold {
        let missing = destination.completion_threshold - destination.completion_approvals;
        return Ok(Next::Wait(format!(
            "{missing} completion approval(s) needed for {name}: each release-evidence \
             reviewer runs aos maintain release review"
        )));
    }
    Ok(Next::Run(Step::Complete))
}

/// The next step of one hold point, or `None` when it is signed or has no cases.
fn phase_step(destination: &DestinationFacts, phase: Phase, facts: PhaseFacts) -> Option<Next> {
    if !facts.has_cases {
        return None;
    }
    if facts.stale || (facts.rejected && !facts.signed) {
        return Some(Next::Run(Step::Retire(phase)));
    }
    if facts.signed {
        return None;
    }
    if !facts.prepared {
        return Some(Next::Run(Step::Collect(phase)));
    }
    if facts.accepted_reviews < destination.review_threshold {
        let missing = destination.review_threshold - facts.accepted_reviews;
        return Some(Next::Wait(format!(
            "{missing} reviewer signature(s) needed over qualification/{}/{}/prepared/\
             qualification-report.json: run aos maintain release review",
            destination_slug(&destination.name),
            phase.directory_name()
        )));
    }
    Some(Next::Run(Step::Admit(phase)))
}

/// Returns the recorded facts of a phase, or empty facts.
fn phase_facts(destination: &DestinationFacts, phase: Phase) -> PhaseFacts {
    destination.phases.get(&phase).copied().unwrap_or_default()
}

/// Returns when ring `ring` may start: the previous ring's commit plus its window.
fn observation_ready_at(destination: &DestinationFacts, ring: u16) -> Result<Option<SystemTime>> {
    let Some(previous) = ring.checked_sub(1).filter(|previous| *previous > 0) else {
        return Ok(None);
    };
    let Some(done) = destination
        .advanced
        .iter()
        .find(|done| done.ring == previous)
    else {
        bail!(
            "ring {ring} of {} precedes ring {previous}",
            destination.name
        );
    };
    let window = destination
        .ring_observations
        .get(usize::from(previous) - 1)
        .copied()
        .unwrap_or_default();
    done.committed_at
        .checked_add(Duration::from_secs(window))
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("observation window overflowed"))
}

/// Renders the fitness instruction for a fitness failure.
fn fitness_instruction(blocker: &str) -> String {
    format!("record fresh fitness with aos maintain release fitness run <kind> ({blocker})")
}
