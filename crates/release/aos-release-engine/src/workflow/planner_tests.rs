//! Next-step computation over synthetic journal summaries and layouts.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use aos_release_format::plan::SurfaceRole;
use aos_release_format::platform::Platform;
use aos_release_format::state::ReleaseState;

use super::*;

const HOUR: Duration = Duration::from_secs(3_600);

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000)
}

fn options() -> Options {
    Options {
        accept_transaction: false,
        ring_limit: None,
        allow_uploaded_candidate: false,
        now: now(),
    }
}

fn finalized_release() -> ReleaseFacts {
    ReleaseFacts {
        global: Some(ReleaseState::Finalized),
        verified: true,
        ..ReleaseFacts::default()
    }
}

fn built_release() -> ReleaseFacts {
    ReleaseFacts {
        global: Some(ReleaseState::Built),
        images: vec![ImageFact {
            system_variant: "server".to_owned(),
            platform: Platform::X86_64Linux,
            output: Output::Complete,
        }],
        source_registry_input: true,
        ..ReleaseFacts::default()
    }
}

fn staging() -> DestinationFacts {
    DestinationFacts {
        name: "staging/edge".to_owned(),
        surface: SurfaceRole::Staging,
        requires_staging: false,
        state: None,
        halt_blocker: None,
        uploaded_candidate: None,
        after_blocker: None,
        bootstrap_blocker: None,
        fitness_blocker: None,
        surface_metadata: None,
        review_threshold: 0,
        phases: BTreeMap::new(),
        ring_observations: vec![0],
        advanced: Vec::new(),
        published_at: None,
        soak_seconds: 0,
        requires_completion: false,
        completion_threshold: 2,
        completion_approvals: 0,
    }
}

fn stable() -> DestinationFacts {
    DestinationFacts {
        name: "production/stable".to_owned(),
        surface: SurfaceRole::Production,
        requires_staging: true,
        review_threshold: 1,
        ring_observations: vec![86_400, 172_800, 0],
        soak_seconds: 604_800,
        requires_completion: true,
        ..staging()
    }
}

fn run(step: Step) -> Next {
    Next::Run(step)
}

fn waits(next: &Next, fragment: &str) -> bool {
    matches!(next, Next::Wait(text) if text.contains(fragment))
}

#[test]
fn a_new_release_builds_first() -> anyhow::Result<()> {
    assert_eq!(
        next(&ReleaseFacts::default(), &staging(), &options())?,
        run(Step::Build)
    );
    Ok(())
}

#[test]
fn active_uploaded_candidate_blocks_plain_advance_until_explicit_publish_or_discard()
-> anyhow::Result<()> {
    let mut destination = staging();
    destination.uploaded_candidate = Some(UploadedCandidate {
        revision: Some(3),
        diagnostic: None,
    });

    // Plain `advance` must never silently publish a --stop-after-upload candidate.
    let decision = next(&finalized_release(), &destination, &options())?;
    assert!(waits(
        &decision,
        "aos maintain release publish --to staging/edge --stage-revision 3"
    ));
    assert!(waits(&decision, "aos maintain release discard"));

    // Explicit `publish` / `--stop-after-upload` opts in and runs Step::Publish.
    let mut allowed = options();
    allowed.allow_uploaded_candidate = true;
    assert_eq!(
        next(&finalized_release(), &destination, &allowed)?,
        run(Step::Publish)
    );
    Ok(())
}

#[test]
fn built_releases_finalize_images_then_sign_and_assemble_in_order() -> anyhow::Result<()> {
    let mut release = built_release();
    release.images[0].output = Output::Absent;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeImages(vec![FinalizeImageTarget {
            system_variant: "server".to_owned(),
            platform: Platform::X86_64Linux,
        }]))
    );

    // Multiple absent Linux image targets are batched for concurrent execution,
    // and completed siblings are skipped on resume.
    let mut multi = built_release();
    multi.images = vec![
        ImageFact {
            system_variant: "server".to_owned(),
            platform: Platform::X86_64Linux,
            output: Output::Absent,
        },
        ImageFact {
            system_variant: "server".to_owned(),
            platform: Platform::Aarch64Linux,
            output: Output::Absent,
        },
    ];
    let step = next(&multi, &staging(), &options())?;
    assert_eq!(
        step,
        run(Step::FinalizeImages(vec![
            FinalizeImageTarget {
                system_variant: "server".to_owned(),
                platform: Platform::X86_64Linux,
            },
            FinalizeImageTarget {
                system_variant: "server".to_owned(),
                platform: Platform::Aarch64Linux,
            },
        ]))
    );
    multi.images[0].output = Output::Complete;
    assert_eq!(
        next(&multi, &staging(), &options())?,
        run(Step::FinalizeImages(vec![FinalizeImageTarget {
            system_variant: "server".to_owned(),
            platform: Platform::Aarch64Linux,
        }]))
    );

    release.images[0].output = Output::Complete;
    release.container_required = true;
    assert!(waits(
        &next(&release, &staging(), &options())?,
        "inputs/container/"
    ));

    release.container_input = true;
    release.source_registry_input = false;
    assert!(waits(
        &next(&release, &staging(), &options())?,
        "inputs/source-registry/"
    ));

    release.source_registry_input = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::PrepareRegistry)
    );

    release.registry_prepared = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeRegistry)
    );

    release.registry_finalized = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeCache)
    );

    release.cache = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::GenerateAdvisoryDisposition)
    );

    release.advisory_input = true;
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Assemble));

    release.assembled = true;
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Finalize));

    release.global = Some(ReleaseState::Finalized);
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Verify));
    Ok(())
}

#[test]
fn transaction_review_stops_until_accepted() -> anyhow::Result<()> {
    let mut release = built_release();
    release.registry_prepared = true;
    release.transaction_review_required = true;
    let waiting = next(&release, &staging(), &options())?;
    assert!(waits(&waiting, "--accept-transaction"));

    let accepting = Options {
        accept_transaction: true,
        ..options()
    };
    assert_eq!(
        next(&release, &staging(), &accepting)?,
        run(Step::AcceptTransaction)
    );

    release.transaction_accepted = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeRegistry)
    );
    Ok(())
}

#[test]
fn staging_destinations_publish_then_advance_their_single_ring() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = staging();
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Publish)
    );

    destination.state = Some(ReleaseState::Published);
    destination.published_at = Some(now());
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );

    destination.state = Some(ReleaseState::Complete);
    assert!(matches!(
        next(&release, &destination, &options())?,
        Next::Done(_)
    ));

    // A final ring that left the destination rolling contradicts the profile.
    destination.state = Some(ReleaseState::Rolling);
    destination.advanced = vec![AdvancedRing {
        ring: 1,
        committed_at: now(),
    }];
    assert!(next(&release, &destination, &options()).is_err());
    Ok(())
}

#[test]
fn direct_testing_production_edge_publishes_without_staging_qualification_or_release_record()
-> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = DestinationFacts {
        name: "production/edge".to_owned(),
        surface: SurfaceRole::Production,
        requires_staging: false,
        surface_metadata: owns_metadata(false),
        ..staging()
    };

    // Skips Phase::Staging qualification and Step::Record; goes straight to TUF.
    assert_eq!(next(&release, &destination, &options())?, run(Step::Tuf));
    metadata(&mut destination).tuf = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RefreshTimestamp)
    );
    metadata(&mut destination).timestamp_expires = Some(now() + 47 * HOUR);
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::ComposeSurface)
    );
    metadata(&mut destination).composed = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Publish)
    );

    destination.state = Some(ReleaseState::Published);
    destination.published_at = Some(now());
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::PublishTimestamp)
    );
    metadata(&mut destination).timestamp_published = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );
    destination.state = Some(ReleaseState::Complete);
    assert!(matches!(
        next(&release, &destination, &options())?,
        Next::Done(_)
    ));
    Ok(())
}

#[test]
fn first_release_publication_waits_for_the_surface_bootstrap() -> anyhow::Result<()> {
    let release = finalized_release();
    let instruction =
        "bootstrap the staging surface with step bootstrap --output bootstrap/staging";

    let mut destination = staging();
    destination.bootstrap_blocker = Some(instruction.to_owned());
    assert!(waits(
        &next(&release, &destination, &options())?,
        "bootstrap/staging"
    ));

    // The production surface waits before its staging-phase qualification,
    // which would otherwise read an unbootstrapped surface's state.
    let mut production = stable();
    production.bootstrap_blocker = Some(instruction.replace("staging", "production"));
    assert!(waits(
        &next(&release, &production, &options())?,
        "bootstrap/production"
    ));

    // An unmet `after` dependency is reported first.
    production.after_blocker = Some("publish a staging destination first".to_owned());
    assert!(waits(
        &next(&release, &production, &options())?,
        "staging destination first"
    ));

    destination.bootstrap_blocker = None;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Publish)
    );

    // A first release on an already-bootstrapped zero-release Hub surface
    // carries no bootstrap_blocker and proceeds straight to surface metadata / publication.
    let mut direct_bootstrapped = DestinationFacts {
        name: "production/edge".to_owned(),
        surface: SurfaceRole::Production,
        requires_staging: false,
        bootstrap_blocker: None,
        surface_metadata: owns_metadata(false),
        ..staging()
    };
    assert_eq!(
        next(&release, &direct_bootstrapped, &options())?,
        run(Step::Tuf)
    );
    direct_bootstrapped.surface_metadata = None;
    assert_eq!(
        next(&release, &direct_bootstrapped, &options())?,
        run(Step::Publish)
    );
    Ok(())
}

#[test]
fn production_publication_requires_after_reviewed_staging_evidence_and_fitness()
-> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = stable();
    destination.after_blocker = Some("publish a staging destination first".to_owned());
    assert!(waits(
        &next(&release, &destination, &options())?,
        "staging destination first"
    ));

    destination.after_blocker = None;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Collect(Phase::Staging))
    );

    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            ..PhaseFacts::default()
        },
    );
    let waiting = next(&release, &destination, &options())?;
    assert!(waits(&waiting, "1 reviewer signature(s)"));
    assert!(waits(
        &waiting,
        "qualification/production-stable/staging/prepared/"
    ));

    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            rejected: true,
            ..PhaseFacts::default()
        },
    );
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Retire(Phase::Staging))
    );

    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            ..PhaseFacts::default()
        },
    );
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Admit(Phase::Staging))
    );

    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            ..PhaseFacts::default()
        },
    );
    destination.fitness_blocker = Some("production/stable requires fresh key-rotation".into());
    assert!(waits(
        &next(&release, &destination, &options())?,
        "aos maintain release fitness run"
    ));

    destination.fitness_blocker = None;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Publish)
    );
    Ok(())
}

fn published_stable() -> DestinationFacts {
    let mut destination = stable();
    destination.state = Some(ReleaseState::Published);
    destination.published_at = Some(now() - 10 * 24 * HOUR);
    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            ..PhaseFacts::default()
        },
    );
    for ring in 1..=3 {
        destination.phases.insert(
            Phase::Rollout(ring),
            PhaseFacts {
                has_cases: true,
                ..PhaseFacts::default()
            },
        );
    }
    destination.phases.insert(
        Phase::Complete,
        PhaseFacts {
            has_cases: true,
            ..PhaseFacts::default()
        },
    );
    destination
}

#[test]
fn rings_wait_for_observation_and_rollout_qualification() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = published_stable();
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Collect(Phase::Rollout(1)))
    );

    destination.phases.insert(
        Phase::Rollout(1),
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            ..PhaseFacts::default()
        },
    );
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );

    // Ring 1 committed an hour ago; its 24-hour window has not elapsed.
    destination.state = Some(ReleaseState::Rolling);
    destination.advanced.push(AdvancedRing {
        ring: 1,
        committed_at: now() - HOUR,
    });
    let waiting = next(&release, &destination, &options())?;
    assert!(waits(
        &waiting,
        "ring 1 of production/stable observation until"
    ));

    let later = Options {
        now: now() + 24 * HOUR,
        ..options()
    };
    assert_eq!(
        next(&release, &destination, &later)?,
        run(Step::Collect(Phase::Rollout(2)))
    );

    let limited = Options {
        ring_limit: Some(1),
        ..later
    };
    assert_eq!(
        next(&release, &destination, &limited)?,
        Next::Done("stopped after ring 1 of production/stable".to_owned())
    );
    Ok(())
}

#[test]
fn rings_without_rollout_cases_advance_directly() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = published_stable();
    destination.phases.remove(&Phase::Rollout(1));
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );
    Ok(())
}

#[test]
fn qualified_destinations_soak_then_collect_approvals_and_complete() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = published_stable();
    destination.state = Some(ReleaseState::Rolling);
    destination.advanced = (1..=3)
        .map(|ring| AdvancedRing {
            ring,
            committed_at: now() - 5 * 24 * HOUR,
        })
        .collect();

    destination.published_at = Some(now() - HOUR);
    assert!(waits(
        &next(&release, &destination, &options())?,
        "soak of production/stable until"
    ));

    destination.published_at = Some(now() - 8 * 24 * HOUR);
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Collect(Phase::Complete))
    );

    destination.phases.insert(
        Phase::Complete,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            ..PhaseFacts::default()
        },
    );
    destination.completion_approvals = 1;
    assert!(waits(
        &next(&release, &destination, &options())?,
        "1 completion approval(s) needed"
    ));

    destination.completion_approvals = 2;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Complete)
    );
    Ok(())
}

#[test]
fn failed_journals_stop_the_driver() {
    let release = ReleaseFacts {
        global: Some(ReleaseState::Failed),
        ..ReleaseFacts::default()
    };
    assert!(next(&release, &staging(), &options()).is_err());
}

#[test]
fn stale_admissions_are_retired_and_recollected() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = published_stable();
    destination.phases.insert(
        Phase::Rollout(1),
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            stale: true,
            ..PhaseFacts::default()
        },
    );
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Retire(Phase::Rollout(1)))
    );

    // A signed admission is used even if a reviewer later rejected the report.
    destination.phases.insert(
        Phase::Rollout(1),
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            rejected: true,
            ..PhaseFacts::default()
        },
    );
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );
    Ok(())
}

/// Surface metadata of a destination that publishes first on its surface.
fn owns_metadata(record_required: bool) -> Option<SurfaceMetadataFacts> {
    Some(SurfaceMetadataFacts {
        record_required,
        ..SurfaceMetadataFacts::default()
    })
}

/// Returns the destination's surface-metadata facts for in-place edits.
fn metadata(destination: &mut DestinationFacts) -> &mut SurfaceMetadataFacts {
    destination
        .surface_metadata
        .as_mut()
        .expect("destination owns surface metadata")
}

#[test]
fn first_staging_publication_carries_tuf_metadata_then_publishes_its_timestamp()
-> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = staging();
    destination.surface_metadata = owns_metadata(false);
    assert_eq!(next(&release, &destination, &options())?, run(Step::Tuf));

    metadata(&mut destination).tuf = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RefreshTimestamp)
    );

    metadata(&mut destination).timestamp_expires = Some(now() + 47 * HOUR);
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::ComposeSurface)
    );

    metadata(&mut destination).composed = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Publish)
    );

    assert!(super::super::advance::publication_step(&Step::Publish));

    // The timestamp moves only after the immutable metadata is served.
    destination.state = Some(ReleaseState::Published);
    destination.published_at = Some(now());
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::PublishTimestamp)
    );

    assert!(super::super::advance::publication_step(
        &Step::PublishTimestamp
    ));

    metadata(&mut destination).timestamp_published = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );
    assert!(!super::super::advance::publication_step(
        &Step::AdvanceRing(1)
    ));
    Ok(())
}

#[test]
fn first_production_publication_records_after_signed_staging_and_fitness() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = stable();
    destination.surface_metadata = owns_metadata(true);
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Collect(Phase::Staging))
    );

    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            prepared: true,
            accepted_reviews: 1,
            signed: true,
            ..PhaseFacts::default()
        },
    );
    destination.fitness_blocker = Some("production/stable requires fresh key-rotation".into());
    assert!(waits(
        &next(&release, &destination, &options())?,
        "aos maintain release fitness run"
    ));

    destination.fitness_blocker = None;
    assert_eq!(next(&release, &destination, &options())?, run(Step::Record));

    metadata(&mut destination).record = true;
    assert_eq!(next(&release, &destination, &options())?, run(Step::Tuf));
    Ok(())
}

#[test]
fn a_destination_reusing_its_surface_publishes_without_metadata() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = stable();
    destination.phases.insert(
        Phase::Staging,
        PhaseFacts {
            has_cases: true,
            signed: true,
            ..PhaseFacts::default()
        },
    );
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::Publish)
    );
    Ok(())
}

#[test]
fn expiring_timestamps_are_retired_before_and_after_publication() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = staging();
    destination.surface_metadata = Some(SurfaceMetadataFacts {
        tuf: true,
        timestamp_expires: Some(now() + HOUR / 2),
        composed: true,
        ..SurfaceMetadataFacts::default()
    });
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RetireTimestamp)
    );

    // After publication the successor is signed and composed again before
    // the pointer moves.
    destination.state = Some(ReleaseState::Published);
    destination.published_at = Some(now());
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RetireTimestamp)
    );
    *metadata(&mut destination) = SurfaceMetadataFacts {
        tuf: true,
        ..SurfaceMetadataFacts::default()
    };
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RefreshTimestamp)
    );
    metadata(&mut destination).timestamp_expires = Some(now() + 48 * HOUR);
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::ComposeSurface)
    );
    Ok(())
}

#[test]
fn missing_tuf_configuration_waits_with_the_key_name() -> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = staging();
    destination.surface_metadata = Some(SurfaceMetadataFacts {
        missing_config: Some("[signer.roles.tuf-snapshot]".to_owned()),
        ..SurfaceMetadataFacts::default()
    });
    let waiting = next(&release, &destination, &options())?;
    assert!(waits(&waiting, "configure [signer.roles.tuf-snapshot]"));

    // A published timestamp needs no further configuration.
    destination.state = Some(ReleaseState::Published);
    destination.published_at = Some(now());
    metadata(&mut destination).timestamp_published = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::AdvanceRing(1))
    );
    Ok(())
}

#[test]
fn multiparty_manifest_finalization_prepares_waits_for_shares_then_finalizes() -> anyhow::Result<()>
{
    let mut release = built_release();
    release.registry_prepared = true;
    release.registry_finalized = true;
    release.cache = true;
    release.advisory_input = true;
    release.assembled = true;
    release.finalize_signing = ThresholdSigningFacts {
        multiparty: true,
        prepared: false,
        collected_shares: 0,
        threshold: 2,
    };

    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::PrepareFinalizeSigning)
    );

    release.finalize_signing.prepared = true;
    release.finalize_signing.collected_shares = 1;
    let waiting = next(&release, &staging(), &options())?;
    assert!(waits(&waiting, "collect 1 more signature share(s)"));
    assert!(waits(&waiting, "aos maintain release sign"));

    release.finalize_signing.collected_shares = 2;
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Finalize));
    Ok(())
}

#[test]
fn multiparty_tuf_and_timestamp_advance_through_two_tuf_rounds_and_expiry_retirement()
-> anyhow::Result<()> {
    let release = finalized_release();
    let mut destination = staging();
    destination.surface_metadata = Some(SurfaceMetadataFacts {
        multiparty: true,
        tuf_targets_signing: ThresholdSigningFacts {
            multiparty: true,
            prepared: false,
            collected_shares: 0,
            threshold: 2,
        },
        tuf_delegated_signing: ThresholdSigningFacts {
            multiparty: true,
            prepared: false,
            collected_shares: 0,
            threshold: 2,
        },
        tuf_snapshot_signing: ThresholdSigningFacts {
            multiparty: true,
            prepared: false,
            collected_shares: 0,
            threshold: 2,
        },
        timestamp_signing: ThresholdSigningFacts {
            multiparty: true,
            prepared: false,
            collected_shares: 0,
            threshold: 2,
        },
        ..SurfaceMetadataFacts::default()
    });

    // Round 1: prepare targets + delegated requests.
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::PrepareTufSigning)
    );

    metadata(&mut destination).tuf_targets_signing.prepared = true;
    metadata(&mut destination).tuf_delegated_signing.prepared = true;
    metadata(&mut destination)
        .tuf_targets_signing
        .collected_shares = 1;
    let waiting_round1 = next(&release, &destination, &options())?;
    assert!(waits(&waiting_round1, "tuf-targets"));
    assert!(waits(&waiting_round1, "tuf-delegated"));

    // Once targets & delegated meet threshold, Round 2 prepares snapshot request.
    metadata(&mut destination)
        .tuf_targets_signing
        .collected_shares = 2;
    metadata(&mut destination)
        .tuf_delegated_signing
        .collected_shares = 2;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::PrepareTufSnapshotSigning)
    );

    metadata(&mut destination).tuf_snapshot_signing.prepared = true;
    metadata(&mut destination)
        .tuf_snapshot_signing
        .collected_shares = 1;
    let waiting_snapshot = next(&release, &destination, &options())?;
    assert!(waits(&waiting_snapshot, "tuf-snapshot"));

    metadata(&mut destination)
        .tuf_snapshot_signing
        .collected_shares = 2;
    assert_eq!(next(&release, &destination, &options())?, run(Step::Tuf));

    // After TUF completes, timestamp prepares, waits, retires if expiring, then refreshes.
    metadata(&mut destination).tuf = true;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::PrepareTimestampSigning)
    );

    metadata(&mut destination).timestamp_signing.prepared = true;
    metadata(&mut destination).pending_timestamp_expires = Some(now() + 47 * HOUR);
    metadata(&mut destination)
        .timestamp_signing
        .collected_shares = 1;
    let waiting_ts = next(&release, &destination, &options())?;
    assert!(waits(&waiting_ts, "tuf-timestamp"));

    // An expiring pending timestamp request is retired before assembly.
    metadata(&mut destination).pending_timestamp_expires = Some(now() + HOUR / 2);
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RetireTimestamp)
    );

    // Fresh pending timestamp with threshold shares proceeds to RefreshTimestamp.
    metadata(&mut destination).pending_timestamp_expires = Some(now() + 47 * HOUR);
    metadata(&mut destination)
        .timestamp_signing
        .collected_shares = 2;
    assert_eq!(
        next(&release, &destination, &options())?,
        run(Step::RefreshTimestamp)
    );
    Ok(())
}

#[test]
fn overlap_registry_steps_respects_inputs_manual_gates_and_image_failures() -> anyhow::Result<()> {
    let mut release = built_release();
    release.images[0].output = Output::Absent;

    // Ready source-registry without transaction review overlaps the full chain.
    assert_eq!(
        overlap_registry_steps(&release, &options()),
        vec![
            Step::PrepareRegistry,
            Step::FinalizeRegistry,
            Step::FinalizeCache,
        ]
    );

    // Missing source-registry keeps the manual Waiting gate: no overlap.
    release.source_registry_input = false;
    assert_eq!(overlap_registry_steps(&release, &options()), Vec::new());

    // Missing required container input blocks registry preparation: no overlap.
    release.source_registry_input = true;
    release.container_required = true;
    release.container_input = false;
    assert_eq!(overlap_registry_steps(&release, &options()), Vec::new());

    // With container present and transaction review required but not accepted,
    // overlap stops cleanly after prepare-registry so advance hits Waiting:.
    release.container_input = true;
    release.transaction_review_required = true;
    assert_eq!(
        overlap_registry_steps(&release, &options()),
        vec![Step::PrepareRegistry]
    );

    // Once prepared and still awaiting transaction review, no overlap runs.
    release.registry_prepared = true;
    assert_eq!(overlap_registry_steps(&release, &options()), Vec::new());

    // Passing --accept-transaction overlaps acceptance, finalize-registry, and finalize-cache.
    let accepting = Options {
        accept_transaction: true,
        ..options()
    };
    assert_eq!(
        overlap_registry_steps(&release, &accepting),
        vec![
            Step::AcceptTransaction,
            Step::FinalizeRegistry,
            Step::FinalizeCache,
        ]
    );

    // Already accepted transaction overlaps finalize-registry and finalize-cache.
    release.transaction_accepted = true;
    assert_eq!(
        overlap_registry_steps(&release, &options()),
        vec![Step::FinalizeRegistry, Step::FinalizeCache]
    );

    // Already finalized registry overlaps only finalize-cache.
    release.registry_finalized = true;
    assert_eq!(
        overlap_registry_steps(&release, &options()),
        vec![Step::FinalizeCache]
    );

    // Already finalized cache has nothing left to overlap.
    release.cache = true;
    assert_eq!(overlap_registry_steps(&release, &options()), Vec::new());
    Ok(())
}

#[test]
fn first_class_planned_containers_automate_signing_without_manual_sideband_gate()
-> anyhow::Result<()> {
    let mut release = built_release();
    release.container_required = false;
    release.container_input = false;
    release.containers = vec![ContainerFact {
        repository: "aos".to_owned(),
        image: "aos".to_owned(),
        output: Output::Absent,
    }];

    // Pending planned container runs Step::FinalizeContainers automatically
    // instead of waiting on manual inputs/container/.
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeContainers(vec![FinalizeContainerTarget {
            repository: "aos".to_owned(),
            image: "aos".to_owned(),
        }]))
    );

    // Once finalized, workflow proceeds directly to PrepareRegistry with no
    // inputs/container/ directory present.
    release.containers[0].output = Output::Complete;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::PrepareRegistry)
    );
    Ok(())
}

#[test]
fn halted_destination_immediately_blocks_ring_expansion_and_promotion() -> anyhow::Result<()> {
    let mut destination = stable();
    destination.state = Some(ReleaseState::Rolling);
    destination.advanced = vec![AdvancedRing {
        ring: 1,
        committed_at: now() - Duration::from_secs(100_000),
    }];
    destination.halt_blocker = Some("elevated error rate on ring 1".to_owned());

    let decision = next(&finalized_release(), &destination, &options())?;
    assert!(waits(&decision, "rollout halted for production/stable"));
    assert!(waits(&decision, "elevated error rate on ring 1"));
    assert!(waits(&decision, "aos maintain release revert"));
    Ok(())
}

#[test]
fn packages_only_workflow_skips_images_and_containers_through_verification() -> anyhow::Result<()> {
    let mut release = built_release();
    release.images.clear();
    release.containers.clear();
    release.container_required = false;
    release.container_input = false;
    release.container_auto_signable = false;

    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::PrepareRegistry)
    );
    release.registry_prepared = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeRegistry)
    );
    release.registry_finalized = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::FinalizeCache)
    );
    release.cache = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::GenerateAdvisoryDisposition)
    );
    release.advisory_input = true;
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Assemble));
    release.assembled = true;
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Finalize));
    release.global = Some(ReleaseState::Finalized);
    assert_eq!(next(&release, &staging(), &options())?, run(Step::Verify));
    Ok(())
}

#[test]
fn automated_container_preparation_preserves_external_bundle_and_waits_without_signer()
-> anyhow::Result<()> {
    // When `inputs/container/` is absent and a container signer is configured,
    // `advance` schedules `Step::PrepareContainer` automatically.
    let mut release = built_release();
    release.container_required = true;
    release.container_input = false;
    release.container_auto_signable = true;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::PrepareContainer)
    );

    // Once `inputs/container/` is already present (whether pre-placed externally
    // or installed by `PrepareContainer`), `advance` skips `PrepareContainer`
    // and preserves the bundle untouched.
    release.container_input = true;
    release.container_auto_signable = false;
    assert_eq!(
        next(&release, &staging(), &options())?,
        run(Step::PrepareRegistry)
    );

    // When `inputs/container/` is absent and no container signer is configured,
    // `advance` still stops with the manual Waiting gate.
    release.container_input = false;
    release.container_auto_signable = false;
    let decision = next(&release, &staging(), &options())?;
    assert!(waits(&decision, "inputs/container/"));
    Ok(())
}
