//! Thin CLI adapter translating `aos maintain release` Clap arguments into
//! [`aos_release_engine`] typed calls.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_engine::options as engine;

use crate::cli::{
    ReleaseChannelCommand, ReleaseCommand, ReleaseFitnessCommand, ReleaseFitnessInputArgs,
    ReleaseOverrideTemplateKind, ReleaseQualificationCommand, ReleaseRetireTarget,
    ReleaseSignCommand, ReleaseSignerCommand, ReleaseStepCommand, ReleaseTemplateCommand,
    ReleaseTimestampCommand,
};

/// Returns whether a release command evaluates Nix.
#[must_use]
pub fn requires_nix(command: &ReleaseCommand) -> bool {
    aos_release_engine::requires_nix(&to_engine_command(command))
}

/// Runs a release command that needs no Nix environment.
///
/// # Errors
///
/// Returns an error when the release engine fails or the command requires Nix.
pub async fn run_offline(command: &ReleaseCommand, printer: &Printer) -> Result<()> {
    aos_release_engine::run_offline(&to_engine_command(command), printer).await
}

/// Runs a release command with Nix evaluation support.
///
/// # Errors
///
/// Returns an error when planning, build, assembly, image finalization, or any
/// offline operation fails.
pub async fn run_with_nix(
    command: &ReleaseCommand,
    nix: &NixRunner,
    printer: &Printer,
) -> Result<()> {
    aos_release_engine::run_with_nix(&to_engine_command(command), nix, printer).await
}

fn to_engine_fitness_inputs(args: &ReleaseFitnessInputArgs) -> engine::ReleaseFitnessInputArgs {
    engine::ReleaseFitnessInputArgs {
        fitness: args.fitness.clone(),
        tooling_digest: args.tooling_digest.clone(),
        alert_config_digest: args.alert_config_digest.clone(),
        hub_schema: args.hub_schema.clone(),
    }
}

fn to_engine_command(command: &ReleaseCommand) -> engine::ReleaseCommand {
    match command {
        ReleaseCommand::New(args) => engine::ReleaseCommand::New(engine::ReleaseNewArgs {
            registry: args.registry.clone(),
            version: args.version.clone(),
            release_id: args.release_id.clone(),
            images: args.images.clone(),
            branch_prefix: args.branch_prefix.clone(),
            override_dir: args.override_dir.clone(),
            first_release: args.first_release,
            source_registry: args.source_registry.clone(),
            request_only: args.request_only,
            work: args.work_config.work.clone(),
            config: args.work_config.config.clone(),
        }),
        ReleaseCommand::Advance(args) => {
            engine::ReleaseCommand::Advance(engine::ReleaseAdvanceArgs {
                to: args.to.clone(),
                ring: args.ring,
                override_dir: args.override_dir.clone(),
                stop_after_upload: args.stop_after_upload,
                stage_revision: args.stage_revision,
                accept_transaction: args.accept_transaction,
                work: args.work_config.work.clone(),
                config: args.work_config.config.clone(),
                direct_upload: args.direct_upload.options(),
            })
        }
        ReleaseCommand::Publish(args) => {
            engine::ReleaseCommand::Publish(engine::ReleaseDestinationArgs {
                stage_revision: args.stage_revision,
                to: args.to.clone(),
                work: args.work_config.work.clone(),
                config: args.work_config.config.clone(),
                direct_upload: args.direct_upload.options(),
            })
        }
        ReleaseCommand::Status(args) => engine::ReleaseCommand::Status(engine::ReleaseWorkArgs {
            work: args.work.clone(),
            config: args.config.clone(),
        }),
        ReleaseCommand::List(args) => engine::ReleaseCommand::List(engine::ReleaseListArgs {
            config: args.config.clone(),
        }),
        ReleaseCommand::Explain(args) => {
            engine::ReleaseCommand::Explain(engine::ReleaseExplainArgs {
                to: args.to.clone(),
                work: args.work_config.work.clone(),
                config: args.work_config.config.clone(),
            })
        }
        ReleaseCommand::Review(args) => {
            engine::ReleaseCommand::Review(engine::ReleaseReviewArgs {
                to: args.to.clone(),
                phase: args.phase.clone(),
                dry_run: args.dry_run,
                yes: args.yes,
                reject: args.reject,
                reason: args.reason.clone(),
                work: args.work_config.work.clone(),
                config: args.work_config.config.clone(),
            })
        }
        ReleaseCommand::Sign { command } => engine::ReleaseCommand::Sign(match command {
            ReleaseSignCommand::Status(args) => {
                engine::ReleaseSignCommand::Status(engine::ReleaseWorkArgs {
                    work: args.work.clone(),
                    config: args.config.clone(),
                })
            }
            ReleaseSignCommand::Prepare(args) => {
                engine::ReleaseSignCommand::Prepare(engine::ReleaseSignPrepareArgs {
                    to: args.to.clone(),
                    work: args.work_config.work.clone(),
                    config: args.work_config.config.clone(),
                })
            }
            ReleaseSignCommand::Contribute(args) => {
                engine::ReleaseSignCommand::Contribute(engine::ReleaseSignContributeArgs {
                    request: args.request.clone(),
                    key_id: args.key_id.clone(),
                    output: args.output.clone(),
                    dry_run: args.dry_run,
                    yes: args.yes,
                    config: args.config.config.clone(),
                })
            }
            ReleaseSignCommand::Collect(args) => {
                engine::ReleaseSignCommand::Collect(engine::ReleaseSignCollectArgs {
                    shares: args.shares.clone(),
                    work: args.work_config.work.clone(),
                    config: args.work_config.config.clone(),
                })
            }
        }),
        ReleaseCommand::Abort(args) => engine::ReleaseCommand::Abort(engine::ReleaseAbortArgs {
            reason: args.reason.clone(),
            yes: args.yes,
            work: args.work_config.work.clone(),
            config: args.work_config.config.clone(),
        }),
        ReleaseCommand::Discard(args) => {
            engine::ReleaseCommand::Discard(engine::ReleaseDiscardArgs {
                to: args.to.clone(),
                stage_revision: args.stage_revision,
                yes: args.yes,
                work: args.work_config.work.clone(),
                config: args.work_config.config.clone(),
            })
        }
        ReleaseCommand::Retire(args) => {
            engine::ReleaseCommand::Retire(engine::ReleaseRetireArgs {
                target: match args.target {
                    ReleaseRetireTarget::Image => engine::ReleaseRetireTarget::Image,
                    ReleaseRetireTarget::Registry => engine::ReleaseRetireTarget::Registry,
                    ReleaseRetireTarget::Qualification => {
                        engine::ReleaseRetireTarget::Qualification
                    }
                    ReleaseRetireTarget::Timestamp => engine::ReleaseRetireTarget::Timestamp,
                },
                to: args.to.clone(),
                phase: args.phase.clone(),
                platform: args.platform.clone(),
                variant: args.variant.clone(),
                yes: args.yes,
                work: args.work_config.work.clone(),
                config: args.work_config.config.clone(),
            })
        }
        ReleaseCommand::Template { command } => engine::ReleaseCommand::Template(match command {
            ReleaseTemplateCommand::Images(args) => {
                engine::ReleaseTemplateCommand::Images(engine::ReleaseTemplateImagesArgs {
                    registry: args.registry.clone(),
                })
            }
            ReleaseTemplateCommand::Override(args) => {
                engine::ReleaseTemplateCommand::Override(engine::ReleaseTemplateOverrideArgs {
                    kind: match args.kind {
                        ReleaseOverrideTemplateKind::Soak => {
                            engine::ReleaseOverrideTemplateKind::Soak
                        }
                        ReleaseOverrideTemplateKind::Rings => {
                            engine::ReleaseOverrideTemplateKind::Rings
                        }
                        ReleaseOverrideTemplateKind::SoakAndRings => {
                            engine::ReleaseOverrideTemplateKind::SoakAndRings
                        }
                    },
                    reason: args.reason.clone(),
                    registry: args.registry.clone(),
                    release_id: args.release_id.clone(),
                    destination: args.destination.clone(),
                    authority_id: args.authority_id.clone(),
                    soak_seconds: args.soak_seconds,
                    rings: args.rings.clone(),
                    approved_at: args.approved_at.clone(),
                })
            }
        }),
        ReleaseCommand::Fitness { command } => engine::ReleaseCommand::Fitness(match command {
            ReleaseFitnessCommand::Run(args) => {
                engine::ReleaseFitnessCommand::Run(engine::ReleaseFitnessRunArgs {
                    kind: args.kind.clone(),
                    report: args.report.clone(),
                    config: args.config.config.clone(),
                })
            }
            ReleaseFitnessCommand::Status(args) => {
                engine::ReleaseFitnessCommand::Status(engine::ReleaseFitnessStatusArgs {
                    config: args.config.clone(),
                })
            }
        }),
        ReleaseCommand::Step { command } => {
            engine::ReleaseCommand::Step(Box::new(to_engine_step_command(command)))
        }
    }
}

fn to_engine_step_command(command: &ReleaseStepCommand) -> engine::ReleaseStepCommand {
    match command {
        ReleaseStepCommand::Qualification { command } => {
            engine::ReleaseStepCommand::Qualification(match command {
                ReleaseQualificationCommand::Cases(args) => {
                    engine::ReleaseQualificationCommand::Cases(
                        engine::ReleaseQualificationCasesArgs {
                            to: args.to.clone(),
                            plan: args.plan.clone(),
                            manifest: args.manifest.clone(),
                            phase: args.phase.clone(),
                        },
                    )
                }
                ReleaseQualificationCommand::Execute(args) => {
                    engine::ReleaseQualificationCommand::Execute(
                        engine::ReleaseQualificationExecuteArgs {
                            scenarios: args.scenarios.clone(),
                            identity: args.identity.clone(),
                            work_root: args.work_root.clone(),
                            timeout_seconds: args.timeout_seconds,
                        },
                    )
                }
                ReleaseQualificationCommand::Respond(args) => {
                    engine::ReleaseQualificationCommand::Respond(
                        engine::ReleaseQualificationRespondArgs {
                            request: args.request.clone(),
                            scenarios: args.scenarios.clone(),
                            report: args.report.clone(),
                            report_root: args.report_root.clone(),
                            identity: args.identity.clone(),
                        },
                    )
                }
            })
        }
        ReleaseStepCommand::Contract(args) => {
            engine::ReleaseStepCommand::Contract(engine::ReleaseContractArgs {
                registry: args.registry.clone(),
                to: args.to.clone(),
                input: args.input.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Plan(args) => {
            engine::ReleaseStepCommand::Plan(engine::ReleasePlanArgs {
                request: args.request.clone(),
                contributor_authorization: args.contributor_authorization.clone(),
                predecessor_manifest: args.predecessor_manifest.clone(),
                overrides: args.overrides.clone(),
                override_keys: args.override_keys.clone(),
                branch_prefix: args.branch_prefix.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Build(args) => {
            engine::ReleaseStepCommand::Build(engine::ReleaseBuildArgs {
                plan: args.plan.clone(),
                output: args.output.clone(),
                started_at: args.started_at.clone(),
            })
        }
        ReleaseStepCommand::Assemble(args) => {
            engine::ReleaseStepCommand::Assemble(engine::ReleaseAssembleArgs {
                plan: args.plan.clone(),
                build_report: args.build_report.clone(),
                sbom: args.sbom.clone(),
                contributor_authorization: args.contributor_authorization.clone(),
                advisory_disposition: args.advisory_disposition.clone(),
                cache: args.cache.clone(),
                cache_key: args.cache_key.clone(),
                registry: args.registry.clone(),
                registry_result: args.registry_result.clone(),
                image_sets: args.image_sets.clone(),
                container: args.container.clone(),
                completed_at: args.completed_at.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Status(args) => {
            engine::ReleaseStepCommand::Status(engine::ReleaseStatusArgs {
                journal: args.journal.clone(),
                plan: args.plan.clone(),
            })
        }
        ReleaseStepCommand::Signer { command } => {
            engine::ReleaseStepCommand::Signer(match command {
                ReleaseSignerCommand::Invoke(args) => {
                    engine::ReleaseSignerCommand::Invoke(engine::ReleaseSignerInvokeArgs {
                        executable: args.executable.clone(),
                        signer_config: args.signer_config.clone(),
                        request: args.request.clone(),
                        payload: args.payload.clone(),
                        trusted_key: args.trusted_key.clone(),
                        verification_identity: args.verification_identity.clone(),
                        timeout_seconds: args.timeout_seconds,
                        output: args.output.clone(),
                    })
                }
            })
        }
        ReleaseStepCommand::SignShare(args) => {
            engine::ReleaseStepCommand::SignShare(engine::ReleaseSignShareArgs {
                request: args.request.clone(),
                key_id: args.key_id.clone(),
                config: args.config.clone(),
                public_key: args.public_key.clone(),
                verification_identity: args.verification_identity.clone(),
                signer_executable: args.signer.base.signer_executable.clone(),
                signer_config: args.signer.base.signer_config.clone(),
                signer_timeout_seconds: args.signer.signer_timeout_seconds,
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::FinalizeImage(args) => {
            engine::ReleaseStepCommand::FinalizeImage(engine::ReleaseFinalizeImageArgs {
                plan: args.plan.clone(),
                assembly: args.assembly.clone(),
                signer_executable: args.signer_base.signer_executable.clone(),
                signer_config: args.signer_base.signer_config.clone(),
                signer_keys: args.signer_keys.clone(),
                signer_timeout_seconds: args.signer_timeout_seconds,
                work: args.work.clone(),
            })
        }
        ReleaseStepCommand::PrepareRegistry(args) => {
            engine::ReleaseStepCommand::PrepareRegistry(engine::ReleasePrepareRegistryArgs {
                plan: args.plan.clone(),
                build_report: args.build_report.clone(),
                container_release: args.container_release.clone(),
                container_signature_input: args.container_signature_input.clone(),
                container_layout: args.container_layout.clone(),
                container_repository: args.container_repository.clone(),
                source_registry: args.source_registry.clone(),
                output: args.output.clone(),
                transaction: args.transaction.clone(),
                signer_executable: args.signer.base.signer_executable.clone(),
                signer_config: args.signer.base.signer_config.clone(),
                provenance_key: args.provenance_key.clone(),
                registry_key: args.registry_key.clone(),
                registry_verification_identity: args.registry_verification_identity.clone(),
                provenance_verification_identity: args.provenance_verification_identity.clone(),
                signer_timeout_seconds: args.signer.signer_timeout_seconds,
            })
        }
        ReleaseStepCommand::FinalizeRegistry(args) => {
            engine::ReleaseStepCommand::FinalizeRegistry(engine::ReleaseFinalizeRegistryArgs {
                plan: args.plan.clone(),
                build_report: args.build_report.clone(),
                transaction: args.transaction.clone(),
                prepared_registry: args.prepared_registry.clone(),
                container_release: args.container_release.clone(),
                container_signature_input: args.container_signature_input.clone(),
                result: args.result.clone(),
                signer_executable: args.signer.base.signer_executable.clone(),
                signer_config: args.signer.base.signer_config.clone(),
                registry_key: args.registry_key.clone(),
                registry_verification_identity: args.registry_verification_identity.clone(),
                signer_timeout_seconds: args.signer.signer_timeout_seconds,
                git_name: args.git_name.clone(),
                git_email: args.git_email.clone(),
                git_unix_seconds: args.git_unix_seconds,
                git_offset_minutes: args.git_offset_minutes,
            })
        }
        ReleaseStepCommand::Finalize(args) => {
            engine::ReleaseStepCommand::Finalize(engine::ReleaseFinalizeArgs {
                plan: args.plan.clone(),
                payload: args.payload.clone(),
                manifest_payload: args.manifest_payload.clone(),
                journal: args.journal.clone(),
                signing_keys: args.signing_keys.clone(),
                verification_identities: args.verification_identities.clone(),
                prepare_only: args.prepare_only,
                signature_shares: args.signature_shares.clone(),
                signer_executable: args.signer.base.signer_executable.clone(),
                signer_config: args.signer.base.signer_config.clone(),
                signer_timeout_seconds: args.signer.signer_timeout_seconds,
                recorded_at: args.recorded_at.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::FinalizeCache(args) => {
            engine::ReleaseStepCommand::FinalizeCache(engine::ReleaseFinalizeCacheArgs {
                plan: args.plan.clone(),
                build_report: args.build_report.clone(),
                registry: args.registry.clone(),
                cache_key: args.cache_key.clone(),
                verification_identity: args.verification_identity.clone(),
                signer_executable: args.signer.base.signer_executable.clone(),
                signer_config: args.signer.base.signer_config.clone(),
                signer_timeout_seconds: args.signer.signer_timeout_seconds,
                priority: args.priority,
                jobs: args.jobs,
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Timestamp { command } => {
            engine::ReleaseStepCommand::Timestamp(match command {
                ReleaseTimestampCommand::Refresh(args) => {
                    engine::ReleaseTimestampCommand::Refresh(engine::ReleaseTimestampRefreshArgs {
                        to: args.core.to.clone(),
                        plan: args.core.plan.clone(),
                        root: args.core.root.clone(),
                        snapshot: args.core.snapshot.clone(),
                        previous_timestamp: args.previous_timestamp.clone(),
                        trusted_root_keys: args.root_trust.trusted_root_keys.clone(),
                        trusted_root_threshold: args.root_trust.trusted_root_threshold,
                        signing_keys: args.signing_keys.clone(),
                        prepare_only: args.prepare_only,
                        signature_shares: args.signature_shares.clone(),
                        signer_executable: args.signer.base.signer_executable.clone(),
                        signer_config: args.signer.base.signer_config.clone(),
                        signer_timeout_seconds: args.signer.signer_timeout_seconds,
                        version: args.version,
                        issued_at: args.issued_at.clone(),
                        expires: args.expires.clone(),
                        output: args.output.clone(),
                    })
                }
                ReleaseTimestampCommand::Publish(args) => {
                    engine::ReleaseTimestampCommand::Publish(engine::ReleaseTimestampPublishArgs {
                        to: args.core.to.clone(),
                        plan: args.core.plan.clone(),
                        root: args.core.root.clone(),
                        snapshot: args.core.snapshot.clone(),
                        timestamp: args.timestamp.clone(),
                        previous_version: args.previous_version,
                        trusted_root_keys: args.root_trust.trusted_root_keys.clone(),
                        trusted_root_threshold: args.root_trust.trusted_root_threshold,
                        registry_surface: args.registry_surface.clone(),
                        token: args.surface_access.token.clone(),
                        config: args.surface_access.config.clone(),
                        output: args.output.clone(),
                        direct_upload: args.direct_upload.options(),
                    })
                }
            })
        }
        ReleaseStepCommand::Tuf(args) => engine::ReleaseStepCommand::Tuf(engine::ReleaseTufArgs {
            to: args.to.clone(),
            release_record: args.bundle.release_record.clone(),
            plan: args.bundle.plan.clone(),
            bundle: args.bundle.bundle.clone(),
            manifest_keys: args.bundle.manifest_keys.clone(),
            root: args.bundle.root.clone(),
            previous_root: args.bundle.previous_root.clone(),
            trusted_root_keys: args.root_trust.trusted_root_keys.clone(),
            trusted_root_threshold: args.root_trust.trusted_root_threshold,
            targets_keys: args.targets_keys.clone(),
            delegated_keys: args.delegated_keys.clone(),
            snapshot_keys: args.snapshot_keys.clone(),
            prepare_only: args.prepare_only,
            signature_shares: args.signature_shares.clone(),
            signer_executable: args.signer.base.signer_executable.clone(),
            signer_config: args.signer.base.signer_config.clone(),
            signer_timeout_seconds: args.signer.signer_timeout_seconds,
            targets_version: args.targets_version,
            delegated_version: args.delegated_version,
            snapshot_version: args.snapshot_version,
            targets_expires: args.targets_expires.clone(),
            delegated_expires: args.delegated_expires.clone(),
            snapshot_expires: args.snapshot_expires.clone(),
            now: args.now.clone(),
            output: args.output.clone(),
        }),
        ReleaseStepCommand::ComposeSurface(args) => {
            engine::ReleaseStepCommand::ComposeSurface(engine::ReleaseComposeSurfaceArgs {
                to: args.to.clone(),
                release_record: args.bundle.release_record.clone(),
                plan: args.bundle.plan.clone(),
                bundle: args.bundle.bundle.clone(),
                manifest_keys: args.bundle.manifest_keys.clone(),
                base_surface: args.base_surface.clone(),
                root: args.bundle.root.clone(),
                previous_root: args.bundle.previous_root.clone(),
                targets: args.targets.clone(),
                delegated: args.delegated.clone(),
                snapshot: args.snapshot.clone(),
                timestamp: args.timestamp.clone(),
                trusted_root_keys: args.root_trust.trusted_root_keys.clone(),
                trusted_root_threshold: args.root_trust.trusted_root_threshold,
                previous_timestamp_version: args.previous_timestamp_version,
                now: args.now.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Publish(args) => {
            engine::ReleaseStepCommand::Publish(engine::ReleasePublishArgs {
                stage_revision: args.stage_revision,
                stage_only: args.stage_only,
                staged_upload: args.staged_upload.clone(),
                to: args.to.clone(),
                bundle: args.bundle_journal.bundle.clone(),
                journal: args.bundle_journal.journal.clone(),
                surface: args.surface.clone(),
                trusted_root_keys: args.trusted_root_keys.clone(),
                trusted_root_threshold: args.trusted_root_threshold,
                trusted_keys: args.manifest_trust.trusted_keys.clone(),
                receipt_keys: args.receipt_keys.clone(),
                predecessor_receipt: args.predecessor_receipt.clone(),
                predecessor_receipt_keys: args.predecessor_receipt_keys.clone(),
                evidence: args.evidence.clone(),
                qualification_keys: args.qualification_keys.clone(),
                fitness: to_engine_fitness_inputs(&args.fitness),
                token: args.surface_access.token.clone(),
                config: args.surface_access.config.clone(),
                output: args.output.clone(),
                direct_upload: args.direct_upload.options(),
            })
        }
        ReleaseStepCommand::QualifyRun(args) => {
            engine::ReleaseStepCommand::QualifyRun(engine::ReleaseQualifyRunArgs {
                to: args.to.clone(),
                prepare_only: args.prepare_only,
                report_input: args.report_input.clone(),
                phase: args.phase.clone(),
                ring: args.ring,
                prior_generation: args.prior_generation,
                journal: args.journal.clone(),
                review_receipts: args.review_receipts.clone(),
                bundle: args.bundle.clone(),
                staging_receipt: args.staging_receipt.clone(),
                predecessor_bundle: args.predecessor_bundle.clone(),
                trusted_keys: args.manifest_trust.trusted_keys.clone(),
                hub_receipt_keys: args.hub_receipt_keys.clone(),
                executors: args.executors.clone(),
                executor_identities: args.executor_identities.clone(),
                executor_timeout_seconds: args.executor_timeout_seconds,
                authority_executable: args.authority_executable.clone(),
                authority_config: args.authority_config.clone(),
                authority_key: args.authority_key.clone(),
                authority_verification_identity: args.authority_verification_identity.clone(),
                authority_timeout_seconds: args.authority_timeout_seconds,
                executor_nonce: args.executor_nonce.clone(),
                authority_nonce: args.authority_nonce.clone(),
                qualified_at: args.qualified_at.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Record(args) => {
            engine::ReleaseStepCommand::Record(engine::ReleaseRecordArgs {
                to: args.to.clone(),
                bundle: args.bundle.clone(),
                signed_qualification: args.signed_qualification.clone(),
                qualification_report: args.qualification_report.clone(),
                staging_receipt: args.staging_receipt.clone(),
                trusted_keys: args.manifest_trust.trusted_keys.clone(),
                qualification_keys: args.qualification_keys.clone(),
                output: args.output.clone(),
            })
        }
        ReleaseStepCommand::Bootstrap(args) => {
            engine::ReleaseStepCommand::Bootstrap(engine::ReleaseBootstrapArgs {
                plan: args.plan.clone(),
                registry_surface: args.registry_surface.clone(),
                environment: args.environment.clone(),
                signed_intents: args.signed_intents.clone(),
                approval_keys: args.approval_keys.clone(),
                token: args.surface_access.token.clone(),
                config: args.surface_access.config.clone(),
                output: args.output.clone(),
                direct_upload: args.direct_upload.options(),
            })
        }
        ReleaseStepCommand::Channel { command } => {
            engine::ReleaseStepCommand::Channel(match command {
                ReleaseChannelCommand::Advance(args) => {
                    engine::ReleaseChannelCommand::Advance(engine::ReleaseChannelAdvanceArgs {
                        to: args.to.clone(),
                        ring: args.ring,
                        prior_generation: args.prior_generation,
                        qualification: args.qualification.qualification.clone(),
                        qualification_keys: args.qualification.qualification_keys.clone(),
                        bundle: args.bundle_journal.bundle.clone(),
                        journal: args.bundle_journal.journal.clone(),
                        publication_receipt: args.publication_receipt.clone(),
                        channel_receipts: args.channel_receipts.clone(),
                        trusted_keys: args.manifest_trust.trusted_keys.clone(),
                        receipt_keys: args.receipt_trust.receipt_keys.clone(),
                        channel_receipt_keys: args.receipt_trust.channel_receipt_keys.clone(),
                        fitness: to_engine_fitness_inputs(&args.fitness),
                        token: args.surface_access.token.clone(),
                        config: args.surface_access.config.clone(),
                        output: args.output.clone(),
                    })
                }
                ReleaseChannelCommand::Complete(args) => {
                    engine::ReleaseChannelCommand::Complete(engine::ReleaseChannelCompleteArgs {
                        to: args.to.clone(),
                        qualification: args.qualification.qualification.clone(),
                        qualification_keys: args.qualification.qualification_keys.clone(),
                        bundle: args.bundle_journal.bundle.clone(),
                        journal: args.bundle_journal.journal.clone(),
                        publication_receipt: args.publication_receipt.clone(),
                        channel_receipts: args.channel_receipts.clone(),
                        completion_receipts: args.completion_receipts.clone(),
                        trusted_keys: args.manifest_trust.trusted_keys.clone(),
                        receipt_keys: args.receipt_trust.receipt_keys.clone(),
                        channel_receipt_keys: args.receipt_trust.channel_receipt_keys.clone(),
                        completion_keys: args.completion_keys.clone(),
                        output: args.output.clone(),
                    })
                }
            })
        }
        ReleaseStepCommand::Verify(args) => {
            engine::ReleaseStepCommand::Verify(engine::ReleaseVerifyArgs {
                bundle: args.bundle.clone(),
                trusted_keys: args.manifest_trust.trusted_keys.clone(),
                journal: args.journal.clone(),
            })
        }
    }
}
