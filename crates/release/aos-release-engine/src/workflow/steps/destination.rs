//! Destination-scoped leaf invocations (qualification, publication, ring rollout, completion).

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PlannedDestination, SurfaceRole};
use aos_release_format::receipt::ChannelReceipt;
use aos_release_format::signing::SignerRole;

use crate::access::{self, SignerNeed};
use crate::options::{
    ReleaseChannelAdvanceArgs, ReleaseChannelCommand, ReleaseChannelCompleteArgs,
    ReleaseDirectUploadArgs, ReleaseFitnessInputArgs, ReleasePublishArgs, ReleaseQualifyRunArgs,
};
use crate::tooling::ToolingEnvironment;
use crate::workflow::observe::{self, Observation};
use crate::workflow::workdir::{self, Phase};
use crate::workflow::{Session, keys};
use crate::{channel, publish, qualification_run};

use super::{Driver, fresh_nonce, staging_receipt};

/// Bound on one native executor operation.
const EXECUTOR_TIMEOUT_SECONDS: u64 = 1800;

impl Driver<'_> {
    /// Moves a rejected report or stale admission aside without deleting it.
    pub(super) fn retire(&self, destination: &PlannedDestination, phase: Phase) -> Result<()> {
        let current = self.session.work.phase(&destination.name, phase);
        let parent = current
            .parent()
            .context("qualification directory has no parent")?;
        let target = (1..=u32::MAX)
            .map(|attempt| parent.join(format!("{}.retired-{attempt}", phase.directory_name())))
            .find(|candidate| !candidate.exists())
            .context("no free retired-attempt name")?;
        workdir::rename_noreplace(&current, &target)?;
        self.printer.info(&format!(
            "Retired {} to {}; it will be recollected",
            self.session.work.relative(&current),
            self.session.work.relative(&target)
        ));
        Ok(())
    }

    /// Collects (`admit == false`) or signs (`admit == true`) one hold point.
    pub(super) async fn qualify(
        &self,
        destination: &PlannedDestination,
        phase: Phase,
        observation: &Observation,
        admit: bool,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let directory = work.phase(name, phase);
        tokio::fs::create_dir_all(&directory).await?;

        // The staging phase observes the staging surface; later phases the
        // destination's own publication.
        let (receipt, receipt_role) = match phase {
            Phase::Staging => (self.staging_receipt(observation)?, SurfaceRole::Staging),
            _ => (work.publication_receipt(name), destination.surface),
        };
        let journal = match phase {
            Phase::Staging => None,
            _ => Some(observation.require_journal()?.0.clone()),
        };
        let prior_generation = match phase {
            Phase::Rollout(_) => Some(self.current_generation(destination, observation).await?),
            _ => None,
        };
        let review_receipts = if admit {
            let tally = observe::tally_reviews(
                work,
                Sha256Digest::of_bytes(&session.plan_bytes),
                name,
                phase,
                &observation.evidence_keys,
            )?;
            tally.accepted.into_iter().map(|(_, path)| path).collect()
        } else {
            Vec::new()
        };
        let authority = keys::single(config, SignerRole::Qualification)?;
        // Executors ship inside the installed tooling closure, never in the
        // maintainer configuration; a development build cannot qualify.
        let tooling = ToolingEnvironment::require()?;
        let predecessor_bundle = if admit {
            None
        } else {
            config.predecessor_bundle.clone()
        };

        let args = ReleaseQualifyRunArgs {
            to: name.to_owned(),
            prepare_only: !admit,
            report_input: admit.then(|| directory.join("prepared/qualification-report.json")),
            phase: phase.leaf_phase().to_owned(),
            ring: match phase {
                Phase::Rollout(ring) => Some(ring),
                _ => None,
            },
            prior_generation,
            journal,
            review_receipts,
            bundle: work.bundle(),
            staging_receipt: receipt,
            predecessor_bundle,
            trusted_keys: keys::trusted(config)?,
            hub_receipt_keys: keys::receipt(config, receipt_role)?,
            executors: tooling.executor_specs(|executor| executor.path.display().to_string())?,
            executor_identities: tooling.executor_specs(|executor| executor.identity.clone())?,
            executor_timeout_seconds: EXECUTOR_TIMEOUT_SECONDS,
            authority_executable: config.signer.executable.clone(),
            authority_config: config.signer.config.clone(),
            authority_key: keys::spec(&authority),
            authority_verification_identity: authority.verification_identity,
            authority_timeout_seconds: config.signer.timeout_seconds,
            executor_nonce: fresh_nonce()?,
            authority_nonce: fresh_nonce()?,
            qualified_at: "now".to_owned(),
            output: directory.join(if admit { "signed" } else { "prepared" }),
        };
        qualification_run::run(&args, self.printer).await
    }

    /// Returns the receipt of the staging publication the journal recorded.
    pub(in super::super) fn staging_receipt(&self, observation: &Observation) -> Result<PathBuf> {
        staging_receipt(self.session, observation)
    }

    /// Reads the destination channel's current generation from its surface.
    async fn current_generation(
        &self,
        destination: &PlannedDestination,
        observation: &Observation,
    ) -> Result<u64> {
        let session = self.session;
        let (_, journal) = observation.require_journal()?;
        let earlier: Vec<ChannelReceipt> =
            observe::ring_receipts(&session.work, journal, &destination.name)?
                .into_iter()
                .map(|(_, _, receipt)| receipt)
                .collect();
        let client = access::connect_with_direct_upload_and_hub(
            &session.plan,
            destination.surface,
            None,
            Some(&session.config_path),
            session.hub.as_deref(),
            SignerNeed::None,
            aos_hub_client::DirectUploadOptions::default(),
        )
        .await?;
        client.verify_identity().await?;
        client
            .current_generation(&destination.channel, &earlier)
            .await
    }

    pub(super) async fn publish(
        &self,
        destination: &PlannedDestination,
        observation: &Observation,
    ) -> Result<()> {
        publish_destination(
            self.session,
            destination,
            observation,
            false,
            None,
            self.printer,
        )
        .await
    }

    pub(super) async fn advance_ring(
        &self,
        destination: &PlannedDestination,
        ring: u16,
        observation: &Observation,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let (journal_path, journal) = observation.require_journal()?;
        let signed = work.phase(name, Phase::Rollout(ring)).join("signed");
        let admission = observe::read_admission(&signed)?;
        // The channel operation must name exactly the generation the rollout
        // admission was signed for; without an admission the leaf reads it.
        let prior_generation = admission
            .as_ref()
            .and_then(|admission| admission.rollout.as_ref())
            .map(|intent| intent.prior_generation);
        let args = ReleaseChannelAdvanceArgs {
            to: name.to_owned(),
            ring,
            prior_generation,
            qualification: admission.is_some().then_some(signed),
            qualification_keys: keys::role_specs(config, SignerRole::Qualification)?,
            bundle: work.bundle(),
            journal: journal_path.clone(),
            publication_receipt: work.publication_receipt(name),
            channel_receipts: observe::ring_receipts(work, journal, name)?
                .into_iter()
                .map(|(_, path, _)| path)
                .collect(),
            trusted_keys: keys::trusted(config)?,
            receipt_keys: keys::receipt(config, destination.surface)?,
            channel_receipt_keys: Vec::new(),
            fitness: ReleaseFitnessInputArgs::default(),
            hub: session.hub.clone(),
            token: None,
            config: Some(session.config_path.clone()),
            output: work.ring(name, ring),
        };
        channel::run(&ReleaseChannelCommand::Advance(args), self.printer).await
    }

    pub(super) async fn complete(
        &self,
        destination: &PlannedDestination,
        observation: &Observation,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let (journal_path, journal) = observation.require_journal()?;
        let head = journal
            .entries
            .last()
            .context("release journal is empty")?
            .digest()?;
        let approvals = observe::tally_completions(work, name, head, &observation.evidence_keys)?;
        let completion_keys = approvals
            .iter()
            .map(|(key_id, _, _)| {
                keys::find(config, SignerRole::ReleaseEvidence, key_id).map(|key| keys::spec(&key))
            })
            .collect::<Result<Vec<_>>>()?;
        let signed = work.phase(name, Phase::Complete).join("signed");
        let has_signed_qualification =
            tokio::fs::metadata(signed.join("signed-qualification.json"))
                .await
                .is_ok_and(|metadata| metadata.is_file());
        let args = ReleaseChannelCompleteArgs {
            to: name.to_owned(),
            qualification: has_signed_qualification.then_some(signed),
            qualification_keys: keys::role_specs(config, SignerRole::Qualification)?,
            bundle: work.bundle(),
            journal: journal_path.clone(),
            publication_receipt: work.publication_receipt(name),
            channel_receipts: observe::ring_receipts(work, journal, name)?
                .into_iter()
                .map(|(_, path, _)| path)
                .collect(),
            completion_receipts: approvals.into_iter().map(|(_, path, _)| path).collect(),
            trusted_keys: keys::trusted(config)?,
            receipt_keys: keys::receipt(config, destination.surface)?,
            channel_receipt_keys: Vec::new(),
            completion_keys,
            output: work.completion(name),
        };
        channel::run(&ReleaseChannelCommand::Complete(args), self.printer).await
    }
}

/// Uploads or publishes one destination without constructing a Nix environment.
pub(in super::super) async fn publish_destination(
    session: &Session,
    destination: &PlannedDestination,
    observation: &Observation,
    stage_only: bool,
    stage_revision: Option<u64>,
    printer: &Printer,
) -> Result<()> {
    let args = publication_args(
        session,
        destination,
        observation,
        stage_only,
        stage_revision,
    )?;
    publish::run(&args, printer).await
}

/// Constructs the same verified leaf inputs for staging and explicit publication.
pub(in super::super) fn publication_args(
    session: &Session,
    destination: &PlannedDestination,
    observation: &Observation,
    stage_only: bool,
    stage_revision: Option<u64>,
) -> Result<ReleasePublishArgs> {
    let config = &session.config;
    let work = &session.work;
    let name = destination.name.as_str();
    let (journal, replayed) = observation.require_journal()?;
    let requires_staging = session.plan.destination_requires_staging(destination)?;
    // The first publication on a surface carries its composed TUF
    // metadata; a surface already holding the release is only verified.
    let surface = if replayed
        .summary
        .surface_holds_publication(destination.surface)
    {
        None
    } else {
        let overlay = work.surface_overlay(name);
        if !overlay.is_dir() {
            bail!(
                "{} has no composed surface overlay at {}",
                name,
                work.relative(&overlay)
            );
        }
        Some(overlay)
    };
    // A composed overlay is admitted only against the independent TUF
    // root trust; the TUF steps that composed it already required [tuf].
    let (trusted_root_keys, trusted_root_threshold) = match (&surface, &config.tuf) {
        (None, _) => (Vec::new(), 1),
        (Some(_), Some(tuf)) => (tuf.trusted_root_keys.clone(), tuf.trusted_root_threshold),
        (Some(_), None) => bail!("publishing a composed surface requires the [tuf] section"),
    };
    let has_active_staged_upload = !stage_only
        && work.staged_upload_record(name).is_file()
        && observe::observe_uploaded_candidate(work, name).is_some();
    Ok(ReleasePublishArgs {
        stage_revision,
        stage_only,
        staged_upload: has_active_staged_upload.then(|| work.staged_upload(name)),
        to: name.to_owned(),
        bundle: work.bundle(),
        journal: journal.clone(),
        surface,
        trusted_root_keys,
        trusted_root_threshold,
        trusted_keys: keys::trusted(config)?,
        receipt_keys: keys::receipt(config, destination.surface)?,
        predecessor_receipt: requires_staging
            .then(|| staging_receipt(session, observation))
            .transpose()?,
        predecessor_receipt_keys: if requires_staging {
            keys::receipt(config, SurfaceRole::Staging)?
        } else {
            Vec::new()
        },
        evidence: if requires_staging {
            vec![work.phase(name, Phase::Staging).join("signed")]
        } else {
            Vec::new()
        },
        qualification_keys: if requires_staging {
            keys::role_specs(config, SignerRole::Qualification)?
        } else {
            Vec::new()
        },
        fitness: ReleaseFitnessInputArgs::default(),
        hub: session.hub.clone(),
        token: None,
        config: Some(session.config_path.clone()),
        output: if stage_only {
            work.staged_upload(name)
        } else {
            work.published(name)
        },
        verify_all_objects: session.read_back_policy
            == aos_release_coordinator::readback::ReadBackPolicy::Exhaustive,
        direct_upload: ReleaseDirectUploadArgs::from_options(&session.direct_upload),
    })
}
