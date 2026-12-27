//! Driver steps for release records, immutable TUF metadata, and timestamp signing.
//!
//! Covers single-operator signing and two-round multi-party share preparation
//! and assembly for targets, delegated, snapshot, and timestamp roles.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use aos_release_format::canonical;
use aos_release_format::multiparty::ThresholdArtifactKind;
use aos_release_format::plan::PlannedDestination;
use aos_release_format::signing::SignerRole;
use aos_release_format::tuf::{TimestampMetadataV1, TufRole};

use super::super::super::{record, timestamp, tuf};
use super::super::keys;
use super::super::observe::Observation;
use super::super::planner::format_time;
use super::super::sign;
use super::super::steps::Driver;
use super::super::workdir::{self, Phase};
use super::facts::{SurfaceTufState, next_timestamp_version};
use super::{
    MetadataFiles, SNAPSHOT_VALIDITY, TARGETS_VALIDITY, TIMESTAMP_VALIDITY, TUF_SIGNING_PARAMS,
    TufSigningParams, create_parent, later, read_tuf_signing_params, require_tuf, retire,
    threshold_specs,
};
use crate::options::{
    ReleaseRecordArgs, ReleaseTimestampCommand, ReleaseTimestampRefreshArgs, ReleaseTufArgs,
};

impl Driver<'_> {
    /// Composes the public release record from the signed staging qualification.
    pub(in super::super) fn record(
        &self,
        destination: &PlannedDestination,
        observation: &Observation,
    ) -> Result<()> {
        let config = &self.session.config;
        let work = &self.session.work;
        let name = destination.name.as_str();
        let signed = work.phase(name, Phase::Staging).join("signed");
        let output = work.release_record(name);
        create_parent(&output)?;
        record::run(
            &ReleaseRecordArgs {
                to: name.to_owned(),
                bundle: work.bundle(),
                signed_qualification: signed.join("signed-qualification.json"),
                qualification_report: signed.join("qualification-report.json"),
                staging_receipt: self.staging_receipt(observation)?,
                trusted_keys: keys::trusted(config)?,
                qualification_keys: keys::role_specs(config, SignerRole::Qualification)?,
                output,
            },
            self.printer,
        )
    }

    /// Prepares round 1 multi-party TUF signing requests (targets and delegated).
    pub(in super::super) async fn prepare_tuf_signing(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(config)?;

        let served = self.served_tuf(destination, true).await?;
        let planned = session.plan.surface(destination.surface)?;
        let mut state = SurfaceTufState::from_served(
            &session.plan.registry,
            name,
            &planned.identity,
            served.timestamp.as_deref(),
            served.snapshot.as_deref(),
        )?;
        state.metadata_version = self
            .last_occupied_version(destination, state.metadata_version)
            .await?;
        let version = state.next_metadata_version()?;
        let now = SystemTime::now();
        let params = TufSigningParams {
            schema_version: TUF_SIGNING_PARAMS.to_owned(),
            state,
            targets_version: version,
            delegated_version: version,
            snapshot_version: version,
            targets_expires: format_time(later(now, TARGETS_VALIDITY)?),
            delegated_expires: format_time(later(now, TARGETS_VALIDITY)?),
            snapshot_expires: format_time(later(now, SNAPSHOT_VALIDITY)?),
            prepared_at: format_time(now),
        };

        let requires_staging = session.plan.destination_requires_staging(destination)?;
        let output = work.destination_signing(name);
        create_parent_async(&output).await?;
        tuf::run(
            &ReleaseTufArgs {
                to: Some(name.to_owned()),
                release_record: requires_staging.then(|| work.release_record(name)),
                plan: work.plan(),
                bundle: work.bundle(),
                manifest_keys: keys::trusted(config)?,
                root: trust.root.clone(),
                previous_root: None,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                targets_keys: Vec::new(),
                delegated_keys: Vec::new(),
                snapshot_keys: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                targets_version: params.targets_version,
                delegated_version: params.delegated_version,
                snapshot_version: params.snapshot_version,
                targets_expires: params.targets_expires.clone(),
                delegated_expires: params.delegated_expires.clone(),
                snapshot_expires: params.snapshot_expires.clone(),
                now: params.prepared_at.clone(),
                output,
            },
            self.printer,
        )
        .await?;

        let params_path = work.tuf_signing_params(name);
        tokio::task::spawn_blocking(move || workdir::write_new_json(&params_path, &params))
            .await
            .context("joining TUF signing parameters write task")?
    }

    /// Prepares round 2 multi-party TUF snapshot signing request once targets
    /// and delegated signature shares have met their thresholds.
    pub(in super::super) async fn prepare_tuf_snapshot_signing(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(config)?;
        let params = read_tuf_signing_params(&work.tuf_signing_params(name))?;
        let delegated_role = TufRole::for_release(session.plan.release_class).signer_role();
        let signing_dir = work.destination_signing(name);

        let mut shares = Vec::new();
        for kind in [
            ThresholdArtifactKind::TufTargets,
            ThresholdArtifactKind::TufDelegated,
        ] {
            let tally = sign::observe_request_dir(config, &signing_dir, kind)?
                .with_context(|| format!("missing prepared {kind} signing request for {name}"))?;
            shares.extend(tally.verified_shares.into_iter().map(|(_, path)| path));
        }

        let requires_staging = session.plan.destination_requires_staging(destination)?;
        tuf::run(
            &ReleaseTufArgs {
                to: Some(name.to_owned()),
                release_record: requires_staging.then(|| work.release_record(name)),
                plan: work.plan(),
                bundle: work.bundle(),
                manifest_keys: keys::trusted(config)?,
                root: trust.root.clone(),
                previous_root: None,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                targets_keys: keys::role_specs(config, SignerRole::TufTargets)?,
                delegated_keys: keys::role_specs(config, delegated_role)?,
                snapshot_keys: Vec::new(),
                prepare_only: true,
                signature_shares: shares,
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                targets_version: params.targets_version,
                delegated_version: params.delegated_version,
                snapshot_version: params.snapshot_version,
                targets_expires: params.targets_expires,
                delegated_expires: params.delegated_expires,
                snapshot_expires: params.snapshot_expires,
                now: format_time(SystemTime::now()),
                output: signing_dir,
            },
            self.printer,
        )
        .await
    }

    /// Signs (or assembles from collected shares) the release's immutable TUF set.
    pub(in super::super) async fn tuf(&self, destination: &PlannedDestination) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(config)?;
        let delegated_role = TufRole::for_release(session.plan.release_class).signer_role();

        let params_path = work.tuf_signing_params(name);
        if tokio::fs::metadata(&params_path)
            .await
            .is_ok_and(|metadata| metadata.is_file())
        {
            let params_read_path = params_path.clone();
            let params =
                tokio::task::spawn_blocking(move || read_tuf_signing_params(&params_read_path))
                    .await
                    .context("joining TUF signing parameters read task")??;
            let signing_dir = work.destination_signing(name);
            let mut shares = Vec::new();
            for kind in [
                ThresholdArtifactKind::TufTargets,
                ThresholdArtifactKind::TufDelegated,
                ThresholdArtifactKind::TufSnapshot,
            ] {
                let tally =
                    sign::observe_request_dir(config, &signing_dir, kind)?.with_context(|| {
                        format!("missing prepared {kind} signing request for {name}")
                    })?;
                shares.extend(tally.verified_shares.into_iter().map(|(_, path)| path));
            }
            let requires_staging = session.plan.destination_requires_staging(destination)?;
            let output = work.tuf_metadata(name);
            create_parent_async(&output).await?;
            tuf::run(
                &ReleaseTufArgs {
                    to: Some(name.to_owned()),
                    release_record: requires_staging.then(|| work.release_record(name)),
                    plan: work.plan(),
                    bundle: work.bundle(),
                    manifest_keys: keys::trusted(config)?,
                    root: trust.root.clone(),
                    previous_root: None,
                    trusted_root_keys: trust.trusted_root_keys.clone(),
                    trusted_root_threshold: trust.trusted_root_threshold,
                    targets_keys: keys::role_specs(config, SignerRole::TufTargets)?,
                    delegated_keys: keys::role_specs(config, delegated_role)?,
                    snapshot_keys: keys::role_specs(config, SignerRole::TufSnapshot)?,
                    prepare_only: false,
                    signature_shares: shares,
                    signer_executable: config.signer.executable.clone(),
                    signer_config: config.signer.config.clone(),
                    signer_timeout_seconds: config.signer.timeout_seconds,
                    targets_version: params.targets_version,
                    delegated_version: params.delegated_version,
                    snapshot_version: params.snapshot_version,
                    targets_expires: params.targets_expires,
                    delegated_expires: params.delegated_expires,
                    snapshot_expires: params.snapshot_expires,
                    now: format_time(SystemTime::now()),
                    output,
                },
                self.printer,
            )
            .await?;
            let state_path = work.surface_tuf_state(name);
            let state = params.state;
            return tokio::task::spawn_blocking(move || {
                workdir::write_new_json(&state_path, &state)
            })
            .await
            .context("joining surface TUF state write task")?;
        }

        let served = self.served_tuf(destination, true).await?;
        let planned = session.plan.surface(destination.surface)?;
        let mut state = SurfaceTufState::from_served(
            &session.plan.registry,
            name,
            &planned.identity,
            served.timestamp.as_deref(),
            served.snapshot.as_deref(),
        )?;
        state.metadata_version = self
            .last_occupied_version(destination, state.metadata_version)
            .await?;
        let version = state.next_metadata_version()?;
        let now = SystemTime::now();

        let requires_staging = session.plan.destination_requires_staging(destination)?;
        let output = work.tuf_metadata(name);
        create_parent_async(&output).await?;
        tuf::run(
            &ReleaseTufArgs {
                to: None,
                release_record: requires_staging.then(|| work.release_record(name)),
                plan: work.plan(),
                bundle: work.bundle(),
                manifest_keys: keys::trusted(config)?,
                root: trust.root.clone(),
                previous_root: None,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                targets_keys: threshold_specs(config, SignerRole::TufTargets)?,
                delegated_keys: threshold_specs(config, delegated_role)?,
                snapshot_keys: threshold_specs(config, SignerRole::TufSnapshot)?,
                prepare_only: false,
                signature_shares: Vec::new(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                targets_version: version,
                delegated_version: version,
                snapshot_version: version,
                targets_expires: format_time(later(now, TARGETS_VALIDITY)?),
                delegated_expires: format_time(later(now, TARGETS_VALIDITY)?),
                snapshot_expires: format_time(later(now, SNAPSHOT_VALIDITY)?),
                now: format_time(now),
                output,
            },
            self.printer,
        )
        .await?;

        // Recorded after the set exists: it documents where the versions came
        // from, and a failed attempt observes the surface afresh.
        let state_path = work.surface_tuf_state(name);
        tokio::task::spawn_blocking(move || workdir::write_new_json(&state_path, &state))
            .await
            .context("joining surface TUF state write task")?
    }

    /// Prepares a multi-party timestamp signing request under `publish/<slug>/signing/timestamp/`.
    pub(in super::super) async fn prepare_timestamp_signing(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(config)?;

        let signing_dir = work.timestamp_signing(name);
        if tokio::fs::try_exists(&signing_dir).await? {
            retire(work, &signing_dir, self.printer)?;
        }
        tokio::fs::create_dir_all(&signing_dir).await?;
        let served = self.served_tuf(destination, false).await?;
        let previous = match &served.timestamp {
            Some(bytes) => {
                let path = work.timestamp_signing_previous(name);
                let write_path = path.clone();
                let write_bytes = bytes.clone();
                tokio::task::spawn_blocking(move || {
                    workdir::write_new_file(&write_path, &write_bytes)
                })
                .await
                .context("joining previous timestamp write task")??;
                Some(path)
            }
            None => None,
        };
        let metadata = MetadataFiles::find(&work.tuf_metadata(name), &session.plan)?;
        let now = SystemTime::now();

        timestamp::run(
            &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
                to: name.to_owned(),
                plan: work.plan(),
                root: metadata.root,
                snapshot: metadata.snapshot,
                previous_timestamp: previous,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                signing_keys: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                version: next_timestamp_version(served.timestamp.as_deref())?,
                issued_at: format_time(now),
                expires: format_time(later(now, TIMESTAMP_VALIDITY)?),
                output: work.timestamp_signing_request(name),
            }),
            self.printer,
        )
        .await
    }

    /// Signs (or assembles from collected shares) the timestamp moving the surface
    /// to the release's snapshot.
    ///
    /// In local mode, the previous timestamp is read back from the surface now
    /// so a routine renewal in between is continued rather than overwritten.
    pub(in super::super) async fn refresh_timestamp(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let session = self.session;
        let config = &session.config;
        let work = &session.work;
        let name = destination.name.as_str();
        let trust = require_tuf(config)?;

        let attempt = work.timestamp_attempt(name);
        if tokio::fs::try_exists(&attempt).await? {
            // A previous refresh failed before signing; keep it for audit.
            retire(work, &attempt, self.printer)?;
        }
        tokio::fs::create_dir_all(&attempt).await?;
        let metadata = MetadataFiles::find(&work.tuf_metadata(name), &session.plan)?;

        let request_path = work.timestamp_signing_request(name);
        if tokio::fs::metadata(&request_path)
            .await
            .is_ok_and(|metadata| metadata.is_file())
        {
            let tally = sign::observe_request_dir(
                config,
                &work.timestamp_signing(name),
                ThresholdArtifactKind::TufTimestamp,
            )?
            .with_context(|| format!("missing prepared timestamp signing request for {name}"))?;
            let payload_bytes = tally.request.decode_payload()?;
            let pending: TimestampMetadataV1 =
                canonical::from_slice(&payload_bytes, "pending TUF timestamp payload")?;
            let previous_source = work.timestamp_signing_previous(name);
            let previous = if tokio::fs::metadata(&previous_source)
                .await
                .is_ok_and(|metadata| metadata.is_file())
            {
                let target = work.previous_timestamp(name);
                let target_write = target.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let bytes = super::super::super::capture::control_file(
                        &previous_source,
                        "captured previous TUF timestamp",
                    )?;
                    workdir::write_new_file(&target_write, &bytes)
                })
                .await
                .context("joining previous timestamp copy task")??;
                Some(target)
            } else {
                None
            };
            let shares: Vec<PathBuf> = tally
                .verified_shares
                .into_iter()
                .map(|(_, path)| path)
                .collect();
            return timestamp::run(
                &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
                    to: name.to_owned(),
                    plan: work.plan(),
                    root: metadata.root,
                    snapshot: metadata.snapshot,
                    previous_timestamp: previous,
                    trusted_root_keys: trust.trusted_root_keys.clone(),
                    trusted_root_threshold: trust.trusted_root_threshold,
                    signing_keys: keys::role_specs(config, SignerRole::TufTimestamp)?,
                    prepare_only: false,
                    signature_shares: shares,
                    signer_executable: config.signer.executable.clone(),
                    signer_config: config.signer.config.clone(),
                    signer_timeout_seconds: config.signer.timeout_seconds,
                    version: pending.version,
                    issued_at: pending.issued_at,
                    expires: pending.expires,
                    output: work.refreshed_timestamp(name),
                }),
                self.printer,
            )
            .await;
        }

        let served = self.served_tuf(destination, false).await?;
        let previous = match &served.timestamp {
            Some(bytes) => {
                let path = work.previous_timestamp(name);
                let write_path = path.clone();
                let write_bytes = bytes.clone();
                tokio::task::spawn_blocking(move || {
                    workdir::write_new_file(&write_path, &write_bytes)
                })
                .await
                .context("joining previous timestamp write task")??;
                Some(path)
            }
            None => None,
        };
        let now = SystemTime::now();

        timestamp::run(
            &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
                to: name.to_owned(),
                plan: work.plan(),
                root: metadata.root,
                snapshot: metadata.snapshot,
                previous_timestamp: previous,
                trusted_root_keys: trust.trusted_root_keys.clone(),
                trusted_root_threshold: trust.trusted_root_threshold,
                signing_keys: threshold_specs(config, SignerRole::TufTimestamp)?,
                prepare_only: false,
                signature_shares: Vec::new(),
                signer_executable: config.signer.executable.clone(),
                signer_config: config.signer.config.clone(),
                signer_timeout_seconds: config.signer.timeout_seconds,
                version: next_timestamp_version(served.timestamp.as_deref())?,
                issued_at: format_time(now),
                expires: format_time(later(now, TIMESTAMP_VALIDITY)?),
                output: work.refreshed_timestamp(name),
            }),
            self.printer,
        )
        .await
    }

    /// Moves an expiring timestamp attempt (and any pending signing request) aside
    /// so it is signed again.
    pub(in super::super) fn retire_timestamp(
        &self,
        destination: &PlannedDestination,
    ) -> Result<()> {
        let work = &self.session.work;
        let attempt = work.timestamp_attempt(&destination.name);
        if attempt.exists() {
            retire(work, &attempt, self.printer)?;
        }
        let signing = work.timestamp_signing(&destination.name);
        if signing.exists() {
            retire(work, &signing, self.printer)?;
        }
        Ok(())
    }
}

async fn create_parent_async(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    Ok(())
}
