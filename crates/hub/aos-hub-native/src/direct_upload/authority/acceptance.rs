//! Independently reviewed deployment acceptance shared with the Worker runtime.
//!
//! The bounded closed `DirectWorkerQualificationArtifact` contains measured
//! runtime/provider evidence and an Ed25519 signature. Native selects verification
//! keys from a separate operator trust file and projects only its exact profiles.
//!
//! ```json
//! {"reviewer-one":"<hexadecimal Ed25519 public key>"}
//! ```

use std::{collections::BTreeMap, path::Path, sync::Arc};

use anyhow::{ensure, Context as _, Result};
use aos_hub_db::direct_upload::*;

use crate::cloudflare::HybridDirectUploadDeployConfig;

const MAX_ACCEPTANCE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
enum AcceptanceLoad {
    CurrentProducer,
    PositiveMetadataRecovery,
}

#[derive(Clone)]
struct AcceptedProfile {
    deployment: String,
    origin: String,
    profile: DirectProtectedProfile,
    issued_at: u64,
    expires_at: u64,
}

/// Verified runtime acceptance bound to separately configured reviewer keys.
#[derive(Clone)]
pub struct NativeDirectUploadAcceptances {
    accepted: Vec<AcceptedProfile>,
    source_digest: String,
    script_version: String,
    evidence_digest: String,
}

impl NativeDirectUploadAcceptances {
    /// Loads the shared measured artifact and verifies an independently trusted reviewer.
    ///
    /// The separate key file maps reviewer identities to hexadecimal Ed25519
    /// public keys. Neither the artifact nor discovery can introduce a key.
    /// Emulated evidence is confined to explicit external test provider profiles.
    ///
    /// # Errors
    /// Returns an error for oversized or unknown schemas, bad signatures,
    /// insufficient measurement, invalid audience/profile or expired acceptance.
    pub fn from_files(acceptance_path: &Path, review_keys_path: &Path) -> Result<Self> {
        Self::from_bytes(
            &bounded_file(acceptance_path)?,
            &bounded_file(review_keys_path)?,
            super::current_time()?,
        )
    }

    fn from_bytes(bytes: &[u8], keys: &[u8], now: u64) -> Result<Self> {
        Self::load_bytes(bytes, keys, now, AcceptanceLoad::CurrentProducer)
    }

    /// Loads current producer facts or genuinely expired, signed guard history.
    ///
    /// Historical loading grants no producer qualification. `profiles` continues
    /// to reject expiry, and only fresh exact held-positive metadata recovery may
    /// use the retained issuer and clock-policy facts.
    ///
    /// # Errors
    /// Rejects missing files, invalid signatures, future/invalid validity windows,
    /// untrusted reviewers, malformed facts or unsupported clock/provider policy.
    pub fn from_files_for_positive_recovery(
        acceptance_path: &Path,
        review_keys_path: &Path,
    ) -> Result<Self> {
        Self::load_bytes(
            &bounded_file(acceptance_path)?,
            &bounded_file(review_keys_path)?,
            super::current_time()?,
            AcceptanceLoad::PositiveMetadataRecovery,
        )
    }

    fn load_bytes(bytes: &[u8], keys: &[u8], now: u64, mode: AcceptanceLoad) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_ACCEPTANCE_BYTES && keys.len() <= MAX_ACCEPTANCE_BYTES,
            "direct acceptance exceeds configured bound"
        );
        let artifact: DirectWorkerQualificationArtifact = serde_json::from_slice(bytes)?;
        let review_keys: BTreeMap<String, String> = serde_json::from_slice(keys)?;
        ensure!(
            !review_keys.is_empty() && review_keys.len() <= 32,
            "invalid direct review key set"
        );
        for (identity, key_hex) in &review_keys {
            ensure!(
                valid_direct_identity(identity),
                "invalid direct reviewer identity"
            );
            aos_crypto::ed25519::parse_verifying_key_hex(key_hex)
                .map_err(|_| anyhow::anyhow!("invalid direct reviewer key"))?;
        }
        let reviewer = review_keys
            .get(&artifact.reviewer_key_id)
            .context("direct reviewer is not trusted")?;
        if matches!(mode, AcceptanceLoad::PositiveMetadataRecovery)
            && now >= artifact.evidence.valid_until.get()
        {
            artifact.verify_expired_guard_history(
                &artifact.deployment_id,
                &artifact.public_origin,
                reviewer,
                now,
            )?;
        } else {
            artifact.verify(
                &artifact.deployment_id,
                &artifact.public_origin,
                reviewer,
                now,
            )?;
        }
        let origin = url::Url::parse(&artifact.public_origin)?;
        ensure!(
            origin.origin().ascii_serialization() == artifact.public_origin,
            "direct accepted executor origin is not canonical"
        );
        let mut profiles = artifact
            .evidence
            .external_profiles
            .iter()
            .map(|item| DirectProtectedProfile::External {
                profile: item.profile.clone(),
                runtime_qualification: item.runtime_qualification.clone(),
            })
            .collect::<Vec<_>>();
        if let (Some(profile), Some(policy)) = (
            &artifact.evidence.managed_profile,
            &artifact.evidence.private_stage_policy,
        ) {
            profiles.push(DirectProtectedProfile::managed(
                profile.clone(),
                policy.clone(),
                artifact.evidence.runtime.clone(),
            )?);
        }
        for profile in &profiles {
            validate_provider_runtime(artifact.execution_kind, profile)?;
        }
        let accepted = profiles
            .into_iter()
            .map(|profile| AcceptedProfile {
                deployment: artifact.deployment_id.clone(),
                origin: artifact.public_origin.clone(),
                profile,
                issued_at: artifact.evidence.issued_at.get(),
                expires_at: artifact.evidence.valid_until.get(),
            })
            .collect();
        Ok(Self {
            accepted,
            source_digest: artifact.source_digest,
            script_version: artifact.script_version,
            evidence_digest: artifact.evidence_sha256,
        })
    }

    pub(crate) fn oci_document_effect(
        &self,
        deployment: &str,
        origin: &str,
        profile_digest: &str,
    ) -> Result<aos_hub_db::hybrid_ingress::OciDocumentEffect> {
        let accepted = self
            .accepted
            .iter()
            .find(|item| {
                item.deployment == deployment
                    && item.origin == origin
                    && matches!(&item.profile, DirectProtectedProfile::Managed { .. })
                    && item
                        .profile
                        .digest()
                        .is_ok_and(|digest| digest == profile_digest)
            })
            .context("OCI document has no independently accepted Managed profile")?;
        let (_, _, uncertainty) = self.retained_guard_issuer(deployment, origin, profile_digest)?;
        Ok(aos_hub_db::hybrid_ingress::OciDocumentEffect {
            protected_profile_digest: profile_digest.into(),
            acceptance_digest: self.evidence_digest.clone(),
            issued_at: accepted.issued_at,
            expires_at: accepted.expires_at,
            clock_uncertainty_seconds: uncertainty,
        })
    }

    pub(super) fn valid_until(&self, deployment: &str, origin: &str, now: u64) -> Result<u64> {
        self.accepted
            .iter()
            .filter(|item| {
                item.deployment == deployment
                    && item.origin == origin
                    && item.issued_at <= now
                    && now < item.expires_at
            })
            .map(|item| item.expires_at)
            .min()
            .context("direct acceptance missing or expired")
    }

    /// Returns the immutable window of one already verified External profile.
    ///
    /// This metadata projection creates no dispatch or mirror permission.
    ///
    /// # Errors
    /// Refuses a missing, changed, expired or ambiguous accepted profile.
    pub(crate) fn external_profile_window(
        &self,
        deployment: &str,
        origin: &str,
        profile_digest: &str,
        now: u64,
    ) -> Result<(u64, u64, String)> {
        let mut accepted = self.accepted.iter().filter(|item| {
            item.deployment == deployment
                && item.origin == origin
                && item.issued_at <= now
                && now < item.expires_at
                && matches!(item.profile, DirectProtectedProfile::External { .. })
                && item
                    .profile
                    .digest()
                    .is_ok_and(|digest| digest == profile_digest)
        });
        let selected = accepted
            .next()
            .context("External prerequisite profile absent or expired")?;
        ensure!(
            accepted.next().is_none(),
            "External prerequisite profile is ambiguous"
        );
        Ok((
            selected.issued_at,
            selected.expires_at,
            self.evidence_digest.clone(),
        ))
    }

    /// Selects one independently verified Managed profile for metadata recovery.
    ///
    /// This grants no dispatch permission. A physical cleanup producer must
    /// independently require current acceptance before a new effect.
    ///
    /// # Errors
    /// Refuses missing or ambiguous retained Managed issuer records.
    pub(crate) fn retained_managed_profile_digest(
        &self,
        deployment: &str,
        origin: &str,
    ) -> Result<String> {
        let selected = self
            .accepted
            .iter()
            .filter(|item| {
                item.deployment == deployment
                    && item.origin == origin
                    && matches!(item.profile, DirectProtectedProfile::Managed { .. })
            })
            .collect::<Vec<_>>();
        ensure!(
            selected.len() == 1,
            "Managed cleanup requires exactly one independently retained provider profile"
        );
        selected[0].profile.digest()
    }

    /// Reports a retained External domain independently of its current expiry.
    ///
    /// This is only an applicability check. A caller must still select a current
    /// verified profile before dispatch or accepting a protected result.
    pub(crate) fn protects_external_binding(
        &self,
        binding_id: i64,
        binding_stable_id: &str,
    ) -> bool {
        self.accepted.iter().any(|item| {
            matches!(&item.profile, DirectProtectedProfile::External { profile, .. }
                    if profile.selector.association.binding_id.get() == binding_id
                        || profile.selector.association.binding_stable_id == binding_stable_id)
        })
    }

    pub(crate) fn profiles(
        &self,
        deployment: &str,
        origin: &str,
        now: u64,
    ) -> Result<Vec<DirectProtectedProfile>> {
        let profiles = self
            .accepted
            .iter()
            .filter(|item| {
                item.deployment == deployment
                    && item.origin == origin
                    && item.issued_at <= now
                    && now < item.expires_at
            })
            .map(|item| item.profile.clone())
            .collect::<Vec<_>>();
        ensure!(!profiles.is_empty(), "direct acceptance missing or expired");
        Ok(profiles)
    }

    pub(super) fn retained_clock_policy(&self, deployment: &str, origin: &str) -> Result<u64> {
        let mut clocks = self
            .accepted
            .iter()
            .filter(|item| item.deployment == deployment && item.origin == origin)
            .map(|item| match &item.profile {
                DirectProtectedProfile::Managed { profile, .. } => {
                    profile.clock_uncertainty_seconds.get()
                }
                DirectProtectedProfile::External { profile, .. } => {
                    profile.clock_uncertainty.get() as u64
                }
            });
        let clock = clocks
            .next()
            .context("direct reviewed clock policy absent")?;
        ensure!(
            (1..30).contains(&clock) && clocks.all(|item| item == clock),
            "direct reviewed clock policies differ"
        );
        Ok(clock)
    }

    pub(super) fn retained_profiles(
        &self,
        deployment: &str,
        origin: &str,
    ) -> Result<Vec<DirectProtectedProfile>> {
        let profiles = self
            .accepted
            .iter()
            .filter(|item| item.deployment == deployment && item.origin == origin)
            .map(|item| item.profile.clone())
            .collect::<Vec<_>>();
        ensure!(!profiles.is_empty(), "direct reviewed guard history absent");
        Ok(profiles)
    }

    /// Returns previously reviewed guard issuer pins without granting dispatch.
    ///
    /// Terminal metadata evidence remains readable after a producer acceptance
    /// expires. Exact profile selection is still required; this method cannot
    /// authorize a new provider operation or renew that acceptance.
    pub(crate) fn retained_guard_issuer(
        &self,
        deployment: &str,
        origin: &str,
        profile_digest: &str,
    ) -> Result<(String, String, u64)> {
        let uncertainty = self
            .accepted
            .iter()
            .find_map(|accepted| {
                if accepted.deployment != deployment
                    || accepted.origin != origin
                    || !accepted
                        .profile
                        .digest()
                        .is_ok_and(|digest| digest == profile_digest)
                {
                    return None;
                }
                match &accepted.profile {
                    DirectProtectedProfile::Managed { profile, .. } => {
                        Some(profile.clock_uncertainty_seconds.get())
                    }
                    DirectProtectedProfile::External { .. } => None,
                }
            })
            .context("mirror original has no reviewed managed guard issuer")?;
        Ok((
            self.source_digest.clone(),
            self.script_version.clone(),
            uncertainty,
        ))
    }
}

fn validate_provider_runtime(
    runtime: DirectWorkerExecutionKind,
    profile: &DirectProtectedProfile,
) -> Result<()> {
    use aos_hub_db::storage_authority::StorageAuthorityHost;

    let qualified = match (runtime, profile) {
        (DirectWorkerExecutionKind::Hosted, DirectProtectedProfile::Managed { .. }) => true,
        (DirectWorkerExecutionKind::Hosted, DirectProtectedProfile::External { profile, .. }) => {
            !profile.provider_contract_id.starts_with("emulated-")
        }
        (
            DirectWorkerExecutionKind::EmulatedExternal,
            DirectProtectedProfile::External { profile, .. },
        ) => {
            let emulated_host = |host: &StorageAuthorityHost| {
                matches!(host,
                StorageAuthorityHost::Dns(name) if name == "localhost"
                    || name.ends_with(".localhost") || name.ends_with(".test"))
            };
            profile.provider_contract_id.starts_with("emulated-")
                && emulated_host(&profile.write_cohort.alias.spec.host)
                && emulated_host(&profile.read_cohort.alias.spec.host)
        }
        _ => false,
    };
    ensure!(
        qualified,
        "direct accepted runtime does not qualify this provider"
    );
    Ok(())
}

fn bounded_file(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).context("opening direct acceptance configuration")?;
    ensure!(
        file.metadata()?.is_file(),
        "direct acceptance must be an ordinary file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_ACCEPTANCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_ACCEPTANCE_BYTES,
        "direct acceptance configuration exceeds bound"
    );
    Ok(bytes)
}

/// Declarative secret-free managed R2 profile pinned by Native.
///
/// Native never holds the Worker's R2 S3 access key or secret key. Instead, it
/// pins every secret-free coordinate and private-stage policy commitment, and
/// checks the Worker's signed `DirectStorageCapabilitiesReply` against them
/// fail-closed on every invocation. The Worker computes `credential_fingerprint`
/// from its R2 S3 secret pair, and Native pins the resulting whole-profile
/// digest into each admitted session so mid-session credential drift fails
/// closed on both Native and Worker.
#[derive(Clone)]
pub(super) struct DeclarativeManagedR2Trust {
    profile: HybridDirectUploadDeployConfig,
    checksum_algorithm: DirectChecksumAlgorithm,
    private_stage_policy: DirectPrivateStagePolicyRef,
    clock_qualification: String,
}

impl DeclarativeManagedR2Trust {
    pub(super) fn new(
        profile: HybridDirectUploadDeployConfig,
        deployment_id: &str,
    ) -> Result<Self> {
        profile.validate_profile(deployment_id)?;
        let checksum_algorithm = profile.checksum_algorithm_kind()?;
        let private_stage_policy = profile.private_stage_policy()?;
        let clock_qualification = profile.clock_policy_commitment()?;
        Ok(Self {
            profile,
            checksum_algorithm,
            private_stage_policy,
            clock_qualification,
        })
    }

    pub(super) fn clock_uncertainty_seconds(&self) -> u64 {
        self.profile.clock_uncertainty_seconds
    }

    pub(super) fn account_id(&self) -> &str {
        &self.profile.account_id
    }

    pub(super) fn verify_discovered(
        &self,
        actual: &[DirectProtectedProfile],
        deployment: &str,
    ) -> Result<()> {
        ensure!(
            deployment == self.profile.deployment_id,
            "direct declarative profile deployment differs"
        );
        ensure!(
            actual.len() == 1,
            "direct declarative managed R2 requires exactly one discovered profile"
        );
        let DirectProtectedProfile::Managed {
            profile,
            private_stage_policy,
            runtime_qualification,
        } = &actual[0]
        else {
            anyhow::bail!("direct declarative managed R2 cannot accept external profiles");
        };

        profile.validate()?;
        ensure!(
            profile.deployment_id == self.profile.deployment_id
                && profile.bucket_namespace == self.profile.bucket_namespace
                && profile.account_id == self.profile.account_id
                && profile.bucket_name == self.profile.bucket_name
                && profile.credential_id == self.profile.credential_id
                && profile.credential_generation.get() == self.profile.credential_generation
                && profile.secret_version_ref == self.profile.secret_version_ref
                && profile.checksum_algorithm == self.checksum_algorithm
                && profile.clock_uncertainty_seconds.get()
                    == self.profile.clock_uncertainty_seconds
                && profile.clock_qualification == self.clock_qualification,
            "direct Worker managed R2 coordinates differ from declarative profile"
        );
        ensure!(
            *private_stage_policy == self.private_stage_policy,
            "direct Worker private stage policy differs from declarative profile"
        );

        runtime_qualification.validate()?;
        runtime_qualification
            .validate_queue_window(900, self.profile.clock_uncertainty_seconds)?;
        ensure!(
            runtime_qualification.maximum_parallel_objects.get() >= 2
                && runtime_qualification
                    .maximum_parallel_provider_requests
                    .get()
                    >= 2,
            "direct Worker runtime has no reserved metadata capacity"
        );
        if let Some(maximum_object_bytes) = self.profile.maximum_object_bytes {
            ensure!(
                runtime_qualification.maximum_object_bytes.get() <= maximum_object_bytes,
                "direct Worker maximum_object_bytes exceeds declarative profile limit"
            );
        }
        let expected_digest = direct_runtime_qualification_digest(
            runtime_qualification.maximum_object_bytes.get(),
            runtime_qualification.maximum_verification_seconds.get(),
            runtime_qualification.settlement_reserve_seconds.get(),
            runtime_qualification.maximum_parallel_objects.get(),
            runtime_qualification
                .maximum_parallel_provider_requests
                .get(),
        );
        ensure!(
            runtime_qualification.qualification_digest == expected_digest,
            "direct Worker runtime qualification digest differs"
        );
        Ok(())
    }
}

/// Trust anchor validating the paired Worker's signed capability projection.
#[derive(Clone)]
pub(super) enum NativeDirectUploadTrust {
    /// Independently signed Ed25519 qualification artifact.
    SignedAcceptances(Arc<NativeDirectUploadAcceptances>),
    /// Declarative secret-free managed R2 profile paired with Worker secrets.
    DeclarativeManagedR2(Arc<DeclarativeManagedR2Trust>),
}

impl NativeDirectUploadTrust {
    pub(super) fn discovery_shape(
        &self,
        deployment: &str,
        executor_origin: &str,
        now: u64,
    ) -> Result<(bool, Vec<DirectExternalProfileSelector>)> {
        match self {
            Self::SignedAcceptances(acceptances) => {
                let accepted = acceptances.profiles(deployment, executor_origin, now)?;
                let managed = accepted
                    .iter()
                    .any(|item| matches!(item, DirectProtectedProfile::Managed { .. }));
                let selectors = accepted
                    .iter()
                    .filter_map(|item| match item {
                        DirectProtectedProfile::External { profile, .. } => {
                            Some(profile.selector.clone())
                        }
                        _ => None,
                    })
                    .collect();
                Ok((managed, selectors))
            }
            Self::DeclarativeManagedR2(profile) => {
                ensure!(
                    deployment == profile.profile.deployment_id,
                    "direct declarative profile deployment differs"
                );
                Ok((true, Vec::new()))
            }
        }
    }

    pub(super) fn verify_discovered(
        &self,
        actual: &[DirectProtectedProfile],
        deployment: &str,
        executor_origin: &str,
        now: u64,
    ) -> Result<()> {
        match self {
            Self::SignedAcceptances(acceptances) => {
                let accepted = acceptances.profiles(deployment, executor_origin, now)?;
                ensure!(
                    actual.len() == accepted.len()
                        && actual.iter().all(|item| accepted.contains(item)),
                    "direct actual protected profiles differ from independently reviewed acceptance"
                );
                Ok(())
            }
            Self::DeclarativeManagedR2(profile) => profile.verify_discovered(actual, deployment),
        }
    }

    pub(super) fn ensure_active(
        &self,
        deployment: &str,
        executor_origin: &str,
        now: u64,
    ) -> Result<()> {
        match self {
            Self::SignedAcceptances(acceptances) => {
                acceptances.profiles(deployment, executor_origin, now)?;
                Ok(())
            }
            Self::DeclarativeManagedR2(profile) => {
                ensure!(
                    deployment == profile.profile.deployment_id,
                    "direct declarative profile deployment differs"
                );
                Ok(())
            }
        }
    }

    pub(super) fn valid_until(
        &self,
        deployment: &str,
        executor_origin: &str,
        now: u64,
    ) -> Result<u64> {
        match self {
            Self::SignedAcceptances(acceptances) => {
                acceptances.valid_until(deployment, executor_origin, now)
            }
            Self::DeclarativeManagedR2(profile) => {
                ensure!(
                    deployment == profile.profile.deployment_id,
                    "direct declarative profile deployment differs"
                );
                Ok(u64::MAX)
            }
        }
    }

    pub(super) fn managed_account_id(&self, deployment: &str, executor_origin: &str) -> Option<String> {
        match self {
            Self::SignedAcceptances(acceptances) => {
                let profiles = acceptances
                    .retained_profiles(deployment, executor_origin)
                    .ok()?;
                profiles.iter().find_map(|profile| match profile {
                    DirectProtectedProfile::Managed { profile, .. } => {
                        Some(profile.account_id.clone())
                    }
                    DirectProtectedProfile::External { .. } => None,
                })
            }
            Self::DeclarativeManagedR2(profile) => {
                (deployment == profile.profile.deployment_id).then(|| profile.account_id().to_owned())
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
