//! Declarative secret-free managed R2 profile pinned by Native.
//!
//! Native never holds the Worker's R2 S3 access key or secret key. Instead, it
//! pins every secret-free coordinate and private-stage policy commitment from
//! `HUB_DIRECT_UPLOAD_PROFILE_FILE`, and verifies the Worker's signed
//! `DirectStorageCapabilitiesReply` against them fail-closed on every
//! invocation. The Worker computes `credential_fingerprint` from its R2 S3
//! secret pair, and Native pins the resulting whole-profile digest into each
//! admitted session so mid-session credential drift fails closed on both
//! Native and Worker.

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;

use crate::cloudflare::HybridDirectUploadDeployConfig;

/// Declarative secret-free managed R2 trust anchor pinned by Native.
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

    pub(super) fn ensure_deployment(&self, deployment: &str) -> Result<()> {
        ensure!(
            deployment == self.profile.deployment_id,
            "direct declarative profile deployment differs"
        );
        Ok(())
    }

    pub(super) fn managed_upload_origin(&self, deployment: &str) -> Option<String> {
        if deployment != self.profile.deployment_id {
            return None;
        }
        Some(
            self.profile.s3_endpoint_origin.clone().unwrap_or_else(|| {
                format!("https://{}.r2.cloudflarestorage.com", self.account_id())
            }),
        )
    }

    pub(super) fn verify_discovered(
        &self,
        actual: &[DirectProtectedProfile],
        deployment: &str,
    ) -> Result<()> {
        self.ensure_deployment(deployment)?;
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
                && profile.clock_qualification == self.clock_qualification
                && profile.s3_endpoint_origin == self.profile.s3_endpoint_origin,
            "direct Worker managed R2 coordinates differ from declarative profile"
        );
        ensure!(
            *private_stage_policy == self.private_stage_policy,
            "direct Worker private stage policy differs from declarative profile"
        );

        runtime_qualification.validate()?;
        runtime_qualification.validate_queue_window(900, self.profile.clock_uncertainty_seconds)?;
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

#[cfg(test)]
pub(super) mod tests;
