//! Runtime direct-upload configuration and managed R2 credential resolution.
//!
//! Resolves direct-upload settings directly from the Worker's configured
//! environment and R2 bindings so routine Worker redeploys keep direct uploads
//! working without an offline KV re-signing ritual, while preserving every
//! runtime integrity, quota, digest, and tenancy safeguard.

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use sha2::{Digest as _, Sha256};
use worker::Env;

const DEFAULT_CLOCK_UNCERTAINTY_SECONDS: u64 = 2;
const DEFAULT_MAX_PARALLEL_OBJECTS: u64 = 4;
const DEFAULT_MAX_PARALLEL_PROVIDER_REQUESTS: u64 = 8;
const DEFAULT_MAX_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const DEFAULT_MAX_VERIFICATION_SECONDS: u64 = 15;
const DEFAULT_SETTLEMENT_RESERVE_SECONDS: u64 = 5;

pub(crate) struct QualifiedConfig {
    pub(crate) runtime: DirectRuntimeQualification,
    pub(crate) clock_qualification: String,
    pub(crate) uncertainty: u64,
    pub(crate) policy: Option<DirectPrivateStagePolicyRef>,
}

impl QualifiedConfig {
    /// Loads direct-upload configuration for new `BeginBatch` admissions.
    pub(crate) async fn load(env: &Env) -> Result<Self> {
        Self::load_inner(env).await
    }

    /// Loads direct-upload configuration for already-admitted in-flight sessions.
    pub(crate) async fn load_for_in_flight(env: &Env) -> Result<Self> {
        Self::load_inner(env).await
    }

    async fn load_inner(env: &Env) -> Result<Self> {
        let _deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
        let uncertainty = optional_integer(env, "HUB_DIRECT_UPLOAD_CLOCK_UNCERTAINTY_SECONDS")?
            .unwrap_or(DEFAULT_CLOCK_UNCERTAINTY_SECONDS);
        ensure!(
            (1..30).contains(&uncertainty),
            "direct clock uncertainty must be between 1 and 29 seconds"
        );
        let clock_policy = DirectClockPolicy {
            version: 1,
            mode: DirectClockPolicyMode::BoundedUtc,
            uncertainty_seconds: WireInteger::new(uncertainty),
        };
        let clock_qualification = clock_policy.commitment()?;

        let maximum_parallel_objects =
            optional_integer(env, "HUB_DIRECT_VERIFY_MAX_PARALLEL_OBJECTS")?
                .unwrap_or(DEFAULT_MAX_PARALLEL_OBJECTS);
        let maximum_parallel_provider_requests =
            optional_integer(env, "HUB_DIRECT_UPLOAD_MAX_PROVIDER_REQUESTS")?
                .unwrap_or(DEFAULT_MAX_PARALLEL_PROVIDER_REQUESTS);
        let maximum_object_bytes = optional_integer(env, "HUB_DIRECT_UPLOAD_MAX_OBJECT_BYTES")?
            .unwrap_or(DEFAULT_MAX_OBJECT_BYTES);
        let maximum_verification_seconds =
            optional_integer(env, "HUB_DIRECT_UPLOAD_MAX_VERIFICATION_SECONDS")?
                .unwrap_or(DEFAULT_MAX_VERIFICATION_SECONDS);
        let settlement_reserve_seconds =
            optional_integer(env, "HUB_DIRECT_UPLOAD_SETTLEMENT_RESERVE_SECONDS")?
                .unwrap_or(DEFAULT_SETTLEMENT_RESERVE_SECONDS);

        ensure!(
            maximum_parallel_objects >= 2,
            "direct runtime has no reserved metadata capacity"
        );
        ensure!(
            maximum_parallel_provider_requests >= 2,
            "direct runtime has no reserved metadata provider capacity"
        );

        for binding in [
            super::verification::BULK_QUEUE,
            super::verification::METADATA_QUEUE,
        ] {
            env.queue(binding)?;
        }

        let managed_enabled = env
            .var("HUB_DIRECT_UPLOAD_MANAGED_R2")
            .is_ok_and(|value| value.to_string() == "true");
        let policy = if managed_enabled {
            ensure!(
                !cfg!(feature = "do-e2e"),
                "emulated runtime cannot activate managed R2"
            );
            super::managed::probe(env)?;
            Some(managed_policy(env)?)
        } else {
            None
        };

        super::provider_capacity::policy::configure_exact(
            env,
            maximum_parallel_provider_requests as u32,
        )?;

        let qualification_digest = hex::encode(Sha256::digest(
            format!(
                "aos.direct-runtime.v1:{}:{}:{}:{}:{}",
                maximum_object_bytes,
                maximum_verification_seconds,
                settlement_reserve_seconds,
                maximum_parallel_objects,
                maximum_parallel_provider_requests,
            )
            .as_bytes(),
        ));
        let runtime = DirectRuntimeQualification {
            version: 1,
            qualification_digest,
            maximum_object_bytes: WireInteger::new(maximum_object_bytes),
            maximum_verification_seconds: WireInteger::new(maximum_verification_seconds),
            settlement_reserve_seconds: WireInteger::new(settlement_reserve_seconds),
            maximum_parallel_objects: WireInteger::new(maximum_parallel_objects),
            maximum_parallel_provider_requests: WireInteger::new(
                maximum_parallel_provider_requests,
            ),
            cache_destination_policy: DirectCacheDestinationPolicy::RetainedOriginalBaseline,
        };
        runtime.validate()?;

        Ok(Self {
            clock_qualification,
            uncertainty,
            runtime,
            policy,
        })
    }

    pub(crate) fn acceptance_bounds(&self) -> (u64, u64) {
        (0, u64::MAX)
    }

    pub(crate) fn latest_now(&self) -> Result<u64> {
        u64::try_from(aos_hub_model::clock::now_unix_secs())?
            .checked_add(self.uncertainty)
            .ok_or_else(|| anyhow::anyhow!("direct upload clock overflow"))
    }

    pub(crate) async fn protected(
        &self,
        env: &Env,
        placement: &DirectPlacement,
    ) -> Result<DirectProtectedProfile> {
        let profile = match &placement.physical {
            DirectPhysicalContext::DeploymentR2 { .. } => self.managed(env)?.0,
            DirectPhysicalContext::External { .. } => {
                anyhow::bail!("external direct upload storage is unavailable");
            }
        };
        ensure!(
            profile.digest()? == placement.protected_profile_digest,
            "direct original protected profile changed"
        );
        Ok(profile)
    }

    pub(crate) fn managed(
        &self,
        env: &Env,
    ) -> Result<(DirectProtectedProfile, ManagedCredentials)> {
        let (profile, credentials) =
            managed_descriptor(env, &self.clock_qualification, self.uncertainty)?;
        let policy = self
            .policy
            .clone()
            .ok_or_else(|| anyhow::anyhow!("direct managed private policy unavailable"))?;
        Ok((
            DirectProtectedProfile::managed(profile, policy, self.runtime.clone())?,
            credentials,
        ))
    }
}

/// Resolves a stable runtime script identity when `HUB_PROVIDER_CAPACITY_POLICY` is set.
pub(crate) fn runtime_script_version(env: &Env) -> Result<String> {
    use wasm_bindgen::JsValue;
    if let Ok(metadata) = js_sys::Reflect::get(env, &JsValue::from_str("CF_VERSION_METADATA")) {
        if let Ok(id) = js_sys::Reflect::get(&metadata, &JsValue::from_str("id")) {
            if let Some(version) = id.as_string().filter(|v| valid_direct_identity(v)) {
                return Ok(version);
            }
        }
    }
    let source = option_env!("AOS_HUB_WORKER_SOURCE_DIGEST")
        .filter(|source| valid_direct_digest(source))
        .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
    direct_worker_emulated_script_id(source)
}

/// Projects bounded guard clock time without requiring external KV acceptance.
pub(crate) fn guard_latest_now(env: &Env) -> Result<u64> {
    let uncertainty = optional_integer(env, "HUB_DIRECT_UPLOAD_CLOCK_UNCERTAINTY_SECONDS")?
        .unwrap_or(DEFAULT_CLOCK_UNCERTAINTY_SECONDS);
    ensure!(
        (1..30).contains(&uncertainty),
        "guard clock uncertainty out of range"
    );
    u64::try_from(aos_hub_model::clock::now_unix_secs())?
        .checked_add(uncertainty)
        .ok_or_else(|| anyhow::anyhow!("guard clock overflow"))
}

pub(crate) fn managed_policy(env: &Env) -> Result<DirectPrivateStagePolicyRef> {
    let policy_id = env
        .var("HUB_DIRECT_UPLOAD_R2_PRIVATE_POLICY_ID")
        .map(|value| value.to_string())
        .unwrap_or_else(|_| "deployment-r2-private-stage".into());
    let namespace = env
        .var("HUB_DIRECT_UPLOAD_R2_BUCKET_NAMESPACE")?
        .to_string();
    let policy_digest = match env.var("HUB_DIRECT_UPLOAD_R2_PRIVATE_POLICY_DIGEST") {
        Ok(value) => {
            let digest = value.to_string();
            ensure!(
                digest == direct_private_stage_policy_commitment(&policy_id, &namespace)?,
                "direct installed private policy commitment differs"
            );
            digest
        }
        Err(_) => direct_private_stage_policy_commitment(&policy_id, &namespace)?,
    };
    Ok(DirectPrivateStagePolicyRef {
        policy_id,
        policy_digest,
        namespace,
    })
}

pub(crate) struct ManagedCredentials {
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
}

fn optional_integer(env: &Env, name: &str) -> Result<Option<u64>> {
    let Ok(raw) = env.var(name) else {
        return Ok(None);
    };
    let raw = raw.to_string();
    let number: u64 = raw.parse()?;
    ensure!(
        number.to_string() == raw && number > 0 && number <= i64::MAX as u64,
        "direct configured counter invalid"
    );
    Ok(Some(number))
}

pub(crate) fn integer(env: &Env, name: &str) -> Result<WireInteger> {
    let raw = env.var(name)?.to_string();
    let number: u64 = raw.parse()?;
    ensure!(
        number.to_string() == raw && number > 0 && number <= i64::MAX as u64,
        "direct configured counter invalid"
    );
    Ok(WireInteger::new(number))
}

/// Resolves actual protected managed R2 material from Worker bindings.
pub(crate) fn managed_descriptor(
    env: &Env,
    clock_qualification: &str,
    uncertainty: u64,
) -> Result<(DirectManagedR2Profile, ManagedCredentials)> {
    ensure!(
        env.var("HUB_DIRECT_UPLOAD_MANAGED_R2")?.to_string() == "true",
        "direct managed R2 disabled"
    );
    let credentials = ManagedCredentials {
        access_key: env
            .secret("HUB_DIRECT_UPLOAD_R2_ACCESS_KEY_ID")?
            .to_string(),
        secret_key: env
            .secret("HUB_DIRECT_UPLOAD_R2_SECRET_ACCESS_KEY")?
            .to_string(),
    };
    let mut profile = DirectManagedR2Profile {
        deployment_id: env.var("HUB_DEPLOYMENT_ID")?.to_string(),
        bucket_namespace: env
            .var("HUB_DIRECT_UPLOAD_R2_BUCKET_NAMESPACE")?
            .to_string(),
        account_id: env.var("HUB_DIRECT_UPLOAD_R2_ACCOUNT_ID")?.to_string(),
        bucket_name: env.var("HUB_DIRECT_UPLOAD_R2_BUCKET_NAME")?.to_string(),
        credential_id: env.var("HUB_DIRECT_UPLOAD_R2_CREDENTIAL_ID")?.to_string(),
        credential_generation: integer(env, "HUB_DIRECT_UPLOAD_R2_CREDENTIAL_GENERATION")?,
        secret_version_ref: env
            .var("HUB_DIRECT_UPLOAD_R2_SECRET_VERSION_REF")?
            .to_string(),
        credential_fingerprint: String::new(),
        checksum_algorithm: match env
            .var("HUB_DIRECT_UPLOAD_R2_CHECKSUM")
            .map(|value| value.to_string())
            .unwrap_or_else(|_| "sha256".into())
            .as_str()
        {
            "md5" => DirectChecksumAlgorithm::Md5,
            "sha256" => DirectChecksumAlgorithm::Sha256,
            _ => anyhow::bail!("direct managed checksum unsupported"),
        },
        clock_qualification: clock_qualification.to_owned(),
        clock_uncertainty_seconds: WireInteger::new(uncertainty),
    };
    ensure!(
        profile.account_id.len() == 32
            && profile
                .account_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "direct managed account invalid"
    );
    profile.credential_fingerprint =
        profile.fingerprint_with_credentials(&credentials.access_key, &credentials.secret_key)?;

    Ok((profile, credentials))
}
