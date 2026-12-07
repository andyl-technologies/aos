//! Test-signed acceptance of the emulated queue Worker for inline pointer runs.
//!
//! Inline guard turns load the same signed Worker acceptance as every hosted
//! broker request. The queue driver reports the installed facts it measured
//! (the Worker's own resolution of the external fixture profile, its queue
//! bindings and capacity), and this module signs a closed `EmulatedExternal`
//! artifact over exactly those facts with a key generated for this test. The
//! Worker trusts only the public half, installed as a binding before start.
//!
//! ```text
//! driver: acceptance-request.json {deploymentId, publicOrigin, sourceDigest,
//!         scriptVersion, capacity, clockUncertainty, maximumObjectBytes,
//!         bulkQueueName, metadataQueueName, profile}
//! test:   acceptance.json         DirectWorkerQualificationArtifact
//! ```
//!
//! Measurement digests in the evidence are labels, not observations: this
//! artifact proves nothing about a hosted deployment and is never published.

use aos_hub_db::direct_upload::*;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// Installed facts the driver reports before the inline profile starts.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AcceptanceRequest {
    deployment_id: String,
    public_origin: String,
    source_digest: String,
    script_version: String,
    capacity: u64,
    clock_uncertainty: u64,
    maximum_object_bytes: u64,
    bulk_queue_name: String,
    metadata_queue_name: String,
    profile: DirectExternalStorageCapabilities,
}

/// Labels one placeholder measurement so every digest field is well formed.
fn label(name: &str) -> String {
    hex::encode(Sha256::digest(
        format!("aos.direct-queue-fixture.{name}").as_bytes(),
    ))
}

fn queue(request: &AcceptanceRequest, metadata: bool, class_limit: u64) -> DirectQueueMeasurement {
    DirectQueueMeasurement {
        // The emulator states that it has no global invocation bound.
        delivery_policy: DirectQueueDeliveryPolicy {
            maximum_batch_size: WireInteger::new(class_limit),
            maximum_concurrent_invocations: None,
        },
        configuration_readback_sha256: label("queue-readback"),
        observation_sha256: label("queue-observation"),
        queue_name: if metadata {
            request.metadata_queue_name.clone()
        } else {
            request.bulk_queue_name.clone()
        },
        dependency_phase: if metadata { "metadata" } else { "content" }.into(),
        completed_jobs: WireInteger::new(class_limit),
        peak_parallel_objects: WireInteger::new(class_limit),
        maximum_verified_object_bytes: WireInteger::new(request.maximum_object_bytes),
        source_digest: request.source_digest.clone(),
        script_version: request.script_version.clone(),
        metadata_progress_during_bulk: WireInteger::new(u64::from(metadata)),
        mixed_load_observation_sha256: metadata.then(|| label("mixed-load")),
    }
}

/// Signs an `EmulatedExternal` acceptance over the reported installed facts.
///
/// # Panics
/// Panics when the facts cannot form a valid artifact, which fails the test.
pub(super) fn sign(
    request: &AcceptanceRequest,
    key: &SigningKey,
    now: u64,
) -> DirectWorkerQualificationArtifact {
    let clock_policy = DirectClockPolicy {
        version: 1,
        mode: DirectClockPolicyMode::BoundedUtc,
        uncertainty_seconds: WireInteger::new(request.clock_uncertainty),
    };
    let measurement = DirectRuntimeMeasurement {
        observation_sha256: label("runtime"),
        samples: WireInteger::new(1),
        maximum_verified_object_bytes: WireInteger::new(request.maximum_object_bytes),
        peak_parallel_objects: WireInteger::new(request.capacity),
        peak_parallel_provider_requests: WireInteger::new(request.capacity),
        maximum_verification_millis: WireInteger::new(2000),
        maximum_settlement_millis: WireInteger::new(1000),
    };
    let runtime = DirectRuntimeQualification {
        version: 1,
        qualification_digest: direct_qualification_digest(&measurement).unwrap(),
        maximum_object_bytes: WireInteger::new(request.maximum_object_bytes),
        maximum_verification_seconds: WireInteger::new(2),
        settlement_reserve_seconds: WireInteger::new(1),
        maximum_parallel_objects: WireInteger::new(request.capacity),
        maximum_parallel_provider_requests: WireInteger::new(request.capacity),
        cache_destination_policy: DirectCacheDestinationPolicy::RetainedOriginalBaseline,
    };
    let installation = DirectWorkerInstallationMeasurement {
        observation_sha256: label("installation"),
        report: DirectWorkerInstallationReport {
            version: 1,
            execution_kind: DirectWorkerExecutionKind::EmulatedExternal,
            deployment_id: request.deployment_id.clone(),
            public_origin: request.public_origin.clone(),
            source_digest: request.source_digest.clone(),
            script_version: request.script_version.clone(),
            source_nar_sha256: label("source-nar"),
            distribution_nar_sha256: label("distribution-nar"),
            wasm_sha256: label("wasm"),
            wasm_byte_size: WireInteger::new(1),
            shim_sha256: label("shim"),
            shim_byte_size: WireInteger::new(1),
            runtime_bindings_sha256: label("bindings"),
            runner_sha256: Some(label("runner")),
            runtime_executable_sha256: Some(label("workerd")),
            observed_process_executable_sha256: Some(label("workerd")),
        },
    };

    let evidence = DirectWorkerQualificationEvidence {
        installation: Some(installation),
        clock_policy: clock_policy.clone(),
        qualification_limits: Some(DirectWorkerQualificationLimits {
            maximum_provider_requests: WireInteger::new(request.capacity),
            maximum_object_bytes: WireInteger::new(request.maximum_object_bytes),
        }),
        clock: DirectClockMeasurement {
            observation_sha256: label("clock"),
            samples: WireInteger::new(1),
            maximum_observed_skew_millis: WireInteger::new(0),
            uncertainty_seconds: clock_policy.uncertainty_seconds,
            expired_mutation_dispatches: WireInteger::new(0),
        },
        external_profiles: vec![DirectProtectedExternalProfile::new(
            request.profile.clone(),
            runtime.clone(),
        )
        .unwrap()],
        runtime,
        runtime_measurement: measurement,
        managed_profile: None,
        private_stage_policy: None,
        sdk_probe: None,
        privacy: None,
        bulk_queue: queue(request, false, direct_bulk_class_limit(request.capacity)),
        metadata_queue: queue(request, true, request.capacity),
        issued_at: WireInteger::new(now.saturating_sub(60)),
        valid_until: WireInteger::new(now + 4 * 3600),
    };

    let mut artifact = DirectWorkerQualificationArtifact {
        version: 1,
        execution_kind: DirectWorkerExecutionKind::EmulatedExternal,
        reviewer_key_id: "queue-fixture-test-reviewer".into(),
        deployment_id: request.deployment_id.clone(),
        public_origin: request.public_origin.clone(),
        workers_rs_version: "0.8.5".into(),
        source_digest: request.source_digest.clone(),
        script_version: request.script_version.clone(),
        evidence_sha256: direct_qualification_digest(&evidence).unwrap(),
        evidence,
        signature: String::new(),
    };
    artifact.signature = hex::encode(key.sign(&artifact.signing_bytes().unwrap()).to_bytes());

    // The Worker repeats this check; failing here names the wrong fact sooner.
    artifact
        .verify(
            &request.deployment_id,
            &request.public_origin,
            &hex::encode(key.verifying_key().to_bytes()),
            now,
        )
        .unwrap();
    artifact
}
