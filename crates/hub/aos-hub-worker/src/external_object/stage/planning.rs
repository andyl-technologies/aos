//! Broker-facing exact context/lease preparation and retained part delegation.
//!
//! Token reuse is an optional bounded isolate cache, never durable authority.
//! Every actual dispatch and capability issuance still validates the physical
//! guard's permanent floor. Cache eviction/expiry never settles provider work.

use std::rc::Rc;

use anyhow::{ensure, Context as _, Result};
use aos_hub_db::direct_upload::DirectExternalStorageCapabilities;
use aos_hub_db::direct_upload::DirectPartGrant;
use aos_hub_db::direct_upload::DirectUploadAdmission;
use aos_hub_db::direct_upload::WireInteger;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageAdmissionMode;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageContext;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageOperation;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageOutcome;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageRequest;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageResult;
use aos_hub_db::storage_authority::lease::control::sign_issuer_request;
use aos_hub_db::storage_authority::lease::control::verify_issuer_reply;
use aos_hub_db::storage_authority::lease::control::verify_issuer_reply_at_time;
use aos_hub_db::storage_authority::lease::control::IssuerOperation;
use aos_hub_db::storage_authority::lease::control::IssuerRequest;
use aos_hub_db::storage_authority::lease::control::ISSUER_CONTROL_PATH;
use aos_hub_db::storage_authority::lease::EpochLeaseFloor;
use aos_hub_db::storage_authority::lease::LeaseCohort;
use aos_hub_db::storage_authority::lease::LeaseEffect;
use aos_hub_db::storage_authority::lease::LeaseInteger;
use aos_hub_db::storage_work::StorageCredentialSelector;
use aos_hub_db::storage_work::StorageWorkKey;
use aos_hub_db::storage_work::STORAGE_WORK_SIGNATURE_HEADER;
use rand::TryRngCore as _;
use worker::{Env, Headers, Method, Request, RequestInit};

use super::super::{
    config::{configured, Config as ObjectConfig},
    protocol::digest,
};
use super::{
    config::{self, Domain},
    executor::{call, executor_key, recovery_read, relative_key, validate_publication},
    protocol::{self, Intent, Operation, Reply},
    renewal::{
        coordination_key, validate_roles, wait_for_issuer_clock, Renewals, VerifiedLease, Window,
        POLL_MILLIS,
    },
};
use crate::direct_upload::qualification_failure::{Diagnostics, RecoveryPhase};

const MAX_ISSUER_REPLY: usize = 64 * 1024;

thread_local! {
    static RENEWALS: Rc<Renewals> = Rc::default();
}

/// Acquires only the actual independently configured profile's existing read lease.
///
/// # Errors
/// Returns an error for a changed profile, missing or ambiguous domain, or an
/// issuer response that fails the existing signed context and timing checks.
pub(in crate::external_object) async fn prepare_observation_read_lease(
    env: &Env,
    object: &ObjectConfig,
    profile: &DirectExternalStorageCapabilities,
) -> Result<String> {
    profile.validate()?;
    ensure!(
        profile.issuer_key_id == object.issuer_key_id
            && profile.issuer_public_key == object.issuer_public_key
            && profile.timing_profile == object.timing_profile
            && profile.clock_uncertainty.get() == object.clock_uncertainty
            && object
                .cohorts
                .iter()
                .any(|cohort| cohort == &profile.read_cohort)
            && profile
                .read_cohort
                .allowed_effects
                .contains(&LeaseEffect::Head),
        "observation profile differs from independent executor"
    );
    let config = config::configured(env, object)?
        .ok_or_else(|| anyhow::anyhow!("observation issuer domain disabled"))?;
    let domain = config.observation_domain(&profile.read_cohort)?;
    ensure!(
        domain.issuer_installation == profile.issuer_installation
            && domain.write_cohort == profile.write_cohort
            && domain.read_credential == profile.selector.read_credential
            && domain.write_credential == profile.selector.write_credential
            && domain.presign_credential == profile.selector.presign_credential,
        "observation issuer domain differs from protected profile"
    );
    // Reuse the original profile/attestation horizon and cache key. The caller's
    // shorter application deadline separately bounds this individual HEAD.
    acquire_lease(env, object, domain, &domain.read_cohort).await
}

/// Prepares only the original retained placement, with independently pinned leases.
///
/// The broker first authenticates and durably reserves this complete admission.
/// This helper selects neither a newer SQL placement nor a replacement session.
///
/// # Errors
/// Returns a redacted failure for invalid/expired admission, absent qualified
/// domain or an issuer reply that fails audience, signature, cohort or freshness.
pub(crate) async fn prepare_stage_request(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    operation_id: String,
    operation: ExternalStageOperation,
) -> Result<ExternalStageRequest> {
    prepare_stage_with_mode(
        env,
        admission,
        placement_id,
        operation_id,
        operation,
        ExternalStageAdmissionMode::Fresh,
        Leases::Acquire,
        None,
    )
    .await
}

/// Prepares a stage turn bounded by the original foreground invocation.
///
/// # Errors
///
/// Returns an error when stage authority cannot be prepared or the original
/// cutoff has expired before preparation completes.
pub(crate) async fn prepare_stage_request_with_cutoff(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    operation_id: String,
    operation: ExternalStageOperation,
    expires_at: WireInteger,
) -> Result<ExternalStageRequest> {
    prepare_with_cutoff(
        env,
        admission,
        placement_id,
        operation_id,
        operation,
        expires_at,
        Leases::Acquire,
    )
    .await
}

/// Prepares the original stage identity without borrowing any lease.
///
/// The result carries empty leases, so it can address the journal lookup and
/// binding checks but can never admit a Begin. A caller that waits for a
/// provider slot prepares the leased request with
/// [`prepare_stage_request_with_cutoff`] once the slot is owned; a burst of
/// waiting originals therefore never piles onto one lease renewal.
///
/// # Errors
///
/// Returns an error for an invalid admission, absent qualified domain, or an
/// original cutoff that has already passed.
pub(crate) async fn prepare_stage_identity_with_cutoff(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    operation_id: String,
    operation: ExternalStageOperation,
    expires_at: WireInteger,
) -> Result<ExternalStageRequest> {
    prepare_with_cutoff(
        env,
        admission,
        placement_id,
        operation_id,
        operation,
        expires_at,
        Leases::Deferred,
    )
    .await
}

async fn prepare_with_cutoff(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    operation_id: String,
    operation: ExternalStageOperation,
    expires_at: WireInteger,
    leases: Leases,
) -> Result<ExternalStageRequest> {
    let mut work = prepare_stage_with_mode(
        env,
        admission,
        placement_id,
        operation_id,
        operation,
        ExternalStageAdmissionMode::Fresh,
        leases,
        None,
    )
    .await?;
    work.expires_at = WireInteger::new(work.expires_at.get().min(expires_at.get()));
    work.validate(
        &env.var("HUB_DEPLOYMENT_ID")?.to_string(),
        aos_hub_model::clock::now_unix_secs(),
    )
    .context("stage preparation: foreground cutoff")?;
    Ok(work)
}

/// Prepares fresh authentication/read authority for an exact interrupted stage read.
///
/// A read-only probe must find the original pending verification or its exact
/// terminal receipt. A pending probe is never a dispatch permit; Begin repeats
/// eligibility under the physical guard's CAS. Terminal replay admits no Begin.
///
/// # Errors
/// Returns a value-free refusal for a missing or changed original read, or failed
/// fresh authentication or read authority.
pub(crate) async fn prepare_stage_read_recovery(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    operation_id: String,
    operation: ExternalStageOperation,
    diagnostics: Option<&Diagnostics>,
) -> Result<ExternalStageRequest> {
    ensure!(
        operation.immutable_read(),
        "recovery requires immutable stage verification"
    );
    prepare_stage_with_mode(
        env,
        admission,
        placement_id,
        operation_id,
        operation,
        ExternalStageAdmissionMode::ResumeImmutableRead,
        Leases::Acquire,
        diagnostics,
    )
    .await
}

/// Whether fresh preparation borrows its write and read leases.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leases {
    Acquire,
    Deferred,
}

async fn prepare_stage_with_mode(
    env: &Env,
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    operation_id: String,
    operation: ExternalStageOperation,
    admission_mode: ExternalStageAdmissionMode,
    leases: Leases,
    diagnostics: Option<&Diagnostics>,
) -> Result<ExternalStageRequest> {
    if let Some(diagnostics) = diagnostics {
        diagnostics.recovery(RecoveryPhase::Preparation);
    }
    executor_key(env).context("stage preparation: executor key")?;
    let deployment = env
        .var("HUB_DEPLOYMENT_ID")
        .context("stage preparation: deployment")?
        .to_string();
    admission
        .validate(&deployment)
        .context("stage preparation: admission")?;
    let context = ExternalStageContext::from_admission(admission, placement_id, &deployment)
        .context("stage preparation: context")?;
    let object = configured(env)
        .context("stage preparation: object consumer")?
        .ok_or_else(|| anyhow::anyhow!("external object consumer disabled"))?;
    let config = config::configured(env, &object)
        .context("stage preparation: stage consumer")?
        .ok_or_else(|| anyhow::anyhow!("external stage consumer disabled"))?;
    let domain = config
        .domain(&context)
        .context("stage preparation: domain")?;
    let now = object.clock().observed_at;
    let (write_lease, read_lease) =
        if admission_mode == ExternalStageAdmissionMode::ResumeImmutableRead {
            let intent = Intent {
                operation_id: operation_id.clone(),
                context: context.clone(),
                operation: operation.clone(),
            };
            if let Some(diagnostics) = diagnostics {
                diagnostics.recovery(RecoveryPhase::Lookup);
            }
            let retained = call(
                env,
                &protocol::Request {
                    domain: protocol::DOMAIN.into(),
                    scope: intent.scope()?,
                    operation: Operation::Lookup {
                        intent: intent.clone(),
                    },
                },
            )
            .await?;
            let read_lease = match retained {
                Reply::Terminal { receipt } => {
                    if let Some(diagnostics) = diagnostics {
                        diagnostics.recovery(RecoveryPhase::TerminalValidation);
                    }
                    receipt.validate()?;
                    ensure!(
                        receipt.turn.intent == intent,
                        "immutable read terminal changed"
                    );
                    // Historical positive replay needs only fresh bounded
                    // authentication. Empty leases cannot admit another Begin.
                    String::new()
                }
                Reply::Unsettled => {
                    if let Some(diagnostics) = diagnostics {
                        diagnostics.recovery(RecoveryPhase::RecoveryRead);
                    }
                    recovery_read(env, &intent).await?;
                    if let Some(diagnostics) = diagnostics {
                        diagnostics.recovery(RecoveryPhase::ReadLease);
                    }
                    // Uploading parts may have consumed most of a cached lease.
                    // Start bulk verification with a newly issued read lease;
                    // the stream keeps that original cutoff until completion.
                    acquire_configured_lease_with_cache(
                        env,
                        &object,
                        &domain.issuer_installation,
                        &domain.read_cohort,
                        &domain.staging_prefix,
                        admission.intent.dependency_phase
                            != aos_hub_db::direct_upload::DirectDependencyPhase::Content,
                    )
                    .await?
                }
                _ => anyhow::bail!("immutable read original lookup differs"),
            };
            (String::new(), read_lease)
        } else if leases == Leases::Deferred {
            // Lookup and binding checks need only the original identity. The
            // caller prepares leased authority once it owns a provider slot.
            (String::new(), String::new())
        } else if now < i64::try_from(admission.expires_at.get())? {
            (
                acquire_lease(env, &object, domain, &domain.write_cohort)
                    .await
                    .context("stage preparation: write lease")?,
                acquire_lease(env, &object, domain, &domain.read_cohort)
                    .await
                    .context("stage preparation: read lease")?,
            )
        } else {
            // Fresh authentication can recover an exact historical terminal after
            // original eligibility. Empty leases cannot authorize any new Begin.
            (String::new(), String::new())
        };
    if let Some(diagnostics) = diagnostics {
        diagnostics.recovery(RecoveryPhase::Authentication);
    }
    let now = object.clock().observed_at;
    let expires = now
        .checked_add(30)
        .ok_or_else(|| anyhow::anyhow!("stage auth time overflow"))?;
    let mut work = ExternalStageRequest::new(
        deployment.clone(),
        operation_id,
        WireInteger::new(u64::try_from(now)?),
        WireInteger::new(u64::try_from(expires)?),
        context,
        write_lease,
        read_lease,
        operation,
    );
    work.admission_mode = admission_mode;
    work.validate(&deployment, now)
        .context("stage preparation: request")?;
    Ok(work)
}

/// Signs only exact registered UploadPart grants with their original horizons.
///
/// Registered receipt replay alone does not admit new capability exposure. The
/// guard rechecks live grant admission and the latest permanent lease floor.
/// Original timestamps/expiry and credential generation are never regenerated.
///
/// # Errors
/// Returns a value-free failure for closed grant admission, changed receipt,
/// expired original horizon, mismatched credential or stale actual issuance.
pub(crate) async fn presign_registered_parts(
    env: &Env,
    work: &ExternalStageRequest,
    result: &ExternalStageResult,
) -> Result<Vec<DirectPartGrant>> {
    let mut phase = "configuration";
    let result = presign_registered_parts_inner(env, work, result, &mut phase).await;
    if result.is_err() {
        // Provider errors may contain bearer URLs or credential material. Only
        // source-defined phase names are safe for the Worker console.
        worker::console_error!("direct_part_grant_refused phase={}", phase);
    }

    result
}

async fn presign_registered_parts_inner(
    env: &Env,
    work: &ExternalStageRequest,
    result: &ExternalStageResult,
    phase: &mut &'static str,
) -> Result<Vec<DirectPartGrant>> {
    executor_key(env)?;
    let object = configured(env)?.ok_or_else(|| anyhow::anyhow!("external consumer disabled"))?;
    let config = config::configured(env, &object)?
        .ok_or_else(|| anyhow::anyhow!("stage consumer disabled"))?;
    let domain = config.domain(&work.context)?;
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    work.validate(&deployment, object.clock().observed_at)?;
    let ExternalStageOperation::RegisterParts { upload_id, grants } = &work.operation else {
        anyhow::bail!("only exact registered parts may be delegated");
    };
    let intent = Intent {
        operation_id: work.operation_id.clone(),
        context: work.context.clone(),
        operation: work.operation.clone(),
    };
    ensure!(
        result.version == 1
            && result.operation_id == work.operation_id
            && result.intent_digest == intent.fingerprint()?
            && result.outcome == ExternalStageOutcome::Registered,
        "registration result differs from original delegation"
    );
    *phase = "binding_publication";
    let publication = crate::hybrid_binding::resolve_for_delivery(
        env,
        i64::try_from(work.context.placement.binding_id.get())?,
        i64::try_from(work.context.placement.binding_resource_version.get())?,
    )
    .await?;
    validate_publication(&object, &config, work, &publication, &deployment)?;
    *phase = "delegation";
    let scope = work.context.scope(false)?;
    let reply = call(
        env,
        &protocol::Request {
            domain: protocol::DOMAIN.into(),
            scope: scope.clone(),
            operation: Operation::Delegation {
                intent: intent.clone(),
                write_lease: work.write_lease.clone(),
            },
        },
    )
    .await?;
    let Reply::Delegation { receipt, floor } = reply else {
        anyhow::bail!("grant admission reply differs");
    };
    ensure!(
        receipt.turn.intent == intent && digest(&receipt)? == result.receipt_digest,
        "registered grant receipt differs"
    );
    *phase = "credentials";
    let credential = &domain.presign_credential;
    let now = object.clock().observed_at;
    let secret = publication.credential_text(
        &StorageCredentialSelector {
            purpose: credential.purpose.clone(),
            generation: i64::try_from(credential.generation.get())?,
        },
        &deployment,
        now,
    )?;
    let surface = aos_hub_service::s3surface::S3Surface::from_snapshot(
        &publication.snapshot,
        &deployment,
        "",
        Some(secret.as_str()),
        now,
    )?;
    *phase = "provider_signing";
    let relative = relative_key(&publication.snapshot.object_prefix, &scope.full_key)?;
    let placement = work.context.placement.public_ref(&deployment)?;
    let mut signed = Vec::with_capacity(grants.len());
    for grant in grants {
        let horizon = grant
            .expires_at
            .get()
            .checked_sub(grant.issued_at.get())
            .ok_or_else(|| anyhow::anyhow!("original grant horizon invalid"))?;
        ensure!(
            horizon > 0
                && horizon <= domain.maximum_grant_lifetime.get()
                && grant.expires_at <= work.context.logical_expires_at,
            "original grant horizon exceeds admission"
        );
        let issued = i64::try_from(grant.issued_at.get())?;
        let provider = surface.direct_upload_part_request(
            relative,
            upload_id,
            &grant.part,
            issued,
            u32::try_from(horizon)?,
        )?;
        signed.push(DirectPartGrant {
            session_id: work.context.session_id.clone(),
            logical_fingerprint: work.context.logical_fingerprint.clone(),
            placement: placement.clone(),
            grant_id: grant.grant_id.clone(),
            grant_revision: grant.grant_revision,
            part: grant.part.clone(),
            method: "PUT".into(),
            url: provider.url,
            required_headers: provider.required_headers,
            expires_at: grant.expires_at,
        });
    }
    *phase = "lease_validation";
    let validated = object.verifier()?.validate_lease(
        work.write_lease.as_bytes(),
        &domain.write_cohort,
        &object.timing_profile,
        &floor,
        &scope.full_key,
        LeaseEffect::MultipartPart,
        object.clock(),
    )?;

    *phase = "dispatch_time";
    let clock = object.clock();
    work.check_dispatch_time(&publication.snapshot, &validated, &floor, clock)?;
    let latest = clock
        .observed_at
        .checked_add(clock.uncertainty)
        .ok_or_else(|| anyhow::anyhow!("grant issuance clock overflow"))?;

    *phase = "grant_expiry";
    for grant in grants {
        ensure!(
            grant.issued_at.get() <= u64::try_from(latest)?
                && u64::try_from(latest)? < grant.expires_at.get(),
            "original grant expired at capability issuance"
        );
    }
    // No await follows this final observation before capabilities are returned.
    // These are explicit private-stage bearer grants, not invocation-time leases.
    Ok(signed)
}

async fn acquire_lease(
    env: &Env,
    object: &ObjectConfig,
    domain: &Domain,
    cohort: &LeaseCohort,
) -> Result<String> {
    acquire_configured_lease(
        env,
        object,
        &domain.issuer_installation,
        cohort,
        &domain.staging_prefix,
    )
    .await
}

/// Acquires only an independently configured cohort's existing issuer lease.
///
/// # Errors
/// Returns an error for changed installation/cohort pins, missing renewal
/// authority, or an issuer reply that fails exact signature/time validation.
pub(in crate::external_object) async fn acquire_configured_lease(
    env: &Env,
    object: &ObjectConfig,
    installation: &aos_hub_db::storage_authority::lease::control::IssuerInstallation,
    cohort: &LeaseCohort,
    cache_prefix: &str,
) -> Result<String> {
    acquire_configured_lease_with_cache(env, object, installation, cohort, cache_prefix, true).await
}

async fn acquire_configured_lease_with_cache(
    env: &Env,
    object: &ObjectConfig,
    installation: &aos_hub_db::storage_authority::lease::control::IssuerInstallation,
    cohort: &LeaseCohort,
    cache_prefix: &str,
    reuse_cached: bool,
) -> Result<String> {
    installation.validate()?;
    ensure!(
        installation.authority == cohort.authority
            && installation.executor_identity == object.executor_identity,
        "renewal cohort is not independently configured"
    );
    // Check transport custody before lending either a cached or pending token.
    // Material changes select a different private coordination identity.
    let renewal = env.secret("HUB_AUTHORITY_RENEWAL_KEY")?.to_string();
    let stage_key = env
        .secret("HUB_EXTERNAL_STAGE_KEY")
        .ok()
        .map(|key| key.to_string());
    validate_roles(
        &renewal,
        &env.secret("HUB_STORAGE_WORK_KEY")?.to_string(),
        &env.secret("HUB_EXTERNAL_OBJECT_GUARD_KEY")?.to_string(),
        stage_key.as_deref(),
    )?;
    let cache_key = coordination_key(
        &(
            installation,
            cache_prefix,
            &object.issuer_key_id,
            &object.issuer_public_key,
            &object.timing_profile,
            object.clock_uncertainty,
            cohort,
        ),
        &renewal,
    )?;
    let renewal_key = StorageWorkKey::new(renewal)?;
    RENEWALS
        .with(Rc::clone)
        .acquire(
            cache_key,
            reuse_cached,
            || Ok(object.clock()),
            || worker::Delay::from(std::time::Duration::from_millis(POLL_MILLIS)),
            |window| {
                issue_lease(
                    env,
                    object,
                    installation,
                    cohort,
                    cache_prefix,
                    &renewal_key,
                    window,
                )
            },
        )
        .await
}

async fn issue_lease(
    env: &Env,
    object: &ObjectConfig,
    installation: &aos_hub_db::storage_authority::lease::control::IssuerInstallation,
    cohort: &LeaseCohort,
    cache_prefix: &str,
    renewal_key: &StorageWorkKey,
    window: Window,
) -> Result<VerifiedLease> {
    let mut nonce = [0_u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| anyhow::anyhow!("lease correlation randomness unavailable"))?;
    let now = window.issued_at;
    let authentication = window.for_issuer(
        object.clock_uncertainty,
        object.timing_profile.maximum_clock_uncertainty.get(),
    )?;
    let request = IssuerRequest {
        protocol_version: 1,
        installation: installation.clone(),
        nonce: hex::encode(nonce),
        issued_at: LeaseInteger::new(authentication.issued_at)?,
        expires_at: LeaseInteger::new(authentication.expires_at)?,
        operation: IssuerOperation::Issue {
            cohort: cohort.clone(),
            requested_not_after: LeaseInteger::new(
                now.checked_add(object.timing_profile.maximum_lifetime.get())
                    .ok_or_else(|| anyhow::anyhow!("lease horizon overflow"))?,
            )?,
        },
    };
    request.validate(installation, now)?;
    let body = serde_json::to_vec(&request)?;
    ensure!(
        body.len() <= MAX_ISSUER_REPLY,
        "bounded renewal request oversized"
    );
    let signature = sign_issuer_request(renewal_key, &body)?;
    let headers = Headers::new();
    headers.set(STORAGE_WORK_SIGNATURE_HEADER, &signature)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(js_sys::Uint8Array::from(body.as_slice()).into()));
    let provider =
        Request::new_with_init(&format!("https://authority{ISSUER_CONTROL_PATH}"), &init)?;
    let issuer = env.service("HUB_AUTHORITY_ISSUER")?;
    #[cfg(feature = "do-e2e")]
    let observation =
        super::lease_scale::prepare_dispatch_observation(env, object, &request, &body);
    let dispatch_clock = object.clock();
    window.check(dispatch_clock)?;
    authentication.check(dispatch_clock)?;
    #[cfg(feature = "do-e2e")]
    super::lease_scale::emit_dispatch_observation(observation);
    let response = issuer.fetch_request(provider).await?;
    #[cfg(feature = "do-e2e")]
    if response.status_code() != 200 {
        worker::console_error!(
            "external_issuer_request_refused status={} issued_at={} expires_at={}",
            response.status_code(),
            request.issued_at.get(),
            request.expires_at.get(),
        );
    }
    ensure!(response.status_code() == 200, "issuer renewal refused");
    let bytes = crate::direct_digest::read_bounded_native(response, MAX_ISSUER_REPLY).await?;
    let verifier = object.verifier()?;
    let authenticated = verify_issuer_reply(&verifier, &request, &bytes)?;
    wait_for_issuer_clock(
        authenticated.current.journal.clock_floor.get(),
        object.timing_profile.maximum_clock_uncertainty.get(),
        authentication,
        || Ok(object.clock()),
        || worker::Delay::from(std::time::Duration::from_millis(POLL_MILLIS)),
    )
    .await?;
    let reply = verify_issuer_reply_at_time(&verifier, &request, &bytes, || Ok(object.clock()));
    #[cfg(feature = "do-e2e")]
    if let Err(error) = &reply {
        let reason = [
            "unqualified or rolled-back clock",
            "issuer request is stale",
            "lease not yet valid or expired under qualified uncertainty",
        ]
        .into_iter()
        .position(|message| error.chain().any(|cause| cause.to_string() == message));
        let issuer_floor = aos_hub_db::storage_authority::lease::control::verify_issuer_reply(
            &verifier, &request, &bytes,
        )
        .ok()
        .map_or(-1, |reply| reply.current.journal.clock_floor.get());
        let clock = object.clock();
        worker::console_error!(
            "external_issuer_reply_refused category={} observed_at={} uncertainty={} issuer_floor={} issued_at={} expires_at={}",
            reason.map_or(0, |index| index + 1),
            clock.observed_at,
            clock.uncertainty,
            issuer_floor,
            request.issued_at.get(),
            request.expires_at.get(),
        );
    }
    let reply = reply?;
    ensure!(
        reply.installation == *installation
            && reply.current.journal.policy.timing_profile == object.timing_profile,
        "issuer renewal policy differs from independent configuration"
    );
    let token = reply
        .lease
        .ok_or_else(|| anyhow::anyhow!("issuer omitted requested lease"))?;
    // This temporary verifier floor establishes cache eligibility only. Every
    // real effect still validates against its permanent addressed guard floor.
    let cache_scope = if cache_prefix.is_empty() {
        "lease-cache-probe".to_owned()
    } else {
        format!("{cache_prefix}/lease-cache-probe")
    };
    let cache_floor = EpochLeaseFloor::initialize_fresh_guard(
        cohort.authority.clone(),
        object.executor_identity.clone(),
        cache_scope.clone(),
        &object.timing_profile,
        object.clock(),
    )?;
    let effect = *cohort
        .allowed_effects
        .first()
        .ok_or_else(|| anyhow::anyhow!("lease cache cohort has no effect"))?;
    let payload = verifier
        .validate_lease(
            token.as_bytes(),
            cohort,
            &object.timing_profile,
            &cache_floor,
            &cache_scope,
            effect,
            object.clock(),
        )?
        .payload;
    ensure!(
        payload.cohort == *cohort && payload.timing_profile == object.timing_profile,
        "issuer lease differs from configured cohort"
    );
    Ok(VerifiedLease {
        token,
        issued_at: payload.issued_at.get(),
        not_after: payload.not_after.get(),
        last_observed_at: object.clock().observed_at,
    })
}
