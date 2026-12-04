//! Lease, guard record and provider dispatch of one external inline write.
//!
//! The caller is the physical guard of the final key and holds its gate, so
//! the guard record read here cannot change underneath this write. The order
//! of one fresh attempt is:
//!
//! ```text
//! reserve: settled record -> domain + publication -> write lease -> slot
//! (the inline journal retains its pending record and marker here)
//! put:     floor persisted -> fresh check -> one conditional PUT
//! ```
//!
//! A refusal before the PUT left the Worker is an error, so the journal
//! withdraws the attempt; any failure after dispatch is reported as unknown.

use std::cell::Cell;

use anyhow::{ensure, Context as _, Result};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_authority::control::StorageAuthorityObjectScope;
use aos_hub_db::storage_authority::external_object::stage::ExternalStageContext;
use aos_hub_db::storage_authority::lease::LeaseEffect;
use aos_hub_db::storage_work::StorageBindingPublication;
use aos_hub_db::storage_work::StorageCredentialSelector;
use aos_hub_service::s3surface::S3Surface;
use worker::{Env, Method, Request, RequestInit, RequestRedirect, Storage};

use super::{
    checksum_header, classify_put, inline_visible_receipt_key, load_inline_visible_receipt,
    observe_head, write_condition, InlineVisibleReceipt, Response,
};
use crate::direct_guard::inline::journal::{InlineEffect, InlineState, Observed, Written};
use crate::direct_upload::provider_capacity::{policy, Class, Permit};
use crate::external_object::config::{configured, Config as ObjectConfig};
use crate::external_object::protocol::digest;
use crate::external_object::request_capacity::raw;
use crate::external_object::state::{Head, VisibleKind, VisibleReceipt};
use crate::external_object::storage::{load_head, HEAD};

use super::super::config::{self, Domain};
use super::super::executor::validate_domain_publication;
use super::super::planning::acquire_configured_lease;
use super::super::state::{Phase, MAX_INCARNATION};

/// Lifetime of one signed provider request, in seconds.
const SIGNED_TTL: u32 = 30;

/// One inline write of exact bytes to one external placement.
pub(crate) struct InlineWrite<'a> {
    /// Worker environment of the physical guard.
    pub(crate) env: &'a Env,
    /// Storage of the physical guard whose gate the caller holds.
    pub(crate) storage: &'a Storage,
    /// Exact retained admission.
    pub(crate) admission: &'a DirectUploadAdmission,
    /// Placement the permission names.
    pub(crate) placement_id: WireInteger,
    /// Exact bytes whose digest and length equal the declaration.
    pub(crate) bytes: &'a [u8],
    /// Destination identity Native recorded.
    pub(crate) condition: &'a DirectInlineCondition,
    /// Unix seconds at which the public request window closes.
    pub(crate) deadline: u64,
    /// Rechecks the request window, admission and permission.
    pub(crate) current: &'a dyn Fn() -> Result<()>,
}

/// Authority and capacity owned from before Begin through dispatch.
pub(crate) struct PreparedInlineWrite {
    authority: Authority,
    lease: String,
    permit: Option<Permit>,
}

/// Configuration, binding and scope of the placement's final key.
struct Authority {
    deployment: String,
    object: ObjectConfig,
    domain: Domain,
    publication: StorageBindingPublication,
    scope: StorageAuthorityObjectScope,
}

impl InlineWrite<'_> {
    /// Reports whether the placement's reviewed provider contract enforces
    /// conditional, checksum-bound whole-object writes.
    ///
    /// # Errors
    /// Returns an error for disabled or changed external configuration.
    pub(crate) fn conditional_writes_qualified(&self) -> Result<bool> {
        let deployment = self.env.var("HUB_DEPLOYMENT_ID")?.to_string();
        let context =
            ExternalStageContext::from_admission(self.admission, self.placement_id, &deployment)?;
        let object = configured(self.env)?
            .ok_or_else(|| anyhow::anyhow!("external object consumer disabled"))?;
        let config = config::configured(self.env, &object)?
            .ok_or_else(|| anyhow::anyhow!("external stage consumer disabled"))?;
        Ok(config
            .domain(&context)?
            .provider_contract
            .conditional_put_enforced)
    }

    /// Checks the guard record, then acquires the write lease and the slot.
    ///
    /// Nothing durable is written.
    ///
    /// # Errors
    /// Returns an error for an unsettled or differently owned guard record,
    /// changed configuration or binding, a refused lease, or a capacity
    /// refusal.
    pub(crate) async fn reserve(&self) -> Result<PreparedInlineWrite> {
        let authority = self.authority().await?;
        ensure!(
            authority.domain.provider_contract.conditional_put_enforced,
            "external inline provider conditional writes unqualified"
        );
        if let Some(head) = load_head(self.storage).await? {
            writable(&head, &authority)?;
        }

        // The lease precedes the slot, so a burst of waiting writes never
        // holds provider capacity while one lease renewal is in flight.
        acquire_configured_lease(
            self.env,
            &authority.object,
            &authority.domain.issuer_installation,
            &authority.domain.write_cohort,
            &authority.domain.staging_prefix,
        )
        .await
        .context("external inline: lease")?;

        let installed = policy::installed(self.env)?;
        let (permit, ()) = policy::request::prepare(
            installed.as_ref(),
            Class::Foreground,
            self.deadline,
            &|| self.fresh(&authority),
            || async { Ok(()) },
        )
        .await?;

        // A deep slot queue can outlast the lease taken before the wait, and a
        // lease that lapses during the PUT aborts it after dispatch, leaving the
        // key fenced as unknown. Take the current lease again while holding the
        // slot: the renewal cache answers at once unless the earlier lease has
        // aged out, so only that case renews under a held slot.
        let lease = acquire_configured_lease(
            self.env,
            &authority.object,
            &authority.domain.issuer_installation,
            &authority.domain.write_cohort,
            &authority.domain.staging_prefix,
        )
        .await
        .context("external inline: lease after slot")?;
        Ok(PreparedInlineWrite {
            authority,
            lease,
            permit,
        })
    }

    /// Persists the advanced lease floor and dispatches the conditional PUT.
    ///
    /// # Errors
    /// Returns an error only when the request never left the Worker; every
    /// failure after dispatch is [`Written::Unknown`].
    pub(crate) async fn put(&self, prepared: PreparedInlineWrite) -> Result<Written> {
        let PreparedInlineWrite {
            authority,
            lease,
            permit,
        } = prepared;
        let cohort = &authority.domain.write_cohort;
        let head = self
            .advance_floor(&authority, &lease, cohort, LeaseEffect::Put)
            .await?;
        let not_after = self.validate_lease(&authority, &head, &lease, cohort, LeaseEffect::Put)?;

        let checksum = checksum_header(&self.admission.intent.expected_sha256)?;
        let now = authority.object.clock().observed_at;
        let surface = surface(&authority, &authority.domain.write_credential, now)?;
        let signed = surface.direct_conditional_put_request(
            relative_key(&authority)?,
            write_condition(self.condition),
            u64::try_from(self.bytes.len())?,
            &checksum,
            now,
            SIGNED_TTL,
        )?;
        let request = provider_request(
            Method::Put,
            &signed,
            Some(js_sys::Uint8Array::from(self.bytes).into()),
        )?;

        let fresh = || {
            self.fresh(&authority)?;
            self.validate_lease(&authority, &head, &lease, cohort, LeaseEffect::Put)
                .map(|_| ())
        };
        let dispatched = Cell::new(false);
        let settled = raw::with_acknowledged_response(
            self.env,
            request,
            cutoff(self.deadline, not_after)?,
            authority.object.clock_uncertainty,
            None,
            Class::Foreground,
            permit.as_ref(),
            &fresh,
            &|| dispatched.set(true),
            false,
            |response| async move {
                let headers = response.headers();
                let etag = headers.get("etag")?;
                let version = headers.get("x-amz-version-id")?;
                let echoed = headers.get("x-amz-checksum-sha256")?;
                Ok(classify_put(
                    &Response {
                        status: response.status_code(),
                        etag: etag.as_deref(),
                        version: version.as_deref(),
                        checksum: echoed.as_deref(),
                        length: None,
                    },
                    &checksum,
                ))
            },
        )
        .await;
        drop(permit);

        match settled {
            // A positive acknowledgement settles the effect even when the
            // final freshness check fails afterwards: the provider has
            // applied it, and Native rechecks its own horizon at commit.
            Ok(settled) => Ok(settled.value),
            Err(_) if dispatched.get() => Ok(Written::Unknown),
            Err(error) => Err(error),
        }
    }

    /// Reads the final key's identity and retained SHA-256 checksum.
    ///
    /// # Errors
    /// Returns an error for an absent guard record, a refused read lease or
    /// capacity, a failed request, or a malformed response.
    pub(crate) async fn head(&self) -> Result<Option<Observed>> {
        let authority = self.authority().await?;
        let domain = &authority.domain;
        // Prefer the exact metadata effect when the read cohort grants it.
        let effect = if domain
            .read_cohort
            .allowed_effects
            .contains(&LeaseEffect::Head)
        {
            LeaseEffect::Head
        } else {
            LeaseEffect::Read
        };
        let lease = acquire_configured_lease(
            self.env,
            &authority.object,
            &domain.issuer_installation,
            &domain.read_cohort,
            &domain.staging_prefix,
        )
        .await
        .context("external inline: read lease")?;
        let head = self
            .advance_floor(&authority, &lease, &domain.read_cohort, effect)
            .await?;
        let not_after =
            self.validate_lease(&authority, &head, &lease, &domain.read_cohort, effect)?;

        let now = authority.object.clock().observed_at;
        let surface = surface(&authority, &domain.read_credential, now)?;
        let signed =
            surface.direct_checksum_head_request(relative_key(&authority)?, now, SIGNED_TTL)?;
        let request = provider_request(Method::Head, &signed, None)?;

        // The read keeps the same window as the write it resolves; a read
        // after that window would only leave the effect unknown anyway.
        let fresh = || {
            self.fresh(&authority)?;
            self.validate_lease(&authority, &head, &lease, &domain.read_cohort, effect)
                .map(|_| ())
        };
        raw::with_response(
            self.env,
            request,
            cutoff(self.deadline, not_after)?,
            authority.object.clock_uncertainty,
            None,
            Class::Foreground,
            None,
            &fresh,
            &|| {},
            false,
            |response| async move {
                let headers = response.headers();
                let etag = headers.get("etag")?;
                let version = headers.get("x-amz-version-id")?;
                let checksum = headers.get("x-amz-checksum-sha256")?;
                let length = headers.get("content-length")?;
                observe_head(&Response {
                    status: response.status_code(),
                    etag: etag.as_deref(),
                    version: version.as_deref(),
                    checksum: checksum.as_deref(),
                    length: length.as_deref(),
                })
            },
        )
        .await
    }

    /// Advances the guard record and retains a positive inline closure receipt.
    ///
    /// The destination now holds the provider-acknowledged inline object, so
    /// the record gets a fresh incarnation and an immutable
    /// [`InlineVisibleReceipt`] pointed to by `head.visible_receipt`. A staged
    /// final of an older incarnation can never be confirmed, and protected
    /// inspection (`absence.rs` / `closure.rs`) can positively verify and read
    /// the inline-written object on versionless buckets.
    ///
    /// Idempotent across crashes between `record_applied` and `settle`.
    ///
    /// # Errors
    /// Returns an error for a non-applied effect, an absent or exhausted guard
    /// record, a conflicting prior receipt, or a storage failure.
    pub(crate) async fn record_applied(&self, applied: &InlineEffect) -> Result<()> {
        let InlineState::Applied { final_etag, .. } = &applied.state else {
            anyhow::bail!("external inline applied state absent");
        };
        let mut head = load_head(self.storage)
            .await?
            .ok_or_else(|| anyhow::anyhow!("external inline guard record absent"))?;

        if let Some(existing) = head.visible_receipt.as_ref() {
            if existing.kind == VisibleKind::InlineDirect
                && existing.operation_id == applied.operation_id
            {
                let receipt = load_inline_visible_receipt(self.storage, &applied.operation_id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("external inline visible receipt absent"))?;
                receipt.validate(&head, existing)?;
                ensure!(
                    receipt.context_digest == applied.intent_digest
                        && receipt.sha256 == self.admission.intent.expected_sha256
                        && receipt.byte_size == self.admission.intent.byte_size
                        && receipt.etag == *final_etag,
                    "external inline visible receipt differs"
                );
                return Ok(());
            }
        }

        let next = head
            .incarnation
            .get()
            .checked_add(1)
            .filter(|next| *next <= MAX_INCARNATION)
            .ok_or_else(|| anyhow::anyhow!("external inline incarnation exhausted"))?;
        let incarnation = WireInteger::new(next);
        let receipt = InlineVisibleReceipt {
            version: 1,
            operation_id: applied.operation_id.clone(),
            scope: head.scope.clone(),
            context_digest: applied.intent_digest.clone(),
            incarnation,
            sha256: self.admission.intent.expected_sha256.clone(),
            byte_size: self.admission.intent.byte_size,
            etag: final_etag.clone(),
        };
        let visible = VisibleReceipt {
            kind: VisibleKind::InlineDirect,
            operation_id: receipt.operation_id.clone(),
            receipt_digest: digest(&receipt)?,
            context_digest: receipt.context_digest.clone(),
            incarnation,
            stage_configuration: None,
        };
        head.incarnation = incarnation;
        head.stage = None;
        head.visible_receipt = Some(visible.clone());
        receipt.validate(&head, &visible)?;

        self.storage
            .put(
                &inline_visible_receipt_key(&receipt.operation_id),
                serde_json::to_string(&receipt)?,
            )
            .await?;
        self.storage
            .put(HEAD, serde_json::to_string(&head)?)
            .await?;
        Ok(())
    }

    /// Resolves the configured domain and current binding publication.
    async fn authority(&self) -> Result<Authority> {
        let deployment = self.env.var("HUB_DEPLOYMENT_ID")?.to_string();
        let context =
            ExternalStageContext::from_admission(self.admission, self.placement_id, &deployment)?;
        let scope = context.scope(true)?;
        let object = configured(self.env)?
            .ok_or_else(|| anyhow::anyhow!("external object consumer disabled"))?;
        let config = config::configured(self.env, &object)?
            .ok_or_else(|| anyhow::anyhow!("external stage consumer disabled"))?;
        let domain = config.domain(&context)?.clone();
        let publication = crate::hybrid_binding::resolve_for_delivery(
            self.env,
            i64::try_from(context.placement.binding_id.get())?,
            i64::try_from(context.placement.binding_resource_version.get())?,
        )
        .await
        .context("external inline: binding")?;
        let authority = Authority {
            deployment,
            object,
            domain,
            publication,
            scope,
        };
        self.fresh(&authority)?;
        Ok(authority)
    }

    /// Rechecks the binding publication, the permission window and clock
    /// uncertainty against the public deadline.
    fn fresh(&self, authority: &Authority) -> Result<()> {
        let clock = authority.object.clock();
        validate_domain_publication(
            &authority.domain,
            &authority.publication,
            &authority.deployment,
            clock.observed_at,
        )?;
        (self.current)()?;
        ensure!(
            u64::try_from(clock.observed_at)?
                .saturating_add(u64::try_from(authority.object.clock_uncertainty)?)
                < self.deadline,
            "external inline authorization expired"
        );
        Ok(())
    }

    /// Validates the lease against the retained floor without persisting it.
    ///
    /// Returns the lease's `not_after` bound.
    fn validate_lease(
        &self,
        authority: &Authority,
        head: &Head,
        lease: &str,
        cohort: &aos_hub_db::storage_authority::lease::LeaseCohort,
        effect: LeaseEffect,
    ) -> Result<i64> {
        let object = &authority.object;
        let validated = object.verifier()?.validate_lease(
            lease.as_bytes(),
            cohort,
            &object.timing_profile,
            &head.floor,
            &authority.scope.full_key,
            effect,
            object.clock(),
        )?;
        Ok(validated.payload.not_after.get())
    }

    /// Validates the lease, then retains the advanced floor before dispatch.
    ///
    /// A first write to this key creates the guard record with a fresh floor.
    async fn advance_floor(
        &self,
        authority: &Authority,
        lease: &str,
        cohort: &aos_hub_db::storage_authority::lease::LeaseCohort,
        effect: LeaseEffect,
    ) -> Result<Head> {
        let object = &authority.object;
        let mut head = match load_head(self.storage).await? {
            Some(head) => head,
            None => Head::initialize_floor(object, &authority.scope, cohort, object.clock())
                .context("external inline: initialize floor")?,
        };
        writable(&head, authority)?;

        let validated = object
            .verifier()?
            .validate_lease(
                lease.as_bytes(),
                cohort,
                &object.timing_profile,
                &head.floor,
                &authority.scope.full_key,
                effect,
                object.clock(),
            )
            .context("external inline: validate floor")?;
        head.floor = validated.next_floor;
        self.storage
            .put(HEAD, serde_json::to_string(&head)?)
            .await
            .context("external inline: persist floor")?;
        Ok(head)
    }
}

/// Refuses a guard record whose key another workflow owns or may change.
fn writable(head: &Head, authority: &Authority) -> Result<()> {
    head.validate(&authority.object, &authority.scope)?;
    ensure!(
        head.pending.is_none()
            && head.observation.is_none()
            && head.copy.is_none()
            && head.oci.is_none()
            && head.mirror.is_none()
            && head.stage.as_ref().is_none_or(|stage| {
                stage.effects_settled() && matches!(stage.phase, Phase::Closed | Phase::Aborted)
            }),
        "external inline write excluded by another physical owner"
    );
    // OCI and mirror incarnations are replaced only by their own workflows.
    ensure!(
        head.visible_receipt
            .as_ref()
            .is_none_or(|visible| !matches!(
                visible.kind,
                VisibleKind::OciStage
                    | VisibleKind::OciDestination
                    | VisibleKind::MirrorStage
                    | VisibleKind::MirrorDestination
            )),
        "external inline write cannot replace a retained OCI incarnation"
    );
    ensure!(
        head.incarnation.get() < MAX_INCARNATION,
        "external inline incarnation exhausted"
    );
    Ok(())
}

fn surface(
    authority: &Authority,
    selected: &DirectCredentialRevision,
    now: i64,
) -> Result<S3Surface> {
    let secret = authority.publication.credential_text(
        &StorageCredentialSelector {
            purpose: selected.purpose.clone(),
            generation: i64::try_from(selected.generation.get())?,
        },
        &authority.deployment,
        now,
    )?;
    S3Surface::from_snapshot(
        &authority.publication.snapshot,
        &authority.deployment,
        "",
        Some(secret.as_str()),
        now,
    )
}

/// Returns the final key relative to the binding's object prefix.
fn relative_key(authority: &Authority) -> Result<&str> {
    let prefix = &authority.publication.snapshot.object_prefix;
    if prefix.is_empty() {
        return Ok(authority.scope.full_key.as_str());
    }
    authority
        .scope
        .full_key
        .strip_prefix(&format!("{prefix}/"))
        .ok_or_else(|| anyhow::anyhow!("external inline full key differs from binding prefix"))
}

fn provider_request(
    method: Method,
    signed: &aos_hub_service::sigv4::DirectSignedProviderRequest,
    body: Option<wasm_bindgen::JsValue>,
) -> Result<Request> {
    aos_hub_model::url_guard::is_safe_remote_url(&signed.url)?;
    let headers = worker::Headers::new();
    for header in &signed.required_headers {
        headers.set(&header.name, &header.value)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(body);
    Ok(Request::new_with_init(&signed.url, &init)?)
}

fn cutoff(deadline: u64, not_after: i64) -> Result<i64> {
    Ok(i64::try_from(deadline)?.min(not_after))
}
