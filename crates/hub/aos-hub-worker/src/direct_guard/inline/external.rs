//! Conditional writes of inline pointers to external S3-compatible placements.
//!
//! The external object authority signs a conditional, checksum-bound PUT and
//! owns the write lease, the permanent lease floor and the per-key guard
//! record; [`super::flow`] owns the inline journal around them.

use anyhow::Result;
use worker::{Env, Storage};

use super::checks::Authorized;
use super::flow::{self, Provider};
use super::journal::{self, InlineEffect, Observed, Written};
use super::{InlineReply, InlineTurn};
use crate::direct_guard::runtime::read;
use crate::direct_upload::config::QualifiedConfig;
use crate::external_object::{InlineWrite, PreparedInlineWrite};

/// Publishes one inline pointer to one external placement.
///
/// # Errors
/// Returns an error for a changed original, staged or legacy exclusion, an
/// unsettled or differently owned guard record, a refusal before dispatch,
/// or the shared unknown-effect refusal when the write's outcome remains
/// unknown.
pub(super) async fn publish(
    env: &Env,
    storage: &Storage,
    turn: &InlineTurn,
    authorized: &Authorized<'_>,
    qualified: &QualifiedConfig,
    deployment: &str,
) -> Result<InlineReply> {
    let expected = InlineEffect::pending(&turn.admission, authorized.permission)?;
    let current = || flow::dispatch_time(qualified, turn, authorized.permission);
    let provider = External(InlineWrite {
        env,
        storage,
        admission: &turn.admission,
        placement_id: authorized.permission.placement_id,
        bytes: &authorized.bytes,
        condition: &authorized.permission.condition,
        deadline: turn.context.expires_at.get(),
        current: &current,
    });

    // A provider that ignores the destination condition would silently
    // replace an object Native never recorded. Without a reviewed contract
    // and without an earlier attempt to settle, nothing is written and the
    // item takes the staged lifecycle, whose baseline observes the object.
    let retained: Option<InlineEffect> =
        read(storage, &journal::effect_key(&expected.operation_id)).await?;
    let qualified = retained.is_some() || provider.0.conditional_writes_qualified()?;
    if journal::refuses_unqualified(retained.as_ref(), qualified) {
        return Ok(InlineReply::PreconditionFailed);
    }

    flow::publish(env, storage, turn, expected, deployment, &provider).await
}

struct External<'a>(InlineWrite<'a>);

impl Provider for External<'_> {
    type Slot = PreparedInlineWrite;

    async fn reserve(&self) -> Result<Self::Slot> {
        self.0.reserve().await
    }

    async fn put(&self, slot: Self::Slot) -> Result<Written> {
        self.0.put(slot).await
    }

    async fn head(&self) -> Result<Option<Observed>> {
        self.0.head().await
    }

    async fn record_applied(&self, applied: &super::journal::InlineEffect) -> Result<()> {
        self.0.record_applied(applied).await
    }
}
