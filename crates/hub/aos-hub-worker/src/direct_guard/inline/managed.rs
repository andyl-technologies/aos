//! Conditional writes of inline pointers to the deployment R2 bucket.
//!
//! The R2 binding's `onlyIf` and `sha256` options carry the destination
//! condition and checksum; [`super::flow`] owns the journal around them.
//! Managed placements keep no guard record beyond the inline journal, so an
//! applied write needs no further provider-specific bookkeeping.

use anyhow::Result;
use worker::{Env, Storage};

use super::checks::Authorized;
use super::flow::{self, Provider};
use super::journal::{InlineEffect, Observed, Written};
use super::{InlineReply, InlineTurn};
use crate::direct_upload::config::QualifiedConfig;
use crate::direct_upload::managed::conditional::{self, ConditionalPut};
use crate::direct_upload::provider_capacity;

/// Publishes one inline pointer to one managed placement.
///
/// # Errors
/// Returns an error for a changed original, staged or legacy exclusion, a
/// refusal before dispatch, or the shared unknown-effect refusal when the
/// write's outcome remains unknown.
pub(super) async fn publish(
    env: &Env,
    storage: &Storage,
    turn: &InlineTurn,
    authorized: &Authorized<'_>,
    qualified: &QualifiedConfig,
    deployment: &str,
) -> Result<InlineReply> {
    let expected = InlineEffect::pending(&turn.admission, authorized.permission)?;
    let provider = Managed {
        env,
        turn,
        authorized,
        qualified,
    };
    flow::publish(env, storage, turn, expected, deployment, &provider).await
}

struct Managed<'a> {
    env: &'a Env,
    turn: &'a InlineTurn,
    authorized: &'a Authorized<'a>,
    qualified: &'a QualifiedConfig,
}

impl Managed<'_> {
    fn current(&self) -> Result<()> {
        flow::dispatch_time(self.qualified, self.turn, self.authorized.permission)
    }

    fn target(&self) -> &str {
        &self.authorized.placement.final_key
    }
}

impl Provider for Managed<'_> {
    type Slot = provider_capacity::Permit;

    async fn reserve(&self) -> Result<Self::Slot> {
        conditional::reserve(&|| self.current()).await
    }

    async fn put(&self, slot: Self::Slot) -> Result<Written> {
        let put = conditional::put(
            self.env,
            slot,
            self.target(),
            &self.authorized.bytes,
            &self.authorized.permission.condition,
            &self.turn.admission.intent.expected_sha256,
            || self.current(),
        )
        .await?;
        Ok(match put {
            ConditionalPut::Applied(object) => Written::Applied {
                final_etag: object.etag,
                provider_version: Some(object.version),
            },
            ConditionalPut::PreconditionFailed => Written::PreconditionFailed,
            ConditionalPut::Unknown => Written::Unknown,
        })
    }

    async fn head(&self) -> Result<Option<Observed>> {
        let head = conditional::head(self.env, self.target()).await?;
        Ok(head.map(|head| Observed {
            etag: head.object.etag,
            provider_version: Some(head.object.version),
            sha256: head.sha256,
            byte_size: head.object.byte_size.get(),
        }))
    }

    async fn record_applied(&self, _applied: &super::journal::InlineEffect) -> Result<()> {
        Ok(())
    }
}
