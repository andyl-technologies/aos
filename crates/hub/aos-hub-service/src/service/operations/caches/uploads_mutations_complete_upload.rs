//! Uploads mutations in the caches capability.

use super::*;

impl RpcService {
    /// Finalize the multipart upload `upload_id` for `(slug, path)`, assembling
    /// `parts` into the object.
    ///
    /// # Errors
    ///
    /// Returns a [`SurfaceWriteOutcome`] denial or an internal error when assembly
    /// fails. On success returns [`SurfaceWriteOutcome::Created`].
    pub async fn complete_upload(
        &self,
        auth: Option<&str>,
        slug: &str,
        path: &str,
        upload_id: &str,
        parts: &[aos_hub_model::storage::PartTag],
    ) -> SurfaceWriteOutcome {
        if let Ok(Some(ticket)) = self.db.cache_write_ticket(upload_id).await
            && ticket.state == "completed"
        {
            let cache = match self.db.binary_cache_by_stable_id(slug).await {
                Ok(Some(cache)) => Some(cache),
                Ok(None) => match self.db.binary_cache_by_slug(slug).await {
                    Ok(cache) => cache,
                    Err(error) => return internal_write(error),
                },
                Err(error) => return internal_write(error),
            };
            let Some(cache) =
                cache.filter(|cache| cache.id == ticket.cache_id && cache.deleted_at.is_none())
            else {
                return SurfaceWriteOutcome::NotFound;
            };
            if let Err(deny) = self.require_cache_admin(auth, &cache).await {
                return auth_denial_to_write_outcome(deny);
            }
            let durable_parts = match self.db.cache_write_ticket_parts(upload_id).await {
                Ok(parts) => parts,
                Err(error) => return internal_write(error),
            };
            return if ticket.upload_kind == "multipart"
                && ticket.object_key == path
                && ticket.observed_final_size == Some(ticket.declared_size)
                && multipart_completion_matches(&durable_parts, parts, ticket.declared_size)
            {
                SurfaceWriteOutcome::Created
            } else {
                SurfaceWriteOutcome::NotWritable(
                    "completed multipart retry does not match its durable request",
                )
            };
        }
        match self
            .resolve_cache_upload_ticket(auth, slug, path, upload_id, true)
            .await
        {
            Ok(Some((_cache, ticket, writer))) => {
                let Some(backend_upload_id) = ticket.backend_upload_id.clone() else {
                    return SurfaceWriteOutcome::NotWritable("multipart ticket is not initialized");
                };
                if ticket.uploaded_size != ticket.declared_size {
                    return SurfaceWriteOutcome::NotWritable(
                        "multipart uploaded bytes do not equal the declared size",
                    );
                }
                let durable_parts = match self.db.cache_write_ticket_parts(&ticket.ticket_id).await
                {
                    Ok(parts) => parts,
                    Err(error) => return internal_write(error),
                };
                if !multipart_completion_matches(&durable_parts, parts, ticket.declared_size) {
                    return SurfaceWriteOutcome::NotWritable(
                        "multipart completion does not match the confirmed part set",
                    );
                }
                let expected_etag = match writer.expected_multipart_etag(parts) {
                    Ok(Some(etag)) => {
                        match aos_hub_model::delivery_http::strong_if_match_etag(&etag) {
                            Ok(etag) => Some(etag),
                            Err(error) => return internal_write(error),
                        }
                    }
                    // A declared content hash also permits exact recovery after
                    // a lost completion response when part tags are opaque.
                    Ok(None) if ticket.intended_object_hash.is_some() => None,
                    Ok(None) => {
                        return SurfaceWriteOutcome::NotWritable(
                            "cache multipart backend has no deterministic completion identity",
                        );
                    }
                    Err(error) => return internal_write(error),
                };
                let ticket = if ticket.state == "completing" {
                    ticket
                } else {
                    match self
                        .db
                        .begin_cache_multipart_completion(
                            &ticket.ticket_id,
                            ticket.resource_version,
                            clock::now_unix_secs(),
                        )
                        .await
                    {
                        Ok(ticket) => ticket,
                        Err(error) => return internal_write(error),
                    }
                };
                let placement = match self.db.surface_placement(ticket.placement_id).await {
                    Ok(Some(placement)) => placement,
                    Ok(None) => {
                        return SurfaceWriteOutcome::NotWritable(
                            "cache write placement disappeared",
                        );
                    }
                    Err(error) => return internal_write(error),
                };
                let inventory = match self.surface.placement_fetcher(&placement).await {
                    Ok(fetch) => fetch,
                    Err(error) => return internal_write(error),
                };
                let already_complete = match inventory.inventory_evidence(path).await {
                    Ok(Some(evidence)) => cache_multipart_evidence_matches(
                        &evidence,
                        &ticket,
                        expected_etag.as_deref(),
                    ),
                    Ok(None) => false,
                    Err(error) => return internal_write(error),
                };
                if !already_complete {
                    let provider_result = writer
                        .complete_multipart(path, &backend_upload_id, parts)
                        .await;
                    match provider_result {
                        Ok(etag) => {
                            let completed_etag =
                                match aos_hub_model::delivery_http::strong_if_match_etag(&etag) {
                                    Ok(etag) => etag,
                                    Err(error) => return internal_write(error),
                                };
                            if expected_etag
                                .as_deref()
                                .is_some_and(|expected| completed_etag != expected)
                            {
                                return SurfaceWriteOutcome::NotWritable(
                                    "cache multipart provider returned an unexpected identity",
                                );
                            }
                        }
                        Err(error) => {
                            let recovered = match inventory.inventory_evidence(path).await {
                                Ok(Some(evidence)) => cache_multipart_evidence_matches(
                                    &evidence,
                                    &ticket,
                                    expected_etag.as_deref(),
                                ),
                                Ok(None) => false,
                                Err(observe_error) => return internal_write(observe_error),
                            };
                            if !recovered {
                                return internal_write(error);
                            }
                        }
                    }
                }
                let observed = match inventory.inventory_evidence(path).await {
                    Ok(Some(evidence)) => evidence,
                    Ok(None) => {
                        return SurfaceWriteOutcome::NotWritable(
                            "completed cache upload is absent",
                        );
                    }
                    Err(error) => return internal_write(error),
                };
                if !cache_multipart_evidence_matches(&observed, &ticket, expected_etag.as_deref()) {
                    return SurfaceWriteOutcome::NotWritable(
                        "completed cache upload does not match its admitted identity",
                    );
                }
                let observed_size = observed.size;
                let ticket = match self
                    .db
                    .reconcile_cache_write_ticket_size(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        observed_size,
                        clock::now_unix_secs(),
                    )
                    .await
                {
                    Ok(ticket) => ticket,
                    Err(error) => match self.db.cache_write_ticket(&ticket.ticket_id).await {
                        Ok(Some(current)) if current.state == "completed" => {
                            return SurfaceWriteOutcome::Created;
                        }
                        Ok(Some(current))
                            if current.state == "completing"
                                && current.observed_final_size == Some(observed_size) =>
                        {
                            current
                        }
                        _ => return internal_write(error),
                    },
                };
                return match self
                    .db
                    .complete_cache_write_ticket(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        clock::now_unix_secs(),
                    )
                    .await
                {
                    Ok(()) => {
                        if let Err(error) = writer.settle_multipart(path, &backend_upload_id).await
                        {
                            tracing::warn!(
                                upload_id = %backend_upload_id,
                                error = %format!("{error:#}"),
                                "settled multipart marker cleanup failed"
                            );
                        }
                        SurfaceWriteOutcome::Created
                    }
                    Err(error) => match self.db.cache_write_ticket(&ticket.ticket_id).await {
                        Ok(Some(current)) if current.state == "completed" => {
                            SurfaceWriteOutcome::Created
                        }
                        _ => internal_write(error),
                    },
                };
            }
            Ok(None) => {}
            Err(deny) => return deny,
        }
        SurfaceWriteOutcome::NotFound
    }

    /// Abort the multipart upload `upload_id` for `(slug, path)`, freeing backend
    /// state. Best-effort; an unknown upload is not an error.
    ///
    /// # Errors
    ///
    /// Returns a [`SurfaceWriteOutcome`] denial, or an internal error only on a fatal
    /// backend failure.
    pub async fn abort_upload(
        &self,
        auth: Option<&str>,
        slug: &str,
        path: &str,
        upload_id: &str,
    ) -> SurfaceWriteOutcome {
        match self
            .resolve_cache_upload_ticket(auth, slug, path, upload_id, true)
            .await
        {
            Ok(Some((_cache, ticket, writer))) => {
                let now = clock::now_unix_secs();
                let multipart = match self.db.cache_multipart_upload(&ticket.ticket_id).await {
                    Ok(upload) => upload,
                    Err(error) => return internal_write(error),
                };
                if let Some(backend_upload_id) = ticket.backend_upload_id.clone() {
                    if multipart.is_some() {
                        let _ = self.db.begin_cache_multipart_abort(&ticket.ticket_id).await;
                    }
                    match writer.abort_multipart(path, &backend_upload_id).await {
                        Ok(
                            aos_hub_model::storage::MultipartAbortOutcome::Aborted
                            | aos_hub_model::storage::MultipartAbortOutcome::Absent,
                        ) => {}
                        Ok(aos_hub_model::storage::MultipartAbortOutcome::PossiblyCompleted) => {
                            let placement =
                                match self.db.surface_placement(ticket.placement_id).await {
                                    Ok(Some(placement)) => placement,
                                    Ok(None) => {
                                        return SurfaceWriteOutcome::NotWritable(
                                            "cache write placement disappeared",
                                        );
                                    }
                                    Err(error) => return internal_write(error),
                                };
                            let inventory = match self.surface.placement_fetcher(&placement).await {
                                Ok(fetch) => fetch,
                                Err(error) => return internal_write(error),
                            };
                            match inventory.inventory_evidence(path).await {
                                Ok(None) => {}
                                Ok(Some(observed)) => {
                                    let matches_prior =
                                        ticket.prior_object.as_ref().is_some_and(|prior| {
                                            prior.size == observed.size
                                                && crate::cache_scan::sha256_hash_matches(
                                                    &prior.sha256,
                                                    &observed.sha256,
                                                )
                                                && prior.strong_etag.as_deref().is_none_or(
                                                    |expected| {
                                                        observed.strong_etag.as_deref()
                                                            == Some(expected)
                                                    },
                                                )
                                        });
                                    if !matches_prior {
                                        let matches_admitted = observed.size
                                            == ticket.declared_size
                                            && ticket.uploaded_size == ticket.declared_size
                                            && ticket.intended_object_hash.as_deref().is_none_or(
                                                |expected| {
                                                    crate::cache_scan::sha256_hash_matches(
                                                        expected,
                                                        &observed.sha256,
                                                    )
                                                },
                                            );
                                        if matches_admitted {
                                            let completing = if ticket.state == "completing" {
                                                ticket
                                            } else {
                                                match self
                                                    .db
                                                    .begin_cache_multipart_completion(
                                                        &ticket.ticket_id,
                                                        ticket.resource_version,
                                                        now,
                                                    )
                                                    .await
                                                {
                                                    Ok(updated) => updated,
                                                    Err(error) => return internal_write(error),
                                                }
                                            };
                                            let reconciled =
                                                if completing.observed_final_size.is_some() {
                                                    completing
                                                } else {
                                                    match self
                                                        .db
                                                        .reconcile_cache_write_ticket_size(
                                                            &completing.ticket_id,
                                                            completing.resource_version,
                                                            observed.size,
                                                            now,
                                                        )
                                                        .await
                                                    {
                                                        Ok(updated) => updated,
                                                        Err(error) => return internal_write(error),
                                                    }
                                                };
                                            if multipart.is_some()
                                                && let Err(error) = self
                                                    .db
                                                    .settle_cache_multipart_completed(
                                                        &reconciled.ticket_id,
                                                        now,
                                                    )
                                                    .await
                                            {
                                                return internal_write(error);
                                            }
                                            return match self
                                                .db
                                                .complete_cache_write_ticket(
                                                    &reconciled.ticket_id,
                                                    reconciled.resource_version,
                                                    now,
                                                )
                                                .await
                                            {
                                                Ok(()) => {
                                                    if let Err(error) = writer
                                                        .settle_multipart(path, &backend_upload_id)
                                                        .await
                                                    {
                                                        tracing::warn!(
                                                            upload_id = %backend_upload_id,
                                                            error = %format!("{error:#}"),
                                                            "settled multipart marker cleanup failed"
                                                        );
                                                    }
                                                    SurfaceWriteOutcome::Created
                                                }
                                                Err(error) => internal_write(error),
                                            };
                                        }
                                        return SurfaceWriteOutcome::NotWritable(
                                            "multipart abort is uncertain; durable recovery retains the fence",
                                        );
                                    }
                                }
                                Err(error) => return internal_write(error),
                            }
                        }
                        Err(error) => return internal_write(error),
                    }
                } else if let Some(ref upload) = multipart {
                    // An uninitialized upload with an in-flight create request
                    // enters `aborting` and waits until signed-create expiry
                    // plus skew before confirming `aborted` (`CACHE-39`).
                    if upload.create_dispatched_at.is_some() && upload.create_closed_at.is_none() {
                        let settle_at = upload
                            .create_expires_at
                            .unwrap_or(upload.created_at)
                            .saturating_add(aos_hub_db::db::CACHE_GC_CLOCK_SKEW_SECS);
                        if now < settle_at {
                            let _ = self.db.begin_cache_multipart_abort(&ticket.ticket_id).await;
                            return SurfaceWriteOutcome::NotWritable(
                                "multipart create request is still in flight; retry abort after signed-create expiry",
                            );
                        }
                    }
                }
                if multipart.is_some() {
                    return match self
                        .db
                        .confirm_cache_multipart_abort(
                            &ticket.ticket_id,
                            ticket.resource_version,
                            "aborted",
                            now,
                        )
                        .await
                    {
                        Ok(()) => SurfaceWriteOutcome::Created,
                        Err(error) => internal_write(error),
                    };
                }
                return match self
                    .db
                    .abort_cache_write_ticket(
                        &ticket.ticket_id,
                        ticket.resource_version,
                        "aborted",
                        now,
                    )
                    .await
                {
                    Ok(()) => SurfaceWriteOutcome::Created,
                    Err(error) => internal_write(error),
                };
            }
            Ok(None) => {}
            Err(deny) => return deny,
        }
        SurfaceWriteOutcome::NotFound
    }
}
