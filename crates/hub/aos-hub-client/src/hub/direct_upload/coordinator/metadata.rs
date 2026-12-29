//! Admits replacement single-part batches only when prior descriptor custody ends.
//!
//! Batch descriptions carry no admitted sources. At most eight batches own
//! sources concurrently, with at most 64 descriptors across those batches.
//! Provider streams retain the coordinator's existing shared capacity limits.
//! A finished batch frees its position for the next one immediately, so no
//! batch waits for the slowest neighbor of a fixed wave.

use std::future::Future;

use aos_transfer::direct_upload::SourceWaveBudget;

use super::{
    DirectClientError, DirectDependencyPhase, DirectStageFile, DirectUploadCoordinator,
    MAX_DIRECT_BATCH_ITEMS, staging,
};

impl DirectUploadCoordinator {
    /// Stages single-part metadata through lazily admitted bounded batches.
    ///
    /// This is [`Self::stage_single_part_batches`] restricted to metadata: it
    /// additionally refuses any Content source.
    ///
    /// # Errors
    /// Returns preparation or staging errors, or refuses a content source,
    /// multipart metadata, or invalid advertised batch geometry.
    pub async fn stage_metadata_batches<T, F, Fut, E>(
        &self,
        descriptions: Vec<T>,
        prepare: F,
    ) -> Result<(), E>
    where
        F: Fn(T) -> Fut,
        Fut: Future<Output = Result<DirectStageFile, E>>,
        E: From<DirectClientError>,
    {
        let prepare = &prepare;
        self.stage_rolling(
            descriptions,
            staging::MAX_PARALLEL_BATCHES,
            |description| async move {
                let file = prepare(description).await?;
                if file.phase == DirectDependencyPhase::Content {
                    return Err(DirectClientError::Invalid.into());
                }
                Ok(file)
            },
        )
        .await
    }

    /// Stages single-part files of any phase through lazily admitted batches.
    ///
    /// The preparer opens one original source per description. Descriptions may
    /// cover the full inventory; source descriptors are retained only by active
    /// batches. Every dispatched batch drains after a preparation or staging
    /// failure, and no new batch starts after that failure is observed.
    /// Retained completions are resent in the background meanwhile, as in
    /// [`Self::stage`].
    ///
    /// # Errors
    /// Returns preparation or staging errors, or refuses a multipart source or
    /// invalid advertised batch geometry.
    pub async fn stage_single_part_batches<T, F, Fut, E>(
        &self,
        descriptions: Vec<T>,
        prepare: F,
    ) -> Result<(), E>
    where
        F: Fn(T) -> Fut,
        Fut: Future<Output = Result<DirectStageFile, E>>,
        E: From<DirectClientError>,
    {
        // Callers may pass Content, so overlap stays at the Content bound.
        self.stage_rolling(descriptions, staging::MAX_PARALLEL_CONTENT_BATCHES, prepare)
            .await
    }

    /// Stages single-part files with at most `parallel` batches in flight.
    ///
    /// Each batch waits for uncommitted-window capacity before opening its
    /// source descriptors, while the background completion pump drains earlier
    /// batches concurrently.
    async fn stage_rolling<T, F, Fut, E>(
        &self,
        descriptions: Vec<T>,
        parallel: usize,
        prepare: F,
    ) -> Result<(), E>
    where
        F: Fn(T) -> Fut,
        Fut: Future<Output = Result<DirectStageFile, E>>,
        E: From<DirectClientError>,
    {
        let batch_items = self.capabilities.maximum_batch_items as usize;
        let prepare = &prepare;
        let staging = run_batches_admitted(
            descriptions,
            batch_items,
            parallel,
            |batch| {
                let count = batch.len();
                async move {
                    self.background
                        .acquire_capacity(count)
                        .await
                        .map_err(E::from)
                }
            },
            |description| async move {
                let file = prepare(description).await?;
                if file.source.byte_size() > file.source.part_size() {
                    return Err(DirectClientError::Invalid.into());
                }
                Ok(file)
            },
            // A control-byte limit may split this admitted batch again. Keep
            // those pieces serial so nested scheduling cannot multiply slots.
            |files, permit| async move {
                self.stage_with_parallelism(files, 1, Some(permit))
                    .await
                    .map_err(E::from)
            },
        );
        self.with_background_completion(staging).await
    }
}

#[cfg(test)]
async fn run_batches<T, S, F, Fut, G, Staged, E>(
    descriptions: Vec<T>,
    batch_items: usize,
    parallel: usize,
    prepare: F,
    stage: G,
) -> Result<(), E>
where
    F: Fn(T) -> Fut,
    Fut: Future<Output = Result<S, E>>,
    G: Fn(Vec<S>) -> Staged,
    Staged: Future<Output = Result<(), E>>,
    E: From<DirectClientError>,
{
    run_batches_admitted(
        descriptions,
        batch_items,
        parallel,
        |_| std::future::ready(Ok(())),
        prepare,
        |files, ()| stage(files),
    )
    .await
}

async fn run_batches_admitted<T, S, P, A, AdmitFut, F, Fut, G, Staged, E>(
    descriptions: Vec<T>,
    batch_items: usize,
    parallel: usize,
    mut admit: A,
    prepare: F,
    stage: G,
) -> Result<(), E>
where
    A: FnMut(&Vec<T>) -> AdmitFut,
    AdmitFut: Future<Output = Result<P, E>>,
    F: Fn(T) -> Fut,
    Fut: Future<Output = Result<S, E>>,
    G: Fn(Vec<S>, P) -> Staged,
    Staged: Future<Output = Result<(), E>>,
    E: From<DirectClientError>,
{
    if batch_items == 0
        || batch_items > MAX_DIRECT_BATCH_ITEMS
        || batch_items > SourceWaveBudget::MAX_FILES
    {
        return Err(DirectClientError::Invalid.into());
    }
    let maximum = (SourceWaveBudget::MAX_FILES / batch_items)
        .min(parallel)
        .min(staging::MAX_PARALLEL_BATCHES);
    let mut remaining = descriptions.into_iter();
    let mut batches = Vec::new();
    loop {
        let batch: Vec<_> = remaining.by_ref().take(batch_items).collect();
        if batch.is_empty() {
            break;
        }
        batches.push((staging::Lane::Parallel, batch));
    }

    staging::run_lanes_admitted(
        batches,
        maximum,
        |batch| admit(batch),
        |batch, permit| {
            let prepare = &prepare;
            let stage = &stage;
            async move {
                let mut files = Vec::with_capacity(batch.len());
                for description in batch {
                    files.push(prepare(description).await?);
                }
                stage(files, permit).await
            }
        },
    )
    .await
}

#[cfg(test)]
mod tests;
