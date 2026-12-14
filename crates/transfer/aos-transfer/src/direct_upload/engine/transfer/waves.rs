//! Bounded part-transfer wave scheduling, grant matching, and receipt reporting.

use aos_hub_api::direct_upload::*;
use futures_util::{StreamExt as _, stream};

use super::super::{
    DirectCheckpointStore, DirectClientError, DirectGrantAttempt, DirectObservedPart,
    DirectPartReceipt, DirectPartTransport, DirectUploadControl, helpers, status,
};
use super::Work;
use crate::direct_upload::{PartSource, ProviderContext, ProviderError, provider::portable_part};

const MAX_ACTIVE_BULK_FILES: usize = 8;
const MAX_ACTIVE_METADATA_FILES: usize = 32;
const MAX_PARTS_PER_FILE: usize = 4;
const MAX_PROVIDER_REQUESTS: usize = 32;
const MAX_PART_RETRY_ROUNDS: usize = 3;

struct PartJob {
    work_index: usize,
    placement: DirectPlacementRef,
    source: PartSource,
    receipt: Option<DirectPartReceipt>,
    attempt: u64,
    refresh: bool,
}

/// Schedules bounded part waves until every active placement has been uploaded
/// and acknowledged by the control plane.
pub(super) async fn run_part_transfer_waves<
    C: DirectUploadControl,
    S: DirectCheckpointStore,
    P: DirectPartTransport,
>(
    control: &C,
    store: &S,
    provider: &P,
    work: &mut [Work],
    maximum_parts: usize,
) -> Result<(), DirectClientError> {
    loop {
        let jobs = collect_jobs(store, work, maximum_parts).await?;
        if jobs.is_empty() {
            if work.iter().any(|owner| {
                owner.status.state == DirectSessionState::Active
                    && owner.placement_index < owner.object.placements.len()
            }) {
                continue;
            }
            return Ok(());
        }

        let reports = execute_part_wave_with_retries(control, store, provider, work, jobs).await?;
        report_wave_parts(control, store, reports).await?;
    }
}

/// Executes one wave of part jobs with up to [`MAX_PART_RETRY_ROUNDS`] bounded
/// grant/upload rounds, returning reports for every acknowledged part.
async fn execute_part_wave_with_retries<
    C: DirectUploadControl,
    S: DirectCheckpointStore,
    P: DirectPartTransport,
>(
    control: &C,
    store: &S,
    provider: &P,
    work: &[Work],
    mut jobs: Vec<PartJob>,
) -> Result<Vec<DirectPartReport>, DirectClientError> {
    let mut reports: Vec<DirectPartReport> = Vec::with_capacity(jobs.len());
    reserve_attempts(store, work, &mut jobs, false).await?;

    for retry in 0..MAX_PART_RETRY_ROUNDS {
        let ready = fetch_and_match_grants(control, work, jobs, &mut reports).await?;
        jobs = dispatch_provider_parts(store, provider, work, ready, retry, &mut reports).await?;
        reserve_attempts(store, work, &mut jobs, true).await?;
        if jobs.is_empty() {
            break;
        }
    }

    if !jobs.is_empty() {
        return Err(DirectClientError::PartUnavailable);
    }

    Ok(reports)
}

/// Validates retained part receipts, fetches grants for remaining jobs in one
/// batch, and pairs each job with its validated [`DirectPartGrant`].
async fn fetch_and_match_grants<C: DirectUploadControl>(
    control: &C,
    work: &[Work],
    jobs: Vec<PartJob>,
    reports: &mut Vec<DirectPartReport>,
) -> Result<Vec<(PartJob, DirectPartGrant)>, DirectClientError> {
    let requested: Vec<DirectGrantPartRequest> = jobs
        .iter()
        .filter(|job| job.receipt.is_none())
        .map(|job| grant_request(job, work))
        .collect();
    let expected_grants = requested.len();

    let mut grants = if requested.is_empty() {
        Vec::new()
    } else {
        let members: Vec<&str> = requested
            .iter()
            .map(|request| request.operation_id.as_str())
            .collect();
        let response = helpers::control(
            control,
            &DirectUploadRequest::GrantPartsBatch(DirectBatch {
                operation_id: helpers::operation("grant-batch", &members),
                items: requested,
            }),
        )
        .await?;
        if !response.sessions.is_empty() {
            return Err(DirectClientError::Invalid);
        }
        response.grants
    };
    if grants.len() != expected_grants {
        return Err(DirectClientError::Invalid);
    }

    let mut ready = Vec::with_capacity(jobs.len());
    for job in jobs {
        if let Some(receipt) = &job.receipt {
            validate_receipt(&work[job.work_index], &job, receipt)?;
            reports.push(report(receipt));
            continue;
        }
        let session = &work[job.work_index].status.session;
        let index = grants
            .iter()
            .position(|grant| {
                grant.session_id == session.session_id
                    && grant.placement == job.placement
                    && grant.part.part_number == job.source.identity().part_number
            })
            .ok_or(DirectClientError::Invalid)?;
        let grant = grants.swap_remove(index);
        if grant.logical_fingerprint != session.logical_fingerprint
            || grant.part != portable_part(&job.source)
        {
            return Err(DirectClientError::Invalid);
        }
        ready.push((job, grant));
    }

    Ok(ready)
}

/// Streams granted part uploads concurrently through `provider`, records
/// positive receipts durably as chunks complete, and returns retryable jobs.
async fn dispatch_provider_parts<S: DirectCheckpointStore, P: DirectPartTransport>(
    store: &S,
    provider: &P,
    work: &[Work],
    ready: Vec<(PartJob, DirectPartGrant)>,
    retry: usize,
    reports: &mut Vec<DirectPartReport>,
) -> Result<Vec<PartJob>, DirectClientError> {
    let mut pending = Vec::with_capacity(ready.len());
    let results = stream::iter(ready.into_iter().map(|(job, grant)| {
        let owner = &work[job.work_index];
        async move {
            let context = ProviderContext {
                session: owner.status.session.clone(),
                placement: job.placement.clone(),
                intent: owner.object.intent.clone(),
            };
            let result = provider.send_part(&context, &job.source, &grant).await;
            (job, grant, result)
        }
    }))
    .buffer_unordered(MAX_PROVIDER_REQUESTS)
    .ready_chunks(MAX_PROVIDER_REQUESTS);
    futures_util::pin_mut!(results);

    let mut failure = None;
    let can_retry = retry + 1 < MAX_PART_RETRY_ROUNDS;
    while let Some(completed) = results.next().await {
        let mut receipts = Vec::with_capacity(completed.len());
        for (mut job, grant, result) in completed {
            match result {
                Ok(observed) => {
                    status::check_observed(&work[job.work_index].object, &job.placement, &observed)
                        .await?;
                    let receipt = DirectPartReceipt {
                        session: work[job.work_index].status.session.clone(),
                        placement: job.placement.clone(),
                        grant_id: grant.grant_id,
                        grant_revision: grant.grant_revision,
                        observed,
                    };
                    reports.push(report(&receipt));
                    receipts.push(receipt);
                }
                Err(ProviderError::Denied | ProviderError::Expired) if can_retry => {
                    job.refresh = true;
                    pending.push(job);
                }
                Err(ProviderError::Unavailable) if can_retry => pending.push(job),
                Err(ProviderError::Unavailable | ProviderError::Expired) => {
                    failure = Some(DirectClientError::PartUnavailable);
                }
                Err(ProviderError::Denied) => failure = Some(DirectClientError::Denied),
                Err(_) => failure = Some(DirectClientError::Invalid),
            }
        }
        // Retain positive receipts while slower peers remain in flight.
        // A crash must not discard already acknowledged provider bytes.
        store.record_receipts(&receipts).await?;
    }

    if let Some(error) = failure {
        return Err(error);
    }

    Ok(pending)
}

/// Reports a completed wave of uploaded parts to the control plane in
/// deterministic order and persists the server-acknowledged observations.
async fn report_wave_parts<C: DirectUploadControl, S: DirectCheckpointStore>(
    control: &C,
    store: &S,
    mut reports: Vec<DirectPartReport>,
) -> Result<(), DirectClientError> {
    reports.sort_by_key(|report| {
        (
            report.session.session_id.clone(),
            report.placement.placement_id.get(),
            report.observed.part.part_number,
        )
    });
    let members: Vec<&str> = reports
        .iter()
        .map(|report| report.operation_id.as_str())
        .collect();
    let response = helpers::control(
        control,
        &DirectUploadRequest::ReportPartsBatch(DirectBatch {
            operation_id: helpers::operation("report-batch", &members),
            items: reports.clone(),
        }),
    )
    .await?;
    if !response.grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }

    let observations: Vec<_> = reports
        .into_iter()
        .map(|report| DirectObservedPart {
            session: report.session,
            placement: report.placement,
            observed: report.observed,
        })
        .collect();
    store.record_server_parts(&observations).await
}

async fn collect_jobs<S: DirectCheckpointStore>(
    store: &S,
    work: &mut [Work],
    maximum_parts: usize,
) -> Result<Vec<PartJob>, DirectClientError> {
    let mut jobs = Vec::with_capacity(maximum_parts);
    let mut bulk_files = 0;
    let mut metadata_files = 0;
    for (work_index, owner) in work.iter_mut().enumerate() {
        if owner.status.state != DirectSessionState::Active
            || owner.placement_index >= owner.object.placements.len()
        {
            continue;
        }
        let small = owner
            .object
            .intent
            .part_count()
            .map_err(|_| DirectClientError::Invalid)?
            <= 1;
        if small {
            if metadata_files >= MAX_ACTIVE_METADATA_FILES {
                continue;
            }
            metadata_files += 1;
        } else {
            if bulk_files >= MAX_ACTIVE_BULK_FILES {
                continue;
            }
            bulk_files += 1;
        }
        let mut assigned = 0;
        while owner.placement_index < owner.object.placements.len()
            && assigned < MAX_PARTS_PER_FILE
            && jobs.len() < maximum_parts
        {
            let placement = owner.object.placements[owner.placement_index].clone();
            let part_count = owner
                .object
                .intent
                .part_count()
                .map_err(|_| DirectClientError::Invalid)?;
            if owner.next_part > part_count {
                owner.placement_index += 1;
                owner.next_part = 1;
                continue;
            }
            let number = owner.next_part;
            owner.next_part = owner
                .next_part
                .checked_add(1)
                .ok_or(DirectClientError::Invalid)?;
            if let Some(observed) = store
                .observed_part(&owner.status.session, &placement, number)
                .await?
            {
                status::check_observed(&owner.object, &placement, &observed).await?;
                continue;
            }
            let source = status::source_part(&owner.object, &placement, number).await?;
            let receipt = store
                .receipt(&owner.status.session, &placement, number)
                .await?;
            jobs.push(PartJob {
                work_index,
                placement,
                source,
                receipt,
                attempt: 0,
                refresh: false,
            });
            assigned += 1;
        }
        if jobs.len() == maximum_parts {
            break;
        }
    }
    Ok(jobs)
}

fn grant_request(job: &PartJob, work: &[Work]) -> DirectGrantPartRequest {
    let session = &work[job.work_index].status.session;
    DirectGrantPartRequest {
        session: session.clone(),
        placement: job.placement.clone(),
        operation_id: helpers::operation(
            "grant-part",
            &[
                &session.session_id,
                &session.logical_fingerprint,
                &job.placement.placement_id.get().to_string(),
                &job.placement.placement_fingerprint,
                &job.source.identity().part_number.to_string(),
                &job.attempt.to_string(),
            ],
        ),
        part: portable_part(&job.source),
    }
}

async fn reserve_attempts<S: DirectCheckpointStore>(
    store: &S,
    work: &[Work],
    jobs: &mut [PartJob],
    refresh_only: bool,
) -> Result<(), DirectClientError> {
    let indices: Vec<_> = jobs
        .iter()
        .enumerate()
        .filter(|(_, job)| job.receipt.is_none() && (!refresh_only || job.refresh))
        .map(|(index, _)| index)
        .collect();
    if indices.is_empty() {
        return Ok(());
    }
    let attempts: Vec<_> = indices
        .iter()
        .map(|index| {
            let job = &jobs[*index];
            DirectGrantAttempt {
                session: work[job.work_index].status.session.clone(),
                placement: job.placement.clone(),
                part_number: job.source.identity().part_number,
                refresh: job.refresh,
            }
        })
        .collect();
    let counters = store.grant_attempts(&attempts).await?;
    if counters.len() != indices.len() {
        return Err(DirectClientError::Checkpoint);
    }
    for (index, counter) in indices.into_iter().zip(counters) {
        jobs[index].attempt = counter;
        jobs[index].refresh = false;
    }
    Ok(())
}

fn validate_receipt(
    work: &Work,
    job: &PartJob,
    receipt: &DirectPartReceipt,
) -> Result<(), DirectClientError> {
    if receipt.session != work.status.session
        || receipt.placement != job.placement
        || receipt.observed.part != portable_part(&job.source)
        || !valid_direct_etag(&receipt.observed.etag)
        || !valid_direct_digest(&receipt.grant_id)
        || receipt.grant_revision.get() == 0
    {
        return Err(DirectClientError::Invalid);
    }
    Ok(())
}

fn report(receipt: &DirectPartReceipt) -> DirectPartReport {
    DirectPartReport {
        session: receipt.session.clone(),
        placement: receipt.placement.clone(),
        operation_id: helpers::operation(
            "report-part",
            &[
                &receipt.session.session_id,
                &receipt.grant_id,
                &receipt.grant_revision.get().to_string(),
                &receipt.observed.etag,
            ],
        ),
        grant_id: receipt.grant_id.clone(),
        grant_revision: receipt.grant_revision,
        observed: receipt.observed.clone(),
    }
}
