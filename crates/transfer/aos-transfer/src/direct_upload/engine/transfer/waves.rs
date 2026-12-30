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
const MAX_PARTS_PER_FILE: usize = 8;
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

struct PreparedWave {
    ready: Vec<(PartJob, DirectPartGrant)>,
    reports: Vec<DirectPartReport>,
    expired_work: std::collections::BTreeSet<usize>,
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
    let first_jobs = collect_next_wave_jobs(store, work, maximum_parts).await?;
    if first_jobs.is_empty() {
        return Ok(());
    }
    let mut current_wave = prepare_wave_grants(control, store, work, first_jobs).await?;
    mark_expired_work(work, &mut current_wave.expired_work);

    loop {
        let next_jobs = collect_next_wave_jobs(store, work, maximum_parts).await?;
        if next_jobs.is_empty() {
            let (reports, mut expired_exec) =
                execute_prepared_wave_with_retries(control, store, provider, work, current_wave)
                    .await?;
            let mut expired_report = report_wave_parts(control, store, work, reports).await?;
            expired_exec.append(&mut expired_report);
            mark_expired_work(work, &mut expired_exec);
            return Ok(());
        }

        // Overlap the next wave's grant batch with the current wave's provider
        // body uploads so control RTTs do not stall the transfer pipeline.
        // Next-wave provider uploads still wait for current-wave ReportPartsBatch.
        let (current_result, next_result) = tokio::join!(
            execute_prepared_wave_with_retries(control, store, provider, work, current_wave),
            prepare_wave_grants(control, store, work, next_jobs),
        );
        let (reports, mut expired_exec) = current_result?;
        let mut expired_report = report_wave_parts(control, store, work, reports).await?;
        let mut next_wave = next_result?;
        expired_exec.append(&mut expired_report);
        expired_exec.append(&mut next_wave.expired_work);
        mark_expired_work(work, &mut expired_exec);
        next_wave
            .ready
            .retain(|(job, _)| !work[job.work_index].expired);
        next_wave.reports.retain(|report| {
            work.iter()
                .find(|owner| owner.status.session == report.session)
                .is_none_or(|owner| !owner.expired)
        });
        current_wave = next_wave;
    }
}

fn mark_expired_work(work: &mut [Work], expired: &mut std::collections::BTreeSet<usize>) {
    for index in std::mem::take(expired) {
        if let Some(owner) = work.get_mut(index) {
            owner.expired = true;
            owner.placement_index = owner.object.placements.len();
        }
    }
}

/// Reserves durable grant attempt ordinals and fetches one wave's part grants.
async fn prepare_wave_grants<C: DirectUploadControl, S: DirectCheckpointStore>(
    control: &C,
    store: &S,
    work: &[Work],
    mut jobs: Vec<PartJob>,
) -> Result<PreparedWave, DirectClientError> {
    let mut reports = Vec::with_capacity(jobs.len());
    reserve_attempts(store, work, &mut jobs, false).await?;
    let (ready, expired_work) = fetch_and_match_grants(control, work, jobs, &mut reports).await?;
    Ok(PreparedWave {
        ready,
        reports,
        expired_work,
    })
}

/// Executes one prepared wave of part jobs with up to [`MAX_PART_RETRY_ROUNDS`]
/// bounded grant/upload rounds, returning reports for every acknowledged part.
async fn execute_prepared_wave_with_retries<
    C: DirectUploadControl,
    S: DirectCheckpointStore,
    P: DirectPartTransport,
>(
    control: &C,
    store: &S,
    provider: &P,
    work: &[Work],
    prepared: PreparedWave,
) -> Result<(Vec<DirectPartReport>, std::collections::BTreeSet<usize>), DirectClientError> {
    let PreparedWave {
        mut ready,
        mut reports,
        mut expired_work,
    } = prepared;

    for retry in 0..MAX_PART_RETRY_ROUNDS {
        let mut jobs =
            dispatch_provider_parts(store, provider, work, ready, retry, &mut reports).await?;
        reserve_attempts(store, work, &mut jobs, true).await?;
        if jobs.is_empty() {
            return Ok((reports, expired_work));
        }
        if retry + 1 >= MAX_PART_RETRY_ROUNDS {
            return Err(DirectClientError::PartUnavailable);
        }
        let (next_ready, mut next_expired) =
            fetch_and_match_grants(control, work, jobs, &mut reports).await?;
        expired_work.append(&mut next_expired);
        ready = next_ready;
    }

    Err(DirectClientError::PartUnavailable)
}

/// Validates retained part receipts, fetches grants for remaining jobs in one
/// batch, and pairs each job with its validated [`DirectPartGrant`].
async fn fetch_and_match_grants<C: DirectUploadControl>(
    control: &C,
    work: &[Work],
    jobs: Vec<PartJob>,
    reports: &mut Vec<DirectPartReport>,
) -> Result<
    (
        Vec<(PartJob, DirectPartGrant)>,
        std::collections::BTreeSet<usize>,
    ),
    DirectClientError,
> {
    let requested: Vec<(usize, DirectGrantPartRequest)> = jobs
        .iter()
        .filter(|job| job.receipt.is_none())
        .map(|job| (job.work_index, grant_request(job, work)))
        .collect();
    let expected_requests = requested.len();

    let (mut grants, expired_work) = if requested.is_empty() {
        (Vec::new(), std::collections::BTreeSet::new())
    } else {
        let members: Vec<&str> = requested
            .iter()
            .map(|(_, request)| request.operation_id.as_str())
            .collect();
        let response = helpers::control_allowing_expired(
            control,
            &DirectUploadRequest::GrantPartsBatch(DirectBatch {
                operation_id: helpers::operation("grant-batch", &members),
                items: requested
                    .iter()
                    .map(|(_, request)| request.clone())
                    .collect(),
            }),
        )
        .await?;
        if !response.sessions.is_empty() {
            return Err(DirectClientError::Invalid);
        }
        let mut expired_work = std::collections::BTreeSet::new();
        for error in &response.errors {
            let Some((work_index, _)) = requested
                .iter()
                .find(|(_, req)| req.operation_id == error.item_id)
            else {
                return Err(DirectClientError::Invalid);
            };
            expired_work.insert(*work_index);
        }
        if response.grants.len() + response.errors.len() != expected_requests {
            return Err(DirectClientError::Invalid);
        }
        (response.grants, expired_work)
    };

    let mut ready = Vec::with_capacity(jobs.len());
    for job in jobs {
        if expired_work.contains(&job.work_index) {
            // A multi-part GrantPartsBatch can return a valid grant for part N
            // alongside `Expired` for part N+1 of the same session when the
            // upload window elapses mid-batch. Validate and drain any matching
            // grant for this requested job so only genuinely unsolicited grants
            // fail the trailing `!grants.is_empty()` check.
            if job.receipt.is_none() {
                let session = &work[job.work_index].status.session;
                if let Some(index) = grants.iter().position(|grant| {
                    grant.session_id == session.session_id
                        && grant.placement == job.placement
                        && grant.part.part_number == job.source.identity().part_number
                }) {
                    let grant = grants.swap_remove(index);
                    if grant.logical_fingerprint != session.logical_fingerprint
                        || grant.part != portable_part(&job.source)
                    {
                        return Err(DirectClientError::Invalid);
                    }
                }
            }
            continue;
        }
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
    if !grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }

    Ok((ready, expired_work))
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
    work: &[Work],
    mut reports: Vec<DirectPartReport>,
) -> Result<std::collections::BTreeSet<usize>, DirectClientError> {
    if reports.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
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
    let response = helpers::control_allowing_expired(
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

    let mut expired_ops = std::collections::BTreeSet::new();
    let mut expired_work = std::collections::BTreeSet::new();
    for error in &response.errors {
        let Some(report) = reports
            .iter()
            .find(|item| item.operation_id == error.item_id)
        else {
            return Err(DirectClientError::Invalid);
        };
        let Some(work_index) = work
            .iter()
            .position(|owner| owner.status.session == report.session)
        else {
            return Err(DirectClientError::Invalid);
        };
        expired_ops.insert(error.item_id.clone());
        expired_work.insert(work_index);
    }

    let observations: Vec<_> = reports
        .into_iter()
        .filter(|report| !expired_ops.contains(&report.operation_id))
        .map(|report| DirectObservedPart {
            session: report.session,
            placement: report.placement,
            observed: report.observed,
        })
        .collect();
    if !observations.is_empty() {
        store.record_server_parts(&observations).await?;
    }
    Ok(expired_work)
}

/// Advances through already-observed parts until either one non-empty wave is
/// collected or no active work remains.
async fn collect_next_wave_jobs<S: DirectCheckpointStore>(
    store: &S,
    work: &mut [Work],
    maximum_parts: usize,
) -> Result<Vec<PartJob>, DirectClientError> {
    let wave_limit = maximum_parts.min(MAX_PROVIDER_REQUESTS);
    if wave_limit == 0 {
        return Err(DirectClientError::Invalid);
    }

    loop {
        let jobs = collect_jobs(store, work, wave_limit).await?;
        if !jobs.is_empty() {
            return Ok(jobs);
        }
        if !work.iter().any(|owner| {
            !owner.expired
                && owner.status.state == DirectSessionState::Active
                && owner.placement_index < owner.object.placements.len()
        }) {
            return Ok(Vec::new());
        }
    }
}

async fn collect_jobs<S: DirectCheckpointStore>(
    store: &S,
    work: &mut [Work],
    wave_limit: usize,
) -> Result<Vec<PartJob>, DirectClientError> {
    let mut jobs = Vec::with_capacity(wave_limit);
    let mut bulk_files = 0;
    let mut metadata_files = 0;
    let mut selected_bulk = Vec::with_capacity(MAX_ACTIVE_BULK_FILES);

    // Pass 1: fair per-file allocation across up to 8 bulk or 32 metadata files.
    for (work_index, owner) in work.iter_mut().enumerate() {
        if owner.expired
            || owner.status.state != DirectSessionState::Active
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
            selected_bulk.push(work_index);
        }

        let mut assigned = 0;
        while assigned < MAX_PARTS_PER_FILE && jobs.len() < wave_limit {
            let Some(job) = take_next_part_job(store, owner, work_index).await? else {
                break;
            };
            jobs.push(job);
            assigned += 1;
        }
        if jobs.len() == wave_limit {
            return Ok(jobs);
        }
    }

    // Pass 2: when fewer than 8 bulk files are active (for example a single
    // large OCI layer), fill remaining concurrent provider slots round-robin
    // instead of leaving slots idle behind MAX_PARTS_PER_FILE.
    let mut active_bulk = selected_bulk;
    while jobs.len() < wave_limit && !active_bulk.is_empty() {
        let mut next_round = Vec::with_capacity(active_bulk.len());
        for work_index in active_bulk {
            if jobs.len() == wave_limit {
                break;
            }
            if let Some(job) = take_next_part_job(store, &mut work[work_index], work_index).await? {
                jobs.push(job);
                if work[work_index].placement_index < work[work_index].object.placements.len() {
                    next_round.push(work_index);
                }
            }
        }
        active_bulk = next_round;
    }

    Ok(jobs)
}

async fn take_next_part_job<S: DirectCheckpointStore>(
    store: &S,
    owner: &mut Work,
    work_index: usize,
) -> Result<Option<PartJob>, DirectClientError> {
    let part_count = owner
        .object
        .intent
        .part_count()
        .map_err(|_| DirectClientError::Invalid)?;

    while owner.placement_index < owner.object.placements.len() {
        let placement = owner.object.placements[owner.placement_index].clone();
        if owner.next_part > part_count {
            owner.placement_index += 1;
            owner.next_part = 1;
            continue;
        }
        let number = owner.next_part;
        if number == part_count {
            owner.placement_index += 1;
            owner.next_part = 1;
        } else {
            owner.next_part = number.checked_add(1).ok_or(DirectClientError::Invalid)?;
        }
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
        return Ok(Some(PartJob {
            work_index,
            placement,
            source,
            receipt,
            attempt: 0,
            refresh: false,
        }));
    }

    Ok(None)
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
