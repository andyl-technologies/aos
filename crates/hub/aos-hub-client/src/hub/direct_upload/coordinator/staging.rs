//! Drains bounded independent, already packed staging batches.
//!
//! Small server reply limits can require several control batches within one
//! admitted descriptor wave. Each batch's Begin, Grant, Report and Complete
//! chain is a series of control round trips, so independent batches overlap to
//! keep the provider pool busy. Batches run in one of two lanes:
//!
//! - [`Lane::Parallel`] batches hold only single-part objects, of any
//!   dependency phase. Up to the caller's bound run at once.
//! - [`Lane::Serial`] batches contain a multipart object. At most one runs at a
//!   time, alongside parallel batches, so the engine's per-batch bulk-file and
//!   part limits stay the effective bulk limits for the whole wave.
//!
//! Every batch shares the coordinator's provider request and byte pools, so
//! overlap never raises the number of concurrent provider streams.

use std::collections::VecDeque;
use std::future::Future;

use aos_transfer::direct_upload::DirectClientError;
use futures_util::{StreamExt as _, stream::FuturesUnordered};

/// Maximum staging batches one admitted descriptor wave keeps in flight.
///
/// This bounds single-part Content and metadata batches alike. A wave holds
/// at most [`SourceWaveBudget::MAX_FILES`] descriptors, so with the usual
/// eight-item server batches every batch of a full wave can be in flight.
/// Server-side dependency checks, not client scheduling, order phases.
///
/// [`SourceWaveBudget::MAX_FILES`]: aos_transfer::direct_upload::SourceWaveBudget::MAX_FILES
pub(super) const MAX_PARALLEL_BATCHES: usize = 8;

/// Maximum single-part batches in flight when a wave carries Content.
///
/// Overlapping up to eight single-part Content batches hides per-batch
/// Begin/Grant/Report/Complete control round-trip latency while sharing the
/// coordinator's bounded provider pool; multipart objects stay in the serial
/// lane and metadata keeps [`MAX_PARALLEL_BATCHES`].
pub(super) const MAX_PARALLEL_CONTENT_BATCHES: usize = 8;

/// Scheduling class of one packed staging batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lane {
    /// Only single-part objects; overlaps with every other batch.
    Parallel,
    /// Contains a multipart object; at most one such batch is in flight.
    Serial,
}

/// Finishes every dispatched neighbor before reporting a failed batch.
///
/// # Errors
/// Refuses an invalid concurrency bound or returns the earliest input error
/// after every dispatched neighbor drains. Observing an error stops admission.
#[cfg(test)]
pub(super) async fn run<T, F, Fut>(
    batches: Vec<T>,
    maximum: usize,
    dispatch: F,
) -> Result<(), DirectClientError>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<(), DirectClientError>>,
{
    let batches = batches
        .into_iter()
        .map(|batch| (Lane::Parallel, batch))
        .collect();
    run_lanes(batches, maximum, dispatch).await
}

/// Runs batches with at most `maximum` in flight and one serial batch at a time.
///
/// Admission keeps input order within each lane. A queued serial batch starts
/// as soon as no other serial batch is in flight and a position is free, so a
/// long multipart batch never holds back later single-part batches.
///
/// # Errors
/// Refuses an invalid concurrency bound or returns the earliest input error
/// after every dispatched neighbor drains. Observing an error stops admission;
/// undispatched batches remain untouched for exact retry.
pub(super) async fn run_lanes<T, F, Fut, E>(
    batches: Vec<(Lane, T)>,
    maximum: usize,
    mut dispatch: F,
) -> Result<(), E>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<(), E>>,
    E: From<DirectClientError>,
{
    run_lanes_admitted(
        batches,
        maximum,
        |_| std::future::ready(Ok(())),
        |batch, ()| dispatch(batch),
    )
    .await
}

/// Runs batches like [`run_lanes`], awaiting an admission permit before each
/// batch is dispatched.
///
/// While waiting for `admit` (for example, uncommitted-window backpressure),
/// already-dispatched batches keep draining via `tokio::select!`. If any
/// dispatched batch fails while the next batch is waiting for admission, the
/// waiting admission is dropped immediately without dispatching that batch, and
/// every remaining dispatched neighbor drains cleanly before returning the
/// earliest error.
///
/// # Errors
/// Refuses an invalid concurrency bound or returns the earliest admission or
/// dispatch error after every dispatched neighbor drains.
pub(super) async fn run_lanes_admitted<T, P, A, AdmitFut, F, Fut, E>(
    batches: Vec<(Lane, T)>,
    maximum: usize,
    mut admit: A,
    mut dispatch: F,
) -> Result<(), E>
where
    A: FnMut(&T) -> AdmitFut,
    AdmitFut: Future<Output = Result<P, E>>,
    F: FnMut(T, P) -> Fut,
    Fut: Future<Output = Result<(), E>>,
    E: From<DirectClientError>,
{
    if !(1..=MAX_PARALLEL_BATCHES).contains(&maximum) {
        return Err(DirectClientError::Invalid.into());
    }

    let mut parallel = VecDeque::new();
    let mut serial = VecDeque::new();
    for (index, (lane, batch)) in batches.into_iter().enumerate() {
        match lane {
            Lane::Parallel => parallel.push_back((index, batch)),
            Lane::Serial => serial.push_back((index, batch)),
        }
    }

    let mut active = FuturesUnordered::new();
    let mut serial_active = false;
    let mut failure: Option<(usize, E)> = None;
    loop {
        // Fill every free position. Prefer a waiting serial batch so the
        // single bulk lane starts as early as the bounds allow.
        while failure.is_none() && active.len() < maximum {
            let next = if serial_active {
                parallel.pop_front().map(|batch| (Lane::Parallel, batch))
            } else if let Some(batch) = serial.pop_front() {
                Some((Lane::Serial, batch))
            } else {
                parallel.pop_front().map(|batch| (Lane::Parallel, batch))
            };
            let Some((lane, (index, batch))) = next else {
                break;
            };

            let admission = admit(&batch);
            tokio::pin!(admission);
            let permit = loop {
                tokio::select! {
                    biased;
                    Some((done_index, done_lane, result)) = active.next(), if !active.is_empty() => {
                        if done_lane == Lane::Serial {
                            serial_active = false;
                        }
                        record_failure(&mut failure, done_index, result);
                        if failure.is_some() {
                            break None;
                        }
                    }
                    result = &mut admission => {
                        match result {
                            Ok(permit) => break Some(permit),
                            Err(error) => {
                                record_failure(&mut failure, index, Err(error));
                                break None;
                            }
                        }
                    }
                }
            };
            let Some(permit) = permit else {
                break;
            };

            serial_active |= lane == Lane::Serial;
            active.push(indexed(index, lane, dispatch(batch, permit)));
        }

        let Some((index, lane, result)) = active.next().await else {
            break;
        };
        if lane == Lane::Serial {
            serial_active = false;
        }

        // A completed batch frees one position without waiting for slower
        // neighbors. After a refusal, drain every dispatched effect before
        // returning; undispatched batches remain untouched for exact retry.
        record_failure(&mut failure, index, result);
    }

    match failure {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}

fn record_failure<E>(failure: &mut Option<(usize, E)>, index: usize, result: Result<(), E>) {
    if let Err(error) = result
        && failure
            .as_ref()
            .is_none_or(|(earliest, _)| index < *earliest)
    {
        *failure = Some((index, error));
    }
}

async fn indexed<Fut>(index: usize, lane: Lane, future: Fut) -> (usize, Lane, Fut::Output)
where
    Fut: Future,
{
    (index, lane, future.await)
}

#[cfg(test)]
mod tests;
