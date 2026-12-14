//! Bounded job-completion registry and RAII submission tracking for a pinned
//! systemd manager incarnation.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::oneshot;

use crate::error::{Error, Result};

use super::JobResult;

pub(super) const PINNED_COMPLETION_LIMIT: usize = 1_024;

#[derive(Default)]
pub(super) struct PinnedJobRegistry {
    /// Awaiters grouped by job path. systemd may merge concurrent requests and
    /// return the same path to each caller, so one completion wakes the group.
    pub(super) waiters: BTreeMap<String, BTreeMap<u64, oneshot::Sender<JobResult>>>,
    /// Results that raced ahead of one or more outstanding method replies.
    pub(super) completed: BTreeMap<String, JobResult>,
    /// Calls whose method reply has not exposed the job path yet.
    pub(super) active_submissions: usize,
    /// Total lifecycle calls holding one bounded registry reservation.
    pub(super) pending_calls: usize,
    pub(super) next_waiter_id: u64,
    pub(super) closed: bool,
    /// Set when unrelated signals exhaust the bounded early-completion map.
    pub(super) overflowed: bool,
}

pub(super) struct PinnedSubmission {
    jobs: Arc<Mutex<PinnedJobRegistry>>,
    before_reply: bool,
    waiter: Option<(String, u64)>,
    pending: bool,
}

pub(super) enum PinnedRegistration {
    Completed(JobResult),
    Pending(oneshot::Receiver<JobResult>),
}

impl PinnedSubmission {
    pub(super) fn begin(jobs: &Arc<Mutex<PinnedJobRegistry>>) -> Result<Self> {
        let mut registry = lock_pinned_registry(jobs);
        if registry.overflowed {
            return Err(Error::JobCompletionOverflow);
        }
        if registry.closed {
            return Err(Error::JobSenderDropped("manager signal stream".to_string()));
        }
        if registry.pending_calls >= PINNED_COMPLETION_LIMIT {
            return Err(Error::JobCompletionOverflow);
        }
        registry.pending_calls += 1;
        registry.active_submissions += 1;

        Ok(Self {
            jobs: Arc::clone(jobs),
            before_reply: true,
            waiter: None,
            pending: true,
        })
    }

    pub(super) fn register(&mut self, path_key: &str) -> Result<PinnedRegistration> {
        let mut registry = lock_pinned_registry(&self.jobs);
        registry.active_submissions = registry.active_submissions.saturating_sub(1);
        self.before_reply = false;

        if registry.overflowed {
            return Err(Error::JobCompletionOverflow);
        }
        if let Some(result) = registry.completed.get(path_key).cloned() {
            if registry.active_submissions == 0 {
                registry.completed.clear();
            }
            registry.pending_calls = registry.pending_calls.saturating_sub(1);
            self.pending = false;
            return Ok(PinnedRegistration::Completed(result));
        }
        if registry.closed {
            return Err(Error::JobSenderDropped(path_key.to_string()));
        }
        if registry.active_submissions == 0 {
            registry.completed.clear();
        }

        let waiter_id = registry.next_waiter_id;
        registry.next_waiter_id = registry
            .next_waiter_id
            .checked_add(1)
            .ok_or(Error::JobCompletionOverflow)?;
        let (sender, receiver) = oneshot::channel();
        registry
            .waiters
            .entry(path_key.to_string())
            .or_default()
            .insert(waiter_id, sender);
        self.waiter = Some((path_key.to_string(), waiter_id));

        Ok(PinnedRegistration::Pending(receiver))
    }

    pub(super) fn finish(&mut self) {
        let mut registry = lock_pinned_registry(&self.jobs);
        registry.pending_calls = registry.pending_calls.saturating_sub(1);
        self.waiter = None;
        self.pending = false;
    }
}

impl Drop for PinnedSubmission {
    fn drop(&mut self) {
        if self.pending {
            let mut registry = lock_pinned_registry(&self.jobs);
            if self.before_reply {
                registry.active_submissions = registry.active_submissions.saturating_sub(1);
            }
            if let Some((path, waiter_id)) = self.waiter.take()
                && let Some(waiters) = registry.waiters.get_mut(&path)
            {
                waiters.remove(&waiter_id);
                if waiters.is_empty() {
                    registry.waiters.remove(&path);
                }
            }
            registry.pending_calls = registry.pending_calls.saturating_sub(1);
            if registry.active_submissions == 0 {
                registry.completed.clear();
            }
        }
    }
}

pub(super) fn lock_pinned_registry(
    registry: &Mutex<PinnedJobRegistry>,
) -> MutexGuard<'_, PinnedJobRegistry> {
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn route_pinned_completion(
    jobs: &Mutex<PinnedJobRegistry>,
    path_key: String,
    result: JobResult,
) {
    let mut registry = lock_pinned_registry(jobs);
    let waiters = registry.waiters.remove(&path_key).unwrap_or_default();
    for sender in waiters.into_values() {
        let _ = sender.send(result.clone());
    }

    if registry.active_submissions == 0 {
        return;
    }
    if registry.completed.contains_key(&path_key)
        || registry.completed.len() < PINNED_COMPLETION_LIMIT
    {
        registry.completed.insert(path_key, result);
        return;
    }

    registry.overflowed = true;
    registry.completed.clear();
    registry.waiters.clear();
}
