//! Asynchronous FIFO permit gate for bounded concurrent Worker uploads.
//!
//! Replaces round-robin polling mutexes so any freed slot wakes the next queued
//! request immediately without head-of-line blocking or 50ms timer loops.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

struct Waiter {
    granted: bool,
    cancelled: bool,
    waker: Option<Waker>,
}

struct GateState {
    available: usize,
    waiters: VecDeque<Rc<RefCell<Waiter>>>,
}

/// Single-threaded async semaphore with FIFO wakeup and cancellation safety.
#[derive(Clone)]
pub(crate) struct UploadGate {
    state: Rc<RefCell<GateState>>,
}

/// Guard holding one active upload slot; dropping it wakes the next waiter.
pub(crate) struct UploadPermit {
    state: Rc<RefCell<GateState>>,
}

/// Future resolving to an [`UploadPermit`] when a slot becomes available.
pub(crate) struct AcquireUploadPermit {
    state: Rc<RefCell<GateState>>,
    waiter: Option<Rc<RefCell<Waiter>>>,
    acquired: bool,
}

impl UploadGate {
    /// Creates a gate admitting at most `capacity` simultaneous upload bodies.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Rc::new(RefCell::new(GateState {
                available: capacity.max(1),
                waiters: VecDeque::new(),
            })),
        }
    }

    /// Acquires one permit immediately if free, or enqueues this caller in FIFO
    /// order until an active [`UploadPermit`] is dropped.
    pub(crate) fn acquire(&self) -> AcquireUploadPermit {
        let mut state = self.state.borrow_mut();
        if state.available > 0 && state.waiters.is_empty() {
            state.available -= 1;
            return AcquireUploadPermit {
                state: Rc::clone(&self.state),
                waiter: None,
                acquired: false,
            };
        }

        let waiter = Rc::new(RefCell::new(Waiter {
            granted: false,
            cancelled: false,
            waker: None,
        }));
        state.waiters.push_back(Rc::clone(&waiter));
        AcquireUploadPermit {
            state: Rc::clone(&self.state),
            waiter: Some(waiter),
            acquired: false,
        }
    }
}

impl Future for AcquireUploadPermit {
    type Output = UploadPermit;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(waiter) = &self.waiter else {
            self.acquired = true;
            return Poll::Ready(UploadPermit {
                state: Rc::clone(&self.state),
            });
        };

        let mut entry = waiter.borrow_mut();
        if entry.granted {
            drop(entry);
            self.acquired = true;
            return Poll::Ready(UploadPermit {
                state: Rc::clone(&self.state),
            });
        }
        entry.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for AcquireUploadPermit {
    fn drop(&mut self) {
        if self.acquired {
            return;
        }
        let Some(waiter) = self.waiter.take() else {
            // Permit was eagerly claimed in `acquire()` before first poll.
            release_slot(&self.state);
            return;
        };
        let was_granted = {
            let mut entry = waiter.borrow_mut();
            entry.waker = None;
            if entry.granted {
                true
            } else {
                entry.cancelled = true;
                false
            }
        };
        if was_granted {
            release_slot(&self.state);
        }
    }
}

impl Drop for UploadPermit {
    fn drop(&mut self) {
        release_slot(&self.state);
    }
}

fn release_slot(state: &Rc<RefCell<GateState>>) {
    let waker = {
        let mut inner = state.borrow_mut();
        let mut next_waker = None;
        while let Some(waiter) = inner.waiters.pop_front() {
            let mut entry = waiter.borrow_mut();
            if entry.cancelled {
                continue;
            }
            entry.granted = true;
            next_waker = entry.waker.take();
            return_waker(&mut next_waker);
            drop(entry);
            drop(inner);
            if let Some(waker) = next_waker {
                waker.wake();
            }
            return;
        }
        inner.available = inner.available.saturating_add(1);
        next_waker
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn return_waker(_: &mut Option<Waker>) {}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::UploadGate;

    #[tokio::test]
    async fn fifo_wakeup_and_cancelled_waiter_do_not_leak_permits() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let gate = UploadGate::new(2);
                let order = Rc::new(RefCell::new(Vec::new()));

                let p1 = gate.acquire().await;
                let p2 = gate.acquire().await;

                // Third waiter gets cancelled before acquiring; fourth must wake immediately.
                let cancelled_future = gate.acquire();
                drop(cancelled_future);

                let (t4_acquired_tx, t4_acquired_rx) = tokio::sync::oneshot::channel();
                let (t4_release_tx, t4_release_rx) = tokio::sync::oneshot::channel();
                let g4 = gate.clone();
                let o4 = Rc::clone(&order);
                let t4 = tokio::task::spawn_local(async move {
                    let _permit = g4.acquire().await;
                    o4.borrow_mut().push(4);
                    let _ = t4_acquired_tx.send(());
                    let _ = t4_release_rx.await;
                });

                let g5 = gate.clone();
                let o5 = Rc::clone(&order);
                let t5 = tokio::task::spawn_local(async move {
                    let _permit = g5.acquire().await;
                    o5.borrow_mut().push(5);
                });

                // Let tasks enqueue on the gate.
                tokio::task::yield_now().await;
                assert!(order.borrow().is_empty());

                // Dropping p1 wakes only t4 in FIFO order while t5 remains queued.
                drop(p1);
                t4_acquired_rx.await.unwrap();
                tokio::task::yield_now().await;
                assert_eq!(*order.borrow(), vec![4]);

                // Dropping p2 wakes t5 even while t4 still holds its permit.
                drop(p2);
                t5.await.unwrap();
                assert_eq!(*order.borrow(), vec![4, 5]);

                let _ = t4_release_tx.send(());
                t4.await.unwrap();

                // Both slots must be free again (no permit leaked by the cancelled waiter).
                let _a = gate.acquire().await;
                let _b = gate.acquire().await;
            })
            .await;
    }
}
