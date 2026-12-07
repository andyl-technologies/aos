//! Ordering of one inline write attempt: capacity, durable begin, dispatch.
//!
//! The foreground provider slot is owned before the pending record and marker
//! are written and stays owned through dispatch. A slot wait that expires or a
//! capacity refusal therefore never strands a durable pending write: when
//! capacity is refused, nothing has been journaled.
//!
//! ```text
//! capacity -> begin (pending record + marker) -> dispatch(slot)
//! ```

use std::future::Future;

use anyhow::Result;

/// Step of an attempt that refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The slot was not granted; nothing was journaled.
    Capacity,
    /// The durable begin failed; nothing was dispatched.
    Begin,
    /// The dispatch step failed; see its own contract for whether a request left.
    Dispatch,
}

/// A refused attempt and the step that refused it.
#[derive(Debug)]
pub(crate) struct Refused {
    /// Step that returned the error.
    pub(crate) step: Step,
    /// Original error; its text is never exposed to clients.
    pub(crate) error: anyhow::Error,
}

/// Runs `capacity`, then `begin`, then `dispatch` with the granted slot.
///
/// Futures are lazy, so `begin` performs no durable write until `capacity`
/// has produced a slot. The slot moves into `dispatch`, which owns it until
/// its provider response is handled.
///
/// # Errors
/// Returns the first refusal together with the step that produced it.
pub(crate) async fn run<S, T, C, B, D, F>(capacity: C, begin: B, dispatch: D) -> Result<T, Refused>
where
    C: Future<Output = Result<S>>,
    B: Future<Output = Result<()>>,
    D: FnOnce(S) -> F,
    F: Future<Output = Result<T>>,
{
    let refused = |step| move |error| Refused { step, error };

    let slot = capacity.await.map_err(refused(Step::Capacity))?;
    begin.await.map_err(refused(Step::Begin))?;
    dispatch(slot).await.map_err(refused(Step::Dispatch))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[tokio::test]
    async fn capacity_refusal_journals_nothing() {
        let log = RefCell::new(Vec::new());

        let result = run(
            async {
                log.borrow_mut().push("capacity");
                anyhow::bail!("pool full")
            },
            async {
                log.borrow_mut().push("begin");
                Ok::<(), anyhow::Error>(())
            },
            |(): ()| async {
                log.borrow_mut().push("dispatch");
                Ok(())
            },
        )
        .await;

        let refused = result.err().expect("capacity refusal");
        assert_eq!(refused.step, Step::Capacity);
        assert_eq!(refused.error.to_string(), "pool full");
        assert_eq!(*log.borrow(), ["capacity"]);
    }

    #[tokio::test]
    async fn begin_follows_capacity_and_dispatch_receives_the_slot() {
        let log = RefCell::new(Vec::new());

        let result = run(
            async {
                log.borrow_mut().push("capacity");
                Ok(7_u32)
            },
            async {
                log.borrow_mut().push("begin");
                Ok(())
            },
            |slot| {
                log.borrow_mut().push("dispatch");
                async move { Ok(slot) }
            },
        )
        .await;

        assert_eq!(result.ok(), Some(7));
        assert_eq!(*log.borrow(), ["capacity", "begin", "dispatch"]);
    }

    #[tokio::test]
    async fn begin_refusal_skips_dispatch() {
        let log = RefCell::new(Vec::new());

        let result = run(
            async { Ok(()) },
            async {
                log.borrow_mut().push("begin");
                anyhow::bail!("storage unavailable")
            },
            |()| async {
                log.borrow_mut().push("dispatch");
                Ok(())
            },
        )
        .await;

        assert_eq!(
            result.map_err(|refused| refused.step).err(),
            Some(Step::Begin)
        );
        assert_eq!(*log.borrow(), ["begin"]);
    }
}
