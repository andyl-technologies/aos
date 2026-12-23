//! What a transfer reports while it runs.

use std::rc::Rc;

/// The step a transfer is in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    /// The browser reads the file and computes its checksums.
    Checking,
    /// The Hub decides whether and where the file may go.
    Admitting,
    /// Bytes are on their way.
    Sending,
    /// The Hub confirms which parts arrived.
    Confirming,
    /// The Hub assembles and verifies the stored file.
    Finishing,
}

impl Phase {
    /// Returns the stable name the page's script translates into words.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Checking => "checking",
            Self::Admitting => "admitting",
            Self::Sending => "sending",
            Self::Confirming => "confirming",
            Self::Finishing => "finishing",
        }
    }
}

/// One progress observation.
///
/// Totals cover every storage location the file goes to, so they can exceed
/// the file's own size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Observation {
    /// Current step.
    pub phase: Phase,
    /// Parts confirmed by storage.
    pub parts_done: u32,
    /// Parts needed in total.
    pub parts_total: u32,
    /// Bytes read while checking, or sent afterwards.
    pub bytes_done: u64,
    /// Bytes needed in total.
    pub bytes_total: u64,
}

/// Receives the progress of one transfer.
#[derive(Clone)]
pub(crate) struct Progress(Rc<dyn Fn(Observation)>);

impl Progress {
    /// Forwards every observation to `receive`.
    pub(crate) fn new(receive: impl Fn(Observation) + 'static) -> Self {
        Self(Rc::new(receive))
    }

    /// Reports one observation.
    pub(crate) fn report(
        &self,
        phase: Phase,
        parts_done: u32,
        parts_total: u32,
        bytes_done: u64,
        bytes_total: u64,
    ) {
        (self.0)(Observation {
            phase,
            parts_done,
            parts_total,
            bytes_done,
            bytes_total,
        });
    }

    /// Counts the bytes of one request on top of `before`.
    ///
    /// Request bodies include no framing, but a retried request starts over,
    /// so the count never exceeds `bytes_total`.
    pub(crate) fn sending(
        &self,
        parts_done: u32,
        parts_total: u32,
        before: u64,
        bytes_total: u64,
    ) -> Rc<dyn Fn(u64)> {
        let progress = self.clone();
        Rc::new(move |sent| {
            progress.report(
                Phase::Sending,
                parts_done,
                parts_total,
                before.saturating_add(sent).min(bytes_total),
                bytes_total,
            );
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn request_bytes_add_to_earlier_parts_and_never_pass_the_total() {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&seen);
        let progress = Progress::new(move |observation| sink.borrow_mut().push(observation));

        let sent = progress.sending(1, 3, 100, 250);
        sent(40);
        sent(900);

        let bytes: Vec<_> = seen.borrow().iter().map(|item| item.bytes_done).collect();
        assert_eq!(bytes, [140, 250]);
        assert!(
            seen.borrow()
                .iter()
                .all(|item| item.phase == Phase::Sending)
        );
    }
}
