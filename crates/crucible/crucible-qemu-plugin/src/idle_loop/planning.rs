//! Deterministic idle-wake planning and deadline conversion.

use super::*;

/// Computes the idle wake target from virtual timers, inbound delivery, the
/// host-published device-I/O completion deadline, and the scheduler ceiling.
///
/// The timer deadline lives in QEMU's virtual-clock domain. The device
/// completion and inbound deadlines already use aggregate icount units. While
/// device I/O holds without a completion deadline, timers and inbound network
/// deliveries are suppressed so the node freezes at the scheduler ceiling until
/// the host publishes a completion deadline or releases the hold. Otherwise the
/// earliest deadline wins, with ties resolved in device, timer, inbound order.
///
/// # Errors
///
/// Returns [`IdleHotLoopError`] when the timer deadline cannot be converted to
/// aggregate icount or the observed ceiling is behind the current icount.
// crucible-lint: allow rust-allow -- the idle wake merge takes independent protocol inputs whose names are clearer than a one-use parameter bundle.
#[allow(clippy::too_many_arguments)]
pub fn compute_idle_wake_plan(
    current_icount: u64,
    exact_deadline: ExactDeadlineReport,
    next_inbound_delivery_icount: Option<u64>,
    ceiling: SchedulerCeiling,
    device_io_holding_ticks: bool,
    device_completion_deadline_tick: Option<u64>,
) -> Result<IdleWakePlan, IdleHotLoopError> {
    if ceiling.icount() < current_icount {
        return Err(IdleHotLoopError::CeilingBehindCurrent {
            current_icount,
            ceiling_icount: ceiling.icount(),
        });
    }

    let timer_deadline_icount =
        timer_deadline_icount(exact_deadline)?.map(|deadline| deadline.max(current_icount));
    let inbound_delivery_icount = next_inbound_delivery_icount;
    let device_completion_deadline_tick = if device_io_holding_ticks {
        device_completion_deadline_tick
            .filter(|&deadline| deadline != 0)
            .map(|deadline| deadline.max(current_icount))
    } else {
        None
    };
    let device_io_frozen = device_io_holding_ticks && device_completion_deadline_tick.is_none();
    let effective_timer_deadline_icount = if device_io_frozen {
        None
    } else {
        timer_deadline_icount
    };
    let effective_inbound_delivery_icount = if device_io_frozen {
        None
    } else {
        inbound_delivery_icount
    };

    let mut earliest: Option<(u64, IdleWakeCause)> = None;
    merge_earlier_wake(
        &mut earliest,
        device_completion_deadline_tick,
        IdleWakeCause::DeviceIoCompletion,
    );
    merge_earlier_wake(
        &mut earliest,
        effective_timer_deadline_icount,
        IdleWakeCause::TimerDeadline,
    );
    merge_earlier_wake(
        &mut earliest,
        effective_inbound_delivery_icount,
        IdleWakeCause::InboundFrame,
    );

    // The scheduler ceiling is an upper bound, never a wake target: a halted
    // node with no timer, inbound frame, or device completion parks at its
    // current icount so the host settles it through each ceiling without
    // moving the guest clock.
    let parked_cause = if device_io_holding_ticks {
        IdleWakeCause::DeviceIoFreeze
    } else {
        IdleWakeCause::SchedulerCeiling
    };
    let (desired_wake_icount, cause) = earliest.unwrap_or((IDLE_WAKE_NONE, parked_cause));

    Ok(IdleWakePlan {
        current_icount,
        desired_wake_icount,
        ceiling_icount: ceiling.icount(),
        timer_deadline_icount,
        inbound_delivery_icount,
        device_completion_deadline_tick,
        device_io_holding_ticks,
        cause,
    })
}

fn merge_earlier_wake(
    earliest: &mut Option<(u64, IdleWakeCause)>,
    candidate: Option<u64>,
    cause: IdleWakeCause,
) {
    if let Some(icount) = candidate
        && earliest.is_none_or(|(current, _)| icount < current)
    {
        *earliest = Some((icount, cause));
    }
}

pub(super) fn reject_passed_materialized_frames(
    frames: &[FrameEntry],
    consumer_current_icount: u64,
) -> Result<(), IdleHotLoopError> {
    for frame in frames {
        if frame.delivery_icount < consumer_current_icount {
            return Err(IdleHotLoopError::InboundFrames {
                source: InboundFrameError::DeliveryAlreadyPassed {
                    ring_index: None,
                    consumer_current_icount,
                    frame: frame.delivery_key(),
                },
            });
        }
    }
    Ok(())
}

pub(super) fn reject_passed_inbound_delivery(
    consumer_current_icount: u64,
    next_inbound_delivery_icount: Option<u64>,
) -> Result<(), IdleHotLoopError> {
    let Some(delivery_icount) = next_inbound_delivery_icount else {
        return Ok(());
    };
    if delivery_icount < consumer_current_icount {
        return Err(IdleHotLoopError::InboundFrames {
            source: InboundFrameError::DeliveryAlreadyPassed {
                ring_index: None,
                consumer_current_icount,
                frame: FrameDeliveryKey {
                    delivery_icount,
                    src_node: 0,
                    seq: 0,
                },
            },
        });
    }
    Ok(())
}

/// Converts an exact virtual-clock timer report into aggregate icount units.
///
/// # Errors
///
/// Returns [`IdleHotLoopError::TimerDeadlineOverflow`] when conversion would
/// exceed the signed tick range accepted by QEMU.
pub fn timer_deadline_icount(report: ExactDeadlineReport) -> Result<Option<u64>, IdleHotLoopError> {
    let ExactDeadlineReport::Armed { deadline_ps } = report else {
        return Ok(None);
    };
    if deadline_ps > i64::MAX as u64 {
        return Err(IdleHotLoopError::TimerDeadlineOverflow { deadline_ps });
    }
    Ok(Some(deadline_ps))
}
