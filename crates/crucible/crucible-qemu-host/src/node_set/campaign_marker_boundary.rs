//! Validates campaign marker evidence against one physical VMStop boundary.
//!
//! The white-box callback reports a pre-instruction scheduler-visible logical
//! picosecond coordinate (`pre_raw * SIM_TICKS_PER_INSTRUCTION +
//! logical_offset_picoseconds`). A valid parked marker must convert cleanly
//! back to its pre-instruction raw count and uniquely match the independently
//! published post-instruction raw count and calibrated logical tick.

use crucible_engine::{BackendError, Icount, NodeId, ObservableEvent, ObservableEventPayload};

use super::{QemuCampaignMarkerBoundaryDiagnostic, QemuParkedCampaignMarker};
use crate::QemuLogicalTimeCalibration;

const CAMPAIGN_BOUNDARY_MARKERS: [&str; 2] = ["fault.transport.ready", "fault.followup.ready"];

/// Matches a unique campaign marker to the calibrated physical VMStop.
///
/// # Errors
///
/// Rejects overflow, invalid time calibration, duplicate markers, or a marker
/// whose post-instruction raw count and logical tick do not prove the stop.
pub(crate) fn campaign_marker_parked_at(
    node: &NodeId,
    physical_icount: Icount,
    calibration: QemuLogicalTimeCalibration,
    events: &[ObservableEvent],
) -> Result<Option<QemuParkedCampaignMarker>, BackendError> {
    let mut matched = None;
    for event in events {
        let ObservableEventPayload::GuestMarker {
            retired_icount,
            node: marker_node,
            marker,
        } = event.payload()
        else {
            continue;
        };
        if marker_node != node || !CAMPAIGN_BOUNDARY_MARKERS.contains(&marker.name.as_str()) {
            continue;
        }
        // The trap reports its instruction's pre-retirement scheduler-visible
        // logical picoseconds. Convert it back to the pre-instruction raw count
        // using the stop calibration, then compare against the independently
        // published post-instruction raw count and logical tick.
        let logical_offset_picoseconds = calibration
            .offset()
            .map_err(|source| BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` campaign marker `{}` has invalid logical-time calibration: {source}",
                    node.name, marker.name,
                ),
            })?;
        let raw_picoseconds = retired_icount
            .retired
            .checked_sub(logical_offset_picoseconds)
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` campaign marker `{}` at logical tick {} precedes logical offset {}",
                    node.name, marker.name, retired_icount.retired, logical_offset_picoseconds,
                ),
            })?;
        if raw_picoseconds % crucible_engine::SIM_TICKS_PER_INSTRUCTION != 0 {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` campaign marker `{}` at logical tick {} is not aligned to {} picoseconds above offset {}",
                    node.name,
                    marker.name,
                    retired_icount.retired,
                    crucible_engine::SIM_TICKS_PER_INSTRUCTION,
                    logical_offset_picoseconds,
                ),
            });
        }
        let pre_raw = raw_picoseconds / crucible_engine::SIM_TICKS_PER_INSTRUCTION;
        let post_raw = pre_raw
            .checked_add(1)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU node `{}` marker retired count overflowed", node.name),
            })?;
        let observed_tick = post_raw
            .checked_mul(crucible_engine::SIM_TICKS_PER_INSTRUCTION)
            .and_then(|raw_picoseconds| raw_picoseconds.checked_add(logical_offset_picoseconds))
            .ok_or_else(|| BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` campaign marker `{}` logical coordinate overflowed",
                    node.name, marker.name,
                ),
            })?;
        let diagnostic = QemuCampaignMarkerBoundaryDiagnostic {
            node: node.clone(),
            marker: marker.name.clone(),
            pre_raw,
            post_raw,
            observed_tick,
            logical_offset_picoseconds,
            marker_event_raw: pre_raw,
            physical_stop_raw: calibration.raw_icount,
            physical_stop_tick: physical_icount.retired,
        };
        if !diagnostic.proves_exact_stop() || matched.is_some() {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` campaign marker `{}` at {} does not uniquely prove physical stop {}; {diagnostic}",
                    node.name, marker.name, retired_icount.retired, physical_icount.retired,
                ),
            });
        }
        matched = Some(QemuParkedCampaignMarker {
            marker: marker.name.clone(),
            marker_icount: *retired_icount,
            physical_raw_icount: Icount {
                retired: calibration.raw_icount,
            },
            physical_icount,
        });
    }
    Ok(matched)
}
