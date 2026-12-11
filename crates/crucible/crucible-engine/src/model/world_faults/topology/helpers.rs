//! World fault topology error types, canonicalization, and validation helpers.

use super::*;

/// Failure to admit or encode a world fault registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorldFaultTopologyError {
    /// A bounded collection exceeds its compiled ceiling.
    CollectionLimit {
        /// Collection name.
        field: &'static str,
        /// Authored element count.
        actual: usize,
        /// Compiled ceiling.
        hard: usize,
    },
    /// Two declarations share one ID in a registry table.
    DuplicateId(SignalId),
    /// A field is invalid or references an absent declaration.
    Invalid(&'static str),
    /// Canonical registry encoding failed.
    Codec(String),
}

impl fmt::Display for WorldFaultTopologyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CollectionLimit {
                field,
                actual,
                hard,
            } => write!(
                formatter,
                "{field} contains {actual} entries; hard limit is {hard}"
            ),
            Self::DuplicateId(id) => {
                write!(formatter, "duplicate world fault declaration ID `{id}`")
            }
            Self::Invalid(field) => write!(formatter, "invalid or dangling {field}"),
            Self::Codec(reason) => write!(formatter, "world fault registry codec failed: {reason}"),
        }
    }
}
impl Error for WorldFaultTopologyError {}

pub(super) fn canonicalize_by_id<T>(
    values: &mut [T],
    id: impl Fn(&T) -> &SignalId,
) -> Result<(), WorldFaultTopologyError> {
    if values.len() > HARD_WORLD_FAULT_DECLARATIONS_PER_KIND {
        return Err(WorldFaultTopologyError::CollectionLimit {
            field: "world fault declarations",
            actual: values.len(),
            hard: HARD_WORLD_FAULT_DECLARATIONS_PER_KIND,
        });
    }
    values.sort_by(|left, right| id(left).cmp(id(right)));
    if let Some(pair) = values.windows(2).find(|pair| id(&pair[0]) == id(&pair[1])) {
        return Err(WorldFaultTopologyError::DuplicateId(id(&pair[0]).clone()));
    }
    Ok(())
}
pub(super) fn canonicalize_set<T: Ord>(
    values: &mut [T],
    field: &'static str,
) -> Result<(), WorldFaultTopologyError> {
    bounded(values, field)?;
    values.sort();
    require(values.windows(2).all(|pair| pair[0] != pair[1]), field)
}
pub(super) fn ids<T>(values: &[T]) -> BTreeSet<SignalId>
where
    T: HasWorldFaultId,
{
    values
        .iter()
        .map(|value| value.world_fault_id().clone())
        .collect()
}
pub(super) trait HasWorldFaultId {
    fn world_fault_id(&self) -> &SignalId;
}
macro_rules! impl_id { ($($ty:ty),+ $(,)?) => { $(impl HasWorldFaultId for $ty { fn world_fault_id(&self) -> &SignalId { &self.id } })+ }; }
impl_id!(
    WorldFaultDomain,
    WorldNetworkInterface,
    WorldNetworkSegment,
    WorldNetworkMedium,
    WorldNetworkForwarder,
    WorldNetworkQueue,
    WorldNetworkPath,
    WorldStorageController,
    WorldStorageArray
);
pub(in crate::model) fn require(
    condition: bool,
    field: &'static str,
) -> Result<(), WorldFaultTopologyError> {
    if condition {
        Ok(())
    } else {
        Err(invalid(field))
    }
}

pub(in crate::model) fn invalid(field: &'static str) -> WorldFaultTopologyError {
    WorldFaultTopologyError::Invalid(field)
}
pub(super) fn fault_object_id_from_signal(
    id: &SignalId,
) -> Result<FaultObjectId, WorldFaultTopologyError> {
    FaultObjectId::parse(id.as_str()).map_err(|_| invalid("world fault object ID"))
}
pub(super) fn bounded<T>(values: &[T], field: &'static str) -> Result<(), WorldFaultTopologyError> {
    if values.len() <= HARD_WORLD_FAULT_REFERENCES_PER_DECLARATION {
        Ok(())
    } else {
        Err(WorldFaultTopologyError::CollectionLimit {
            field,
            actual: values.len(),
            hard: HARD_WORLD_FAULT_REFERENCES_PER_DECLARATION,
        })
    }
}
pub(in crate::model::world_faults) fn hard_count<T>(
    values: &[T],
    field: &'static str,
    hard: usize,
) -> Result<(), WorldFaultTopologyError> {
    if values.len() <= hard {
        Ok(())
    } else {
        Err(WorldFaultTopologyError::CollectionLimit {
            field,
            actual: values.len(),
            hard,
        })
    }
}
pub(super) fn require_all(
    values: &[SignalId],
    available: &BTreeSet<SignalId>,
    field: &'static str,
) -> Result<(), WorldFaultTopologyError> {
    bounded(values, field)?;
    require(values.iter().all(|value| available.contains(value)), field)
}

pub(super) fn canonical_name_pair(left: &str, right: &str) -> (String, String) {
    if left <= right {
        (left.to_owned(), right.to_owned())
    } else {
        (right.to_owned(), left.to_owned())
    }
}

pub(super) fn same_target_object(left: &WorldFaultTargetRef, right: &WorldFaultTargetRef) -> bool {
    match (left, right) {
        (
            WorldFaultTargetRef::NetworkInterface { interface: left },
            WorldFaultTargetRef::NetworkInterface { interface: right },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkSegment { segment: left, .. },
            WorldFaultTargetRef::NetworkSegment { segment: right, .. },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkMedium { medium: left, .. },
            WorldFaultTargetRef::NetworkMedium { medium: right, .. },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkForwarder { forwarder: left },
            WorldFaultTargetRef::NetworkForwarder { forwarder: right },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkQueue { queue: left },
            WorldFaultTargetRef::NetworkQueue { queue: right },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkPath { path: left, .. },
            WorldFaultTargetRef::NetworkPath { path: right, .. },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkAttachment { attachment: left },
            WorldFaultTargetRef::NetworkAttachment { attachment: right },
        ) => left == right,
        (
            WorldFaultTargetRef::NetworkContact { plan: left, .. },
            WorldFaultTargetRef::NetworkContact { plan: right, .. },
        ) => left == right,
        (
            WorldFaultTargetRef::BlockDevice { device: left },
            WorldFaultTargetRef::BlockDevice { device: right },
        )
        | (
            WorldFaultTargetRef::NinePDevice { device: left },
            WorldFaultTargetRef::NinePDevice { device: right },
        ) => left == right,
        (
            WorldFaultTargetRef::StorageController {
                controller: left, ..
            },
            WorldFaultTargetRef::StorageController {
                controller: right, ..
            },
        ) => left == right,
        (
            WorldFaultTargetRef::StorageArray { array: left, .. },
            WorldFaultTargetRef::StorageArray { array: right, .. },
        ) => left == right,
        (WorldFaultTargetRef::Node { node: left }, WorldFaultTargetRef::Node { node: right }) => {
            left == right
        }
        _ => false,
    }
}
