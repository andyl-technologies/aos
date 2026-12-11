//! Typed, deterministic signal programs for hardware fault modeling.
//!
//! A signal program describes causes independently from the network, storage,
//! or node adapter that applies an effect. Programs are finite directed acyclic
//! graphs. Every node has an explicit value type, unit, decimal scale, and
//! evaluation domain; admission validates all of those contracts before a run
//! can begin.
//!
//! The canonical representation is intentionally independent of authored node
//! order. It is used as part of scenario identity and as the version boundary
//! for replay.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{ContentHash, SIM_TICKS_PER_NS};

mod adapter_runtime;
mod authoring;
mod binding;
mod binding_runtime;
mod canonical;
mod codec_util;
mod effect;
mod effect_implementation;
mod effect_parameters;
mod effect_registry;
mod error;
mod evaluator;
mod execution_runtime;
mod fallible_decode;
mod host_action_sink;
mod network_effect;
mod node_effect;
mod operators;
mod opportunity;
mod plan;
mod program;
mod resource_limits;
mod runtime;
mod sampler;
mod search_materialization;
mod signal_id;
mod spatial;
mod storage_effect;
#[cfg(test)]
mod tests;
mod trace;
mod trace_import;
mod types;
mod validation;
mod value_type;
mod wire;

pub use adapter_runtime::*;
pub(crate) use authoring::*;
pub use binding::*;
pub use binding_runtime::*;
pub use effect::*;
pub use effect_implementation::*;
pub use effect_parameters::*;
pub use effect_registry::*;
pub use error::SignalProgramError;
pub use evaluator::*;
pub use execution_runtime::*;
pub use host_action_sink::*;
pub use network_effect::*;
pub use node_effect::*;
pub use operators::*;
pub use opportunity::*;
pub use plan::*;
pub use program::*;
pub use resource_limits::*;
pub use runtime::*;
pub use sampler::*;
pub use search_materialization::*;
pub use signal_id::*;
pub use spatial::*;
pub use storage_effect::*;
pub use trace::*;
pub use trace_import::*;
pub use types::*;
pub use value_type::SignalVectorElementType;
pub(crate) use wire::*;
