//! Backend discovery, validation, routing, and command outcome projection.

use super::*;

#[path = "backend_outcome.rs"]
mod backend_outcome;
pub(super) use backend_outcome::*;

#[path = "backend/build_markers.rs"]
mod build_markers;
pub(super) use build_markers::*;

#[path = "backend/discovery.rs"]
mod discovery;
pub(super) use discovery::*;

#[path = "backend/elf_probe.rs"]
mod elf_probe;
pub(super) use elf_probe::*;

#[path = "backend/evidence.rs"]
mod evidence;
pub(super) use evidence::{observe_local_backend_execution, validate_backend_execution_evidence};

#[path = "backend/routing.rs"]
mod routing;
pub(super) use routing::*;

#[path = "backend/runner.rs"]
mod runner;
pub(super) use runner::*;

#[path = "backend/selection.rs"]
mod selection;
pub(super) use selection::*;
