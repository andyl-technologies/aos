//! Closed deterministic planner over coordinator-authenticated frontier offers.
//!
//! The engine never resolves repository records or generator algorithms. The
//! coordinator supplies exact continuation projections and Ready candidate
//! offers. Every current engine requires an eligibility record for every
//! offer, including blocked offers. The engine scans
//! those bounded inputs in canonical order, carries the best offer in portable
//! state across pages, and issues only after reaching EOF.
//!
//! Portable state carries exact statistical proposal evidence.
//!
//! ```text
//! canonical-frontier-planner@4: v4 | input_view? | best? | budget_blocked
//! canonical-frontier-puct-planner@2: v2 | input_view? | policy? | best? | budget_blocked
//! ```

mod frontier;
mod puct;
mod statistical;

pub use frontier::{CanonicalFrontierPlanner, CanonicalFrontierPlannerBasis};
pub use puct::{
    BranchPointGuidance, CanonicalPuctPlanner, CanonicalPuctPlannerBasis, FormalGuidedPuctPlanner,
    FormalGuidedPuctPlannerBasis,
};

const ENGINE_NAME: &str = "crucible-canonical-frontier";
const ENGINE_PROTOCOL_VERSION: u32 = 1;
const POLICY_ARTIFACT_ABI_VERSION: u32 = 1;
