//! Selectable declarations, stable runtime opportunities, and selections.

#[cfg(test)]
use crate::choice::domain::{ChoiceDomain, ChoiceValue};
#[cfg(test)]
use crate::{CampaignHash, ScenarioDefId};

mod declaration;
mod opportunity;
mod replay;
mod selection;
#[cfg(test)]
mod tests;

pub use declaration::{ChoiceClassContext, ChoiceSource, SelectableDeclaration};
pub use opportunity::{ChoiceCoordinate, ChoiceOpportunity};
pub use replay::{SelectionReplayMismatch, SelectionReplayMismatchKind};
pub use selection::{ModelSampleEvidence, ModelSampleVerifier, Selection, SelectionOrigin};
