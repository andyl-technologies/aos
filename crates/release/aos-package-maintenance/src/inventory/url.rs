//! Typed URL template schema and validation for source slots.
//!
//! URL templates fix the transport scheme and hostname independently from
//! version substitution so candidate strings can never alter a source origin.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::{Component, ProjectionField};
use crate::identity::{ComponentId, SourceSlotId, UnitId};

/// Defines one URL without allowing candidate text to alter its origin.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UrlTemplate {
    /// Fixed URL scheme; version substitution cannot change it.
    pub scheme: UrlScheme,
    /// Fixed ASCII hostname; version substitution cannot change it.
    pub authority: String,
    /// Path segments encoded independently after substitution.
    pub path: Vec<UrlSegment>,
}

impl UrlTemplate {
    pub(super) fn validate(
        &self,
        unit_id: &UnitId,
        component_id: &ComponentId,
        slot_id: &SourceSlotId,
        components: &BTreeMap<ComponentId, Component>,
    ) -> Result<()> {
        if self.authority.is_empty()
            || !self.authority.is_ascii()
            || self.authority.bytes().any(|byte| {
                byte.is_ascii_control() || matches!(byte, b'/' | b'?' | b'#' | b'@' | b':')
            })
        {
            bail!("unit {unit_id} component {component_id} source {slot_id} has invalid authority");
        }
        if self.path.is_empty() {
            bail!("unit {unit_id} component {component_id} source {slot_id} has an empty URL path");
        }
        for segment in &self.path {
            if let UrlSegment::Parts { parts } = segment {
                if parts.is_empty() {
                    bail!(
                        "unit {unit_id} component {component_id} source {slot_id} has empty URL parts"
                    );
                }
                for part in parts {
                    if let UrlPart::ComponentField { component, .. } = part
                        && !components.contains_key(component)
                    {
                        bail!(
                            "unit {unit_id} component {component_id} source {slot_id} references unknown URL component {component}"
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// Selects the fixed transport scheme for a source URL.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UrlScheme {
    /// Requires authenticated HTTPS transport.
    Https,
}

/// Defines one URL path segment from typed literal and component parts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UrlSegment {
    /// Uses one fixed literal path segment.
    Literal {
        /// Exact literal segment before percent encoding.
        value: String,
    },
    /// Concatenates typed parts into one independently encoded path segment.
    Parts {
        /// Ordered literal and component-field values.
        parts: Vec<UrlPart>,
    },
}

/// Supplies one typed value inside a URL path segment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UrlPart {
    /// Supplies fixed text.
    Literal {
        /// Exact literal text.
        value: String,
    },
    /// Supplies one field from the selected component target.
    ComponentField {
        /// Component owning the target field.
        component: ComponentId,
        /// Exact target field to substitute.
        field: ProjectionField,
    },
}

pub(super) fn validate_url_segment(
    segment: &UrlSegment,
    unit_id: &UnitId,
    component_id: &ComponentId,
    slot_id: &SourceSlotId,
    components: &BTreeMap<ComponentId, Component>,
) -> Result<()> {
    match segment {
        UrlSegment::Literal { value } => {
            if value.is_empty()
                || value.len() > 512
                || value.bytes().any(|byte| byte.is_ascii_control())
            {
                bail!(
                    "unit {unit_id} component {component_id} source {slot_id} has invalid literal segment"
                );
            }
        }
        UrlSegment::Parts { parts } => {
            if parts.is_empty() {
                bail!(
                    "unit {unit_id} component {component_id} source {slot_id} has empty URL parts"
                );
            }
            for part in parts {
                if let UrlPart::ComponentField { component, .. } = part
                    && !components.contains_key(component)
                {
                    bail!(
                        "unit {unit_id} component {component_id} source {slot_id} references unknown URL component {component}"
                    );
                }
            }
        }
    }
    Ok(())
}
