//! Qualification hold-point phases and destination slug normalization.

use anyhow::{Context as _, Result, bail};

/// A qualification hold point of one destination.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Phase {
    /// Observations over the staging surface before production publication.
    Staging,
    /// Fresh health observations before one rollout ring.
    Rollout(u16),
    /// Observations after the soak, before completion.
    Complete,
}

impl Phase {
    /// Parses a CLI `--phase` spelling (`staging`, `rollout-<ring>`, or `complete`).
    ///
    /// # Errors
    /// Returns an error for an unknown hold-point spelling or a zero ring number.
    pub(crate) fn parse(value: &str) -> Result<Self> {
        if value == "staging" {
            return Ok(Self::Staging);
        }
        if value == "complete" {
            return Ok(Self::Complete);
        }
        if let Some(ring_str) = value.strip_prefix("rollout-") {
            let ring: u16 = ring_str
                .parse()
                .with_context(|| format!("invalid rollout ring in phase {value:?}"))?;
            if ring == 0 {
                bail!("rollout ring numbers are one-based (got {value:?})");
            }
            return Ok(Self::Rollout(ring));
        }
        bail!(
            "unknown qualification phase {value:?}; expected staging, rollout-<ring>, or complete"
        )
    }

    /// Returns the directory name of the phase below `qualification/<slug>/`.
    pub(crate) fn directory_name(self) -> String {
        match self {
            Self::Staging => "staging".to_owned(),
            Self::Rollout(ring) => format!("rollout-{ring}"),
            Self::Complete => "complete".to_owned(),
        }
    }

    /// Returns the leaf command's `--phase` spelling.
    pub(crate) const fn leaf_phase(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Rollout(_) => "rollout",
            Self::Complete => "complete",
        }
    }

    /// Returns the library hold point.
    pub(crate) const fn qualification_phase(
        self,
    ) -> aos_release_format::qualification::QualificationPhase {
        match self {
            Self::Staging => aos_release_format::qualification::QualificationPhase::Staging,
            Self::Rollout(_) => aos_release_format::qualification::QualificationPhase::Rollout,
            Self::Complete => aos_release_format::qualification::QualificationPhase::Complete,
        }
    }
}

impl std::fmt::Display for Phase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Staging => formatter.write_str("staging"),
            Self::Rollout(ring) => write!(formatter, "rollout ring {ring}"),
            Self::Complete => formatter.write_str("complete"),
        }
    }
}

/// Returns the directory-safe spelling of a destination name.
///
/// `production/stable` becomes `production-stable`. Destination names are
/// `<role>/<channel>` and channels contain no `/`, so the mapping is
/// injective over planned destinations.
pub(crate) fn destination_slug(destination: &str) -> String {
    destination.replace('/', "-")
}
