"""Cohort, manifest, provenance, predecessor, and native evaluation validation."""

from __future__ import annotations

from .artifact_validation import ArtifactValidationMixin
from .cohort_validation import CohortValidationMixin
from .predecessor_binding import PredecessorBindingMixin


class ValidationMixin(
    CohortValidationMixin,
    PredecessorBindingMixin,
    ArtifactValidationMixin,
):
    """Validates ability qualification cohorts, manifests, provenance, and package outputs."""

    pass
