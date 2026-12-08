//! Foreign-key-ordered cleanup of terminal direct-upload metadata during
//! parent resource deletion.
//!
//! Active (non-terminal) direct-upload sessions remain hard pre-delete
//! blockers for their parent caches, registries, OCI repositories, placements,
//! bindings, and organizations. Once a session reaches a terminal state
//! (`committed` or `aborted`), its retained history must be removed inside the
//! same deletion transaction in strict FK order before deleting the parent row:
//!
//! ```text
//! direct_upload_completion_receipts
//!   -> direct_upload_stage_receipts
//!   -> direct_upload_baselines
//!   -> direct_upload_completion_intents
//!   -> direct_upload_abort_intents
//!   -> direct_upload_session_placements
//!   -> direct_upload_sessions
//! ```

use crate::backend::{CheckedStatement, Statement};
use crate::value::Value;

/// Child tables referencing `direct_upload_sessions(session_id, deployment_id)`
/// in safe deletion order.
///
/// `direct_upload_baselines` and `direct_upload_session_placements` are deleted
/// last among the child tables so earlier child-table deletes can still match
/// sessions via placement/binding filters.
const TERMINAL_CHILD_TABLES: [&str; 6] = [
    "direct_upload_completion_receipts",
    "direct_upload_stage_receipts",
    "direct_upload_completion_intents",
    "direct_upload_abort_intents",
    "direct_upload_baselines",
    "direct_upload_session_placements",
];

/// SQL predicate matching `direct_upload_sessions` (`s`) that reference a
/// binary cache (`?1 = cache_id`, `?2 = scope_key`).
pub(crate) const CACHE_SESSION_FILTER: &str = "\
    s.cache_id = ?1 \
    OR s.owner_scope_key = ?2 \
    OR s.cache_ticket_id IN (SELECT ticket_id FROM cache_write_tickets WHERE cache_id = ?1) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_session_placements p \
      JOIN surface_placements sp ON sp.id = p.placement_id \
      WHERE p.session_id = s.session_id AND p.deployment_id = s.deployment_id \
        AND sp.cache_id = ?1 \
    ) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_baselines b \
      JOIN surface_placements sp ON sp.id = b.placement_id \
      WHERE b.session_id = s.session_id AND b.deployment_id = s.deployment_id \
        AND sp.cache_id = ?1 \
    )";

/// SQL predicate matching `direct_upload_sessions` (`s`) that reference a
/// registry (`?1 = registry_id`).
pub(crate) const REGISTRY_SESSION_FILTER: &str = "\
    s.owner_scope_key = (SELECT scope_key FROM registries WHERE id = ?1) \
    OR s.publication_id IN (SELECT publication_id FROM registry_publications WHERE registry_id = ?1) \
    OR s.oci_upload_id IN (SELECT id FROM oci_upload_sessions WHERE registry_id = ?1) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_session_placements p \
      JOIN surface_placements sp ON sp.id = p.placement_id \
      WHERE p.session_id = s.session_id AND p.deployment_id = s.deployment_id \
        AND sp.registry_id = ?1 \
    ) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_baselines b \
      JOIN surface_placements sp ON sp.id = b.placement_id \
      WHERE b.session_id = s.session_id AND b.deployment_id = s.deployment_id \
        AND sp.registry_id = ?1 \
    )";

/// SQL predicate matching `direct_upload_sessions` (`s`) that reference an OCI
/// repository (`?1 = repository_id`).
pub(crate) const OCI_REPOSITORY_SESSION_FILTER: &str = "\
    s.oci_upload_id IN (SELECT id FROM oci_upload_sessions WHERE repository_id = ?1)";

/// SQL predicate matching `direct_upload_sessions` (`s`) that reference a
/// surface placement (`?1 = placement_id`).
pub(crate) const PLACEMENT_SESSION_FILTER: &str = "\
    EXISTS ( \
      SELECT 1 FROM direct_upload_session_placements p \
      WHERE p.session_id = s.session_id AND p.deployment_id = s.deployment_id \
        AND p.placement_id = ?1 \
    ) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_baselines b \
      WHERE b.session_id = s.session_id AND b.deployment_id = s.deployment_id \
        AND b.placement_id = ?1 \
    )";

/// SQL predicate matching `direct_upload_sessions` (`s`) that reference a
/// storage binding (`?1 = binding_id`).
pub(crate) const BINDING_SESSION_FILTER: &str = "\
    EXISTS ( \
      SELECT 1 FROM direct_upload_session_placements p \
      WHERE p.session_id = s.session_id AND p.deployment_id = s.deployment_id \
        AND p.binding_id = ?1 \
    )";

/// SQL predicate matching `direct_upload_sessions` (`s`) that reference an
/// organization (`?1 = org_id`).
pub(crate) const ORG_SESSION_FILTER: &str = "\
    s.owner_scope_key IN (SELECT scope_key FROM authorization_scopes WHERE org_id = ?1) \
    OR s.cache_id IN (SELECT id FROM binary_caches WHERE org_id = ?1) \
    OR s.cache_ticket_id IN ( \
      SELECT t.ticket_id FROM cache_write_tickets t \
      JOIN binary_caches c ON c.id = t.cache_id \
      WHERE c.org_id = ?1 \
    ) \
    OR s.oci_upload_id IN ( \
      SELECT u.id FROM oci_upload_sessions u \
      JOIN registries r ON r.id = u.registry_id \
      WHERE r.org_id = ?1 \
    ) \
    OR s.publication_id IN ( \
      SELECT p.publication_id FROM registry_publications p \
      JOIN registries r ON r.id = p.registry_id \
      WHERE r.org_id = ?1 \
    ) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_session_placements p \
      JOIN surface_placements sp ON sp.id = p.placement_id \
      LEFT JOIN binary_caches c ON c.id = sp.cache_id \
      LEFT JOIN registries r ON r.id = sp.registry_id \
      WHERE p.session_id = s.session_id AND p.deployment_id = s.deployment_id \
        AND (c.org_id = ?1 OR r.org_id = ?1) \
    ) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_session_placements p \
      JOIN bindings b ON b.id = p.binding_id \
      JOIN authorization_scopes bs ON bs.scope_key = b.owner_scope_key \
      WHERE p.session_id = s.session_id AND p.deployment_id = s.deployment_id \
        AND bs.org_id = ?1 \
    ) \
    OR EXISTS ( \
      SELECT 1 FROM direct_upload_baselines bl \
      JOIN surface_placements sp ON sp.id = bl.placement_id \
      LEFT JOIN binary_caches c ON c.id = sp.cache_id \
      LEFT JOIN registries r ON r.id = sp.registry_id \
      WHERE bl.session_id = s.session_id AND bl.deployment_id = s.deployment_id \
        AND (c.org_id = ?1 OR r.org_id = ?1) \
    )";

/// Builds a `NOT EXISTS (...)` SQL guard asserting no non-terminal
/// `direct_upload_sessions` match `session_filter`.
pub(crate) fn no_active_direct_sessions_guard(session_filter: &str) -> String {
    format!(
        "NOT EXISTS ( \
           SELECT 1 FROM direct_upload_sessions s \
           WHERE s.state NOT IN ('committed', 'aborted') \
             AND ({session_filter}) \
         )"
    )
}

/// Builds unchecked `DELETE` statements in strict FK dependency order for all
/// terminal (`committed` or `aborted`) `direct_upload_sessions` matching
/// `session_filter`.
///
/// Callers must first lock and guard the parent resource in the same
/// transaction (ensuring no active direct-upload sessions exist), or supply
/// `outer_guard` to gate each statement.
pub(crate) fn delete_terminal_direct_upload_sessions_statements(
    session_filter: &str,
    outer_guard: Option<&str>,
    values: &[Value],
) -> Vec<CheckedStatement> {
    let guard_suffix = outer_guard
        .map(|guard| format!(" AND ({guard})"))
        .unwrap_or_default();

    let mut statements = Vec::with_capacity(TERMINAL_CHILD_TABLES.len() + 1);
    for child in TERMINAL_CHILD_TABLES {
        statements.push(
            Statement::new(
                format!(
                    "DELETE FROM {child} \
                     WHERE EXISTS ( \
                       SELECT 1 FROM direct_upload_sessions s \
                       WHERE s.session_id = {child}.session_id \
                         AND s.deployment_id = {child}.deployment_id \
                         AND s.state IN ('committed', 'aborted') \
                         AND ({session_filter}) \
                     ){guard_suffix}"
                ),
                values.to_vec(),
            )
            .unchecked(),
        );
    }

    // Every admitted session retains at least one `direct_upload_session_placements`
    // row. Once the matching terminal placement rows are removed above, any
    // terminal session that now has no placement rows (or still matches the
    // scalar `session_filter`) must be deleted before removing the parent.
    statements.push(
        Statement::new(
            format!(
                "DELETE FROM direct_upload_sessions \
                 WHERE state IN ('committed', 'aborted') \
                   AND (NOT EXISTS ( \
                     SELECT 1 FROM direct_upload_session_placements p \
                     WHERE p.session_id = direct_upload_sessions.session_id \
                       AND p.deployment_id = direct_upload_sessions.deployment_id \
                   ) OR EXISTS ( \
                     SELECT 1 FROM direct_upload_sessions s \
                     WHERE s.session_id = direct_upload_sessions.session_id \
                       AND s.deployment_id = direct_upload_sessions.deployment_id \
                       AND ({session_filter}) \
                   )){guard_suffix}"
            ),
            values.to_vec(),
        )
        .unchecked(),
    );
    statements
}
