//! Domains helpers in the topology capability.

use super::*;

impl Database {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::db) async fn apply_org_domain_mutation_plan(
        &self,
        mutation: CheckedStatement,
        action: &str,
        domain: &str,
        scope: &str,
        commit: &AtomicPlanCommit<'_>,
        actor_label: &str,
        audit_event_id: &str,
    ) -> Result<()> {
        validate_key_bytes(audit_event_id, "audit event id", 64)?;
        let plan_commit = Self::atomic_commit_topology_plan_statement(commit)?;
        self.backend
            .checked_batch(&[
                plan_commit,
                mutation,
                Statement::new(
                    "INSERT INTO audit_log
                 (outbox_event_id, change_id, actor_kind, actor_id, actor_label,
                  action, scope, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    vals![
                        audit_event_id,
                        commit.plan_id,
                        commit.actor_kind,
                        commit.actor_id,
                        sanitize_log_text(actor_label),
                        sanitize_log_text(action),
                        sanitize_log_text(scope),
                        sanitize_log_text(domain),
                        commit.applied_at
                    ],
                )
                .expecting(1),
            ])
            .await
    }
}
