//! Audit reads in the administration capability.

use super::*;

impl Database {
    /// Lists the newest audit entries at or below `scope`, newest first.
    ///
    /// Returns at most `MAX_AUDIT_SCAN` entries. Use
    /// [`Self::list_audit_page`] to read further back or to filter.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_audit(&self, scope: &str) -> Result<Vec<AuditRow>> {
        self.list_audit_page(scope, &AuditFilter::default(), None, MAX_AUDIT_SCAN)
            .await
    }

    /// Lists one page of audit entries at or below `scope`, newest first.
    ///
    /// Entries match when their recorded scope is `scope` or a descendant in
    /// the persisted ancestor graph, so an organization's page includes its
    /// registries. `before_id` continues after an earlier page's last entry;
    /// entries recorded meanwhile never shift later pages.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_audit_page(
        &self,
        scope: &str,
        filter: &AuditFilter,
        before_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<AuditRow>> {
        let rows = self
            .backend
            .query(
                "SELECT id, change_id, actor_kind, actor_label, action, scope,
                    result_commit, result_tag, detail, created_at
             FROM audit_log
             WHERE EXISTS (
                     SELECT 1 FROM authorization_scope_ancestors ancestors
                      WHERE ancestors.descendant_scope_key = audit_log.scope
                        AND ancestors.ancestor_scope_key = ?1)
               AND id < ?2
               AND LOWER(actor_label) LIKE ?3 ESCAPE '!'
               AND LOWER(action) LIKE ?4 ESCAPE '!'
               AND created_at >= ?5
               AND created_at < ?6
             ORDER BY id DESC LIMIT ?7",
                &vals![
                    scope,
                    before_id.unwrap_or(PORTABLE_RELATIONAL_ID_MAX),
                    contains_pattern(&filter.actor_contains),
                    contains_pattern(&filter.action_contains),
                    filter.created_since.unwrap_or(0),
                    filter.created_before.unwrap_or(PORTABLE_RELATIONAL_ID_MAX),
                    limit.clamp(1, MAX_AUDIT_SCAN),
                ],
            )
            .await?;

        rows.iter()
            .map(|row| {
                Ok(AuditRow {
                    id: row.get(0)?,
                    change_id: row.get(1)?,
                    actor_kind: row.get(2)?,
                    actor_label: row.get(3)?,
                    action: row.get(4)?,
                    scope: row.get(5)?,
                    result_commit: row.get(6)?,
                    result_tag: row.get(7)?,
                    detail: row.get(8)?,
                    created_at: row.get(9)?,
                })
            })
            .collect()
    }
}

/// Builds a `LIKE` pattern that matches `text` literally, with `!` escaping.
fn contains_pattern(text: &str) -> String {
    let mut pattern = String::from("%");
    for character in text.to_lowercase().chars() {
        if matches!(character, '%' | '_' | '!') {
            pattern.push('!');
        }
        pattern.push(character);
    }
    pattern.push('%');
    pattern
}
