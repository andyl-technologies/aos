//! Audit reads in the administration capability.

use super::*;

impl RpcService {
    /// `AuditService.ListAudit` — recent audit entries at a scope, newest first.
    ///
    /// The caller must hold [`Permission::AuditRead`] (admin+) on the queried
    /// scope.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Unauthenticated`] for a missing/invalid bearer JWT,
    /// [`RpcError::PermissionDenied`] when the caller lacks `audit.read` on the
    /// scope, [`RpcError::InvalidArgument`] for a malformed `page_token`, and
    /// [`RpcError::Internal`] on database failure.
    pub async fn list_audit(
        &self,
        auth: Option<&str>,
        req: pb::ListAuditRequest,
    ) -> Result<pb::ListAuditResponse, RpcError> {
        let claims = self.require_claims(auth)?;
        let scope = parse_authorization_scope(&req.scope)?;
        self.require_permission(&claims, Permission::AuditRead, &scope)
            .await?;

        let before_id = audit_cursor(&req.page_token)?;
        let size = match req.page_size {
            0 => DEFAULT_PAGE_SIZE,
            requested => requested.min(MAX_PAGE_SIZE),
        } as usize;
        let filter = aos_hub_db::db::AuditFilter {
            actor_contains: req.actor_contains.trim().to_string(),
            action_contains: req.action_contains.trim().to_string(),
            created_since: (req.created_since > 0).then_some(req.created_since),
            created_before: (req.created_before > 0).then_some(req.created_before),
        };

        // One extra row tells whether another page exists.
        let mut rows = self
            .db
            .list_audit_page(&req.scope, &filter, before_id, size as i64 + 1)
            .await
            .map_err(RpcError::internal)?;
        let more = rows.len() > size;
        rows.truncate(size);
        let next_page_token = match rows.last() {
            Some(last) if more => encode_audit_cursor(last.id),
            _ => String::new(),
        };

        let entries = rows
            .into_iter()
            .map(|row| pb::AuditEntry {
                change_id: row.change_id.unwrap_or_default(),
                actor_label: row.actor_label,
                action: row.action,
                scope: row.scope,
                result_commit: row.result_commit.unwrap_or_default(),
                result_tag: row.result_tag.unwrap_or_default(),
                detail: row.detail.unwrap_or_default(),
                created_at: row.created_at,
            })
            .collect();
        Ok(pb::ListAuditResponse {
            entries,
            next_page_token,
        })
    }
}

/// Encodes the last entry of a page as an opaque continuation token.
fn encode_audit_cursor(id: i64) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("audit:{id}"))
}

/// Decodes a continuation token; an empty token starts at the newest entry.
fn audit_cursor(token: &str) -> Result<Option<i64>, RpcError> {
    if token.is_empty() {
        return Ok(None);
    }
    let invalid = || RpcError::invalid("invalid page_token");
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| invalid())?;
    let id = std::str::from_utf8(&decoded)
        .ok()
        .and_then(|payload| payload.strip_prefix("audit:"))
        .and_then(|id| id.parse::<i64>().ok())
        .filter(|id| *id > 0)
        .ok_or_else(invalid)?;
    Ok(Some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_cursors_round_trip_and_reject_other_tokens() {
        assert_eq!(audit_cursor("").unwrap(), None);
        assert_eq!(audit_cursor(&encode_audit_cursor(42)).unwrap(), Some(42));

        let offset = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("v1:42");
        for foreign in ["%%", offset.as_str(), encode_audit_cursor(-1).as_str()] {
            assert!(audit_cursor(foreign).is_err(), "{foreign} was accepted");
        }
    }
}
