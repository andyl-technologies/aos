//! Routes mutations in the topology capability.

use super::*;

impl Database {
    /// Lists route-probe operations eligible for a controller claim.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn due_route_probe_operations(
        &self,
        stale_before: i64,
        limit: usize,
    ) -> Result<Vec<TopologyOperationRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = unix_now();
        self.backend
            .query(
                &format!(
                    "SELECT {OPERATION_COLUMNS} FROM topology_operations o
                     WHERE o.operation_kind = 'route_probe'
                       AND (o.state = 'pending'
                         OR (o.state = 'running'
                             AND ((EXISTS (SELECT 1 FROM placement_scan_claims c
                                            WHERE c.operation_id = o.operation_id
                                              AND c.lease_expires_at <= ?2))
                                  OR (NOT EXISTS (SELECT 1 FROM placement_scan_claims c
                                                   WHERE c.operation_id = o.operation_id)
                                      AND o.started_at <= ?1))))
                     ORDER BY o.created_at, o.operation_id LIMIT ?3"
                ),
                &vals![stale_before, now, i64::try_from(limit)?],
            )
            .await?
            .iter()
            .map(row_to_topology_operation)
            .collect()
    }

    /// Claims a pending or stale-running delivery-route probe with a durable
    /// owner lease and claim-limit enforcement (`CO-13`, `CO-15`).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lease, post-restore quarantine, or
    /// database failure.
    pub async fn claim_route_probe_operation(
        &self,
        operation_id: &str,
        expected_version: i64,
        lease_seconds: i64,
    ) -> Result<Option<TopologyOperationRecord>> {
        if lease_seconds <= 0 {
            bail!("delivery-route probe claim lease must be positive");
        }
        Ok(self
            .claim_topology_operation_with_owner(
                operation_id,
                "route_probe",
                expected_version,
                lease_seconds,
            )
            .await?
            .map(|(operation, _claim)| operation))
    }
}

impl Database {
    pub(in crate::db) async fn due_physical_placement_operations(
        &self,
        now: i64,
        limit: usize,
        include_copies: bool,
    ) -> Result<Vec<TopologyOperationRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let operation_filter = if include_copies {
            "IN ('scan_placement', 'replicate_placement', 'repair_placement')"
        } else {
            "= 'scan_placement'"
        };
        self.backend
            .query(
                &format!(
                    "SELECT {OPERATION_COLUMNS} FROM topology_operations operation
                     WHERE operation.operation_kind {operation_filter}
                       AND (operation.state = 'pending'
                         OR (operation.state = 'running' AND (
                           NOT EXISTS (SELECT 1 FROM placement_scan_claims claim
                             WHERE claim.operation_id = operation.operation_id)
                           OR EXISTS (SELECT 1 FROM placement_scan_claims claim
                             WHERE claim.operation_id = operation.operation_id
                               AND claim.lease_expires_at <= ?1))))
                     ORDER BY operation.created_at, operation.operation_id LIMIT ?2"
                ),
                &vals![now, i64::try_from(limit)?],
            )
            .await?
            .iter()
            .map(row_to_topology_operation)
            .collect()
    }
}
