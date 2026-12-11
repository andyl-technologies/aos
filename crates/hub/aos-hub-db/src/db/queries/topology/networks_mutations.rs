//! Networks mutations in the topology capability.

use super::*;

impl Database {
    /// Lists coordinated boundary activations eligible for a controller claim.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn due_network_policy_coordination_operations(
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
                     WHERE o.operation_kind = 'network_policy_coordinated_activation'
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

    /// Claims a pending or stale-running coordinated boundary activation with
    /// a durable owner lease and claim-limit enforcement (`CO-13`, `CO-15`).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lease, post-restore quarantine, or
    /// database failure.
    pub async fn claim_network_policy_coordination_operation(
        &self,
        operation_id: &str,
        expected_version: i64,
        lease_seconds: i64,
    ) -> Result<Option<TopologyOperationRecord>> {
        if lease_seconds <= 0 {
            bail!("boundary coordination claim lease must be positive");
        }
        Ok(self
            .claim_topology_operation_with_owner(
                operation_id,
                "network_policy_coordinated_activation",
                expected_version,
                lease_seconds,
            )
            .await?
            .map(|(operation, _claim)| operation))
    }
}
