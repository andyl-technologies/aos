//! Typed Connect RPC handlers for `AssessmentService` and `ScanService`.
//!
//! Every read verifies [`Permission::AssessmentRead`] over the registry's
//! non-reusable authorization scope and never triggers outbound provider I/O.
//! Desired-state mutations follow the Hub's immutable plan/apply protocol using
//! [`Permission::AssessmentScan`], [`Permission::AssessmentAlertAcknowledge`],
//! [`Permission::AssessmentScheduleManage`], and
//! [`Permission::AssessmentDispositionReview`].

mod alerts;
mod dispositions;
mod reads;
mod scans;
mod schedules;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

use aos_assessment::model::AssessmentProfile;
use serde::Serialize;
use sha2::Digest as _;

use super::{Claims, Permission, RegistryRecord, RpcError, RpcService, Sha256};

impl RpcService {
    pub(self) async fn authorize_assessment(
        &self,
        auth: Option<&str>,
        registry: &RegistryRecord,
        permission: Permission,
    ) -> Result<Claims, RpcError> {
        let claims = self.require_claims(auth)?;
        if let Some(org_id) = registry.org_id
            && !self
                .db
                .org_is_active(org_id)
                .await
                .map_err(RpcError::internal)?
        {
            return Err(RpcError::not_found("registry"));
        }
        let scope = self.registry_scope(registry).await?;
        self.require_permission(&claims, permission, &scope).await?;
        Ok(claims)
    }
}

fn plan_hash<T: Serialize>(input: &T) -> Result<String, RpcError> {
    let bytes = serde_json::to_vec(input).map_err(RpcError::internal)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn parse_proto_profiles(raw: &[String]) -> Result<Vec<AssessmentProfile>, RpcError> {
    if raw.is_empty() {
        return Ok(vec![
            AssessmentProfile::Updates,
            AssessmentProfile::Vulnerabilities,
        ]);
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        if item == "all" {
            out.push(AssessmentProfile::Updates);
            out.push(AssessmentProfile::Vulnerabilities);
        } else {
            let parsed = AssessmentProfile::parse(item).ok_or_else(|| {
                RpcError::invalid(format!(
                    "unsupported assessment profile '{item}'; expected updates, vulnerabilities, or all"
                ))
            })?;
            out.push(parsed);
        }
    }
    Ok(out)
}
