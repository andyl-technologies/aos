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

use super::{claims_principal, Claims, Permission, RegistryRecord, RpcError, RpcService, Sha256};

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

    pub(self) async fn require_schedule_service_account_org(
        &self,
        registry: &RegistryRecord,
        service_account_id: i64,
    ) -> Result<(), RpcError> {
        let Some(org_id) = registry.org_id else {
            return Err(RpcError::invalid(
                "service_account_id is only valid for organization-owned registries",
            ));
        };
        let belongs = self
            .db
            .list_service_accounts(org_id)
            .await
            .map_err(RpcError::internal)?
            .into_iter()
            .any(|sa| sa.id == service_account_id);
        if !belongs {
            return Err(RpcError::invalid(
                "service_account_id must belong to the registry's organization",
            ));
        }
        Ok(())
    }

    pub(self) async fn record_assessment_audit(
        &self,
        claims: &Claims,
        registry: &RegistryRecord,
        change_id: Option<&str>,
        action: &str,
        detail: &str,
    ) {
        let scope = match self.registry_scope(registry).await {
            Ok(scope) => scope.as_str().to_owned(),
            Err(_) => registry.scope_key.clone(),
        };
        let actor_id = claims_principal(claims).map(|principal| principal.id);
        if let Err(error) = self
            .db
            .record_audit(
                &claims.owner_kind,
                actor_id,
                &claims.sub,
                action,
                &scope,
                change_id,
                None,
                None,
                Some(detail),
            )
            .await
        {
            tracing::warn!(
                action,
                error = %format!("{error:#}"),
                "recording assessment audit"
            );
        }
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
