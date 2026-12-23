//! Organizations helpers in the tenancy capability.

use super::*;

impl RpcService {
    /// Resolve an org by slug or map a miss to `NotFound`.
    pub(in crate::service) async fn org_or_not_found(
        &self,
        slug: &str,
    ) -> Result<aos_hub_db::db::OrgRecord, RpcError> {
        self.db
            .org_by_slug(slug)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("organization"))
    }

    /// Resolves a canonical storage owner scope and requires an exact permission.
    pub(in crate::service) async fn storage_owner(
        &self,
        auth: Option<&str>,
        owner_scope_key: &str,
        permission: Permission,
    ) -> Result<Option<i64>, RpcError> {
        let claims = self.require_claims(auth)?;
        let scope = Scope::try_parse(owner_scope_key)
            .ok_or_else(|| RpcError::invalid("owner scope is not canonical"))?;
        let (kind, org_id, _project_id) = self
            .db
            .authorization_scope_owner(owner_scope_key)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("owner scope"))?;
        if kind == "instance" {
            self.require_permission(&claims, permission, &Scope::root())
                .await?;
            return Ok(None);
        }
        self.require_permission(&claims, permission, &scope).await?;
        Ok(org_id)
    }

    /// Resolves a canonical storage owner scope for read-only operations.
    pub(in crate::service) async fn readable_storage_owner(
        &self,
        auth: Option<&str>,
        owner_scope_key: &str,
    ) -> Result<Option<i64>, RpcError> {
        self.storage_owner(auth, owner_scope_key, Permission::BindingRead)
            .await
    }

    /// Resolves a canonical storage owner scope for mutating operations.
    pub(in crate::service) async fn writable_storage_owner(
        &self,
        auth: Option<&str>,
        owner_scope_key: &str,
    ) -> Result<Option<i64>, RpcError> {
        self.storage_owner(auth, owner_scope_key, Permission::BindingManage)
            .await
    }
}
