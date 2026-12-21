//! Organizations reads in the tenancy capability.

use super::*;

impl RpcService {
    /// `OrganizationService.GetOrganization` — looks up an organization by slug.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Unauthenticated`] without a valid bearer,
    /// [`RpcError::NotFound`] for an organization that is unknown or that the
    /// caller may not read, and [`RpcError::Internal`] on database failure.
    pub async fn get_organization(
        &self,
        auth: Option<&str>,
        req: pb::GetOrganizationRequest,
    ) -> Result<pb::OrganizationResponse, RpcError> {
        let claims = self.require_claims(auth)?;
        let org = self.org_or_not_found(&req.slug).await?;
        // A denial would confirm that the organization exists.
        if !self
            .claims_allow(
                Some(&claims),
                Permission::Read,
                &Scope::parse(&org.stable_id),
            )
            .await
        {
            return Err(RpcError::not_found("organization"));
        }
        Ok(pb::OrganizationResponse {
            organization: Some(organization_message(&org)),
        })
    }
}
