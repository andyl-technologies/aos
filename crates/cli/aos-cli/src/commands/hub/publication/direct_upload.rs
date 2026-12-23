//! Selects explicit Direct publication journal, policy, and renewable credentials.

use anyhow::Result;
use aos_hub_client::{DirectUploadOptions, HubClient};

use crate::cli::{DirectUploadArgs, HubAccessArgs};

struct PublicationAuthentication(HubAccessArgs);

impl std::fmt::Debug for PublicationAuthentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PublicationAuthentication([redacted])")
    }
}

#[async_trait::async_trait]
impl aos_hub_client::DirectHubAuthentication for PublicationAuthentication {
    async fn authenticate(
        &self,
        canonical_hub: &str,
    ) -> Result<HubClient, aos_transfer::direct_upload::DirectClientError> {
        crate::commands::hub::client::hub_client(canonical_hub, self.0.token.as_deref())
            .await
            .map_err(|_| aos_transfer::direct_upload::DirectClientError::Denied)
    }
}

pub(super) fn options(
    access: &HubAccessArgs,
    direct_upload: &DirectUploadArgs,
) -> DirectUploadOptions {
    DirectUploadOptions {
        authentication: Some(std::sync::Arc::new(PublicationAuthentication(
            access.clone(),
        ))),
        ..direct_upload.options()
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    #[tokio::test]
    async fn cli_direct_upload_options_preserve_renewable_publication_authentication() {
        let (server, captured) = aos_http::test_server::TestHttpServer::serve_sequence([
            aos_http::test_server::TestResponse::json(
                200,
                &aos_hub_client::hub_types::WhoAmIResponse {
                    deployment_id: "staging-hub-v1".into(),
                    principal_id: "aa".repeat(32),
                    ..Default::default()
                },
            )
            .unwrap(),
        ])
        .await
        .unwrap();
        let access = HubAccessArgs {
            hub: Some(server.base_url()),
            token: Some("fixture-token".to_owned()),
        };
        let direct_upload = DirectUploadArgs {
            direct_provider_policy: Some(PathBuf::from("/tmp/cli-policy.toml")),
            direct_upload_journal: Some(PathBuf::from("/tmp/cli-journal.sqlite")),
            new_direct_upload_run: true,
        };

        let resolved = options(&access, &direct_upload);
        assert_eq!(
            resolved.provider_policy.as_deref(),
            Some(Path::new("/tmp/cli-policy.toml"))
        );
        assert_eq!(
            resolved.journal.as_deref(),
            Some(Path::new("/tmp/cli-journal.sqlite"))
        );
        assert!(resolved.new_run);

        let auth = resolved
            .authentication
            .as_ref()
            .expect("CLI direct-upload options must preserve renewable PublicationAuthentication");
        assert_eq!(format!("{auth:?}"), "PublicationAuthentication([redacted])");

        let client = auth
            .authenticate(&server.base_url())
            .await
            .expect("renewable authentication resolves pinned Hub client");
        let whoami = client
            .call_topology(
                aos_hub_client::hub_rpc::WhoAmI,
                &aos_hub_client::hub_types::WhoAmIRequest {},
            )
            .await
            .expect("authenticated client calls pinned Hub origin");
        assert_eq!(whoami.deployment_id, "staging-hub-v1");
        let requests = captured.await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].header("authorization"),
            Some("Bearer fixture-token")
        );
    }
}
