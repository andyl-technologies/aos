//! Native adapters for storage-credential probes, HTTP relay mail, queues, and Cloudflare API.

use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;

use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_service::s3surface::{Method as S3Method, S3Surface};

use super::send_without_request_url;

/// Native controller adapter that exercises exact storage credentials against
/// their configured S3-compatible origin.
pub struct NativeStorageCredentialProbeProvider {
    client: reqwest::Client,
    secrets: Arc<dyn SecretVersionResolver>,
}

impl NativeStorageCredentialProbeProvider {
    /// Creates a probe adapter over the hardened egress client and secret store.
    #[must_use]
    pub fn new(client: reqwest::Client, secrets: Arc<dyn SecretVersionResolver>) -> Self {
        Self { client, secrets }
    }

    async fn send(&self, method: reqwest::Method, url: &str) -> Result<reqwest::StatusCode> {
        Ok(send_without_request_url(self.client.request(method, url))
            .await?
            .status())
    }
}

#[async_trait]
impl aos_hub_service::topology_probe::StorageCredentialProbeProvider
    for NativeStorageCredentialProbeProvider
{
    async fn probe(
        &self,
        binding: &aos_hub_db::db::BindingRecord,
        credential: &aos_hub_db::db::BindingCredentialRevisionRecord,
        _operation_id: &str,
        probe_token: &str,
    ) -> Result<aos_hub_model::storage::StorageCredentialProbeResult> {
        anyhow::ensure!(
            credential.binding_id == binding.id,
            "credential probe binding identity is inconsistent"
        );
        anyhow::ensure!(
            matches!(
                credential.purpose.as_str(),
                "read" | "write" | "delete" | "list" | "presign"
            ),
            "credential probe purpose is not supported"
        );
        let secret = self
            .secrets
            .resolve(&credential.secret_version_ref)
            .await
            .context("resolving immutable credential version for probe")?;
        aos_hub_model::secret_version::verify_secret_fingerprint(
            &secret,
            &credential.credential_fingerprint,
        )?;
        let surface = S3Surface::from_binding(binding, "", Some(secret.expose_utf8()?))?
            .context("credential probe requires an external S3-compatible binding")?;
        let now = aos_hub_model::clock::now_unix_secs();
        let probe_path = format!(
            ".aos/credential-probes/{}/{}/{}",
            credential.purpose, credential.generation, probe_token
        );
        let mut statuses = serde_json::Map::new();
        let mut conditional_writes_supported = false;
        let valid = match credential.purpose.as_str() {
            "read" | "presign" => {
                let url = surface.object_url(S3Method::Get, &probe_path, now)?;
                let status = self.send(reqwest::Method::GET, &url).await?;
                statuses.insert("getStatus".into(), status.as_u16().into());
                status.is_success() || status == reqwest::StatusCode::NOT_FOUND
            }
            "list" => {
                let url = surface.list_url("", None, 1, now)?;
                let status = self.send(reqwest::Method::GET, &url).await?;
                statuses.insert("listStatus".into(), status.as_u16().into());
                status.is_success()
            }
            "delete" => {
                let url = surface.object_url(S3Method::Delete, &probe_path, now)?;
                let status = self.send(reqwest::Method::DELETE, &url).await?;
                statuses.insert("deleteStatus".into(), status.as_u16().into());
                status.is_success()
            }
            "write" => {
                let recovery_url = surface.list_multipart_uploads_url(&probe_path, now)?;
                let recovery = send_without_request_url(self.client.get(&recovery_url)).await?;
                let recovery_status = recovery.status();
                statuses.insert(
                    "multipartRecoveryListStatus".into(),
                    recovery_status.as_u16().into(),
                );
                anyhow::ensure!(
                    recovery_status.is_success(),
                    "multipart recovery listing was rejected"
                );
                let recovery_body = crate::fetch::read_body_capped(
                    recovery,
                    1024 * 1024,
                    "credential multipart recovery listing",
                )
                .await?;
                let recovery_xml = std::str::from_utf8(&recovery_body)
                    .context("credential multipart recovery listing is not UTF-8")?;
                let abandoned = surface.parse_exact_multipart_uploads(&probe_path, recovery_xml)?;
                statuses.insert("recoveredMultipartUploads".into(), abandoned.len().into());
                for upload_id in abandoned {
                    let abort_url = surface.multipart_url(
                        "abort",
                        &probe_path,
                        Some(&upload_id),
                        None,
                        aos_hub_model::clock::now_unix_secs(),
                    )?;
                    let abort = self.send(reqwest::Method::DELETE, &abort_url).await?;
                    anyhow::ensure!(abort.is_success(), "multipart recovery abort was rejected");
                }
                let create_url = surface.multipart_url("create", &probe_path, None, None, now)?;
                let create =
                    send_without_request_url(self.client.post(&create_url).body(Vec::new()))
                        .await?;
                let create_status = create.status();
                statuses.insert(
                    "multipartCreateStatus".into(),
                    create_status.as_u16().into(),
                );
                if create_status.is_success() {
                    let body = crate::fetch::read_body_capped(
                        create,
                        1024 * 1024,
                        "credential multipart-create probe",
                    )
                    .await?;
                    let upload_id = aos_hub_service::s3surface::parse_multipart_upload_id(
                        std::str::from_utf8(&body)
                            .context("credential multipart-create response is not UTF-8")?,
                    )?;
                    let abort_url = surface.multipart_url(
                        "abort",
                        &probe_path,
                        Some(&upload_id),
                        None,
                        aos_hub_model::clock::now_unix_secs(),
                    )?;
                    let abort = self.send(reqwest::Method::DELETE, &abort_url).await?;
                    statuses.insert("multipartAbortStatus".into(), abort.as_u16().into());
                    let multipart_ok = abort.is_success();
                    if multipart_ok {
                        // Exercise actual S3 `If-None-Match: *` conditional create:
                        // first PUT creates the probe key (`2xx`), second PUT to the
                        // same key with `If-None-Match: *` must fail with `412`.
                        let cond_path = format!("{probe_path}.if-none-match");
                        let probe_now = aos_hub_model::clock::now_unix_secs();
                        if let Ok(cond_url) = surface.conditional_create_url(&cond_path, probe_now)
                            && let Ok(first) = send_without_request_url(
                                self.client
                                    .put(&cond_url)
                                    .header(reqwest::header::IF_NONE_MATCH, "*")
                                    .body(b"aos-conditional-write-probe".to_vec()),
                            )
                            .await
                        {
                            let first_status = first.status();
                            statuses.insert(
                                "conditionalWriteCreateStatus".into(),
                                first_status.as_u16().into(),
                            );
                            if first_status.is_success() {
                                let second_now = aos_hub_model::clock::now_unix_secs();
                                if let Ok(second_url) =
                                    surface.conditional_create_url(&cond_path, second_now)
                                    && let Ok(second) = send_without_request_url(
                                        self.client
                                            .put(&second_url)
                                            .header(reqwest::header::IF_NONE_MATCH, "*")
                                            .body(b"aos-conditional-write-probe-2".to_vec()),
                                    )
                                    .await
                                {
                                    let second_status = second.status();
                                    statuses.insert(
                                        "conditionalWriteConflictStatus".into(),
                                        second_status.as_u16().into(),
                                    );
                                    conditional_writes_supported =
                                        second_status == reqwest::StatusCode::PRECONDITION_FAILED;
                                }
                                // Best-effort cleanup; write-only credentials may lack
                                // DELETE permission, so cleanup status is informational.
                                if let Ok(delete_url) = surface.object_url(
                                    S3Method::Delete,
                                    &cond_path,
                                    aos_hub_model::clock::now_unix_secs(),
                                ) && let Ok(cleanup_status) =
                                    self.send(reqwest::Method::DELETE, &delete_url).await
                                {
                                    statuses.insert(
                                        "conditionalWriteCleanupStatus".into(),
                                        cleanup_status.as_u16().into(),
                                    );
                                }
                            }
                        }
                    }
                    multipart_ok
                } else {
                    false
                }
            }
            _ => false,
        };
        let error = (!valid).then(|| {
            format!(
                "{} capability probe was rejected by origin",
                credential.purpose
            )
        });
        Ok(aos_hub_model::storage::StorageCredentialProbeResult {
            valid,
            conditional_writes_supported,
            error,
            evidence: serde_json::Value::Object(statuses),
        })
    }
}

/// Native HTTP email-relay [`Mailer`](aos_hub_service::auth::magic::Mailer).
///
/// Mirrors the Worker HTTP relay wire contract: `POST`s a JSON object
/// `{from, to, subject, html, text}` to the configured relay URL with an
/// optional `Authorization: Bearer <token>` header.
pub struct HttpRelayMailer {
    client: reqwest::Client,
    url: String,
    api_token: Option<zeroize::Zeroizing<String>>,
    from: Option<String>,
}

impl HttpRelayMailer {
    /// Builds a validated HTTP email-relay mailer.
    ///
    /// # Errors
    ///
    /// Returns an error if `url` is not a valid `http://` or `https://` URL.
    pub fn new(
        client: reqwest::Client,
        url: String,
        api_token: Option<String>,
        from: Option<String>,
    ) -> Result<Self> {
        let parsed = url::Url::parse(&url).context("parsing email relay URL")?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
            "email relay URL must be an http(s) URL with a host"
        );
        Ok(Self {
            client,
            url,
            api_token: api_token.map(zeroize::Zeroizing::new),
            from,
        })
    }
}

#[async_trait]
impl aos_hub_service::auth::magic::Mailer for HttpRelayMailer {
    async fn send_email(
        &self,
        to: &str,
        content: &aos_hub_service::email::EmailContent,
    ) -> Result<()> {
        let payload = serde_json::json!({
            "from": self.from,
            "to": to,
            "subject": content.subject,
            "html": content.html,
            "text": content.text,
        });
        let mut request = self.client.post(&self.url).json(&payload);
        if let Some(token) = &self.api_token {
            request = request.bearer_auth(token.as_str());
        }
        let response = send_without_request_url(request)
            .await
            .context("sending email via HTTP relay")?;
        let status = response.status();
        anyhow::ensure!(
            status.is_success(),
            "email relay returned HTTP {}",
            status.as_u16()
        );
        Ok(())
    }
}

/// Native in-process bounded [`Queue`](aos_hub_service::jobs::Queue) backing
/// `TriggerInstanceMaintenance`.
///
/// Enqueued [`Job`](aos_hub_service::jobs::Job) items are forwarded over a
/// bounded Tokio channel to the supervised maintenance dispatcher task in
/// `aos-hub serve`.
pub struct NativeMaintenanceQueue {
    sender: tokio::sync::mpsc::Sender<aos_hub_service::jobs::Job>,
}

impl NativeMaintenanceQueue {
    /// Creates a `(queue, receiver)` pair bounded to `capacity` pending jobs.
    #[must_use]
    pub fn bounded(
        capacity: usize,
    ) -> (
        Self,
        tokio::sync::mpsc::Receiver<aos_hub_service::jobs::Job>,
    ) {
        let (sender, receiver) = tokio::sync::mpsc::channel(capacity.max(1));
        (Self { sender }, receiver)
    }
}

#[async_trait]
impl aos_hub_service::jobs::Queue for NativeMaintenanceQueue {
    async fn enqueue(&self, job: &aos_hub_service::jobs::Job) -> Result<()> {
        self.sender
            .try_send(job.clone())
            .map_err(|err| anyhow::anyhow!("maintenance job queue rejected job: {err}"))
    }
}

/// Native authenticated adapter for the fixed Cloudflare v4 control-plane API.
pub struct CloudflareControlPlaneClient {
    client: reqwest::Client,
    token: String,
}

impl CloudflareControlPlaneClient {
    /// Creates an adapter with a non-empty scoped API token.
    pub async fn new(token: String) -> Result<Self> {
        anyhow::ensure!(!token.trim().is_empty(), "Cloudflare API token is empty");
        Ok(Self {
            client: crate::fetch::hardened_client().await,
            token,
        })
    }
}

#[async_trait]
impl aos_hub_service::topology_probe::CloudflareControlPlaneClient
    for CloudflareControlPlaneClient
{
    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        anyhow::ensure!(
            path.starts_with("/client/v4/") && !path.contains(['?', '#']),
            "invalid Cloudflare API path"
        );
        let response = self
            .client
            .get(format!("https://api.cloudflare.com{path}"))
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?;
        crate::fetch::read_body_capped(response, 1024 * 1024, "Cloudflare API response").await
    }
}
