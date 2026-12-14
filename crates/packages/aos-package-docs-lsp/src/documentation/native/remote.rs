//! Authenticated Hub retrieval and remote search for native documentation.

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::Printer;
use aos_module_docs::runtime::RuntimeDocument;
use sha2::{Digest, Sha256};

use super::InstalledReference;

/// Retrieves exact bytes and release identity from the authenticated native service.
pub(super) async fn remote(
    hub: &str,
    registry: &str,
    token: Option<&str>,
    package: &str,
    version: Option<&str>,
    platform: Option<&str>,
) -> Result<InstalledReference> {
    remote_at_release(hub, registry, token, package, version, platform, None).await
}

pub(super) async fn remote_at_release(
    hub: &str,
    registry: &str,
    token: Option<&str>,
    package: &str,
    version: Option<&str>,
    platform: Option<&str>,
    release: Option<&str>,
) -> Result<InstalledReference> {
    let response = crate::documentation::hub_client(hub, token)?
        .call_topology(
            aos_hub_client::hub_rpc::GetPackageDocumentation,
            &aos_hub_api::GetPackageDocumentationRequest {
                registry: registry.into(),
                package: package.into(),
                version: version.unwrap_or_default().into(),
                platform: platform.unwrap_or_default().into(),
                release: release.unwrap_or_default().into(),
            },
        )
        .await?;
    let identity = response
        .identity
        .context("native Hub reference omitted its release identity")?;
    aos_registry_format::consumer::validate_commit_hash(&identity.registry_commit)?;
    aos_registry_format::consumer::validate_commit_hash(&identity.verified_tag_oid)?;
    ensure!(
        !identity.release.is_empty() && !identity.release_snapshot_id.is_empty(),
        "native Hub reference is not bound to a completed signed release"
    );
    ensure!(
        identity.format == aos_module_docs::runtime::MODULE_DOCUMENTATION_SCHEMA
            && release.is_none_or(|release| release == identity.release)
            && identity.package == package
            && version.is_none_or(|version| version == identity.version)
            && platform.is_none_or(|platform| platform == identity.platform)
            && response.canonical_json.len() as u64 == identity.document_size
            && hex::encode(Sha256::digest(&response.canonical_json))
                == aos_registry_format::store::canonical_digest_hex(&identity.document_sha256)?
            && response.etag == identity.document_sha256,
        "native Hub reference differs from its exact selected identity"
    );
    let document = RuntimeDocument::from_json(&response.canonical_json)?;
    document.verify_package_identity(&identity.package, &identity.version, &identity.platform)?;
    Ok(InstalledReference {
        name: identity.package,
        version: identity.version,
        registry: registry.into(),
        registry_commit: Some(identity.registry_commit),
        bytes: response.canonical_json,
        document,
    })
}

pub(super) async fn remote_search(
    hub: &str,
    registry: Option<&str>,
    token: Option<&str>,
    query: &str,
    kind: Option<&str>,
    limit: usize,
    printer: &Printer,
) -> Result<()> {
    ensure!(
        (1..=1000).contains(&limit),
        "documentation search --limit must be between 1 and 1000"
    );
    ensure!(
        kind.is_none_or(|kind| matches!(kind, "package" | "option" | "operation")),
        "native documentation kind must be package, option, or operation"
    );
    let rows = crate::documentation::remote_search(
        hub,
        registry.context("remote documentation search requires --registry")?,
        token,
        query,
        kind,
        limit,
    )
    .await?;
    crate::documentation::print_search_results(printer, &rows)
}

/// Writes the exact verified native reference returned by an authenticated Hub.
///
/// # Errors
/// Returns an error for unavailable selections, invalid signed identities, or output failure.
pub(crate) async fn remote_schema(
    hub: &str,
    registry: &str,
    token: Option<&str>,
    package: &str,
    version: Option<&str>,
    platform: Option<&str>,
) -> Result<()> {
    let document = remote(hub, registry, token, package, version, platform).await?;
    crate::documentation::write_bytes(&document.bytes, None)
}
