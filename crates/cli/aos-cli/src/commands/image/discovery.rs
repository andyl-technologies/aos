//! Image discovery, pagination, and single-image resolution against the Hub API.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{ActivityProgress, Printer};
use aos_hub_client::hub::{HubClient, hub_rpc};
use aos_hub_client::hub_types::{ListImagesRequest, ResolveImageRequest, SystemImage};

use crate::cli::ImageSelectionArgs;

use super::registry;
use super::verify::{hub_allows_bearer_transport, reject_insecure_bearer};

pub(super) const IMAGE_PAGE_SIZE: u32 = 1_000;
pub(super) const MAX_IMAGE_RESULTS: usize = 100_000;
pub(super) const MAX_IMAGE_PAGES: usize = 1_000;
pub(super) const DEFAULT_DISCOVERY_RETRIES: u32 = 2;
pub(super) const RETRY_BASE_DELAY: Duration = Duration::from_secs(1);

/// Resolved Hub origin and optional bearer token for an image command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedHubAccess {
    pub(super) origin: String,
    pub(super) token: Option<String>,
}

/// Returns whether `selection` targets a Hub rather than local APM registries.
pub(super) fn uses_hub(selection: &ImageSelectionArgs) -> bool {
    selection.hub.is_some() || selection.token.is_some()
}

pub(super) fn hub_token(selection: &ImageSelectionArgs) -> Option<String> {
    crate::commands::auth::resolve_hub_token(selection.token.as_deref())
}

#[cfg(test)]
pub(super) fn resolve_hub_token(
    explicit: Option<&str>,
    hub_env: Option<&str>,
    legacy_env: Option<&str>,
) -> Option<String> {
    crate::commands::auth::resolve_token_precedence(explicit, hub_env, legacy_env)
}

/// Resolves Hub origin and bearer credentials once for an `aos image` command.
///
/// Returns `Ok(None)` when neither `--hub` nor `--token` was supplied (local
/// APM registry mode). Never loads or refreshes a stored profile over a
/// non-HTTPS, non-loopback `http://` origin.
pub(super) async fn resolve_hub_access(
    selection: &ImageSelectionArgs,
) -> Result<Option<ResolvedHubAccess>> {
    if !uses_hub(selection) {
        return Ok(None);
    }

    let explicit_or_env = hub_token(selection);
    match selection.hub.as_deref() {
        Some(hub) => {
            let allows_bearer = hub_allows_bearer_transport(hub)?;
            if let Some(token) = explicit_or_env {
                reject_insecure_bearer(hub, Some(&token))?;
                return Ok(Some(ResolvedHubAccess {
                    origin: hub.to_string(),
                    token: Some(token),
                }));
            }
            if !allows_bearer {
                // Refuse to load or refresh a stored profile over plaintext
                // non-loopback HTTP; fall back to anonymous access instead.
                return Ok(Some(ResolvedHubAccess {
                    origin: hub.to_string(),
                    token: None,
                }));
            }
            crate::commands::auth::prepare_hub_access(Some(hub), None).await?;
            let (origin, token) = crate::commands::auth::resolve_access(Some(hub), None)?;
            reject_insecure_bearer(&origin, token.as_deref())?;
            Ok(Some(ResolvedHubAccess { origin, token }))
        }
        None => {
            // `--token` was passed without `--hub`: resolve against the active
            // stored Hub profile's origin without refreshing over insecure HTTP.
            if explicit_or_env.is_none() {
                let profile = crate::commands::auth::show_profile(None)?;
                if !hub_allows_bearer_transport(&profile.origin)? {
                    return Ok(Some(ResolvedHubAccess {
                        origin: profile.origin,
                        token: None,
                    }));
                }
            }
            crate::commands::auth::prepare_hub_access(None, explicit_or_env.as_deref()).await?;
            let (origin, token) =
                crate::commands::auth::resolve_access(None, explicit_or_env.as_deref())?;
            reject_insecure_bearer(&origin, token.as_deref())?;
            Ok(Some(ResolvedHubAccess { origin, token }))
        }
    }
}

pub(super) async fn request_images(
    selection: &ImageSelectionArgs,
    resolve: bool,
    retries: u32,
    activity: &ActivityProgress,
    printer: &Printer,
) -> Result<Vec<SystemImage>> {
    let hub_access = resolve_hub_access(selection).await?;
    request_images_with_access(
        selection,
        hub_access.as_ref(),
        resolve,
        retries,
        activity,
        printer,
    )
    .await
}

pub(super) async fn request_images_with_access(
    selection: &ImageSelectionArgs,
    hub_access: Option<&ResolvedHubAccess>,
    resolve: bool,
    retries: u32,
    activity: &ActivityProgress,
    printer: &Printer,
) -> Result<Vec<SystemImage>> {
    let Some(access) = hub_access else {
        return registry::images(selection, resolve, printer).await;
    };
    let mut attempt = 0_u32;
    loop {
        match request_images_once(selection, access, resolve).await {
            Ok(images) => return Ok(images),
            Err(error) if attempt < retries => {
                attempt += 1;
                let exponent = attempt.saturating_sub(1).min(3);
                let delay = RETRY_BASE_DELAY.saturating_mul(2_u32.pow(exponent));
                activity.warning(&format!(
                    "image catalog request failed ({error:#}); retrying in {}s (attempt {}/{})",
                    delay.as_secs(),
                    attempt + 1,
                    retries + 1,
                ));
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Issues one image discovery or resolution RPC using pre-resolved Hub access.
pub(super) async fn request_images_once(
    selection: &ImageSelectionArgs,
    access: &ResolvedHubAccess,
    resolve: bool,
) -> Result<Vec<SystemImage>> {
    let client = match access.token.as_deref() {
        Some(token) => HubClient::connect_with_token(&access.origin, token)?,
        None => HubClient::connect_anonymous(&access.origin)?,
    };
    if resolve {
        let response = client
            .call_topology(
                hub_rpc::ResolveImage,
                &ResolveImageRequest {
                    slug: selection.registry.clone(),
                    release: selection.release.clone().unwrap_or_default(),
                    channel: selection.channel.clone().unwrap_or_default(),
                    architecture: selection.architecture.clone().unwrap_or_default(),
                    format: selection.format.clone().unwrap_or_default(),
                    target: selection.target.clone().unwrap_or_default(),
                    package: selection.package.clone().unwrap_or_default(),
                },
            )
            .await?;
        Ok(vec![
            response.image.context("Hub returned no resolved image")?,
        ])
    } else {
        let mut pagination = ImagePagination::default();
        let mut page_token = String::new();
        loop {
            let response = client
                .call_topology(
                    hub_rpc::ListImages,
                    &ListImagesRequest {
                        slug: selection.registry.clone(),
                        release: selection.release.clone().unwrap_or_default(),
                        channel: selection.channel.clone().unwrap_or_default(),
                        architecture: selection.architecture.clone().unwrap_or_default(),
                        format: selection.format.clone().unwrap_or_default(),
                        target: selection.target.clone().unwrap_or_default(),
                        page_size: IMAGE_PAGE_SIZE,
                        page_token,
                        package: selection.package.clone().unwrap_or_default(),
                    },
                )
                .await?;
            match pagination.accept(response.images, response.next_page_token)? {
                Some(next) => page_token = next,
                None => return Ok(pagination.images),
            }
        }
    }
}

#[derive(Default)]
pub(super) struct ImagePagination {
    pub(super) images: Vec<SystemImage>,
    seen_tokens: BTreeSet<String>,
    pages: usize,
}

impl ImagePagination {
    pub(super) fn accept(
        &mut self,
        page: Vec<SystemImage>,
        next_page_token: String,
    ) -> Result<Option<String>> {
        self.pages = self
            .pages
            .checked_add(1)
            .context("image page count overflow")?;
        if self.pages > MAX_IMAGE_PAGES {
            bail!("Hub image listing exceeded the {MAX_IMAGE_PAGES} page safety limit");
        }
        let total = self
            .images
            .len()
            .checked_add(page.len())
            .context("image result count overflow")?;
        if total > MAX_IMAGE_RESULTS {
            bail!("Hub image listing exceeded the {MAX_IMAGE_RESULTS} result safety limit");
        }
        if page.is_empty() && !next_page_token.is_empty() {
            bail!("Hub returned an empty non-terminal image page");
        }
        self.images.extend(page);
        if next_page_token.is_empty() {
            return Ok(None);
        }
        if !self.seen_tokens.insert(next_page_token.clone()) {
            bail!("Hub repeated an image page token");
        }
        Ok(Some(next_page_token))
    }
}

pub(super) async fn resolve_image(
    selection: &ImageSelectionArgs,
    retries: u32,
    activity: &ActivityProgress,
    printer: &Printer,
) -> Result<SystemImage> {
    let hub_access = resolve_hub_access(selection).await?;
    resolve_image_with_access(selection, hub_access.as_ref(), retries, activity, printer).await
}

pub(super) async fn resolve_image_with_access(
    selection: &ImageSelectionArgs,
    hub_access: Option<&ResolvedHubAccess>,
    retries: u32,
    activity: &ActivityProgress,
    printer: &Printer,
) -> Result<SystemImage> {
    let mut images =
        request_images_with_access(selection, hub_access, true, retries, activity, printer).await?;
    images
        .pop()
        .context("no image matches the selected registry and filters")
}
