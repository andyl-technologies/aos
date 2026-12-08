//! Structured URL and cryptographic source verification rendering.
//!
//! Renders typed URL templates and verification specifications against a closed
//! component-target map while percent-encoding path segments independently so
//! candidate strings cannot alter URL authority or structure.

use std::collections::BTreeMap;

use anyhow::Result;
use url::Url;

use super::SourceVerificationIntent;
use super::validate::validate_artifact_name;
use crate::identity::ComponentId;
use crate::inventory::{
    ComponentVersion, ProjectionField, SourceVerificationSpec, UrlPart, UrlScheme, UrlSegment,
    UrlTemplate,
};

/// Renders a structured source URL with per-segment percent encoding.
///
/// # Errors
///
/// Returns an error when a referenced component is absent or URL construction
/// cannot preserve the fixed HTTPS authority.
pub fn render_url(
    template: &UrlTemplate,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<String> {
    let scheme = match template.scheme {
        UrlScheme::Https => "https",
    };
    let mut url = Url::parse(&format!("{scheme}://{}/", template.authority))?;
    let mut segments = url
        .path_segments_mut()
        .map_err(|()| anyhow::anyhow!("source URL cannot accept path segments"))?;
    segments.pop_if_empty();
    for segment in &template.path {
        let value = render_segment(segment, targets)?;
        segments.push(&value);
    }
    drop(segments);
    Ok(url.to_string())
}

fn render_segment(
    segment: &UrlSegment,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<String> {
    match segment {
        UrlSegment::Literal { value } => Ok(value.clone()),
        UrlSegment::Parts { parts } => {
            let mut value = String::new();
            for part in parts {
                match part {
                    UrlPart::Literal { value: literal } => value.push_str(literal),
                    UrlPart::ComponentField { component, field } => {
                        let target = targets.get(component).ok_or_else(|| {
                            anyhow::anyhow!("URL references an absent component target")
                        })?;
                        value.push_str(match field {
                            ProjectionField::ComparisonVersion => &target.comparison_version,
                            ProjectionField::UpstreamId => &target.upstream_id,
                        });
                    }
                }
            }
            Ok(value)
        }
    }
}

/// Renders a [`SourceVerificationSpec`] into a frozen [`SourceVerificationIntent`].
///
/// # Errors
///
/// Returns an error when any URL template or artifact-name segment references
/// an absent component or produces an unsafe filename.
pub fn render_verification(
    spec: &SourceVerificationSpec,
    targets: &BTreeMap<ComponentId, ComponentVersion>,
) -> Result<SourceVerificationIntent> {
    match spec {
        SourceVerificationSpec::DetachedSshsig {
            signature_url_templates,
            namespace,
            trusted_keys,
        } => Ok(SourceVerificationIntent::DetachedSshsig {
            signature_urls: signature_url_templates
                .iter()
                .map(|template| render_url(template, targets))
                .collect::<Result<Vec<_>>>()?,
            namespace: namespace.clone(),
            trusted_keys: trusted_keys.clone(),
        }),
        SourceVerificationSpec::DetachedEd25519 {
            signature_url_templates,
            trusted_keys,
        } => Ok(SourceVerificationIntent::DetachedEd25519 {
            signature_urls: signature_url_templates
                .iter()
                .map(|template| render_url(template, targets))
                .collect::<Result<Vec<_>>>()?,
            trusted_keys: trusted_keys.clone(),
        }),
        SourceVerificationSpec::DetachedOpenpgp {
            signature_url_templates,
            keyring_path,
        } => Ok(SourceVerificationIntent::DetachedOpenpgp {
            signature_urls: signature_url_templates
                .iter()
                .map(|template| render_url(template, targets))
                .collect::<Result<Vec<_>>>()?,
            keyring_path: keyring_path.clone(),
        }),
        SourceVerificationSpec::SignedSha256Sums {
            manifest_url_templates,
            signature_url_templates,
            signature_format,
            namespace,
            trusted_keys,
            keyring_path,
            artifact_name,
        } => {
            let rendered_name = artifact_name
                .as_ref()
                .map(|segment| render_segment(segment, targets))
                .transpose()?;
            if let Some(name) = &rendered_name {
                validate_artifact_name(name)?;
            }
            Ok(SourceVerificationIntent::SignedSha256Sums {
                manifest_urls: manifest_url_templates
                    .iter()
                    .map(|template| render_url(template, targets))
                    .collect::<Result<Vec<_>>>()?,
                signature_urls: signature_url_templates
                    .iter()
                    .map(|template| render_url(template, targets))
                    .collect::<Result<Vec<_>>>()?,
                signature_format: *signature_format,
                namespace: namespace.clone(),
                trusted_keys: trusted_keys.clone(),
                keyring_path: keyring_path.clone(),
                artifact_name: rendered_name,
            })
        }
    }
}
