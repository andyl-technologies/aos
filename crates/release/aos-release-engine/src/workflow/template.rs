//! `aos maintain release template`: starter canonical JSON payloads.
//!
//! - `template images [--registry R]` emits a starter `--images` JSON array
//!   covering both Linux architectures for `aos maintain release new`.
//! - `template override --kind <...> --reason <TEXT> ...` emits a canonical
//!   `aos.release.profile-override/v1` payload ready to pass directly to
//!   `aos-release-signer sign-evidence`.

use std::io::Write as _;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::artifact::require_identifier;
use aos_release_format::canonical;
use aos_release_format::plan::{ImagePlan, PlatformCell, parse_destination_name};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::profile_override::{PROFILE_OVERRIDE, ProfileOverride};
use aos_release_format::qualification::RolloutRing;
use aos_release_format::qualification::limits::MINIMUM_QUALIFIED_SOAK_SECONDS;
use aos_release_format::qualification::profiles::validate_rings;
use aos_release_format::registry::{
    RegistryTier, registry_policy_with_tier, validate_registry_identity,
};

use crate::options::{
    ReleaseOverrideTemplateKind, ReleaseTemplateCommand, ReleaseTemplateImagesArgs,
    ReleaseTemplateOverrideArgs,
};

/// Dispatches `aos maintain release template {images, override}`.
///
/// # Errors
/// Returns an error when any registry, identifier, soak duration, or ring
/// specification fails validation, or when writing to stdout fails.
pub(super) fn run(command: &ReleaseTemplateCommand, _printer: &Printer) -> Result<()> {
    match command {
        ReleaseTemplateCommand::Images(args) => {
            let images = build_images_template(args)?;
            let pretty = serde_json::to_string_pretty(&images)?;
            println!("{pretty}");
            Ok(())
        }
        ReleaseTemplateCommand::Override(args) => {
            let bytes = build_override_template_bytes(args)?;
            // Write exact canonical JSON bytes with no trailing newline so the
            // redirected file satisfies `aos-release-signer sign-evidence`
            // (`canonical::require_canonical`) verbatim.
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&bytes)?;
            stdout.flush()?;
            Ok(())
        }
    }
}

/// Builds a valid starter `--images` array for `args.registry`.
pub(super) fn build_images_template(args: &ReleaseTemplateImagesArgs) -> Result<Vec<ImagePlan>> {
    let explicit_tier = args
        .tier
        .as_deref()
        .map(str::parse::<RegistryTier>)
        .transpose()?;
    let policy = registry_policy_with_tier(&args.registry, explicit_tier)?;
    let (rule, reason) = match policy.tier() {
        RegistryTier::Testing => (
            "testing-packages-only",
            "starter template: replace with state=\"artifact\" cells when publishing Linux images",
        ),
        RegistryTier::Production => (
            "replace-with-reviewed-image-decision",
            "starter template: replace with reviewed Linux image artifact cells before release",
        ),
    };
    Ok(vec![ImagePlan {
        system_variant: "server".to_owned(),
        platforms: Platform::LINUX
            .into_iter()
            .map(|platform| PlatformCell {
                platform,
                decision: MatrixCell::NotApplicable {
                    rule: rule.to_owned(),
                    reason: reason.to_owned(),
                },
            })
            .collect(),
    }])
}

/// Builds and canonically encodes a validated `aos.release.profile-override/v1` payload.
pub(super) fn build_override_template_bytes(args: &ReleaseTemplateOverrideArgs) -> Result<Vec<u8>> {
    validate_registry_identity(&args.registry)?;
    require_identifier(&args.release_id, "override release id")?;
    require_identifier(&args.authority_id, "override authority id")?;
    parse_destination_name(&args.destination)?;

    let reason = args.reason.trim();
    if reason.is_empty() {
        bail!("--reason must be a non-empty incident reference or justification");
    }

    let approved_at = match &args.approved_at {
        Some(time) => {
            if !aos_core::time::is_valid_utc_rfc3339(time) {
                bail!("--approved-at must be an RFC 3339 UTC timestamp (ending in Z)");
            }
            time.clone()
        }
        None => super::steps::now(),
    };

    let wants_soak = matches!(
        args.kind,
        ReleaseOverrideTemplateKind::Soak | ReleaseOverrideTemplateKind::SoakAndRings
    );
    let wants_rings = matches!(
        args.kind,
        ReleaseOverrideTemplateKind::Rings | ReleaseOverrideTemplateKind::SoakAndRings
    );

    if !wants_soak && args.soak_seconds.is_some() {
        bail!("--soak-seconds is not valid for --kind rings");
    }
    if !wants_rings && !args.rings.is_empty() {
        bail!("--ring is not valid for --kind soak");
    }

    let soak_seconds = if wants_soak {
        let soak = args.soak_seconds.unwrap_or(MINIMUM_QUALIFIED_SOAK_SECONDS);
        if soak < MINIMUM_QUALIFIED_SOAK_SECONDS {
            bail!(
                "--soak-seconds {soak} is below the minimum allowed {MINIMUM_QUALIFIED_SOAK_SECONDS}s (24h)"
            );
        }
        Some(soak)
    } else {
        None
    };

    let rings = if wants_rings {
        let parsed = if args.rings.is_empty() {
            vec![
                RolloutRing {
                    partitions: 32,
                    observe_seconds: 3_600,
                },
                RolloutRing {
                    partitions: 256,
                    observe_seconds: 0,
                },
            ]
        } else {
            args.rings
                .iter()
                .map(|spec| parse_ring_spec(spec))
                .collect::<Result<Vec<_>>>()?
        };
        validate_rings(&parsed)?;
        Some(parsed)
    } else {
        None
    };

    let payload = ProfileOverride {
        schema_version: PROFILE_OVERRIDE.to_owned(),
        registry: args.registry.clone(),
        release_id: args.release_id.clone(),
        destination: args.destination.clone(),
        incident_reference: reason.to_owned(),
        soak_seconds,
        rings,
        authority_id: args.authority_id.clone(),
        approved_at,
    };
    canonical::to_vec(&payload)
}

/// Parses one `PARTITIONS:OBSERVE_SECONDS` ring specification.
fn parse_ring_spec(spec: &str) -> Result<RolloutRing> {
    let (partitions_raw, observe_raw) = spec
        .split_once(':')
        .with_context(|| format!("ring {spec:?} must use PARTITIONS:OBSERVE_SECONDS"))?;
    let partitions: u16 = partitions_raw
        .parse()
        .with_context(|| format!("invalid partition count in ring {spec:?}"))?;
    let observe_seconds: u64 = observe_raw
        .parse()
        .with_context(|| format!("invalid observe_seconds in ring {spec:?}"))?;
    Ok(RolloutRing {
        partitions,
        observe_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images_template_covers_both_linux_platforms_and_parses_cleanly() -> Result<()> {
        for registry in ["andyl/experimental", "andyl/main"] {
            let images = build_images_template(&ReleaseTemplateImagesArgs {
                registry: registry.to_owned(),
                tier: None,
            })?;
            let json = serde_json::to_vec_pretty(&images)?;
            let round_tripped: Vec<ImagePlan> = canonical::from_slice(&json, "images template")?;
            assert_eq!(round_tripped.len(), 1);
            assert_eq!(round_tripped[0].system_variant, "server");
            assert_eq!(round_tripped[0].platforms.len(), 2);
            assert_eq!(
                round_tripped[0].platforms[0].platform,
                Platform::X86_64Linux
            );
            assert_eq!(
                round_tripped[0].platforms[1].platform,
                Platform::Aarch64Linux
            );
        }
        assert!(
            build_images_template(&ReleaseTemplateImagesArgs {
                registry: "unknown/registry".to_owned(),
                tier: None,
            })
            .is_err()
        );
        // Self-hosted registries work when --tier is explicit.
        let self_hosted = build_images_template(&ReleaseTemplateImagesArgs {
            registry: "acme/experimental".to_owned(),
            tier: Some("testing".to_owned()),
        })?;
        assert_eq!(self_hosted.len(), 1);
        Ok(())
    }

    #[test]
    fn override_template_emits_strict_canonical_json_for_sign_evidence() -> Result<()> {
        let bytes = build_override_template_bytes(&ReleaseTemplateOverrideArgs {
            kind: ReleaseOverrideTemplateKind::SoakAndRings,
            reason: "INC-2026-0914".to_owned(),
            registry: "andyl/main".to_owned(),
            release_id: "release-2026.9.1".to_owned(),
            destination: "production/stable".to_owned(),
            authority_id: "release-evidence-v1".to_owned(),
            soak_seconds: Some(86_400),
            rings: vec!["32:3600".to_owned(), "256:0".to_owned()],
            approved_at: Some("2026-09-14T16:00:00Z".to_owned()),
        })?;
        // Must satisfy aos-release-signer sign-evidence's exact canonical check.
        canonical::require_canonical(&bytes, "override template")?;
        let parsed: ProfileOverride = canonical::from_slice(&bytes, "override template")?;
        assert_eq!(parsed.schema_version, PROFILE_OVERRIDE);
        assert_eq!(parsed.incident_reference, "INC-2026-0914");
        assert_eq!(parsed.soak_seconds, Some(86_400));
        assert_eq!(parsed.rings.as_ref().map(Vec::len), Some(2));

        // Below-minimum soak and invalid ring schedules fail closed.
        assert!(
            build_override_template_bytes(&ReleaseTemplateOverrideArgs {
                kind: ReleaseOverrideTemplateKind::Soak,
                reason: "INC-1".to_owned(),
                registry: "andyl/main".to_owned(),
                release_id: "release-2026.9.1".to_owned(),
                destination: "production/stable".to_owned(),
                authority_id: "release-evidence-v1".to_owned(),
                soak_seconds: Some(3600),
                rings: Vec::new(),
                approved_at: Some("2026-09-14T16:00:00Z".to_owned()),
            })
            .is_err()
        );
        Ok(())
    }
}
