//! Registry identities and release-channel policy.
//!
//! `andyl/main` and `andyl/experimental` are built-in ANDYL registries with
//! fixed security and assurance domains: they differ in key custody,
//! publication infrastructure, and data lifecycle, not in the maturity of the
//! software they carry. Mutable channels classify releases inside a registry;
//! they do not replace that boundary. A destructive experimental-root reset
//! advances the registry identity (`andyl/experimental-v2`,
//! `andyl/experimental-v3`, and so on), so an old image cannot silently accept
//! a replacement out-of-band root.
//!
//! Self-hosted and on-premises AOS Hubs may publish to arbitrary valid
//! `<org>/<registry>` slugs outside the reserved `andyl/` namespace by
//! specifying an explicit [`RegistryTier`] (`production` or `testing`) in their
//! maintainer configuration and release plan. Built-in `andyl/*` tiers are
//! fixed and cannot be overridden or downgraded.
//!
//! Channels have a *kind*: `edge`, `candidate`, or `stable`. A per-train
//! channel such as `stable-2026.3` has kind `stable`; the kind is the prefix
//! before the first `-`. The production tier carries every kind, so the
//! integration stream ships through the same keys and pipeline as supported
//! releases. The testing tier carries only `edge`: it supports direct
//! single-surface experimental publication without requiring a separate staging
//! Hub.

use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::artifact::require_identifier;

/// Supported production registry identity.
pub const MAIN_REGISTRY: &str = "andyl/main";
/// First-epoch experimental registry identity.
pub const EXPERIMENTAL_REGISTRY: &str = "andyl/experimental";

/// Reserved built-in organization slug whose registries have closed fixed tiers.
const BUILTIN_ORG: &str = "andyl";

/// Maximum length of each `<org>` or `<registry>` slug segment.
const MAX_SLUG_SEGMENT_BYTES: usize = 64;

/// Every channel kind, in maturity order.
pub const CHANNEL_KINDS: [&str; 3] = ["edge", "candidate", "stable"];

/// Pipeline assurance attached to a supported registry identity.
///
/// The tier describes the infrastructure behind a registry: key custody,
/// signing thresholds, and publication pipeline. It says nothing about the
/// maturity of a release, which is the channel's job.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryTier {
    /// Hardware-backed custody and strict provenance for every channel,
    /// including `edge`.
    Production,
    /// The experimental build and publication pipeline; carries `edge` only.
    Testing,
}

impl RegistryTier {
    /// Returns the exact public spelling used by contracts and plans.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Testing => "testing",
        }
    }

    /// Returns the channel kinds a registry of this tier may carry.
    ///
    /// Production carries every kind. The experimental registry carries only `edge`, because a
    /// experimental release never graduates and a second candidate or stable stream
    /// on experimental infrastructure would only invite confusion.
    #[must_use]
    pub const fn allowed_channel_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Testing => &["edge"],
            Self::Production => &CHANNEL_KINDS,
        }
    }

    /// Reports whether this tier may publish outputs whose Nix `--check`
    /// repeat build did not prove them byte-identical.
    ///
    /// The testing tier records such outputs in its build evidence and lets
    /// the release proceed so that nondeterministic packages do not block the
    /// experimental pipeline. Production fails closed on any of them.
    #[must_use]
    pub const fn accepts_not_reproduced_outputs(self) -> bool {
        match self {
            Self::Testing => true,
            Self::Production => false,
        }
    }

    /// Returns whether the tier's builds must run the Nix `--check` repeat
    /// build of every planned derivation.
    ///
    /// The testing tier accepts unreproduced outputs, so a repeat build there
    /// produces evidence that cannot change the outcome; it skips the pass
    /// and records every output as not checked. Production runs it and fails
    /// closed on any difference.
    #[must_use]
    pub const fn requires_repeat_build_check(self) -> bool {
        match self {
            Self::Testing => false,
            Self::Production => true,
        }
    }

    /// Returns whether the tier accepts a release whose advisory disposition
    /// still lists unresolved advisories.
    ///
    /// The testing tier records the reviewed advisories in its build
    /// evidence and lets the release proceed, as it does for unreproduced
    /// outputs. Production requires a disposition with none unresolved.
    #[must_use]
    pub const fn accepts_unresolved_advisories(self) -> bool {
        match self {
            Self::Testing => true,
            Self::Production => false,
        }
    }
}

impl std::fmt::Display for RegistryTier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RegistryTier {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "production" => Ok(Self::Production),
            "testing" => Ok(Self::Testing),
            _ => bail!("unknown registry tier '{value}' (expected 'production' or 'testing')"),
        }
    }
}

/// Validated release policy for one exact registry identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistryPolicy {
    tier: RegistryTier,
    root_epoch: u64,
}

impl RegistryPolicy {
    /// Returns the registry's pipeline assurance tier.
    #[must_use]
    pub const fn tier(self) -> RegistryTier {
        self.tier
    }

    /// Returns the out-of-band trust-root epoch.
    #[must_use]
    pub const fn root_epoch(self) -> u64 {
        self.root_epoch
    }

    /// Reports whether every release requires production pipeline assurance.
    #[must_use]
    pub const fn requires_production_assurance(self) -> bool {
        matches!(self.tier, RegistryTier::Production)
    }

    /// Returns the channel kinds this registry may carry.
    #[must_use]
    pub const fn allowed_channel_kinds(self) -> &'static [&'static str] {
        self.tier.allowed_channel_kinds()
    }

    /// Requires every channel name to have a kind this registry carries.
    ///
    /// # Errors
    /// Returns an error for a malformed channel name or a channel kind outside
    /// the tier's closed set, such as `candidate` on `andyl/experimental`.
    pub fn require_release(self, channels: &[String]) -> Result<()> {
        for channel in channels {
            let kind = channel_kind(channel)?;
            if !self.allowed_channel_kinds().contains(&kind) {
                bail!(
                    "channel {channel} ({kind}) is not carried by the {} registry tier",
                    self.tier
                );
            }
        }
        Ok(())
    }
}

/// Returns the kind of a channel name: the prefix before its first `-`.
///
/// # Errors
/// Returns an error for a malformed channel identifier or a kind other than
/// `edge`, `candidate`, or `stable`.
pub fn channel_kind(channel: &str) -> Result<&str> {
    require_identifier(channel, "release channel")?;
    let kind = channel.split_once('-').map_or(channel, |(kind, _)| kind);
    if !CHANNEL_KINDS.contains(&kind) {
        bail!("unsupported release channel kind: {channel}");
    }
    Ok(kind)
}

/// Validates one `<org>` or `<registry>` slug segment.
fn validate_slug_segment(segment: &str, label: &str) -> Result<()> {
    if segment.is_empty() || segment.len() > MAX_SLUG_SEGMENT_BYTES {
        bail!("{label} must be 1..={MAX_SLUG_SEGMENT_BYTES} ASCII bytes");
    }
    let mut bytes = segment.bytes();
    let Some(first) = bytes.next() else {
        bail!("{label} cannot be empty");
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        bail!("{label} must start with a lowercase ASCII letter or digit: {segment}");
    }
    if !bytes.all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
    }) {
        bail!("{label} may contain only lowercase ASCII letters, digits, '-' and '_': {segment}");
    }
    Ok(())
}

/// Validates that `identity` is a canonical `<org>/<registry>` release registry slug.
///
/// The built-in `andyl/` namespace remains strictly closed to `andyl/main`,
/// `andyl/experimental`, and `andyl/experimental-v<N>` (`N >= 2`). Self-hosted
/// organizations outside `andyl/` may use any canonical `<org>/<registry>` slug.
///
/// # Errors
///
/// Returns an error for a malformed slug, an unknown `andyl/*` registry, or a
/// malformed experimental-root epoch.
pub fn validate_registry_identity(identity: &str) -> Result<()> {
    let _ = builtin_registry_policy(identity)?;
    Ok(())
}

/// Validates `identity` and returns its fixed built-in policy, or `None` for a
/// valid self-hosted `<org>/<registry>` outside the reserved `andyl/` namespace.
///
/// # Errors
///
/// Returns an error for a malformed `<org>/<registry>` slug, an unknown
/// `andyl/*` registry, or a malformed experimental-root epoch.
pub fn builtin_registry_policy(identity: &str) -> Result<Option<RegistryPolicy>> {
    if identity == MAIN_REGISTRY {
        return Ok(Some(RegistryPolicy {
            tier: RegistryTier::Production,
            root_epoch: 1,
        }));
    }
    if identity == EXPERIMENTAL_REGISTRY {
        return Ok(Some(RegistryPolicy {
            tier: RegistryTier::Testing,
            root_epoch: 1,
        }));
    }
    if let Some(epoch) = identity.strip_prefix("andyl/experimental-v") {
        if epoch.is_empty()
            || !epoch.bytes().all(|byte| byte.is_ascii_digit())
            || (epoch.len() > 1 && epoch.starts_with('0'))
        {
            bail!("experimental registry epochs must use canonical decimal notation");
        }
        let root_epoch = epoch
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("experimental registry root epoch is malformed"))?;
        if root_epoch < 2 {
            bail!("experimental registry epochs after the first begin at v2");
        }
        return Ok(Some(RegistryPolicy {
            tier: RegistryTier::Testing,
            root_epoch,
        }));
    }

    let Some((org, name)) = identity.split_once('/') else {
        bail!("unsupported AOS release registry: {identity}");
    };
    if name.contains('/') {
        bail!("release registry identity must have exactly one '/': {identity}");
    }
    if org == BUILTIN_ORG {
        bail!("unsupported AOS release registry: {identity}");
    }
    validate_slug_segment(org, "registry organization slug")?;
    validate_slug_segment(name, "registry name slug")?;
    Ok(None)
}

/// Validates and classifies a registry identity using an optional explicit tier.
///
/// Built-in ANDYL registries (`andyl/main`, `andyl/experimental*`) keep their
/// fixed tiers; passing a conflicting `explicit_tier` fails closed so
/// `andyl/main` can never be downgraded. Self-hosted `<org>/<registry>` slugs
/// outside `andyl/` require an explicit `Some(tier)` and fail closed when it is
/// omitted.
///
/// # Errors
///
/// Returns an error for a malformed or unknown `andyl/*` registry, a conflicting
/// explicit tier for a built-in registry, or a self-hosted registry without an
/// explicit tier.
pub fn registry_policy_with_tier(
    identity: &str,
    explicit_tier: Option<RegistryTier>,
) -> Result<RegistryPolicy> {
    if let Some(builtin) = builtin_registry_policy(identity)? {
        if let Some(tier) = explicit_tier
            && tier != builtin.tier
        {
            bail!(
                "built-in registry {identity} has fixed {} tier and cannot use {tier}",
                builtin.tier
            );
        }
        return Ok(builtin);
    }

    let Some(tier) = explicit_tier else {
        bail!(
            "self-hosted registry {identity} requires an explicit registry_tier \
             ('production' or 'testing')"
        );
    };
    Ok(RegistryPolicy {
        tier,
        root_epoch: 1,
    })
}

/// Validates and classifies an exact signed built-in registry identity.
///
/// Equivalent to `registry_policy_with_tier(identity, None)`. Built-in ANDYL
/// registries resolve to their fixed tiers; self-hosted registries fail closed
/// here unless classified through [`registry_policy_with_tier`].
///
/// # Errors
///
/// Returns an error for an unknown registry, a malformed experimental-root
/// epoch, or a self-hosted registry without an explicit tier.
pub fn registry_policy(identity: &str) -> Result<RegistryPolicy> {
    registry_policy_with_tier(identity, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testing_carries_edge_only_and_production_carries_every_kind() {
        for registry in [EXPERIMENTAL_REGISTRY, "andyl/experimental-v2"] {
            let policy = registry_policy(registry).unwrap();
            assert!(!policy.requires_production_assurance());
            assert!(policy.require_release(&["edge".into()]).is_ok());
            assert!(policy.require_release(&["candidate".into()]).is_err());
            assert!(policy.require_release(&["stable".into()]).is_err());
        }

        let main = registry_policy(MAIN_REGISTRY).unwrap();
        assert!(main.requires_production_assurance());
        assert_eq!(main.allowed_channel_kinds(), CHANNEL_KINDS);
        assert!(
            main.require_release(&[
                "edge".into(),
                "candidate".into(),
                "stable".into(),
                "stable-2026.3".into()
            ])
            .is_ok()
        );
        assert!(main.require_release(&["unknown".into()]).is_err());
    }

    #[test]
    fn channel_kind_is_the_prefix_before_the_first_dash() {
        assert_eq!(channel_kind("edge").unwrap(), "edge");
        assert_eq!(channel_kind("stable-2026.3").unwrap(), "stable");
        assert_eq!(channel_kind("candidate-2026.10").unwrap(), "candidate");
        assert!(channel_kind("nightly").is_err());
        assert!(channel_kind("stable 2026").is_err());
        assert!(channel_kind("").is_err());
    }

    #[test]
    fn testing_root_resets_advance_the_registry_identity() {
        assert_eq!(
            registry_policy(EXPERIMENTAL_REGISTRY).unwrap().root_epoch(),
            1
        );
        assert_eq!(
            registry_policy("andyl/experimental-v2")
                .unwrap()
                .root_epoch(),
            2
        );
        assert_eq!(
            registry_policy("andyl/experimental-v19")
                .unwrap()
                .root_epoch(),
            19
        );
        assert!(registry_policy("andyl/experimental-v1").is_err());
        assert!(registry_policy("andyl/experimental-v02").is_err());
        assert!(registry_policy("andyl/experimental-v+2").is_err());
        assert!(registry_policy("andyl/experimental-v+02").is_err());
        assert!(registry_policy("andyl/nightly").is_err());
    }

    #[test]
    fn registry_tier_uses_kebab_case_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&RegistryTier::Production).unwrap(),
            "\"production\""
        );
        let parsed: RegistryTier = serde_json::from_str("\"testing\"").unwrap();
        assert_eq!(parsed, RegistryTier::Testing);
        assert_eq!(
            "production".parse::<RegistryTier>().unwrap(),
            RegistryTier::Production
        );
        assert_eq!(
            "testing".parse::<RegistryTier>().unwrap(),
            RegistryTier::Testing
        );
        assert!("staging".parse::<RegistryTier>().is_err());
    }

    #[test]
    fn self_hosted_registries_require_explicit_tier_and_cannot_downgrade_builtins() {
        // Built-in registries keep fixed tiers and reject conflicting explicit tiers.
        assert_eq!(
            registry_policy_with_tier(MAIN_REGISTRY, Some(RegistryTier::Production))
                .unwrap()
                .tier(),
            RegistryTier::Production
        );
        assert!(registry_policy_with_tier(MAIN_REGISTRY, Some(RegistryTier::Testing)).is_err());
        assert_eq!(
            registry_policy_with_tier(EXPERIMENTAL_REGISTRY, Some(RegistryTier::Testing))
                .unwrap()
                .tier(),
            RegistryTier::Testing
        );
        assert!(
            registry_policy_with_tier(EXPERIMENTAL_REGISTRY, Some(RegistryTier::Production))
                .is_err()
        );

        // Self-hosted slugs fail closed without an explicit tier.
        assert!(registry_policy("acme/experimental").is_err());
        assert!(registry_policy_with_tier("acme/experimental", None).is_err());

        // Self-hosted slugs succeed with an explicit tier and valid syntax.
        let testing =
            registry_policy_with_tier("acme/experimental", Some(RegistryTier::Testing)).unwrap();
        assert_eq!(testing.tier(), RegistryTier::Testing);
        assert_eq!(testing.root_epoch(), 1);
        assert!(testing.require_release(&["edge".into()]).is_ok());
        assert!(testing.require_release(&["stable".into()]).is_err());

        let prod =
            registry_policy_with_tier("my-org/prod_os", Some(RegistryTier::Production)).unwrap();
        assert_eq!(prod.tier(), RegistryTier::Production);
        assert!(prod.require_release(&["stable".into()]).is_ok());

        // Malformed slugs and unknown built-in `andyl/*` names fail closed.
        for invalid in [
            "",
            "acme",
            "acme/",
            "/os",
            "acme/os/extra",
            "Acme/os",
            "acme/OS",
            "-acme/os",
            "acme/-os",
            "acme/os.1",
            "andyl/nightly",
            "andyl/custom",
        ] {
            assert!(validate_registry_identity(invalid).is_err(), "{invalid}");
            assert!(
                registry_policy_with_tier(invalid, Some(RegistryTier::Testing)).is_err(),
                "{invalid}"
            );
        }
    }
}
