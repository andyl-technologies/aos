//! Validation helpers for registry names, Git refs, package metadata,
//! attestation records, credential ciphertexts, and sysroot image entries.

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::manifest::{AttestationMeta, FEATURE_NATIVE_PACKAGE_MODULES_V1, SysrootImageEntry};

use super::{
    FEATURE_ATTESTATION_V1, FEATURE_IMAGE_ARTIFACT_CONTRACT_V1, PACKAGE_META_FORMAT, PackageMeta,
};

const SUPPORTED_PACKAGE_FEATURES: &[&str] = &[
    FEATURE_ATTESTATION_V1,
    FEATURE_NATIVE_PACKAGE_MODULES_V1,
    FEATURE_IMAGE_ARTIFACT_CONTRACT_V1,
];

/// Validate a registry name before using it as an on-disk path component.
///
/// Registry names are used for files under `registries.d/`, local clone
/// directories, metadata caches, and trusted-key pins. Keep the accepted
/// syntax intentionally small so command-line input and hand-written config
/// cannot escape those directories.
///
/// # Errors
///
/// Returns an error when `name` is empty or contains any byte outside ASCII
/// letters, digits, `-`, and `_`.
pub fn validate_registry_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("registry name must not be empty");
    }

    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        bail!("invalid registry name '{name}': use only ASCII letters, digits, '-' and '_'");
    }

    Ok(())
}

/// Validate a branch name before using it as a Git ref shorthand.
///
/// Branch names may include slash-separated components such as
/// `feature/host-workflow`, but they are restricted to a small ASCII subset
/// that is valid as a Git branch shorthand and safe to persist in registry
/// configuration.
///
/// # Errors
///
/// Returns an error when `name` is empty, is a reserved Git shorthand, or
/// contains characters or components that are invalid for registry branch
/// references.
pub fn validate_branch_name(name: &str) -> Result<()> {
    validate_git_ref_shorthand(name, "branch name", true)
}

/// Validate a rollout channel name before using it as a Git ref and path.
///
/// Channels are published as a single branch and as static partition files
/// under `channels/<name>/`, so channel names are limited to one safe ref
/// segment.
///
/// # Errors
///
/// Returns an error when `name` is empty, contains `/`, is a reserved Git
/// shorthand, or contains characters or components that are invalid for
/// registry channel references.
pub fn validate_channel_name(name: &str) -> Result<()> {
    crate::channel::validate_channel_name(name)
}

/// Validate an exact Git commit object id.
///
/// Registry commit tracking is persisted in config and passed to `git fetch`.
/// Accept full SHA-1 and SHA-256 object IDs only so abbreviated names,
/// refnames, and ref expressions cannot be confused with exact commits.
///
/// # Errors
///
/// Returns an error when `hash` is not exactly 40 or 64 lowercase hexadecimal digits.
pub fn validate_commit_hash(hash: &str) -> Result<()> {
    if aos_core::digest::is_lower_hex_len(hash, 40) || aos_core::digest::is_lower_hex_len(hash, 64)
    {
        return Ok(());
    }

    bail!("invalid commit hash '{hash}': expected 40 or 64 lowercase hexadecimal digits")
}

fn validate_git_ref_shorthand(name: &str, kind: &str, allow_slash: bool) -> Result<()> {
    if name.is_empty() {
        bail!("invalid {kind}: must not be empty");
    }

    let invalid_shape = name == "@"
        || name == "HEAD"
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.starts_with("refs/")
        || name.contains("..")
        || name.contains("@{")
        || name.contains("//");

    if invalid_shape {
        bail!("invalid {kind} '{name}': use a safe Git ref shorthand");
    }

    if !allow_slash && name.contains('/') {
        bail!("invalid {kind} '{name}': use a single safe Git ref segment");
    }

    for component in name.split('/') {
        if component.starts_with('.') || component.ends_with(".lock") {
            bail!("invalid {kind} '{name}': use safe Git ref components");
        }
    }

    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/'))
    {
        bail!("invalid {kind} '{name}': use only ASCII letters, digits, '.', '_', '-', and '/'");
    }

    Ok(())
}

/// Validate a platform/system name before using it as a package TOML key.
///
/// Platform names become keys under `[versions.platforms]`, for example
/// `x86_64-linux` or `aarch64-darwin`. Keep the accepted syntax to common Nix
/// system names so command-line input cannot inject TOML structure or create
/// ambiguous metadata.
///
/// # Errors
///
/// Returns an error when `name` is empty or contains any byte outside ASCII
/// letters, digits, `_`, and `-`.
pub fn validate_platform_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("platform name must not be empty");
    }

    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        bail!("invalid platform name '{name}': use only ASCII letters, digits, '_' and '-'");
    }

    Ok(())
}

/// Validate a Git branch or tag name before passing it to Git commands.
///
/// APR maintainer commands accept branch names such as `release/2026.06`
/// and tag names such as `1.2.3`, but the names must still be safe Git
/// refname shorthand. This keeps the accepted syntax to a small ASCII
/// subset that covers semver tags, rollout channels, and slash-separated
/// maintainer refs while rejecting values that would be ambiguous at
/// command boundaries.
///
/// # Errors
///
/// Returns an error when `name` is empty, is a reserved Git shorthand, starts
/// with `-`, contains a path separator pattern that cannot be a Git ref,
/// contains ref-expression syntax, or contains characters outside the safe
/// shorthand set.
pub fn validate_git_ref_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("git ref name must not be empty");
    }

    if name.starts_with('-') {
        bail!("invalid git ref name '{name}': must not start with '-'");
    }

    if name == "@"
        || name == "HEAD"
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.starts_with("refs/")
        || name.contains("//")
        || name.contains("..")
        || name.contains("@{")
    {
        bail!("invalid git ref name '{name}'");
    }

    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/' | '+'))
    {
        bail!("invalid git ref name '{name}'");
    }

    for component in name.split('/') {
        if component.is_empty() || component.starts_with('.') || component.ends_with(".lock") {
            bail!("invalid git ref name '{name}'");
        }
    }

    Ok(())
}

/// Validate that a package metadata entry can be safely consumed.
///
/// # Errors
///
/// Returns an error when the entry requires a newer format, names an
/// unsupported feature, uses authenticated metadata without declaring its
/// feature gate, names invalid package requirements, or requests
/// `CAP_SYS_MODULE` inside the workload instead of using the host-fulfilled
/// `kernel-modules` permission.
pub fn validate_supported_package_meta(meta: &PackageMeta) -> Result<()> {
    let supported_features = supported_package_features()?;
    let supported_features = supported_features
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();

    validate_supported_package_meta_with(meta, PACKAGE_META_FORMAT, &supported_features)
}

/// Returns the package features understood by the current registry reader.
///
/// # Errors
///
/// Returns an error if supported feature discovery fails.
pub fn supported_package_features() -> Result<Vec<String>> {
    Ok(SUPPORTED_PACKAGE_FEATURES
        .iter()
        .map(|feature| (*feature).to_owned())
        .collect())
}

/// Validate a package metadata entry against an explicit format/feature set.
///
/// This helper models older clients in tests: a client that supports the
/// common gate fields but lacks the named feature must refuse the entry before
/// it can silently ignore privilege metadata.
///
/// # Errors
///
/// Returns an error when [`validate_supported_package_meta`] would reject the
/// entry for the supplied capabilities.
pub fn validate_supported_package_meta_with(
    meta: &PackageMeta,
    supported_format: u32,
    supported_features: &[&str],
) -> Result<()> {
    crate::native_dependencies::check_version_requirement(
        &meta.version,
        meta.version_requirement.as_deref(),
    )?;
    crate::native_dependencies::check_resolution_metadata(
        meta.os_version.as_deref(),
        &meta.module_dependencies,
    )?;
    if (meta.version_requirement.is_some()
        || meta.os_version.is_some()
        || !meta.module_dependencies.is_empty())
        && meta.deployment.is_none()
    {
        bail!("native resolution catalog lacks an authenticated deployment document");
    }
    if let Some(min_format) = meta.min_format
        && min_format > supported_format
    {
        bail!(
            "package '{}' requires package metadata format {min_format}, but this apm supports {supported_format}",
            meta.name
        );
    }

    for feature in &meta.requires_features {
        if !supported_features.contains(&feature.as_str()) {
            bail!(
                "package '{}' requires unsupported registry feature '{feature}'",
                meta.name
            );
        }
    }

    if !meta.attestation.is_empty() {
        require_feature(meta, FEATURE_ATTESTATION_V1)?;
        validate_attestation_meta(&meta.attestation)
            .with_context(|| format!("invalid attestation metadata for '{}'", meta.name))?;
    }
    let native_feature = meta
        .requires_features
        .iter()
        .any(|feature| feature == FEATURE_NATIVE_PACKAGE_MODULES_V1);
    if (native_feature || meta.module_documentation.is_some() || meta.qualification.is_some())
        && meta.deployment.is_none()
    {
        bail!("native package metadata is missing its deployment envelope");
    }
    for artifact in [
        &meta.deployment,
        &meta.module_documentation,
        &meta.qualification,
    ]
    .into_iter()
    .flatten()
    {
        require_feature(meta, FEATURE_NATIVE_PACKAGE_MODULES_V1)?;
        artifact.validate()?;
    }
    if !meta.images.is_empty() {
        require_feature(meta, FEATURE_IMAGE_ARTIFACT_CONTRACT_V1)?;
    }
    for image in &meta.images {
        validate_image_entry(image, &meta.version, &meta.platform)
            .with_context(|| format!("invalid sysroot image metadata for '{}'", meta.name))?;
    }

    Ok(())
}

fn require_feature(meta: &PackageMeta, feature: &str) -> Result<()> {
    if meta
        .requires_features
        .iter()
        .any(|declared| declared == feature)
    {
        return Ok(());
    }

    bail!(
        "package '{}' uses registry feature '{feature}' without declaring it in requires-features",
        meta.name
    )
}

/// Validate runtime integrity, attestation, and provenance metadata.
///
/// # Errors
///
/// Returns an error when root-hash/signature fields are incomplete, hash fields
/// are malformed SHA-256 digests, or registry-served artifact references are
/// unsafe.
pub fn validate_attestation_meta(meta: &AttestationMeta) -> Result<()> {
    if meta.root_hash.is_some() != meta.root_hash_sig.is_some() {
        bail!("attestation root_hash and root_hash_sig must be declared together");
    }
    if meta.measurement.is_some() && meta.root_digest.is_none() && meta.root_hash.is_none() {
        bail!("attestation measurement requires root_digest or root_hash/root_hash_sig");
    }
    if let Some(root_digest) = &meta.root_digest {
        validate_sha256_digest("attestation root_digest", root_digest)?;
    }
    if let Some(root_hash) = &meta.root_hash {
        validate_sha256_digest("attestation root_hash", root_hash)?;
    }
    if let (Some(root_digest), Some(root_hash)) = (&meta.root_digest, &meta.root_hash)
        && canonical_sha256_digest(root_digest) != canonical_sha256_digest(root_hash)
    {
        bail!("attestation root_digest must match root_hash when both are declared");
    }
    if let Some(measurement) = &meta.measurement {
        validate_sha256_digest("attestation measurement", measurement)?;
    }
    if let Some(root_hash_sig) = &meta.root_hash_sig {
        validate_relative_artifact_path("attestation root_hash_sig", root_hash_sig, ".p7s")?;
    }
    if let Some(provenance) = &meta.provenance {
        validate_attestation_provenance_ref(provenance)?;
    }
    Ok(())
}

/// Validate a registry-hosted attestation provenance JSONL reference.
///
/// The package registry cache has reserved top-level trees for package
/// metadata, store-graph records, transport state, and transparency metadata.
/// Provenance statements may use the generated `provenance/` tree or a
/// custom artifact directory, but must not masquerade as those cache-owned
/// trees.
///
/// # Errors
///
/// Returns an error when `path` is not a safe relative `.jsonl` artifact path
/// or targets a cache-owned registry subtree.
pub fn validate_attestation_provenance_ref(path: &str) -> Result<()> {
    validate_relative_artifact_path("attestation provenance", path, ".jsonl")?;
    if matches!(
        Path::new(path).components().next(),
        Some(std::path::Component::Normal(part))
            if matches!(
                part.to_str(),
                Some("packages" | "store" | "repo.git" | "transparency")
            )
    ) {
        bail!("attestation provenance path '{path}' must not target a cache-owned subtree");
    }
    Ok(())
}

fn validate_sha256_digest(kind: &str, digest: &str) -> Result<()> {
    let hex = digest
        .strip_prefix("sha256:")
        .or_else(|| digest.strip_prefix("sha256-"))
        .with_context(|| format!("{kind} must start with sha256: or sha256-"))?;
    let normalized = hex.to_ascii_lowercase();
    if !aos_core::digest::is_lower_hex_len(&normalized, 64) {
        bail!("{kind} must contain a 64-character SHA-256 digest");
    }
    Ok(())
}

fn canonical_sha256_digest(digest: &str) -> Option<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .or_else(|| digest.strip_prefix("sha256-"))?;
    let normalized = hex.to_ascii_lowercase();
    aos_core::digest::is_lower_hex_len(&normalized, 64).then(|| format!("sha256:{normalized}"))
}

fn validate_relative_artifact_path(kind: &str, path: &str, suffix: &str) -> Result<()> {
    if !path.ends_with(suffix) {
        bail!("{kind} path '{path}' must be a relative *{suffix} path");
    }
    validate_relative_artifact_member_path(kind, path)
}

fn validate_relative_artifact_member_path(kind: &str, path: &str) -> Result<()> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        bail!("{kind} path '{path}' must be a relative artifact path");
    }
    if !path.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | '+' | '=' | '@' | '-')
    }) {
        bail!("{kind} path '{path}' contains unsupported characters");
    }
    for component in Path::new(path).components() {
        match component {
            std::path::Component::Normal(part) if !part.is_empty() => {}
            _ => bail!("{kind} path '{path}' must not contain '.', '..', or prefixes"),
        }
    }
    Ok(())
}

fn validate_absolute_path(path: &str, kind: &str) -> Result<()> {
    if Path::new(path).is_absolute() {
        return Ok(());
    }
    bail!("{kind} must be an absolute path: {path}")
}

/// Validates the printable token alphabet used for credential ciphertext.
///
/// # Errors
///
/// Returns an error when the ciphertext is empty or contains unsupported characters.
pub fn validate_credential_ciphertext(ciphertext: &str) -> Result<()> {
    if !ciphertext.is_empty()
        && ciphertext
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '.' | '_' | '-'))
    {
        return Ok(());
    }
    bail!("credential ciphertext contains unsupported characters")
}

pub(super) fn validate_image_entry(
    image: &SysrootImageEntry,
    release: &str,
    platform: &str,
) -> Result<()> {
    if image.format.is_empty()
        || !image
            .format
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        bail!("invalid image format '{}'", image.format);
    }
    validate_absolute_path(&image.store_path, "image store path")?;
    if !(image.nar_hash.starts_with("sha256:") || image.nar_hash.starts_with("sha256-")) {
        bail!("image '{}' has invalid NAR hash", image.store_path);
    }
    if image.delivery.is_release_surface_direct() {
        bail!("package manifest image entry cannot use release-surface direct schema v3");
    }
    image.delivery.validate(&image.format, release, platform)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::manifest::{
        ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageCompression,
        ImageDelivery, ImageStoreReference, ImageTarget, NativeArtifactMeta,
    };

    const HEX_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DIGEST_A: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DIGEST_B: &str =
        "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const VALID_NIX_NAR_HASH: &str = "sha256:0000000000000000000000000000000000000000000000000000";

    fn sample_package_meta() -> PackageMeta {
        PackageMeta {
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            description: "demo package".to_string(),
            homepage: None,
            license: "Apache-2.0".to_string(),
            maintainer: "ops@example.test".to_string(),
            platform: "x86_64-linux".to_string(),
            store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-demo-1.0.0".to_string(),
            named_outputs: BTreeMap::new(),
            nar_hash: VALID_NIX_NAR_HASH.to_string(),
            nar_size: 1024,
            references: Vec::new(),
            source_drv: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-demo.drv".to_string(),
            source_nar_hash: VALID_NIX_NAR_HASH.to_string(),
            closure_size: 1024,
            sysroot: false,
            previous: None,
            images: Vec::new(),
            min_format: None,
            requires_features: Vec::new(),
            deployment: None,
            version_requirement: None,
            os_version: None,
            module_dependencies: Vec::new(),
            module_documentation: None,
            qualification: None,
            attestation: AttestationMeta::default(),
        }
    }

    fn sample_native_artifact() -> NativeArtifactMeta {
        NativeArtifactMeta {
            store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-demo-deploy".to_string(),
            nar_hash: VALID_NIX_NAR_HASH.to_string(),
            nar_size: 256,
            references: Vec::new(),
            document_sha256: DIGEST_A.to_string(),
            document_size: 128,
        }
    }

    fn sample_image_entry() -> SysrootImageEntry {
        SysrootImageEntry {
            format: "qcow2".to_string(),
            store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-server-img".to_string(),
            nar_hash: VALID_NIX_NAR_HASH.to_string(),
            nar_size: 4096,
            delivery: ImageDelivery {
                schema_version: 2,
                release: "1.0.0".to_string(),
                platform: "x86_64-linux".to_string(),
                architecture: "x86_64".to_string(),
                logical_image_id: HEX_A.to_string(),
                logical_disk_sha256: HEX_A.to_string(),
                filename: "server-1.0.0.qcow2".to_string(),
                object_key: String::new(),
                media_type: "application/vnd.aos.disk-image.qcow2".to_string(),
                compression: ImageCompression::None,
                byte_size: 4096,
                sha256: HEX_A.to_string(),
                compatible_targets: vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
                artifact_contract: ImageArtifactContractReference {
                    schema: "aos.image.artifact/v1".to_string(),
                    document: ImageArtifactContractDocumentReference {
                        filename: "artifact.json".to_string(),
                        object_key: String::new(),
                        store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-contract"
                            .to_string(),
                        nar_hash: VALID_NIX_NAR_HASH.to_string(),
                        nar_size: 512,
                        media_type: "application/json".to_string(),
                        byte_size: 512,
                        sha256: HEX_A.to_string(),
                    },
                    artifacts: Some(ImageStoreReference {
                        store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-artifacts"
                            .to_string(),
                        nar_hash: VALID_NIX_NAR_HASH.to_string(),
                        nar_size: 1024,
                    }),
                },
            },
        }
    }

    #[test]
    fn validates_git_ref_branch_and_channel_names() {
        assert!(validate_git_ref_name("1.2.3+build.1").is_ok());
        assert!(validate_git_ref_name("release/2026.06").is_ok());
        assert!(validate_branch_name("feature/host-workflow").is_ok());
        assert!(validate_channel_name("stable").is_ok());

        for bad in [
            "",
            "@",
            "HEAD",
            "-flag",
            "/leading",
            "trailing/",
            "trailing.",
            "refs/heads/main",
            "a..b",
            "a@{0}",
            "a//b",
            "dir/.hidden",
            "dir/branch.lock",
            "bad space",
        ] {
            assert!(
                validate_git_ref_name(bad).is_err(),
                "git ref accepted {bad:?}"
            );
            assert!(
                validate_branch_name(bad).is_err(),
                "branch accepted {bad:?}"
            );
        }

        // Branch names reject '+' while git ref names allow semver build metadata '+'.
        assert!(validate_branch_name("1.2.3+build").is_err());
        // Channel names are single-segment and reject '/'.
        assert!(validate_channel_name("release/stable").is_err());
        assert!(validate_channel_name("").is_err());
    }

    #[test]
    fn validates_supported_package_meta_gates_and_features() {
        let mut meta = sample_package_meta();
        assert!(validate_supported_package_meta(&meta).is_ok());

        // Format gate violation.
        meta.min_format = Some(PACKAGE_META_FORMAT + 1);
        assert!(validate_supported_package_meta(&meta).is_err());
        meta.min_format = Some(PACKAGE_META_FORMAT);
        assert!(validate_supported_package_meta(&meta).is_ok());

        // Unsupported feature declared.
        meta.requires_features = vec!["future-feature-v9".to_string()];
        assert!(validate_supported_package_meta(&meta).is_err());

        // Attestation without declaring FEATURE_ATTESTATION_V1.
        let mut attested = sample_package_meta();
        attested.attestation.root_digest = Some(DIGEST_A.to_string());
        assert!(validate_supported_package_meta(&attested).is_err());
        attested.requires_features = vec![FEATURE_ATTESTATION_V1.to_string()];
        assert!(validate_supported_package_meta(&attested).is_ok());
        // Older client without FEATURE_ATTESTATION_V1 refuses it.
        assert!(validate_supported_package_meta_with(&attested, 1, &[]).is_err());

        // Native resolution metadata without deployment envelope fails.
        let mut native_no_deploy = sample_package_meta();
        native_no_deploy.os_version = Some("^2026.0".to_string());
        assert!(validate_supported_package_meta(&native_no_deploy).is_err());

        // Native feature without deployment fails.
        let mut native_flag_only = sample_package_meta();
        native_flag_only.requires_features = vec![FEATURE_NATIVE_PACKAGE_MODULES_V1.to_string()];
        assert!(validate_supported_package_meta(&native_flag_only).is_err());

        // Deployment without declaring FEATURE_NATIVE_PACKAGE_MODULES_V1 fails.
        let mut deploy_no_flag = sample_package_meta();
        deploy_no_flag.deployment = Some(sample_native_artifact());
        assert!(validate_supported_package_meta(&deploy_no_flag).is_err());
        deploy_no_flag.requires_features = vec![FEATURE_NATIVE_PACKAGE_MODULES_V1.to_string()];
        assert!(validate_supported_package_meta(&deploy_no_flag).is_ok());

        // Images without declaring FEATURE_IMAGE_ARTIFACT_CONTRACT_V1 fails.
        let mut with_image = sample_package_meta();
        with_image.images = vec![sample_image_entry()];
        assert!(validate_supported_package_meta(&with_image).is_err());
        with_image.requires_features = vec![FEATURE_IMAGE_ARTIFACT_CONTRACT_V1.to_string()];
        assert!(validate_supported_package_meta(&with_image).is_ok());
    }

    #[test]
    fn validates_attestation_meta_and_blocks_provenance_traversal() {
        let valid = AttestationMeta {
            root_digest: Some(DIGEST_A.to_string()),
            root_hash: Some(DIGEST_A.replace("sha256:", "sha256-")),
            root_hash_sig: Some("attestations/demo.p7s".to_string()),
            measurement: Some(DIGEST_B.to_string()),
            provenance: Some("provenance/demo-1.0.0.jsonl".to_string()),
        };
        assert!(validate_attestation_meta(&valid).is_ok());

        // root_hash without root_hash_sig (and vice versa).
        let mut missing_sig = valid.clone();
        missing_sig.root_hash_sig = None;
        assert!(validate_attestation_meta(&missing_sig).is_err());

        // measurement without root_digest or root_hash.
        let orphan_measurement = AttestationMeta {
            measurement: Some(DIGEST_B.to_string()),
            ..AttestationMeta::default()
        };
        assert!(validate_attestation_meta(&orphan_measurement).is_err());

        // Conflicting root_digest and root_hash.
        let mut mismatch = valid.clone();
        mismatch.root_hash = Some(DIGEST_B.to_string());
        assert!(validate_attestation_meta(&mismatch).is_err());

        // Bad digest length / prefix.
        let bad_digest = AttestationMeta {
            root_digest: Some("sha256:abcd".to_string()),
            ..AttestationMeta::default()
        };
        assert!(validate_attestation_meta(&bad_digest).is_err());

        // Wrong extension on root_hash_sig.
        let mut bad_sig_ext = valid;
        bad_sig_ext.root_hash_sig = Some("attestations/demo.sig".to_string());
        assert!(validate_attestation_meta(&bad_sig_ext).is_err());

        // Provenance path traversal & reserved subtrees.
        for bad_ref in [
            "",
            "/etc/passwd.jsonl",
            "../escape.jsonl",
            "provenance/../escape.jsonl",
            "./dot.jsonl",
            "provenance\\win.jsonl",
            "provenance/no-ext.json",
            "packages/demo.jsonl",
            "store/hash.jsonl",
            "repo.git/config.jsonl",
            "transparency/log.jsonl",
            "provenance/bad space.jsonl",
        ] {
            assert!(
                validate_attestation_provenance_ref(bad_ref).is_err(),
                "accepted unsafe provenance ref {bad_ref:?}"
            );
        }
    }

    #[test]
    fn validates_credential_ciphertext_alphabet() {
        assert!(validate_credential_ciphertext("YWJjZGVm+/=._-019").is_ok());
        for bad in ["", "has space", "line\nbreak", "dollar$sign", "semi;colon"] {
            assert!(
                validate_credential_ciphertext(bad).is_err(),
                "accepted invalid ciphertext {bad:?}"
            );
        }
    }

    #[test]
    fn validates_image_entry_format_path_and_hash() {
        let valid = sample_image_entry();
        assert!(validate_image_entry(&valid, "1.0.0", "x86_64-linux").is_ok());

        let mut bad_format = valid.clone();
        bad_format.format = "qcow2/bad".to_string();
        assert!(validate_image_entry(&bad_format, "1.0.0", "x86_64-linux").is_err());

        let mut rel_path = valid.clone();
        rel_path.store_path = "relative/store-path".to_string();
        assert!(validate_image_entry(&rel_path, "1.0.0", "x86_64-linux").is_err());

        let mut bad_hash = valid.clone();
        bad_hash.nar_hash = "md5:0123456789".to_string();
        assert!(validate_image_entry(&bad_hash, "1.0.0", "x86_64-linux").is_err());

        // Release/platform mismatch rejected by delivery validation.
        assert!(validate_image_entry(&valid, "2.0.0", "x86_64-linux").is_err());
        assert!(validate_image_entry(&valid, "1.0.0", "aarch64-linux").is_err());
    }
}
