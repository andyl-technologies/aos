//! Pure cross-target validation, lifecycle, and presentation helpers for
//! registry console workflows.
//!
//! Keeping these rules outside `#[cfg(target_arch = "wasm32")]` ensures both
//! the browser application and native `cargo test` runs execute the exact same
//! publication lifecycle gating, staging state detection, mirror validation,
//! assessment decision/status logic, container presentation helpers, and
//! signing-key rules.

use std::collections::BTreeMap;

use aos_hub_api::{
    ContainerLayer, ContainerPlatform, RegistryMirrorMode, RegistryPublication,
    RegistryPublicationObject, SigningKey, SigningKeyUsage, StagedRelease,
};

use crate::formatting::format_utc_timestamp;

/// Allowed mirror signature policies accepted by the Hub backend.
pub(crate) const MIRROR_SIGNATURE_POLICIES: &[(&str, &str)] = &[
    ("required", "Required"),
    ("allow_unsigned", "Allow unsigned"),
];

/// Allowed assessment disposition decisions accepted by the Hub backend.
pub(crate) const ASSESSMENT_DISPOSITION_DECISIONS: &[(&str, &str)] = &[
    ("not-affected", "Not affected"),
    ("mitigated", "Mitigated"),
    ("accepted-risk", "Accepted risk"),
];

/// Minimum recurring assessment schedule interval in seconds (5 minutes).
pub(crate) const MIN_ASSESSMENT_SCHEDULE_INTERVAL_SECS: i64 = 300;

/// Maximum recurring assessment schedule interval in seconds (30 days).
pub(crate) const MAX_ASSESSMENT_SCHEDULE_INTERVAL_SECS: i64 = 2_592_000;

/// Signing key usage purposes supported on a registry consumer.
pub(crate) const REGISTRY_SIGNING_PURPOSES: &[(&str, &str)] = &[
    ("registry_publication", "Registry publication"),
    ("channel_frontier", "Channel frontier"),
];

/// Returns whether every declared immutable object in `publication` is verified.
///
/// Publications with zero immutable objects satisfy the barrier immediately.
#[must_use]
pub(crate) fn all_immutable_objects_verified(publication: &RegistryPublication) -> bool {
    publication
        .objects
        .iter()
        .filter(|object| object.kind == "immutable")
        .all(|object| object.verified)
}

/// Returns whether `publication` carries declared objects and every one is verified.
#[must_use]
pub(crate) fn all_objects_verified(publication: &RegistryPublication) -> bool {
    !publication.objects.is_empty() && publication.objects.iter().all(|object| object.verified)
}

/// Returns whether an individual publication object can currently accept a file upload.
///
/// Mutable pointers unlock once every immutable object is verified (including
/// when zero immutable objects are declared), even while the publication is
/// still in `"preparing"`, because the backend transitions
/// `"preparing" -> "writing_pointers"` upon the first mutable pointer upload.
#[must_use]
pub(crate) fn publication_object_upload_available(
    publication: &RegistryPublication,
    object: &RegistryPublicationObject,
) -> bool {
    if object.verified {
        return false;
    }
    match object.kind.as_str() {
        "immutable" => publication.state == "preparing",
        "mutable_pointer" => {
            publication.state == "writing_pointers"
                || (publication.state == "preparing" && all_immutable_objects_verified(publication))
        }
        _ => false,
    }
}

/// Returns whether a publication can invoke `CommitRegistryPublication`.
///
/// Permits `"writing_pointers"` publications, reuse-only `"preparing"`
/// publications where all declared objects are already verified, and `"ready"`
/// publications needing an idempotent recovery retry.
#[must_use]
pub(crate) fn publication_can_commit(publication: &RegistryPublication) -> bool {
    match publication.state.as_str() {
        "writing_pointers" | "ready" => true,
        "preparing" => all_objects_verified(publication),
        _ => false,
    }
}

/// Returns whether a publication can be aborted.
#[must_use]
pub(crate) fn publication_can_abort(state: &str) -> bool {
    matches!(state, "preparing" | "writing_pointers")
}

/// Formats an actionable browser error when manifest admission fails, adding
/// explicit guidance for active 15-minute manifest lease conflicts.
#[must_use]
pub(crate) fn format_manifest_admission_error(
    detail: &str,
    lease_expires_at: Option<i64>,
) -> String {
    let lower = detail.to_ascii_lowercase();
    let likely_lease_conflict = lower.contains("lease")
        || lower.contains("admission was refused")
        || lower.contains("precondition");
    if !likely_lease_conflict {
        return detail.to_string();
    }
    match lease_expires_at.filter(|expires| *expires > 0) {
        Some(expires) => format!(
            "{detail}. Another session or tab may hold the active 15-minute manifest lease \
             (expires {}). Wait for the lease window to expire, or resume from the original \
             browser session or `apr` CLI.",
            format_utc_timestamp(expires, "soon"),
        ),
        None => format!(
            "{detail}. Another session or tab may hold the active 15-minute manifest lease. \
             Wait for the active lease window to expire, or resume from the original browser \
             session or `apr` CLI."
        ),
    }
}

/// Returns whether a staged release is in an active state that should auto-poll.
#[must_use]
pub(crate) fn stage_is_active(state: &str) -> bool {
    matches!(state, "draft" | "releasing")
}

/// Returns missing `oci/blobs/*` paths that are absent from the publication object list.
///
/// OCI blobs are pushed through the Distribution endpoint rather than the
/// registry publication object table, so operators must resume with `apr` to
/// upload them.
#[must_use]
pub(crate) fn stage_missing_oci_blobs(
    missing_paths: &[String],
    publication_objects: &[RegistryPublicationObject],
) -> Vec<String> {
    missing_paths
        .iter()
        .filter(|path| {
            path.starts_with("oci/blobs/")
                && !publication_objects
                    .iter()
                    .any(|object| object.path == **path)
        })
        .cloned()
        .collect()
}

/// Explains why a staged release cannot be finalized yet, or returns `None` if it can.
#[must_use]
pub(crate) fn stage_finalize_blocker_reason(stage: &StagedRelease) -> Option<String> {
    let can_finalize = !stage.publication_id.is_empty()
        && (stage.state == "releasing"
            || (stage.state == "ready"
                && stage.missing_paths.is_empty()
                && stage.missing_object_count == 0));
    if can_finalize {
        return None;
    }
    if matches!(stage.state.as_str(), "released" | "discarded") {
        return Some(format!(
            "Stage is already in terminal state '{}'.",
            stage.state
        ));
    }
    if stage.publication_id.is_empty() {
        return Some(
            "No upload session is linked to this candidate yet. Resume with `apr` to open a publication session before publishing."
                .to_string(),
        );
    }
    let missing = stage
        .missing_object_count
        .max(stage.missing_paths.len() as u64);
    if missing > 0 {
        return Some(format!(
            "{missing} object(s) are still missing. Finish uploads and refresh progress before publishing."
        ));
    }
    Some(format!(
        "Stage is in '{}' state; wait for verification to reach 'ready' and refresh progress before publishing.",
        stage.state
    ))
}

/// Normalizes a persisted or empty mirror signature policy to one of the two
/// backend-accepted values (`"required"` or `"allow_unsigned"`).
#[must_use]
pub(crate) fn normalize_mirror_signature_policy(value: &str) -> String {
    match value.trim() {
        "allow_unsigned" => "allow_unsigned".to_string(),
        _ => "required".to_string(),
    }
}

/// Validates a mirror signature policy before planning a mutation.
///
/// # Errors
///
/// Returns an error if `value` is not `"required"` or `"allow_unsigned"`.
pub(crate) fn validate_mirror_signature_policy(value: &str) -> Result<&'static str, String> {
    match value.trim() {
        "required" => Ok("required"),
        "allow_unsigned" => Ok("allow_unsigned"),
        _ => Err("Signature policy must be 'required' or 'allow_unsigned'.".to_string()),
    }
}

/// Computes the mirror sync interval to send to the backend for the selected mode.
///
/// Pull-through mirrors always submit `0` because the backend rejects non-zero
/// intervals for pull-through mode.
///
/// # Errors
///
/// Returns an error for `"full"` mode when `raw_interval` is negative or non-numeric.
pub(crate) fn effective_mirror_interval(mode: &str, raw_interval: &str) -> Result<i64, String> {
    if mode == "pull-through" {
        return Ok(0);
    }
    raw_interval
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|seconds| *seconds >= 0)
        .ok_or_else(|| "Synchronization interval must be a non-negative number".to_string())
}

/// Returns whether a configured mirror mode supports on-demand synchronization.
#[must_use]
pub(crate) fn mirror_supports_manual_sync(mode: i32) -> bool {
    mode != RegistryMirrorMode::PullThrough as i32
}

/// Validates an assessment disposition decision against the three backend values.
///
/// # Errors
///
/// Returns an error for any value outside `not-affected`, `mitigated`, or `accepted-risk`.
pub(crate) fn validate_assessment_decision(value: &str) -> Result<&'static str, String> {
    match value.trim() {
        "not-affected" => Ok("not-affected"),
        "mitigated" => Ok("mitigated"),
        "accepted-risk" => Ok("accepted-risk"),
        _ => Err(
            "Disposition decision must be 'not-affected', 'mitigated', or 'accepted-risk'."
                .to_string(),
        ),
    }
}

/// Builds the selected assessment profiles vector from checkbox booleans.
///
/// # Errors
///
/// Returns an error when neither profile is selected.
pub(crate) fn selected_assessment_profiles(
    updates: bool,
    vulnerabilities: bool,
) -> Result<Vec<String>, String> {
    let mut profiles = Vec::new();
    if updates {
        profiles.push("updates".to_string());
    }
    if vulnerabilities {
        profiles.push("vulnerabilities".to_string());
    }
    if profiles.is_empty() {
        return Err("Select at least one assessment profile (updates or vulnerabilities).".into());
    }
    Ok(profiles)
}

/// Validates a recurring assessment schedule interval within the backend bounds.
///
/// # Errors
///
/// Returns an error when the value is non-numeric or outside `300..=2_592_000`.
pub(crate) fn validate_assessment_schedule_interval(raw: &str) -> Result<i64, String> {
    let seconds = raw
        .trim()
        .parse::<i64>()
        .map_err(|_| "Schedule interval must be an integer number of seconds".to_string())?;
    if !(MIN_ASSESSMENT_SCHEDULE_INTERVAL_SECS..=MAX_ASSESSMENT_SCHEDULE_INTERVAL_SECS)
        .contains(&seconds)
    {
        return Err(format!(
            "Schedule interval must be between {MIN_ASSESSMENT_SCHEDULE_INTERVAL_SECS} and {MAX_ASSESSMENT_SCHEDULE_INTERVAL_SECS} seconds"
        ));
    }
    Ok(seconds)
}

/// Computes the visible status label and positivity flag for an assessment disposition.
#[must_use]
pub(crate) fn disposition_status(
    revoked_at: i64,
    expires_at: i64,
    now_secs: i64,
) -> (&'static str, bool) {
    if revoked_at > 0 {
        ("revoked", false)
    } else if expires_at > 0 && now_secs > 0 && now_secs >= expires_at {
        ("expired", false)
    } else {
        ("active", true)
    }
}

/// Formats CVSS tenths (e.g. `98` -> `"9.8"`, `0` -> `"N/A"`).
#[must_use]
pub(crate) fn format_cvss_tenths(tenths: u32) -> String {
    if tenths == 0 {
        "N/A".to_string()
    } else {
        format!("{}.{}", tenths / 10, tenths % 10)
    }
}

/// Returns whether a container publication state represents a healthy completion.
#[must_use]
pub(crate) fn container_publication_is_positive(state: &str) -> bool {
    state == "ready"
}

/// Formats one OCI platform descriptor as `os/arch[/variant]`, avoiding bare `"/"`.
#[must_use]
pub(crate) fn container_platform_label(platform: &ContainerPlatform) -> String {
    let os = platform.operating_system.trim();
    let arch = platform.architecture.trim();
    let variant = platform.variant.trim();
    if os.is_empty() && arch.is_empty() {
        return "Platform unspecified".to_string();
    }
    let os_display = if os.is_empty() { "unknown" } else { os };
    let arch_display = if arch.is_empty() { "unknown" } else { arch };
    if variant.is_empty() {
        format!("{os_display}/{arch_display}")
    } else {
        format!("{os_display}/{arch_display}/{variant}")
    }
}

/// Formats an optional resolved platform without producing `"Platform: /"`.
#[must_use]
pub(crate) fn container_selected_platform_label(platform: Option<&ContainerPlatform>) -> String {
    match platform {
        Some(value) => container_platform_label(value),
        None => "Not selected (manifest index)".to_string(),
    }
}

/// Builds per-tag copyable pull commands (`aos container pull` and `docker pull`).
#[must_use]
pub(crate) fn container_tag_pull_commands(
    distribution_reference: &str,
    tag: &str,
) -> Vec<(&'static str, String)> {
    let base = distribution_reference
        .trim()
        .split('@')
        .next()
        .unwrap_or_default()
        .trim();
    let tag = tag.trim();
    if base.is_empty() || tag.is_empty() {
        return Vec::new();
    }
    let tagged_ref = format!("{base}:{tag}");
    vec![
        ("AOS", format!("aos container pull {tagged_ref}")),
        ("Docker", format!("docker pull {tagged_ref}")),
    ]
}

/// Validates a manual container tag set or unset request before planning.
///
/// # Errors
///
/// Returns an error if required fields are blank, including requiring both
/// `expected_version` and `expected_digest` when unsetting a tag.
pub(crate) fn validate_manual_tag_mutation(
    is_unset: bool,
    tag: &str,
    target_digest: &str,
    expected_version: &str,
    expected_digest: &str,
) -> Result<(), String> {
    if tag.trim().is_empty() {
        return Err("Tag name is required.".to_string());
    }
    if is_unset {
        if expected_version.trim().is_empty() || expected_digest.trim().is_empty() {
            return Err(
                "Both expected version and expected digest are required to unset a manual tag."
                    .to_string(),
            );
        }
    } else if target_digest.trim().is_empty() {
        return Err("Target digest is required to set a manual tag.".to_string());
    }
    Ok(())
}

/// One platform-attributed group of OCI image layers.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PlatformLayerGroup {
    /// Human-readable platform label (e.g. `linux/amd64` or `Root manifest`).
    pub label: String,
    /// Manifest digest that owns these layers.
    pub manifest_digest: String,
    /// Ordered layers belonging to this manifest.
    pub layers: Vec<ContainerLayer>,
}

/// Groups OCI layers by their owning platform manifest so multi-arch graphs do
/// not flatten `Layer 0, Layer 1, Layer 0, Layer 1` without attribution.
#[must_use]
pub(crate) fn group_layers_by_platform(
    platforms: &[ContainerPlatform],
    layers: &[ContainerLayer],
) -> Vec<PlatformLayerGroup> {
    let platform_labels: BTreeMap<&str, String> = platforms
        .iter()
        .map(|platform| {
            (
                platform.manifest_digest.as_str(),
                container_platform_label(platform),
            )
        })
        .collect();

    let mut groups: Vec<PlatformLayerGroup> = Vec::new();
    let mut index_by_digest: BTreeMap<String, usize> = BTreeMap::new();

    for layer in layers {
        let digest = layer.manifest_digest.clone();
        if let Some(&existing_index) = index_by_digest.get(&digest) {
            groups[existing_index].layers.push(layer.clone());
        } else {
            let label = platform_labels
                .get(digest.as_str())
                .cloned()
                .unwrap_or_else(|| "Root manifest".to_string());
            let next_index = groups.len();
            index_by_digest.insert(digest.clone(), next_index);
            groups.push(PlatformLayerGroup {
                label,
                manifest_digest: digest,
                layers: vec![layer.clone()],
            });
        }
    }

    groups
}

/// Validates a signing key name against the Hub contract (`[A-Za-z0-9._-]`, 1..=64 chars).
///
/// # Errors
///
/// Returns an error if the trimmed name is empty, longer than 64 bytes, or
/// contains characters outside `[A-Za-z0-9._-]`.
pub(crate) fn validate_signing_key_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Signing key name must be between 1 and 64 characters.".to_string());
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(
            "Signing key name may contain only letters, digits, '.', '_', and '-'.".to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Returns whether the signing-usage editor form should be shown.
///
/// Detaching a currently pinned key must remain possible even when every key in
/// scope has already been retired.
#[must_use]
pub(crate) fn signing_usage_editor_visible(
    can_manage: bool,
    has_active_keys: bool,
    has_current_usage: bool,
) -> bool {
    can_manage && (has_active_keys || has_current_usage)
}

/// Resolves the exact `(signing_key_stable_id, signing_key_generation)` pair to
/// submit when updating a consumer's signing usage.
///
/// When `desired_state == "detached"`, always targets the currently pinned
/// key and generation rather than an unrelated active key head.
///
/// # Errors
///
/// Returns an error when detaching without a current usage, or when activating
/// without a selected active key generation.
pub(crate) fn resolve_signing_usage_target(
    desired_state: &str,
    selected_key_id: &str,
    active_keys: &[SigningKey],
    current: Option<&SigningKeyUsage>,
) -> Result<(String, u64), String> {
    if desired_state == "detached" {
        let usage = current
            .ok_or_else(|| "No signing key usage is currently attached to detach.".to_string())?;
        return Ok((
            usage.signing_key_stable_id.clone(),
            usage.signing_key_generation,
        ));
    }

    let key_head = active_keys
        .iter()
        .find(|key| key.stable_id == selected_key_id)
        .ok_or_else(|| "Select an active signing-key generation.".to_string())?;
    let generation = key_head
        .latest_generation
        .as_ref()
        .ok_or_else(|| "The selected key omitted its active generation.".to_string())?;
    Ok((key_head.stable_id.clone(), generation.generation))
}

/// Returns whether a metadata read error indicates a missing indexed publication
/// (NotFound / FailedPrecondition) rather than an auth or server failure (403 / 500).
#[must_use]
pub(crate) fn is_missing_indexed_publication_error(status: Option<u16>, detail: &str) -> bool {
    if matches!(status, Some(404 | 412)) {
        return true;
    }
    if matches!(status, Some(401 | 403) | Some(500..=599)) {
        return false;
    }
    let lower = detail.to_ascii_lowercase();
    lower.contains("not_found")
        || lower.contains("failed_precondition")
        || lower.contains("indexed publication")
}

#[cfg(test)]
mod tests {
    use aos_hub_api::SigningKeyGeneration;

    use super::*;

    fn pub_object(id: i64, kind: &str, verified: bool) -> RegistryPublicationObject {
        RegistryPublicationObject {
            object_id: id,
            path: format!("objects/{id}"),
            sha256: "a".repeat(64),
            byte_size: 16,
            kind: kind.to_string(),
            media_type: "application/octet-stream".to_string(),
            verified,
            ..Default::default()
        }
    }

    #[test]
    fn publication_lifecycle_unlocks_pointers_and_commit_without_deadlock() {
        let imm = pub_object(1, "immutable", false);
        let ptr = pub_object(2, "mutable_pointer", false);
        let mut publication = RegistryPublication {
            publication_id: "pub-1".into(),
            state: "preparing".into(),
            objects: vec![imm.clone(), ptr.clone()],
            ..Default::default()
        };

        assert!(publication_object_upload_available(&publication, &imm));
        assert!(!publication_object_upload_available(&publication, &ptr));
        assert!(!publication_can_commit(&publication));
        assert!(publication_can_abort(&publication.state));

        // Once immutable objects are verified, mutable_pointer unlocks even while still preparing.
        publication.objects[0].verified = true;
        assert!(!publication_object_upload_available(
            &publication,
            &publication.objects[0]
        ));
        assert!(publication_object_upload_available(&publication, &ptr));
        assert!(!publication_can_commit(&publication));

        // Reuse-only preparing publication (all objects already verified) can commit directly.
        publication.objects[1].verified = true;
        assert!(publication_can_commit(&publication));

        // writing_pointers and ready can commit; ready cannot abort.
        publication.state = "writing_pointers".into();
        assert!(publication_can_commit(&publication));
        assert!(publication_can_abort(&publication.state));

        publication.state = "ready".into();
        assert!(publication_can_commit(&publication));
        assert!(!publication_can_abort(&publication.state));

        // Zero-immutable preparing publication unlocks mutable_pointer immediately.
        let pointer_only = RegistryPublication {
            publication_id: "pub-2".into(),
            state: "preparing".into(),
            objects: vec![ptr.clone()],
            ..Default::default()
        };
        assert!(publication_object_upload_available(&pointer_only, &ptr));
        assert!(!publication_can_commit(&pointer_only));
    }

    #[test]
    fn manifest_lease_conflict_guidance_explains_fifteen_minute_window() {
        let msg = format_manifest_admission_error(
            "Publication admission was refused; original progress was preserved",
            Some(1_767_225_600),
        );
        assert!(msg.contains("15-minute manifest lease"));
        assert!(msg.contains("2026-01-01 00:00:00 UTC"));

        let unrelated = format_manifest_admission_error("Invalid manifest JSON", None);
        assert_eq!(unrelated, "Invalid manifest JSON");
    }

    #[test]
    fn staging_active_states_oci_blobs_and_finalize_reasons() {
        assert!(stage_is_active("draft"));
        assert!(stage_is_active("releasing"));
        assert!(!stage_is_active("ready"));
        assert!(!stage_is_active("released"));
        assert!(!stage_is_active("discarded"));
        assert!(!stage_is_active("staging"));
        assert!(!stage_is_active("uploading"));

        let missing = vec![
            "nar/pkg.nar.zst".to_string(),
            "oci/blobs/sha256/abc".to_string(),
            "oci/blobs/sha256/def".to_string(),
        ];
        let pub_objects = vec![RegistryPublicationObject {
            path: "nar/pkg.nar.zst".to_string(),
            ..Default::default()
        }];
        assert_eq!(
            stage_missing_oci_blobs(&missing, &pub_objects),
            vec!["oci/blobs/sha256/abc", "oci/blobs/sha256/def"]
        );

        let mut stage = StagedRelease {
            state: "draft".into(),
            ..Default::default()
        };
        assert!(
            stage_finalize_blocker_reason(&stage)
                .expect("empty publication_id must explain blocker")
                .contains("No upload session")
        );

        stage.publication_id = "pub-1".into();
        stage.missing_object_count = 3;
        assert!(
            stage_finalize_blocker_reason(&stage)
                .expect("missing objects must explain blocker")
                .contains("3 object(s)")
        );

        stage.state = "ready".into();
        stage.missing_object_count = 0;
        assert_eq!(stage_finalize_blocker_reason(&stage), None);
    }

    #[test]
    fn mirror_policy_and_pull_through_rules_match_backend() {
        assert_eq!(normalize_mirror_signature_policy(""), "required");
        assert_eq!(normalize_mirror_signature_policy("optional"), "required");
        assert_eq!(normalize_mirror_signature_policy("disabled"), "required");
        assert_eq!(
            normalize_mirror_signature_policy("allow_unsigned"),
            "allow_unsigned"
        );

        assert_eq!(validate_mirror_signature_policy("required"), Ok("required"));
        assert_eq!(
            validate_mirror_signature_policy("allow_unsigned"),
            Ok("allow_unsigned")
        );
        assert!(validate_mirror_signature_policy("optional").is_err());
        assert!(validate_mirror_signature_policy("disabled").is_err());

        assert_eq!(effective_mirror_interval("pull-through", "3600"), Ok(0));
        assert_eq!(effective_mirror_interval("pull-through", "invalid"), Ok(0));
        assert_eq!(effective_mirror_interval("full", "3600"), Ok(3600));
        assert!(effective_mirror_interval("full", "-5").is_err());

        assert!(mirror_supports_manual_sync(RegistryMirrorMode::Full as i32));
        assert!(!mirror_supports_manual_sync(
            RegistryMirrorMode::PullThrough as i32
        ));
    }

    #[test]
    fn assessment_helpers_validate_decisions_profiles_intervals_and_status() {
        assert_eq!(
            validate_assessment_decision("not-affected"),
            Ok("not-affected")
        );
        assert_eq!(validate_assessment_decision("mitigated"), Ok("mitigated"));
        assert_eq!(
            validate_assessment_decision("accepted-risk"),
            Ok("accepted-risk")
        );
        assert!(validate_assessment_decision("false_positive").is_err());
        assert!(validate_assessment_decision("not_affected").is_err());

        assert_eq!(
            selected_assessment_profiles(true, true),
            Ok(vec!["updates".to_string(), "vulnerabilities".to_string()])
        );
        assert_eq!(
            selected_assessment_profiles(false, true),
            Ok(vec!["vulnerabilities".to_string()])
        );
        assert!(selected_assessment_profiles(false, false).is_err());

        assert_eq!(validate_assessment_schedule_interval("300"), Ok(300));
        assert_eq!(
            validate_assessment_schedule_interval("2592000"),
            Ok(2_592_000)
        );
        assert!(validate_assessment_schedule_interval("299").is_err());
        assert!(validate_assessment_schedule_interval("2592001").is_err());

        assert_eq!(disposition_status(0, 2_000, 1_000), ("active", true));
        assert_eq!(disposition_status(0, 1_000, 1_000), ("expired", false));
        assert_eq!(disposition_status(900, 2_000, 1_000), ("revoked", false));

        assert_eq!(format_cvss_tenths(0), "N/A");
        assert_eq!(format_cvss_tenths(98), "9.8");
    }

    #[test]
    fn container_helpers_fix_badges_platforms_layers_tags_and_unset_cas() {
        assert!(container_publication_is_positive("ready"));
        assert!(!container_publication_is_positive("committed"));
        assert!(!container_publication_is_positive("preparing"));

        assert_eq!(
            container_selected_platform_label(None),
            "Not selected (manifest index)"
        );
        let empty_platform = ContainerPlatform::default();
        assert_eq!(
            container_platform_label(&empty_platform),
            "Platform unspecified"
        );
        let arm = ContainerPlatform {
            operating_system: "linux".into(),
            architecture: "arm64".into(),
            variant: "v8".into(),
            manifest_digest: "sha256:arm".into(),
            ..Default::default()
        };
        assert_eq!(container_platform_label(&arm), "linux/arm64/v8");

        let amd = ContainerPlatform {
            operating_system: "linux".into(),
            architecture: "amd64".into(),
            manifest_digest: "sha256:amd".into(),
            ..Default::default()
        };
        let layers = vec![
            ContainerLayer {
                manifest_digest: "sha256:amd".into(),
                ordinal: 0,
                digest: "sha256:l0".into(),
                ..Default::default()
            },
            ContainerLayer {
                manifest_digest: "sha256:arm".into(),
                ordinal: 0,
                digest: "sha256:l1".into(),
                ..Default::default()
            },
            ContainerLayer {
                manifest_digest: "sha256:amd".into(),
                ordinal: 1,
                digest: "sha256:l2".into(),
                ..Default::default()
            },
        ];
        let grouped = group_layers_by_platform(&[amd, arm], &layers);
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[0].label, "linux/amd64");
        assert_eq!(grouped[0].layers.len(), 2);
        assert_eq!(grouped[1].label, "linux/arm64/v8");
        assert_eq!(grouped[1].layers.len(), 1);

        let commands = container_tag_pull_commands("oci.example.test/org/app@sha256:123", "v1");
        assert_eq!(
            commands,
            vec![
                (
                    "AOS",
                    "aos container pull oci.example.test/org/app:v1".into()
                ),
                ("Docker", "docker pull oci.example.test/org/app:v1".into()),
            ]
        );
        assert!(container_tag_pull_commands("", "v1").is_empty());

        assert!(validate_manual_tag_mutation(true, "latest", "", "", "").is_err());
        assert!(validate_manual_tag_mutation(true, "latest", "", "3", "").is_err());
        assert!(validate_manual_tag_mutation(true, "latest", "", "", "sha256:abc").is_err());
        assert!(validate_manual_tag_mutation(true, "latest", "", "3", "sha256:abc").is_ok());
        assert!(validate_manual_tag_mutation(false, "latest", "", "", "").is_err());
        assert!(validate_manual_tag_mutation(false, "latest", "sha256:abc", "", "").is_ok());
    }

    #[test]
    fn signing_key_validation_and_detach_handle_retired_keys() {
        assert_eq!(
            validate_signing_key_name("  release_key-1.0 ").unwrap(),
            "release_key-1.0"
        );
        assert!(validate_signing_key_name("").is_err());
        assert!(validate_signing_key_name("bad key").is_err());
        assert!(validate_signing_key_name("bad/key").is_err());
        assert!(validate_signing_key_name(&"a".repeat(65)).is_err());

        let current = SigningKeyUsage {
            signing_key_stable_id: "key:retired".into(),
            signing_key_generation: 2,
            state: "active".into(),
            ..Default::default()
        };
        let other_active = SigningKey {
            stable_id: "key:active".into(),
            latest_generation: Some(SigningKeyGeneration {
                generation: 5,
                state: "active".into(),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Detaching with NO active keys still succeeds and targets the currently pinned key.
        assert!(signing_usage_editor_visible(true, false, true));
        assert!(!signing_usage_editor_visible(true, false, false));
        assert_eq!(
            resolve_signing_usage_target("detached", "", &[], Some(&current)),
            Ok(("key:retired".to_string(), 2))
        );
        // Even if another active key is selected, detaching still detaches the pinned key.
        assert_eq!(
            resolve_signing_usage_target(
                "detached",
                "key:active",
                &[other_active.clone()],
                Some(&current)
            ),
            Ok(("key:retired".to_string(), 2))
        );
        // Activating selects the chosen active key head.
        assert_eq!(
            resolve_signing_usage_target("active", "key:active", &[other_active], Some(&current)),
            Ok(("key:active".to_string(), 5))
        );
    }

    #[test]
    fn missing_indexed_publication_hint_excludes_auth_and_server_errors() {
        assert!(is_missing_indexed_publication_error(Some(404), "not found"));
        assert!(is_missing_indexed_publication_error(
            Some(412),
            "failed_precondition"
        ));
        assert!(!is_missing_indexed_publication_error(
            Some(403),
            "permission_denied"
        ));
        assert!(!is_missing_indexed_publication_error(
            Some(500),
            "internal error"
        ));
    }
}
