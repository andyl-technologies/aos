//! What a publication allows in each of its states.

use aos_hub_api::{RegistryPublication, RegistryPublicationObject};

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
            aos_core::time::format_utc_datetime(expires),
        ),
        None => format!(
            "{detail}. Another session or tab may hold the active 15-minute manifest lease. \
             Wait for the active lease window to expire, or resume from the original browser \
             session or `apr` CLI."
        ),
    }
}

#[cfg(test)]
mod tests {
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
}
