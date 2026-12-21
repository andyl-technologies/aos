//! Records shared by the page tests.

use aos_hub_db::db::{RegistryRecord, ReleaseRow};

use super::RegistrySetup;
use crate::web::console_render::SessionIndicator;
use crate::web::release_browse::ReleaseContext;

/// An anonymous session indicator for the page-builder tests.
pub(super) fn anon() -> SessionIndicator {
    SessionIndicator::default()
}

pub(super) fn registry() -> RegistryRecord {
    RegistryRecord {
        id: 1,
        stable_id: "registry:00000000000000000000000000000001".into(),
        scope_key: "registry:00000000000000000000000000000001".into(),
        owner_scope_key: "instance".into(),
        slug: "demo".into(),
        trust_keys: vec!["demo:Ed25519:AAAA".into()],
        require_signatures: true,
        org_id: None,
        project_path: String::new(),
        visibility: "public".into(),
        crawl_policy: "allow_all".into(),
        llms_txt_body: None,
        resource_version: 1,
        updated_at: 0,
    }
}

pub(super) fn setup(
    registry: &RegistryRecord,
    url: &str,
    caches: &[(String, u32)],
) -> RegistrySetup {
    RegistrySetup::new(registry, None, Some(url), caches)
}

pub(super) fn release_context(version: &str) -> ReleaseContext {
    ReleaseContext::select(
        vec![ReleaseRow {
            semver: version.into(),
            tag_oid: "a".repeat(40),
            commit_oid: "b".repeat(40),
            signer: Some("alice".into()),
            tagged_at: Some(1),
            pack_present: true,
        }],
        None,
        Some(version),
        false,
    )
    .unwrap()
}
