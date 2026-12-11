//! Unit tests for TUF catalog metadata verification and policy checks.

use std::collections::BTreeMap;

use aos_registry_format::tuf::{
    ROLE_ROOT, ROLE_SNAPSHOT, ROLE_TARGETS, ROLE_TIMESTAMP, TufKey, TufRoleSpec,
};

use crate::sshkey::Ed25519Keypair;

use super::{validate_root_policy, validate_root_policy_for_registry};

fn roles(key_id: &str) -> BTreeMap<String, TufRoleSpec> {
    [ROLE_ROOT, ROLE_TARGETS, ROLE_SNAPSHOT, ROLE_TIMESTAMP]
        .into_iter()
        .map(|role| {
            (
                role.to_owned(),
                TufRoleSpec {
                    key_ids: vec![key_id.to_owned()],
                    threshold: 1,
                },
            )
        })
        .collect()
}

#[test]
fn root_policy_normalizes_key_material_and_registry_identity() {
    let first = Ed25519Keypair::from_seed([1; 32]);
    let second = Ed25519Keypair::from_seed([2; 32]);
    let valid = BTreeMap::from([
        (
            "key-a".to_owned(),
            TufKey {
                key: first.trust_key_line("core"),
            },
        ),
        (
            "key-b".to_owned(),
            TufKey {
                key: second.trust_key_line("core"),
            },
        ),
    ]);
    assert!(validate_root_policy_for_registry(&valid, &roles("key-a"), "core").is_ok());

    let aliased = BTreeMap::from([
        (
            "key-a".to_owned(),
            TufKey {
                key: first.trust_key_line("core"),
            },
        ),
        (
            "key-b".to_owned(),
            TufKey {
                key: first.trust_key_line("alias"),
            },
        ),
    ]);
    assert!(validate_root_policy(&aliased, &roles("key-a")).is_err());
}
