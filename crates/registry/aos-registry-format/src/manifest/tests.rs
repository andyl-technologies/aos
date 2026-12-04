//! Unit tests for registry manifest and keys.toml parsing.

use super::*;
use crate::stack::StackNode;

const META: &str = r#"
    [registry]
    name = "example"
"#;

#[test]
fn support_policy_parses_and_fails_closed() {
    let src = format!(
        "{META}\n[support.default]\nkind = \"standard\"\nsuperseded_after_trains = 3\n\n[support.trains.\"2026.9\"]\nkind = \"lts\"\nsupported_until = \"2028-09-30\"\n"
    );
    let cfg: RegistryRootConfig = toml::from_str(&src).unwrap();
    let policy = cfg.support.unwrap();
    assert_eq!(policy.default.superseded_after_trains, 3);
    assert_eq!(policy.trains.len(), 1);
    assert_eq!(policy.kind((2026, 9)), crate::support::SupportKind::Lts);
    let absent: RegistryRootConfig = toml::from_str(META).unwrap();
    assert!(absent.support.is_none());
    // An LTS train without an end date is a schema error, not a warning.
    let broken = format!("{META}\n[support.trains.\"2026.9\"]\nkind = \"lts\"\n");
    assert!(toml::from_str::<RegistryRootConfig>(&broken).is_err());
}

#[test]
fn single_endpoint_stack_parses_and_flattens() {
    let src = format!("{META}\n[caches]\nendpoint = \"https://only\"\n");
    let cfg: RegistryRootConfig = toml::from_str(&src).unwrap();
    assert!(matches!(cfg.caches, Some(CachesConfig(_))));
    let entries = cfg.cache_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].url, "https://only");
    assert_eq!(entries[0].priority, 100);
    assert_eq!(
        cfg.cache_stack(),
        Some(StackNode::Endpoint("https://only".into()))
    );
}

#[test]
fn try_stack_flattens_to_descending_priority() {
    let src = format!(
        "{META}\n[caches]\nkind = \"try\"\nmembers = [{{ endpoint = \"https://a\" }}, {{ endpoint = \"https://b\" }}]\n"
    );
    let cfg: RegistryRootConfig = toml::from_str(&src).unwrap();
    let entries = cfg.cache_entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        (entries[0].url.as_str(), entries[0].priority),
        ("https://a", 100)
    );
    assert_eq!(
        (entries[1].url.as_str(), entries[1].priority),
        ("https://b", 99)
    );
    assert!(matches!(cfg.cache_stack(), Some(StackNode::Try(_))));
}

#[test]
fn absent_caches_yields_empty() {
    let cfg: RegistryRootConfig = toml::from_str(META).unwrap();
    assert!(cfg.caches.is_none());
    assert!(cfg.cache_entries().is_empty());
    assert!(cfg.cache_stack().is_none());
}

#[test]
fn array_shaped_caches_are_rejected_at_the_schema_boundary() {
    let source =
        format!("{META}\n[[caches]]\nurl = \"https://removed.example\"\npriority = 100\n");
    assert!(toml::from_str::<RegistryRootConfig>(&source).is_err());
}
