//! Rules for the parts of an address people type.

use super::super::placements::surface::Topology;
use crate::web::console::manage::form::Errors;

/// Turns a typed folder into the form the service stores: empty for the top
/// level, or rooted without a trailing slash.
///
/// Slashes around the folder are accepted either way, because nobody should
/// have to remember which ones the service wants.
///
/// # Errors
///
/// Returns a correction for a folder that can't be part of an address.
pub(super) fn normalize_folder(typed: &str) -> Result<String, String> {
    let folder = typed.trim().trim_matches('/');
    if folder.is_empty() {
        return Ok(String::new());
    }
    let sendable = |character: char| {
        character.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@%/".contains(character)
    };
    if folder.contains("://") {
        return Err(
            "Enter only the part after the hostname, like /packages, not the whole address.".into(),
        );
    }
    if folder.contains(['?', '#']) || !folder.chars().all(sendable) {
        return Err(
            "Use letters, numbers, hyphens, and slashes only, like /packages/stable.".into(),
        );
    }
    if folder
        .split('/')
        .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return Err("Separate folder names with single slashes, like /packages/stable.".into());
    }
    Ok(format!("/{folder}"))
}

/// Reports a folder that can't be used, or an address that already exists.
///
/// `address` is the complete result, when enough is known to tell.
pub(super) fn check_folder(
    field: &str,
    typed: &str,
    address: Option<&str>,
    topology: &Topology,
    errors: &mut Errors,
) {
    if let Err(message) = normalize_folder(typed) {
        errors.insert(field.into(), message);
        return;
    }
    let taken = address.is_some_and(|address| {
        topology
            .routes
            .iter()
            .any(|route| same_address(&route.canonical_rendered_url, address))
    });
    if taken {
        errors.insert(
            field.into(),
            format!(
                "{} already has this address. Change that one under Delivery, or use a different folder here.",
                topology.surface.slug
            ),
        );
    }
}

/// Compares addresses the way clients would see them.
fn same_address(left: &str, right: &str) -> bool {
    left.trim_end_matches('/') == right.trim_end_matches('/')
}

/// Normalizes a hostname for comparison.
pub(super) fn normalize_hostname(typed: &str) -> String {
    typed.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::super::super::placements::surface::fixtures::topology;
    use super::super::describe::fixtures::route;
    use super::*;

    #[test]
    fn folders_are_accepted_with_or_without_outer_slashes() {
        for typed in ["packages/stable", "/packages/stable", "/packages/stable/"] {
            assert_eq!(normalize_folder(typed).as_deref(), Ok("/packages/stable"));
        }
        assert_eq!(normalize_folder("/").as_deref(), Ok(""));
    }

    #[test]
    fn folders_that_change_the_address_are_refused() {
        for typed in ["a//b", "a/../b", "a?b", "https://x.example/a", "a b"] {
            assert!(normalize_folder(typed).is_err(), "accepted {typed}");
        }
    }

    #[test]
    fn an_address_can_only_exist_once() {
        let mut state = topology(Vec::new(), "");
        state.routes = vec![route("r", "https://a.example/x", "main")];
        let mut errors = Errors::new();
        check_folder(
            "folder",
            "/x",
            Some("https://a.example/x/"),
            &state,
            &mut errors,
        );
        assert!(errors.contains_key("folder"));
    }
}
