//! Validation and normalization for route path prefixes and hostnames.

use super::super::placements::surface::Topology;
use crate::web::console::manage::form::Errors;

/// Normalizes a path prefix to the service format: empty for root, or leading
/// slash with no trailing slash.
///
/// # Errors
///
/// Returns an error when the input contains a scheme, invalid characters, or
/// dot/empty path segments.
pub(super) fn normalize_folder(typed: &str) -> Result<String, String> {
    let folder = typed.trim().trim_matches('/');
    if folder.is_empty() {
        return Ok(String::new());
    }
    let sendable = |character: char| {
        character.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@%/".contains(character)
    };
    if folder.contains("://") {
        return Err("Enter only the path prefix (e.g. /packages), not a full URL.".into());
    }
    if folder.contains(['?', '#']) || !folder.chars().all(sendable) {
        return Err("Use letters, numbers, hyphens, and slashes (e.g. /packages/stable).".into());
    }
    if folder
        .split('/')
        .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return Err("Use single slashes without dot segments (e.g. /packages/stable).".into());
    }
    Ok(format!("/{folder}"))
}

/// Validates a path prefix and rejects duplicate route URLs.
pub(super) fn check_folder(
    field: &str,
    typed: &str,
    url: Option<&str>,
    topology: &Topology,
    errors: &mut Errors,
) {
    if let Err(message) = normalize_folder(typed) {
        errors.insert(field.into(), message);
        return;
    }
    let taken = url.is_some_and(|url| {
        topology
            .routes
            .iter()
            .any(|route| same_address(&route.canonical_rendered_url, url))
    });
    if taken {
        errors.insert(
            field.into(),
            format!(
                "Route already exists for {}. Choose another path prefix or edit the existing route.",
                topology.surface.slug
            ),
        );
    }
}

/// Compares route URLs ignoring trailing slashes.
fn same_address(left: &str, right: &str) -> bool {
    left.trim_end_matches('/') == right.trim_end_matches('/')
}

/// Normalizes a hostname for case-insensitive comparison.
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
