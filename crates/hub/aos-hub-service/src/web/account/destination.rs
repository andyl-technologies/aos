//! Describes, in words, where someone goes after signing in.
//!
//! The destination arrives in a link that anyone can craft. Handlers already
//! restrict it to this Hub. This module also refuses to repeat free text from
//! it, so a crafted link cannot place its own message on the sign-in page.

/// Describes a validated return path, or `None` for the home page.
///
/// The phrase completes "After you sign in, you'll go to ...".
pub(crate) fn describe(next: &str) -> Option<String> {
    let path = next.split(['?', '#']).next().unwrap_or(next);
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();

    let phrase = match segments.as_slice() {
        [] => return None,
        ["activate"] => "the command-line sign-in you started".to_string(),
        ["-", "account", "passkeys", ..] => "your passkeys".to_string(),
        ["-", "account", ..] => "your account".to_string(),
        ["-", "instance", ..] => "this Hub's settings".to_string(),
        ["-", "orgs", ..] => "your organizations".to_string(),
        ["-", "org", org, "invitations", "accept"] if is_name(org) => {
            format!("your invitation to {org}")
        }
        ["-", "org", org, ..] if is_name(org) => format!("the organization {org}"),
        [registry @ .., "-", "settings"] | [registry @ .., "-", "settings", _]
            if is_path(registry) =>
        {
            format!("the settings for {}", registry.join("/"))
        }
        [registry @ ..] if registry.len() <= 2 && is_path(registry) => registry.join("/"),
        _ => "the page you were opening".to_string(),
    };
    Some(phrase)
}

fn is_path(segments: &[&str]) -> bool {
    !segments.is_empty() && segments.iter().all(|segment| is_name(segment))
}

/// Accepts only text that can be a resource name, never a sentence.
fn is_name(segment: &str) -> bool {
    segment.len() <= 64
        && segment.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte)
        })
        && segment.bytes().any(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::describe;

    #[test]
    fn known_destinations_are_named() {
        assert_eq!(describe("/"), None);
        assert_eq!(
            describe("/activate?user_code=ABCD-EFGH").as_deref(),
            Some("the command-line sign-in you started")
        );
        assert_eq!(
            describe("/-/org/acme/invitations/accept").as_deref(),
            Some("your invitation to acme")
        );
        assert_eq!(
            describe("/acme/main/-/settings/tokens").as_deref(),
            Some("the settings for acme/main")
        );
        assert_eq!(describe("/acme/main/").as_deref(), Some("acme/main"));
    }

    #[test]
    fn crafted_text_is_never_repeated() {
        for next in [
            "/-/org/Your account is locked, call 555-0199",
            "/Call%20555-0199",
            "/a/-/settings/x/y/z",
        ] {
            assert_eq!(
                describe(next).as_deref(),
                Some("the page you were opening"),
                "{next}"
            );
        }
    }
}
