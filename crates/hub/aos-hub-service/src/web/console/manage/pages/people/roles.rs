//! Roles, explained by what they let people do.

use aos_hub_model::domain::iam::{self, Role};
use maud::{Html, html};

use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field};
use crate::web::console::manage::ui;

/// One role in the words people use for it.
struct RoleInfo {
    role: Role,
    label: &'static str,
    about: &'static str,
}

/// Every role, ordered Viewer → Owner consistently across all scopes.
const ROLES: &[RoleInfo] = &[
    RoleInfo {
        role: Role::Viewer,
        label: "Viewer",
        about: "Read-only access.",
    },
    RoleInfo {
        role: Role::Developer,
        label: "Developer",
        about: "Read, download, own tokens, and security scans.",
    },
    RoleInfo {
        role: Role::Maintainer,
        label: "Maintainer",
        about: "Publish releases, advance channels, and manage signing keys.",
    },
    RoleInfo {
        role: Role::Admin,
        label: "Admin",
        about: "Settings, storage, and members. Cannot publish or manage signing keys.",
    },
    RoleInfo {
        role: Role::Owner,
        label: "Owner",
        about: "Full control, including owners, SSO, and deletion.",
    },
];

/// Capabilities that distinguish roles, paired with the governing permission.
const ABILITIES: &[(&str, &str)] = &[
    ("View and download", "read"),
    ("Create own tokens", "tokens.self"),
    ("Run security scans", "assessment.scan"),
    ("Publish releases and cache objects", "publish"),
    ("Advance channels", "channel.advance"),
    ("Manage signing keys", "keys.manage"),
    (
        "Configure registries, caches, and storage",
        "registry.configure",
    ),
    ("Manage storage and delivery", "placement.manage"),
    ("Manage members and tokens", "members.manage"),
    ("Read audit log", "audit.read"),
    ("Administer owners, SSO, and deletion", "iam.admin"),
];

/// Names a role.
pub(super) fn label(role: &str) -> &str {
    Role::parse(role)
        .and_then(|parsed| ROLES.iter().find(|info| info.role == parsed))
        .map_or(role, |info| info.label)
}

/// Explains a role in one sentence.
pub(super) fn about(role: &str) -> &'static str {
    Role::parse(role)
        .and_then(|parsed| ROLES.iter().find(|info| info.role == parsed))
        .map_or("", |info| info.about)
}

fn holds(role: Role, verb: &str) -> bool {
    iam::role_grants(role)
        .iter()
        .any(|permission| permission.as_str() == verb)
}

/// Returns whether the viewer may give `role` to someone.
///
/// The service refuses to grant anything the grantor does not hold. That rules
/// out more than rank: an admin cannot make a maintainer, who may publish.
fn may_grant(role: Role, allows: impl Fn(&str) -> bool) -> bool {
    iam::role_grants(role)
        .iter()
        .all(|permission| allows(permission.as_str()))
}

/// Offers the roles the viewer may give, ordered Viewer → Owner.
pub(super) fn field(cx: &Cx, current: &str) -> Field {
    let choices = ROLES
        .iter()
        .filter(|info| may_grant(info.role, |verb| cx.allows(verb)))
        .map(|info| Choice::new(info.role.as_str(), info.label).about(info.about))
        .collect();
    let value = if current.is_empty() {
        Role::Viewer.as_str()
    } else {
        current
    };
    Field::cards("role", "Role", choices)
        .value(value)
        .required()
}

/// Renders the shared collapsed role-permission reference.
pub(super) fn reference() -> Html {
    let headers: Vec<&str> = std::iter::once("Capability")
        .chain(ROLES.iter().map(|info| info.label))
        .collect();
    let rows: Vec<Vec<Html>> = ABILITIES
        .iter()
        .map(|(ability, verb)| {
            std::iter::once(html! { (ability) })
                .chain(ROLES.iter().map(|info| {
                    if holds(info.role, verb) {
                        html! { span aria-hidden="true" { "✓" } span.sr-only { "Yes" } }
                    } else {
                        html! { span.dim { span aria-hidden="true" { "–" } span.sr-only { "No" } } }
                    }
                }))
                .collect()
        })
        .collect();
    html! {
        details.technical {
            summary { "Role permissions" }
            (ui::table("Role permissions", &headers, &rows, html! {}))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_descriptions_match_what_the_service_grants() {
        for (role, verb, expected) in [
            (Role::Owner, "iam.admin", true),
            (Role::Admin, "publish", false),
            (Role::Admin, "keys.manage", false),
            (Role::Admin, "members.manage", true),
            (Role::Maintainer, "publish", true),
            (Role::Maintainer, "keys.manage", true),
            (Role::Maintainer, "members.manage", false),
            (Role::Maintainer, "registry.configure", false),
            (Role::Developer, "publish", false),
            (Role::Developer, "tokens.self", true),
            (Role::Viewer, "read", true),
            (Role::Viewer, "tokens.self", false),
        ] {
            assert_eq!(holds(role, verb), expected, "{} {verb}", role.as_str());
        }
    }

    #[test]
    fn an_admin_cannot_offer_roles_that_may_publish() {
        let admin = |verb: &str| holds(Role::Admin, verb);
        assert!(may_grant(Role::Admin, admin));
        assert!(may_grant(Role::Viewer, admin));
        assert!(!may_grant(Role::Owner, admin));
        assert!(!may_grant(Role::Maintainer, admin));
    }

    #[test]
    fn every_ability_is_a_known_permission() {
        for (ability, verb) in ABILITIES {
            assert!(holds(Role::Owner, verb), "{ability}: unknown verb {verb}");
        }
    }
}
