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

/// Every role, from the most to the least powerful.
const ROLES: &[RoleInfo] = &[
    RoleInfo {
        role: Role::Owner,
        label: "Owner",
        about: "Can do everything, including sign-in rules and deleting the organization. Keep at least two.",
    },
    RoleInfo {
        role: Role::Admin,
        label: "Admin",
        about: "Runs the Hub: people, settings, storage, and delivery. Can't publish or manage signing keys.",
    },
    RoleInfo {
        role: Role::Maintainer,
        label: "Maintainer",
        about: "Runs releases: publishes, moves channels, and manages signing keys. Can't manage people or settings.",
    },
    RoleInfo {
        role: Role::Developer,
        label: "Developer",
        about: "Uses everything and sees how it's set up, but can't publish or change it.",
    },
    RoleInfo {
        role: Role::Viewer,
        label: "Viewer",
        about: "Can look at and download things. Nothing else.",
    },
];

/// Abilities that tell the roles apart, with the permission behind each.
const ABILITIES: &[(&str, &str)] = &[
    ("See and download", "read"),
    ("Create access tokens for themselves", "tokens.self"),
    ("Publish releases", "publish"),
    ("Move releases through channels", "channel.advance"),
    ("Manage signing keys", "keys.manage"),
    (
        "Create and configure registries and caches",
        "registry.configure",
    ),
    ("Manage storage and delivery", "placement.manage"),
    ("Manage people", "members.manage"),
    ("Read the audit log", "audit.read"),
    ("Manage sign-in and delete the organization", "iam.admin"),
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

/// Offers the roles the viewer may give, the least powerful by default.
pub(super) fn field(cx: &Cx, current: &str) -> Field {
    let choices = ROLES
        .iter()
        .rev()
        .filter(|info| may_grant(info.role, |verb| cx.allows(verb)))
        .map(|info| Choice::new(info.role.as_str(), info.label).about(info.about))
        .collect();
    let value = if current.is_empty() {
        Role::Viewer.as_str()
    } else {
        current
    };
    Field::cards("role", "Role", choices)
        .hint("Only roles you're allowed to give are listed.")
        .value(value)
        .required()
}

/// Renders which role can do what.
pub(super) fn reference() -> Html {
    let headers: Vec<&str> = std::iter::once("Can")
        .chain(ROLES.iter().map(|info| info.label))
        .collect();
    let rows: Vec<Vec<Html>> = ABILITIES
        .iter()
        .map(|(ability, verb)| {
            std::iter::once(html! { (ability) })
                .chain(ROLES.iter().map(|info| {
                    html! { @if holds(info.role, verb) { "Yes" } @else { span.dim { "No" } } }
                }))
                .collect()
        })
        .collect();
    ui::table("What each role can do", &headers, &rows, html! {})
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
