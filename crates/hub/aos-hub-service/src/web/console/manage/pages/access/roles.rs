//! Membership roles, explained by what they let someone do.
//!
//! Every description derives from the Hub's own role-to-permission table, so
//! the explanation can't drift from what is enforced.

use aos_hub_model::domain::Permission;
pub(super) use aos_hub_model::domain::Role;
use aos_hub_model::domain::iam::role_grants;
use maud::{Html, html};

use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::ui;

/// Roles from least to most access, in the order they are offered.
const ROLES: &[Role] = &[
    Role::Viewer,
    Role::Developer,
    Role::Maintainer,
    Role::Admin,
    Role::Owner,
];

/// Capabilities that tell the roles apart, each decided by one permission.
const CAPABILITIES: &[(&str, Permission)] = &[
    ("View and download", Permission::Read),
    ("Create their own access tokens", Permission::TokensSelf),
    ("Start security scans", Permission::AssessmentScan),
    ("Publish releases and cache objects", Permission::Publish),
    ("Move releases through channels", Permission::ChannelAdvance),
    ("Manage signing keys", Permission::KeysManage),
    (
        "Change settings, storage, and delivery",
        Permission::RegistryConfigure,
    ),
    (
        "Manage access and everyone's tokens",
        Permission::MembersManage,
    ),
    ("Administer owners and sign-in", Permission::IamAdmin),
];

/// Names a stored role for people.
pub(super) fn label(role: &str) -> &str {
    match Role::parse(role) {
        Some(Role::Owner) => "Owner",
        Some(Role::Admin) => "Admin",
        Some(Role::Maintainer) => "Maintainer",
        Some(Role::Developer) => "Developer",
        Some(Role::Viewer) => "Viewer",
        None if role.is_empty() => "No access",
        None => role,
    }
}

/// Says what a role is for.
fn about(role: Role) -> &'static str {
    match role {
        Role::Owner => "Full control, including who else is an owner.",
        Role::Admin => {
            "Manages settings, storage, and people. Can't publish or manage signing keys."
        }
        Role::Maintainer => {
            "Publishes releases, moves channels, and manages signing keys. Can't change settings or people."
        }
        Role::Developer => "Views and downloads, creates their own tokens, and starts scans.",
        Role::Viewer => "Views and downloads. Changes nothing.",
    }
}

/// Returns whether a stored role includes a permission.
pub(super) fn includes(role: &str, permission: Permission) -> bool {
    Role::parse(role).is_some_and(|role| role_grants(role).contains(&permission))
}

/// Lists what a stored role can do, for a review.
pub(super) fn abilities(role: &str) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .filter(|(_, permission)| includes(role, *permission))
        .map(|(label, _)| *label)
        .collect()
}

/// Offers the roles the viewer may grant: nobody can hand out a permission
/// they don't hold.
pub(super) fn choices(cx: &Cx) -> Vec<Choice> {
    ROLES
        .iter()
        .filter(|role| {
            role_grants(**role)
                .iter()
                .all(|permission| cx.allows(permission.as_str()))
        })
        .map(|role| Choice::new(role.as_str(), label(role.as_str())).about(about(*role)))
        .collect()
}

/// Compares every role in one table.
pub(super) fn comparison() -> Html {
    let rows: Vec<Vec<Html>> = CAPABILITIES
        .iter()
        .map(|(capability, permission)| {
            std::iter::once(html! { (capability) })
                .chain(ROLES.iter().map(|role| {
                    if role_grants(*role).contains(permission) {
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
            summary { "What each role can do" }
            (ui::table(
                "What each role can do",
                &["Can they…", "Viewer", "Developer", "Maintainer", "Admin", "Owner"],
                &rows,
                html! {},
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions_match_what_the_roles_grant() {
        assert!(!includes("admin", Permission::Publish));
        assert!(!includes("admin", Permission::KeysManage));
        assert!(includes("maintainer", Permission::KeysManage));
        assert!(!includes("maintainer", Permission::RegistryConfigure));
        assert!(includes("developer", Permission::AssessmentScan));
        assert_eq!(abilities("viewer"), ["View and download"]);
        assert_eq!(abilities("owner").len(), CAPABILITIES.len());
    }

    #[test]
    fn an_unknown_role_grants_nothing() {
        assert!(abilities("superuser").is_empty());
        assert_eq!(label(""), "No access");
    }
}
