//! The places a role can apply to, by name instead of by identifier.

use maud::{Html, html};

use super::shared;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field};
use crate::web::console::manage::problem::PageError;

/// Kind of the project that stands for the organization's top level.
///
/// Registries there belong to the organization directly, so a role on this
/// project would give access to nothing. It is named in lists but not offered.
const ROOT_PROJECT: &str = "Root project";

/// One place a role can be given on.
#[derive(Clone, Debug)]
pub(in super::super) struct Place {
    /// Immutable key the service identifies the place by.
    pub(in super::super) key: String,
    /// Address people recognize it by.
    pub(in super::super) name: String,
    /// What it is, such as "Registry".
    pub(in super::super) kind: &'static str,
}

/// Every place in the organization, the organization itself first.
pub(in super::super) struct Places(Vec<Place>);

impl Places {
    /// Loads the organization's projects, registries, and caches.
    pub(in super::super) async fn load(cx: &Cx) -> Result<Self, PageError> {
        let organization = cx.organization().await?;
        let (projects, registries, caches) = futures_util::future::join3(
            shared::projects(cx, &organization.slug),
            shared::registries(cx, &organization.slug),
            shared::caches(cx, &organization.authorization_scope_key),
        )
        .await;
        let (projects, registries, caches) = (projects?, registries?, caches?);
        let mut places = vec![Place {
            key: organization.authorization_scope_key.clone(),
            name: organization.slug.clone(),
            kind: "Whole organization",
        }];
        for project in projects {
            places.push(if project.path.is_empty() {
                Place {
                    key: project.authorization_scope_key,
                    name: project.name,
                    kind: ROOT_PROJECT,
                }
            } else {
                Place {
                    key: project.authorization_scope_key,
                    name: format!("{}/{}", organization.slug, project.path),
                    kind: "Project",
                }
            });
        }
        for registry in registries {
            places.push(Place {
                key: registry.authorization_scope_key,
                name: registry.slug,
                kind: "Registry",
            });
        }
        for cache in caches {
            places.push(Place {
                key: cache.authorization_scope_key,
                name: cache.slug,
                kind: "Cache",
            });
        }
        Ok(Self(places))
    }

    /// Returns the key of the whole organization.
    pub(in super::super) fn organization_key(&self) -> &str {
        self.0.first().map_or("", |place| place.key.as_str())
    }

    /// Finds a place by key.
    pub(in super::super) fn find(&self, key: &str) -> Option<&Place> {
        self.0.iter().find(|place| place.key == key)
    }

    /// Finds a selected place, or the whole organization when none is selected.
    pub(in super::super) fn selected(&self, key: &str) -> Result<&Place, PageError> {
        if key.is_empty() {
            self.0.first().ok_or(PageError::NotFound)
        } else {
            self.find(key).ok_or(PageError::NotFound)
        }
    }

    /// Describes a place in a sentence, such as "the registry acme/tools".
    pub(in super::super) fn describe(&self, key: &str) -> String {
        match self.find(key) {
            Some(_) if key == self.organization_key() => "the whole organization".to_string(),
            Some(place) => format!("the {} {}", place.kind.to_lowercase(), place.name),
            // Invitations outlive the registry or project they were made for.
            None => "something that no longer exists".to_string(),
        }
    }

    fn offered(&self) -> impl Iterator<Item = &Place> {
        self.0.iter().filter(|place| place.kind != ROOT_PROJECT)
    }

    /// Asks where a role should apply.
    pub(in super::super) fn field(&self) -> Field {
        let choices = self
            .offered()
            .map(|place| Choice::new(&place.key, &place.name).about(place.kind))
            .collect();
        Field::select("scope", "Scope", choices)
            .hint("Organization roles apply to all child projects, registries, and caches.")
            .help("Project roles apply to direct child registries only, not subprojects.")
            .value(self.organization_key())
            .required()
    }

    /// Lets people switch between places, without JavaScript.
    pub(in super::super) fn picker(&self, cx: &Cx, selected: &str) -> Html {
        html! {
            @if self.0.len() > 1 {
                form.toolbar method="get" action=(cx.here_with(&[])) {
                    label for="member-scope" { "Scope" }
                    select #member-scope.input name="scope" {
                        @for place in self.offered() {
                            option value=(place.key) selected[place.key == selected] {
                                (place.name) " (" (place.kind.to_lowercase()) ")"
                            }
                        }
                    }
                    button.button.secondary type="submit" { "Show" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_described_by_name_even_after_removal() {
        let place = |key: &str, name: &str, kind| Place {
            key: key.into(),
            name: name.into(),
            kind,
        };
        let places = Places(vec![
            place("org:1", "acme", "Whole organization"),
            place("registry:2", "acme/tools", "Registry"),
        ]);
        assert_eq!(places.describe("org:1"), "the whole organization");
        assert_eq!(places.describe("registry:2"), "the registry acme/tools");
        assert_eq!(
            places.describe("registry:9"),
            "something that no longer exists"
        );
        assert!(places.selected("registry:9").is_err());
        assert!(places.selected("").is_ok_and(|place| place.key == "org:1"));
    }
}
