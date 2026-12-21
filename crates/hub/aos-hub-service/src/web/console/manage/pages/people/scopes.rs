//! The places a role can apply to, by name instead of by identifier.

use maud::{Html, html};

use super::super::organization::shared;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field};
use crate::web::console::manage::problem::PageError;

/// One place a role can be given on.
#[derive(Clone, Debug)]
pub(super) struct Place {
    /// Immutable key the service identifies the place by.
    pub(super) key: String,
    /// Address people recognize it by.
    pub(super) name: String,
    /// What it is, such as "Registry".
    pub(super) kind: &'static str,
}

/// Every place in the organization, the organization itself first.
pub(super) struct Places(Vec<Place>);

impl Places {
    /// Loads the organization's projects, registries, and caches.
    pub(super) async fn load(cx: &Cx) -> Result<Self, PageError> {
        let organization = cx.organization().await?;
        let mut places = vec![Place {
            key: organization.authorization_scope_key.clone(),
            name: organization.slug.clone(),
            kind: "Whole organization",
        }];
        for project in shared::projects(cx, &organization.slug).await? {
            places.push(Place {
                key: project.authorization_scope_key,
                name: format!("{}/{}", organization.slug, project.path),
                kind: "Project",
            });
        }
        for registry in shared::registries(cx, &organization.slug).await? {
            places.push(Place {
                key: registry.authorization_scope_key,
                name: registry.slug,
                kind: "Registry",
            });
        }
        for cache in shared::caches(cx, &organization.authorization_scope_key).await? {
            places.push(Place {
                key: cache.authorization_scope_key,
                name: cache.slug,
                kind: "Cache",
            });
        }
        Ok(Self(places))
    }

    /// Returns the key of the whole organization.
    pub(super) fn organization_key(&self) -> &str {
        self.0.first().map_or("", |place| place.key.as_str())
    }

    /// Finds a place by key.
    pub(super) fn find(&self, key: &str) -> Option<&Place> {
        self.0.iter().find(|place| place.key == key)
    }

    /// Finds a selected place, or the whole organization when none is selected.
    pub(super) fn selected(&self, key: &str) -> Result<&Place, PageError> {
        if key.is_empty() {
            self.0.first().ok_or(PageError::NotFound)
        } else {
            self.find(key).ok_or(PageError::NotFound)
        }
    }

    /// Describes a place in a sentence, such as "the registry acme/tools".
    pub(super) fn describe(&self, key: &str) -> String {
        match self.find(key) {
            Some(_) if key == self.organization_key() => "the whole organization".to_string(),
            Some(place) => format!("the {} {}", place.kind.to_lowercase(), place.name),
            // Invitations outlive the registry or project they were made for.
            None => "something that no longer exists".to_string(),
        }
    }

    /// Asks where a role should apply.
    pub(super) fn field(&self) -> Field {
        let choices = self
            .0
            .iter()
            .map(|place| Choice::new(&place.key, &place.name).about(place.kind))
            .collect();
        Field::select("scope", "Where does it apply?", choices)
            .hint("A role on the whole organization also applies to everything inside it.")
            .help("Choose one registry or cache to give access to nothing else. A project covers the registries directly inside it.")
            .value(self.organization_key())
            .required()
    }

    /// Lets people switch between places, without JavaScript.
    pub(super) fn picker(&self, cx: &Cx, selected: &str) -> Html {
        html! {
            @if self.0.len() > 1 {
                form.toolbar method="get" action=(cx.here_with(&[])) {
                    label for="member-scope" { "Show access to" }
                    select #member-scope.input name="scope" {
                        @for place in &self.0 {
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
