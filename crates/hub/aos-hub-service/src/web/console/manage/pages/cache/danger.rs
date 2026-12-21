//! Deleting a cache, and what has to be cleared first.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::shared::{bytes, count, integrations, topology};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Task};

/// Renders what stands between the cache and its deletion.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let cache = cx.cache().await?;
    let dependencies = Dependencies::load(cx, &cache).await?;
    let ready = dependencies.are_cleared();

    let body = html! {
        (ui::section("Delete this cache", "Removes the cache and its settings. This can't be undone.", html! {
            p { "Machines that use " strong { (cache.slug) } " will build from source or fail. "
                "Deleting doesn't erase files from your storage provider; clean those up there." }
            (dependencies.render(cx))
            @if ready {
                @if cx.allows("iam.admin") { (ui::button_danger("Delete cache", &cx.action_href("cache-delete"))) }
            } @else {
                p.dim { "The delete button appears here once every step is done." }
            }
        }))
    };
    Ok(Page::new("Danger zone", body).lead("Permanent changes to this cache."))
}

/// Everything that the service requires to be gone before deletion.
struct Dependencies {
    placements: u64,
    routes: Option<usize>,
    keeping: Vec<String>,
    copying: Vec<String>,
}

impl Dependencies {
    async fn load(cx: &Cx, cache: &pb::BinaryCache) -> Result<Self, PageError> {
        let connected = integrations(cx).await?;
        let registries = |uses: fn(&pb::CacheIntegration) -> bool| {
            connected
                .iter()
                .filter(|integration| uses(integration))
                .map(|integration| integration.registry_id.clone())
                .collect::<Vec<_>>()
        };
        Ok(Self {
            placements: cache.placement_count,
            routes: topology(cx).await?.map(|topology| topology.routes.len()),
            keeping: registries(|integration| integration.retention.is_some()),
            copying: registries(|integration| integration.population.is_some()),
        })
    }

    fn are_cleared(&self) -> bool {
        self.blockers().is_empty()
    }

    fn blockers(&self) -> Vec<String> {
        let mut blockers = Vec::new();
        if let Some(routes) = self.routes.filter(|routes| *routes > 0) {
            blockers.push(format!(
                "Remove {} from the delivery page.",
                count(routes as u64, "route")
            ));
        }
        if !self.copying.is_empty() {
            blockers.push(format!("Stop copying from {}.", self.copying.join(", ")));
        }
        if !self.keeping.is_empty() {
            blockers.push(format!(
                "Remove the keep rules for {}.",
                self.keeping.join(", ")
            ));
        }
        if self.placements > 0 {
            blockers.push(format!(
                "Remove {} from the storage page.",
                count(self.placements, "storage location")
            ));
        }
        blockers
    }

    fn render(&self, cx: &Cx) -> Html {
        let task = |title: &str, about: String, done: bool, page: &str| Task {
            title: title.into(),
            about,
            done,
            action: (!done).then(|| ("Open".to_string(), cx.page_href(page))),
        };
        let names = |list: &[String], none: &str| {
            if list.is_empty() {
                none.to_string()
            } else {
                list.join(", ")
            }
        };
        let routes = self.routes.map_or_else(
            || {
                "You can't see this cache's routes. Ask someone who manages delivery to check."
                    .into()
            },
            |routes| count(routes as u64, "route"),
        );

        viz::checklist(&[
            task(
                "Remove its addresses",
                routes,
                self.routes == Some(0),
                "delivery",
            ),
            task(
                "Stop copying releases into it",
                names(&self.copying, "Nothing is copied automatically."),
                self.copying.is_empty(),
                "integrations",
            ),
            task(
                "Remove its keep rules",
                names(&self.keeping, "No registry relies on it."),
                self.keeping.is_empty(),
                "retention",
            ),
            task(
                "Detach its storage",
                count(self.placements, "storage location"),
                self.placements == 0,
                "placements",
            ),
        ])
    }
}

/// Deletes the cache.
pub(super) struct DeleteCache;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteCache {
    fn meta(&self) -> Meta {
        Meta {
            key: "cache-delete",
            permission: "iam.admin",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new("Delete cache", cx.page_href("danger"))
            .intro("Check what deleting this cache affects.")
            .field(Field::hidden("cache", cx.cache_slug()?)))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let cache = cx.cache().await?;
        let dependencies = Dependencies::load(cx, &cache).await?;
        let summary = format!("permanently delete the cache {}.", cache.slug);

        let blockers = dependencies.blockers();
        if !blockers.is_empty() {
            let mut review = Review::direct(summary).illustration(dependencies.render(cx));
            review.blockers = blockers;
            return Ok(review);
        }

        let request = pb::PlanDeleteTopologyResourceRequest {
            stable_id: cache.stable_id.clone(),
            expected_resource_version: Some(cache.resource_version.clone()),
            idempotency_key: key.to_string(),
        };
        let response = cx.svc.plan_delete_binary_cache(cx.auth(), request).await?;

        let mut review = Review::planned(response, summary)?;
        review.warnings.clear();
        Ok(review
            .change(Change::remove("Cache", &cache.slug))
            .change(Change::remove(
                "Record of stored files",
                format!(
                    "{}, {}",
                    count(cache.object_count, "object"),
                    bytes(cache.used_bytes)
                ),
            ))
            .consequence("This can't be undone. The settings, pins, and cleanup history go with it.")
            .consequence("Machines that still list this cache will build from source or fail. Remove it from their nix.conf.")
            .consequence("Registries that hand this cache to their clients keep doing so until you edit their cache list.")
            .consequence("If an upload is still running, deletion is refused and nothing changes. Wait for it to finish.")
            .confirm("Delete cache")
            .type_to_confirm(cache.slug))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_binary_cache(
                cx.auth(),
                confirm!(confirmed, ApplyDeleteTopologyResourceRequest),
            )
            .await?;

        // The cache's own pages no longer exist, so return to the list.
        let next = cx.org_slug().map_or_else(
            |_| "/-/caches".to_string(),
            |organization| format!("/-/org/{organization}/caches"),
        );
        Ok(Receipt::done("Cache deleted", next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dependency_blocks_deletion_until_it_is_gone() {
        let clear = Dependencies {
            placements: 0,
            routes: Some(0),
            keeping: Vec::new(),
            copying: Vec::new(),
        };
        assert!(clear.are_cleared());

        let busy = Dependencies {
            placements: 1,
            routes: Some(2),
            keeping: vec!["demo/cdn".into()],
            copying: vec!["demo/cdn".into()],
        };
        assert_eq!(busy.blockers().len(), 4);
        assert!(busy.blockers()[0].contains("2 routes"));
    }
}
