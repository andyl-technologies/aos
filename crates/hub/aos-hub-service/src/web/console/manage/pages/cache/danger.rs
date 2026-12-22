//! Deleting a cache, and unresolved blockers preventing deletion.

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

/// Renders unresolved blockers and the delete action.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let cache = cx.cache().await?;
    let dependencies = Dependencies::load(cx, &cache).await?;
    let rows = dependencies.blocker_rows(cx);

    let body = html! {
        (ui::section("Delete cache", html! {
            p { "Clients will fall back to source builds or fail. Files in your storage provider are not deleted." }
            @if !rows.is_empty() {
                h3 { "Blockers" }
                (ui::table("Deletion blockers", &["Resource", "Remaining", ""], &rows, html! {}))
            } @else if cx.allows("iam.admin") {
                (ui::button_danger("Delete cache", &cx.action_href("cache-delete")))
            }
        }))
    };
    Ok(Page::new("Danger zone", body))
}

/// Prerequisites the service requires to be cleared before deletion.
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

    #[cfg(test)]
    fn are_cleared(&self) -> bool {
        self.blockers().is_empty()
    }

    fn blockers(&self) -> Vec<String> {
        let mut blockers = Vec::new();
        if let Some(routes) = self.routes.filter(|routes| *routes > 0) {
            blockers.push(format!(
                "Remove {} on Delivery.",
                count(routes as u64, "route")
            ));
        }
        if !self.copying.is_empty() {
            blockers.push(format!("Stop replication for {}.", self.copying.join(", ")));
        }
        if !self.keeping.is_empty() {
            blockers.push(format!(
                "Remove retention rules for {}.",
                self.keeping.join(", ")
            ));
        }
        if self.placements > 0 {
            blockers.push(format!(
                "Remove {} on Storage.",
                count(self.placements, "replica")
            ));
        }
        blockers
    }

    fn blocker_rows(&self, cx: &Cx) -> Vec<Vec<Html>> {
        let mut rows = Vec::new();
        match self.routes {
            None => rows.push(vec![
                html! { "Routes" },
                html! { "Unverified; ask a delivery administrator." },
                html! {},
            ]),
            Some(routes) if routes > 0 => rows.push(vec![
                html! { "Routes" },
                html! { (count(routes as u64, "route")) },
                html! { a href=(cx.page_href("delivery")) { "Manage" } },
            ]),
            Some(_) => {}
        }
        if !self.copying.is_empty() {
            rows.push(vec![
                html! { "Replication" },
                html! { (self.copying.join(", ")) },
                html! { a href=(cx.page_href("integrations")) { "Manage" } },
            ]);
        }
        if !self.keeping.is_empty() {
            rows.push(vec![
                html! { "Retention rules" },
                html! { (self.keeping.join(", ")) },
                html! { a href=(cx.page_href("retention")) { "Manage" } },
            ]);
        }
        if self.placements > 0 {
            rows.push(vec![
                html! { "Storage" },
                html! { (count(self.placements, "replica")) },
                html! { a href=(cx.page_href("placements")) { "Manage" } },
            ]);
        }
        rows
    }

    fn render(&self, cx: &Cx) -> Html {
        let rows = self.blocker_rows(cx);
        ui::table(
            "Deletion blockers",
            &["Resource", "Remaining", ""],
            &rows,
            html! {},
        )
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
            .field(Field::hidden("cache", cx.cache_slug()?)))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let cache = cx.cache().await?;
        let dependencies = Dependencies::load(cx, &cache).await?;
        let summary = format!("permanently delete {}.", cache.slug);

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
                "Indexed objects",
                format!(
                    "{}, {}",
                    count(cache.object_count, "object"),
                    bytes(cache.used_bytes)
                ),
            ))
            .consequence("Irreversible. Removes settings, pins, and cleanup history.")
            .consequence("Clients will fall back to source builds or fail.")
            .consequence("Files in your storage provider are not deleted.")
            .consequence("Blocked if an upload is in progress.")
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
