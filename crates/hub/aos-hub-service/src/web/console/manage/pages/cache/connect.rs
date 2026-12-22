//! Connecting a registry: one guided change over retention and client offer plans.
//!
//! The service treats offering a cache to clients and retaining releases as
//! unrelated changes with separate plans. People decide them together, so this
//! action reviews them together. The review carries every plan's identity, and
//! applying confirms each one:
//!
//! ```text
//! plan id   keep=<id>|offer=<id>
//! hash      <hash>|<hash>
//! ```
//!
//! Protection comes first and exposure last, so an interruption never leaves
//! clients pointed at objects that a cleanup may remove.

use aos_hub_api as pb;
use aos_hub_db::db::SurfaceTarget;
use maud::html;

use super::super::cache_cleanup::retention;
use super::super::cache_cleanup::rules::{DEFAULT_GRACE, Inventory, describe, recommended};
use super::shared::{client_url, integrations, registries, registry_choices, topology};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError, Problem, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// One independently planned part of the connection, in the order applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Part {
    /// Protect releases from cleanup.
    Keep,
    /// List the cache in the registry's configuration.
    Offer,
}

impl Part {
    const ALL: [Self; 2] = [Self::Keep, Self::Offer];

    fn key(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Offer => "offer",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Keep => "Retention rule",
            Self::Offer => "Offer cache",
        }
    }
}

/// The plans behind one review.
#[derive(Debug, Default)]
struct Bundle(Vec<(Part, pb::TopologyPlan)>);

impl Bundle {
    fn add(&mut self, part: Part, response: pb::TopologyPlanResponse) -> Result<(), RpcError> {
        let plan = response
            .plan
            .filter(|plan| !plan.plan_id.is_empty() && !plan.confirmation_hash.is_empty())
            .ok_or_else(|| RpcError::Unavailable("the Hub returned an incomplete plan".into()))?;
        self.0.push((part, plan));
        Ok(())
    }

    /// Joins the plans into one that the shared review can carry.
    fn into_response(self) -> pb::TopologyPlanResponse {
        let join = |text: &dyn Fn(&(Part, pb::TopologyPlan)) -> String| {
            self.0.iter().map(text).collect::<Vec<_>>().join("|")
        };
        let plan = pb::TopologyPlan {
            plan_id: join(&|(part, plan)| format!("{}={}", part.key(), plan.plan_id)),
            confirmation_hash: join(&|(_, plan)| plan.confirmation_hash.clone()),
            // The first plan to lapse invalidates the whole review.
            expires_at: self
                .0
                .iter()
                .map(|(_, plan)| plan.expires_at)
                .min()
                .unwrap_or_default(),
            effects: self
                .0
                .iter()
                .flat_map(|(_, plan)| plan.effects.clone())
                .collect(),
            ..Default::default()
        };
        pb::TopologyPlanResponse { plan: Some(plan) }
    }

    /// Splits a confirmation back into one per part.
    ///
    /// The service still verifies each identity, hash, and actor, so a value
    /// altered in the browser can only fail.
    fn confirmations(confirmed: &Confirmed) -> Option<Vec<(Part, Confirmed)>> {
        let plans: Vec<_> = confirmed.plan_id.split('|').collect();
        let hashes: Vec<_> = confirmed.confirmation_hash.split('|').collect();
        if plans.len() != hashes.len() {
            return None;
        }
        plans
            .into_iter()
            .zip(hashes)
            .map(|(plan, hash)| {
                let (key, plan_id) = plan.split_once('=')?;
                let part = Part::ALL.into_iter().find(|part| part.key() == key)?;
                let confirmed = Confirmed {
                    plan_id: plan_id.to_string(),
                    confirmation_hash: hash.to_string(),
                    idempotency_key: part_key(&confirmed.idempotency_key, part),
                };
                Some((part, confirmed))
            })
            .collect()
    }
}

fn part_key(key: &str, part: Part) -> String {
    format!("{key}-{}", part.key())
}

/// Connects a registry to this cache.
pub(super) struct ConnectRegistry;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ConnectRegistry {
    fn meta(&self) -> Meta {
        Meta {
            key: "cache-connect",
            permission: "read",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let can_configure = cx.allows("registry.configure");
        let can_keep = cx.allows("cache.retention.manage");
        if !can_configure && !can_keep {
            return Err(PageError::Denied("registry.configure"));
        }

        let has_url = topology(cx)
            .await?
            .is_some_and(|topology| client_url(&topology).is_some());
        if !has_url {
            return Ok(Form::new("Connect registry", cx.page_href("integrations"))
                .submit("Check again")
                .step(
                    Step::new("")
                        .aside(html! {
                            (ui::note(Tone::Warn, "Delivery route required", html! {
                                p { "Add a delivery route before connecting registries." }
                                p { (ui::button("Add route", &cx.page_href("delivery"))) }
                            }))
                        })
                        .field(Field::hidden("blocked", "route")),
                ));
        }

        let choices = registry_choices(&registries(cx).await?, cx.org_slug().unwrap_or_default());
        // A link may name a registry that already uses part of the connection.
        let current = integrations(cx)
            .await?
            .into_iter()
            .find(|integration| integration.registry_id == values.get("registry"))
            .unwrap_or_default();

        let mut form = Form::new("Connect registry", cx.page_href("integrations"))
            .submit("Review connection")
            .field(Field::select("registry", "Registry", choices).required());
        if can_configure {
            form = form.field(offer_field(current.publications.is_empty()));
        }
        if can_keep {
            for field in retention_fields(current.retention.is_some()) {
                form = form.field(field);
            }
        }
        Ok(form)
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let registry = values.get("registry");
        if registry.is_empty() {
            return Ok(errors);
        }
        let connected = integrations(cx).await?;
        let current = connected
            .iter()
            .find(|integration| integration.registry_id == registry);
        let mut taken = |field: &str, wanted: bool, exists: bool, message: &str| {
            if wanted && exists {
                errors.insert(field.to_string(), message.to_string());
            }
        };
        let has = |uses: fn(&pb::CacheIntegration) -> bool| current.is_some_and(uses);
        taken(
            "offer",
            values.get("offer") == "yes",
            has(|integration| !integration.publications.is_empty()),
            "Already offered to this registry. Choose Do not offer.",
        );
        taken(
            "keep",
            !matches!(values.get("keep"), "" | "none"),
            has(|integration| integration.retention.is_some()),
            "Retention rule already exists. Edit it on the Retention page.",
        );
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let has_url = topology(cx)
            .await?
            .is_some_and(|topology| client_url(&topology).is_some());
        if !has_url {
            return Ok(Review::direct("connect a registry.")
                .blocker("Cache has no delivery route. Add a route first.")
                .illustration(html! {
                    p { (ui::button("Add route", &cx.page_href("delivery"))) }
                }));
        }

        let registry = values.get("registry");
        let mut bundle = Bundle::default();
        let mut review = Review::default();

        if let Some(rule) = keep_rule(values)? {
            let selector = rule.selector.clone().unwrap_or_default();
            let inventory = Inventory::load(cx, registry).await?;
            let response =
                retention::plan_rule(cx, registry, rule, None, &part_key(key, Part::Keep)).await?;
            bundle.add(Part::Keep, response)?;
            review = review
                .change(Change::add(
                    "Retention rule",
                    describe(&selector).join("; "),
                ))
                .illustration(inventory.preview(&selector))
                .consequence("Protects matching objects once uploaded.");
        }

        if values.get("offer") == "yes" {
            let response = plan_offer(cx, registry, &part_key(key, Part::Offer)).await?;
            bundle.add(Part::Offer, response)?;
            review = review
                .change(Change::add("Client access", "Offer cache"))
                .consequence(format!("Active after change request merges in {registry}."));
            if cx.cache().await?.visibility != "public" {
                review = review.warning("Non-public cache; clients require a token to download.");
            }
        }

        if bundle.0.is_empty() {
            let field = if cx.allows("registry.configure") {
                "offer"
            } else {
                "keep"
            };
            return Err(ActionError::field(
                field,
                "Select at least one option to apply.",
            ));
        }

        let planned = Review::planned(
            bundle.into_response(),
            format!("connect {registry} to this cache."),
        )?;
        review.plan = planned.plan;
        review.summary = planned.summary;
        Ok(review.confirm("Connect registry"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let parts = Bundle::confirmations(confirmed)
            .ok_or_else(|| RpcError::InvalidArgument("incomplete review".into()))?;
        let registry = values.get("registry");
        let next = cx.page_href("integrations");

        let mut done: Vec<Part> = Vec::new();
        let mut notes = html! {};
        for (part, confirmed) in &parts {
            match apply_part(cx, registry, *part, confirmed).await {
                Ok(note) => {
                    done.push(*part);
                    notes = html! { (notes) (note) };
                }
                // Nothing has changed yet, so the usual recovery is accurate.
                Err(error) if done.is_empty() => return Err(error),
                Err(error) => {
                    return Ok(partly_done(cx, registry, &done, *part, &error, next));
                }
            }
        }

        let offered = done.contains(&Part::Offer);
        let receipt = Receipt::done(format!("Connected {registry}"), next).page(html! {
            ul { @for part in &done { li { "✓ " (part.title()) } } }
            (notes)
        });
        Ok(if offered {
            receipt.link("Review change request", changes_href(registry))
        } else {
            receipt
        })
    }
}

fn offer_field(recommended: bool) -> Field {
    let choices = vec![
        Choice::new("yes", "Offer cache").about("Opens a change request in the registry."),
        Choice::new("no", "Do not offer"),
    ];
    Field::cards("offer", "Client access", choices)
        .value(if recommended { "yes" } else { "no" })
        .required()
}

fn retention_fields(has_rule: bool) -> Vec<Field> {
    let choices = vec![
        Choice::new("current", "Current catalog and channels"),
        Choice::new("recent", "Current plus recent releases"),
        Choice::new("all", "All releases").about("Storage grows without bound."),
        Choice::new("none", "No retention rule").about("Cleanup may delete any object."),
    ];
    vec![
        Field::cards("keep", "Retention rule", choices)
            .value(if has_rule { "none" } else { "current" })
            .required(),
        Field::text("recent_count", "Recent releases")
            .value("5")
            .rule(Rule::Range(1, 100))
            .required()
            .when("keep", &["recent"]),
        Field::duration("grace", "Grace period")
            .hint("Wait time before unmatched objects become eligible for deletion.")
            .base_units(DEFAULT_GRACE)
            .required()
            .when("keep", &["current", "recent", "all"]),
    ]
}

/// Reads the chosen retention rule, or `None` when no rule is wanted.
fn keep_rule(values: &Values) -> Result<Option<pb::RetentionSubscriptionSpec>, ActionError> {
    let mut rule = recommended();
    let selector = rule.selector.get_or_insert_default();
    match values.get("keep") {
        "current" => {}
        "recent" => {
            let count = values
                .integer("recent_count")
                .and_then(|count| u32::try_from(count).ok())
                .ok_or_else(|| ActionError::field("recent_count", "Enter an integer."))?;
            selector.recent_releases = Some(pb::RecentReleaseSelector {
                count,
                include_prereleases: false,
            });
        }
        "all" => selector.all_releases = true,
        _ => return Ok(None),
    }
    rule.removal_grace_seconds = values
        .quantity("grace")
        .ok_or_else(|| ActionError::field("grace", "Enter a duration, or 0 for none."))?;
    Ok(Some(rule))
}

async fn plan_offer(
    cx: &Cx,
    registry: &str,
    key: &str,
) -> Result<pb::TopologyPlanResponse, ActionError> {
    let request = pb::GetConsumerCacheStackRequest {
        registry_id: registry.to_string(),
    };
    let stack = cx
        .svc
        .get_consumer_cache_stack(cx.auth(), request)
        .await?
        .stack
        .unwrap_or_default();
    if !accepts_changes(cx, registry).await? {
        return Err(ActionError::field(
            "offer",
            format!("{registry} has no writable storage. Configure storage in {registry} first."),
        ));
    }
    let source =
        pb::consumer_cache_stack_entry::Source::BinaryCacheId(cx.cache_slug()?.to_string());
    let request = pb::PlanCreateConsumerCacheChangesetRequest {
        registry_id: registry.to_string(),
        change: Some(pb::ConsumerCacheChange {
            operation: "add".into(),
            desired: Some(pb::ConsumerCacheStackEntry {
                // Only has to be new; the registry assigns its own on merge.
                entry_id: key.to_string(),
                source: Some(source),
                ..Default::default()
            }),
            ..Default::default()
        }),
        expected_resource_version: stack.resource_version,
        idempotency_key: key.to_string(),
    };
    cx.svc
        .plan_create_consumer_cache_changeset(cx.auth(), request)
        .await
        .map_err(|error| match error {
            RpcError::FailedPrecondition(message) if message.contains("route is not ready") => {
                ActionError::field(
                    "offer",
                    "Delivery route is not ready. Fix the route on Delivery first.",
                )
            }
            error => error.into(),
        })
}

/// Reports whether a registry can store a change request.
///
/// The service only notices a missing writer while applying, after the other
/// parts of the connection were saved.
async fn accepts_changes(cx: &Cx, registry: &str) -> Result<bool, RpcError> {
    let database = &cx.deps.db;
    let Some(registry) = database
        .registry_by_slug(registry)
        .await
        .map_err(RpcError::internal)?
    else {
        return Err(RpcError::NotFound("registry".into()));
    };
    let writer = database
        .surface_write_authority(SurfaceTarget::Registry(registry.id))
        .await
        .map_err(RpcError::internal)?;
    Ok(writer.is_some())
}

/// Applies one part, and returns anything the person should know about it.
async fn apply_part(
    cx: &Cx,
    registry: &str,
    part: Part,
    confirmed: &Confirmed,
) -> Result<maud::Html, RpcError> {
    use crate::web::console::manage::action::confirm;
    match part {
        Part::Keep => {
            cx.svc
                .set_retention_subscription(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
                .await?;
            let key = format!("{}-refresh", confirmed.idempotency_key);
            Ok(match retention::refresh(cx, registry, &key).await {
                Ok(()) => html! {},
                Err(error) => retention::refresh_problem(&error),
            })
        }
        Part::Offer => {
            cx.svc
                .create_consumer_cache_changeset(
                    cx.auth(),
                    confirm!(confirmed, ApplyTopologyPlanRequest),
                )
                .await?;
            Ok(html! {
                p { "Change request opened in " (registry) ". Merge it to activate for clients." }
            })
        }
    }
}

/// Reports a connection that stopped partway.
///
/// An error page would claim that nothing changed, which is no longer true.
fn partly_done(
    cx: &Cx,
    registry: &str,
    done: &[Part],
    failed: Part,
    error: &RpcError,
    next: String,
) -> Receipt {
    let problem = Problem::from_rpc(error);
    let message = problem.detail.unwrap_or(problem.title);
    Receipt::done(format!("Partially connected {registry}"), next)
        .page(html! {
            ul {
                @for part in done { li { "✓ " (part.title()) } }
                li { strong { "Failed: " (failed.title()) } }
            }
            (ui::note(Tone::Warn, "Step failed", html! {
                p { (sentence(&message)) }
                p { "Completed steps were saved. Re-run to finish remaining steps." }
            }))
        })
        .link(
            "Finish setup",
            cx.action_href_with("cache-connect", &[("registry", registry)]),
        )
}

fn changes_href(registry: &str) -> String {
    format!("/{registry}/-/settings/change-requests")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planned(id: &str, expires_at: i64) -> pb::TopologyPlanResponse {
        pb::TopologyPlanResponse {
            plan: Some(pb::TopologyPlan {
                plan_id: id.into(),
                confirmation_hash: format!("hash-{id}"),
                expires_at,
                ..Default::default()
            }),
        }
    }

    #[test]
    fn a_joined_review_splits_back_into_its_parts() {
        let mut bundle = Bundle::default();
        bundle.add(Part::Keep, planned("a", 20)).unwrap();
        bundle.add(Part::Offer, planned("b", 10)).unwrap();
        let plan = bundle.into_response().plan.unwrap();
        assert_eq!(plan.expires_at, 10);

        let parts = Bundle::confirmations(&Confirmed {
            plan_id: plan.plan_id,
            confirmation_hash: plan.confirmation_hash,
            idempotency_key: "web-1".into(),
        })
        .unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].0, Part::Keep);
        assert_eq!(parts[0].1.plan_id, "a");
        assert_eq!(parts[1].1.confirmation_hash, "hash-b");
        assert_eq!(parts[1].1.idempotency_key, "web-1-offer");
    }

    #[test]
    fn altered_confirmations_are_refused() {
        let confirmations = |plan_id: &str, hash: &str| {
            Bundle::confirmations(&Confirmed {
                plan_id: plan_id.into(),
                confirmation_hash: hash.into(),
                idempotency_key: String::new(),
            })
        };
        assert!(confirmations("keep=a|offer=b", "one").is_none());
        assert!(confirmations("other=a", "one").is_none());
        assert!(confirmations("", "").is_none());
    }

    #[test]
    fn keep_presets_become_rules() {
        let rule = |body: &str| keep_rule(&Values::from_body(body.as_bytes())).unwrap();
        assert!(rule("keep=none").is_none());

        let recent = rule("keep=recent&recent_count=3&grace=1&grace__unit=86400").unwrap();
        assert_eq!(recent.removal_grace_seconds, 86_400);
        assert_eq!(describe(&recent.selector.unwrap()).len(), 3);
    }
}
