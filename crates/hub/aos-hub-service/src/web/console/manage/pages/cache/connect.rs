//! Connecting a registry: one guided change over three service plans.
//!
//! The service treats offering a cache to clients, keeping releases, and
//! copying them as unrelated changes with separate plans. People decide them
//! together, so this action reviews them together. The review carries every
//! plan's identity, and applying confirms each one:
//!
//! ```text
//! plan id   keep=<id>|copy=<id>|offer=<id>
//! hash      <hash>|<hash>|<hash>
//! ```
//!
//! Protection comes first and exposure last, so an interruption never leaves
//! clients pointed at objects that a cleanup may remove.

use aos_hub_api as pb;
use aos_hub_db::db::SurfaceTarget;
use maud::html;

use super::super::cache_cleanup::retention;
use super::super::cache_cleanup::rules::{DEFAULT_GRACE, Inventory, describe, recommended};
use super::population;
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
    /// Ask for releases to be copied.
    Copy,
    /// List the cache in the registry's configuration.
    Offer,
}

impl Part {
    const ALL: [Self; 3] = [Self::Keep, Self::Copy, Self::Offer];

    fn key(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Copy => "copy",
            Self::Offer => "offer",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Keep => "Keep releases",
            Self::Copy => "Copy settings",
            Self::Offer => "Offer to clients",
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

        let choices = registry_choices(&registries(cx).await?, cx.org_slug().unwrap_or_default());
        // A link may name a registry that already uses part of the connection.
        let current = integrations(cx)
            .await?
            .into_iter()
            .find(|integration| integration.registry_id == values.get("registry"))
            .unwrap_or_default();
        let has_url = topology(cx)
            .await?
            .is_some_and(|topology| client_url(&topology).is_some());

        let mut form = Form::new("Connect a registry", cx.page_href("integrations"))
            .intro("Decide how a registry uses this cache. You'll see everything that changes before it's saved.")
            .submit("Preview the connection")
            .step(
                Step::new("Registry").field(
                    Field::select("registry", "Which registry?", choices)
                        .hint("You can connect any registry that you may configure.")
                        .required(),
                ),
            );
        if can_configure {
            let offer = current.publications.is_empty() && has_url;
            form = form.step(offer_step(cx, offer, has_url));
        }
        if can_keep {
            form = form.step(keep_step(current.retention.is_some()));
        }
        if can_configure {
            form = form.step(copy_step());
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
            "This registry already offers this cache to its clients. Choose No to leave that as it is.",
        );
        taken(
            "keep",
            !matches!(values.get("keep"), "" | "none"),
            has(|integration| integration.retention.is_some()),
            "This registry already has a keep rule here. Choose Don't add a rule, and edit the existing one on the retention page.",
        );
        taken(
            "copy",
            !matches!(values.get("copy"), "" | "none"),
            has(|integration| integration.population.is_some()),
            "Copying is already set up for this registry. Choose Don't request copies, and edit the existing setting on the Connected registries page.",
        );
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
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
                .change(Change::add("Keeps", describe(&selector).join("; ")))
                .illustration(inventory.preview(&selector))
                .consequence(
                    "Cleanup won't delete what the rule covers, once each object is uploaded here.",
                );
        }

        if !matches!(values.get("copy"), "" | "none") {
            let desired = pb::PopulationTargetSpec {
                trigger: values.get("copy").to_string(),
                ..population::recommended()
            };
            let label = population::trigger_label(&desired.trigger).to_string();
            let response =
                population::plan_target(cx, registry, desired, None, &part_key(key, Part::Copy))
                    .await?;
            bundle.add(Part::Copy, response)?;
            review = review
                .change(Change::add("Copying", label))
                .warning(population::NOT_AUTOMATIC);
        }

        if values.get("offer") == "yes" {
            let response = plan_offer(cx, registry, &part_key(key, Part::Offer)).await?;
            bundle.add(Part::Offer, response)?;
            review = review
                .change(Change::add(
                    "Clients of the registry",
                    "Download from this cache",
                ))
                .consequence(format!(
                    "Clients start using this cache only after someone merges the change request this opens in {registry}."
                ));
            if cx.cache().await?.visibility != "public" {
                review = review.warning(
                    "This cache isn't open to everyone, so clients without a token for it can't download from it.",
                );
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
                "Nothing would change. Choose at least one way to use this cache.",
            ));
        }

        let planned = Review::planned(
            bundle.into_response(),
            format!("connect {registry} to this cache."),
        )?;
        review.plan = planned.plan;
        review.summary = planned.summary;
        Ok(review
            .consequence("You can change each part later without affecting the others.")
            .confirm("Connect registry"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let parts = Bundle::confirmations(confirmed)
            .ok_or_else(|| RpcError::InvalidArgument("the review is incomplete".into()))?;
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
        let receipt = Receipt::done(format!("{registry} is connected"), next).page(html! {
            ul { @for part in &done { li { "✓ " (part.title()) } } }
            (notes)
        });
        Ok(if offered {
            receipt.link("Review the change request", changes_href(registry))
        } else {
            receipt
        })
    }
}

fn offer_step(cx: &Cx, recommended: bool, has_url: bool) -> Step {
    let yes = Choice::new("yes", "Yes, offer it");
    let yes = if has_url {
        yes.about("Opens a change request in the registry. Clients use the cache once it's merged.")
    } else {
        yes.about("Not possible yet: this cache has no delivery address.")
    };
    let choices = vec![
        yes,
        Choice::new("no", "No, or not now").about("The registry's configuration stays the same."),
    ];
    let field = Field::cards(
        "offer",
        "Should the registry's clients download from here?",
        choices,
    )
    .value(if recommended { "yes" } else { "no" })
    .required();
    let step = Step::new("Clients")
        .about("A registry tells its clients which caches to try, and in which order.");
    if has_url {
        step.field(field)
    } else {
        step.field(field).aside(html! {
            p { a href=(cx.page_href("delivery")) { "Add a delivery route" } " first if you want clients to download from here." }
        })
    }
}

fn keep_step(has_rule: bool) -> Step {
    let choices = vec![
        Choice::new("current", "What people use now")
            .about("Recommended. Keeps the current catalog and every release a channel points to."),
        Choice::new("recent", "What people use now, plus recent releases")
            .about("Also keeps the newest releases, so machines can roll back."),
        Choice::new("all", "Every release")
            .about("Nothing is ever cleaned up. Storage grows with each release."),
        Choice::new("none", "Don't add a rule")
            .about("A cleanup may remove any object of this registry."),
    ];
    Step::new("Keep releases")
        .about("Objects without a rule or pin can be removed by a cleanup. You can fine-tune the rule later.")
        .field(
            Field::cards("keep", "What should this cache keep?", choices)
                .value(if has_rule { "none" } else { "current" })
                .required(),
        )
        .field(
            Field::text("recent_count", "How many recent releases?")
                .value("5")
                .rule(Rule::Range(1, 100))
                .required()
                .when("keep", &["recent"]),
        )
        .field(
            Field::duration("grace", "Extra time before letting go")
                .hint("How long objects stay after the rule stops covering them.")
                .base_units(DEFAULT_GRACE)
                .required()
                .when("keep", &["current", "recent", "all"]),
        )
}

fn copy_step() -> Step {
    let mut choices = vec![
        Choice::new("none", "Don't request copies")
            .about("Recommended. Upload releases yourself, for example from CI."),
    ];
    choices.extend(population::trigger_choices());
    Step::new("Copying").about(population::NOT_AUTOMATIC).field(
        Field::cards("copy", "Request copies ahead of time?", choices)
            .value("none")
            .required(),
    )
}

/// Reads the chosen keep rule, or `None` when no rule is wanted.
fn keep_rule(values: &Values) -> Result<Option<pb::RetentionSubscriptionSpec>, ActionError> {
    let mut rule = recommended();
    let selector = rule.selector.get_or_insert_default();
    match values.get("keep") {
        "current" => {}
        "recent" => {
            let count = values
                .integer("recent_count")
                .and_then(|count| u32::try_from(count).ok())
                .ok_or_else(|| ActionError::field("recent_count", "Enter a whole number."))?;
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
        .ok_or_else(|| ActionError::field("grace", "Enter how long, or 0 for no extra time."))?;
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
            format!(
                "{registry} has no storage location that accepts changes, so a change request can't be saved there. Set one up in the registry's storage settings, or choose No for now."
            ),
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
                    "Clients can't reach this cache yet. Give it a working delivery address first, or choose No for now.",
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
        Part::Copy => {
            cx.svc
                .set_population_target(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
                .await?;
            Ok(html! {})
        }
        Part::Offer => {
            cx.svc
                .create_consumer_cache_changeset(
                    cx.auth(),
                    confirm!(confirmed, ApplyTopologyPlanRequest),
                )
                .await?;
            Ok(html! {
                p { "A change request is waiting in " (registry) ". Clients use this cache after it's merged." }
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
    Receipt::done(format!("{registry} is only partly connected"), next)
        .page(html! {
            ul {
                @for part in done { li { "✓ " (part.title()) } }
                li { strong { "Not done: " (failed.title()) } }
            }
            (ui::note(Tone::Warn, "One part didn't work", html! {
                p { (sentence(&message)) }
                p { "The parts marked as done are saved. Connect the registry again to add the rest." }
            }))
        })
        .link(
            "Finish connecting",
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
        assert!(confirmations("keep=a|copy=b", "one").is_none());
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
