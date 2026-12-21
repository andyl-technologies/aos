//! Changes to how a cache is named, who sees it, and how clients treat it.

use aos_hub_api as pb;

use super::shared::topology;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

/// Names a visibility level by who it includes.
pub(super) fn visibility_label(visibility: &str) -> &str {
    match visibility {
        "public" => "Everyone",
        "internal" => "Organization members",
        "private" => "People you choose",
        other => other,
    }
}

/// Explains a visibility level.
pub(super) fn visibility_about(visibility: &str) -> &'static str {
    match visibility {
        "public" => "Anyone can download, without signing in.",
        "internal" => "Every member of the organization can download, using a token.",
        "private" => "Only people and tokens given access to this cache can see that it exists.",
        _ => "",
    }
}

/// Names a compression method.
pub(super) fn compression_label(compression: &str) -> &str {
    match compression {
        "zstd" => "Zstandard",
        "xz" => "XZ",
        "none" => "None",
        other => other,
    }
}

/// Plans an update of the named fields only, so concurrent edits survive.
async fn plan_update(
    cx: &Cx,
    cache: &pb::BinaryCache,
    key: &str,
    mask: &[&str],
    edit: impl FnOnce(&mut pb::BinaryCacheSpec),
) -> Result<pb::TopologyPlanResponse, RpcError> {
    let mut desired = pb::BinaryCacheSpec {
        slug: cache.slug.clone(),
        name: cache.name.clone(),
        owner_scope_key: cache.owner_scope_key.clone(),
        visibility: cache.visibility.clone(),
        nix_priority: cache.nix_priority,
        compression: cache.compression.clone(),
        want_mass_query: cache.want_mass_query,
    };
    edit(&mut desired);
    let request = pb::PlanBinaryCacheMutationRequest {
        stable_id: cache.stable_id.clone(),
        desired: Some(desired),
        update_mask: mask.iter().map(ToString::to_string).collect(),
        expected_resource_version: cache.resource_version.clone(),
        idempotency_key: key.to_string(),
    };
    cx.svc.plan_update_binary_cache(cx.auth(), request).await
}

/// Starts a review whose cautions this page words itself.
///
/// The service's own warnings describe internals, not outcomes.
fn review_of(
    response: pb::TopologyPlanResponse,
    summary: impl Into<String>,
) -> Result<Review, ActionError> {
    let mut review = Review::planned(response, summary)?;
    review.warnings.clear();
    Ok(review)
}

async fn apply_update(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    cx.svc
        .update_binary_cache(
            cx.auth(),
            confirm!(confirmed, ApplyBinaryCacheMutationRequest),
        )
        .await?;
    Ok(Receipt::done(message, cx.route.base_path.clone()))
}

/// Changes the display name.
pub(super) struct EditDetails;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditDetails {
    fn meta(&self) -> Meta {
        Meta {
            key: "cache-details",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let cache = cx.cache().await?;
        Ok(Form::new("Rename cache", cx.route.base_path.clone())
            .intro("This changes only the name people see. Addresses and client settings stay the same.")
            .submit("Save")
            .field(
                Field::text("name", "Name")
                    .value(cache.name)
                    .rule(Rule::MaxLength(100))
                    .required(),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let cache = cx.cache().await?;
        let name = values.get("name");
        let response = plan_update(cx, &cache, key, &["name"], |desired| {
            desired.name = name.to_string();
        })
        .await?;
        Ok(review_of(response, format!("rename {}.", cache.slug))?
            .changes([Change::update("Name", &cache.name, name)])
            .confirm("Rename cache"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Cache renamed").await
    }
}

/// Changes who can download from the cache.
pub(super) struct ChangeVisibility;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeVisibility {
    fn meta(&self) -> Meta {
        Meta {
            key: "cache-visibility",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let cache = cx.cache().await?;
        let choices = ["private", "internal", "public"]
            .map(|level| Choice::new(level, visibility_label(level)).about(visibility_about(level)))
            .to_vec();
        Ok(
            Form::new("Change cache visibility", cx.route.base_path.clone())
                .intro(format!("Decide who can download from {}.", cache.slug))
                .field(
                    Field::cards("visibility", "Who can use this cache?", choices)
                        .value(cache.visibility)
                        .required(),
                ),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let cache = cx.cache().await?;
        let chosen = values.get("visibility");
        if chosen == cache.visibility {
            return Err(ActionError::field(
                "visibility",
                "This is already the current setting. Choose another to make a change.",
            ));
        }

        let planned = plan_update(cx, &cache, key, &["visibility"], |desired| {
            desired.visibility = chosen.to_string();
        })
        .await;
        let summary = format!("change who can download from {}.", cache.slug);
        let review = match planned {
            Ok(response) => review_of(response, summary)?,
            Err(error) => match public_routes(cx, chosen).await? {
                routes if routes.is_empty() => return Err(error.into()),
                routes => blocked_by_routes(cx, summary, &routes),
            },
        }
        .changes([Change::update(
            "Can download",
            visibility_label(&cache.visibility),
            visibility_label(chosen),
        )])
        .consequence(visibility_about(chosen))
        .confirm("Change visibility");

        let rank = |visibility: &str| match visibility {
            "public" => 2,
            "internal" => 1,
            _ => 0,
        };
        Ok(if rank(chosen) > rank(&cache.visibility) {
            review.consequence(
                "Files people have already downloaded can't be taken back if you change this later.",
            )
        } else {
            review.warning(
                "Machines that download without a token will fall back to building from source, or fail. Give them a token first.",
            )
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Visibility changed").await
    }
}

/// Lists enabled addresses that let anyone in, when narrowing visibility.
async fn public_routes(cx: &Cx, chosen: &str) -> Result<Vec<String>, PageError> {
    use pb::delivery_access_policy::Policy;
    if chosen == "public" {
        return Ok(Vec::new());
    }
    let public = |route: &pb::Route| {
        route.spec.as_ref().is_some_and(|spec| {
            spec.enabled
                && spec
                    .access_policy
                    .as_ref()
                    .is_some_and(|access| matches!(access.policy, Some(Policy::Public(true))))
        })
    };
    Ok(topology(cx)
        .await?
        .map(|topology| {
            topology
                .routes
                .iter()
                .filter(|route| public(route))
                .map(|route| route.canonical_rendered_url.clone())
                .collect()
        })
        .unwrap_or_default())
}

fn blocked_by_routes(cx: &Cx, summary: String, routes: &[String]) -> Review {
    Review::direct(summary)
        .blocker("An address of this cache is still open to everyone. Turn it off or restrict it, then come back.")
        .illustration(maud::html! {
            ul { @for route in routes { li { code { (route) } } } }
            p { a href=(cx.page_href("delivery")) { "Open delivery" } }
        })
}

/// Changes priority, bulk lookups, and compression.
pub(super) struct ChangeClientBehavior;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeClientBehavior {
    fn meta(&self) -> Meta {
        Meta {
            key: "cache-client",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let cache = cx.cache().await?;
        let compression = vec![
            Choice::new("zstd", "Zstandard").about("Recommended. Small files that unpack quickly."),
            Choice::new("xz", "XZ").about("Smallest files, but slower to pack and unpack."),
            Choice::new("none", "None")
                .about("Fastest to serve on a local network. Uses the most storage and bandwidth."),
        ];
        Ok(Form::new("Client behavior", cx.route.base_path.clone())
            .intro("These settings tell Nix how to use this cache when a machine has several.")
            .field(
                Field::text("priority", "Priority")
                    .hint("Lower numbers are asked first. cache.nixos.org uses 40.")
                    .help("Nix asks each cache in priority order and downloads from the first one that has the file. Use a number below 40 to prefer this cache over the public one.")
                    .value(cache.nix_priority.to_string())
                    .rule(Rule::Range(1, 2_147_483_647))
                    .required(),
            )
            .field(
                Field::switch("mass_query", "Allow bulk lookups")
                    .hint("Lets Nix ask about thousands of files at once. Turn it off only if the storage behind this cache is slow.")
                    .on(cache.want_mass_query),
            )
            .field(
                Field::cards("compression", "Compression for new uploads", compression)
                    .hint("Files already stored keep the compression they have.")
                    .value(cache.compression)
                    .required(),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let cache = cx.cache().await?;
        let priority = values
            .integer("priority")
            .and_then(|priority| u32::try_from(priority).ok())
            .ok_or_else(|| ActionError::field("priority", "Enter a whole number of 1 or more."))?;
        let mass_query = values.flag("mass_query");
        let compression = values.get("compression");

        let changes = [
            Change::update(
                "Priority",
                cache.nix_priority.to_string(),
                priority.to_string(),
            ),
            Change::update(
                "Bulk lookups",
                allowed(cache.want_mass_query),
                allowed(mass_query),
            ),
            Change::update(
                "Compression for new uploads",
                compression_label(&cache.compression),
                compression_label(compression),
            ),
        ];
        if changes.iter().all(Option::is_none) {
            return Err(ActionError::field(
                "priority",
                "Nothing is different yet. Change a setting to continue.",
            ));
        }

        let fields = ["nix_priority", "want_mass_query", "compression"];
        let response = plan_update(cx, &cache, key, &fields, |desired| {
            desired.nix_priority = priority;
            desired.want_mass_query = mass_query;
            desired.compression = compression.to_string();
        })
        .await?;

        let mut review = review_of(
            response,
            format!("change how Nix clients use {}.", cache.slug),
        )?
        .changes(changes)
        .confirm("Save changes");
        if priority != cache.nix_priority {
            review = review.consequence(
                "Machines remember a cache's priority for up to a week, so the new order takes effect gradually.",
            );
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Client behavior changed").await
    }
}

fn allowed(on: bool) -> &'static str {
    if on { "Allowed" } else { "Discouraged" }
}
