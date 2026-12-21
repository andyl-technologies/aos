//! Registries of an organization, and guided creation of one.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::shared::{self, segment_problem, visibility_field, visibility_label};
use super::{projects, storage};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Lists the organization's registries.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let registries = shared::registries(cx, cx.org_slug()?).await?;
    let can_create = cx.allows("registry.configure");
    let create = ui::button("Create registry", &cx.action_href("registry-create"));
    let rows: Vec<_> = registries
        .iter()
        .map(|registry| {
            vec![
                // Addresses are unique, while published names often repeat.
                html! {
                    a href=(shared::registry_href(&registry.slug, "overview")) { (registry.slug) }
                    @if !registry.description.is_empty() { small { (registry.description) } }
                },
                html! { (visibility_label(&registry.visibility)) },
                catalog_status(registry),
                html! { (ui::time(registry.indexed_at)) },
                html! {
                    @if can_create && registry.last_indexed_commit.is_empty() {
                        a href=(with_query(&cx.page_href("setup"), &[("registry", &registry.slug)])) {
                            "Continue setup" span.sr-only { " of " (registry.slug) }
                        }
                    } @else {
                        a href=(format!("/{}", registry.slug)) { "Browse" span.sr-only { " " (registry.slug) } }
                    }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Registries",
        &[
            "Registry",
            "Visible to",
            "Status",
            "Last updated",
            "Actions",
        ],
        &rows,
        ui::empty(
            "No registries yet",
            "A registry is where you publish packages and releases, and where machines get their updates.",
            can_create.then(|| create.clone()),
        ),
    );
    Ok(Page::new(
        "Registries",
        ui::filterable("registries", rows.len(), table),
    )
    .lead("Each registry has its own releases, access, and storage.")
    .action_if(can_create && !rows.is_empty(), create))
}

fn catalog_status(registry: &pb::Registry) -> maud::Html {
    if registry.last_indexed_commit.is_empty() && registry.index_state != "failed" {
        ui::badge(Tone::Quiet, "Nothing published")
    } else {
        match registry.index_state.as_str() {
            "fresh" => ui::badge(Tone::Good, "Up to date"),
            "indexing" => ui::badge(Tone::Busy, "Updating"),
            "stale" => ui::badge(Tone::Warn, "Out of date"),
            "failed" => ui::badge(Tone::Bad, "Couldn't be read"),
            other => ui::status(other),
        }
    }
}

/// Explains registry creation at its bookmarkable address.
pub(super) fn start(cx: &Cx) -> Page {
    shared::start_page(
        "Create a registry",
        "A registry is where you publish packages and releases, and where machines get their updates.",
        &[
            "Decide on a short name. It becomes a permanent part of the registry's address.",
            "Have the public signing key you publish with at hand, or add it afterwards.",
            "Know where files should be stored, or decide that later too.",
        ],
        "Create registry",
        &cx.action_href("registry-create"),
    )
}

/// Returns the address the new registry will have.
fn slug(organization: &str, values: &Values) -> String {
    let name = values.get("name");
    match values.get("project") {
        "" => format!("{organization}/{name}"),
        project => format!("{organization}/{project}/{name}"),
    }
}

/// Finds what already uses an address. Registries and caches share one
/// namespace, so both are checked.
pub(super) async fn name_conflict(cx: &Cx, slug: &str) -> Result<Option<String>, PageError> {
    if shared::registries(cx, cx.org_slug()?)
        .await?
        .iter()
        .any(|registry| registry.slug == slug)
    {
        return Ok(Some(format!(
            "There's already a registry at {slug}. Choose another name."
        )));
    }
    if shared::caches(cx, &cx.scope_key().await?)
        .await?
        .iter()
        .any(|cache| cache.slug == slug)
    {
        return Ok(Some(format!(
            "A cache already uses {slug}. Registries and caches can't share a name."
        )));
    }
    if shared::projects(cx, cx.org_slug()?)
        .await?
        .iter()
        .any(|project| {
            slug.split_once('/')
                .is_some_and(|(_, path)| path == project.path)
        })
    {
        return Ok(Some(format!(
            "A project already uses {slug}. Choose another name."
        )));
    }
    Ok(None)
}

/// Checks pasted public keys and says which line is wrong.
fn key_problem(lines: &[String]) -> Option<String> {
    let mut seen = std::collections::BTreeSet::new();
    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        if line.contains("PRIVATE KEY") {
            return Some(
                "That's a private key. Never share it. Paste the public key instead.".to_string(),
            );
        }
        if !line.contains(":Ed25519:")
            || aos_registry_format::sshsig::trusted_key_ed25519(line).is_err()
        {
            return Some(format!(
                "Line {line_number} isn't a public signing key. It should look like tools:Ed25519:AAAA…"
            ));
        }
        if !seen.insert(line) {
            return Some(format!("Line {line_number} repeats a key. Remove it."));
        }
    }
    None
}

/// Creates a registry and, if asked, connects its first storage.
pub(super) struct CreateRegistry;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateRegistry {
    fn meta(&self) -> Meta {
        Meta {
            key: "registry-create",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let organization = cx.org_slug()?;
        Ok(Form::new("Create a registry", cx.page_href("registries"))
            .intro("You can change everything except the address later.")
            .step(
                Step::new("Name")
                    .field(
                        Field::text("name", "Name")
                            .hint(format!("Becomes the address, like {organization}/tools. Lowercase, and permanent."))
                            .placeholder("tools")
                            .required(),
                    )
                    .field(
                        projects::location_field(cx, "project", "Project")
                            .await?
                            .hint("Optional. A project groups registries so you can manage access to them together."),
                    ),
            )
            .step(
                Step::new("Visibility")
                    .about("Start private if you're unsure. You can open it up at any time, but you can't take back what others have already downloaded.")
                    .field(visibility_field("registry")),
            )
            .step(
                Step::new("Signing key")
                    .about("Releases are signed on your side. The Hub, and every machine that installs from here, accepts only releases signed by a key you trust.")
                    .field(
                        Field::cards(
                            "signing",
                            "Do you have a public signing key?",
                            vec![
                                Choice::new("later", "Add one later")
                                    .about("You can create the registry now. Publishing won't work until a key is trusted."),
                                Choice::new("now", "Yes, I'll paste it")
                                    .about("Use the public half only. The private key never leaves your machine."),
                            ],
                        )
                        .value("later")
                        .required(),
                    )
                    .field(
                        Field::code("trust_keys", "Public keys", 4)
                            .hint("One per line, in the form tools:Ed25519:AAAA…")
                            .help("Create a key pair with “apr keys generate initial --registry tools”, using your registry's name. It prints the public key in this form. Add a second key now if you want a spare for recovery.")
                            .placeholder("tools:Ed25519:AAAA…")
                            .required()
                            .when("signing", &["now"]),
                    ),
            )
            .step(storage::step(cx, "registry").await?))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let name = values.get("name");
        if !name.is_empty() {
            let conflict = match segment_problem(name) {
                Some(problem) => Some(problem.to_string()),
                None => name_conflict(cx, &slug(cx.org_slug()?, values)).await?,
            };
            if let Some(message) = conflict {
                errors.insert("name".to_string(), message);
            }
        }
        if values.get("signing") == "now"
            && let Some(problem) = key_problem(&values.lines("trust_keys"))
        {
            errors.insert("trust_keys".to_string(), problem);
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.org_slug()?;
        let slug = slug(organization, values);
        let keys = pinned_keys(values);
        let binding = storage::selected(cx, values).await?;
        let response = cx
            .svc
            .plan_create_registry(
                cx.auth(),
                pb::PlanCreateRegistryRequest {
                    org_slug: organization.to_string(),
                    project_path: values.get("project").to_string(),
                    name: values.get("name").to_string(),
                    visibility: values.get("visibility").to_string(),
                    trust_keys: keys.clone(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await
            .map_err(|error| {
                shared::taken(
                    error,
                    "name",
                    format!("{slug} is already in use. Choose another name."),
                )
            })?;

        let mut review = Review::planned(response, format!("create the registry {slug}."))?
            .change(Change::add("Address", &slug))
            .change(Change::add(
                "Visible to",
                visibility_label(values.get("visibility")),
            ))
            .change(Change::add(
                "Trusted signing keys",
                if keys.is_empty() {
                    "None yet".to_string()
                } else {
                    keys.join("\n")
                },
            ))
            .change(Change::add(
                "Storage",
                binding
                    .as_ref()
                    .map_or("Decide later", |binding| storage::name(binding)),
            ))
            .consequence("The address is permanent.")
            .confirm("Create registry");
        // The service's own warning speaks of placements and authorities; the
        // consequence below says the same thing in terms of what to do next.
        review.warnings.clear();
        review = review.consequence(
            "You can publish after its storage has been checked. The setup checklist takes you through what's left.",
        );
        if keys.is_empty() {
            review = review
                .consequence("Releases are refused until you trust at least one signing key.");
        }
        if values.get("visibility") == "public" {
            review = review.consequence("Everyone can see that this registry exists right away.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let registry = cx
            .svc
            .apply_create_registry(cx.auth(), confirm!(confirmed, ApplyRegistryMutationRequest))
            .await?
            .registry
            .ok_or_else(|| RpcError::Unavailable("the Hub omitted the new registry".into()))?;
        let storage = storage::finish(
            cx,
            values,
            pb::surface_ref::Target::RegistrySlug(registry.slug.clone()),
            &registry.slug,
            &confirmed.idempotency_key,
        )
        .await;
        let setup = with_query(&cx.page_href("setup"), &[("registry", &registry.slug)]);
        Ok(
            Receipt::done("Registry created", cx.page_href("registries"))
                .page(html! {
                    (storage)
                    p { "The setup checklist shows what's left before you can publish to " code { (registry.slug) } "." }
                })
                .link("Continue setup", setup)
                .link(
                    "Open registry settings",
                    shared::registry_href(&registry.slug, "overview"),
                ),
        )
    }
}

/// Returns the keys to trust, ignoring text left in a hidden field.
fn pinned_keys(values: &Values) -> Vec<String> {
    if values.get("signing") == "now" {
        values.lines("trust_keys")
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_includes_the_project() {
        assert_eq!(
            slug("acme", &Values::from_body(b"name=tools")),
            "acme/tools"
        );
        assert_eq!(
            slug(
                "acme",
                &Values::from_body(b"name=tools&project=platform/web")
            ),
            "acme/platform/web/tools"
        );
    }

    #[test]
    fn keys_from_an_abandoned_choice_are_not_trusted() {
        let values = Values::from_body(b"signing=later&trust_keys=initial:Ed25519:AAAA");
        assert!(pinned_keys(&values).is_empty());
    }

    #[test]
    fn a_private_key_is_refused_before_anything_else() {
        let pasted = ["-----BEGIN OPENSSH PRIVATE KEY-----".to_string()];
        assert!(key_problem(&pasted).is_some_and(|text| text.contains("private key")));
        assert!(
            key_problem(&["initial:Ed25519:nonsense".to_string()])
                .is_some_and(|text| text.starts_with("Line 1"))
        );
        assert!(key_problem(&[]).is_none());
    }
}
