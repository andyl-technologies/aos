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
use crate::web::console::manage::form::{Errors, Field, Form};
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
                html! {
                    a href=(shared::registry_href(&registry.slug, "overview")) { (registry.slug) }
                    @if !registry.description.is_empty() { small { (registry.description) } }
                },
                html! { (visibility_label(&registry.visibility)) },
                catalog_status(registry),
                html! { (ui::time(registry.indexed_at)) },
            ]
        })
        .collect();
    let table = ui::table(
        "Registries",
        &["Registry", "Visibility", "Status", "Updated"],
        &rows,
        ui::empty("No registries", can_create.then(|| create.clone())),
    );
    Ok(Page::new(
        "Registries",
        ui::filterable("registries", rows.len(), table),
    )
    .action_if(can_create && !rows.is_empty(), create))
}

fn catalog_status(registry: &pb::Registry) -> maud::Html {
    if registry.last_indexed_commit.is_empty() && registry.index_state != "failed" {
        ui::badge(Tone::Quiet, "Empty")
    } else {
        match registry.index_state.as_str() {
            "fresh" => ui::badge(Tone::Good, "Ready"),
            "indexing" => ui::badge(Tone::Busy, "Updating"),
            "stale" => ui::badge(Tone::Warn, "Stale"),
            "failed" => ui::badge(Tone::Bad, "Failed"),
            other => ui::status(other),
        }
    }
}

/// Bookmarkable entry page for registry creation.
pub(super) fn start(cx: &Cx) -> Page {
    shared::start_page(
        "Create registry",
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
            "Registry {slug} already exists. Choose another slug."
        )));
    }
    if shared::caches(cx, &cx.scope_key().await?)
        .await?
        .iter()
        .any(|cache| cache.slug == slug)
    {
        return Ok(Some(format!(
            "Cache {slug} already exists. Registries and caches share a namespace."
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
            "Project {slug} already exists. Choose another slug."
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
            return Some("Public key only. Never paste a private key or .secret file.".to_string());
        }
        if !line.contains(":Ed25519:")
            || aos_registry_format::sshsig::trusted_key_ed25519(line).is_err()
        {
            return Some(format!(
                "Line {line_number}: invalid key. Expected <name>:Ed25519:<base64>."
            ));
        }
        if !seen.insert(line) {
            return Some(format!("Line {line_number}: duplicate key. Remove it."));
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
        Ok(Form::new("Create registry", cx.page_href("registries"))
            .field(
                Field::text("name", "Slug")
                    .hint(format!("Lowercase slug under {organization}/. Permanent."))
                    .placeholder("tools")
                    .required(),
            )
            .field(projects::location_field(cx, "project", "Project").await?)
            .field(visibility_field("registry"))
            .field(storage::field(cx).await?)
            .field(
                Field::code("trust_keys", "Signing keys", 3)
                    .hint("One per line: <name>:Ed25519:<base64>. Public keys only.")
                    .help("Generate with `apr keys generate initial --registry <slug>`. Leave blank to add later.")
                    .placeholder("tools:Ed25519:AAAA…"),
            ))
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
        let keys = pinned_keys(values);
        if !keys.is_empty()
            && let Some(problem) = key_problem(&keys)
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
                    format!("{slug} is already in use. Choose another slug."),
                )
            })?;

        let mut review = Review::planned(response, format!("create registry {slug}."))?
            .change(Change::add("Slug", &slug))
            .change(Change::add(
                "Visibility",
                visibility_label(values.get("visibility")),
            ))
            .change(Change::add(
                "Signing keys",
                if keys.is_empty() {
                    "None".to_string()
                } else {
                    keys.join("\n")
                },
            ))
            .change(Change::add(
                "Storage",
                binding
                    .as_ref()
                    .map_or("Configure later", |binding| storage::name(binding)),
            ))
            .consequence("Slug is permanent.")
            .confirm("Create registry");
        review.warnings.clear();
        if keys.is_empty() {
            review = review.consequence("Publishing is blocked until a signing key is trusted.");
        }
        if values.get("visibility") == "public" {
            review = review.consequence("Public releases cannot be recalled once downloaded.");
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
                .page(html! { (storage) })
                .link("Continue setup", setup)
                .link(
                    "Open settings",
                    shared::registry_href(&registry.slug, "overview"),
                ),
        )
    }
}

/// Returns the keys to trust, ignoring text left behind a legacy opt-out value.
fn pinned_keys(values: &Values) -> Vec<String> {
    if values.get("signing") == "later" {
        Vec::new()
    } else {
        values.lines("trust_keys")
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
