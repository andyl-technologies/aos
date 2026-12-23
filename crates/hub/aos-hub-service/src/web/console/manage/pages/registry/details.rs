//! The registry's signed description: name, summary, introduction, and support.

use aos_hub_api as pb;
use maud::{Html, html};

use super::draft;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form, Rule, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Largest value the service accepts for the long fields.
const MAX_BYTES: usize = 64 * 1024;

/// Releases offered as suggestions, newest first.
const SUGGESTED_RELEASES: u32 = 100;

/// Shows the signed description, or nothing before the first release.
pub(super) async fn section(cx: &Cx, registry: &pb::Registry) -> Html {
    if registry.last_indexed_commit.is_empty() {
        return html! {};
    }
    // The rest of the overview stays useful when signed content can't be read.
    let Ok((metadata, _)) = load(cx).await else {
        return ui::section(
            "Details",
            html! { p.dim { "Signed metadata unavailable. Retry shortly." } },
        );
    };
    let latest_release = if metadata.default_release.trim().is_empty() {
        latest_release(cx).await
    } else {
        None
    };
    let edit = html! {
        @if cx.allows("registry.configure") { (ui::button_secondary("Edit details", &cx.action_href("details"))) }
    };
    ui::section_with(
        "Details",
        edit,
        ui::facts(&[
            ("Display name", html! { (metadata.name) }),
            ("Description", or_unset(&metadata.description)),
            (
                "README",
                html! {
                    @if metadata.readme.trim().is_empty() { span.dim { "Unset" } }
                    @else { (metadata.readme.lines().count()) " lines" }
                },
            ),
            (
                "Default release",
                default_release_html(&metadata.default_release, latest_release.as_deref()),
            ),
            (
                "Support policy",
                html! {
                    @if metadata.support_toml.trim().is_empty() { span.dim { "Unset" } }
                    @else { details.technical { summary { "View TOML" } pre { code { (metadata.support_toml) } } } }
                },
            ),
        ]),
    )
}

fn or_unset(value: &str) -> Html {
    html! { @if value.trim().is_empty() { span.dim { "Unset" } } @else { (value) } }
}

fn default_release_html(configured: &str, latest: Option<&str>) -> Html {
    if !configured.trim().is_empty() {
        return html! { (configured) };
    }
    match latest {
        Some(semver) => html! { "Auto (" (semver) ")" },
        None => html! { span.dim { "Auto" } },
    }
}

async fn latest_release(cx: &Cx) -> Option<String> {
    let slug = cx.registry_slug().ok()?.to_string();
    let response = cx
        .svc
        .list_releases(
            cx.auth(),
            pb::ListReleasesRequest {
                slug,
                page_size: 1,
                page_token: String::new(),
            },
        )
        .await
        .ok()?;
    response
        .releases
        .into_iter()
        .next()
        .map(|release| release.semver)
}

async fn load(cx: &Cx) -> Result<(pb::RegistryMetadata, String), PageError> {
    let response = cx
        .svc
        .get_registry_metadata(
            cx.auth(),
            pb::GetRegistryRequest {
                slug: cx.registry_slug()?.to_string(),
            },
        )
        .await?;
    Ok((
        response.metadata.unwrap_or_default(),
        response.resource_version,
    ))
}

/// Edits the signed description.
pub(super) struct EditDetails;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditDetails {
    fn meta(&self) -> Meta {
        Meta {
            key: "details",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let (metadata, _) = load(cx).await?;
        Ok(Form::new("Edit details", cx.route.base_path.clone())
            .field(
                Field::text("name", "Display name")
                    .hint(format!("Slug /{} does not change.", cx.registry_slug()?))
                    .value(metadata.name)
                    .required()
                    .rule(Rule::MaxLength(256)),
            )
            .field(
                Field::area("description", "Description", 3)
                    .value(metadata.description)
                    .rule(Rule::MaxLength(4_096)),
            )
            .field(
                Field::area("readme", "README", 14)
                    .hint("Markdown, max 64 KiB.")
                    .value(metadata.readme),
            )
            .field(
                Field::combobox("default_release", "Default release")
                    .hint("Blank defaults to latest release.")
                    .value(metadata.default_release),
            )
            .field(
                Field::code("support", "Support policy", 8)
                    .hint("TOML, max 64 KiB.")
                    .help("Controls supported and end-of-life release labels.")
                    .value(metadata.support_toml),
            ))
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "default_release" {
            return Ok(Vec::new());
        }
        let releases = releases(cx).await?;
        Ok(releases
            .into_iter()
            .filter(|release| release.semver.contains(query))
            .take(20)
            .map(|release| Suggestion {
                about: ui::relative(release.tagged_at, aos_hub_model::clock::now_unix_secs()),
                label: release.semver.clone(),
                value: release.semver,
            })
            .collect())
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        for field in ["readme", "support"] {
            let size = values.raw(field).len();
            if size > MAX_BYTES {
                let excess = ui_size(size - MAX_BYTES);
                errors.insert(
                    field.to_string(),
                    format!("Exceeds 64 KiB limit by {excess}."),
                );
            }
        }
        if let Err(error) = toml::from_str::<toml::Table>(values.raw("support")) {
            errors.entry("support".to_string()).or_insert_with(|| {
                format!("Invalid TOML: {}.", error.message().trim_end_matches('.'))
            });
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (current, version) = load(cx).await?;
        let desired = pb::RegistryMetadata {
            name: values.get("name").to_string(),
            description: values.get("description").to_string(),
            readme: normalized(values.raw("readme")),
            default_release: values.get("default_release").to_string(),
            support_toml: normalized(values.raw("support")),
        };
        // Only edited fields are sent, so formatting and comments elsewhere in
        // the signed file survive.
        let mask: Vec<String> = [
            ("name", &current.name, &desired.name),
            ("description", &current.description, &desired.description),
            ("readme", &current.readme, &desired.readme),
            (
                "default_release",
                &current.default_release,
                &desired.default_release,
            ),
            ("support_toml", &current.support_toml, &desired.support_toml),
        ]
        .into_iter()
        .filter(|(_, before, after)| before.trim() != after.trim())
        .map(|(field, _, _)| field.to_string())
        .collect();
        if mask.is_empty() {
            return Err(ActionError::field("name", "No fields changed."));
        }

        let summary = |text: &str| match text.trim().lines().count() {
            0 => String::new(),
            1 => "1 line".to_string(),
            lines => format!("{lines} lines"),
        };
        let edited = |field: &str| mask.iter().any(|name| name == field);
        let long_change = |field: &str, label: &str, before: &str, after: &str| {
            edited(field).then(|| {
                let (before, after) = (summary(before), summary(after));
                Change::update(label, before.clone(), after.clone())
                    .unwrap_or_else(|| Change::add(label, format!("{after}, edited")))
            })
        };
        let changes = [
            Change::update("Display name", current.name.clone(), desired.name.clone()),
            Change::update(
                "Description",
                current.description.clone(),
                desired.description.clone(),
            ),
            long_change("readme", "README", &current.readme, &desired.readme),
            Change::update(
                "Default release",
                current.default_release.clone(),
                desired.default_release.clone(),
            ),
            long_change(
                "support_toml",
                "Support policy",
                &current.support_toml,
                &desired.support_toml,
            ),
        ];

        let response = cx
            .svc
            .plan_update_registry_metadata(
                cx.auth(),
                pb::PlanUpdateRegistryMetadataRequest {
                    slug: cx.registry_slug()?.to_string(),
                    desired: Some(desired),
                    update_mask: mask,
                    expected_resource_version: version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, "update registry details.")?
            .changes(changes)
            .confirm("Save draft");
        // The service's only warning repeats the draft consequence in jargon.
        review.warnings.clear();
        Ok(review.consequence(draft::DRAFT_CONSEQUENCE))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .update_registry_metadata(cx.auth(), confirm!(confirmed, ApplyRegistryMutationRequest))
            .await?;
        Ok(draft::receipt(
            cx,
            &response.change_id,
            cx.route.base_path.clone(),
        ))
    }
}

async fn releases(cx: &Cx) -> Result<Vec<pb::Release>, PageError> {
    let response = cx
        .svc
        .list_releases(
            cx.auth(),
            pb::ListReleasesRequest {
                slug: cx.registry_slug()?.to_string(),
                page_size: SUGGESTED_RELEASES,
                page_token: String::new(),
            },
        )
        .await?;
    Ok(response.releases)
}

/// Undoes the CRLF line endings that browsers submit from text areas.
fn normalized(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn ui_size(bytes: usize) -> String {
    crate::web::render::human_size(u64::try_from(bytes).unwrap_or(u64::MAX))
}
