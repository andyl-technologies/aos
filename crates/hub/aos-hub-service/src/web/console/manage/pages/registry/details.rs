//! The registry's signed description: name, summary, introduction, and support.

use aos_hub_api as pb;
use maud::{Html, html};

use super::draft;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Errors, Field, Form, Rule, Step, Suggestion};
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
    let about = "Shown on the registry's public pages. It's part of the signed configuration, so changes are merged with a signing key.";
    // The rest of the overview stays useful when signed content can't be read.
    let Ok((metadata, _)) = load(cx).await else {
        return ui::section(
            "Name and description",
            about,
            html! { p.dim { "The signed description can't be read right now. Try again in a moment." } },
        );
    };
    let edit = html! {
        @if cx.allows("registry.configure") { (ui::button_secondary("Edit details", &cx.action_href("details"))) }
    };
    ui::section_with(
        "Name and description",
        about,
        edit,
        ui::facts(&[
            ("Name", html! { (metadata.name) }),
            ("Description", or_unset(&metadata.description)),
            (
                "Introduction",
                html! {
                    @if metadata.readme.trim().is_empty() { span.dim { "Not set" } }
                    @else { (metadata.readme.lines().count()) " lines, shown on the registry's front page" }
                },
            ),
            ("Default release", or_unset(&metadata.default_release)),
            (
                "Support policy",
                html! {
                    @if metadata.support_toml.trim().is_empty() { span.dim { "Not set" } }
                    @else { details.technical { summary { "Published" } pre { code { (metadata.support_toml) } } } }
                },
            ),
        ]),
    )
}

fn or_unset(value: &str) -> Html {
    html! { @if value.trim().is_empty() { span.dim { "Not set" } } @else { (value) } }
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
        Ok(Form::new("Edit registry details", cx.route.base_path.clone())
            .intro("Visitors see these on the registry's public pages.")
            .step(
                Step::new("Name")
                    .field(
                        Field::text("name", "Name")
                            .hint(format!("The address stays /{}, so existing machines keep working.", cx.registry_slug()?))
                            .value(metadata.name)
                            .required()
                            .rule(Rule::MaxLength(256)),
                    )
                    .field(
                        Field::area("description", "Short description", 3)
                            .hint("One or two sentences, shown in lists and search results.")
                            .value(metadata.description)
                            .rule(Rule::MaxLength(4_096)),
                    ),
            )
            .step(
                Step::new("Introduction").field(
                    Field::area("readme", "Introduction", 14)
                        .hint("Shown on the registry's front page. You can use Markdown.")
                        .value(metadata.readme),
                ),
            )
            .step(
                Step::new("Releases and support")
                    .about("Both are optional.")
                    .field(
                        Field::combobox("default_release", "Default release")
                            .hint("The version visitors see first. Leave it empty to always show the newest.")
                            .value(metadata.default_release),
                    )
                    .field(
                        Field::code("support", "Support policy", 8)
                            .hint("Which releases you maintain and for how long, written as TOML.")
                            .help("The Hub uses this to label releases as supported or past their end of life. Leave it empty if you don't make promises about support.")
                            .value(metadata.support_toml),
                    ),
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
                    format!("This is {excess} too long. The limit is 64 KiB."),
                );
            }
        }
        if let Err(error) = toml::from_str::<toml::Table>(values.raw("support")) {
            errors.entry("support".to_string()).or_insert_with(|| {
                format!(
                    "This isn't valid TOML: {}.",
                    error.message().trim_end_matches('.')
                )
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
            return Err(ActionError::field(
                "name",
                "Nothing has changed yet. Edit a field to continue.",
            ));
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
            Change::update("Name", current.name.clone(), desired.name.clone()),
            Change::update(
                "Short description",
                current.description.clone(),
                desired.description.clone(),
            ),
            long_change("readme", "Introduction", &current.readme, &desired.readme),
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
        let mut review = Review::planned(response, "change how the registry describes itself.")?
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
