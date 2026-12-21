//! Copying another registry into this one.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop};

const DEFAULT_INTERVAL: i64 = 3_600;
const EVERYTHING: &str = "refs/*";

/// Shows where content is copied from and how that is going.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let lead = "A mirror keeps this registry in step with another one, so your machines depend on your Hub instead of a server you don't control.";
    let Some(mirror) = load(cx).await? else {
        return Ok(Page::new(
            "Upstream mirror",
            html! {
                (ui::empty(
                    "This registry publishes its own content",
                    "Set up a mirror if it should copy releases from another registry instead.",
                    Some(ui::button("Set up mirror", &cx.action_href("mirror-set"))),
                ))
            },
        )
        .lead(lead));
    };

    let pull_through = is_pull_through(mirror.mode);
    let tone = Tone::of(&mirror.state);
    let host = host(&mirror.source_url);
    let body = html! {
        @if !mirror.error.is_empty() {
            (ui::note(Tone::Bad, "The last copy failed", html! {
                p { (sentence(&mirror.error)) }
                p { "Everything copied earlier is still available. The Hub keeps trying on schedule." }
            }))
        }
        (ui::section("Status", "", html! {
            (viz::path("How content reaches machines", &[
                Stop::new("Upstream", host, tone),
                Stop::new(if pull_through { "Fetched on request" } else { "Copied on schedule" }, cx.registry_slug()?, Tone::Good),
                Stop::new("Downloads", "Your machines", Tone::Quiet),
            ]))
            (ui::live("mirror-status", mirror.state == "syncing" || mirror.state == "pending" || mirror.state == "running", ui::facts(&[
                ("State", ui::status(&mirror.state)),
                ("Last copied", ui::time(mirror.last_sync_at)),
                ("Upstream version", ui::hash(&mirror.observed_commit)),
            ])))
            p { a href=(cx.page_href("operations")) { "See copy operations" } }
        }))
        (ui::section_with("Settings", "", ui::button_secondary("Edit mirror", &cx.action_href("mirror-set")), ui::facts(&[
            ("Copies from", html! { (mirror.source_url) }),
            ("Content", html! { @if mirror.refspec == EVERYTHING { "Everything" } @else { code { (mirror.refspec) } } }),
            ("How", html! { (mode_label(pull_through)) }),
            ("Checks for updates", html! { @if pull_through { "When a machine asks" } @else { "Every " (ui::duration(mirror.interval_seconds)) } }),
            ("Signatures", html! { (signature_label(&mirror.signature_policy)) }),
            ("Sign-in", html! { @if mirror.auth_secret_ref.is_empty() { "None, the upstream is public" } @else { "Uses a stored credential" } }),
        ])))
        (ui::section_with("Stop mirroring", "Content that was already copied stays in this registry.",
            ui::button_danger("Remove mirror", &cx.action_href("mirror-remove")), html! {}))
    };
    Ok(Page::new("Upstream mirror", body).lead(lead).action_if(
        !pull_through,
        ui::button("Copy now", &cx.action_href("mirror-sync")),
    ))
}

async fn load(cx: &Cx) -> Result<Option<pb::RegistryMirror>, PageError> {
    let request = pb::GetRegistryMirrorRequest {
        registry_id: cx.registry_slug()?.to_string(),
    };
    match cx.svc.get_registry_mirror(cx.auth(), request).await {
        Ok(response) => Ok(response.mirror),
        Err(RpcError::NotFound(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn existing(cx: &Cx) -> Result<pb::RegistryMirror, PageError> {
    load(cx).await?.ok_or(PageError::NotFound)
}

fn is_pull_through(mode: i32) -> bool {
    mode == pb::RegistryMirrorMode::PullThrough as i32
}

fn mode_label(pull_through: bool) -> &'static str {
    if pull_through {
        "Fetch when requested"
    } else {
        "Keep a full copy"
    }
}

fn signature_label(policy: &str) -> &'static str {
    if policy == "allow_unsigned" {
        "Unsigned content is accepted"
    } else {
        "Only signed content is accepted"
    }
}

fn host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(ToString::to_string))
        .unwrap_or_else(|| url.to_string())
}

/// Creates the mirror or changes its settings.
pub(super) struct SetMirror;

impl SetMirror {
    fn desired(values: &Values) -> pb::RegistryMirrorSpec {
        let pull_through = values.get("mode") == "requested";
        pb::RegistryMirrorSpec {
            source_url: values.get("source").trim_end_matches('/').to_string(),
            refspec: if values.get("content") == "some" {
                values.get("refspec").to_string()
            } else {
                EVERYTHING.to_string()
            },
            auth_secret_ref: if values.flag("private") {
                values.get("credential").to_string()
            } else {
                String::new()
            },
            interval_seconds: if pull_through {
                0
            } else {
                values.quantity("interval").unwrap_or(DEFAULT_INTERVAL)
            },
            signature_policy: if values.flag("unsigned") {
                "allow_unsigned"
            } else {
                "required"
            }
            .to_string(),
            mode: if pull_through {
                pb::RegistryMirrorMode::PullThrough as i32
            } else {
                pb::RegistryMirrorMode::Full as i32
            },
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SetMirror {
    fn meta(&self) -> Meta {
        Meta {
            key: "mirror-set",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let current = load(cx).await?;
        let title = if current.is_some() {
            "Edit mirror"
        } else {
            "Set up a mirror"
        };
        let current = current.unwrap_or_else(|| pb::RegistryMirror {
            refspec: EVERYTHING.to_string(),
            interval_seconds: DEFAULT_INTERVAL,
            signature_policy: "required".to_string(),
            mode: pb::RegistryMirrorMode::Full as i32,
            ..Default::default()
        });
        let some = current.refspec != EVERYTHING;
        let modes = vec![
            Choice::new("copy", mode_label(false))
                .about("Recommended. Copies everything on a schedule, so downloads keep working when the upstream is down."),
            Choice::new("requested", mode_label(true))
                .about("Copies each item the first time someone asks for it. Uses less storage, but new items need the upstream to be reachable."),
        ];
        let content = vec![
            Choice::new("all", "Everything").about("Every release and channel."),
            Choice::new("some", "Only matching branches or tags")
                .about("For example, just the stable releases."),
        ];

        Ok(Form::new(title, cx.page_href("mirror"))
            .step(
                Step::new("Source")
                    .field(
                        Field::text("source", "Upstream address")
                            .hint("The registry to copy from, exactly as its owner publishes it.")
                            .placeholder("https://packages.example.com/team/tools")
                            .value(current.source_url)
                            .required()
                            .rule(Rule::HttpsUrl),
                    )
                    .field(
                        Field::switch("private", "The upstream needs a password or token")
                            .on(!current.auth_secret_ref.is_empty()),
                    )
                    .field(
                        Field::text("credential", "Stored credential reference")
                            .hint("The versioned name your Hub operator gave the credential. Never paste the password itself.")
                            .help("Hub operators keep passwords in the Hub's own secret storage and hand out a reference to one exact version. Ask them to add yours.")
                            .value(current.auth_secret_ref)
                            .required()
                            .when("private", &["on"]),
                    ),
            )
            .step(
                Step::new("Schedule")
                    .field(
                        Field::cards("mode", "How should content be copied?", modes)
                            .value(if is_pull_through(current.mode) { "requested" } else { "copy" })
                            .required(),
                    )
                    .field(
                        Field::duration("interval", "Check for updates every")
                            .hint("An hour suits most registries.")
                            .base_units(if current.interval_seconds > 0 { current.interval_seconds } else { DEFAULT_INTERVAL })
                            .required()
                            .when("mode", &["copy"]),
                    ),
            )
            .step(
                Step::new("Content and safety")
                    .about("The defaults suit almost everyone.")
                    .field(
                        Field::cards("content", "What should be copied?", content)
                            .value(if some { "some" } else { "all" })
                            .required(),
                    )
                    .field(
                        Field::text("refspec", "Pattern")
                            .hint("A Git reference pattern that starts with refs/.")
                            .placeholder("refs/tags/v2.*")
                            .value(if some { current.refspec } else { String::new() })
                            .required()
                            .when("content", &["some"]),
                    )
                    .field(
                        Field::switch("unsigned", "Accept content without a trusted signature")
                            .hint("Leave this off unless the upstream doesn't sign its releases.")
                            .help("Signatures prove that content comes from the upstream's owner. Without them, anyone who takes over the upstream or the connection could send your machines malicious software.")
                            .on(current.signature_policy == "allow_unsigned"),
                    ),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let source = values.get("source");
        if let Ok(url) = url::Url::parse(source) {
            if !url.username().is_empty() || url.password().is_some() {
                errors.insert(
                    "source".into(),
                    "Remove the user name and password, and use a stored credential instead."
                        .into(),
                );
            } else if url.fragment().is_some() {
                errors.insert(
                    "source".into(),
                    "Leave off everything from the # onward.".into(),
                );
            } else if aos_hub_model::url_guard::is_safe_remote_url(source).is_err() {
                errors.insert(
                    "source".into(),
                    "Use an address on the public internet, not one inside a private network."
                        .into(),
                );
            }
        }
        if values.get("content") == "some"
            && !values.get("refspec").is_empty()
            && let Err(message) = check_pattern(values.get("refspec"))
        {
            errors.insert("refspec".into(), message.into());
        }
        if values.get("mode") == "copy" && values.quantity("interval") == Some(0) {
            errors.insert("interval".into(), "Enter at least 1 second.".into());
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = load(cx).await?;
        let desired = Self::desired(values);
        let unsigned = desired.signature_policy == "allow_unsigned";
        let pull_through = is_pull_through(desired.mode);
        let response = cx
            .svc
            .plan_set_registry_mirror(
                cx.auth(),
                pb::PlanRegistryMirrorMutationRequest {
                    registry_id: cx.registry_slug()?.to_string(),
                    desired: Some(desired.clone()),
                    expected_resource_version: current
                        .as_ref()
                        .map(|mirror| mirror.resource_version.clone()),
                    update_mask: vec!["desired".to_string()],
                    idempotency_key: key.to_string(),
                },
            )
            .await?;

        let creating = current.is_none();
        let before = current.unwrap_or_default();
        let was = |text: String| if creating { String::new() } else { text };
        let schedule = |mode: i32, interval: i64| {
            if is_pull_through(mode) {
                "When a machine asks".to_string()
            } else {
                format!("Every {}", ui::duration(interval))
            }
        };
        let credential = |reference: &str| {
            if reference.is_empty() {
                "None".to_string()
            } else {
                reference.to_string()
            }
        };
        let mut review = Review::planned(
            response,
            format!("copy content from {}.", host(&desired.source_url)),
        )?
        .changes([
            Change::update(
                "Copies from",
                before.source_url.clone(),
                desired.source_url.clone(),
            ),
            Change::update(
                "How",
                was(mode_label(is_pull_through(before.mode)).to_string()),
                mode_label(pull_through),
            ),
            Change::update(
                "Checks for updates",
                was(schedule(before.mode, before.interval_seconds)),
                schedule(desired.mode, desired.interval_seconds),
            ),
            Change::update(
                "Content",
                content_name(&before.refspec),
                content_name(&desired.refspec),
            ),
            Change::update(
                "Signatures",
                was(signature_label(&before.signature_policy).to_string()),
                signature_label(&desired.signature_policy),
            ),
            Change::update(
                "Stored credential",
                was(credential(&before.auth_secret_ref)),
                credential(&desired.auth_secret_ref),
            ),
        ])
        .consequence(if pull_through {
            "New items are copied the first time a machine asks for them."
        } else {
            "The first copy starts soon and can take a while for a large registry."
        })
        .confirm(if creating {
            "Set up mirror"
        } else {
            "Save changes"
        });
        review.warnings.clear();
        Ok(if unsigned {
            review.warning("content will be served to your machines without proof of who made it")
        } else {
            review
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .set_registry_mirror(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done("Mirror saved", cx.page_href("mirror")))
    }
}

fn check_pattern(pattern: &str) -> Result<(), &'static str> {
    if !pattern.starts_with("refs/") {
        Err("Start the pattern with refs/, for example refs/tags/v2.*")
    } else if pattern.contains("..") || pattern.chars().any(char::is_whitespace) {
        Err("Remove spaces and double periods from the pattern.")
    } else {
        Ok(())
    }
}

/// Starts a copy without waiting for the schedule.
pub(super) struct SyncMirror;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SyncMirror {
    fn meta(&self) -> Meta {
        Meta {
            key: "mirror-sync",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let mirror = existing(cx).await?;
        Ok(Form::new("Copy from upstream now", cx.page_href("mirror"))
            .intro(format!(
                "The Hub checks {} right away instead of waiting for the schedule.",
                host(&mirror.source_url)
            ))
            .submit("Copy now"))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let mirror = existing(cx).await?;
        let response = cx
            .svc
            .plan_sync_registry_mirror(
                cx.auth(),
                pb::PlanSyncRegistryMirrorRequest {
                    registry_id: cx.registry_slug()?.to_string(),
                    expected_resource_version: mirror.resource_version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(
            response,
            format!("copy new content from {} now.", host(&mirror.source_url)),
        )?
        .confirm("Copy now");
        // The service's note only says that copying starts after confirmation.
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .sync_registry_mirror(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done("Copy started", cx.page_href("mirror")))
    }
}

/// Names what a pattern copies.
fn content_name(refspec: &str) -> &str {
    if refspec == EVERYTHING {
        "Everything"
    } else {
        refspec
    }
}

/// Stops copying from the upstream.
pub(super) struct RemoveMirror;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemoveMirror {
    fn meta(&self) -> Meta {
        Meta {
            key: "mirror-remove",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let mirror = existing(cx).await?;
        Ok(Form::new("Remove the mirror", cx.page_href("mirror"))
            .intro("You can set it up again later.")
            .field(Field::hidden("version", mirror.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let mirror = existing(cx).await?;
        let response = cx
            .svc
            .plan_delete_registry_mirror(
                cx.auth(),
                pb::PlanDeleteTopologyResourceRequest {
                    stable_id: cx.registry_slug()?.to_string(),
                    expected_resource_version: Some(values.get("version").to_string()),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(
            response,
            format!("stop copying from {}.", host(&mirror.source_url)),
        )?
        .change(Change::remove("Copies from", mirror.source_url))
        .consequence("Releases that were already copied stay available.")
        .consequence("New releases from the upstream won't appear here any more.")
        .confirm("Remove mirror");
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_registry_mirror(
                cx.auth(),
                confirm!(confirmed, ApplyDeleteTopologyResourceRequest),
            )
            .await?;
        Ok(Receipt::done("Mirror removed", cx.page_href("mirror")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_answers_do_not_leak_into_the_saved_mirror() {
        // The browser submits fields it hides, so stale answers must be dropped.
        let values = Values::from_query(
            "source=https://up.example/a/&mode=requested&interval=5&interval__unit=60&content=all&refspec=refs/tags/x&credential=old",
        );

        let desired = SetMirror::desired(&values);

        assert_eq!(desired.source_url, "https://up.example/a");
        assert_eq!(desired.interval_seconds, 0);
        assert_eq!(desired.refspec, EVERYTHING);
        assert!(desired.auth_secret_ref.is_empty());
        assert_eq!(desired.signature_policy, "required");
    }

    #[test]
    fn patterns_name_what_to_fix() {
        assert!(check_pattern("refs/tags/v2.*").is_ok());
        assert!(check_pattern("tags/v2").is_err());
        assert!(check_pattern("refs/tags/a..b").is_err());
        assert!(check_pattern("refs/tags/a b").is_err());
    }
}
