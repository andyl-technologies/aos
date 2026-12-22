//! The setup checklist: what a registry still needs before people can use it.
//!
//! Every answer is computed from the current state, so the checklist can be
//! left and resumed at any time, on any device, and work done elsewhere (from
//! the command line, or by a colleague) counts too. The steps themselves are
//! the ordinary pages and guided changes that manage each part.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::shared::{self, registry_href};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz::Task;

/// Renders progress for the selected registry.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let organization = cx.organization().await?;
    let registries = shared::registries(cx, &organization.slug).await?;
    let wanted = cx.query.get("registry");
    // Without a choice, continue where work is most likely unfinished.
    let selected = registries
        .iter()
        .find(|registry| registry.slug == wanted)
        .or_else(|| {
            registries
                .iter()
                .find(|registry| registry.last_indexed_commit.is_empty())
        })
        .or_else(|| registries.first());

    let page = |body| Page::new("Setup", body);
    let Some(registry) = selected else {
        return Ok(page(html! {
            (render_checklist(&[Task {
                title: "Create registry".into(),
                about: "Set slug, visibility, and storage.".into(),
                done: false,
                action: Some(("Create registry".into(), cx.action_href("registry-create"))),
            }], true))
        }));
    };

    let progress = Progress::load(cx, registry).await?;
    let required = progress.required(&registry.slug);
    let done = required.iter().filter(|task| task.done).count();
    let next_required = required.iter().find(|task| !task.done);
    let address = format!(
        "{}/{}",
        cx.deps.external_url.trim_end_matches('/'),
        registry.slug
    );
    let body = html! {
        (picker(cx, &registries, &registry.slug))
        @if let Some(next) = next_required {
            (ui::note(Tone::Quiet, &format!("{done} of {} complete", required.len()), html! {
                p { "Next: " (next.title) "." }
            }))
        } @else {
            (ui::note(Tone::Good, "Ready", html! {
                (ui::copyable(&address))
            }))
        }
        (ui::live("setup-steps", progress.is_waiting(), html! {
            (ui::section("Required", render_checklist(&required, true)))
        }))
        (ui::section(
            "Optional",
            render_checklist(&progress.optional(cx, registry), false),
        ))
    };
    let create_href = cx.action_href("registry-create");
    let create_button = if next_required.is_some() {
        ui::button_secondary("Create registry", &create_href)
    } else {
        ui::button("Create registry", &create_href)
    };
    Ok(page(body).action(create_button))
}

/// Renders setup tasks with at most one primary action button on the page.
fn render_checklist(tasks: &[Task], primary_next: bool) -> Html {
    let next_index = primary_next
        .then(|| {
            tasks
                .iter()
                .position(|task| !task.done && task.action.is_some())
        })
        .flatten();
    html! {
        ol.checklist {
            @for (index, task) in tasks.iter().enumerate() {
                li.done[task.done] {
                    span.mark {
                        @if task.done {
                            span aria-hidden="true" { "ok" }
                            span.sr-only { "Done: " }
                        } @else {
                            (index + 1)
                        }
                    }
                    div.checklist-text {
                        strong { (task.title) }
                        @if !task.about.is_empty() {
                            span.checklist-about { (task.about) }
                        }
                    }
                    @if let Some((label, href)) = &task.action {
                        @let secondary = Some(index) != next_index;
                        a.button.secondary[secondary] href=(href) { (label) }
                    }
                }
            }
        }
    }
}

/// Lets people switch between registries, without JavaScript.
fn picker(cx: &Cx, registries: &[pb::Registry], selected: &str) -> Html {
    html! {
        @if registries.len() > 1 {
            form.toolbar method="get" action=(cx.page_href("setup")) {
                label for="setup-registry" { "Registry" }
                select #setup-registry.input name="registry" {
                    @for registry in registries {
                        option value=(registry.slug) selected[registry.slug == selected] { (registry.slug) }
                    }
                }
                button.button.secondary type="submit" { "Show" }
            }
        } @else {
            p { "Registry " a href=(registry_href(selected, "overview")) { (selected) } }
        }
    }
}

/// State of the storage that accepts new content.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Storage {
    /// The viewer may not see storage, so its state cannot be claimed.
    #[default]
    Unknown,
    Missing,
    Checking,
    Ready,
    /// Chosen to accept uploads, but the switch has not finished.
    Switching,
    /// Accepts uploads.
    Writable,
}

/// What the server knows about one registry's setup.
#[derive(Debug, Default)]
struct Progress {
    storage: Storage,
    trusts_keys: bool,
    published: bool,
    own_address: bool,
    offers_cache: bool,
    containers: bool,
}

impl Progress {
    async fn load(cx: &Cx, registry: &pb::Registry) -> Result<Self, PageError> {
        let topology = cx
            .svc
            .get_surface_topology(
                cx.auth(),
                pb::GetSurfaceTopologyRequest {
                    surface: Some(pb::SurfaceRef {
                        target: Some(pb::surface_ref::Target::RegistrySlug(registry.slug.clone())),
                    }),
                },
            )
            .await;
        let topology = match topology {
            Ok(topology) => Some(topology),
            Err(error) if error.code() == "permission_denied" => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            storage: topology.as_ref().map_or(Storage::Unknown, storage_state),
            trusts_keys: !registry.trust_keys.is_empty()
                || registry.roster.iter().any(|key| key.status == "active"),
            published: !registry.last_indexed_commit.is_empty(),
            own_address: topology.is_some_and(|topology| !topology.routes.is_empty()),
            offers_cache: !registry.consumer_cache_stack.is_empty(),
            containers: !registry.oci_distribution_origin.is_empty(),
        })
    }

    /// Returns whether the Hub is working on something the page should follow.
    fn is_waiting(&self) -> bool {
        matches!(self.storage, Storage::Checking | Storage::Switching)
    }

    fn required(&self, slug: &str) -> Vec<Task> {
        let open = |label: &str, key: &str| Some((label.to_string(), registry_href(slug, key)));
        let connected = !matches!(self.storage, Storage::Missing | Storage::Unknown);
        let writable = self.storage == Storage::Writable;
        vec![
            Task {
                title: "Create registry".into(),
                about: format!("{slug} created."),
                done: true,
                action: None,
            },
            Task {
                title: "Connect storage".into(),
                about: match self.storage {
                    Storage::Unknown => "No storage permission. Ask an administrator.",
                    Storage::Missing => "Attach a storage binding for published files.",
                    Storage::Checking => "Verifying read/write access. Updates automatically.",
                    _ => "Read/write access verified.",
                }
                .into(),
                done: connected && self.storage != Storage::Checking,
                action: match self.storage {
                    Storage::Unknown => None,
                    Storage::Missing => open("Connect storage", "placements"),
                    _ => open("View storage", "placements"),
                },
            },
            Task {
                title: "Set primary replica".into(),
                about: match self.storage {
                    Storage::Writable => "Primary replica accepts writes.",
                    Storage::Switching => "Promoting primary replica. Updates automatically.",
                    Storage::Ready => "Storage verified. Promote it to primary replica.",
                    _ => "Available after storage verification completes.",
                }
                .into(),
                done: writable,
                action: match self.storage {
                    Storage::Ready => open("Set primary", "placements"),
                    Storage::Switching => open("View progress", "placements"),
                    _ => None,
                },
            },
            Task {
                title: "Trust signing key".into(),
                about: if self.trusts_keys {
                    "Only signed releases are accepted.".into()
                } else {
                    "Add a public signing key. Unsigned releases are rejected.".into()
                },
                done: self.trusts_keys,
                action: open(
                    if self.trusts_keys {
                        "Manage keys"
                    } else {
                        "Add key"
                    },
                    "overview",
                ),
            },
            Task {
                title: "Publish first release".into(),
                about: if self.published {
                    "Releases available.".into()
                } else {
                    "Create a publish token, then publish via CLI or CI.".into()
                },
                done: self.published,
                action: if self.published {
                    Some(("View registry".into(), format!("/{slug}")))
                } else {
                    Some((
                        "Create token".into(),
                        with_query(
                            &format!("/{slug}/-/settings/actions/token-create"),
                            &[("access", "publish"), ("comment", "First release")],
                        ),
                    ))
                },
            },
        ]
    }

    fn optional(&self, cx: &Cx, registry: &pb::Registry) -> Vec<Task> {
        let open =
            |label: &str, key: &str| Some((label.to_string(), registry_href(&registry.slug, key)));
        let verb = |done: bool| if done { "View" } else { "Configure" };
        let mut tasks = vec![
            Task {
                title: "Attach binary cache".into(),
                about: "Serve prebuilt packages alongside this registry.".into(),
                done: self.offers_cache,
                action: open(verb(self.offers_cache), "caches"),
            },
            Task {
                title: "Add custom domain".into(),
                about: "Serve from your own hostname or CDN.".into(),
                done: self.own_address,
                action: open(verb(self.own_address), "delivery"),
            },
            Task {
                title: "Enable containers".into(),
                about: "Serve OCI images for Docker, Podman, and Kubernetes.".into(),
                done: self.containers,
                action: open(verb(self.containers), "containers"),
            },
        ];
        if cx.allows("members.manage") {
            tasks.push(Task {
                title: "Invite members".into(),
                about: "Grant individual accounts instead of sharing credentials.".into(),
                done: false,
                action: Some(("Manage members".into(), cx.page_href("members"))),
            });
        }
        tasks
    }
}

fn storage_state(topology: &pb::GetSurfaceTopologyResponse) -> Storage {
    if topology.placements.is_empty() {
        return Storage::Missing;
    }
    if topology.placements.iter().any(|placement| {
        placement
            .status
            .as_ref()
            .is_some_and(|status| status.effective_write_enabled)
    }) {
        return Storage::Writable;
    }
    let switching = topology.write_authority.as_ref().is_some_and(|authority| {
        !authority.desired_placement_name.is_empty()
            && authority.desired_placement_name != authority.observed_placement_name
            && authority.reconciliation_state != "failed"
    });
    if switching {
        return Storage::Switching;
    }
    let ready = topology.placements.iter().any(|placement| {
        placement
            .observation
            .as_ref()
            .is_some_and(|seen| seen.state == "ready" && seen.completeness == "complete")
    });
    if ready {
        Storage::Ready
    } else {
        Storage::Checking
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topology(state: &str, writable: bool) -> pb::GetSurfaceTopologyResponse {
        pb::GetSurfaceTopologyResponse {
            placements: vec![pb::Placement {
                observation: Some(pb::PlacementObservation {
                    state: state.into(),
                    completeness: "complete".into(),
                    ..Default::default()
                }),
                status: Some(pb::PlacementStatus {
                    effective_write_enabled: writable,
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn storage_progresses_from_missing_to_writable() {
        assert_eq!(storage_state(&Default::default()), Storage::Missing);
        assert_eq!(
            storage_state(&topology("provisioning", false)),
            Storage::Checking
        );
        assert_eq!(storage_state(&topology("ready", false)), Storage::Ready);
        assert_eq!(storage_state(&topology("ready", true)), Storage::Writable);

        let mut switching = topology("ready", false);
        switching.write_authority = Some(pb::SurfaceWriteAuthority {
            desired_placement_name: "primary".into(),
            reconciliation_state: "pending".into(),
            ..Default::default()
        });
        assert_eq!(storage_state(&switching), Storage::Switching);
    }

    #[test]
    fn hidden_storage_is_never_reported_as_done() {
        let tasks = Progress::default().required("acme/tools");
        assert!(!tasks[1].done);
        assert!(tasks[1].action.is_none());
        assert!(!tasks[2].done);
    }

    #[test]
    fn the_checklist_completes_when_everything_is_in_place() {
        let progress = Progress {
            storage: Storage::Writable,
            trusts_keys: true,
            published: true,
            ..Default::default()
        };
        assert!(progress.required("acme/tools").iter().all(|task| task.done));
        assert!(!progress.is_waiting());
    }
}
