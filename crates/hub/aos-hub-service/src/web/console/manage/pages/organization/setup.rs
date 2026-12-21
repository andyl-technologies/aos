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
use crate::web::console::manage::viz::{Task, checklist};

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

    let page = |body| {
        Page::new("Setup", body).lead(
            "Everything a registry needs before people can use it. Leave whenever you like: this page always shows what's really done.",
        )
    };
    let Some(registry) = selected else {
        return Ok(page(html! {
            (checklist(&[Task {
                title: "Create your first registry".into(),
                about: "Choose its name, who can see it, and where files are stored. The remaining steps appear here afterwards.".into(),
                done: false,
                action: Some(("Create registry".into(), cx.action_href("registry-create"))),
            }]))
        }));
    };

    let progress = Progress::load(cx, registry).await?;
    let required = progress.required(&registry.slug);
    let done = required.iter().filter(|task| task.done).count();
    let address = format!(
        "{}/{}",
        cx.deps.external_url.trim_end_matches('/'),
        registry.slug
    );
    let body = html! {
        (picker(cx, &registries, &registry.slug))
        @if let Some(next) = required.iter().find(|task| !task.done) {
            (ui::note(Tone::Quiet, &format!("{done} of {} done", required.len()), html! {
                p { "Next: " (next.title) "." }
            }))
        } @else {
            (ui::note(Tone::Good, "This registry is ready", html! {
                p { "People and machines can use it at this address:" }
                (ui::copyable(&address))
            }))
        }
        (ui::live("setup-steps", progress.is_waiting(), html! {
            (ui::section("Get ready to publish", "", checklist(&required)))
        }))
        (ui::section(
            "Optional",
            "Add these whenever you need them. The registry works without them.",
            checklist(&progress.optional(cx, registry)),
        ))
    };
    Ok(page(body).action(ui::button_secondary(
        "Create another registry",
        &cx.action_href("registry-create"),
    )))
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
                title: "Create the registry".into(),
                about: format!("{slug} exists."),
                done: true,
                action: None,
            },
            Task {
                title: "Connect storage".into(),
                about: match self.storage {
                    Storage::Unknown => {
                        "You don't have permission to see this registry's storage. Ask an administrator."
                    }
                    Storage::Missing => "Choose the bucket or folder that holds published files.",
                    Storage::Checking => {
                        "The Hub is checking that it can read and write there. This page updates by itself."
                    }
                    _ => "The Hub can read and write there.",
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
                title: "Choose where new releases are written".into(),
                about: match self.storage {
                    Storage::Writable => "New releases have a home.",
                    Storage::Switching => {
                        "The Hub is switching over. This page updates by itself."
                    }
                    Storage::Ready => {
                        "Storage is ready. Make it the primary copy, the one place that accepts new releases."
                    }
                    _ => "Possible once storage has been checked. Exactly one copy accepts new releases; any others follow it.",
                }
                .into(),
                done: writable,
                action: match self.storage {
                    Storage::Ready => open("Choose primary copy", "placements"),
                    Storage::Switching => open("View progress", "placements"),
                    _ => None,
                },
            },
            Task {
                title: "Trust a signing key".into(),
                about: if self.trusts_keys {
                    "Only releases signed by a trusted key are accepted.".into()
                } else {
                    "Add the public key you sign releases with. Unsigned releases are always refused."
                        .into()
                },
                done: self.trusts_keys,
                action: open(
                    if self.trusts_keys { "Review keys" } else { "Add key" },
                    "overview",
                ),
            },
            Task {
                title: "Publish the first release".into(),
                about: if self.published {
                    "Releases are available.".into()
                } else {
                    "Create a token that can publish, then publish from the command line or CI.".into()
                },
                done: self.published,
                action: if self.published {
                    Some(("Browse".into(), format!("/{slug}")))
                } else {
                    Some((
                        "Create publishing token".into(),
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
        let open = |label: &str, key: &str| {
            Some((label.to_string(), registry_href(&registry.slug, key)))
        };
        let verb = |done: bool| if done { "Review" } else { "Set up" };
        let mut tasks = vec![
            Task {
                title: "Offer ready-made builds".into(),
                about: "Attach a binary cache so machines download packages instead of building them.".into(),
                done: self.offers_cache,
                action: open(verb(self.offers_cache), "caches"),
            },
            Task {
                title: "Serve from your own domain".into(),
                about: "Give the registry an address like packages.example.com, or serve it through a CDN.".into(),
                done: self.own_address,
                action: open(verb(self.own_address), "delivery"),
            },
            Task {
                title: "Offer container images".into(),
                about: "Let people pull images from this registry with Docker, Podman, or Kubernetes.".into(),
                done: self.containers,
                action: open(verb(self.containers), "containers"),
            },
        ];
        if cx.allows("members.manage") {
            tasks.push(Task {
                title: "Invite your team".into(),
                about: "Give each person their own access, so you can see who did what.".into(),
                // Only the inviter can judge when everyone is here.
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
