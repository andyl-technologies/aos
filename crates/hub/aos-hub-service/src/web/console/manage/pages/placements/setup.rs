//! Adding a stored copy and changing how it's used.

use aos_hub_api as pb;
use maud::{Html, html};

use super::describe::{is_last_reader, location, no_storage, planned_or_blocked, provider};
use super::lifecycle::{copy_href, selected};
use super::surface::{Topology, bindings, desired_state, is_complete_and_ready, kind, read_order};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Task};

/// Number of slots that partial copies divide content into.
const SLOTS: u32 = 65_536;

/// Adds a copy.
pub(super) struct Add;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Add {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-add",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let storage = bindings(cx, &topology.surface).await?;
        let first = topology.placements.is_empty();
        let title = if first {
            "Choose where to store content"
        } else {
            "Add a copy"
        };
        let intro = if first {
            "The first copy becomes the home of your uploads. You can add more copies later."
        } else {
            "A second copy in another place keeps downloads working when the first has problems."
        };

        let mut place = Step::new("Where").about("Pick the storage and give this copy a name.");
        if storage.is_empty() {
            place = place.aside(no_storage(cx));
        }
        let place = place
            .field(
                Field::select("storage", "Storage", storage_choices(&storage, &topology))
                    .hint("Buckets and folders connected to this organization, or shared with it.")
                    .value(suggested_storage(&storage, &topology))
                    .required(),
            )
            .field(
                Field::text("name", "Name")
                    .hint("A short label for this copy. It can't be changed later.")
                    .value(suggested_name(&topology))
                    .rule(Rule::Slug)
                    .rule(Rule::MaxLength(64))
                    .required(),
            )
            .field(
                Field::text("folder", "Folder inside the storage")
                    .hint("Files go in here, so that several copies can share one bucket. The suggested folder suits most people.")
                    .help("The folder also appears in download addresses that a CDN serves straight from this storage. It can't be changed later.")
                    .value(&topology.surface.slug),
            );

        Ok(Form::new(title, cx.page_href("placements"))
            .intro(intro)
            .step(place)
            .step(contents_step())
            .step(use_step(&topology)))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let topology = Topology::load(cx).await?;
        Ok(add_errors(&topology, values))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let storage = bindings(cx, &topology.surface).await?;
        let chosen = storage
            .iter()
            .find(|binding| binding.stable_id == values.get("storage"))
            .ok_or_else(|| ActionError::field("storage", "Choose storage from the list."))?;
        let draft = Draft::read(values);
        let first = topology.placements.is_empty();

        let request = pb::PlanCreatePlacementRequest {
            surface: Some(topology.surface.reference()),
            name: draft.name.clone(),
            binding_id: chosen.stable_id.clone(),
            prefix: draft.folder.clone(),
            kind: draft.kind.clone(),
            desired_state: if draft.on { "active" } else { "offline" }.into(),
            desired_read_enabled: Some(draft.reads),
            read_order: Some(draft.priority),
            hash_range: draft.range,
            requires_conditional_writes: draft.safe_writes,
            idempotency_key: key.to_string(),
            expected_resource_version: String::new(),
        };
        let response = cx.svc.plan_create_placement(cx.auth(), request).await;
        let mut review = planned_or_blocked(
            response,
            format!(
                "add a copy of {} named {}.",
                topology.surface.slug, draft.name
            ),
        )?
        .changes([
            Some(Change::add("Name", &draft.name)),
            Some(Change::add("Storage", storage_name(chosen))),
            Some(Change::add(
                "Folder",
                if draft.folder.is_empty() {
                    "The top level"
                } else {
                    &draft.folder
                },
            )),
            Some(Change::add("Holds", holds(&draft.kind))),
            draft
                .range
                .as_ref()
                .map(|range| Change::add("Which part", super::detail::share_of(range))),
            Some(Change::add(
                "State",
                if draft.on { "In use" } else { "Turned off" },
            )),
            Some(Change::add(
                "Serves downloads",
                if draft.reads {
                    format!("Yes, with priority {}", draft.priority)
                } else {
                    "No".to_string()
                },
            )),
            draft
                .safe_writes
                .then(|| Change::add("Safe overwrite checks", "Required")),
        ])
        .consequence("The copy starts empty. It serves downloads once it's up to date.")
        .confirm("Add copy");

        if first {
            review = review.consequence(
                "Uploads stay off until you check this copy and choose it as the main one. The next page shows how.",
            );
        } else {
            review = review.consequence("Nothing changes for uploads and downloads yet.");
        }
        let writable = chosen
            .capabilities
            .as_ref()
            .is_none_or(|capabilities| capabilities.writes_supported);
        if !writable {
            review = review.warning(
                "The Hub can only read from this storage. The copy can't become the main one, and content can't be copied to it",
            );
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_create_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let name = values.get("name");
        let topology = Topology::load(cx).await.ok();
        let body = next_steps(cx, topology.as_ref(), name);
        Ok(Receipt::done(format!("Added the copy {name}"), copy_href(cx, name)).page(body))
    }
}

fn contents_step() -> Step {
    Step::new("What it holds")
        .field(
            Field::cards(
                "kind",
                "How much should this copy hold?",
                vec![
                    Choice::new("complete", "Everything").about(
                        "Recommended. It can serve any download and take over if another copy fails.",
                    ),
                    Choice::new("shard", "Part of the content").about(
                        "For very large collections that are split over several storage services. It needs download rules to be useful.",
                    ),
                    Choice::new("archive", "Everything, for safekeeping only")
                        .about("A backup. It never serves downloads."),
                ],
            )
            .value("complete")
            .required(),
        )
        .field(
            Field::text("slot_from", "First slot")
                .hint("Content is spread evenly over slots 0 to 65535 by its fingerprint. To split it in two, use 0 to 32768 for one copy and 32768 to 65536 for the other.")
                .value("0")
                .rule(Rule::Range(0, 65_535))
                .required()
                .when("kind", &["shard"]),
        )
        .field(
            Field::text("slot_to", "Up to, but not including, slot")
                .value("32768")
                .rule(Rule::Range(1, 65_536))
                .required()
                .when("kind", &["shard"]),
        )
}

fn use_step(topology: &Topology) -> Step {
    Step::new("How it's used")
        .about("The suggested settings suit most copies, and you can change the first three later.")
        .field(
            Field::cards(
                "state",
                "Start using it right away?",
                vec![
                    Choice::new("active", "Yes")
                        .about("Recommended. It can receive content as soon as it's added."),
                    Choice::new("offline", "Not yet")
                        .about("The copy is listed but not used until you turn it on."),
                ],
            )
            .value("active")
            .required(),
        )
        .field(
            Field::switch("reads", "Serve downloads from it")
                .hint("Only once it's up to date. Archives never serve downloads.")
                .on(true),
        )
        .field(priority_field(suggested_priority(topology), topology))
        .field(
            Field::switch("safe_writes", "Require safe overwrite checks")
                .hint("Leave this off unless you know you need it.")
                .help("Some storage services can refuse to replace a file that changed in the meantime. With this on, the copy only accepts uploads if its storage supports that check. It can't be changed later."),
        )
}

fn priority_field(value: i64, topology: &Topology) -> Field {
    let others = topology
        .placements
        .iter()
        .map(|copy| format!("{} is {}", copy.name, read_order(copy)))
        .collect::<Vec<_>>()
        .join(", ");
    let hint = if others.is_empty() {
        "Copies with a lower number are tried first.".to_string()
    } else {
        format!("Copies with a lower number are tried first. Now: {others}.")
    };
    Field::text("priority", "Download priority")
        .hint(hint)
        .value(value.to_string())
        .rule(Rule::Range(0, 1_000_000))
        .required()
}

/// A submitted description of a new copy.
#[derive(Debug)]
struct Draft {
    name: String,
    folder: String,
    kind: String,
    range: Option<pb::HashRangeV1>,
    on: bool,
    reads: bool,
    priority: i64,
    safe_writes: bool,
}

impl Draft {
    fn read(values: &Values) -> Self {
        let kind = values.get("kind").to_string();
        let slot = |name: &str| {
            values
                .integer(name)
                .and_then(|slot| u32::try_from(slot).ok())
                .unwrap_or_default()
        };
        Self {
            name: values.get("name").to_string(),
            folder: values.get("folder").trim_matches('/').to_string(),
            range: (kind == "shard").then(|| pb::HashRangeV1 {
                start: slot("slot_from"),
                end: slot("slot_to"),
            }),
            on: values.get("state") != "offline",
            // The service refuses archives that serve downloads.
            reads: values.flag("reads") && kind != "archive",
            priority: values.integer("priority").unwrap_or_default(),
            safe_writes: values.flag("safe_writes"),
            kind,
        }
    }
}

fn add_errors(topology: &Topology, values: &Values) -> Errors {
    let mut errors = Errors::new();
    let draft = Draft::read(values);
    if topology.placement(&draft.name).is_some() {
        errors.insert(
            "name".into(),
            format!("There's already a copy named {}.", draft.name),
        );
    }

    let segments_are_plain = draft
        .folder
        .split('/')
        .all(|segment| !matches!(segment, "." | ".."))
        && !draft.folder.contains("//")
        && !draft.folder.contains(['?', '#', '\\']);
    if !segments_are_plain {
        errors.insert(
            "folder".into(),
            "Use folder names separated by single slashes, like acme/tools.".into(),
        );
    }

    if let Some(range) = &draft.range
        && (range.start >= range.end || range.end > SLOTS)
    {
        errors.insert(
            "slot_to".into(),
            "This has to be higher than the first slot.".into(),
        );
    }
    errors
}

/// Suggests `main` first, then the next free `replica-N`.
fn suggested_name(topology: &Topology) -> String {
    if topology.placements.is_empty() {
        return "main".to_string();
    }
    (2..)
        .map(|number| format!("replica-{number}"))
        .find(|name| topology.placement(name).is_none())
        .unwrap_or_default()
}

/// Puts a new copy behind the existing ones.
fn suggested_priority(topology: &Topology) -> i64 {
    topology
        .placements
        .iter()
        .map(read_order)
        .max()
        .map_or(0, |highest| highest.saturating_add(1))
}

/// Suggests working storage that doesn't hold a copy yet.
fn suggested_storage(storage: &[pb::Binding], topology: &Topology) -> String {
    let unused = |binding: &&pb::Binding| {
        !topology
            .placements
            .iter()
            .any(|copy| copy.binding_name == storage_name(binding))
    };
    let works = |binding: &&pb::Binding| {
        binding
            .health
            .as_ref()
            .is_some_and(|health| health.state == "valid")
    };
    storage
        .iter()
        .find(|binding| unused(binding) && works(binding))
        .or_else(|| storage.iter().find(works))
        .or_else(|| storage.first())
        .map(|binding| binding.stable_id.clone())
        .unwrap_or_default()
}

fn storage_name(binding: &pb::Binding) -> String {
    binding
        .spec
        .as_ref()
        .map_or_else(|| binding.stable_id.clone(), |spec| spec.name.clone())
}

fn storage_choices(storage: &[pb::Binding], topology: &Topology) -> Vec<Choice> {
    storage
        .iter()
        .map(|binding| {
            let name = storage_name(binding);
            let health = binding
                .health
                .as_ref()
                .map_or("", |health| health.state.as_str());
            let mut about = provider(binding);
            if topology
                .placements
                .iter()
                .any(|copy| copy.binding_name == name)
            {
                about.push_str(", already holds a copy");
            }
            match health {
                "valid" => {}
                "" => about.push_str(", not checked yet"),
                other => about.push_str(&format!(", {}", ui::humanize(other).to_lowercase())),
            }
            Choice::new(&binding.stable_id, name).about(about)
        })
        .collect()
}

fn holds(kind: &str) -> &'static str {
    match kind {
        "shard" => "Part of the content",
        "archive" => "Everything, for safekeeping only",
        _ => "Everything",
    }
}

/// Shows what's left to do before a new copy is useful.
fn next_steps(cx: &Cx, topology: Option<&Topology>, name: &str) -> Html {
    let link = |label: &str, key: &str| {
        Some((
            label.to_string(),
            cx.action_href_with(key, &[("copy", name)]),
        ))
    };
    let copy = topology.and_then(|topology| topology.placement(name));
    let ready = copy.is_some_and(is_complete_and_ready);
    let has_source = topology.is_some_and(|topology| topology.sources().next().is_some());
    let has_writer = topology.is_some_and(|topology| topology.writer().is_some());

    let mut tasks = vec![Task {
        title: "Add the copy".into(),
        about: "It's listed and connected to its storage.".into(),
        done: true,
        action: None,
    }];
    if has_source {
        tasks.push(Task {
            title: "Fill it".into(),
            about: "Copy everything from an existing copy. This runs in the background.".into(),
            done: ready,
            action: link("Copy content", "placement-copy"),
        });
    } else {
        tasks.push(Task {
            title: "Check its contents".into(),
            about: "The Hub looks at what's in the storage, even when that's nothing yet.".into(),
            done: ready,
            action: link("Check contents", "placement-scan"),
        });
    }
    // Partial copies and archives can't accept uploads.
    if !has_writer && copy.is_some_and(|copy| kind(copy) == "complete") {
        tasks.push(Task {
            title: "Make it the main copy".into(),
            about: "Uploads work from then on. This needs the check above to finish.".into(),
            done: false,
            action: link("Make it the main copy", "placement-promote"),
        });
    }
    html! {
        p { "Here's what's left before it does its job." }
        (viz::checklist(&tasks))
    }
}

/// Changes how an existing copy is used.
pub(super) struct Edit;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Edit {
    fn meta(&self) -> Meta {
        Meta {
            key: "placement-edit",
            permission: "placement.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (topology, copy) = selected(cx, values).await?;
        let archive = kind(&copy) == "archive";
        let reads = copy
            .spec
            .as_ref()
            .is_some_and(|spec| spec.desired_read_enabled);
        let mut form = Form::new(
            format!("Change settings of {}", copy.name),
            copy_href(cx, &copy.name),
        )
        .intro(format!("Stored in {}. The storage, folder, and what it holds can't be changed; add another copy for that.", location(&copy)))
        .field(Field::hidden("copy", &copy.name));

        if desired_state(&copy) != "draining" {
            form = form.field(
                Field::cards(
                    "state",
                    "State",
                    vec![
                        Choice::new("active", "In use")
                            .about("The copy receives new content and can serve downloads."),
                        Choice::new("offline", "Turned off").about(
                            "The copy is kept but not used, for example during maintenance.",
                        ),
                    ],
                )
                .value(desired_state(&copy))
                .required(),
            );
        }
        if !archive {
            form = form.field(
                Field::switch("reads", "Serve downloads from it")
                    .hint("Turn this off to keep a copy up to date without sending people to it.")
                    .on(reads),
            );
        }
        Ok(form.field(priority_field(read_order(&copy), &topology)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let edit = SettingsEdit::new(&copy, values);
        let summary = format!(
            "change how {} uses the copy {}.",
            topology.surface.slug, copy.name
        );
        if edit.mask.is_empty() {
            return Ok(Review::direct(summary)
                .blocker("Nothing is different yet. Go back and change a setting first"));
        }

        let response = cx
            .svc
            .plan_update_placement(
                cx.auth(),
                pb::PlanUpdatePlacementRequest {
                    surface: Some(topology.surface.reference()),
                    name: copy.name.clone(),
                    expected_resource_version: copy.resource_version.clone(),
                    desired_state: edit.state.clone(),
                    desired_read_enabled: Some(edit.reads),
                    read_order: Some(edit.priority),
                    update_mask: edit.mask.iter().map(ToString::to_string).collect(),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        let mut review = planned_or_blocked(response, summary)?
            .changes(edit.changes(&copy))
            .confirm("Save settings");

        let stops_serving = edit.stops_serving(&copy);
        if stops_serving {
            let addresses = topology.addresses_using(cx, &copy.name).await?;
            let people = topology.surface.people();
            if is_last_reader(&topology, &copy.name) {
                review = review.warning(format!(
                    "This is the only copy serving downloads. Downloads stop working for {people}"
                ));
            }
            for address in addresses {
                review = review.warning(format!(
                    "{address} serves from this copy. It may stop working for {people}"
                ));
            }
        }
        if edit.state == "offline" && topology.owns_writes(&copy.name) {
            review = review.warning(format!(
                "This is the main copy. Publishing to {} fails while it's off",
                topology.surface.slug
            ));
        }
        if !stops_serving {
            review = review.consequence("Downloads keep working while the change takes effect.");
        }
        Ok(review.consequence("You can change this back at any time."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_update_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let name = values.get("copy");
        Ok(Receipt::done(
            format!("Saved the settings of {name}."),
            copy_href(cx, name),
        ))
    }
}

/// The settings that differ from a copy's current ones.
#[derive(Debug)]
struct SettingsEdit {
    state: String,
    reads: bool,
    priority: i64,
    mask: Vec<&'static str>,
}

impl SettingsEdit {
    fn new(copy: &pb::Placement, values: &Values) -> Self {
        let current = copy.spec.clone().unwrap_or_default();
        // A retiring copy has no state field: that change has its own flow.
        let state = values
            .optional("state")
            .unwrap_or_else(|| current.desired_state.clone());
        let reads = values.flag("reads") && kind(copy) != "archive";
        let priority = values.integer("priority").unwrap_or(current.read_order);

        let mut mask = Vec::new();
        if state != current.desired_state {
            mask.push("desired_state");
        }
        if reads != current.desired_read_enabled {
            mask.push("desired_read_enabled");
        }
        if priority != current.read_order {
            mask.push("read_order");
        }
        Self {
            state,
            reads,
            priority,
            mask,
        }
    }

    fn changes(&self, copy: &pb::Placement) -> [Option<Change>; 3] {
        let state = |value: &str| match value {
            "active" => "In use".to_string(),
            "offline" => "Turned off".to_string(),
            other => ui::humanize(other),
        };
        let on = |value: bool| if value { "On" } else { "Off" };
        let current = copy.spec.clone().unwrap_or_default();
        [
            Change::update("State", state(&current.desired_state), state(&self.state)),
            Change::update(
                "Serves downloads",
                on(current.desired_read_enabled),
                on(self.reads),
            ),
            Change::update(
                "Download priority",
                current.read_order.to_string(),
                self.priority.to_string(),
            ),
        ]
    }

    fn stops_serving(&self, copy: &pb::Placement) -> bool {
        super::surface::serves_downloads(copy) && (self.state == "offline" || !self.reads)
    }
}

#[cfg(test)]
mod tests {
    use super::super::surface::fixtures::{copy, topology};
    use super::*;

    #[test]
    fn suggestions_never_collide_with_existing_copies() {
        let empty = topology(Vec::new(), "");
        assert_eq!(suggested_name(&empty), "main");
        assert_eq!(suggested_priority(&empty), 0);

        let state = topology(
            vec![
                copy("main", 3, "ready", "complete"),
                copy("replica-2", 7, "ready", "complete"),
            ],
            "main",
        );
        assert_eq!(suggested_name(&state), "replica-3");
        assert_eq!(suggested_priority(&state), 8);
    }

    #[test]
    fn archives_never_ask_to_serve_downloads() {
        let draft = Draft::read(&Values::from_body(b"kind=archive&reads=on&state=active"));
        assert!(!draft.reads);
        assert!(draft.range.is_none());
    }

    #[test]
    fn drafts_are_checked_against_what_exists() {
        let state = topology(vec![copy("main", 0, "ready", "complete")], "main");
        let errors = add_errors(
            &state,
            &Values::from_body(b"name=main&folder=a/../b&kind=shard&slot_from=9&slot_to=9"),
        );
        assert_eq!(
            errors.keys().collect::<Vec<_>>(),
            ["folder", "name", "slot_to"]
        );
        let fine = Values::from_body(b"name=eu&folder=/acme/tools/&kind=complete");
        assert!(add_errors(&state, &fine).is_empty());
    }

    #[test]
    fn only_changed_settings_are_sent() {
        let current = copy("main", 0, "ready", "complete");
        let same = SettingsEdit::new(
            &current,
            &Values::from_body(b"state=active&reads=on&priority=0"),
        );
        assert!(same.mask.is_empty());

        let off = SettingsEdit::new(&current, &Values::from_body(b"state=active&priority=4"));
        assert_eq!(off.mask, ["desired_read_enabled", "read_order"]);
        assert!(off.stops_serving(&current));
    }
}
