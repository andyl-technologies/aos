//! Adding and editing replicas.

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

const SLOTS: u32 = 65_536;

/// Adds a replica as a single-page form.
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
        let form = Form::new("Add replica", cx.page_href("placements"));
        if storage.is_empty() {
            return Ok(form.step(Step::new("Prerequisites").aside(no_storage(cx))));
        }

        let step = Step::default()
            .field(
                Field::select("storage", "Storage", storage_choices(&storage, &topology))
                    .value(suggested_storage(&storage, &topology))
                    .required(),
            )
            .field(
                Field::text("name", "Name")
                    .hint("Lowercase slug. Permanent.")
                    .value(suggested_name(&topology))
                    .rule(Rule::Slug)
                    .rule(Rule::MaxLength(64))
                    .required(),
            )
            .field(
                Field::text("folder", "Path prefix")
                    .hint("Subfolder inside storage. Permanent.")
                    .help("Appears in gateway route URLs. Cannot be changed after creation.")
                    .value(&topology.surface.slug),
            )
            .field(
                Field::cards(
                    "kind",
                    "Replica type",
                    vec![
                        Choice::new("complete", "Complete")
                            .about("Full dataset; serves downloads and can become primary."),
                        Choice::new("shard", "Shard")
                            .about("Hash-range subset; requires a hash-partition routing policy."),
                        Choice::new("archive", "Archive")
                            .about("Backup only; never serves downloads."),
                    ],
                )
                .value("complete")
                .required(),
            )
            .field(
                Field::text("slot_from", "Start slot")
                    .hint("0–65535 inclusive.")
                    .value("0")
                    .rule(Rule::Range(0, 65_535))
                    .required()
                    .when("kind", &["shard"]),
            )
            .field(
                Field::text("slot_to", "End slot")
                    .hint("1–65536 exclusive.")
                    .value("32768")
                    .rule(Rule::Range(1, 65_536))
                    .required()
                    .when("kind", &["shard"]),
            )
            .field(
                Field::select(
                    "state",
                    "Initial state",
                    vec![
                        Choice::new("active", "Active"),
                        Choice::new("offline", "Offline"),
                    ],
                )
                .value("active")
                .required(),
            )
            .field(
                Field::switch("reads", "Serve downloads")
                    .hint("Active once Ready. Ignored for archives.")
                    .on(true),
            )
            .field(priority_field(suggested_priority(&topology), &topology))
            .field(
                Field::switch("safe_writes", "Conditional writes")
                    .help("Requires storage conditional-write support for uploads. Permanent."),
            );

        Ok(form.step(step))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let topology = Topology::load(cx).await?;
        Ok(add_errors(&topology, values))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let storage = bindings(cx, &topology.surface).await?;
        if storage.is_empty() {
            return Ok(Review::direct("add a replica.")
                .blocker("No storage bindings available.")
                .illustration(no_storage(cx)));
        }
        let chosen = storage
            .iter()
            .find(|binding| binding.stable_id == values.get("storage"))
            .ok_or_else(|| ActionError::field("storage", "Select a storage binding."))?;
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
            format!("add replica {} to {}.", draft.name, topology.surface.slug),
        )?
        .changes([
            Some(Change::add("Replica", &draft.name)),
            Some(Change::add("Storage", storage_name(chosen))),
            Some(Change::add(
                "Path prefix",
                if draft.folder.is_empty() {
                    "Root"
                } else {
                    &draft.folder
                },
            )),
            Some(Change::add("Type", holds(&draft.kind))),
            draft
                .range
                .as_ref()
                .map(|range| Change::add("Hash range", super::detail::share_of(range))),
            Some(Change::add(
                "State",
                if draft.on { "Active" } else { "Offline" },
            )),
            Some(Change::add(
                "Downloads",
                if draft.reads {
                    format!("Enabled (priority {})", draft.priority)
                } else {
                    "Disabled".to_string()
                },
            )),
            draft
                .safe_writes
                .then(|| Change::add("Conditional writes", "Required")),
        ])
        .consequence("Starts empty; serves downloads after scanning or replicating.")
        .confirm("Add replica");

        if first {
            review =
                review.consequence("Uploads stay disabled until scanned and promoted to primary.");
        }
        let writable = chosen
            .capabilities
            .as_ref()
            .is_none_or(|capabilities| capabilities.writes_supported);
        if !writable {
            review = review.warning(
                "Storage is read-only; this replica cannot accept uploads or replication writes.",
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
        Ok(Receipt::done(format!("Replica {name} added"), copy_href(cx, name)).page(body))
    }
}

fn priority_field(value: i64, topology: &Topology) -> Field {
    let others = topology
        .placements
        .iter()
        .map(|copy| format!("{}={}", copy.name, read_order(copy)))
        .collect::<Vec<_>>()
        .join(", ");
    let hint = if others.is_empty() {
        "Lower tried first.".to_string()
    } else {
        format!("Lower tried first. Current: {others}.")
    };
    Field::text("priority", "Read priority")
        .hint(hint)
        .value(value.to_string())
        .rule(Rule::Range(0, 1_000_000))
        .required()
}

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
            format!("Replica {} already exists.", draft.name),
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
            "Use single-slash path segments without dot segments (e.g. acme/tools).".into(),
        );
    }

    if let Some(range) = &draft.range
        && (range.start >= range.end || range.end > SLOTS)
    {
        errors.insert("slot_to".into(), "Must be greater than start slot.".into());
    }
    errors
}

fn suggested_name(topology: &Topology) -> String {
    if topology.placements.is_empty() {
        return "main".to_string();
    }
    (2..)
        .map(|number| format!("replica-{number}"))
        .find(|name| topology.placement(name).is_none())
        .unwrap_or_default()
}

fn suggested_priority(topology: &Topology) -> i64 {
    topology
        .placements
        .iter()
        .map(read_order)
        .max()
        .map_or(0, |highest| highest.saturating_add(1))
}

fn suggested_storage(storage: &[pb::Binding], topology: &Topology) -> String {
    let unused = |binding: &&pb::Binding| {
        !topology
            .placements
            .iter()
            .any(|copy| copy.binding_name == storage_name(binding))
    };
    let ready = |binding: &&pb::Binding| {
        binding
            .health
            .as_ref()
            .is_some_and(|health| health.state == "valid")
    };
    storage
        .iter()
        .find(|binding| unused(binding) && ready(binding))
        .or_else(|| storage.iter().find(ready))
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
                about.push_str(" · in use");
            }
            match health {
                "valid" => {}
                "" => about.push_str(" · unchecked"),
                other => about.push_str(&format!(" · {}", ui::humanize(other))),
            }
            Choice::new(&binding.stable_id, name).about(about)
        })
        .collect()
}

fn holds(kind: &str) -> &'static str {
    match kind {
        "shard" => "Shard",
        "archive" => "Archive",
        _ => "Complete",
    }
}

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
        title: "Add replica".into(),
        about: String::new(),
        done: true,
        action: None,
    }];
    if has_source {
        tasks.push(Task {
            title: "Replicate contents".into(),
            about: "Sync objects from an existing complete replica.".into(),
            done: ready,
            action: link("Replicate", "placement-copy"),
        });
    } else {
        tasks.push(Task {
            title: "Scan contents".into(),
            about: "Verify initial inventory before serving or promoting.".into(),
            done: ready,
            action: link("Scan", "placement-scan"),
        });
    }
    if !has_writer && copy.is_some_and(|copy| kind(copy) == "complete") {
        tasks.push(Task {
            title: "Set primary".into(),
            about: "Enable uploads once the scan completes.".into(),
            done: false,
            action: link("Set primary", "placement-promote"),
        });
    }
    html! {
        (viz::checklist(&tasks))
    }
}

/// Edits state, downloads, and read priority of a replica.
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
        let mut form = Form::new("Edit replica", copy_href(cx, &copy.name))
            .field(Field::hidden("copy", &copy.name));

        if desired_state(&copy) != "draining" {
            form = form.field(
                Field::cards(
                    "state",
                    "State",
                    vec![
                        Choice::new("active", "Active")
                            .about("Receives replication and downloads."),
                        Choice::new("offline", "Offline").about("Disabled for reads and writes."),
                    ],
                )
                .value(desired_state(&copy))
                .required(),
            );
        }
        if !archive {
            form = form.field(
                Field::switch("reads", "Serve downloads")
                    .hint("Disable to sync without serving client traffic.")
                    .on(reads),
            );
        }
        Ok(form.field(priority_field(read_order(&copy), &topology)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (topology, copy) = selected(cx, values).await?;
        let edit = SettingsEdit::new(&copy, values);
        let summary = format!(
            "update replica {} ({}) on {}.",
            copy.name,
            location(&copy),
            topology.surface.slug
        );
        if edit.mask.is_empty() {
            return Ok(Review::direct(summary).blocker("No changes made."));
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
            .confirm("Save replica");

        let stops_serving = edit.stops_serving(&copy);
        if stops_serving {
            let addresses = topology.addresses_using(cx, &copy.name).await?;
            if is_last_reader(&topology, &copy.name) {
                review = review.warning(format!(
                    "Last serving replica. Downloads fail for {}.",
                    topology.surface.slug
                ));
            }
            for address in addresses {
                review = review.warning(format!("Route {address} reads from this replica."));
            }
        }
        if edit.state == "offline" && topology.owns_writes(&copy.name) {
            review = review.warning(format!(
                "Active primary replica. Uploads to {} fail while offline.",
                topology.surface.slug
            ));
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
            .apply_update_placement(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let name = values.get("copy");
        Ok(Receipt::done(
            format!("Replica {name} updated."),
            copy_href(cx, name),
        ))
    }
}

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
            "active" => "Active".to_string(),
            "offline" => "Offline".to_string(),
            other => ui::humanize(other),
        };
        let on = |value: bool| if value { "Enabled" } else { "Disabled" };
        let current = copy.spec.clone().unwrap_or_default();
        [
            Change::update("State", state(&current.desired_state), state(&self.state)),
            Change::update(
                "Downloads",
                on(current.desired_read_enabled),
                on(self.reads),
            ),
            Change::update(
                "Read priority",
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
