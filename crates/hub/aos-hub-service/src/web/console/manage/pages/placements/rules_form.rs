//! Guided creation and revision of download rules.

use std::collections::BTreeMap;

use aos_hub_api as pb;

use super::describe::{copy_choices, planned_or_blocked};
use super::rules::{RETRIES, describe, kind_label, users_of};
use super::surface::{Topology, kind, policy_copies, policy_revisions};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect, with_query};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

use pb::placement_policy_revision_spec::Selector;

/// Creates rules.
pub(super) const CREATE: SaveRules = SaveRules { create: true };

/// Publishes a new version of existing rules.
pub(super) const REVISE: SaveRules = SaveRules { create: false };

/// Positions offered for copies that are tried one after another.
///
/// Field names must be static, so the number of positions is too. Rules with
/// more copies than this would try for minutes before giving up.
const ORDER: [(&str, &str); 6] = [
    ("order_1", "Try first"),
    ("order_2", "Then"),
    ("order_3", "Then"),
    ("order_4", "Then"),
    ("order_5", "Then"),
    ("order_6", "Then"),
];

/// Creates or revises download rules.
pub(super) struct SaveRules {
    create: bool,
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SaveRules {
    fn meta(&self) -> Meta {
        Meta {
            key: if self.create {
                "rules-create"
            } else {
                "rules-change"
            },
            permission: "placement_policy.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let topology = Topology::load(cx).await?;
        let networks = networks(cx, &topology).await?;
        let existing = if self.create {
            None
        } else {
            Some(current(cx, &topology, values).await?)
        };
        let defaults = Defaults::new(&topology, existing.as_ref());

        let (title, cancel, intro) = match &existing {
            Some(existing) => (
                format!("Change {}", existing.policy.name),
                with_query(
                    &cx.page_href("placements"),
                    &[("rules", &existing.policy.stable_id)],
                ),
                "Saving publishes a new version. Addresses keep the version they use now until you switch them.",
            ),
            None => (
                "Create download rules".to_string(),
                cx.page_href("placements"),
                "Rules let one address serve from several copies.",
            ),
        };
        let choose = match &existing {
            Some(existing) => Step::new("Copies")
                .field(Field::hidden("rules", &existing.policy.stable_id))
                .field(Field::hidden("kind", &existing.policy.kind)),
            None => kind_step(&topology, &defaults),
        };
        let intro = if defaults.order.len() > ORDER.len() {
            format!(
                "{intro} These rules try {} copies, but this form keeps only the first {}.",
                defaults.order.len(),
                ORDER.len()
            )
        } else {
            intro.to_string()
        };
        let form = Form::new(title, cancel).intro(intro);
        Ok(if existing.is_some() {
            form.step(copy_fields(choose, &topology, &networks, &defaults))
        } else {
            form.step(choose).step(copy_fields(
                Step::new("Copies"),
                &topology,
                &networks,
                &defaults,
            ))
        }
        .step(retry_step(&defaults)))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let topology = Topology::load(cx).await?;
        let mut errors = Errors::new();
        let taken = self.create
            && topology
                .policies
                .iter()
                .any(|policy| policy.name == values.get("name"));
        if taken {
            errors.insert(
                "name".into(),
                "There are already rules with this name. Choose another name.".into(),
            );
        }
        // The network's version is looked up when planning; any will do here.
        if let Err((field, message)) = selector(&topology, values, 1) {
            errors.insert(field.into(), message);
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let networks = networks(cx, &topology).await?;
        let network_version = networks
            .iter()
            .find(|network| network.stable_id == values.get("network"))
            .map_or(0, |network| network.default_revision);
        let selector = selector(&topology, values, network_version)
            .map_err(|(field, message)| ActionError::field(field, message))?;
        let retry_on = RETRIES
            .iter()
            .filter(|(value, ..)| values.list("retry").iter().any(|chosen| chosen == value))
            .map(|(_, wire, _, _)| *wire as i32)
            .collect();
        let spec = pb::PlacementPolicyRevisionSpec {
            selector: Some(selector),
            failure_contract: Some(pb::PolicyFailureContract { retry_on }),
        };

        if self.create {
            return self.plan_create(cx, &topology, values, spec, key).await;
        }
        self.plan_revision(cx, &topology, values, spec, key).await
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyTopologyPlanRequest);
        let (id, message) = if self.create {
            let policy = cx
                .svc
                .create_placement_policy(cx.auth(), request)
                .await?
                .policy;
            (
                policy.map(|policy| policy.stable_id).unwrap_or_default(),
                format!(
                    "Created {}. Choose these rules on an address under Delivery to use them.",
                    values.get("name")
                ),
            )
        } else {
            cx.svc.revise_placement_policy(cx.auth(), request).await?;
            (
                values.get("rules").to_string(),
                "Saved a new version. Switch your addresses to it under Delivery.".to_string(),
            )
        };
        Ok(Receipt::done(
            message,
            with_query(&cx.page_href("placements"), &[("rules", &id)]),
        ))
    }
}

impl SaveRules {
    async fn plan_create(
        &self,
        cx: &Cx,
        topology: &Topology,
        values: &Values,
        spec: pb::PlacementPolicyRevisionSpec,
        key: &str,
    ) -> Result<Review, ActionError> {
        let name = values.get("name");
        let illustration = describe(&spec);
        let response = cx
            .svc
            .plan_create_placement_policy(
                cx.auth(),
                pb::PlanPlacementPolicyMutationRequest {
                    surface: Some(topology.surface.reference()),
                    policy_id: format!("policy:{}", uuid::Uuid::new_v4().simple()),
                    name: name.to_string(),
                    desired: Some(spec),
                    expected_resource_version: Some("0".into()),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        Ok(planned_or_blocked(response, format!("create the download rules {name}."))?
            .change(Change::add("Name", name))
            .change(Change::add("How it chooses", kind_label(values.get("kind"))))
            .illustration(illustration)
            .consequence("Nothing changes for downloads yet. The rules take effect on the addresses you choose them for.")
            .confirm("Create rules"))
    }

    async fn plan_revision(
        &self,
        cx: &Cx,
        topology: &Topology,
        values: &Values,
        spec: pb::PlacementPolicyRevisionSpec,
        key: &str,
    ) -> Result<Review, ActionError> {
        let existing = current(cx, topology, values).await?;
        let policy = &existing.policy;
        let summary = format!("save a new version of {}.", policy.name);
        let before = existing.revision.spec.clone().unwrap_or_default();
        if before == spec {
            return Ok(Review::direct(summary)
                .blocker("Nothing is different yet. Go back and change something first"));
        }

        let copies = |spec: &pb::PlacementPolicyRevisionSpec| {
            policy_copies(&pb::PlacementPolicyRevision {
                spec: Some(spec.clone()),
                ..Default::default()
            })
            .join(", then ")
        };
        let changes = [
            Change::update(
                "Version",
                policy.current_revision.to_string(),
                policy.current_revision.saturating_add(1).to_string(),
            ),
            Change::update("Copies", copies(&before), copies(&spec)),
            Change::update(
                "Try the next copy when",
                super::rules::retry_labels(&before),
                super::rules::retry_labels(&spec),
            ),
        ];
        let illustration = describe(&spec);
        let response = cx
            .svc
            .plan_revise_placement_policy(
                cx.auth(),
                pb::PlanPlacementPolicyMutationRequest {
                    surface: Some(topology.surface.reference()),
                    policy_id: policy.stable_id.clone(),
                    name: String::new(),
                    desired: Some(spec),
                    expected_resource_version: Some(policy.resource_version.clone()),
                    idempotency_key: key.to_string(),
                },
            )
            .await;

        let users = users_of(topology, policy);
        let review = planned_or_blocked(response, summary)?
            .changes(changes)
            .illustration(illustration)
            .confirm("Save new version");
        Ok(if users.is_empty() {
            review.consequence("No address uses these rules yet, so downloads don't change.")
        } else {
            users.iter().fold(
                review.consequence(
                    "Downloads don't change until you switch these addresses to the new version:",
                ),
                |review, (address, _)| review.consequence(address),
            )
        })
    }
}

/// Existing rules and their current version.
struct Existing {
    policy: pb::PlacementPolicy,
    revision: pb::PlacementPolicyRevision,
}

async fn current(cx: &Cx, topology: &Topology, values: &Values) -> Result<Existing, PageError> {
    let policy = topology
        .policies
        .iter()
        .find(|policy| policy.stable_id == values.get("rules"))
        .cloned()
        .ok_or(PageError::NotFound)?;
    let revision = policy_revisions(cx, &topology.surface, &policy.stable_id)
        .await?
        .into_iter()
        .find(|revision| revision.revision == policy.current_revision)
        .ok_or(PageError::NotFound)?;
    Ok(Existing { policy, revision })
}

/// Loads the networks that can count as nearby.
async fn networks(cx: &Cx, topology: &Topology) -> Result<Vec<pb::NetworkPolicy>, RpcError> {
    if !cx.allows("network_policy.read") {
        return Ok(Vec::new());
    }
    let networks = collect(|page_token| {
        let request = pb::ListTopologyResourcesRequest {
            owner_scope_key: topology.surface.owner_scope_key.clone(),
            page_size: PAGE_SIZE,
            page_token,
            include_granted: true,
        };
        async move {
            let page = cx.svc.list_network_policies(cx.auth(), request).await?;
            Ok((page.network_policies, page.next_page_token))
        }
    })
    .await;
    super::surface::without_access(networks)
}

/// Starting values: the current version, or a sensible suggestion.
#[derive(Debug, Default)]
struct Defaults {
    kind: String,
    order: Vec<String>,
    nearby: Vec<String>,
    elsewhere: Vec<String>,
    network: String,
    fallback: bool,
    parts: Vec<String>,
    complete: Vec<String>,
    retry: Vec<String>,
}

impl Defaults {
    fn new(topology: &Topology, existing: Option<&Existing>) -> Self {
        let spec = existing.and_then(|existing| existing.revision.spec.as_ref());
        let Some(spec) = spec else {
            return Self::suggested(topology);
        };

        let mut defaults = Self {
            retry: RETRIES
                .iter()
                .filter(|(_, wire, _, _)| {
                    spec.failure_contract
                        .as_ref()
                        .is_some_and(|contract| contract.retry_on.contains(&(*wire as i32)))
                })
                .map(|(value, ..)| (*value).to_string())
                .collect(),
            ..Self::default()
        };
        let members = |groups: &[pb::PlacementPolicyReplicaGroup]| {
            groups
                .iter()
                .flat_map(|group| group.placement_names.clone())
                .collect::<Vec<_>>()
        };
        match &spec.selector {
            Some(Selector::OrderedFailover(policy)) => {
                defaults.order = members(&policy.replica_groups);
            }
            Some(Selector::LocalThenRemote(policy)) => {
                let (nearby, elsewhere): (Vec<_>, Vec<_>) = policy
                    .replica_groups
                    .iter()
                    .cloned()
                    .partition(|group| group.access_class == pb::AccessClass::Local as i32);
                defaults.nearby = members(&nearby);
                defaults.elsewhere = members(&elsewhere);
                defaults.network = policy
                    .local_boundary
                    .as_ref()
                    .map(|boundary| boundary.boundary_id.clone())
                    .unwrap_or_default();
                defaults.fallback = policy.allow_remote_fallback;
            }
            Some(Selector::HashPartition(policy)) => {
                defaults.parts = members(&policy.ranges);
                defaults
                    .complete
                    .clone_from(&policy.complete_fallback_placements);
            }
            None => {}
        }
        defaults
    }

    fn suggested(topology: &Topology) -> Self {
        let named = |wanted: &str| {
            topology
                .placements
                .iter()
                .filter(|copy| kind(copy) == wanted)
                .map(|copy| copy.name.clone())
                .collect::<Vec<_>>()
        };
        let complete = named("complete");
        let parts = named("shard");
        Self {
            kind: if parts.len() > 1 {
                "hash_partition"
            } else {
                "ordered_failover"
            }
            .into(),
            order: complete.clone(),
            fallback: true,
            parts,
            complete,
            retry: RETRIES
                .iter()
                .filter(|(_, _, _, on)| *on)
                .map(|(value, ..)| (*value).to_string())
                .collect(),
            ..Self::default()
        }
    }
}

fn kind_step(topology: &Topology, defaults: &Defaults) -> Step {
    let has_parts = topology.placements.iter().any(|copy| kind(copy) == "shard");
    let mut kinds = vec![
        Choice::new("ordered_failover", kind_label("ordered_failover")).about(
            "Recommended. Use one copy, and switch to the next when it fails.",
        ),
        Choice::new("local_then_remote", kind_label("local_then_remote")).about(
            "Send people on one network, such as an office, to a copy close to them, and everyone else to another.",
        ),
    ];
    if has_parts {
        kinds.push(
            Choice::new("hash_partition", kind_label("hash_partition"))
                .about("Find each file in the partial copy that holds it."),
        );
    }
    Step::new("How to choose")
        .field(
            Field::text("name", "Name")
                .hint("Shown when you choose rules for an address.")
                .value(if topology.policies.is_empty() {
                    "failover"
                } else {
                    ""
                })
                .rule(Rule::Slug)
                .rule(Rule::MaxLength(64))
                .required(),
        )
        .field(
            Field::cards("kind", "How should a copy be chosen?", kinds)
                .value(&defaults.kind)
                .required(),
        )
}

fn copy_fields(
    mut step: Step,
    topology: &Topology,
    networks: &[pb::NetworkPolicy],
    defaults: &Defaults,
) -> Step {
    let of_kind = |wanted: &'static str| {
        copy_choices(
            topology,
            topology
                .placements
                .iter()
                .filter(move |copy| kind(copy) == wanted),
        )
    };
    let complete = of_kind("complete");

    for (index, (name, label)) in ORDER.iter().enumerate().take(complete.len()) {
        let mut choices = complete.clone();
        if index > 0 {
            choices.insert(0, Choice::new("", "Stop here"));
        }
        let mut field = Field::select(name, *label, choices)
            .value(defaults.order.get(index).cloned().unwrap_or_default())
            .when("kind", &["ordered_failover"]);
        if index == 0 {
            field = field.required();
        }
        step = step.field(field);
    }

    let network_choices = networks
        .iter()
        .map(|network| {
            Choice::new(&network.stable_id, &network.name).about(ui::humanize(&network.kind))
        })
        .collect();
    step.field(
        Field::select("network", "Which network is nearby?", network_choices)
            .hint("People who connect from this network use the nearby copies. If the list is empty, an administrator has to add a network first.")
            .value(&defaults.network)
            .required()
            .when("kind", &["local_then_remote"]),
    )
    .field(
        Field::checks("nearby", "Copies for people on that network", complete.clone())
            .hint("If you choose several, they're tried in the order shown.")
            .selected(defaults.nearby.clone())
            .required()
            .when("kind", &["local_then_remote"]),
    )
    .field(
        Field::checks("elsewhere", "Copies for everyone else", complete.clone())
            .hint("If you choose several, they're tried in the order shown.")
            .selected(defaults.elsewhere.clone())
            .required()
            .when("kind", &["local_then_remote"]),
    )
    .field(
        Field::switch("fallback", "Let the nearby network use the other copies too")
            .hint("Recommended. Without this, downloads there fail when no nearby copy works.")
            .on(defaults.fallback)
            .when("kind", &["local_then_remote"]),
    )
    .field(
        Field::checks("parts", "Partial copies", of_kind("shard"))
            .hint("Each file is looked up in the copy that holds its slot.")
            .selected(defaults.parts.clone())
            .required()
            .when("kind", &["hash_partition"]),
    )
    .field(
        Field::checks("complete", "Full copies to fall back on", complete)
            .hint("Recommended. Used for files that no partial copy holds, and when a partial copy fails.")
            .selected(defaults.complete.clone())
            .when("kind", &["hash_partition"]),
    )
}

fn retry_step(defaults: &Defaults) -> Step {
    Step::new("When to switch")
        .about("Choose the problems that should make a download move on to the next copy. The suggested set covers outages.")
        .field(
            Field::checks(
                "retry",
                "Try the next copy when",
                RETRIES
                    .iter()
                    .map(|(value, _, label, _)| Choice::new(*value, *label))
                    .collect(),
            )
            .hint("If you choose none, the first failure is reported to the person downloading.")
            .selected(defaults.retry.clone()),
        )
}

/// Builds the selector from a draft, or names the field to correct.
fn selector(
    topology: &Topology,
    values: &Values,
    network_version: i64,
) -> Result<Selector, (&'static str, String)> {
    // Listing copies in download order keeps the submitted order irrelevant
    // for checkbox groups, which browsers send in page order anyway.
    let chosen = |field: &str| {
        let picked = values.list(field);
        topology
            .placements
            .iter()
            .filter(|copy| picked.contains(&copy.name))
            .map(|copy| copy.name.clone())
            .collect::<Vec<_>>()
    };
    let group = |name: String, class: pb::AccessClass| pb::PlacementPolicyReplicaGroup {
        placement_names: vec![name],
        access_class: class as i32,
        hash_range: None,
    };

    match values.get("kind") {
        "local_then_remote" => {
            let (nearby, elsewhere) = (chosen("nearby"), chosen("elsewhere"));
            if let Some(both) = nearby.iter().find(|name| elsewhere.contains(name)) {
                return Err((
                    "elsewhere",
                    format!("{both} is already used for the nearby network. Use each copy once."),
                ));
            }
            Ok(Selector::LocalThenRemote(
                pb::LocalThenRemotePlacementPolicy {
                    replica_groups: nearby
                        .into_iter()
                        .map(|name| group(name, pb::AccessClass::Local))
                        .chain(
                            elsewhere
                                .into_iter()
                                .map(|name| group(name, pb::AccessClass::Remote)),
                        )
                        .collect(),
                    local_boundary: Some(pb::NetworkPolicyRevisionRef {
                        boundary_id: values.get("network").to_string(),
                        revision: network_version,
                    }),
                    allow_remote_fallback: values.flag("fallback"),
                },
            ))
        }
        "hash_partition" => Ok(Selector::HashPartition(pb::HashPartitionPlacementPolicy {
            ranges: partitions(topology, &chosen("parts"))?,
            complete_fallback_placements: chosen("complete"),
        })),
        _ => {
            let mut names: Vec<String> = Vec::new();
            for (field, _) in ORDER {
                let Some(name) = values.optional(field) else {
                    continue;
                };
                if names.contains(&name) {
                    return Err((
                        field,
                        format!("{name} is already in the list. Use each copy once."),
                    ));
                }
                names.push(name);
            }
            Ok(Selector::OrderedFailover(
                pb::OrderedFailoverPlacementPolicy {
                    replica_groups: names
                        .into_iter()
                        .map(|name| group(name, pb::AccessClass::Unspecified))
                        .collect(),
                },
            ))
        }
    }
}

/// Groups partial copies by the slots they hold.
///
/// The service requires each copy's range to match its rule exactly, so the
/// ranges are read from the copies instead of being typed.
fn partitions(
    topology: &Topology,
    names: &[String],
) -> Result<Vec<pb::PlacementPolicyReplicaGroup>, (&'static str, String)> {
    let mut ranges: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
    for name in names {
        let range = topology
            .placement(name)
            .and_then(|copy| copy.spec.as_ref())
            .and_then(|spec| spec.hash_range.as_ref())
            .ok_or_else(|| ("parts", format!("{name} doesn't say which part it holds.")))?;
        ranges
            .entry((range.start, range.end))
            .or_default()
            .push(name.clone());
    }

    let mut covered = 0;
    for ((start, end), copies) in &ranges {
        if *start < covered {
            return Err((
                "parts",
                format!(
                    "{} overlaps with another copy you chose. Use copies that hold the same part, or parts next to each other.",
                    copies.join(" and ")
                ),
            ));
        }
        covered = *end;
    }
    Ok(ranges
        .into_iter()
        .map(
            |((start, end), placement_names)| pb::PlacementPolicyReplicaGroup {
                placement_names,
                access_class: pb::AccessClass::Unspecified as i32,
                hash_range: Some(pb::HashRangeV1 { start, end }),
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::surface::fixtures::{copy, topology};
    use super::*;

    fn shard(name: &str, start: u32, end: u32) -> pb::Placement {
        let mut shard = copy(name, 0, "ready", "complete");
        if let Some(spec) = &mut shard.spec {
            spec.kind = "shard".into();
            spec.hash_range = Some(pb::HashRangeV1 { start, end });
        }
        shard
    }

    #[test]
    fn a_copy_is_tried_only_once() {
        let state = topology(vec![copy("main", 0, "ready", "complete")], "main");
        let values = Values::from_body(b"kind=ordered_failover&order_1=main&order_2=main");
        assert_eq!(
            selector(&state, &values, 1).map_err(|(field, _)| field),
            Err("order_2")
        );
    }

    #[test]
    fn ranges_come_from_the_partial_copies() {
        let state = topology(
            vec![
                shard("a", 0, 100),
                shard("b", 0, 100),
                shard("c", 100, 65_536),
            ],
            "",
        );
        let values = Values::from_body(b"kind=hash_partition&parts=a&parts=b&parts=c");
        let Ok(Selector::HashPartition(policy)) = selector(&state, &values, 1) else {
            panic!("the draft is valid");
        };
        assert_eq!(policy.ranges.len(), 2);
        assert_eq!(policy.ranges[0].placement_names, ["a", "b"]);
    }

    #[test]
    fn overlapping_parts_are_refused() {
        let state = topology(vec![shard("a", 0, 100), shard("b", 50, 200)], "");
        assert!(partitions(&state, &["a".into(), "b".into()]).is_err());
    }

    #[test]
    fn nearby_rules_keep_each_copy_on_one_side() {
        let state = topology(
            vec![
                copy("main", 0, "ready", "complete"),
                copy("office", 1, "ready", "complete"),
            ],
            "main",
        );
        let both = Values::from_body(b"kind=local_then_remote&nearby=main&elsewhere=main");
        assert!(selector(&state, &both, 1).is_err());
        let split =
            Values::from_body(b"kind=local_then_remote&nearby=office&elsewhere=main&network=n");
        assert!(selector(&state, &split, 3).is_ok());
    }
}
