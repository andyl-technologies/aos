//! Every setting of an address, for people who know what they want.
//!
//! The same questions add an address, change one, or prepare its successor.
//! [`super::wizard`] asks fewer questions and is what most people should use.

use aos_hub_api as pb;
use aos_hub_ui::delivery_public_path;
use maud::{Html, html};

use super::super::placements::describe::copy_choices;
use super::super::placements::surface::{Topology, desired_state, is_enabled, kind, target};
use super::access::{self, AccessForm};
use super::address::{check_folder, normalize_folder};
use super::describe::{audience_choices, audience_label, capabilities, route_path, served};
use super::infra::{Delivery, Infrastructure};
use super::overview::address_href;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::values::Values;

use pb::HubDeliveryKind;
use pb::route_target::Target;

/// Adds an address.
pub(super) const ADD: SaveAddress = SaveAddress { goal: Goal::Add };

/// Changes an address without changing its URL.
pub(super) const EDIT: SaveAddress = SaveAddress { goal: Goal::Edit };

/// Prepares an address with a different URL to take over from another.
pub(super) const REPLACE: SaveAddress = SaveAddress {
    goal: Goal::Replace,
};

/// The Hub passes files through.
const SERVE: &str = "serve";
/// The Hub answers with a link to the storage.
const REDIRECT: &str = "redirect";
/// A provider answers without the Hub.
const PROVIDER: &str = "provider";

/// Answers for which the Hub handles the request.
const THROUGH_HUB: &[&str] = &[SERVE, REDIRECT];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Goal {
    Add,
    Edit,
    Replace,
}

/// Saves all settings of an address.
pub(super) struct SaveAddress {
    goal: Goal,
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SaveAddress {
    fn meta(&self) -> Meta {
        Meta {
            key: match self.goal {
                Goal::Add => "address-add",
                Goal::Edit => "address-edit",
                Goal::Replace => "address-replace",
            },
            permission: "route.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let draft = Draft::load(cx, self.goal, values).await?;
        let (title, cancel, intro) = match (self.goal, &draft.existing) {
            (Goal::Edit, Some(route)) => (
                "Change address settings",
                address_href(cx, route),
                "The address itself stays the same. To use a different hostname or folder, move to a new address instead.",
            ),
            (Goal::Replace, Some(route)) => (
                "Move to a new address",
                address_href(cx, route),
                "This prepares a second address that starts turned off. The current one keeps working until you decide otherwise.",
            ),
            _ => (
                "Add an address by hand",
                cx.page_href("delivery"),
                "For full control over every setting. The guided setup asks less and suits most cases.",
            ),
        };

        let mut first = Step::new("How it's served");
        if let Some(route) = &draft.existing {
            first = first.field(Field::hidden("address", &route.stable_id));
        }
        Ok(Form::new(title, cancel)
            .intro(intro)
            .step(draft.source_step(first))
            .step(draft.address_step(values))
            .step(draft.access_step()))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(Draft::load(cx, self.goal, values).await?.errors(values))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let draft = Draft::load(cx, self.goal, values).await?;
        let spec = draft
            .spec(values)
            .map_err(|(field, message)| ActionError::field(field, message))?;
        match (self.goal, &draft.existing) {
            (Goal::Edit, Some(route)) => draft.plan_edit(cx, route, spec, key).await,
            _ => draft.plan_new(cx, values, spec, key).await,
        }
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyRouteMutationRequest);
        let (response, message) = match self.goal {
            Goal::Add => (
                cx.svc.create_route(cx.auth(), request).await?,
                "The address is set up. The Hub is checking it now.",
            ),
            Goal::Edit => (
                cx.svc
                    .update_route(cx.auth(), request)
                    .await
                    .map_err(refused_settings)?,
                "Saved. The Hub is checking the address again.",
            ),
            Goal::Replace => (
                cx.svc.replace_route(cx.auth(), request).await?,
                "The new address is ready to be turned on.",
            ),
        };
        let id = response.route.map_or_else(
            || values.get("address").to_string(),
            |route| route.stable_id,
        );
        Ok(Receipt::done(
            message,
            with_query(&cx.page_href("delivery"), &[("address", &id)]),
        ))
    }
}

/// A form in progress, together with what it can refer to.
pub(super) struct Draft {
    goal: Goal,
    /// Storage and existing addresses.
    pub(super) topology: Topology,
    /// Endpoints, gateways, and networks.
    pub(super) infrastructure: Infrastructure,
    /// The address being changed or replaced.
    pub(super) existing: Option<pb::Route>,
}

/// A field name and the correction for it.
type Correction = (&'static str, String);

impl Draft {
    async fn load(cx: &Cx, goal: Goal, values: &Values) -> Result<Self, PageError> {
        let topology = Topology::load(cx).await?;
        let infrastructure = Infrastructure::load(cx, &topology.surface).await?;
        let existing = match goal {
            Goal::Add => None,
            Goal::Edit | Goal::Replace => Some(
                topology
                    .route(values.get("address"))
                    .cloned()
                    .ok_or(PageError::NotFound)?,
            ),
        };
        Ok(Self {
            goal,
            topology,
            infrastructure,
            existing,
        })
    }

    fn existing_spec(&self) -> Option<&pb::RouteSpec> {
        self.existing.as_ref()?.spec.as_ref()
    }

    fn is_edit(&self) -> bool {
        self.goal == Goal::Edit
    }

    /// Asks who answers requests and which copy they come from.
    fn source_step(&self, step: Step) -> Step {
        let current = self.existing.as_ref().and_then(target);
        let mode = current.map_or(SERVE, mode_of);
        let (gateway, provider_copy) = match current {
            Some(Target::DirectGatewayPlacement(target)) => {
                (target.gateway_id.clone(), target.placement_name.clone())
            }
            _ => (String::new(), String::new()),
        };
        step.field(
            Field::cards(
                "mode",
                "Who answers download requests?",
                vec![
                    Choice::new(SERVE, "The Hub sends the files")
                        .about("Works with any storage and any way to limit access."),
                    Choice::new(REDIRECT, "The Hub sends people on to the storage")
                        .about("Less load on the Hub. Clients have to follow redirects and reach the storage themselves."),
                    Choice::new(PROVIDER, "A CDN or storage provider sends the files")
                        .about("Downloads keep working when the Hub is down. Needs a gateway to the storage."),
                ],
            )
            .value(mode)
            .required(),
        )
        .field(
            Field::select("source", "Copy or download rules", self.source_choices())
                .hint("One copy is simplest. Rules can choose between several copies.")
                .value(current.and_then(source_value).unwrap_or_else(|| self.usual_source()))
                .required()
                .when("mode", THROUGH_HUB),
        )
        .field(
            Field::select(
                "gateway",
                "Provider connection",
                self.gateway_choices(),
            )
            .hint("Also called a gateway. It decides the hostname and who can download.")
            .value(gateway)
            .required()
            .when("mode", &[PROVIDER]),
        )
        .field(
            Field::select("copy", "Copy", self.copies())
                .hint("It has to be in the storage that the provider is connected to.")
                .value(provider_copy)
                .required()
                .when("mode", &[PROVIDER]),
        )
    }

    /// Asks for the URL, unless it's fixed, and for what it serves.
    fn address_step(&self, values: &Values) -> Step {
        let is_cache = self.topology.surface.is_cache;
        let spec = self.existing_spec();
        let usual: Vec<String> = match spec {
            Some(spec) => served(spec.capabilities.as_ref())
                .into_iter()
                .map(String::from)
                .collect(),
            None if is_cache => vec!["nix_cache".into()],
            None => vec!["git".into(), "web".into()],
        };
        let mut step = Step::new("Address").aside(self.preview(values));
        if !self.is_edit() {
            step = step
                .field(
                    Field::select(
                        "endpoint",
                        "Hostname",
                        self.infrastructure
                            .endpoint_choices(&self.topology, Some(Delivery::Hub)),
                    )
                    .value(spec.map_or_else(
                        || self.infrastructure.suggested_endpoint(Delivery::Hub, ""),
                        |spec| spec.endpoint_id.clone(),
                    ))
                    .required()
                    .when("mode", THROUGH_HUB),
                )
                .field(
                    Field::text("folder", "Folder in the address")
                        .hint("Leave this empty to use the whole hostname. Container images need that.")
                        .value(spec.map_or_else(
                            || {
                                let endpoint =
                                    self.infrastructure.suggested_endpoint(Delivery::Hub, "");
                                self.infrastructure.free_folder(&self.topology, &endpoint)
                            },
                            |spec| spec.base_path.clone(),
                        ))
                        .when("mode", THROUGH_HUB),
                );
        }
        step = step.field(
            Field::checks(
                "serves",
                "What can people get here?",
                audience_choices(is_cache, true),
            )
            .selected(usual)
            .required(),
        );
        if self.goal == Goal::Add {
            step = step.field(
                Field::switch("on", "Turn it on right away")
                    .hint("Leave this off to prepare the address first. Clients aren't told about it either way until you publish it.")
                    .on(true),
            );
        }
        if self.is_edit() && self.is_behind() {
            step = step.field(
                Field::switch("newest", "Use the newest hostname and provider settings")
                    .hint("They have changed since this address was last saved.")
                    .on(true),
            );
        }
        step
    }

    fn access_step(&self) -> Step {
        let current = self
            .existing_spec()
            .and_then(|spec| spec.access_policy.as_ref());
        self.access_form().add(
            Step::new("Who can download").about(
                "Only used when the Hub answers requests. When a provider does, its connection already decides this.",
            ),
            &self.infrastructure,
            current,
        )
    }

    fn access_form(&self) -> AccessForm {
        AccessForm {
            sign_in: true,
            public: self.topology.surface.public,
        }
    }

    fn copies(&self) -> Vec<Choice> {
        copy_choices(
            &self.topology,
            self.topology
                .placements
                .iter()
                .filter(|copy| kind(copy) == "complete" && desired_state(copy) == "active"),
        )
    }

    /// Offers copies, current rules, and the rules version already in use.
    fn source_choices(&self) -> Vec<Choice> {
        let mut choices: Vec<_> = self
            .copies()
            .into_iter()
            .map(|copy| {
                Choice::new(
                    format!("copy:{}", copy.value),
                    format!("Copy {}", copy.label),
                )
                .about(copy.about)
            })
            .collect();
        for policy in &self.topology.policies {
            if policy.current_revision > 0 {
                choices.push(
                    Choice::new(
                        format!("rules:{}:{}", policy.name, policy.current_revision),
                        format!("Rules {}", policy.name),
                    )
                    .about(format!("version {}, the newest", policy.current_revision)),
                );
            }
        }
        // An older version stays valid, so editing something else must not
        // force a switch to the newest one.
        let current = self.existing.as_ref().and_then(target);
        if let Some(value) = current.and_then(source_value)
            && !choices.iter().any(|choice| choice.value == value)
        {
            let label = match current {
                Some(Target::HubPolicyRevision(target)) => {
                    format!("Rules {}, version {}", target.policy_name, target.revision)
                }
                Some(Target::HubPlacement(target)) => format!("Copy {}", target.placement_name),
                _ => "Current choice".to_string(),
            };
            choices.push(Choice::new(value, label).about("in use now"));
        }
        choices
    }

    /// Picks the main copy, or else one that is known to be complete.
    fn usual_source(&self) -> String {
        let source = self.topology.writer().or_else(|| {
            self.topology
                .sources()
                .next()
                .map(|copy| copy.name.as_str())
        });
        source
            .map(|name| format!("copy:{name}"))
            .unwrap_or_default()
    }

    /// Offers gateways, limited to the fixed hostname when changing settings.
    fn gateway_choices(&self) -> Vec<Choice> {
        let mut choices = self.infrastructure.gateway_choices(&self.topology);
        if self.is_edit()
            && let Some(spec) = self.existing_spec()
        {
            choices.retain(|choice| {
                self.infrastructure
                    .gateway(&choice.value)
                    .and_then(|gateway| gateway.desired.as_ref())
                    .is_some_and(|desired| desired.endpoint_id == spec.endpoint_id)
            });
        }
        choices
    }

    /// Returns whether newer endpoint or gateway settings exist.
    fn is_behind(&self) -> bool {
        let Some(spec) = self.existing_spec() else {
            return false;
        };
        let endpoint = self
            .infrastructure
            .endpoint(&spec.endpoint_id)
            .is_some_and(|endpoint| endpoint.desired_generation > spec.endpoint_generation);
        let gateway = match self.existing.as_ref().and_then(target) {
            Some(Target::DirectGatewayPlacement(target)) => self
                .infrastructure
                .gateway(&target.gateway_id)
                .is_some_and(|gateway| gateway.desired_generation > target.gateway_generation),
            _ => false,
        };
        endpoint || gateway
    }

    /// Returns whether to move to the newest versions of shared settings.
    fn wants_newest(&self, values: &Values) -> bool {
        !self.is_edit() || values.flag("newest")
    }

    /// Builds the desired settings.
    ///
    /// # Errors
    ///
    /// Returns the field to correct when something it names doesn't exist.
    fn spec(&self, values: &Values) -> Result<pb::RouteSpec, Correction> {
        let common = pb::RouteSpec {
            surface: Some(self.topology.surface.reference()),
            capabilities: Some(capabilities(&values.list("serves"))),
            enabled: match self.goal {
                Goal::Add => values.flag("on"),
                Goal::Edit => self.existing.as_ref().is_some_and(is_enabled),
                // The service insists that a successor starts turned off.
                Goal::Replace => false,
            },
            ..Default::default()
        };
        if values.get("mode") == PROVIDER {
            self.provider_spec(values, common)
        } else {
            self.hub_spec(values, common)
        }
    }

    fn hub_spec(
        &self,
        values: &Values,
        mut spec: pb::RouteSpec,
    ) -> Result<pb::RouteSpec, Correction> {
        let delivery = if values.get("mode") == REDIRECT {
            HubDeliveryKind::Redirect
        } else {
            HubDeliveryKind::Proxy
        };
        spec.target = Some(pb::RouteTarget {
            target: Some(
                parse_source(values.get("source"), delivery)
                    .ok_or(("source", "Choose what this address serves.".to_string()))?,
            ),
        });
        spec.access_policy = Some(access::read(values, &self.infrastructure));

        if let (Goal::Edit, Some(current)) = (self.goal, self.existing_spec()) {
            spec.endpoint_id.clone_from(&current.endpoint_id);
            spec.base_path.clone_from(&current.base_path);
            spec.endpoint_generation = self.endpoint_generation(values, current);
            return Ok(spec);
        }
        let endpoint = self
            .infrastructure
            .endpoint(values.get("endpoint"))
            .ok_or(("endpoint", "Choose a hostname from the list.".to_string()))?;
        spec.endpoint_id.clone_from(&endpoint.stable_id);
        spec.endpoint_generation = endpoint.desired_generation;
        spec.base_path =
            normalize_folder(values.get("folder")).map_err(|message| ("folder", message))?;
        Ok(spec)
    }

    fn provider_spec(
        &self,
        values: &Values,
        mut spec: pb::RouteSpec,
    ) -> Result<pb::RouteSpec, Correction> {
        let gateway = self.infrastructure.gateway(values.get("gateway")).ok_or((
            "gateway",
            "Choose a provider connection from the list.".to_string(),
        ))?;
        let copy = self
            .topology
            .placement(values.get("copy"))
            .ok_or(("copy", "Choose a copy from the list.".to_string()))?;
        let desired = gateway.desired.clone().unwrap_or_default();
        let kept = match self.existing.as_ref().and_then(target) {
            Some(Target::DirectGatewayPlacement(target))
                if target.gateway_id == gateway.stable_id && !self.wants_newest(values) =>
            {
                Some(target.gateway_generation)
            }
            _ => None,
        };
        spec.target = Some(pb::RouteTarget {
            target: Some(Target::DirectGatewayPlacement(
                pb::DirectGatewayPlacementTarget {
                    placement_name: copy.name.clone(),
                    gateway_id: gateway.stable_id.clone(),
                    gateway_generation: kept.unwrap_or(gateway.desired_generation),
                },
            )),
        });
        spec.endpoint_id = desired.endpoint_id;
        spec.endpoint_generation = desired.endpoint_generation;
        spec.access_policy = desired.access_policy;
        // Spelled out rather than left to the service, so that the preview,
        // the duplicate check, and the request can't disagree.
        spec.base_path = delivery_public_path(&desired.client_base_path, &copy.prefix)
            .trim_end_matches('/')
            .to_string();

        if let (Goal::Edit, Some(current)) = (self.goal, self.existing_spec()) {
            if kept.is_some() {
                spec.endpoint_generation = current.endpoint_generation;
                spec.access_policy.clone_from(&current.access_policy);
            }
            if spec.endpoint_id != current.endpoint_id || spec.base_path != current.base_path {
                return Err((
                    "copy",
                    "This combination has a different address. Choose another copy, or go back and move to a new address instead.".into(),
                ));
            }
        }
        Ok(spec)
    }

    fn endpoint_generation(&self, values: &Values, current: &pb::RouteSpec) -> i64 {
        self.infrastructure
            .endpoint(&current.endpoint_id)
            .filter(|_| self.wants_newest(values))
            .map_or(current.endpoint_generation, |endpoint| {
                endpoint.desired_generation
            })
    }

    /// Returns the resulting URL when the hostname is known.
    pub(super) fn address(&self, spec: &pb::RouteSpec) -> Option<String> {
        if let (Goal::Edit, Some(route)) = (self.goal, &self.existing) {
            return Some(route.canonical_rendered_url.clone());
        }
        let endpoint = self.infrastructure.endpoint(&spec.endpoint_id)?;
        let origin = self.infrastructure.origin(&self.topology, endpoint)?;
        Some(format!("{origin}{}", spec.base_path))
    }

    /// Shows the address and the path of a request while the draft changes.
    fn preview(&self, values: &Values) -> Html {
        let route = if values.submitted() {
            self.spec(values).ok().map(|spec| pb::Route {
                canonical_rendered_url: self.address(&spec).unwrap_or_default(),
                spec: Some(spec),
                ..Default::default()
            })
        } else {
            self.existing.clone().filter(|_| self.is_edit())
        };
        html! {
            div id="preview-address" data-preview aria-live="polite" {
                @match &route {
                    Some(route) => {
                        div.notice.notice-info {
                            strong.notice-title { "People will use" }
                            p { code { (route.canonical_rendered_url) } }
                        }
                        (route_path(&self.topology, &self.infrastructure, route))
                    }
                    None => p.dim { "The address appears here once you've chosen a hostname." },
                }
            }
        }
    }

    fn errors(&self, values: &Values) -> Errors {
        let mut errors = Errors::new();
        let spec = match self.spec(values) {
            Ok(spec) => Some(spec),
            Err((field, message)) => {
                errors.insert(field.into(), message);
                None
            }
        };
        let through_hub = values.get("mode") != PROVIDER;
        if !self.is_edit() {
            check_folder(
                if through_hub { "folder" } else { "copy" },
                if through_hub {
                    values.get("folder")
                } else {
                    ""
                },
                spec.as_ref().and_then(|spec| self.address(spec)).as_deref(),
                &self.topology,
                &mut errors,
            );
        }
        if let Some(spec) = &spec {
            self.serving_errors(values, spec, &mut errors);
        }
        if through_hub {
            self.redirect_errors(values, spec.as_ref(), &mut errors);
            access::check(values, self.access_form(), &mut errors);
        } else {
            self.provider_errors(values, &mut errors);
        }
        errors
    }

    /// Checks what an address serves against how and where it does.
    fn serving_errors(&self, values: &Values, spec: &pb::RouteSpec, errors: &mut Errors) {
        let serves = values.list("serves");
        let container = serves.iter().any(|key| key == "oci");
        if container && (values.get("mode") != SERVE || !spec.base_path.is_empty()) {
            errors.insert(
                "serves".into(),
                "Container images only work when the Hub sends the files and the address has no folder.".into(),
            );
        }
        let Some(route) = self.existing.as_ref().filter(|_| self.is_edit()) else {
            return;
        };
        let dropped = self
            .topology
            .advertised_for(&route.stable_id)
            .into_iter()
            .find(|audience| !serves.iter().any(|key| key == audience));
        if let Some(audience) = dropped {
            errors.insert(
                "serves".into(),
                format!(
                    "Clients are told to use this address for {}. Publish a different address for that first, under Delivery.",
                    audience_label(audience).to_lowercase()
                ),
            );
        }
    }

    fn redirect_errors(&self, values: &Values, spec: Option<&pb::RouteSpec>, errors: &mut Errors) {
        if values.get("mode") != REDIRECT {
            return;
        }
        if matches!(values.get("access"), "provider" | "network") {
            errors.insert(
                "access".into(),
                "People are sent on to the storage, so these checks would be skipped. Let the Hub send the files, or choose another option.".into(),
            );
        }
        let insecure = spec
            .and_then(|spec| self.infrastructure.endpoint(&spec.endpoint_id))
            .is_some_and(|endpoint| endpoint.scheme != "https");
        if insecure {
            errors.insert(
                if self.is_edit() { "mode" } else { "endpoint" }.into(),
                "Sending people on to the storage only works from an https address.".into(),
            );
        }
    }

    fn provider_errors(&self, values: &Values, errors: &mut Errors) {
        let Some(desired) = self
            .infrastructure
            .gateway(values.get("gateway"))
            .and_then(|gateway| gateway.desired.as_ref())
        else {
            return;
        };
        let storage = self.infrastructure.binding_name(&desired.binding_id);
        let elsewhere = self
            .topology
            .placement(values.get("copy"))
            .is_some_and(|copy| !storage.is_empty() && copy.binding_name != storage);
        if elsewhere {
            errors.insert(
                "copy".into(),
                format!("The provider is connected to {storage}, but this copy is somewhere else. Choose a copy in {storage}."),
            );
        }
        let open = matches!(
            desired
                .access_policy
                .as_ref()
                .and_then(|policy| policy.policy.as_ref()),
            Some(pb::delivery_access_policy::Policy::Public(_))
        );
        if open && !self.topology.surface.public {
            errors.insert(
                "gateway".into(),
                "This connection lets anyone download, but the content is private. Choose one that limits access.".into(),
            );
        }
    }
}

/// Replaces a database statement in an error with advice.
///
/// The service reports a refused update as the statement that failed. Changing
/// the access rule of an existing address is the known way to get there.
fn refused_settings(error: RpcError) -> RpcError {
    match error {
        RpcError::FailedPrecondition(message) if message.contains("UPDATE routes SET") => {
            RpcError::FailedPrecondition(
                "The Hub couldn't store these settings together. If you changed who can download, move to a new address with the access you want instead".into(),
            )
        }
        error => error,
    }
}

/// Returns the form value for how a target is served.
fn mode_of(target: &Target) -> &'static str {
    let hub = |delivery: i32| {
        if delivery == HubDeliveryKind::Redirect as i32 {
            REDIRECT
        } else {
            SERVE
        }
    };
    match target {
        Target::HubPlacement(target) => hub(target.delivery_kind),
        Target::HubPolicyRevision(target) => hub(target.delivery_kind),
        Target::DirectGatewayPlacement(_) => PROVIDER,
    }
}

/// Returns the form value for what the Hub serves from.
fn source_value(target: &Target) -> Option<String> {
    match target {
        Target::HubPlacement(target) => Some(format!("copy:{}", target.placement_name)),
        Target::HubPolicyRevision(target) => {
            Some(format!("rules:{}:{}", target.policy_name, target.revision))
        }
        Target::DirectGatewayPlacement(_) => None,
    }
}

/// Reads back a value written by [`source_value`].
fn parse_source(value: &str, delivery: HubDeliveryKind) -> Option<Target> {
    if let Some(name) = value.strip_prefix("copy:") {
        return (!name.is_empty()).then(|| {
            Target::HubPlacement(pb::HubPlacementTarget {
                placement_name: name.to_string(),
                delivery_kind: delivery as i32,
            })
        });
    }
    let (name, revision) = value.strip_prefix("rules:")?.rsplit_once(':')?;
    Some(Target::HubPolicyRevision(pb::HubPolicyRevisionTarget {
        policy_name: name.to_string(),
        revision: revision.parse().ok()?,
        delivery_kind: delivery as i32,
    }))
}

#[cfg(test)]
mod tests {
    use super::super::super::placements::surface::fixtures::{copy, topology};
    use super::super::describe::fixtures::route;
    use super::super::infra::fixtures::{endpoint, infrastructure};
    use super::*;

    fn draft(goal: Goal) -> Draft {
        let mut existing = route("r", "https://hub.example.com/x", "main");
        if let Some(spec) = &mut existing.spec {
            spec.endpoint_id = "hub".into();
            spec.endpoint_generation = 1;
            spec.base_path = "/x".into();
        }
        let mut topology = topology(vec![copy("main", 0, "ready", "complete")], "main");
        topology.routes = vec![existing.clone()];
        Draft {
            goal,
            topology,
            infrastructure: infrastructure(vec![endpoint("hub", pb::EndpointIngressKind::Hub)]),
            existing: (goal != Goal::Add).then_some(existing),
        }
    }

    #[test]
    fn sources_survive_the_form() {
        for value in ["copy:main", "rules:nearby:12"] {
            let target = parse_source(value, HubDeliveryKind::Proxy);
            assert_eq!(
                target.as_ref().and_then(source_value).as_deref(),
                Some(value)
            );
        }
        assert!(parse_source("rules:nearby", HubDeliveryKind::Proxy).is_none());
    }

    #[test]
    fn a_new_address_must_differ_from_existing_ones() {
        let body = |folder: &str| {
            Values::from_body(
                format!("mode=serve&source=copy:main&endpoint=hub&folder={folder}&serves=web&access=public")
                    .as_bytes(),
            )
        };
        for goal in [Goal::Add, Goal::Replace] {
            assert!(draft(goal).errors(&body("x")).contains_key("folder"));
            assert!(draft(goal).errors(&body("y")).is_empty());
        }
    }

    #[test]
    fn a_published_download_cannot_be_dropped() {
        let mut draft = draft(Goal::Edit);
        draft.topology.advertisements = vec![pb::RouteAdvertisement {
            audience: "nix_cache".into(),
            route_id: "r".into(),
            ..Default::default()
        }];
        let errors = draft.errors(&Values::from_body(
            b"mode=serve&source=copy:main&serves=web&access=public",
        ));
        assert!(errors["serves"].contains("Publish a different address"));
    }

    #[test]
    fn redirects_refuse_access_rules_they_would_bypass() {
        let errors = draft(Goal::Add).errors(&Values::from_body(
            b"mode=redirect&source=copy:main&endpoint=hub&folder=y&serves=web&access=network&private_network=n",
        ));
        assert_eq!(errors.keys().collect::<Vec<_>>(), ["access"]);
    }
}
