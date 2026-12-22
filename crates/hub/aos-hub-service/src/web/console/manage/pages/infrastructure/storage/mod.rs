//! Storage bindings: list and detail views.

pub(super) mod create;
pub(super) mod credentials;

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::common::{page_of, request_path, shared_badge, shared_note, technical, usage};
use super::delete::Delete;
use super::estate::{Estate, Kind, binding_name, detail_href, endpoint_host, provider_label};
use super::grants;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz::{self, Task};

/// Lists storage bindings, or renders one binding when `id` is set.
///
/// # Errors
///
/// Returns not-found for an unknown binding, or a service failure.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("id") {
        return detail(cx, &id).await;
    }

    let estate = Estate::load(cx, &[Kind::Storage]).await?;
    let (shown, pager) = page_of(cx, &estate.bindings);
    let rows: Vec<Vec<Html>> = shown
        .iter()
        .map(|binding| {
            vec![
                html! {
                    a href=(detail_href(cx, Kind::Storage, &binding.stable_id)) { (binding_name(binding)) }
                    (shared_badge(&estate, &binding.owner_scope_key))
                },
                html! { (provider_label(binding)) small { (location(&estate, binding)) } },
                health(binding),
                html! { (access_summary(binding)) },
                usage(&binding.grants),
            ]
        })
        .collect();
    let complete = is_complete(&estate);
    let add = (cx.allows("binding.manage") && !complete)
        .then(|| ui::button("Add storage", &cx.action_href("binding-create")));
    let table = ui::table(
        "Storage",
        &["Name", "Provider", "Status", "Capabilities", "Used by"],
        &rows,
        ui::empty("No storage", add.clone()),
    );
    Ok(Page::new(
        "Storage",
        html! {
            (ui::filterable("storage bindings", rows.len(), table))
            (pager)
            @if complete {
                p.dim { "Instance supports one built-in storage binding. Share it or add buckets per organization." }
            }
        },
    )
    .action_if(!rows.is_empty(), html! { @if let Some(add) = add { (add) } }))
}

/// Returns whether the instance already has its single built-in storage binding.
fn is_complete(estate: &Estate) -> bool {
    estate.scope == "instance" && !estate.bindings.is_empty()
}

fn location(estate: &Estate, binding: &pb::Binding) -> String {
    use pb::binding_spec::Provider;

    let object = |bucket: &str, prefix: &str| {
        if prefix.is_empty() {
            bucket.to_string()
        } else {
            format!("{bucket}/{prefix}")
        }
    };
    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(provider)) if estate.owns(&binding.owner_scope_key) => {
            provider.root_path.clone()
        }
        Some(Provider::LocalFilesystem(_)) => String::new(),
        Some(Provider::S3(provider)) => object(&provider.bucket, &provider.prefix),
        Some(Provider::R2(provider)) => object(&provider.bucket, &provider.prefix),
        Some(Provider::DeploymentR2(_)) => "Deployment R2".to_string(),
        None => String::new(),
    }
}

fn needs_credentials(binding: &pb::Binding) -> bool {
    access_mode(binding) == Some("private")
}

fn access_mode(binding: &pb::Binding) -> Option<&str> {
    use pb::binding_spec::Provider;

    match binding.spec.as_ref()?.provider.as_ref()? {
        Provider::S3(provider) => Some(&provider.access_mode),
        Provider::R2(provider) => Some(&provider.access_mode),
        Provider::LocalFilesystem(_) | Provider::DeploymentR2(_) => None,
    }
}

fn health(binding: &pb::Binding) -> Html {
    let readable = binding
        .capabilities
        .as_ref()
        .is_some_and(|capabilities| capabilities.reads_supported);
    match &binding.health {
        Some(health) if health.state == "valid" => ui::badge(Tone::Good, "Ready"),
        Some(health) if !health.state.is_empty() => html! {
            (ui::status(&health.state))
            @if !health.error.is_empty() { small { (health.error) } }
        },
        _ if needs_credentials(binding) && !readable => ui::badge(Tone::Warn, "Needs credentials"),
        _ if readable => ui::badge(Tone::Good, "Read-only"),
        _ => ui::badge(Tone::Quiet, "Unchecked"),
    }
}

fn capabilities_summary(binding: &pb::Binding) -> String {
    let capabilities = binding.capabilities.unwrap_or_default();
    let enabled: Vec<&str> = [
        (capabilities.reads_supported, "Read"),
        (capabilities.writes_supported, "Write"),
        (
            capabilities.conditional_writes_supported,
            "Conditional writes",
        ),
        (capabilities.deletes_supported, "Delete"),
        (capabilities.lists_supported, "List"),
        (capabilities.presigns_supported, "Presign"),
    ]
    .into_iter()
    .filter_map(|(on, label)| on.then_some(label))
    .collect();
    if enabled.is_empty() {
        "None".to_string()
    } else {
        enabled.join(", ")
    }
}

fn access_summary(binding: &pb::Binding) -> &'static str {
    let capabilities = binding.capabilities.unwrap_or_default();
    match (capabilities.reads_supported, capabilities.writes_supported) {
        (true, true) => "Read, Write",
        (true, false) => "Read",
        (false, true) => "Write",
        (false, false) => "None",
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let binding = estate.binding(id).ok_or(PageError::NotFound)?;
    let owned = estate.owns(&binding.owner_scope_key);
    let manageable = owned && cx.allows("binding.manage");
    let name = binding_name(binding);
    let private = needs_credentials(binding);

    let current = if private && manageable {
        cx.svc.current_binding_credentials(cx.auth(), id).await?
    } else {
        Vec::new()
    };
    let credentials = if private && manageable {
        credentials::section(cx, binding, &current).await?
    } else {
        html! {}
    };
    let writes = write_history(cx, binding, owned).await?;
    let grants = grants::section(cx, &estate, Kind::Storage, id).await?;
    let technical = technical(
        cx,
        &estate,
        id,
        &binding.owner_scope_key,
        &binding.resource_version,
        (binding.created_at, binding.updated_at),
        Vec::new(),
    )
    .await?;

    let body = html! {
        (shared_note(&estate, &binding.owner_scope_key, Kind::Storage))
        @if private && manageable && !binding.capabilities.unwrap_or_default().reads_supported {
            (setup_tasks(cx, id, current.iter().any(|credential| credential.purpose == "read")))
        }
        (ui::section("Details", facts(&estate, binding)))
        (credentials)
        (gateways(cx, &estate, binding))
        (grants)
        (writes)
        (technical)
    };
    let loc = location(&estate, binding);
    let lead = if loc.is_empty() {
        provider_label(binding).to_string()
    } else {
        format!("{} · {loc}", provider_label(binding))
    };
    let page = Page::new(name, body).lead(lead);
    Ok(page.action_if(
        manageable && !is_instance_default(binding),
        ui::button_danger(
            "Delete",
            &cx.action_href_with(Delete::key(Kind::Storage), &[("id", id)]),
        ),
    ))
}

fn is_instance_default(binding: &pb::Binding) -> bool {
    use pb::binding_spec::Provider;

    let built_in = matches!(
        binding
            .spec
            .as_ref()
            .and_then(|spec| spec.provider.as_ref()),
        Some(Provider::LocalFilesystem(_) | Provider::DeploymentR2(_))
    );
    binding.owner_scope_key == "instance"
        && built_in
        && (binding.stable_id == "instance-default" || binding_name(binding) == "default")
}

fn setup_tasks(cx: &Cx, id: &str, connected: bool) -> Html {
    ui::section(
        "Setup",
        viz::checklist(&[
            Task {
                title: "Create storage binding".to_string(),
                about: String::new(),
                done: true,
                action: None,
            },
            Task {
                title: "Connect credentials".to_string(),
                about: "Connect read credential (and write credential for uploads).".to_string(),
                done: connected,
                action: Some((
                    "Connect".to_string(),
                    cx.action_href_with("binding-credential", &[("id", id), ("purpose", "read")]),
                )),
            },
            Task {
                title: "Validate credentials".to_string(),
                about: "Verify bucket access before use.".to_string(),
                done: false,
                action: connected.then(|| {
                    (
                        "Check".to_string(),
                        cx.action_href_with(
                            "binding-credential-check",
                            &[("id", id), ("purpose", "read")],
                        ),
                    )
                }),
            },
        ]),
    )
}

fn facts(estate: &Estate, binding: &pb::Binding) -> Html {
    use pb::binding_spec::Provider;

    let capabilities = capabilities_summary(binding);
    let object = |bucket: &str,
                  prefix: &str,
                  endpoint: Option<&pb::StorageEndpoint>,
                  region: &str,
                  access: &str| {
        let address = endpoint.map_or_else(String::new, |endpoint| {
            super::estate::origin(&endpoint.scheme, &endpoint_host(endpoint), endpoint.port)
        });
        ui::facts(&[
            ("Bucket", html! { code { (bucket) } }),
            (
                "Prefix",
                html! { @if prefix.is_empty() { "Root" } @else { code { (prefix) } } },
            ),
            ("Endpoint", html! { code { (address) } }),
            ("Region", html! { code { (region) } }),
            (
                "Access",
                html! {
                    @if access == "public" { "Public (read-only)" } @else { "Private" }
                },
            ),
            ("Capabilities", html! { (capabilities) }),
        ])
    };
    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(provider)) if estate.owns(&binding.owner_scope_key) => {
            ui::facts(&[
                ("Path", html! { code { (provider.root_path) } }),
                ("Capabilities", html! { (capabilities) }),
            ])
        }
        Some(Provider::LocalFilesystem(_)) => ui::facts(&[
            ("Provider", html! { "Local filesystem (instance-managed)" }),
            ("Capabilities", html! { (capabilities) }),
        ]),
        Some(Provider::S3(provider)) => object(
            &provider.bucket,
            &provider.prefix,
            provider.endpoint.as_ref(),
            &provider.signing_region,
            &provider.access_mode,
        ),
        Some(Provider::R2(provider)) => object(
            &provider.bucket,
            &provider.prefix,
            provider.endpoint.as_ref(),
            &provider.signing_region,
            &provider.access_mode,
        ),
        Some(Provider::DeploymentR2(provider)) => ui::facts(&[
            ("Attachment", html! { code { (provider.bucket_binding) } }),
            ("Capabilities", html! { (capabilities) }),
        ]),
        None => ui::facts(&[("Capabilities", html! { (capabilities) })]),
    }
}

fn gateways(cx: &Cx, estate: &Estate, binding: &pb::Binding) -> Html {
    let using: Vec<&pb::Gateway> = estate
        .gateways
        .iter()
        .filter(|gateway| {
            gateway
                .desired
                .as_ref()
                .is_some_and(|spec| spec.binding_id == binding.stable_id)
        })
        .collect();
    let name = binding_name(binding);
    let add = cx.allows("gateway.manage").then(|| {
        ui::button_secondary(
            "Add gateway",
            &cx.action_href_with("gateway-create", &[("binding", &binding.stable_id)]),
        )
    });
    ui::section_with(
        "Gateways",
        html! { @if let Some(add) = add { (add) } },
        html! {
            @if using.is_empty() {
                p.dim { "No gateways." }
            }
            @for gateway in using {
                @let spec = gateway.desired.clone().unwrap_or_default();
                @let tone = if gateway.enabled { Tone::Good } else { Tone::Quiet };
                @let endpoint = estate.address_of(&spec.endpoint_id);
                @let address = estate.gateway_address(gateway);
                p { a href=(detail_href(cx, Kind::Gateway, &gateway.stable_id)) { (address) } }
                (request_path(domain_of(estate, &spec.endpoint_id), Some((&endpoint, tone)), Some((&address, tone)), Some((&name, Tone::Good))))
            }
        },
    )
}

fn domain_of<'a>(estate: &'a Estate, endpoint_id: &str) -> Option<(&'a str, Tone)> {
    let host = estate.endpoint(endpoint_id)?.host.as_ref()?.host.as_ref()?;
    match host {
        pb::endpoint_host::Host::DomainId(id) => estate.domain(id).map(|domain| {
            let state = domain
                .observed
                .as_ref()
                .map_or("", |observed| observed.dns_state.as_str());
            (domain.hostname.as_str(), Tone::of(state))
        }),
        _ => None,
    }
}

async fn write_history(cx: &Cx, binding: &pb::Binding, owned: bool) -> Result<Html, PageError> {
    use pb::binding_ref::Target;

    let target = if is_instance_default(binding) {
        Target::InstanceDefault(true)
    } else if let (true, Ok(organization)) = (owned, cx.org_slug()) {
        Target::Organization(pb::OrganizationBindingRef {
            org_slug: organization.to_string(),
            name: binding_name(binding),
        })
    } else {
        return Ok(html! {});
    };
    let response = cx
        .svc
        .list_binding_write_revisions(
            cx.auth(),
            pb::ListBindingWriteRevisionsRequest {
                binding: Some(pb::BindingRef {
                    target: Some(target),
                }),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("writes").to_string(),
            },
        )
        .await?;
    if response.revisions.is_empty() {
        return Ok(html! {});
    }

    let rows: Vec<Vec<Html>> = response
        .revisions
        .iter()
        .map(|revision| {
            vec![
                html! { "r" (revision.revision) small { (ui::time(revision.created_at)) } },
                html! {
                    @if revision.write_credential_generation > 0 {
                        "v" (revision.write_credential_generation)
                        small { code { (revision.write_credential_version_ref) } }
                    } @else { span.dim { "None" } }
                },
                html! {
                    (if revision.writes_supported { "Yes" } else { "No" })
                    @if revision.conditional_writes_supported { small { "Conditional writes" } }
                },
                html! {
                    (ui::status(&revision.validation_state))
                    small { @if revision.validation_error.is_empty() { (ui::time(revision.validated_at)) } @else { (revision.validation_error) } }
                },
                ui::hash(&revision.revision_fingerprint),
            ]
        })
        .collect();
    let id = &binding.stable_id;
    let first = cx
        .query
        .contains("writes")
        .then(|| cx.here_with(&[("id", id)]));
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("id", id), ("writes", &response.next_page_token)]));
    Ok(ui::section(
        "Write revisions",
        html! {
            (ui::table("Write revisions", &["Revision", "Credential", "Writable", "Validation", "Digest"], &rows, html! {}))
            (ui::pager(first.as_deref(), next.as_deref()))
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(provider: pb::binding_spec::Provider) -> pb::Binding {
        pb::Binding {
            stable_id: "storage-1".into(),
            owner_scope_key: "instance".into(),
            spec: Some(pb::BindingSpec {
                name: "default".into(),
                provider: Some(provider),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn only_built_in_storage_named_default_is_protected() {
        use pb::binding_spec::Provider;

        let local = binding(Provider::LocalFilesystem(Default::default()));
        assert!(is_instance_default(&local));
        let bucket = binding(Provider::S3(Default::default()));
        assert!(!is_instance_default(&bucket));
        let owned_elsewhere = pb::Binding {
            owner_scope_key: "org:1".into(),
            ..local
        };
        assert!(!is_instance_default(&owned_elsewhere));
    }

    #[test]
    fn a_private_bucket_without_a_working_credential_says_so() {
        let private = binding(pb::binding_spec::Provider::R2(pb::R2StorageProvider {
            access_mode: "private".into(),
            ..Default::default()
        }));
        assert!(needs_credentials(&private));
        assert!(health(&private).into_string().contains("Needs credentials"));
        assert_eq!(access_summary(&private), "None");
    }
}
