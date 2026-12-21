//! Storage bindings: where registries and caches keep their files.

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

/// Lists storage, or shows one binding when the query names it.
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
        &["Name", "Kept in", "Status", "The Hub can", "Used by"],
        &rows,
        ui::empty(
            "No storage yet",
            "Registries and caches need somewhere to keep their files. Connect a bucket you already have at Amazon S3, Cloudflare R2, or another S3-compatible service.",
            add.clone(),
        ),
    );
    Ok(Page::new(
        "Storage",
        html! {
            (ui::filterable("storage bindings", rows.len(), table))
            (pager)
            @if complete {
                p.dim { "The Hub has one storage of its own, which was set up when it was deployed. Share it with organizations that should use it. To use other buckets, add them from an organization's storage page." }
            }
        },
    )
    .lead("Buckets and folders that registries and caches keep their files in. The Hub calls each one a storage binding.")
    .action_if(!rows.is_empty(), html! { @if let Some(add) = add { (add) } }))
}

/// Says where files physically go.
/// Returns whether the Hub's operators already have the one binding that the
/// service allows them. Organizations can always add more.
fn is_complete(estate: &Estate) -> bool {
    estate.scope == "instance" && !estate.bindings.is_empty()
}

/// Says where a binding's files are, in one line.
///
/// A shared server folder stays unnamed: how the operator's disks are laid out
/// is of no use to an organization and may be sensitive.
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
        Some(Provider::DeploymentR2(_)) => "Set up with the Hub".to_string(),
        None => String::new(),
    }
}

/// Returns whether the Hub needs credentials to use this binding.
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
        _ if readable => ui::badge(Tone::Good, "Readable"),
        _ => ui::badge(Tone::Quiet, "Not checked yet"),
    }
}

/// Lists what the Hub can do, in the words of the credential form.
fn abilities(binding: &pb::Binding) -> Vec<(&'static str, &'static str, bool)> {
    let capabilities = binding.capabilities.unwrap_or_default();
    vec![
        (
            "Read files",
            "Serve downloads.",
            capabilities.reads_supported,
        ),
        (
            "Write files",
            "Accept uploads and publishes.",
            capabilities.writes_supported,
        ),
        (
            "Prevent conflicting writes",
            "Reject a write when someone else changed the file first.",
            capabilities.conditional_writes_supported,
        ),
        (
            "Delete files",
            "Free space during cleanup.",
            capabilities.deletes_supported,
        ),
        (
            "List files",
            "Find what is stored, for cleanup and repair.",
            capabilities.lists_supported,
        ),
        (
            "Sign download links",
            "Let clients download straight from the bucket.",
            capabilities.presigns_supported,
        ),
    ]
}

fn access_summary(binding: &pb::Binding) -> &'static str {
    let capabilities = binding.capabilities.unwrap_or_default();
    match (capabilities.reads_supported, capabilities.writes_supported) {
        (true, true) => "Read and write",
        (true, false) => "Read only",
        (false, true) => "Write only",
        (false, false) => "Nothing yet",
    }
}

async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let estate = Estate::load(cx, Kind::ALL).await?;
    let binding = estate.binding(id).ok_or(PageError::NotFound)?;
    let owned = estate.owns(&binding.owner_scope_key);
    let manageable = owned && cx.allows("binding.manage");
    let name = binding_name(binding);
    let private = needs_credentials(binding);

    let ability_rows: Vec<Vec<Html>> = abilities(binding)
        .into_iter()
        .map(|(label, about, able)| {
            vec![
                html! { (label) small { (about) } },
                if able {
                    ui::badge(Tone::Good, "Yes")
                } else {
                    ui::badge(Tone::Quiet, "No")
                },
            ]
        })
        .collect();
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
        (ui::section("Location", "Where the files are. To use a different place, add it as new storage and move your registries and caches there.", facts(&estate, binding)))
        (ui::section("What the Hub can do here", "Each ability comes from a credential that has been checked.", ui::table("Abilities", &["Ability", "Available"], &ability_rows, html! {})))
        (credentials)
        (gateways(cx, &estate, binding))
        (grants)
        (writes)
        (technical)
    };
    let page = Page::new(name, body).lead(format!(
        "{}. Used by: {}.",
        provider_label(binding),
        super::pins::summary(&super::pins::live(&binding.grants))
    ));
    // The service never deletes the storage a deployment starts with.
    Ok(page.action_if(
        manageable && !is_instance_default(binding),
        ui::button_danger(
            "Delete",
            &cx.action_href_with(Delete::key(Kind::Storage), &[("id", id)]),
        ),
    ))
}

/// Returns whether this is the storage the Hub was deployed with.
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
        "Finish setting up",
        "The Hub knows where the bucket is but can't open it yet.",
        viz::checklist(&[
            Task {
                title: "Add the storage".to_string(),
                about: "The Hub knows where to look.".to_string(),
                done: true,
                action: None,
            },
            Task {
                title: "Connect credentials".to_string(),
                about:
                    "Give the Hub a key for reading, and one for writing if you'll publish here."
                        .to_string(),
                done: connected,
                action: Some((
                    "Connect".to_string(),
                    cx.action_href_with("binding-credential", &[("id", id), ("purpose", "read")]),
                )),
            },
            Task {
                title: "Check that they work".to_string(),
                about: "The Hub tries each key against the bucket before relying on it."
                    .to_string(),
                done: false,
                action: connected.then(|| {
                    (
                        "Check now".to_string(),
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
                "Folder",
                html! { @if prefix.is_empty() { "The whole bucket" } @else { code { (prefix) } } },
            ),
            ("Service address", html! { code { (address) } }),
            ("Region", html! { code { (region) } }),
            (
                "Who can read the bucket",
                html! {
                    @if access == "public" { "Anyone. The Hub reads it without credentials" } @else { "Only holders of a credential" }
                },
            ),
        ])
    };
    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(provider)) if estate.owns(&binding.owner_scope_key) => {
            ui::facts(&[(
                "Folder on the server",
                html! { code { (provider.root_path) } },
            )])
        }
        Some(Provider::LocalFilesystem(_)) => html! {
            p { "In a folder on the Hub's server, looked after by the people who run the Hub." }
        },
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
        Some(Provider::DeploymentR2(provider)) => ui::facts(&[(
            "Bucket",
            html! { "Attached to the Hub's deployment as " code { (provider.bucket_binding) } },
        )]),
        None => html! { p.dim { "The location isn't available." } },
    }
}

/// Shows the public paths that lead straight to this storage.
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
        "Direct downloads",
        "A gateway lets clients download from this storage without going through the Hub. It's optional: the Hub serves downloads itself otherwise.",
        html! { @if let Some(add) = add { (add) } },
        html! {
            @if using.is_empty() {
                p.dim { "No gateway leads here. Downloads go through the Hub." }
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

/// Lists which credential writes used over time.
///
/// Moves between credentials are gradual, so the history explains why an
/// older one may still be needed.
async fn write_history(cx: &Cx, binding: &pb::Binding, owned: bool) -> Result<Html, PageError> {
    use pb::binding_ref::Target;

    // The service addresses a binding here by its owner and name, which only
    // covers the Hub's default and an organization's own storage.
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
                html! { "Setup " (revision.revision) small { (ui::time(revision.created_at)) } },
                html! {
                    @if revision.write_credential_generation > 0 {
                        "Credential version " (revision.write_credential_generation)
                        small { code { (revision.write_credential_version_ref) } }
                    } @else { "None needed" }
                },
                html! {
                    (if revision.writes_supported { "Yes" } else { "No" })
                    @if revision.conditional_writes_supported { small { "Prevents conflicting writes" } }
                },
                html! {
                    (ui::status(&revision.validation_state))
                    small { @if revision.validation_error.is_empty() { "Checked " (ui::time(revision.validated_at)) } @else { (revision.validation_error) } }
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
        "Write history",
        "Each time writing is set up differently, the Hub keeps the earlier setup until every registry and cache has moved to the new one.",
        html! {
            (ui::table("Write history", &["Setup", "Writes with", "Can write", "Check", "Fingerprint"], &rows, html! {}))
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
        assert_eq!(access_summary(&private), "Nothing yet");
    }
}
