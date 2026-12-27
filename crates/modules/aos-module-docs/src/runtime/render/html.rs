//! Static HTML rendering for native declarations and execution paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use aos_module_format::graph::Handler;

use super::super::{DefinitionSource, ModuleReference, ModuleRequirement, NativeOption, Source};
use super::{phase_label, plain, type_label};

fn escape(value: &str) -> String {
    aos_core::text::escape_html(value)
}

fn scoped_anchor(namespace: &str, kind: &str, key: &str) -> String {
    format!("{namespace}-{}", crate::documentation_anchor(kind, key))
}

fn operation_anchor(namespace: &str, ability: &str, operation: &str) -> String {
    // Length framing keeps dotted ability/operation names distinct.
    scoped_anchor(
        namespace,
        "runtime-operation",
        &format!("{}:{ability}{operation}", ability.len()),
    )
}

fn owner_links(namespace: &str, definitions: &[DefinitionSource]) -> String {
    definitions
        .iter()
        .map(|definition| definition.owner.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|owner| {
            format!(
                "<a href=\"#{}\">{}</a>",
                scoped_anchor(namespace, "runtime-owner", owner),
                escape(owner)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Derives the inverse links once, avoiding a scan of every operation per owner.
fn owner_relations(reference: &ModuleReference) -> BTreeMap<&str, BTreeSet<(&str, &str, &str)>> {
    let mut owners = BTreeMap::<&str, BTreeSet<(&str, &str, &str)>>::new();
    for package in &reference.packages {
        owners.entry(&package.name).or_default();
    }
    for option in reference
        .options
        .iter()
        .filter(|option| option.visibility != crate::Visibility::Hidden)
    {
        owners.entry(&option.owner).or_default();
    }
    for requirement in &reference.os_requirements {
        owners.entry(&requirement.owner).or_default();
    }
    for requirement in &reference.module_requirements {
        owners.entry(&requirement.owner).or_default();
        owners.entry(&requirement.package).or_default();
    }
    for (ability, operations) in &reference.abilities {
        for (name, operation) in operations {
            for (role, definitions) in [
                ("Exposes input", &operation.sources.input),
                ("Exposes result", &operation.sources.result),
                ("Handles", &operation.sources.handler),
                ("Consumes", &operation.sources.effects),
            ] {
                for definition in definitions {
                    owners
                        .entry(&definition.owner)
                        .or_default()
                        .insert((role, ability, name));
                }
            }
        }
    }
    owners
}

/// Frames identities so references embedded together retain distinct fragments.
fn document_namespace(source: &Source) -> String {
    let (scope, system) = match source {
        Source::ModuleReference(reference) => (&reference.scope, &reference.system),
        Source::Transaction { scope, system, .. } => (scope, system),
    };
    let mut identity = format!("scope:{}:", scope.len());
    for segment in scope {
        let _ = write!(identity, "{}:{segment}", segment.len());
    }
    let _ = write!(identity, "system:{}:{system}", system.len());
    match source {
        Source::ModuleReference(reference) => {
            let _ = write!(identity, "packages:{}:", reference.packages.len());
            for package in &reference.packages {
                let _ = write!(
                    identity,
                    "{}:{}{}:{}",
                    package.name.len(),
                    package.name,
                    package.version.len(),
                    package.version
                );
            }
        }
        Source::Transaction { graph, retire, .. } => {
            let _ = write!(identity, "effects:{}:", graph.graph().order.len());
            for id in &graph.graph().order {
                let revision = &graph.graph().nodes[id].revision;
                let _ = write!(identity, "{}:{id}{revision}", id.len());
            }
            let _ = write!(identity, "retire:{}:", retire.len());
            for id in retire {
                let _ = write!(identity, "{}:{id}", id.len());
            }
        }
    }
    crate::documentation_anchor("runtime-document", &identity)
}

fn option_key(path: &[String]) -> String {
    let mut key = String::new();
    for segment in path {
        let _ = write!(key, "{}:{segment}", segment.len());
    }
    key
}

pub(in super::super) fn html(source: &Source) -> String {
    let namespace = document_namespace(source);
    let namespace = namespace.as_str();
    let mut html = String::from(
        "<section class=\"runtime-documentation\"><h2>Runtime abilities</h2><p>Imported configuration document; not live runtime state.</p>",
    );
    let (scope, system) = match source {
        Source::ModuleReference(reference) => (&reference.scope, &reference.system),
        Source::Transaction { scope, system, .. } => (scope, system),
    };
    let _ = write!(
        html,
        "<p>Scope: <strong>{}</strong>. Target: <code>{}</code>.</p>",
        escape(&scope.join(" / ")),
        escape(system)
    );

    match source {
        Source::ModuleReference(reference) => {
            html_module_reference(&mut html, namespace, reference);
        }
        Source::Transaction { graph, retire, .. } => {
            html_transaction(&mut html, namespace, graph, retire);
        }
    }
    let _ = write!(
        html,
        "<details><summary>Full text reference</summary><pre>{}</pre></details></section>",
        escape(&plain(source))
    );
    html
}

/// Maximum configured effect instance names listed inline per operation row.
const MAX_SUMMARY_INSTANCES: usize = 8;

/// Maximum input or result field names listed inline per operation row.
const MAX_SUMMARY_FIELDS: usize = 6;

/// Renders a compact, scannable HTML summary of only the ability operations
/// declared, handled, or consumed in a module reference.
///
/// Omits `@base` owner prose, full option tables, JSON contract `<pre>` dumps,
/// and the embedded plain-text reference so multi-package release pages stay
/// small and readable. Transaction documents return an empty string because
/// they describe execution paths rather than static declarations.
pub(in super::super) fn abilities_summary_html(source: &Source) -> String {
    let Source::ModuleReference(reference) = source else {
        return String::new();
    };

    let has_operations = reference
        .abilities
        .values()
        .any(|operations| !operations.is_empty());
    if !has_operations {
        return String::from("<p class=\"dim\">No ability operations declared.</p>");
    }

    let mut html = String::from(
        "<div class=\"table-scroll\" role=\"region\" aria-label=\"Ability operations\" tabindex=\"0\">\
         <table class=\"ability-summary\"><thead><tr>\
         <th scope=\"col\">Operation</th>\
         <th scope=\"col\">Declared by</th>\
         <th scope=\"col\">Handled by</th>\
         <th scope=\"col\">Consumed by</th>\
         <th scope=\"col\">Configured instances</th>\
         <th scope=\"col\">Fields</th>\
         </tr></thead><tbody>",
    );

    for (ability, operations) in &reference.abilities {
        for (name, operation) in operations {
            let declared_by = unique_owners(
                operation
                    .sources
                    .input
                    .iter()
                    .chain(&operation.sources.result),
            );
            let handled_by =
                format_handler_summary(&operation.sources.handler, operation.handler_available);
            let consumed_by = unique_owners(operation.sources.effects.iter());
            let instances = format_bounded_list(
                operation.configured_effects.iter().map(String::as_str),
                MAX_SUMMARY_INSTANCES,
            );
            let fields = format_operation_fields(operation);

            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&format!("{ability}.{name}")),
                escape(&declared_by),
                escape(&handled_by),
                escape(&consumed_by),
                escape(&instances),
                escape(&fields),
            );
        }
    }

    html.push_str("</tbody></table></div>");
    html
}

fn unique_owners<'a>(definitions: impl Iterator<Item = &'a DefinitionSource>) -> String {
    let owners: BTreeSet<&str> = definitions
        .map(|definition| definition.owner.as_str())
        .collect();
    if owners.is_empty() {
        return String::from("—");
    }
    owners.into_iter().collect::<Vec<_>>().join(", ")
}

fn format_handler_summary(definitions: &[DefinitionSource], handler_available: bool) -> String {
    let owners: BTreeSet<&str> = definitions
        .iter()
        .map(|definition| definition.owner.as_str())
        .collect();
    if owners.is_empty() {
        if handler_available {
            return String::from("available");
        }
        return String::from("—");
    }
    let joined = owners.into_iter().collect::<Vec<_>>().join(", ");
    if handler_available {
        joined
    } else {
        format!("{joined} (unselected)")
    }
}

fn format_bounded_list<'a>(items: impl Iterator<Item = &'a str>, limit: usize) -> String {
    let mut shown = Vec::with_capacity(limit);
    let mut extra = 0usize;
    for item in items {
        if shown.len() < limit {
            shown.push(item);
        } else {
            extra += 1;
        }
    }
    if shown.is_empty() {
        return String::from("—");
    }
    if extra > 0 {
        format!("{} (+{extra} more)", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

fn format_operation_fields(operation: &super::super::OperationReference) -> String {
    let mut parts = Vec::new();
    if !operation.input.is_empty() {
        let inputs = format_bounded_list(
            operation.input.keys().map(String::as_str),
            MAX_SUMMARY_FIELDS,
        );
        parts.push(format!("in: {inputs}"));
    }
    if !operation.result.is_empty() {
        let results = format_bounded_list(
            operation.result.keys().map(String::as_str),
            MAX_SUMMARY_FIELDS,
        );
        parts.push(format!("out: {results}"));
    }
    if parts.is_empty() {
        String::from("—")
    } else {
        parts.join("; ")
    }
}

fn html_module_reference(html: &mut String, namespace: &str, reference: &ModuleReference) {
    html_owner_details(html, namespace, reference);
    if let Some(release) = &reference.os_release {
        let _ = write!(
            html,
            "<p>OS release: {} <code>{}</code></p>",
            escape(&release.name),
            escape(&release.version)
        );
    }
    html_requirements(html, namespace, reference);
    html_abilities(html, namespace, reference);
    html_options_table(html, namespace, reference);
}

fn html_owner_details(html: &mut String, namespace: &str, reference: &ModuleReference) {
    let versions: BTreeMap<_, _> = reference
        .packages
        .iter()
        .map(|package| (package.name.as_str(), package))
        .collect();
    let mut options_by_owner = BTreeMap::<&str, Vec<&NativeOption>>::new();
    for option in reference
        .options
        .iter()
        .filter(|option| option.visibility != crate::Visibility::Hidden)
    {
        options_by_owner
            .entry(&option.owner)
            .or_default()
            .push(option);
    }
    let mut requirements_by_owner = BTreeMap::<&str, Vec<&ModuleRequirement>>::new();
    let mut requesters_by_package = BTreeMap::<&str, Vec<&ModuleRequirement>>::new();
    for requirement in &reference.module_requirements {
        requirements_by_owner
            .entry(&requirement.owner)
            .or_default()
            .push(requirement);
        requesters_by_package
            .entry(&requirement.package)
            .or_default()
            .push(requirement);
    }

    html.push_str("<h3>Packages and environment</h3><p>Exposed contracts come from input/result declarations; consumed operations come from configured effects. Handler definitions link implementation ownership; Handler selected records availability in this fixed point. Configured instances may be disabled; only a checked transaction identifies the selected execution path. Handler execution phases may depend on invocation inputs; checked transactions show the selected phase.</p>");
    for (owner, relations) in owner_relations(reference) {
        let _ = write!(
            html,
            "<details id=\"{}\"><summary>{}</summary><ul>",
            scoped_anchor(namespace, "runtime-owner", owner),
            escape(owner)
        );
        for (role, ability, operation) in relations {
            let _ = write!(
                html,
                "<li>{role} <a href=\"#{}\">{}</a></li>",
                operation_anchor(namespace, ability, operation),
                escape(&format!("{ability}.{operation}"))
            );
        }
        for option in options_by_owner.get(owner).into_iter().flatten() {
            let _ = write!(
                html,
                "<li>Option <a href=\"#{}\">{}</a></li>",
                scoped_anchor(namespace, "runtime-option", &option_key(&option.path)),
                escape(&option.path.join("."))
            );
        }
        for requirement in requirements_by_owner.get(owner).into_iter().flatten() {
            let _ = write!(
                html,
                "<li>Requires module <a href=\"#{}\">{}</a></li>",
                scoped_anchor(namespace, "runtime-owner", &requirement.package),
                escape(&requirement.package)
            );
        }
        for requirement in requesters_by_package.get(owner).into_iter().flatten() {
            let _ = write!(
                html,
                "<li>Required by <a href=\"#{}\">{}</a></li>",
                scoped_anchor(namespace, "runtime-owner", &requirement.owner),
                escape(&requirement.owner)
            );
        }
        html.push_str("</ul>");
        if owner == "@base" {
            html.push_str("<p>Base module declarations.</p>");
        } else if owner.starts_with('@') {
            html.push_str("<p>Environment module declarations.</p>");
        }
        if let Some(package) = versions.get(owner) {
            let _ = write!(html, "<p>Package version: {}</p>", escape(&package.version));
            if let Some(requirement) = &package.version_requirement {
                let _ = write!(
                    html,
                    "<p>Compatibility requirement: <code>{}</code></p>",
                    escape(requirement)
                );
            }
        }
        html.push_str("</details>");
    }
}

fn html_requirements(html: &mut String, namespace: &str, reference: &ModuleReference) {
    if !reference.module_requirements.is_empty() {
        html.push_str("<h3>Module requirements</h3><p>Declared constraints; not a dependency resolution result.</p><table><thead><tr><th>Requester</th><th>Dependency package</th><th>Required package version</th></tr></thead><tbody>");
        for requirement in &reference.module_requirements {
            let _ = write!(
                html,
                "<tr><td><a href=\"#{}\">{}</a></td><td><a href=\"#{}\">{}</a></td><td><code>{}</code></td></tr>",
                scoped_anchor(namespace, "runtime-owner", &requirement.owner),
                escape(&requirement.owner),
                scoped_anchor(namespace, "runtime-owner", &requirement.package),
                escape(&requirement.package),
                escape(&requirement.package_version)
            );
        }
        html.push_str("</tbody></table>");
    }
    if !reference.os_requirements.is_empty() {
        html.push_str("<h3>OS requirements</h3><p>Base-provided interfaces use the OS release version.</p><table><thead><tr><th>Requester</th><th>Required OS version</th></tr></thead><tbody>");
        for requirement in &reference.os_requirements {
            let _ = write!(
                html,
                "<tr><td><a href=\"#{}\">{}</a></td><td><code>{}</code></td></tr>",
                scoped_anchor(namespace, "runtime-owner", &requirement.owner),
                escape(&requirement.owner),
                escape(&requirement.os_version)
            );
        }
        html.push_str("</tbody></table>");
    }
}

fn html_abilities(html: &mut String, namespace: &str, reference: &ModuleReference) {
    for ability in reference.abilities.keys() {
        let _ = write!(
            html,
            "<section id=\"{}\"><h3>Ability {}</h3>",
            scoped_anchor(namespace, "runtime-ability", ability),
            escape(ability)
        );
        for (name, operation) in reference.abilities.get(ability).into_iter().flatten() {
            let anchor = operation_anchor(namespace, ability, name);
            let name = format!("{ability}.{name}");
            let _ = write!(
                html,
                "<article id=\"{}\"><h3>{}</h3><dl><dt>Input declared by</dt><dd>{}</dd><dt>Result declared by</dt><dd>{}</dd><dt>Handled by</dt><dd>{}</dd><dt>Effects configured by</dt><dd>{}</dd><dt>Handler selected</dt><dd>{}</dd></dl>",
                anchor,
                escape(&name),
                owner_links(namespace, &operation.sources.input),
                owner_links(namespace, &operation.sources.result),
                owner_links(namespace, &operation.sources.handler),
                owner_links(namespace, &operation.sources.effects),
                operation.handler_available
            );
            let _ = write!(
                html,
                "<p>Configured instances: {}</p>",
                escape(&operation.configured_effects.join(", "))
            );
            for (label, contract) in [
                ("Complete input contract", &operation.input_type),
                ("Complete result contract", &operation.result_type),
            ] {
                let _ = write!(
                    html,
                    "<details><summary>{label}</summary><pre>{}</pre></details>",
                    escape(
                        &serde_json::to_string_pretty(contract)
                            .unwrap_or_else(|_| type_label(contract))
                    )
                );
            }
            for (label, fields) in [("Inputs", &operation.input), ("Results", &operation.result)] {
                let _ = write!(
                    html,
                    "<h4>{label}</h4><table><thead><tr><th>Option</th><th>Type</th><th>Description</th></tr></thead><tbody>"
                );
                for (name, field) in fields {
                    let _ = write!(
                        html,
                        "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                        escape(name),
                        escape(&type_label(&field.option_type)),
                        escape(&field.description)
                    );
                }
                html.push_str("</tbody></table>");
            }
            html.push_str("</article>");
        }
        html.push_str("</section>");
    }
}

fn html_options_table(html: &mut String, namespace: &str, reference: &ModuleReference) {
    html.push_str("<h3>Generated options</h3><table><thead><tr><th>Option</th><th>Owner</th><th>Type</th><th>Read-only</th><th>Extensible</th><th>Description</th></tr></thead><tbody>");
    for option in reference
        .options
        .iter()
        .filter(|option| option.visibility != crate::Visibility::Hidden)
    {
        let _ = write!(
            html,
            "<tr id=\"{}\"><td>{}<br><small>Segments: <code>{}</code></small></td><td><a href=\"#{}\">{}</a></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            scoped_anchor(namespace, "runtime-option", &option_key(&option.path)),
            escape(&option.path.join(".")),
            escape(
                &serde_json::to_string(&option.path)
                    .unwrap_or_else(|_| format!("{:?}", option.path))
            ),
            scoped_anchor(namespace, "runtime-owner", &option.owner),
            escape(&option.owner),
            escape(&type_label(&option.option_type)),
            option.read_only,
            option.extensible,
            escape(&option.description)
        );
    }
    html.push_str("</tbody></table>");
}

fn html_transaction(
    html: &mut String,
    namespace: &str,
    graph: &aos_module_format::graph::CheckedModuleGraph,
    retire: &BTreeSet<String>,
) {
    html.push_str("<h3>Explicit retirement decisions</h3><p>Desired intent; no live-state verification.</p><ul>");
    for identity in retire {
        let _ = write!(html, "<li><code>{}</code></li>", escape(identity));
    }
    html.push_str("</ul>");
    html.push_str("<h3>Execution path</h3><ol>");
    for id in &graph.graph().order {
        let effect = &graph.graph().nodes[id];
        let _ = write!(
            html,
            "<li id=\"{}\"><strong>{}</strong><p>Owner: {}. Execution phase: {}. Lifetime: {:?}.</p>",
            scoped_anchor(namespace, "runtime-effect", id),
            escape(&effect.identity.join(" / ")),
            escape(&effect.owner),
            phase_label(effect.phase),
            effect.lifetime
        );
        let _ = write!(
            html,
            "<p>Logical ID: <code>{}</code>. Desired revision: <code>{}</code>. Attempt timeout: {} ms.</p><details><summary>Selected input</summary><pre>{}</pre></details><details><summary>Complete input contract</summary><pre>{}</pre></details>",
            escape(id),
            escape(&effect.revision),
            effect.timeout_ms,
            escape(
                &serde_json::to_string_pretty(&effect.input)
                    .unwrap_or_else(|_| effect.input.to_string())
            ),
            escape(
                &serde_json::to_string_pretty(&effect.input_type)
                    .unwrap_or_else(|_| type_label(&effect.input_type))
            )
        );
        let _ = write!(
            html,
            "<details><summary>Declared result contract</summary><pre>{}</pre></details>",
            escape(
                &serde_json::to_string_pretty(&effect.results)
                    .unwrap_or_else(|_| format!("{:?}", effect.results))
            )
        );
        match &effect.handler {
            Handler::Process { executable, .. } => {
                let _ = write!(html, "<p>Program: <code>{}</code></p>", escape(executable));
            }
            Handler::Composition { children, exports } => {
                html.push_str("<p>Composes: ");
                for child in children {
                    let _ = write!(
                        html,
                        "<a href=\"#{}\">{}</a> ",
                        scoped_anchor(namespace, "runtime-effect", child),
                        escape(&graph.graph().nodes[child].identity.join(" / "))
                    );
                }
                html.push_str("</p><ul>");
                for (name, reference) in exports {
                    if let Ok(child) = aos_module_format::graph::identity_key(&reference.identity) {
                        let _ = write!(
                            html,
                            "<li>Result {} from <a href=\"#{}\">{} / {}</a></li>",
                            escape(name),
                            scoped_anchor(namespace, "runtime-effect", &child),
                            escape(&reference.identity.join(" / ")),
                            escape(&reference.output)
                        );
                    }
                }
                html.push_str("</ul>");
            }
        }
        if !effect.dependencies.is_empty() {
            html.push_str("<p>After: ");
            for dependency in &effect.dependencies {
                let _ = write!(
                    html,
                    "<a href=\"#{}\">{}</a> ",
                    scoped_anchor(namespace, "runtime-effect", dependency),
                    escape(&graph.graph().nodes[dependency].identity.join(" / "))
                );
            }
            html.push_str("</p>");
        }
        html.push_str("</li>");
    }
    html.push_str("</ol>");
}
