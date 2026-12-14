//! Plain-text terminal rendering for native declarations and execution paths.

use std::fmt::Write as _;

use aos_module_format::graph::Handler;

use super::super::Source;
use super::{owners, phase_label, type_label};

pub(in super::super) fn plain(source: &Source) -> String {
    let mut output = String::new();
    match source {
        Source::ModuleReference(reference) => {
            let _ = writeln!(
                output,
                "Module documentation: {} ({})",
                reference.scope.join(" / "),
                reference.system
            );
            output
                .push_str("Declarations and configured uses; no live runtime state.\nHandler execution phases may depend on invocation inputs; checked transactions show the selected phase.\n\nPackages\n");
            for package in &reference.packages {
                let _ = writeln!(output, "  {} {}", package.name, package.version);
                if let Some(requirement) = &package.version_requirement {
                    let _ = writeln!(output, "    Compatibility requirement: {requirement}");
                }
            }
            if let Some(release) = &reference.os_release {
                let _ = writeln!(output, "\nOS release: {} {}", release.name, release.version);
            }
            if !reference.module_requirements.is_empty() {
                output.push_str(
                    "\nModule requirements (declared constraints; not a resolution result)\n",
                );
                for requirement in &reference.module_requirements {
                    let _ = writeln!(
                        output,
                        "  {} requires {}\n    Package version requirement: {}",
                        requirement.owner, requirement.package, requirement.package_version
                    );
                }
            }
            if !reference.os_requirements.is_empty() {
                output.push_str("\nOS requirements (base-provided interfaces)\n");
                for requirement in &reference.os_requirements {
                    let _ = writeln!(
                        output,
                        "  {} requires OS version: {}",
                        requirement.owner, requirement.os_version
                    );
                }
            }
            for (ability, operations) in &reference.abilities {
                for (operation, contract) in operations {
                    let _ = writeln!(
                        output,
                        "\n{ability}.{operation}\n  Exposes input: {}\n  Exposes result: {}\n  Handles: {}\n  Consumes (configured effects): {}\n  Handler selected: {}\n  Configured instances: {}\n  Complete input contract: {}\n  Complete result contract: {}",
                        owners(&contract.sources.input),
                        owners(&contract.sources.result),
                        owners(&contract.sources.handler),
                        owners(&contract.sources.effects),
                        contract.handler_available,
                        contract.configured_effects.join(", "),
                        type_label(&contract.input_type),
                        type_label(&contract.result_type)
                    );
                    for (label, fields) in
                        [("Input", &contract.input), ("Result", &contract.result)]
                    {
                        for (name, field) in fields {
                            let _ = writeln!(
                                output,
                                "  {label} {name}: {}\n    {}",
                                type_label(&field.option_type),
                                field.description
                            );
                        }
                    }
                }
            }
            output.push_str("\nOptions\n");
            for option in reference
                .options
                .iter()
                .filter(|option| option.visibility != crate::Visibility::Hidden)
            {
                let _ = writeln!(
                    output,
                    "  {} [{}]: {} (read-only: {}, extensible: {})\n    {}",
                    option.path.join("."),
                    option.owner,
                    type_label(&option.option_type),
                    option.read_only,
                    option.extensible,
                    option.description
                );
            }
        }
        Source::Transaction {
            scope,
            system,
            graph,
            retire,
        } => {
            let _ = writeln!(
                output,
                "Deferred transaction: {} ({system})",
                scope.join(" / ")
            );
            output.push_str("Selected execution path; not an observation or activation receipt.\n");
            output.push_str("Explicit retirement decisions (desired intent):\n");
            for identity in retire {
                let _ = writeln!(output, "  {identity}");
            }

            for (position, id) in graph.graph().order.iter().enumerate() {
                let effect = &graph.graph().nodes[id];
                let _ = writeln!(
                    output,
                    "\n{}. {}\n   Owner: {}\n   Execution phase: {}\n   Lifetime: {:?}\n   Depends on: {}",
                    position + 1,
                    effect.identity.join(" / "),
                    effect.owner,
                    phase_label(effect.phase),
                    effect.lifetime,
                    effect.dependencies.join(", ")
                );
                match &effect.handler {
                    Handler::Process { executable, .. } => {
                        let _ = writeln!(output, "   Program: {executable}");
                    }
                    Handler::Composition { children, .. } => {
                        let _ = writeln!(output, "   Composes: {}", children.join(", "));
                    }
                }
                for (name, contract) in &effect.results {
                    let _ = writeln!(output, "   Result {name}: {}", type_label(contract));
                }
                let _ = writeln!(
                    output,
                    "   Logical ID: {id}\n   Revision: {}\n   Input: {}\n   Complete input contract: {}",
                    effect.revision,
                    effect.input,
                    type_label(&effect.input_type)
                );
            }
        }
    }
    output
}
