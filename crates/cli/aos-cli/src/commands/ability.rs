//! Native declaration, desired effect, and committed-output inspection.
//!
//! Imported documents supply desired declarations. Retained generation results
//! come from checked native journals and are shown separately from desired inputs.

use crate::cli::*;
use crate::commands::input::read_bounded_file;
use crate::error::CliError;
use anyhow::{Context as _, Result, ensure};
use aos_artifact_evidence::consumption::{
    ARTIFACT_CONSUMPTION_EVIDENCE_MAX_BYTES, ArtifactConsumptionExplanation,
    ArtifactConsumptionQuery, CheckedArtifactConsumptionEvidence,
};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_core::Sha256Digest;
use aos_module_docs::runtime::{NativeComparison, ReferenceChanges, RuntimeDocument};
use std::collections::BTreeSet;
use std::fmt::Write as _;
mod browser;
mod check_compat;
mod evaluate;

pub(crate) use check_compat::CompatibilityFailure;

/// Runs native inspection or pure source replay without invoking handlers.
///
/// # Errors
/// Returns an error for invalid or oversized native documents, unavailable
/// committed generations, ambiguous graph identities, failed or cancelled source
/// replay, or output failures.
pub async fn run(command: &AbilityCommand, printer: &Printer) -> Result<()> {
    match command {
        AbilityCommand::Evaluate(args) => evaluate::run(args),
        AbilityCommand::CheckCompat(args) => check_compat::run(args, printer),
        AbilityCommand::Journal(args) => {
            // An unlocked prefix read: it works while the controller runs and
            // reports only what the journal records, never live resource state.
            let inspection = aos_activation::activation::observe(
                &args.journal,
                aos_deployment::transaction::journal_limits(),
            )?;
            let value = serde_json::to_value(&inspection)?;
            let format = args
                .format
                .unwrap_or(if printer.mode() == OutputMode::Json {
                    JournalRenderFormat::Json
                } else {
                    JournalRenderFormat::Text
                });
            match format {
                JournalRenderFormat::Json => printer.json(&value),
                JournalRenderFormat::Text => printer.raw(&render_journal_text(&value)),
            }
            Ok(())
        }
        AbilityCommand::Inspect(args) => {
            let document = read_document(&args.document, args.expected_digest.as_deref())?;
            crate::commands::runtime_docs::emit_document(&document, args.format, None, printer)
        }
        AbilityCommand::Operator(args) => {
            let document = read_document(&args.document, args.expected_digest.as_deref())?;
            if args.serve {
                browser::serve(
                    document,
                    args.listen.unwrap_or_else(|| ([127, 0, 0, 1], 0).into()),
                    printer,
                )
                .await
            } else {
                crate::commands::runtime_docs::emit_document(&document, None, None, printer)
            }
        }
        AbilityCommand::Compare(args) => {
            let before = read_document(&args.before, args.before_digest.as_deref())?;
            let after = read_document(&args.after, args.after_digest.as_deref())?;
            if let (Some(before_graph), Some(after_graph)) =
                (before.transaction_graph(), after.transaction_graph())
            {
                ensure!(
                    before.value()["scope"] == after.value()["scope"]
                        && before.value()["system"] == after.value()["system"],
                    "transaction comparison requires the same scope and platform"
                );
                let earlier = &before_graph.graph().nodes;
                let later = &after_graph.graph().nodes;
                let added = later
                    .keys()
                    .filter(|id| !earlier.contains_key(*id))
                    .cloned()
                    .collect::<Vec<_>>();
                let removed = earlier
                    .keys()
                    .filter(|id| !later.contains_key(*id))
                    .cloned()
                    .collect::<Vec<_>>();
                let mut changed = Vec::new();
                for (id, effect) in later {
                    if let Some(previous) = earlier.get(id)
                        && previous.revision != effect.revision
                    {
                        changed.push(id.clone());
                    }
                }
                let order_changed = before_graph.graph().order != after_graph.graph().order;
                let retirement_before = before.transaction_retirement();
                let retirement_after = after.transaction_retirement();
                let report = serde_json::json!({
                    "schema": "aos.package.transaction.comparison",
                    "added": added,
                    "removed": removed,
                    "changed": changed,
                    "desired_only": true,
                    "retirement_before": retirement_before,
                    "retirement_after": retirement_after,
                    "order_changed": order_changed,
                });
                if !printer.json_if_active(&report) {
                    printer.raw(&render_transaction_comparison_text(
                        &added,
                        &removed,
                        &changed,
                        order_changed,
                        retirement_before,
                        retirement_after,
                    ));
                }
            } else {
                let comparison = before.compare(&after)?;
                if printer.mode() == OutputMode::Json {
                    printer.json(&serde_json::to_value(&comparison)?);
                } else {
                    printer.raw(&render_reference_comparison_text(&comparison));
                }
            }
            Ok(())
        }
        AbilityCommand::RemovalPreview(args) => {
            if args.effect.trim().is_empty() {
                return Err(CliError::invalid_argument("--effect must not be empty"));
            }
            if args.max_nodes == 0 || args.max_nodes > 10_000 || args.max_depth > 10_000 {
                return Err(CliError::invalid_argument(
                    "invalid removal traversal bounds",
                ));
            }
            let document = read_document(&args.document, args.expected_digest.as_deref())?;
            let graph = document
                .transaction_graph()
                .context("removal preview requires a native desired transaction")?
                .graph();
            if !graph.nodes.contains_key(&args.effect) {
                return Err(CliError::invalid_argument(
                    "selected effect identity is absent",
                ));
            }
            let mut affected = BTreeSet::from([args.effect.clone()]);
            let mut frontier = affected.clone();
            for _ in 0..args.max_depth {
                let next = graph
                    .nodes
                    .iter()
                    .filter(|(id, effect)| {
                        !affected.contains(*id)
                            && effect
                                .dependencies
                                .iter()
                                .any(|dependency| frontier.contains(dependency))
                    })
                    .map(|(id, _)| id.clone())
                    .collect::<BTreeSet<_>>();
                if next.is_empty() {
                    break;
                }
                ensure!(
                    affected.len() + next.len() <= args.max_nodes,
                    "removal preview exceeds its effect bound"
                );
                affected.extend(next.iter().cloned());
                frontier = next;
            }
            let truncated = graph.nodes.iter().any(|(id, effect)| {
                !affected.contains(id)
                    && effect
                        .dependencies
                        .iter()
                        .any(|dependency| affected.contains(dependency))
            });
            let report = serde_json::json!({
                "schema": "aos.package.transaction.removal-preview",
                "effect": args.effect,
                "affected": affected,
                "truncated": truncated,
                "desired_only": true,
            });
            if !printer.json_if_active(&report) {
                printer.raw(&render_removal_preview_text(
                    &args.effect,
                    &affected,
                    truncated,
                ));
            }
            Ok(())
        }
        AbilityCommand::Diagnostic(args) => {
            let generation = aos_package_manager::profile::deployment::committed_generation(
                &args.profile,
                args.generation,
            )?;
            let desired = RuntimeDocument::from_json(&generation.deployment.canonical_bytes()?)?;
            let desired_effect_count = desired
                .transaction_graph()
                .map(|graph| graph.graph().nodes.len());
            // Retained outputs are the committed generation's recorded handler
            // results, not observations of the live resources they describe.
            let value = match args.audience {
                AbilityDiagnosticAudience::Redacted => {
                    serde_json::json!({
                        "schema": "aos.package.generation.inspection",
                        "generation": args.generation,
                        "sequence": generation.sequence,
                        "content": generation.content,
                        "desired_effect_count": desired_effect_count,
                        "retained_output_count": generation.outputs.len(),
                        "audience": "redacted",
                    })
                }
                AbilityDiagnosticAudience::Deployment => {
                    serde_json::json!({
                        "schema": "aos.package.generation.inspection",
                        "generation": args.generation,
                        "sequence": generation.sequence,
                        "content": generation.content,
                        "desired": desired.value(),
                        "retained_outputs": generation.outputs,
                        "audience": "deployment",
                    })
                }
            };
            // Default to JSON so fleet harnesses consuming `ability diagnostic`
            // without `--json` remain compatible, while `--format text` offers
            // a human-readable summary.
            let format = if printer.mode() == OutputMode::Json {
                DiagnosticRenderFormat::Json
            } else {
                args.format.unwrap_or(DiagnosticRenderFormat::Json)
            };
            match format {
                DiagnosticRenderFormat::Json => printer.json(&value),
                DiagnosticRenderFormat::Text => printer.raw(&render_diagnostic_text(
                    args.generation,
                    generation.sequence,
                    &generation.content,
                    args.audience,
                    desired_effect_count,
                    generation.outputs.len(),
                )),
            }
            Ok(())
        }
        AbilityCommand::ArtifactConsumption(args) => {
            let provider = args
                .provider_content
                .as_deref()
                .map(|raw| {
                    Sha256Digest::parse(raw).map_err(|err| {
                        CliError::invalid_argument(format!(
                            "invalid --provider-content digest '{raw}': {err}"
                        ))
                    })
                })
                .transpose()?;
            let bytes = read_bounded_file(
                &args.evidence,
                ARTIFACT_CONSUMPTION_EVIDENCE_MAX_BYTES,
                "realized artifact evidence",
            )?;
            let evidence = CheckedArtifactConsumptionEvidence::decode(&bytes)?;
            let explanation = evidence.query(&ArtifactConsumptionQuery::new(
                args.consumer.clone(),
                provider,
            ))?;
            if matches!(args.format, Some(ArtifactConsumptionRenderFormat::Json))
                || printer.mode() == OutputMode::Json
            {
                printer.json(&serde_json::to_value(&explanation)?);
            } else {
                printer.raw(&render_artifact_consumption_text(&explanation));
            }
            Ok(())
        }
    }
}

fn read_document(path: &std::path::Path, expected_digest: Option<&str>) -> Result<RuntimeDocument> {
    let expected = expected_digest
        .map(|raw| {
            Sha256Digest::parse(raw).map_err(|err| {
                CliError::invalid_argument(format!("invalid expected digest '{raw}': {err}"))
            })
        })
        .transpose()?;
    let bytes = read_bounded_file(
        path,
        aos_module_docs::runtime::MAX_RUNTIME_DOCUMENT_BYTES as u64,
        "native runtime document",
    )?;
    if let Some(expected) = expected {
        ensure!(
            Sha256Digest::of_bytes(&bytes) == expected,
            "native runtime document differs from its independent digest"
        );
    }
    RuntimeDocument::from_json(&bytes).context("checking native runtime document")
}

fn render_journal_text(value: &serde_json::Value) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Activation journal observation");
    if let Some(transaction) = value.get("transaction").and_then(|v| v.as_str()) {
        let _ = writeln!(out, "  active transaction: {transaction}");
    } else {
        let _ = writeln!(out, "  active transaction: none");
    }
    if let Some(completed) = value.get("completed").and_then(|v| v.as_object()) {
        let tx = completed
            .get("transaction")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let content = completed
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let _ = writeln!(out, "  last completed: {tx} ({content})");
    }
    if let Some(pending) = value.get("pending").and_then(|v| v.as_object()) {
        let effect = pending
            .get("effect")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let action = pending
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let _ = writeln!(out, "  pending dispatch: {action} {effect}");
    }
    if let Some(restoration) = value.get("restoration").and_then(|v| v.as_object()) {
        let effect = restoration
            .get("effect")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let action = restoration
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let _ = writeln!(out, "  active restoration: {action} {effect}");
    }
    let records = value
        .get("records")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);
    let retained_outputs = value
        .get("retainedOutputs")
        .and_then(|v| v.as_object())
        .map_or(0, serde_json::Map::len);
    let retired_effects = value
        .get("retiredEffects")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);
    let incomplete_tail = value
        .get("incompleteTailBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let _ = writeln!(out, "  records: {records}");
    let _ = writeln!(out, "  retained outputs: {retained_outputs}");
    let _ = writeln!(out, "  retired effects: {retired_effects}");
    if incomplete_tail > 0 {
        let _ = writeln!(out, "  incomplete tail bytes: {incomplete_tail}");
    }
    out
}

fn render_transaction_comparison_text(
    added: &[String],
    removed: &[String],
    changed: &[String],
    order_changed: bool,
    retirement_before: Option<&BTreeSet<String>>,
    retirement_after: Option<&BTreeSet<String>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Transaction comparison (desired only)");
    let _ = writeln!(out, "  added: {}", added.len());
    for id in added {
        let _ = writeln!(out, "    + {id}");
    }
    let _ = writeln!(out, "  removed: {}", removed.len());
    for id in removed {
        let _ = writeln!(out, "    - {id}");
    }
    let _ = writeln!(out, "  changed: {}", changed.len());
    for id in changed {
        let _ = writeln!(out, "    ~ {id}");
    }
    let _ = writeln!(
        out,
        "  order changed: {}",
        if order_changed { "yes" } else { "no" }
    );
    if let Some(before) = retirement_before {
        let _ = writeln!(out, "  retirement before: {}", before.len());
        for id in before {
            let _ = writeln!(out, "    - {id}");
        }
    }
    if let Some(after) = retirement_after {
        let _ = writeln!(out, "  retirement after: {}", after.len());
        for id in after {
            let _ = writeln!(out, "    - {id}");
        }
    }
    out
}

fn render_reference_comparison_text(comparison: &NativeComparison) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Reference comparison: {} {} -> {} ({})",
        comparison.package, comparison.from_version, comparison.to_version, comparison.platform
    );
    let _ = writeln!(
        out,
        "  semantic changes: {}",
        if comparison.semantic_changed {
            "yes"
        } else {
            "none"
        }
    );
    render_reference_changes_section(&mut out, "options", &comparison.options);
    render_reference_changes_section(&mut out, "operations", &comparison.operations);
    render_reference_changes_section(&mut out, "os requirements", &comparison.os_requirements);
    render_reference_changes_section(
        &mut out,
        "module requirements",
        &comparison.module_requirements,
    );
    out
}

fn render_reference_changes_section(out: &mut String, label: &str, changes: &ReferenceChanges) {
    if changes.added.is_empty() && changes.removed.is_empty() && changes.changed.is_empty() {
        return;
    }
    let _ = writeln!(out, "  {label}:");
    for path in &changes.added {
        let _ = writeln!(out, "    + {}", format_path_segments(path));
    }
    for path in &changes.removed {
        let _ = writeln!(out, "    - {}", format_path_segments(path));
    }
    for path in &changes.changed {
        let _ = writeln!(out, "    ~ {}", format_path_segments(path));
    }
}

fn format_path_segments(segments: &[String]) -> String {
    segments
        .iter()
        .map(|segment| serde_json::to_string(segment).unwrap_or_else(|_| format!("{segment:?}")))
        .collect::<Vec<_>>()
        .join(".")
}

fn render_removal_preview_text(
    effect: &str,
    affected: &BTreeSet<String>,
    truncated: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Removal preview (desired only)");
    let _ = writeln!(out, "  effect: {effect}");
    let _ = writeln!(out, "  affected: {}", affected.len());
    for id in affected {
        let _ = writeln!(out, "    - {id}");
    }
    let _ = writeln!(out, "  truncated: {}", if truncated { "yes" } else { "no" });
    out
}

fn render_diagnostic_text(
    generation: u32,
    sequence: u64,
    content: &str,
    audience: AbilityDiagnosticAudience,
    desired_effect_count: Option<usize>,
    retained_output_count: usize,
) -> String {
    let audience_label = match audience {
        AbilityDiagnosticAudience::Redacted => "redacted",
        AbilityDiagnosticAudience::Deployment => "deployment",
    };
    let mut out = String::new();
    let _ = writeln!(out, "Generation {generation} diagnostic ({audience_label})");
    let _ = writeln!(out, "  sequence: {sequence}");
    let _ = writeln!(out, "  content: {content}");
    if let Some(count) = desired_effect_count {
        let _ = writeln!(out, "  desired effects: {count}");
    }
    let _ = writeln!(out, "  retained outputs: {retained_output_count}");
    out
}

fn render_artifact_consumption_text(explanation: &ArtifactConsumptionExplanation) -> String {
    let consumer = format!(
        "{}{}",
        explanation.consumer.artifact.store_path, explanation.consumer.path
    );
    let provider = format!(
        "{}{}",
        explanation.provider.artifact.store_path, explanation.provider.path
    );
    let detail = match &explanation.contract {
        aos_artifact_evidence::ArtifactConsumptionContract::ElfStartupLinkage(linkage) => {
            let symbols = linkage
                .symbols
                .iter()
                .map(|symbol| format!("{}@{}", symbol.name, symbol.version))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "  mechanism: ELF startup DT_NEEDED ({})\n  loader: {}\n  search path ({}): {}\n  symbol versions: {symbols}\n  provider ELF compatible: {}\n  loader ELF compatible: {}\n  search resolves exact provider: {}\n",
                linkage.soname,
                linkage.loader,
                match linkage.search_path_kind {
                    aos_artifact_evidence::ElfSearchPathKind::Runpath => "DT_RUNPATH",
                    aos_artifact_evidence::ElfSearchPathKind::Rpath => "DT_RPATH",
                },
                linkage.search_path.join(":"),
                explanation.provider_elf_compatible.unwrap_or(false),
                explanation.loader_elf_compatible.unwrap_or(false),
                explanation.search_resolves_exact_provider.unwrap_or(false),
            )
        }
        aos_artifact_evidence::ArtifactConsumptionContract::ObservedPath(contract) => format!(
            "  mechanism: {:?}\n  arguments: {}\n  output: {}\n  exact provider access observed: {}\n",
            explanation.mechanism,
            contract.arguments.join(" "),
            contract.output_sha256,
            explanation.provider_access_observed.unwrap_or(false),
        ),
    };
    let limitations = explanation
        .limitations
        .iter()
        .map(|limitation| format!("{limitation:?}"))
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{consumer}\n  consumes: {provider}\n  exact provider: {}\n{detail}  provider retained by consumer closure: {}\n  provenance: reported realized-build gate observation\n  limits: {limitations}\n",
        explanation.provider.artifact.content, explanation.provider_retained_by_consumer,
    )
}
