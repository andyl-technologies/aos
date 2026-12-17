//! Fail-closed host-side resolution of `CodePoint::Symbol` and `MemPlace::Symbol` predicates.
//!
//! Resolves authored scenario symbol references (`symbol`, `module!symbol`,
//! `module!symbol+0xoff`) against an immutable [`crucible_symbolize::SymbolBundleIndex`]
//! before simulation or offline grading begins, applying deterministic per-node module
//! `load_base` addresses for PIE/ASLR/KASLR normalization.
//!
//! Unresolved or ambiguous symbol specifications fail closed with
//! [`EngineError::UnresolvedSymbol`] or [`EngineError::AmbiguousSymbol`] so scenario
//! predicates never silently evaluate to `false`.

use std::collections::BTreeMap;

use crucible_symbolize::{SymbolBundleIndex, SymbolizeError};

use super::*;
use crate::model::SearchRetainedLogPredicateResolutions;

/// Deterministic runtime `load_base` overrides for PIE/ASLR/KASLR modules per guest node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeModuleLoadBases {
    bases: BTreeMap<(NodeId, String), u64>,
}

impl NodeModuleLoadBases {
    /// Builds an empty module load-base table (every module defaults to its static link base).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the deterministic runtime `load_base` for `module` on `node`.
    #[must_use]
    pub fn with_module_load_base(
        mut self,
        node: NodeId,
        module: impl Into<String>,
        load_base: u64,
    ) -> Self {
        self.bases.insert((node, module.into()), load_base);
        self
    }

    /// Returns the runtime `load_base` override for `(node, module)`, when configured.
    #[must_use]
    pub fn get(&self, node: &NodeId, module: &str) -> Option<u64> {
        self.bases.get(&(node.clone(), module.to_owned())).copied()
    }
}

/// Host-resolved `CodePoint::Symbol` and `MemPlace::Symbol` tables ready to populate
/// [`HostConditionContext`], [`HostAssertionEvaluator`], [`OfflineAssertionEvaluator`],
/// and [`ConditionEvaluation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedScenarioSymbols {
    /// Resolved executable guest code points keyed by `(node, authored_code_point)`.
    pub code_points: BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    /// Resolved guest memory places keyed by `(node, authored_mem_place)`.
    pub mem_places: BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
}

impl ResolvedScenarioSymbols {
    /// Builds an empty symbol resolution table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the resolved code point map.
    #[must_use]
    pub const fn code_points(&self) -> &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint> {
        &self.code_points
    }

    /// Returns the resolved memory place map.
    #[must_use]
    pub const fn mem_places(&self) -> &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace> {
        &self.mem_places
    }

    /// Converts these symbol resolutions into retained-log search predicate resolutions.
    #[must_use]
    pub fn to_retained_log_resolutions(&self) -> SearchRetainedLogPredicateResolutions {
        let mut resolutions = SearchRetainedLogPredicateResolutions::new();
        for ((node, point), resolved) in &self.code_points {
            resolutions = resolutions.with_code_point(node.clone(), point.clone(), *resolved);
        }
        for ((node, place), resolved) in &self.mem_places {
            resolutions = resolutions.with_mem_place(node.clone(), place.clone(), resolved.clone());
        }
        resolutions
    }

    /// Verifies that every `CodePoint::Symbol` and `MemPlace::Symbol` referenced inside
    /// `condition` has a resolved entry in this table, failing closed otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::UnresolvedSymbol`] for the first missing symbol reference.
    pub fn validate_condition_resolved(&self, condition: &Condition) -> Result<(), EngineError> {
        visit_condition_symbols(condition, &mut |symbol_ref| match symbol_ref {
            ScenarioSymbolRef::CodePoint { node, point, name } => {
                if !self
                    .code_points
                    .contains_key(&(node.clone(), point.clone()))
                {
                    return Err(EngineError::UnresolvedSymbol {
                        node: node.clone(),
                        spec: name.to_owned(),
                        reason: String::from(
                            "code point symbol was not resolved prior to evaluation",
                        ),
                    });
                }
                Ok(())
            }
            ScenarioSymbolRef::MemPlace { node, place, name } => {
                if !self.mem_places.contains_key(&(node.clone(), place.clone())) {
                    return Err(EngineError::UnresolvedSymbol {
                        node: node.clone(),
                        spec: name.to_owned(),
                        reason: String::from(
                            "memory place symbol was not resolved prior to evaluation",
                        ),
                    });
                }
                Ok(())
            }
        })
    }

    /// Verifies that every `CodePoint::Symbol` and `MemPlace::Symbol` referenced by
    /// `properties` has a resolved entry in this table.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::UnresolvedSymbol`] if any property references an unresolved symbol.
    pub fn validate_properties_resolved(&self, properties: &Properties) -> Result<(), EngineError> {
        for assertion in properties.assertions() {
            visit_property_conditions(&assertion.property, &mut |condition| {
                self.validate_condition_resolved(condition)
            })?;
        }
        Ok(())
    }
}

/// Resolves every `CodePoint::Symbol` and `MemPlace::Symbol` declared in scenario `properties`
/// and `extra_conditions` (for example trigger conditions) against a read-only
/// [`SymbolBundleIndex`], applying deterministic per-node `load_bases` for PIE/KASLR modules.
///
/// Fails closed before execution with [`EngineError::UnresolvedSymbol`] or
/// [`EngineError::AmbiguousSymbol`] whenever any referenced symbol cannot be uniquely resolved.
///
/// # Errors
///
/// Returns [`EngineError::UnresolvedSymbol`] if a symbol or module does not exist, if a
/// specification is malformed, or if relocating by `load_base` overflows 64-bit guest addresses.
/// Returns [`EngineError::AmbiguousSymbol`] if an unqualified symbol matches multiple definitions.
pub fn resolve_scenario_symbols(
    bundle: &SymbolBundleIndex,
    properties: &Properties,
    extra_conditions: &[Condition],
    load_bases: &NodeModuleLoadBases,
) -> Result<ResolvedScenarioSymbols, EngineError> {
    let mut resolved = ResolvedScenarioSymbols::new();

    for assertion in properties.assertions() {
        visit_property_conditions(&assertion.property, &mut |condition| {
            resolve_condition_into(bundle, condition, load_bases, &mut resolved)
        })?;
    }

    for condition in extra_conditions {
        resolve_condition_into(bundle, condition, load_bases, &mut resolved)?;
    }

    Ok(resolved)
}

/// Resolves every `CodePoint::Symbol` and `MemPlace::Symbol` referenced in `conditions`
/// against a read-only [`SymbolBundleIndex`].
///
/// # Errors
///
/// Returns [`EngineError::UnresolvedSymbol`] or [`EngineError::AmbiguousSymbol`] on any
/// missing, invalid, or ambiguous symbol reference.
pub fn resolve_condition_symbols(
    bundle: &SymbolBundleIndex,
    conditions: &[Condition],
    load_bases: &NodeModuleLoadBases,
) -> Result<ResolvedScenarioSymbols, EngineError> {
    let mut resolved = ResolvedScenarioSymbols::new();
    for condition in conditions {
        resolve_condition_into(bundle, condition, load_bases, &mut resolved)?;
    }
    Ok(resolved)
}

enum ScenarioSymbolRef<'a> {
    CodePoint {
        node: &'a NodeId,
        point: &'a CodePoint,
        name: &'a str,
    },
    MemPlace {
        node: &'a NodeId,
        place: &'a MemPlace,
        name: &'a str,
    },
}

fn resolve_condition_into(
    bundle: &SymbolBundleIndex,
    condition: &Condition,
    load_bases: &NodeModuleLoadBases,
    out: &mut ResolvedScenarioSymbols,
) -> Result<(), EngineError> {
    visit_condition_symbols(condition, &mut |symbol_ref| match symbol_ref {
        ScenarioSymbolRef::CodePoint { node, point, name } => {
            let key = (node.clone(), point.clone());
            if out.code_points.contains_key(&key) {
                return Ok(());
            }
            let runtime_addr = resolve_single_symbol_address(bundle, node, name, load_bases)?;
            out.code_points
                .insert(key, ResolvedCodePoint::guest_address(runtime_addr));
            Ok(())
        }
        ScenarioSymbolRef::MemPlace { node, place, name } => {
            let key = (node.clone(), place.clone());
            if out.mem_places.contains_key(&key) {
                return Ok(());
            }
            let width_bytes = match place {
                MemPlace::Symbol { width, .. } => width.bytes(),
                MemPlace::PhysicalAddress { width, .. }
                | MemPlace::VirtualAddress { width, .. }
                | MemPlace::Register { width, .. } => width.bytes(),
            };
            let runtime_addr = resolve_single_symbol_address(bundle, node, name, load_bases)?;
            out.mem_places.insert(
                key,
                ResolvedMemPlace::virtual_address(runtime_addr, width_bytes),
            );
            Ok(())
        }
    })
}

fn resolve_single_symbol_address(
    bundle: &SymbolBundleIndex,
    node: &NodeId,
    spec: &str,
    load_bases: &NodeModuleLoadBases,
) -> Result<u64, EngineError> {
    let resolved = bundle
        .resolve_symbol(spec)
        .map_err(|err| map_symbolize_error(node, spec, err))?;
    let effective_load_base = load_bases
        .get(node, &resolved.module)
        .unwrap_or(resolved.link_base);
    resolved
        .runtime_address(effective_load_base)
        .map_err(|err| map_symbolize_error(node, spec, err))
}

fn map_symbolize_error(node: &NodeId, spec: &str, err: SymbolizeError) -> EngineError {
    match err {
        SymbolizeError::AmbiguousSymbol { spec, matches } => EngineError::AmbiguousSymbol {
            node: node.clone(),
            spec,
            matches,
        },
        other => EngineError::UnresolvedSymbol {
            node: node.clone(),
            spec: spec.to_owned(),
            reason: other.to_string(),
        },
    }
}

fn visit_property_conditions(
    property: &Property,
    visitor: &mut impl FnMut(&Condition) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    match property {
        Property::Always { predicate }
        | Property::Sometimes { predicate }
        | Property::AfterQuiescence { predicate }
        | Property::Reachable { predicate, .. } => visitor(predicate),
        Property::Eventually {
            trigger, property, ..
        } => {
            visitor(trigger)?;
            visitor(property)
        }
    }
}

fn visit_condition_symbols<'a>(
    condition: &'a Condition,
    visitor: &mut impl FnMut(ScenarioSymbolRef<'a>) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    match condition {
        Condition::CoveragePoint { node, point } => {
            if let CodePoint::Symbol { name } = point {
                visitor(ScenarioSymbolRef::CodePoint { node, point, name })?;
            }
            Ok(())
        }
        Condition::MemoryPredicate { node, place, .. } => {
            if let MemPlace::Symbol { name, .. } = place {
                visitor(ScenarioSymbolRef::MemPlace { node, place, name })?;
            }
            Ok(())
        }
        Condition::AllOf { predicates } | Condition::AnyOf { predicates } => {
            for predicate in predicates {
                visit_condition_symbols(predicate, visitor)?;
            }
            Ok(())
        }
        Condition::Once { predicate } | Condition::Not { predicate } => {
            visit_condition_symbols(predicate, visitor)
        }
        Condition::At { .. }
        | Condition::After { .. }
        | Condition::Timer { .. }
        | Condition::NetworkMatch { .. }
        | Condition::ConsoleMatch { .. }
        | Condition::IoPattern { .. }
        | Condition::NodeState { .. }
        | Condition::AssertionState { .. }
        | Condition::Quiescent
        | Condition::Named { .. }
        | Condition::GuestMarker { .. } => Ok(()),
    }
}

#[cfg(test)]
// crucible-lint: allow rust-allow -- test fixtures assert expected resolutions directly.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::model::{
        AssertionDef, AssertionId, MemoryWidth, NodeId, NodeTemplate, Properties, Property,
        ReachabilityExpectation, VmArchitecture, World, WorldNode,
    };

    fn synthetic_elf(
        e_type: u16,
        link_base: u64,
        build_id: &[u8],
        symbols: &[(&str, u64, u64, bool)],
    ) -> Vec<u8> {
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes());
        note.extend_from_slice(&(build_id.len() as u32).to_le_bytes());
        note.extend_from_slice(&3u32.to_le_bytes());
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(build_id);
        while !note.len().is_multiple_of(4) {
            note.push(0);
        }

        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24];
        for &(name, addr, size, is_func) in symbols {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            symtab.extend_from_slice(&off.to_le_bytes());
            symtab.push((1 << 4) | if is_func { 2 } else { 1 });
            symtab.push(0);
            symtab.extend_from_slice(&1u16.to_le_bytes());
            symtab.extend_from_slice(&addr.to_le_bytes());
            symtab.extend_from_slice(&size.to_le_bytes());
        }

        let shstrtab: Vec<u8> =
            b"\0.text\0.note.gnu.build-id\0.strtab\0.symtab\0.shstrtab\0".to_vec();
        let text_data = vec![0x90u8; 64];

        let mut out = vec![0u8; 64 + 56];
        let mut push_sec = |data: &[u8]| -> u64 {
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            let off = out.len() as u64;
            out.extend_from_slice(data);
            off
        };

        let text_off = push_sec(&text_data);
        let note_off = push_sec(&note);
        let strtab_off = push_sec(&strtab);
        let symtab_off = push_sec(&symtab);
        let shstrtab_off = push_sec(&shstrtab);

        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let shoff = out.len() as u64;

        let write_shdr = |buf: &mut Vec<u8>,
                          name: u32,
                          sh_type: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64,
                          link: u32,
                          info: u32,
                          entsize: u64| {
            buf.extend_from_slice(&name.to_le_bytes());
            buf.extend_from_slice(&sh_type.to_le_bytes());
            buf.extend_from_slice(&flags.to_le_bytes());
            buf.extend_from_slice(&addr.to_le_bytes());
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(&link.to_le_bytes());
            buf.extend_from_slice(&info.to_le_bytes());
            buf.extend_from_slice(&8u64.to_le_bytes());
            buf.extend_from_slice(&entsize.to_le_bytes());
        };

        write_shdr(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        write_shdr(
            &mut out,
            1,
            1,
            6,
            link_base.saturating_add(0x1000),
            text_off,
            text_data.len() as u64,
            0,
            0,
            0,
        );
        write_shdr(
            &mut out,
            7,
            7,
            2,
            link_base.saturating_add(0x200),
            note_off,
            note.len() as u64,
            0,
            0,
            0,
        );
        write_shdr(
            &mut out,
            26,
            3,
            0,
            0,
            strtab_off,
            strtab.len() as u64,
            0,
            0,
            0,
        );
        write_shdr(
            &mut out,
            34,
            2,
            0,
            0,
            symtab_off,
            symtab.len() as u64,
            3,
            1,
            24,
        );
        write_shdr(
            &mut out,
            42,
            3,
            0,
            0,
            shstrtab_off,
            shstrtab.len() as u64,
            0,
            0,
            0,
        );

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        ehdr.extend_from_slice(&e_type.to_le_bytes());
        ehdr.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        ehdr.extend_from_slice(&1u32.to_le_bytes());
        ehdr.extend_from_slice(&link_base.saturating_add(0x1000).to_le_bytes());
        ehdr.extend_from_slice(&64u64.to_le_bytes());
        ehdr.extend_from_slice(&shoff.to_le_bytes());
        ehdr.extend_from_slice(&0u32.to_le_bytes());
        ehdr.extend_from_slice(&64u16.to_le_bytes());
        ehdr.extend_from_slice(&56u16.to_le_bytes());
        ehdr.extend_from_slice(&1u16.to_le_bytes());
        ehdr.extend_from_slice(&64u16.to_le_bytes());
        ehdr.extend_from_slice(&6u16.to_le_bytes());
        ehdr.extend_from_slice(&5u16.to_le_bytes());
        out[0..64].copy_from_slice(&ehdr);

        let mut phdr = Vec::with_capacity(56);
        phdr.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        phdr.extend_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        phdr.extend_from_slice(&0u64.to_le_bytes());
        phdr.extend_from_slice(&link_base.to_le_bytes());
        phdr.extend_from_slice(&link_base.to_le_bytes());
        phdr.extend_from_slice(&0x2000u64.to_le_bytes());
        phdr.extend_from_slice(&0x10_000u64.to_le_bytes());
        phdr.extend_from_slice(&0x1000u64.to_le_bytes());
        out[64..120].copy_from_slice(&phdr);

        out
    }

    fn test_world(node: &NodeId) -> World {
        World::from_nodes(vec![WorldNode {
            id: node.clone(),
            arch: VmArchitecture::X86_64,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::new(),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 1 },
            },
            white_box: WhiteBoxPolicy::Disabled,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        }])
        .unwrap()
    }

    fn test_bundle() -> SymbolBundleIndex {
        let vmlinux = synthetic_elf(
            2, // ET_EXEC
            0xffff_ffff_8100_0000,
            &[0xaa, 0xbb, 0xcc, 0xdd],
            &[
                ("do_fault", 0xffff_ffff_8100_1000, 0x40, true),
                ("shared_sym", 0xffff_ffff_8100_2000, 0x10, true),
            ],
        );
        let pie_app = synthetic_elf(
            3, // ET_DYN (PIE)
            0,
            &[0x11, 0x22, 0x33, 0x44],
            &[
                ("g_state", 0x4080, 8, false),
                ("shared_sym", 0x1100, 0x20, true),
            ],
        );

        SymbolBundleIndex::builder()
            .add_elf_bytes("vmlinux", vmlinux)
            .unwrap()
            .add_elf_bytes("app", pie_app)
            .unwrap()
            .build()
    }

    #[test]
    fn resolves_code_point_and_mem_place_symbols_with_pie_and_kaslr_load_bases() {
        let bundle = test_bundle();
        let node = NodeId {
            name: String::from("node-a"),
        };
        let world = test_world(&node);

        let cp = CodePoint::symbol("vmlinux!do_fault+0x10");
        let mp = MemPlace::symbol("app!g_state", MemoryWidth::U64);

        let properties = Properties::from_assertions_for_world(
            &world,
            vec![
                AssertionDef {
                    id: AssertionId::from_name("never-hit-fault"),
                    message: String::from("fault handler must remain unreachable"),
                    property: Property::Reachable {
                        predicate: Condition::coverage_point(node.clone(), cp.clone()),
                        expectation: ReachabilityExpectation::Unreachable,
                    },
                },
                AssertionDef {
                    id: AssertionId::from_name("state-never-bad"),
                    message: String::from("app state must never hold sentinel"),
                    property: Property::Reachable {
                        predicate: Condition::memory_predicate(
                            node.clone(),
                            mp.clone(),
                            MemoryCmp::Eq,
                            0xdead,
                        ),
                        expectation: ReachabilityExpectation::Unreachable,
                    },
                },
            ],
        )
        .unwrap();

        let kaslr_base = 0xffff_ffff_9100_0000u64;
        let pie_base = 0x5555_5555_0000u64;
        let load_bases = NodeModuleLoadBases::new()
            .with_module_load_base(node.clone(), "vmlinux", kaslr_base)
            .with_module_load_base(node.clone(), "app", pie_base);

        let resolved = resolve_scenario_symbols(&bundle, &properties, &[], &load_bases).unwrap();
        resolved.validate_properties_resolved(&properties).unwrap();

        assert_eq!(
            resolved.code_points().get(&(node.clone(), cp.clone())),
            Some(&ResolvedCodePoint::guest_address(kaslr_base + 0x1010))
        );
        assert_eq!(
            resolved.mem_places().get(&(node.clone(), mp.clone())),
            Some(&ResolvedMemPlace::virtual_address(pie_base + 0x4080, 8))
        );

        // Verify ConditionEvaluation + HostAssertionEvaluator + condition_evidence end-to-end!
        let mut log = crate::EventLog::new();
        let mut evaluator =
            HostAssertionEvaluator::new(&properties).with_resolved_scenario_symbols(&resolved);
        let mut oracle = BlackBoxHostOracle;

        log.append_observations_at_boundary(
            vec![ObservableEvent::coverage_block(
                Icount { retired: 10 },
                node.clone(),
                kaslr_base + 0x1010,
                16,
            )],
            VirtualTime { ticks: 10 },
            SchedulerEvaluationBoundaryKind::Quantum,
        )
        .unwrap();

        let outcomes1 = evaluator.observe_prefix(log.condition_prefix(), &mut oracle);
        assert_eq!(outcomes1.len(), 1);
        assert_eq!(outcomes1[0].kind, HostAssertionOutcomeKind::Violated);

        log.append_observations_at_boundary(
            vec![ObservableEvent::memory_sample(
                VirtualTime { ticks: 20 },
                Icount { retired: 20 },
                node.clone(),
                ResolvedMemPlace::virtual_address(pie_base + 0x4080, 8),
                0xdead,
            )],
            VirtualTime { ticks: 20 },
            SchedulerEvaluationBoundaryKind::Quantum,
        )
        .unwrap();

        let outcomes2 = evaluator.observe_prefix(log.condition_prefix(), &mut oracle);
        assert_eq!(outcomes2.len(), 1);
        assert_eq!(outcomes2[0].kind, HostAssertionOutcomeKind::Violated);

        let report = evaluator.finalize_prefix(log.condition_prefix(), &mut oracle);
        let violations = report.violations();
        assert_eq!(violations.len(), 2);
        assert!(
            violations[0]
                .detail
                .contains(&format!("address={}", kaslr_base + 0x1010)),
            "unexpected coverage evidence: {}",
            violations[0].detail
        );
        assert!(
            violations[1]
                .detail
                .contains(&format!("virtual:{}:8", pie_base + 0x4080)),
            "unexpected memory evidence: {}",
            violations[1].detail
        );
    }

    #[test]
    fn fails_closed_on_unresolved_and_ambiguous_symbols() {
        let bundle = test_bundle();
        let node = NodeId {
            name: String::from("node-a"),
        };
        let world = test_world(&node);

        let missing_props = Properties::from_assertions_for_world(
            &world,
            vec![AssertionDef {
                id: AssertionId::from_name("missing-sym"),
                message: String::from("missing symbol must fail closed"),
                property: Property::Always {
                    predicate: Condition::coverage_point(
                        node.clone(),
                        CodePoint::symbol("does_not_exist"),
                    ),
                },
            }],
        )
        .unwrap();

        let err =
            resolve_scenario_symbols(&bundle, &missing_props, &[], &NodeModuleLoadBases::new())
                .unwrap_err();
        assert!(matches!(err, EngineError::UnresolvedSymbol { .. }));

        let ambig_props = Properties::from_assertions_for_world(
            &world,
            vec![AssertionDef {
                id: AssertionId::from_name("ambig-sym"),
                message: String::from("ambiguous symbol must fail closed"),
                property: Property::Always {
                    predicate: Condition::coverage_point(
                        node.clone(),
                        CodePoint::symbol("shared_sym"),
                    ),
                },
            }],
        )
        .unwrap();

        let ambig_err =
            resolve_scenario_symbols(&bundle, &ambig_props, &[], &NodeModuleLoadBases::new())
                .unwrap_err();
        assert!(matches!(ambig_err, EngineError::AmbiguousSymbol { .. }));

        // ConditionEvaluator::ensure_condition_symbols_resolved also fails closed when empty.
        let prefix = ConditionEventLogPrefix::genesis();
        let eval = ConditionEvaluation::from_log_prefix_ref(&prefix, false_condition_leaf);
        let eval_err = eval
            .ensure_condition_symbols_resolved(&Condition::coverage_point(
                node,
                CodePoint::symbol("vmlinux!do_fault"),
            ))
            .unwrap_err();
        assert!(matches!(eval_err, EngineError::UnresolvedSymbol { .. }));
    }
}
