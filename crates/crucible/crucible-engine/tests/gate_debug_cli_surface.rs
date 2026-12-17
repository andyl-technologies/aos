use crucible_engine::{DebugCliSurfaceContract, DebugSymbolResolutionPolicy};

#[test]
fn debug_cli_surface_contract_covers_policy() {
    let contract = DebugCliSurfaceContract::canonical();

    assert!(contract.satisfies_debug_surface_contract());
    assert!(contract.coordinate_flags.contains(&"--at"));
    assert!(contract.coordinate_flags.contains(&"--at-event"));
    assert!(contract.coordinate_flags.contains(&"--at-failure"));
    assert!(contract.coordinate_flags.contains(&"--at-checkpoint"));
    assert!(contract.control_flags.contains(&"--node"));
    assert!(contract.control_flags.contains(&"--gdb-listen"));
    assert!(contract.control_flags.contains(&"--read-only"));
    assert!(contract.control_flags.contains(&"--allow-mutate"));
    assert!(contract.control_flags.contains(&"--checkpoint-stride"));
    assert!(contract.interactive_verbs.contains(&"attach-gdb"));
    assert!(contract.interactive_verbs.contains(&"goto"));
    assert!(contract.interactive_verbs.contains(&"reverse-step"));
    assert!(contract.interactive_verbs.contains(&"reverse-continue"));
    assert!(!contract.cli_holds_debug_state);
    assert!(contract.delegates_to_session_commands);
    assert!(contract.delegates_to_debug_gateway);
    assert!(
        contract
            .symbol_resolution
            .proves_no_crucible_symbol_server()
    );
    assert!(contract.multi_vcpu.proves_multi_vcpu_coherence());
    assert!(contract.read_mutate_boundary.proves_read_mutate_boundary());
    assert!(contract.reverse_latency.proves_reverse_latency_policy());
}

#[test]
fn debug_cli_surface_contract_rejects_symbol_server() {
    let mut with_symbol_server = DebugCliSurfaceContract::canonical();
    with_symbol_server.symbol_resolution.crucible_symbol_server = true;
    assert!(
        !with_symbol_server
            .symbol_resolution
            .proves_no_crucible_symbol_server()
    );
    assert!(!with_symbol_server.satisfies_debug_surface_contract());
}

#[test]
fn debug_cli_surface_contract_admits_host_read_only_debuginfo_opt_in() {
    let policy = DebugSymbolResolutionPolicy::host_read_only_debuginfo();
    assert!(!policy.crucible_symbol_server);
    assert!(policy.crucible_dwarf_resolution);
    assert!(policy.operator_supplied_debug_info);
    assert!(policy.guest_execution_inert);
    assert!(policy.proves_host_read_only_debuginfo());
    assert!(!policy.proves_no_crucible_symbol_server());

    let contract = DebugCliSurfaceContract::canonical().with_host_read_only_debuginfo();
    assert!(contract.satisfies_debug_surface_contract());

    // Rejects symbol server even under host_read_only_debuginfo opt-in.
    let mut with_server = contract.clone();
    with_server.symbol_resolution.crucible_symbol_server = true;
    assert!(!with_server.satisfies_debug_surface_contract());

    // Rejects guest-perturbing debuginfo resolution.
    let mut perturbing = contract.clone();
    perturbing.symbol_resolution.guest_execution_inert = false;
    assert!(!perturbing.satisfies_debug_surface_contract());

    // Rejects non-operator-supplied debuginfo.
    let mut external_fetch = contract;
    external_fetch
        .symbol_resolution
        .operator_supplied_debug_info = false;
    assert!(!external_fetch.satisfies_debug_surface_contract());
}
