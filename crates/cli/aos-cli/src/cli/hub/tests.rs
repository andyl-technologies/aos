//! Parser tests for the `aos hub` CLI command surface.

use std::ffi::OsString;

use clap::Parser as _;

use crate::cli::{
    Cli, Commands, HubAccessTokenCmd, HubAccessTokenIssueCmd, HubAuditCmd, HubBindingCmd,
    HubBindingCreateCmd, HubCacheCmd, HubCacheCreateCmd, HubCacheGcCmd, HubCacheGcPlanCmd,
    HubCacheRetentionCmd, HubCacheRetentionSetCmd, HubCmd, HubDomainCmd, HubEndpointCmd,
    HubIdentityProviderCmd, HubIdentityProviderSetCmd, HubInvitationCmd,
    HubInvitationCreateCmd, HubNetworkPolicyCmd, HubNetworkPolicyRevisionActivateCmd,
    HubNetworkPolicyRevisionCmd, HubOperationCmd, HubOrgCmd, HubOrganizationDomainCmd,
    HubOrganizationDomainVerifyCmd, HubPinResolutionCmd, HubPlacementAddCmd, HubPlacementCmd,
    HubPlacementDrainCancelCmd, HubPlacementDrainCmd, HubPlacementRemoveCmd, HubProfileCmd,
    HubRegistryCacheStackAddCmd, HubRegistryCacheStackCmd, HubRegistryCmd, HubRouteAddCmd,
    HubRouteCanonicalCmd, HubRouteCmd, HubServiceAccountCmd, HubServiceAccountUpdateCmd,
    HubSurfaceCmd,
};

fn parse_cli<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    Cli::try_parse_from(args)
}

fn hub_command(cli: Cli) -> HubCmd {
    let Commands::Hub { command } = cli.command else {
        panic!("expected hub command");
    };
    *command
}

#[test]
fn cli_fits_comfortably_on_small_thread_stacks() {
    assert!(
        std::mem::size_of::<Cli>() < 1024,
        "Cli size {} bytes should stay compact due to boxed subcommands",
        std::mem::size_of::<Cli>()
    );
    // Unoptimized debug builds do not coalesce temporary `clap::Command` slots
    // inside derived `augment_subcommands` (~1 MiB peak); optimized builds stay
    // comfortably under 512 KiB.
    let stack_size = if cfg!(debug_assertions) {
        2 * 1024 * 1024
    } else {
        512 * 1024
    };
    let parsed = std::thread::Builder::new()
        .name("cli-small-stack".into())
        .stack_size(stack_size)
        .spawn(|| {
            Cli::try_parse_from([
                "aos",
                "hub",
                "placement",
                "list",
                "--hub",
                "https://aos.example",
                "registry:andyl/main",
            ])
        })
        .expect("small-stack test thread must start")
        .join()
        .expect("small-stack test thread must complete")
        .expect("hub placement list must parse on the bounded test stack");
    assert!(matches!(hub_command(parsed), HubCmd::Placement { .. }));
}

#[test]
fn placement_list_parses_typed_surface() {
    let cli = parse_cli([
        "aos",
        "hub",
        "placement",
        "list",
        "--hub",
        "https://aos.example",
        "registry:andyl/main",
    ])
    .unwrap();
    let HubCmd::Placement { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    match *command {
        HubPlacementCmd::List {
            access, surface, ..
        } => {
            assert_eq!(access.hub.as_deref(), Some("https://aos.example"));
            assert!(access.token.is_none());
            assert_eq!(surface, "registry:andyl/main");
        }
        _ => panic!("unexpected command shape"),
    }
}

#[test]
fn placement_show_accepts_global_json_flag() {
    let cli = parse_cli([
        "aos",
        "--json",
        "hub",
        "placement",
        "show",
        "--hub",
        "https://aos.example",
        "cache:andyl/nix",
        "primary",
    ])
    .unwrap();
    assert!(cli.json);
    let HubCmd::Placement { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    match *command {
        HubPlacementCmd::Show { surface, name, .. } => {
            assert_eq!(surface, "cache:andyl/nix");
            assert_eq!(name, "primary");
        }
        _ => panic!("unexpected command shape"),
    }
}

#[test]
fn placement_add_plan_accepts_normalized_desired_spec() {
    let cli = parse_cli([
        "aos",
        "hub",
        "placement",
        "add",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "placement-add-1",
        "registry:andyl/main",
        "replica-west",
        "--binding",
        "west",
        "--prefix",
        "registries/main",
        "--kind",
        "complete",
        "--read",
        "enabled",
        "--read-order",
        "20",
    ])
    .unwrap();
    let HubCmd::Placement { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    match *command {
        HubPlacementCmd::Add {
            command:
                HubPlacementAddCmd::Plan(crate::cli::HubPlacementAddPlanArgs {
                    surface,
                    name,
                    kind,
                    read,
                    ..
                }),
        } => {
            assert_eq!(surface, "registry:andyl/main");
            assert_eq!(name, "replica-west");
            assert_eq!(kind, "complete");
            assert_eq!(read.as_deref(), Some("enabled"));
        }
        _ => panic!("unexpected command shape"),
    }
}

#[test]
fn placement_remove_plan_requires_version_and_idempotency_key() {
    let cli = parse_cli([
        "aos",
        "hub",
        "placement",
        "remove",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "remove-cold-1",
        "cache:andyl/nix",
        "cold",
        "--if-version",
        "7",
    ])
    .unwrap();
    let HubCmd::Placement { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubPlacementCmd::Remove {
            command: HubPlacementRemoveCmd::Plan(crate::cli::HubPlacementRemovePlanArgs { .. }),
        }
    ));
}

#[test]
fn surface_explain_requires_a_supported_access_class() {
    let cli = parse_cli([
        "aos",
        "hub",
        "surface",
        "explain",
        "cache:andyl/nix",
        "--url",
        "https://cache.example/nar/object.nar.zst",
        "--access-class",
        "nix_cache",
    ])
    .unwrap();
    let HubCmd::Surface { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    match *command {
        HubSurfaceCmd::Explain { access_class, .. } => assert_eq!(access_class, "nix_cache"),
        _ => panic!("unexpected command shape"),
    }

    assert!(
        parse_cli([
            "aos",
            "hub",
            "surface",
            "explain",
            "cache:andyl/nix",
            "--url",
            "https://cache.example",
            "--access-class",
            "smtp",
        ])
        .is_err()
    );
}

#[test]
fn plan_rejects_apply_flags_and_apply_is_sealed() {
    assert!(
        parse_cli([
            "aos",
            "hub",
            "placement",
            "remove",
            "plan",
            "--hub",
            "https://aos.example",
            "cache:andyl/nix",
            "cold",
            "--if-version",
            "7",
            "--idempotency-key",
            "plan-1",
            "--yes",
        ])
        .is_err(),
        "plan subcommand must reject --yes"
    );

    assert!(
        parse_cli([
            "aos",
            "hub",
            "placement",
            "remove",
            "apply",
            "--hub",
            "https://aos.example",
            "--plan-id",
            "plan-1",
            "--confirm-hash",
            "sha256:abc",
            "--idempotency-key",
            "apply-1",
            "--yes",
        ])
        .is_ok()
    );

    assert!(
        parse_cli([
            "aos",
            "hub",
            "placement",
            "remove",
            "apply",
            "--hub",
            "https://aos.example",
            "cache:andyl/nix",
            "cold",
            "--plan-id",
            "plan-1",
            "--confirm-hash",
            "sha256:abc",
            "--idempotency-key",
            "apply-1",
            "--yes",
        ])
        .is_err(),
        "apply subcommand must reject positional planning arguments"
    );
}

#[test]
fn retention_and_specialized_apply_accept_only_sealed_confirmation_flags() {
    for arguments in [
        vec!["cache", "retention", "set", "apply"],
        vec!["org", "update", "apply"],
        vec!["registry", "mirror", "set", "apply"],
    ] {
        let mut command = vec!["aos", "hub"];
        command.extend(arguments);
        command.extend([
            "--hub",
            "https://aos.example",
            "--plan-id",
            "plan-1",
            "--confirm-hash",
            "sha256:abc",
            "--idempotency-key",
            "apply-1",
            "--yes",
        ]);
        parse_cli(command).unwrap();
    }
}

#[test]
fn placement_drain_and_cancel_expose_sealed_plan_and_apply() {
    parse_cli([
        "aos",
        "hub",
        "placement",
        "drain",
        "plan",
        "cache:andyl/nix",
        "cold",
        "--if-version",
        "7",
        "--idempotency-key",
        "drain-plan-1",
    ])
    .unwrap();

    let cli = parse_cli([
        "aos",
        "hub",
        "placement",
        "drain",
        "cancel",
        "plan",
        "--hub",
        "https://aos.example",
        "cache:andyl/nix",
        "cold",
        "--if-version",
        "7",
        "--idempotency-key",
        "drain-cancel-plan-1",
    ])
    .unwrap();
    let HubCmd::Placement { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    match *command {
        HubPlacementCmd::Drain {
            command:
                HubPlacementDrainCmd::Cancel {
                    command:
                        HubPlacementDrainCancelCmd::Plan(
                            crate::cli::HubPlacementDrainCancelPlanArgs { surface, name, .. },
                        ),
                },
        } => {
            assert_eq!(surface, "cache:andyl/nix");
            assert_eq!(name, "cold");
        }
        _ => panic!("unexpected command shape"),
    }

    assert!(
        parse_cli([
            "aos",
            "hub",
            "placement",
            "promotion",
            "cancel",
            "plan",
            "cache:andyl/nix",
            "--idempotency-key",
            "promo-cancel-1",
        ])
        .is_err(),
        "promotion cancel plan must require --if-version"
    );
}

#[test]
fn binding_replaces_the_legacy_storage_binding_command() {
    let cli = parse_cli([
        "aos",
        "hub",
        "binding",
        "list",
        "--hub",
        "https://aos.example",
    ])
    .unwrap();
    let HubCmd::Binding { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(*command, HubBindingCmd::List { .. }));
    assert!(
        parse_cli([
            "aos",
            "hub",
            "storage-binding",
            "list",
            "--hub",
            "https://aos.example",
            "--org",
            "andyl",
        ])
        .is_err()
    );
}

#[test]
fn binding_accepts_worker_native_r2_bindings() {
    let cli = parse_cli([
        "aos",
        "hub",
        "binding",
        "create",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "binding-r2-1",
        "--name",
        "worker-objects",
        "--stable-id",
        "storage-binding:worker-objects",
        "--kind",
        "deployment-r2",
        "--bucket-binding",
        "REGISTRY_BUCKET",
    ])
    .unwrap();
    let HubCmd::Binding { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubBindingCmd::Create {
            command: HubBindingCreateCmd::Plan(crate::cli::HubBindingCreatePlanArgs {
                stable_id: Some(ref stable_id),
                bucket_binding: Some(ref binding),
                org: None,
                ..
            })
        } if stable_id == "storage-binding:worker-objects" && binding == "REGISTRY_BUCKET"
    ));
}

#[test]
fn binding_list_accepts_instance_scope_without_an_organization() {
    let list = parse_cli([
        "aos",
        "hub",
        "binding",
        "list",
        "--hub",
        "https://aos.example",
    ])
    .unwrap();
    let HubCmd::Binding { command } = hub_command(list) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(*command, HubBindingCmd::List { org: None, .. }));

    let create = parse_cli([
        "aos",
        "hub",
        "binding",
        "create",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "binding-fs-1",
        "--name",
        "native-storage",
        "--kind",
        "local-fs",
        "--root",
        "/var/lib/aos-hub/storage",
    ])
    .unwrap();
    let HubCmd::Binding { command } = hub_command(create) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubBindingCmd::Create {
            command: HubBindingCreateCmd::Plan(crate::cli::HubBindingCreatePlanArgs { org: None, .. })
        }
    ));
}

#[test]
fn direct_route_accepts_exact_gateway_generation() {
    let cli = parse_cli([
        "aos",
        "hub",
        "route",
        "add",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "route-direct-1",
        "cache:andyl/main",
        "--endpoint",
        "cache.example@3",
        "--mode",
        "direct",
        "--placement",
        "primary",
        "--gateway",
        "r2-public@7",
        "--serves",
        "cache",
    ])
    .unwrap();
    let HubCmd::Route { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubRouteCmd::Add {
            command: HubRouteAddCmd::Plan(crate::cli::HubRouteAddPlanArgs { .. })
        }
    ));
}

#[test]
fn route_accepts_oci_capability() {
    let cli = parse_cli([
        "aos",
        "hub",
        "route",
        "add",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "route-oci-1",
        "registry:andyl/main",
        "--endpoint",
        "registry.example@3",
        "--mode",
        "hub-proxy",
        "--placement",
        "primary",
        "--serves",
        "oci",
    ])
    .unwrap();
    let HubCmd::Route { command } = hub_command(cli) else {
        panic!("expected route add plan command");
    };
    let HubRouteCmd::Add {
        command: HubRouteAddCmd::Plan(crate::cli::HubRouteAddPlanArgs { spec, .. }),
    } = *command
    else {
        panic!("expected route add plan command");
    };
    assert_eq!(spec.serves, vec!["oci"]);
}

#[test]
fn route_advertisement_requires_a_typed_surface() {
    let cli = parse_cli([
        "aos",
        "hub",
        "route",
        "canonical",
        "plan",
        "registry:andyl/main",
        "route:public",
        "--audience",
        "nix_cache",
        "--idempotency-key",
        "route-canonical-1",
    ])
    .unwrap();
    let HubCmd::Route { command } = hub_command(cli) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubRouteCmd::Canonical {
            command: HubRouteCanonicalCmd::Plan(crate::cli::HubRouteCanonicalPlanArgs {
                ref surface_ref,
                ref route,
                ref audience,
                ..
            })
        } if surface_ref == "registry:andyl/main"
            && route == "route:public"
            && audience == "nix_cache"
    ));
}

#[test]
fn boundary_activation_requires_an_explicit_default_choice() {
    assert!(
        parse_cli([
            "aos",
            "hub",
            "network-policy",
            "revision",
            "activate",
            "plan",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "boundary-activate-1",
            "corp@2",
            "--mode",
            "overlap",
        ])
        .is_err()
    );
    let parsed = parse_cli([
        "aos",
        "hub",
        "network-policy",
        "revision",
        "activate",
        "plan",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "boundary-activate-1",
        "corp@2",
        "--mode",
        "overlap",
        "--default-for-new-plans",
        "yes",
    ])
    .unwrap();
    let HubCmd::NetworkPolicy { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubNetworkPolicyCmd::Revision {
            command: HubNetworkPolicyRevisionCmd::Activate {
                command: HubNetworkPolicyRevisionActivateCmd::Plan(
                    crate::cli::HubNetworkPolicyRevisionActivatePlanArgs { .. }
                )
            }
        }
    ));
}

#[test]
fn cache_retention_is_independent_from_consumer_publication() {
    let parsed = parse_cli([
        "aos",
        "hub",
        "cache",
        "retention",
        "set",
        "plan",
        "nix",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "retention-set-1",
        "--registry",
        "andyl/main",
        "--recent-releases",
        "5",
    ])
    .unwrap();
    let HubCmd::Cache { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubCacheCmd::Retention {
            command: HubCacheRetentionCmd::Set {
                command: HubCacheRetentionSetCmd::Plan(
                    crate::cli::HubCacheRetentionSetPlanArgs { .. }
                )
            }
        }
    ));
}

#[test]
fn binary_cache_definition_has_plan_apply_crud() {
    let parsed = parse_cli([
        "aos",
        "hub",
        "cache",
        "create",
        "plan",
        "andyl/nix",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "cache-create-1",
        "--name",
        "Nix cache",
        "--visibility",
        "private",
    ])
    .unwrap();
    let HubCmd::Cache { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubCacheCmd::Create {
            command: HubCacheCreateCmd::Plan(crate::cli::HubCacheCreatePlanArgs { .. })
        }
    ));
}

#[test]
fn cache_gc_supports_plan_plan_show_and_sealed_apply() {
    let planned = parse_cli([
        "aos",
        "hub",
        "cache",
        "gc",
        "plan",
        "andyl/nix",
        "--idempotency-key",
        "gc-plan-1",
    ])
    .unwrap();
    let HubCmd::Cache { command } = hub_command(planned) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubCacheCmd::Gc {
            command: HubCacheGcCmd::Plan {
                cache: Some(ref cache),
                idempotency_key: Some(ref key),
                command: None,
                ..
            }
        } if cache == "andyl/nix" && key == "gc-plan-1"
    ));

    let shown = parse_cli([
        "aos",
        "hub",
        "cache",
        "gc",
        "plan",
        "show",
        "andyl/nix",
        "plan-42",
    ])
    .unwrap();
    let HubCmd::Cache { command } = hub_command(shown) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubCacheCmd::Gc {
            command: HubCacheGcCmd::Plan {
                command: Some(HubCacheGcPlanCmd::Show {
                    ref cache,
                    ref plan_id,
                    ..
                }),
                ..
            }
        } if cache == "andyl/nix" && plan_id == "plan-42"
    ));

    parse_cli([
        "aos",
        "hub",
        "cache",
        "gc",
        "apply",
        "--plan-id",
        "plan-42",
        "--confirm-hash",
        "sha256:abc",
        "--idempotency-key",
        "gc-apply-1",
        "--yes",
        "--wait",
    ])
    .unwrap();
}

#[test]
fn registry_cache_stack_accepts_one_typed_source() {
    let parsed = parse_cli([
        "aos",
        "hub",
        "registry",
        "cache-stack",
        "add",
        "plan",
        "andyl/main",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "stack-add-1",
        "--cache",
        "nix",
        "--before",
        "cache-entry-2",
    ])
    .unwrap();
    let HubCmd::Registry { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubRegistryCmd::CacheStack {
            command: HubRegistryCacheStackCmd::Add {
                command: HubRegistryCacheStackAddCmd::Plan(
                    crate::cli::HubRegistryCacheStackAddPlanArgs { .. }
                )
            }
        }
    ));
    assert!(
        parse_cli([
            "aos",
            "hub",
            "registry",
            "cache-stack",
            "add",
            "plan",
            "andyl/main",
            "--hub",
            "https://aos.example",
            "--idempotency-key",
            "stack-add-2",
            "--cache",
            "nix",
            "--url",
            "https://cache.example",
        ])
        .is_err()
    );
}

#[test]
fn profile_and_pin_resolution_template_commands_parse() {
    assert!(matches!(
        hub_command(parse_cli(["aos", "hub", "profile", "list"]).unwrap()),
        HubCmd::Profile {
            command: HubProfileCmd::List
        }
    ));
    assert!(matches!(
        hub_command(parse_cli(["aos", "hub", "profile", "show"]).unwrap()),
        HubCmd::Profile {
            command: HubProfileCmd::Show { origin: None }
        }
    ));
    assert!(matches!(
        hub_command(parse_cli(["aos", "hub", "profile", "use", "https://hub.staging.example"]).unwrap()),
        HubCmd::Profile {
            command: HubProfileCmd::Use { ref origin }
        } if origin == "https://hub.staging.example"
    ));
    assert!(matches!(
        hub_command(parse_cli(["aos", "hub", "profile", "remove", "https://hub.staging.example"]).unwrap()),
        HubCmd::Profile {
            command: HubProfileCmd::Remove { ref origin }
        } if origin == "https://hub.staging.example"
    ));
    assert!(matches!(
        hub_command(parse_cli(["aos", "hub", "pin-resolution", "template"]).unwrap()),
        HubCmd::PinResolution {
            command: HubPinResolutionCmd::Template
        }
    ));
}

#[test]
fn org_audit_list_requires_org_or_explicit_scope() {
    assert!(parse_cli(["aos", "hub", "org", "audit", "list"]).is_err());
    let HubCmd::Org { command } =
        hub_command(parse_cli(["aos", "hub", "org", "audit", "list", "andyl"]).unwrap())
    else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOrgCmd::Audit {
            command: HubAuditCmd::List {
                org: Some(ref org),
                scope: None,
                ..
            }
        } if org == "andyl"
    ));
    let HubCmd::Org { command } = hub_command(
        parse_cli(["aos", "hub", "org", "audit", "list", "--scope", "instance"]).unwrap(),
    ) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOrgCmd::Audit {
            command: HubAuditCmd::List {
                org: None,
                scope: Some(ref scope),
                ..
            }
        } if scope == "instance"
    ));
}

#[test]
fn status_is_a_hidden_alias_for_show_on_domain_endpoint_and_network_policy() {
    let HubCmd::Domain { command } =
        hub_command(parse_cli(["aos", "hub", "domain", "status", "cdn.example"]).unwrap())
    else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubDomainCmd::Show { ref hostname, .. } if hostname == "cdn.example"
    ));
    let HubCmd::Endpoint { command } =
        hub_command(parse_cli(["aos", "hub", "endpoint", "status", "endpoint:1"]).unwrap())
    else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubEndpointCmd::Show { ref endpoint, .. } if endpoint == "endpoint:1"
    ));
    let HubCmd::NetworkPolicy { command } =
        hub_command(parse_cli(["aos", "hub", "network-policy", "status", "corp"]).unwrap())
    else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubNetworkPolicyCmd::Show { ref boundary, .. } if boundary == "corp"
    ));
}

#[test]
fn legacy_cache_commands_are_removed_at_the_parser_boundary() {
    for removed in [
        "link",
        "unlink",
        "change-storage",
        "gc-policy",
        "pin",
        "unpin",
    ] {
        assert!(
            parse_cli([
                "aos",
                "hub",
                "cache",
                removed,
                "nix",
                "--hub",
                "https://aos.example",
            ])
            .is_err(),
            "legacy cache command unexpectedly parsed: {removed}"
        );
    }
}

#[test]
fn access_tokens_are_scope_owned_and_registry_token_nesting_is_removed() {
    let parsed = parse_cli([
        "aos",
        "hub",
        "access-token",
        "issue",
        "plan",
        "registry:0123456789abcdef0123456789abcdef",
        "--hub",
        "https://aos.example",
        "--owner",
        "service_account:andyl/publisher",
        "--permission",
        "publish",
        "--comment",
        "release publisher",
        "--idempotency-key",
        "plan-release-publisher",
    ])
    .unwrap();
    let HubCmd::AccessToken { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubAccessTokenCmd::Issue {
            command: HubAccessTokenIssueCmd::Plan { .. }
        }
    ));
    assert!(parse_cli(["aos", "hub", "registry", "token"]).is_err());
}

#[test]
fn service_accounts_expose_inventory_and_reviewed_lifecycle_commands() {
    let parsed = parse_cli([
        "aos",
        "hub",
        "org",
        "service-account",
        "update",
        "plan",
        "andyl",
        "publisher",
        "--new-name",
        "release-publisher",
        "--if-version",
        "sha256:0123456789abcdef",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "rename-release-publisher",
    ])
    .unwrap();
    let HubCmd::Org { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOrgCmd::ServiceAccount {
            command: HubServiceAccountCmd::Update {
                command: HubServiceAccountUpdateCmd::Plan { .. }
            }
        }
    ));

    for command in ["list", "show", "create", "update", "delete"] {
        assert!(
            parse_cli(["aos", "hub", "service-account", command]).is_err(),
            "top-level service-account command unexpectedly parsed: {command}"
        );
    }
}

#[test]
fn invitations_are_organization_scoped_and_reviewed() {
    let parsed = parse_cli([
        "aos",
        "hub",
        "org",
        "invitation",
        "create",
        "plan",
        "andyl",
        "new.member@example.test",
        "--scope",
        "org:0123456789abcdef0123456789abcdef",
        "--role",
        "developer",
        "--hub",
        "https://aos.example",
        "--idempotency-key",
        "invite-new-member",
    ])
    .unwrap();
    let HubCmd::Org { command } = hub_command(parsed) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOrgCmd::Invitation {
            command: HubInvitationCmd::Create {
                command: HubInvitationCreateCmd::Plan { .. }
            }
        }
    ));
    assert!(parse_cli(["aos", "hub", "invitation", "list"]).is_err());
}

#[test]
fn organization_sso_has_separate_provider_and_domain_resources() {
    let provider = parse_cli([
        "aos",
        "hub",
        "org",
        "identity-provider",
        "set",
        "plan",
        "andyl",
        "--issuer",
        "https://idp.example.test",
        "--authorization-endpoint",
        "https://idp.example.test/authorize",
        "--token-endpoint",
        "https://idp.example.test/token",
        "--jwks-uri",
        "https://idp.example.test/jwks",
        "--client-id",
        "hub",
        "--if-version",
        "absent",
        "--idempotency-key",
        "plan-idp",
    ])
    .unwrap();
    let HubCmd::Org { command } = hub_command(provider) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOrgCmd::IdentityProvider {
            command: HubIdentityProviderCmd::Set { ref command }
        } if matches!(command.as_ref(), HubIdentityProviderSetCmd::Plan(..))
    ));

    let domain = parse_cli([
        "aos",
        "hub",
        "org",
        "domain",
        "verify",
        "plan",
        "andyl",
        "login.example.test",
        "--if-version",
        "1",
        "--idempotency-key",
        "plan-domain-verify",
    ])
    .unwrap();
    let HubCmd::Org { command } = hub_command(domain) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOrgCmd::Domain {
            command: HubOrganizationDomainCmd::Verify {
                command: HubOrganizationDomainVerifyCmd::Plan { .. }
            }
        }
    ));
    assert!(parse_cli(["aos", "hub", "org", "sso"]).is_err());
}

#[test]
fn operation_inventory_requires_one_explicit_selector() {
    let target = parse_cli([
        "aos",
        "hub",
        "operation",
        "list",
        "--target",
        "registry:andyl/main",
    ])
    .unwrap();
    let HubCmd::Operation { command } = hub_command(target) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOperationCmd::List {
            target: Some(_),
            scope: None,
            ..
        }
    ));

    let scope = parse_cli([
        "aos",
        "hub",
        "operation",
        "list",
        "--scope",
        "org:0123456789abcdef0123456789abcdef",
    ])
    .unwrap();
    let HubCmd::Operation { command } = hub_command(scope) else {
        panic!("unexpected command shape");
    };
    assert!(matches!(
        *command,
        HubOperationCmd::List {
            target: None,
            scope: Some(_),
            ..
        }
    ));

    assert!(parse_cli(["aos", "hub", "operation", "list", "registry:andyl/main"]).is_err());
    assert!(
        parse_cli([
            "aos",
            "hub",
            "operation",
            "list",
            "--target",
            "registry:andyl/main",
            "--scope",
            "instance",
        ])
        .is_err()
    );
}

#[test]
fn owner_scoped_families_have_no_top_level_aliases() {
    for removed in [
        "project", "audit", "webhook", "identity", "package", "channel", "publish", "config",
    ] {
        let error = parse_cli(["aos", "hub", removed])
            .err()
            .expect("removed top-level family must be rejected");
        assert!(
            error.to_string().contains("unrecognized subcommand"),
            "removed top-level family unexpectedly parsed: {removed}"
        );
    }

    parse_cli([
        "aos",
        "hub",
        "org",
        "project",
        "list",
        "--hub",
        "https://aos.example",
        "andyl",
    ])
    .unwrap();
    parse_cli([
        "aos",
        "hub",
        "registry",
        "package",
        "list",
        "--hub",
        "https://aos.example",
        "andyl/main",
    ])
    .unwrap();
}

#[test]
fn direct_upload_flags_are_scoped_to_upload_and_release_commands() {
    assert!(
        parse_cli([
            "aos",
            "hub",
            "whoami",
            "--hub",
            "https://aos.example",
            "--direct-provider-policy",
            "preferred",
        ])
        .is_err(),
        "direct-upload flags must not leak onto non-upload commands"
    );

    parse_cli([
        "aos",
        "hub",
        "registry",
        "publish",
        "upload",
        "--hub",
        "https://aos.example",
        "--root",
        "/tmp/surface",
        "andyl/main",
        "--direct-provider-policy",
        "preferred",
        "--new-direct-upload-run",
    ])
    .unwrap();

    parse_cli([
        "aos",
        "maintain",
        "release",
        "advance",
        "--to",
        "staging",
        "--direct-provider-policy",
        "required",
    ])
    .unwrap();
}

#[test]
fn parity_profile_setup_and_doctor_commands_parse() {
    for argv in [
        vec!["aos", "hub", "profile", "list"],
        vec!["aos", "hub", "profile", "show"],
        vec!["aos", "hub", "profile", "use", "https://hub.example"],
        vec!["aos", "hub", "profile", "remove", "https://hub.example"],
        vec!["aos", "hub", "logout", "--local"],
        vec!["aos", "hub", "doctor", "--hub", "https://hub.example"],
        vec![
            "aos",
            "hub",
            "setup",
            "plan",
            "-f",
            "hub.toml",
            "--hub",
            "https://hub.example",
        ],
        vec![
            "aos",
            "hub",
            "setup",
            "apply",
            "-f",
            "hub.toml",
            "--hub",
            "https://hub.example",
        ],
        vec![
            "aos",
            "hub",
            "org",
            "member",
            "list",
            "--scope",
            "org:andyl",
            "--principal-kind",
            "user",
        ],
        vec!["aos", "hub", "org", "audit", "list", "--scope", "instance"],
        vec!["aos", "hub", "org", "audit", "list", "andyl"],
        vec!["aos", "hub", "storage-authority", "show", "primary"],
        vec![
            "aos",
            "hub",
            "registry",
            "metadata",
            "show",
            "andyl/main",
        ],
        vec![
            "aos",
            "hub",
            "registry",
            "metadata",
            "update",
            "plan",
            "andyl/main",
            "--name",
            "Main Registry",
            "--if-version",
            "deadbeef",
            "--idempotency-key",
            "k1",
        ],
        vec![
            "aos",
            "hub",
            "registry",
            "metadata",
            "update",
            "apply",
            "--plan-id",
            "p1",
            "--confirm-hash",
            "h1",
            "--idempotency-key",
            "k1",
        ],
        vec![
            "aos",
            "hub",
            "cache",
            "objects",
            "search",
            "andyl/cache",
            "--query",
            "glibc",
        ],
        vec![
            "aos",
            "hub",
            "placement",
            "write-authority",
            "show",
            "registry:andyl/main",
        ],
        vec![
            "aos",
            "hub",
            "placement",
            "write-authority",
            "remove",
            "plan",
            "registry:andyl/main",
            "--if-version",
            "7",
            "--idempotency-key",
            "k1",
        ],
        vec![
            "aos",
            "hub",
            "placement",
            "write-authority",
            "remove",
            "apply",
            "--plan-id",
            "p1",
            "--confirm-hash",
            "h1",
            "--idempotency-key",
            "k1",
        ],
        vec![
            "aos",
            "hub",
            "docs",
            "reporter",
            "configure",
            "plan",
            "--registry",
            "andyl/main",
            "--deployment",
            "prod",
            "--principal-kind",
            "service_account",
            "--principal",
            "andyl/reporter",
            "--idempotency-key",
            "k1",
        ],
        vec![
            "aos",
            "hub",
            "docs",
            "reporter",
            "configure",
            "apply",
            "--plan-id",
            "p1",
            "--confirm-hash",
            "h1",
            "--idempotency-key",
            "k1",
        ],
        vec![
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "apply",
            "--plan-id",
            "p1",
            "--confirm-hash",
            "h1",
            "--idempotency-key",
            "k1",
            "--wait",
            "--timeout",
            "2m",
        ],
    ] {
        parse_cli(argv.clone()).unwrap_or_else(|err| {
            panic!("failed to parse parity command {argv:?}: {err}")
        });
    }
}
