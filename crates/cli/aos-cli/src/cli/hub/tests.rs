//! Parser tests for the `aos hub` CLI command surface.

use clap::Parser as _;

use crate::cli::{
    Cli, Commands, HubAuditCmd, HubBindingCmd, HubBindingCreateCmd, HubCacheCmd, HubCacheGcCmd,
    HubCacheGcPlanCmd, HubCmd, HubDomainCmd, HubEndpointCmd, HubNetworkPolicyCmd, HubOperationCmd,
    HubOrgCmd, HubPinResolutionCmd, HubPlacementAddCmd, HubPlacementCmd,
    HubPlacementDrainCancelCmd, HubPlacementDrainCmd, HubProfileCmd, HubRouteAddCmd,
    HubRouteCanonicalCmd, HubRouteCmd, HubSurfaceCmd,
};

fn parse_str(args: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("aos").chain(args.split_whitespace()))
}

fn parse_slice(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("aos").chain(args.iter().copied()))
}

fn hub_cmd(cli: Cli) -> HubCmd {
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
        .spawn(|| parse_str("hub placement list --hub https://aos.example registry:andyl/main"))
        .expect("small-stack test thread must start")
        .join()
        .expect("small-stack test thread must complete")
        .expect("hub placement list must parse on the bounded test stack");
    assert!(matches!(hub_cmd(parsed), HubCmd::Placement { .. }));
}

#[test]
fn hub_command_families_accept_valid_invocations() {
    let accepted = [
        // Sealed plan & apply across placements, retention, org, mirror, cache GC
        "hub placement remove plan --hub https://aos.example --idempotency-key remove-cold-1 cache:andyl/nix cold --if-version 7",
        "hub placement remove apply --hub https://aos.example --plan-id plan-1 --confirm-hash sha256:abc --idempotency-key apply-1 --yes",
        "hub cache retention set apply --hub https://aos.example --plan-id plan-1 --confirm-hash sha256:abc --idempotency-key apply-1 --yes",
        "hub org update apply --hub https://aos.example --plan-id plan-1 --confirm-hash sha256:abc --idempotency-key apply-1 --yes",
        "hub registry mirror set apply --hub https://aos.example --plan-id plan-1 --confirm-hash sha256:abc --idempotency-key apply-1 --yes",
        "hub placement drain plan cache:andyl/nix cold --if-version 7 --idempotency-key drain-plan-1",
        "hub binding create plan --hub https://aos.example --idempotency-key binding-fs-1 --name native-storage --kind local-fs --root /var/lib/aos-hub/storage",
        "hub route add plan --hub https://aos.example --idempotency-key route-direct-1 cache:andyl/main --endpoint cache.example@3 --mode direct --placement primary --gateway r2-public@7 --serves cache",
        "hub network-policy revision activate plan --hub https://aos.example --idempotency-key boundary-activate-1 corp@2 --mode overlap --default-for-new-plans yes",
        "hub cache retention set plan nix --hub https://aos.example --idempotency-key retention-set-1 --registry andyl/main --recent-releases 5",
        "hub cache gc apply --plan-id plan-42 --confirm-hash sha256:abc --idempotency-key gc-apply-1 --yes --wait",
        "hub registry cache-stack add plan andyl/main --hub https://aos.example --idempotency-key stack-add-1 --cache nix --before cache-entry-2",
        "hub org service-account update plan andyl publisher --new-name release-publisher --if-version sha256:0123456789abcdef --hub https://aos.example --idempotency-key rename-release-publisher",
        "hub org invitation create plan andyl new.member@example.test --scope org:0123456789abcdef0123456789abcdef --role developer --hub https://aos.example --idempotency-key invite-new-member",
        "hub org identity-provider set plan andyl --issuer https://idp.example.test --authorization-endpoint https://idp.example.test/authorize --token-endpoint https://idp.example.test/token --jwks-uri https://idp.example.test/jwks --client-id hub --if-version absent --idempotency-key plan-idp",
        "hub org domain verify plan andyl login.example.test --if-version 1 --idempotency-key plan-domain-verify",
        "hub org project list --hub https://aos.example andyl",
        "hub registry package list --hub https://aos.example andyl/main",
        // Direct-upload flags on upload and release commands
        "hub registry publish upload --hub https://aos.example --root /tmp/surface andyl/main --direct-provider-policy /tmp/policy.json",
        "hub registry publish upload --hub https://aos.example --root /tmp/surface andyl/main --direct-upload-journal /tmp/journal.sqlite",
        "maintain release advance --to staging --direct-provider-policy /tmp/policy.json",
        "cache push --to https://cache.example --direct-provider-policy /tmp/policy.json",
        "cache prefetch --to https://cache.example --direct-provider-policy /tmp/policy.json",
        // Parity profile, setup, doctor, metadata, objects, write-authority, docs, container GC
        "hub logout --local",
        "hub doctor --hub https://hub.example",
        "hub setup plan -f hub.toml --hub https://hub.example",
        "hub setup apply -f hub.toml --hub https://hub.example",
        "hub org member list --scope org:andyl --principal-kind user",
        "hub storage-authority show primary",
        "hub registry metadata show andyl/main",
        "hub registry metadata update apply --plan-id p1 --confirm-hash h1 --idempotency-key k1",
        "hub cache objects search andyl/cache --query glibc",
        "hub placement write-authority show registry:andyl/main",
        "hub placement write-authority remove plan registry:andyl/main --if-version 7 --idempotency-key k1",
        "hub placement write-authority remove apply --plan-id p1 --confirm-hash h1 --idempotency-key k1",
        "hub docs reporter configure plan --registry andyl/main --deployment prod --principal-kind service_account --principal andyl/reporter --idempotency-key k1",
        "hub docs reporter configure apply --plan-id p1 --confirm-hash h1 --idempotency-key k1",
        "hub registry container gc apply --plan-id p1 --confirm-hash h1 --idempotency-key k1 --wait --timeout 2m",
    ];
    for cmd in accepted {
        parse_str(cmd).unwrap_or_else(|err| panic!("expected `{cmd}` to parse: {err}"));
    }

    // Invocations with embedded spaces inside flag values
    let spaced: &[&[&str]] = &[
        &[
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
        ],
        &[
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
        ],
        &[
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
    ];
    for argv in spaced {
        parse_slice(argv).unwrap_or_else(|err| panic!("expected `{argv:?}` to parse: {err}"));
    }
}

#[test]
fn hub_command_families_reject_invalid_conflicting_and_removed_invocations() {
    let rejected = [
        // Unsupported access class
        "hub surface explain cache:andyl/nix --url https://cache.example --access-class smtp",
        // Plan vs apply sealing
        "hub placement remove plan --hub https://aos.example cache:andyl/nix cold --if-version 7 --idempotency-key plan-1 --yes",
        "hub placement remove apply --hub https://aos.example cache:andyl/nix cold --plan-id plan-1 --confirm-hash sha256:abc --idempotency-key apply-1 --yes",
        // Missing required flags
        "hub placement promotion cancel plan cache:andyl/nix --idempotency-key promo-cancel-1",
        "hub network-policy revision activate plan --hub https://aos.example --idempotency-key boundary-activate-1 corp@2 --mode overlap",
        "hub org audit list",
        // Mutually exclusive flags
        "hub registry cache-stack add plan andyl/main --hub https://aos.example --idempotency-key stack-add-2 --cache nix --url https://cache.example",
        "hub operation list registry:andyl/main",
        "hub operation list --target registry:andyl/main --scope instance",
        // Direct-upload flags must not leak onto non-upload or read-only commands
        "hub whoami --hub https://aos.example --direct-provider-policy /tmp/policy.json",
        "cache pull --from https://cache.example --direct-provider-policy /tmp/policy.json",
        "cache pull --from https://cache.example --direct-upload-journal /tmp/journal.sqlite",
        "cache list --from https://cache.example --direct-provider-policy /tmp/policy.json",
        "cache list --from https://cache.example --direct-upload-journal /tmp/journal.sqlite",
        // Removed --new-direct-upload-run flag must be rejected on all upload commands
        "hub registry publish upload --hub https://aos.example --root /tmp/surface andyl/main --new-direct-upload-run",
        "maintain release advance --to staging --new-direct-upload-run",
        "cache push --to https://cache.example --new-direct-upload-run",
        "container push ./image registry.example/app:latest --new-direct-upload-run",
        // Removed / migrated commands
        "hub storage-binding list --hub https://aos.example --org andyl",
        "hub registry token",
        "hub invitation list",
        "hub org sso",
        "hub service-account list",
        "hub service-account show",
        "hub service-account create",
        "hub service-account update",
        "hub service-account delete",
        "hub cache link nix --hub https://aos.example",
        "hub cache unlink nix --hub https://aos.example",
        "hub cache change-storage nix --hub https://aos.example",
        "hub cache gc-policy nix --hub https://aos.example",
        "hub cache pin nix --hub https://aos.example",
        "hub cache unpin nix --hub https://aos.example",
    ];
    for cmd in rejected {
        assert!(parse_str(cmd).is_err(), "expected `{cmd}` to be rejected");
    }

    for removed in [
        "project", "audit", "webhook", "identity", "package", "channel", "publish", "config",
    ] {
        let error = parse_slice(&["hub", removed])
            .err()
            .expect("removed top-level family must be rejected");
        assert!(
            error.to_string().contains("unrecognized subcommand"),
            "removed top-level family unexpectedly parsed: {removed}"
        );
    }
}

#[test]
fn hub_parsed_field_and_alias_contracts_hold() {
    // Placement list & global --json flag + placement add/drain-cancel fields
    let cli =
        parse_str("hub placement list --hub https://aos.example registry:andyl/main").unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Placement { command } if matches!(
            *command,
            HubPlacementCmd::List { ref access, ref surface, .. }
                if access.hub.as_deref() == Some("https://aos.example")
                    && access.token.is_none()
                    && surface == "registry:andyl/main"
        )
    ));

    let cli =
        parse_str("--json hub placement show --hub https://aos.example cache:andyl/nix primary")
            .unwrap();
    assert!(cli.json);
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Placement { command } if matches!(
            *command,
            HubPlacementCmd::Show { ref surface, ref name, .. }
                if surface == "cache:andyl/nix" && name == "primary"
        )
    ));

    let cli = parse_str(
        "hub placement add plan --hub https://aos.example --idempotency-key placement-add-1 \
         registry:andyl/main replica-west --binding west --prefix registries/main \
         --kind complete --read enabled --read-order 20",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Placement { command } if matches!(
            *command,
            HubPlacementCmd::Add {
                command: HubPlacementAddCmd::Plan(ref args)
            } if args.surface == "registry:andyl/main"
                && args.name == "replica-west"
                && args.kind == "complete"
                && args.read.as_deref() == Some("enabled")
        )
    ));

    let cli = parse_str(
        "hub placement drain cancel plan --hub https://aos.example cache:andyl/nix cold \
         --if-version 7 --idempotency-key drain-cancel-plan-1",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Placement { command } if matches!(
            *command,
            HubPlacementCmd::Drain {
                command: HubPlacementDrainCmd::Cancel {
                    command: HubPlacementDrainCancelCmd::Plan(ref args)
                }
            } if args.surface == "cache:andyl/nix" && args.name == "cold"
        )
    ));

    // Surface explain, binding R2/instance scope, route OCI/canonical, cache GC plan/show
    let cli = parse_str(
        "hub surface explain cache:andyl/nix --url https://cache.example/nar/object.nar.zst \
         --access-class nix_cache",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Surface { command }
            if matches!(*command, HubSurfaceCmd::Explain { ref access_class, .. } if access_class == "nix_cache")
    ));

    let cli = parse_str("hub binding list --hub https://aos.example").unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Binding { command } if matches!(*command, HubBindingCmd::List { org: None, .. })
    ));

    let cli = parse_str(
        "hub binding create plan --hub https://aos.example --idempotency-key binding-r2-1 \
         --name worker-objects --stable-id storage-binding:worker-objects --kind deployment-r2 \
         --bucket-binding REGISTRY_BUCKET",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Binding { command } if matches!(
            *command,
            HubBindingCmd::Create { command: HubBindingCreateCmd::Plan(ref args) }
                if args.stable_id.as_deref() == Some("storage-binding:worker-objects")
                    && args.bucket_binding.as_deref() == Some("REGISTRY_BUCKET")
                    && args.org.is_none()
        )
    ));

    let cli = parse_str(
        "hub route add plan --hub https://aos.example --idempotency-key route-oci-1 \
         registry:andyl/main --endpoint registry.example@3 --mode hub-proxy \
         --placement primary --serves oci",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Route { command } if matches!(
            *command,
            HubRouteCmd::Add { command: HubRouteAddCmd::Plan(ref args) }
                if args.spec.serves == vec!["oci"]
        )
    ));

    let cli = parse_str(
        "hub route canonical plan registry:andyl/main route:public --audience nix_cache \
         --idempotency-key route-canonical-1",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Route { command } if matches!(
            *command,
            HubRouteCmd::Canonical { command: HubRouteCanonicalCmd::Plan(ref args) }
                if args.surface_ref == "registry:andyl/main"
                    && args.route == "route:public"
                    && args.audience == "nix_cache"
        )
    ));

    let cli = parse_str("hub cache gc plan andyl/nix --idempotency-key gc-plan-1").unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Cache { command } if matches!(
            *command,
            HubCacheCmd::Gc {
                command: HubCacheGcCmd::Plan {
                    cache: Some(ref c),
                    idempotency_key: Some(ref k),
                    command: None,
                    ..
                }
            } if c == "andyl/nix" && k == "gc-plan-1"
        )
    ));

    let cli = parse_str("hub cache gc plan andyl/nix").unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Cache { command } if matches!(
            *command,
            HubCacheCmd::Gc {
                command: HubCacheGcCmd::Plan {
                    cache: Some(ref c),
                    idempotency_key: None,
                    command: None,
                    ..
                }
            } if c == "andyl/nix"
        )
    ));

    let cli = parse_str(
        "hub placement remove plan --hub https://aos.example cache:andyl/nix cold --if-version 7",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Placement { command } if matches!(
            *command,
            HubPlacementCmd::Remove {
                command: crate::cli::HubPlacementRemoveCmd::Plan(ref args)
            } if args.request.idempotency_key.is_none()
        )
    ));

    let cli = parse_str(
        "hub placement remove apply --hub https://aos.example --plan-id plan-1 --confirm-hash sha256:abc --yes",
    )
    .unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Placement { command } if matches!(
            *command,
            HubPlacementCmd::Remove {
                command: crate::cli::HubPlacementRemoveCmd::Apply(ref args)
            } if args.idempotency_key.is_none()
                && args.resolved_idempotency_key() == args.resolved_idempotency_key()
        )
    ));

    let cli = parse_str("hub cache gc plan show andyl/nix plan-42").unwrap();
    assert!(matches!(
        hub_cmd(cli),
        HubCmd::Cache { command } if matches!(
            *command,
            HubCacheCmd::Gc {
                command: HubCacheGcCmd::Plan {
                    command: Some(HubCacheGcPlanCmd::Show { ref cache, ref plan_id, .. }),
                    ..
                }
            } if cache == "andyl/nix" && plan_id == "plan-42"
        )
    ));

    // Profiles, pin-resolution, audit, operation selectors, and hidden `status` -> `show` aliases
    assert!(matches!(
        hub_cmd(parse_str("hub profile list").unwrap()),
        HubCmd::Profile {
            command: HubProfileCmd::List
        }
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub profile show").unwrap()),
        HubCmd::Profile {
            command: HubProfileCmd::Show { origin: None }
        }
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub profile use https://hub.staging.example").unwrap()),
        HubCmd::Profile { command: HubProfileCmd::Use { ref origin } }
            if origin == "https://hub.staging.example"
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub profile remove https://hub.staging.example").unwrap()),
        HubCmd::Profile { command: HubProfileCmd::Remove { ref origin } }
            if origin == "https://hub.staging.example"
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub pin-resolution template").unwrap()),
        HubCmd::PinResolution {
            command: HubPinResolutionCmd::Template
        }
    ));

    assert!(matches!(
        hub_cmd(parse_str("hub org audit list andyl").unwrap()),
        HubCmd::Org { command } if matches!(
            *command,
            HubOrgCmd::Audit { command: HubAuditCmd::List { org: Some(ref o), scope: None, .. } }
                if o == "andyl"
        )
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub org audit list --scope instance").unwrap()),
        HubCmd::Org { command } if matches!(
            *command,
            HubOrgCmd::Audit { command: HubAuditCmd::List { org: None, scope: Some(ref s), .. } }
                if s == "instance"
        )
    ));

    assert!(matches!(
        hub_cmd(parse_str("hub operation list --target registry:andyl/main").unwrap()),
        HubCmd::Operation { command }
            if matches!(*command, HubOperationCmd::List { target: Some(_), scope: None, .. })
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub operation list --scope org:0123456789abcdef0123456789abcdef").unwrap()),
        HubCmd::Operation { command }
            if matches!(*command, HubOperationCmd::List { target: None, scope: Some(_), .. })
    ));

    assert!(matches!(
        hub_cmd(parse_str("hub domain status cdn.example").unwrap()),
        HubCmd::Domain { command }
            if matches!(*command, HubDomainCmd::Show { ref hostname, .. } if hostname == "cdn.example")
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub endpoint status endpoint:1").unwrap()),
        HubCmd::Endpoint { command }
            if matches!(*command, HubEndpointCmd::Show { ref endpoint, .. } if endpoint == "endpoint:1")
    ));
    assert!(matches!(
        hub_cmd(parse_str("hub network-policy status corp").unwrap()),
        HubCmd::NetworkPolicy { command }
            if matches!(*command, HubNetworkPolicyCmd::Show { ref boundary, .. } if boundary == "corp")
    ));
}

#[test]
fn direct_upload_journal_flag_is_hidden_from_help_and_new_run_flag_is_absent() {
    use clap::CommandFactory as _;

    let mut root = crate::cli::Cli::command();
    for path in [
        &["hub", "registry", "publish", "upload"][..],
        &["maintain", "release", "advance"][..],
        &["cache", "push"][..],
        &["cache", "prefetch"][..],
        &["container", "push"][..],
    ] {
        let mut current = &mut root;
        for segment in path {
            current = current
                .find_subcommand_mut(segment)
                .unwrap_or_else(|| panic!("missing subcommand segment `{segment}` in {path:?}"));
        }
        let help = current.render_long_help().to_string();
        assert!(
            help.contains("--direct-provider-policy"),
            "expected --direct-provider-policy in help for {path:?}"
        );
        assert!(
            !help.contains("--direct-upload-journal"),
            "expected --direct-upload-journal to be hidden from help for {path:?}"
        );
        assert!(
            !help.contains("--new-direct-upload-run"),
            "expected --new-direct-upload-run to be removed from help for {path:?}"
        );
    }

    for path in [&["cache", "pull"][..], &["cache", "list"][..]] {
        let mut current = &mut root;
        for segment in path {
            current = current
                .find_subcommand_mut(segment)
                .unwrap_or_else(|| panic!("missing subcommand segment `{segment}` in {path:?}"));
        }
        let help = current.render_long_help().to_string();
        assert!(
            !help.contains("--direct-provider-policy"),
            "read-only {path:?} must not expose --direct-provider-policy"
        );
        assert!(
            !help.contains("--direct-upload-journal"),
            "read-only {path:?} must not expose --direct-upload-journal"
        );
    }
}
