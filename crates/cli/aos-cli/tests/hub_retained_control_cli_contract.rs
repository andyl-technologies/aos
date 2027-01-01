//! Parse-contract tests for the production retained-control CLI.

use std::ffi::OsString;

use clap::{Command, CommandFactory, Parser};

use aos_cli::cli::Cli;

fn parse_cli<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    std::thread::Builder::new()
        .name("hub-cli-contract-parser".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || Cli::try_parse_from(args))
        .expect("CLI contract parser thread must start")
        .join()
        .expect("CLI contract parser thread must complete")
}

fn cli_command() -> Command {
    std::thread::Builder::new()
        .name("hub-cli-contract-command".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(Cli::command)
        .expect("CLI contract command thread must start")
        .join()
        .expect("CLI contract command thread must complete")
}

const REVIEWED_ACTION_PATHS: &[&[&str]] = &[
    &["hub", "instance", "identity", "update"],
    &["hub", "instance", "resource-defaults", "update"],
    &["hub", "instance", "branding", "update"],
    &["hub", "org", "service-account", "create"],
    &["hub", "org", "member", "set-role"],
    &["hub", "org", "member", "remove"],
    &["hub", "access-token", "issue"],
    &["hub", "access-token", "retire"],
    &["hub", "signing-key", "enroll"],
    &["hub", "signing-key", "rotate"],
    &["hub", "signing-key", "retire"],
];

fn command_at<'a>(root: &'a Command, path: &[&str]) -> &'a Command {
    let mut command = root;
    for name in path {
        command = command
            .get_subcommands()
            .find(|candidate| candidate.get_name() == *name)
            .unwrap_or_else(|| panic!("missing production command path {}", path.join(" ")));
    }
    command
}

#[test]
fn retained_queries_use_final_resource_scoped_roots() {
    for argv in [
        vec![
            "aos",
            "hub",
            "org",
            "member",
            "show",
            "--hub",
            "https://hub.test",
            "--principal-kind",
            "user",
            "--principal",
            "dev@example.test",
            "--scope",
            "acme",
        ],
        vec![
            "aos",
            "hub",
            "access-token",
            "list",
            "--hub",
            "https://hub.test",
            "registry:acme/main",
        ],
        vec![
            "aos",
            "hub",
            "instance",
            "branding",
            "show",
            "--hub",
            "https://hub.test",
        ],
        vec![
            "aos",
            "hub",
            "signing-key",
            "list",
            "--hub",
            "https://hub.test",
            "--scope",
            "registry:acme/main",
        ],
        vec![
            "aos",
            "hub",
            "signing-key",
            "show",
            "--hub",
            "https://hub.test",
            "--scope",
            "registry:acme/main",
            "release",
        ],
    ] {
        parse_cli(argv).unwrap();
    }

    for legacy in [
        &["aos", "hub", "org", "identity"][..],
        &["aos", "hub", "org", "identity", "grant"],
        &["aos", "hub", "org", "identity", "revoke"],
    ] {
        assert!(parse_cli(legacy.iter().copied()).is_err());
    }

    assert!(parse_cli(["aos", "hub", "instance", "show"]).is_err());
    assert!(parse_cli(["aos", "hub", "instance", "update"]).is_err());
    assert!(parse_cli(["aos", "hub", "signing"]).is_err());
}

#[test]
fn every_retained_mutation_exposes_only_plan_and_apply() {
    let root = cli_command();
    for path in REVIEWED_ACTION_PATHS {
        let names = command_at(&root, path)
            .get_subcommands()
            .map(Command::get_name)
            .collect::<Vec<_>>();
        assert_eq!(names, ["plan", "apply"], "unexpected flow at {path:?}");
    }
}

#[test]
fn planning_accepts_explicit_and_omitted_idempotency_key() {
    let valid = [
        "aos",
        "hub",
        "org",
        "member",
        "set-role",
        "plan",
        "--hub",
        "https://hub.test",
        "--idempotency-key",
        "membership-plan-1",
        "--principal-kind",
        "user",
        "--principal",
        "dev@example.test",
        "--scope",
        "acme",
        "--role",
        "viewer",
        "--if-version",
        "absent",
    ];
    parse_cli(valid).unwrap();

    let without_key = valid
        .into_iter()
        .filter(|argument| !matches!(*argument, "--idempotency-key" | "membership-plan-1"))
        .collect::<Vec<_>>();
    parse_cli(without_key).expect("plan must allow omitting --idempotency-key");
}

#[test]
fn apply_is_sealed_and_requires_plan_confirmation_with_optional_idempotency() {
    let valid = [
        "aos",
        "hub",
        "access-token",
        "issue",
        "apply",
        "--hub",
        "https://hub.test",
        "--plan-id",
        "plan-token-1",
        "--confirm-hash",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--idempotency-key",
        "token-apply-1",
        "--yes",
    ];
    parse_cli(valid).unwrap();

    for missing in ["--plan-id", "--confirm-hash"] {
        let index = valid
            .iter()
            .position(|argument| *argument == missing)
            .expect("fixture flag");
        let mut invalid = valid.to_vec();
        invalid.drain(index..=index + 1);
        assert!(
            parse_cli(invalid).is_err(),
            "apply accepted missing {missing}"
        );
    }

    let without_key = valid
        .into_iter()
        .filter(|argument| !matches!(*argument, "--idempotency-key" | "token-apply-1"))
        .collect::<Vec<_>>();
    parse_cli(without_key).expect("apply must allow omitting --idempotency-key");

    for mutable in ["--owner", "--permission", "--if-version"] {
        let mut invalid = valid.to_vec();
        invalid.extend([mutable, "mutable-value"]);
        assert!(
            parse_cli(invalid).is_err(),
            "apply accepted mutable planning input {mutable}"
        );
    }
}

#[test]
fn token_vocabulary_has_no_mint_rotate_or_revoke_paths() {
    let root = cli_command();
    let token = command_at(&root, &["hub", "access-token"]);
    let names = token
        .get_subcommands()
        .map(Command::get_name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["list", "issue", "retire"]);
}

#[test]
fn signing_usage_combines_exact_read_with_reviewed_mutation() {
    let root = cli_command();
    let usage = command_at(&root, &["hub", "signing-key", "usage"]);
    let names = usage
        .get_subcommands()
        .map(Command::get_name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["show", "plan", "apply"]);
}

const UNIFIED_PLAN_APPLY_ONLY_PATHS: &[&[&str]] = &[
    // Instance
    &["hub", "instance", "oci-route", "add"],
    &["hub", "instance", "oci-route", "update"],
    &["hub", "instance", "oci-route", "remove"],
    &["hub", "instance", "oci-route", "convert"],
    &["hub", "instance", "topology-defaults", "set"],
    &["hub", "instance", "topology-defaults", "clear"],
    // Organization, project, webhook, SSO, invitations, service accounts
    &["hub", "org", "create"],
    &["hub", "org", "update"],
    &["hub", "org", "delete"],
    &["hub", "org", "topology-defaults", "set"],
    &["hub", "org", "topology-defaults", "clear"],
    &["hub", "org", "project", "create"],
    &["hub", "org", "project", "delete"],
    &["hub", "org", "webhook", "create"],
    &["hub", "org", "webhook", "delete"],
    &["hub", "org", "service-account", "update"],
    &["hub", "org", "service-account", "delete"],
    &["hub", "org", "invitation", "create"],
    &["hub", "org", "invitation", "cancel"],
    &["hub", "org", "identity-provider", "set"],
    &["hub", "org", "identity-provider", "remove"],
    &["hub", "org", "domain", "claim"],
    &["hub", "org", "domain", "verify"],
    &["hub", "org", "domain", "release"],
    // Registry, cache stack, mirror, containers
    &["hub", "registry", "create"],
    &["hub", "registry", "update"],
    &["hub", "registry", "delete"],
    &["hub", "registry", "cache-stack", "add"],
    &["hub", "registry", "cache-stack", "move"],
    &["hub", "registry", "cache-stack", "remove"],
    &["hub", "registry", "mirror", "set"],
    &["hub", "registry", "mirror", "remove"],
    &["hub", "registry", "mirror", "sync"],
    &["hub", "registry", "container", "namespace", "enable"],
    &["hub", "registry", "container", "namespace", "disable"],
    &["hub", "registry", "container", "repository", "create"],
    &["hub", "registry", "container", "repository", "update"],
    &["hub", "registry", "container", "repository", "delete"],
    &["hub", "registry", "container", "tag", "set"],
    &["hub", "registry", "container", "tag", "unset"],
    &["hub", "registry", "container", "retention", "set"],
    &["hub", "registry", "container", "gc", "untracked", "repair"],
    // Cache, retention, roots, leases, population, coverage, GC
    &["hub", "cache", "create"],
    &["hub", "cache", "update"],
    &["hub", "cache", "delete"],
    &["hub", "cache", "retention", "set"],
    &["hub", "cache", "retention", "remove"],
    &["hub", "cache", "retention", "refresh"],
    &["hub", "cache", "retention", "refresh-all"],
    &["hub", "cache", "root", "create"],
    &["hub", "cache", "root", "delete"],
    &["hub", "cache", "lease", "renew"],
    &["hub", "cache", "lease", "revoke"],
    &["hub", "cache", "population", "set"],
    &["hub", "cache", "population", "run"],
    &["hub", "cache", "population", "remove"],
    &["hub", "cache", "coverage", "validate"],
    &["hub", "cache", "coverage", "repair"],
    &["hub", "cache", "gc", "policy", "set"],
    &["hub", "cache", "gc", "first-sweep"],
    &["hub", "cache", "gc", "jobs", "retry"],
    &["hub", "cache", "gc", "jobs", "abandon"],
    // Bindings
    &["hub", "binding", "create"],
    &["hub", "binding", "credential", "set"],
    &["hub", "binding", "credential", "rotate"],
    &["hub", "binding", "credential", "validate"],
    &["hub", "binding", "grant"],
    &["hub", "binding", "revoke"],
    &["hub", "binding", "delete"],
    // Domains
    &["hub", "domain", "add"],
    &["hub", "domain", "dns", "configure"],
    &["hub", "domain", "certificate", "configure"],
    &["hub", "domain", "verify"],
    &["hub", "domain", "remove"],
    // Network policies
    &["hub", "network-policy", "add"],
    &["hub", "network-policy", "revise"],
    &["hub", "network-policy", "grant"],
    &["hub", "network-policy", "revoke"],
    &["hub", "network-policy", "revision", "activate"],
    &["hub", "network-policy", "revision", "retire"],
    &["hub", "network-policy", "remove"],
    // Endpoints
    &["hub", "endpoint", "add"],
    &["hub", "endpoint", "stage"],
    &["hub", "endpoint", "activate"],
    &["hub", "endpoint", "grant"],
    &["hub", "endpoint", "revoke"],
    &["hub", "endpoint", "remove"],
    // Gateways
    &["hub", "gateway", "add"],
    &["hub", "gateway", "update"],
    &["hub", "gateway", "grant"],
    &["hub", "gateway", "revoke"],
    &["hub", "gateway", "enable"],
    &["hub", "gateway", "disable"],
    &["hub", "gateway", "remove"],
    // Routes
    &["hub", "route", "add"],
    &["hub", "route", "update"],
    &["hub", "route", "replace"],
    &["hub", "route", "enable"],
    &["hub", "route", "disable"],
    &["hub", "route", "remove"],
    &["hub", "route", "canonical"],
    // Placements, policies, equivalence
    &["hub", "placement", "add"],
    &["hub", "placement", "update"],
    &["hub", "placement", "scan"],
    &["hub", "placement", "replicate"],
    &["hub", "placement", "repair"],
    &["hub", "placement", "promote"],
    &["hub", "placement", "promotion", "cancel"],
    &["hub", "placement", "drain", "cancel"],
    &["hub", "placement", "remove"],
    &["hub", "placement", "eviction"],
    &["hub", "placement-policy", "create"],
    &["hub", "placement-policy", "revise"],
    &["hub", "placement-equivalence", "confirm"],
    &["hub", "placement-equivalence", "remove"],
    // Delivery activation
    &["hub", "delivery", "activate"],
];

const COMPOSITE_PLAN_APPLY_PATHS: &[&[&str]] = &[
    &["hub", "signing-key", "usage"],
    &["hub", "placement", "drain"],
    &["hub", "cache", "gc"],
    &["hub", "registry", "container", "gc"],
    &["hub", "registry", "container", "gc", "purge-fence"],
    &["hub", "delivery"],
];

fn assert_sealed_plan_and_apply(root: &Command, path: &[&str]) {
    let parent = command_at(root, path);
    let plan = parent
        .get_subcommands()
        .find(|candidate| candidate.get_name() == "plan")
        .unwrap_or_else(|| panic!("missing `plan` subcommand at {}", path.join(" ")));
    let apply = parent
        .get_subcommands()
        .find(|candidate| candidate.get_name() == "apply")
        .unwrap_or_else(|| panic!("missing `apply` subcommand at {}", path.join(" ")));

    let plan_longs = plan
        .get_arguments()
        .filter_map(clap::Arg::get_long)
        .collect::<Vec<_>>();
    assert!(
        plan_longs.contains(&"idempotency-key"),
        "`plan` at {} must accept --idempotency-key",
        path.join(" ")
    );
    let plan_key = plan
        .get_arguments()
        .find(|arg| arg.get_long() == Some("idempotency-key"))
        .expect("plan idempotency-key");
    assert!(
        !plan_key.is_required_set(),
        "`plan` at {} must allow omitting --idempotency-key",
        path.join(" ")
    );
    for forbidden in ["plan", "plan-id", "confirm-hash", "yes"] {
        assert!(
            !plan_longs.contains(&forbidden),
            "`plan` at {} must not accept --{forbidden}",
            path.join(" ")
        );
    }

    let apply_longs = apply
        .get_arguments()
        .filter_map(clap::Arg::get_long)
        .collect::<Vec<_>>();
    for required in ["plan-id", "confirm-hash"] {
        let arg = apply
            .get_arguments()
            .find(|candidate| candidate.get_long() == Some(required))
            .unwrap_or_else(|| panic!("`apply` at {} must expose --{required}", path.join(" ")));
        assert!(
            arg.is_required_set(),
            "`apply` at {} must require --{required}",
            path.join(" ")
        );
    }
    let apply_key = apply
        .get_arguments()
        .find(|candidate| candidate.get_long() == Some("idempotency-key"))
        .unwrap_or_else(|| {
            panic!(
                "`apply` at {} must expose --idempotency-key",
                path.join(" ")
            )
        });
    assert!(
        !apply_key.is_required_set(),
        "`apply` at {} must allow omitting --idempotency-key",
        path.join(" ")
    );
    assert!(
        apply_longs.contains(&"yes"),
        "`apply` at {} must expose --yes",
        path.join(" ")
    );

    let positionals = apply
        .get_arguments()
        .filter(|arg| arg.is_positional())
        .map(|arg| arg.get_id().as_str())
        .collect::<Vec<_>>();
    assert!(
        positionals.is_empty(),
        "`apply` at {} must be sealed with no positional arguments, found {positionals:?}",
        path.join(" ")
    );

    // Only container GC purge-fence and untracked-repair apply requests carry a
    // plan-record CAS version on the ConnectRPC apply proto.
    let allows_plan_cas = matches!(
        path,
        ["hub", "registry", "container", "gc", "purge-fence"]
            | ["hub", "registry", "container", "gc", "untracked", "repair"]
    );
    for long in &apply_longs {
        let allowed = matches!(
            *long,
            "hub"
                | "token"
                | "plan-id"
                | "confirm-hash"
                | "idempotency-key"
                | "yes"
                | "wait"
                | "timeout"
        ) || (allows_plan_cas && *long == "if-version");
        assert!(
            allowed,
            "`apply` at {} must be sealed and not accept planning flag --{long}",
            path.join(" ")
        );
    }
}

fn assert_no_legacy_plan_flag_recursive(command: &Command, trail: &mut Vec<String>) {
    trail.push(command.get_name().to_string());
    let has_legacy_plan_flag = command
        .get_arguments()
        .any(|arg| arg.get_long() == Some("plan"));
    assert!(
        !has_legacy_plan_flag,
        "legacy --plan flag remains on `{}`",
        trail.join(" ")
    );
    for sub in command.get_subcommands() {
        assert_no_legacy_plan_flag_recursive(sub, trail);
    }
    trail.pop();
}

#[test]
fn every_durable_hub_mutation_exposes_sealed_plan_and_apply() {
    let root = cli_command();

    for path in REVIEWED_ACTION_PATHS
        .iter()
        .chain(UNIFIED_PLAN_APPLY_ONLY_PATHS.iter())
    {
        let names = command_at(&root, path)
            .get_subcommands()
            .map(Command::get_name)
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            ["plan", "apply"],
            "unexpected subcommands at {path:?}"
        );
        assert_sealed_plan_and_apply(&root, path);
    }

    for path in COMPOSITE_PLAN_APPLY_PATHS {
        assert_sealed_plan_and_apply(&root, path);
    }

    let hub = command_at(&root, &["hub"]);
    let mut trail = vec!["aos".to_string()];
    assert_no_legacy_plan_flag_recursive(hub, &mut trail);
}

#[test]
fn profile_and_template_surfaces_match_contract() {
    let root = cli_command();
    let profile_names = command_at(&root, &["hub", "profile"])
        .get_subcommands()
        .map(Command::get_name)
        .collect::<Vec<_>>();
    assert_eq!(profile_names, ["list", "show", "use", "remove"]);

    let pin_names = command_at(&root, &["hub", "pin-resolution"])
        .get_subcommands()
        .map(Command::get_name)
        .collect::<Vec<_>>();
    assert_eq!(pin_names, ["template"]);

    let delivery_names = command_at(&root, &["hub", "delivery"])
        .get_subcommands()
        .map(Command::get_name)
        .collect::<Vec<_>>();
    assert!(delivery_names.contains(&"template"));
}
