//! Parser tests for `aos hub registry container` subcommands.

use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Commands, HubCmd, HubRegistryCmd};

fn parse_container(args: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(
        ["aos", "hub", "registry", "container"]
            .into_iter()
            .chain(args.split_whitespace()),
    )
}

fn container_cmd(cli: Cli) -> HubContainerCmd {
    let Commands::Hub { command } = cli.command else {
        panic!("expected Hub command");
    };
    let HubCmd::Registry { command } = *command else {
        panic!("expected Hub registry command");
    };
    let HubRegistryCmd::Container { command } = *command else {
        panic!("expected Hub registry container command");
    };
    *command
}

#[test]
fn container_commands_accept_valid_invocations() {
    let accepted = [
        // Inventory, platform, layer, provenance
        "platform show andyl/main aos stable linux/amd64 --os-version 6.8 --os-feature seccomp --os-feature landlock",
        "layer show andyl/main aos sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "provenance show andyl/main aos sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --release 1.2.3",
        // Reviewed tag and retention mutations
        "tag set plan andyl/main aos stable --digest sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --if-version 7 --idempotency-key tag-set-plan-1",
        "tag unset plan andyl/main aos manual --if-version 7 --if-digest sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc --idempotency-key tag-unset-plan-1",
        "retention set apply --plan-id plan-1 --confirm-hash sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb --idempotency-key retention-apply-1 --yes",
        // GC lifecycle, untracked repair, and purge-fence
        "gc plan andyl/main --if-version 7 --idempotency-key gc-plan-1",
        "gc apply --plan-id gc-1 --confirm-hash sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --idempotency-key change-1 --yes",
        "gc requeue andyl/main gc-1 action-1 --if-version 9 --idempotency-key repair-1 --yes",
        "gc get andyl/main gc-1",
        "gc list andyl/main --resource placement-actions --run-id gc-1 --state failed --page-size 25",
        "gc untracked list andyl/main --page-size 25 --page-token opaque-current-head-cursor",
        "gc untracked repair plan andyl/main --placement-id 4 --inventory-generation-id inventory-7 --object-key oci/blobs/sha256/deadbeef --if-version 12 --idempotency-key repair-plan-1",
        "gc untracked repair apply --plan-id repair-1 --confirm-hash sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --if-version 1 --idempotency-key repair-apply-1 --yes",
        "gc untracked repair-status repair-1",
        "gc purge-fence plan andyl/main --action begin --if-version 9 --idempotency-key purge-plan-key",
        "gc purge-fence apply --plan-id purge-plan-1 --confirm-hash sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --if-version 1 --idempotency-key purge-apply-1 --yes",
        "gc purge-fence status purge-plan-1",
    ];
    for cmd in accepted {
        parse_container(cmd).unwrap_or_else(|err| {
            panic!("expected `hub registry container {cmd}` to parse: {err}")
        });
    }
}

#[test]
fn container_commands_reject_missing_and_unsealed_flags() {
    let rejected = [
        // Missing --release
        "provenance show andyl/main aos sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        // Missing --if-digest
        "tag unset plan andyl/main aos manual --if-version 7 --idempotency-key tag-unset-plan-1",
        // Apply must reject planning flags
        "retention set apply --plan-id plan-1 --confirm-hash sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb --idempotency-key retention-apply-1 --untagged-grace 7d",
        // GC plan and cancel require CAS version / idempotency
        "gc plan andyl/main",
        "gc cancel andyl/main gc-1 --idempotency-key cancel-1",
    ];
    for cmd in rejected {
        assert!(
            parse_container(cmd).is_err(),
            "expected `hub registry container {cmd}` to be rejected"
        );
    }
}

#[test]
fn container_parsed_field_contracts_hold() {
    let cli =
        parse_container("repository list andyl/main --repository-prefix base/ --page-size 25")
            .expect("container repository list command");
    assert!(matches!(
        container_cmd(cli),
        HubContainerCmd::Repository {
            command: HubContainerRepositoryCmd::List {
                ref registry,
                ref repository_prefix,
                ref pagination,
                ..
            }
        } if registry == "andyl/main"
            && repository_prefix.as_deref() == Some("base/")
            && pagination.page_size == Some(25)
    ));

    let retiring = parse_container(
        "gc plan andyl/main --if-version 7 --idempotency-key gc-retire-plan-1 --retire-registry",
    )
    .expect("GC plan accepts catalog retirement");
    assert!(matches!(
        container_cmd(retiring),
        HubContainerCmd::Gc {
            command: HubContainerGcCmd::Plan {
                retire_registry: true,
                ..
            }
        }
    ));

    let cancel =
        parse_container("gc cancel andyl/main gc-1 --if-version 1 --idempotency-key cancel-1")
            .expect("GC cancel binds registry, run, CAS, and idempotency");
    assert!(matches!(
        container_cmd(cancel),
        HubContainerCmd::Gc {
            command: HubContainerGcCmd::Cancel {
                ref registry,
                ref run_id,
                ref if_version,
                ref idempotency_key,
                ..
            }
        } if (
            registry.as_str(),
            run_id.as_str(),
            if_version.as_str(),
            idempotency_key.as_deref()
        ) == ("andyl/main", "gc-1", "1", Some("cancel-1"))
    ));

    let cancel_default = parse_container("gc cancel andyl/main gc-1 --if-version 1")
        .expect("GC cancel allows omitting --idempotency-key");
    assert!(matches!(
        container_cmd(cancel_default),
        HubContainerCmd::Gc {
            command: HubContainerGcCmd::Cancel {
                idempotency_key: None,
                ..
            }
        }
    ));

    let requeue_default =
        parse_container("gc requeue andyl/main gc-1 action-1 --if-version 9 --yes")
            .expect("GC requeue allows omitting --idempotency-key");
    assert!(matches!(
        container_cmd(requeue_default),
        HubContainerCmd::Gc {
            command: HubContainerGcCmd::Requeue {
                idempotency_key: None,
                ..
            }
        }
    ));

    let plan_default = parse_container("gc plan andyl/main --if-version 7")
        .expect("GC plan allows omitting --idempotency-key");
    assert!(matches!(
        container_cmd(plan_default),
        HubContainerCmd::Gc {
            command: HubContainerGcCmd::Plan { ref request, .. }
        } if request.idempotency_key.is_none()
    ));

    let apply_default = parse_container(
        "gc apply --plan-id gc-1 --confirm-hash sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --yes",
    )
    .expect("GC apply allows omitting --idempotency-key");
    assert!(matches!(
        container_cmd(apply_default),
        HubContainerCmd::Gc {
            command: HubContainerGcCmd::Apply(ref args)
        } if args.apply.idempotency_key.is_none()
    ));
}
