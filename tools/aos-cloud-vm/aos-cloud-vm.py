"""Offline-verifiable GCP and AWS launcher for signed AOS Hub images.

Provider CLIs run on the operator's workstation. No ambient project, region,
network, image, or on-demand fallback is selected by this tool.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import time

_TOOL_DIR = str(Path(__file__).resolve().parent)
if _TOOL_DIR not in sys.path:
    sys.path.insert(0, _TOOL_DIR)

from cli import Options, fail, parse_cli, validate_launch_inputs
from plan import (
    LaunchPlan,
    freeze_launch,
    prepare_disk,
    prepare_plan,
    publish_config,
)
from providers import CloudProvider, provider_for
from state import EPHEMERAL_KEYS, StateStore


def verify_recorded_image(store: StateStore, provider: CloudProvider) -> None:
    owner = store.field("image_owner_identity")
    if not owner:
        fail("image record has no ownership identity")
    provider.verify_image(f"aos.cloud-vm/v1 {owner}")


def create_image(opts: Options, store: StateStore, plan: LaunchPlan, provider: CloudProvider) -> None:
    if store.field("image"):
        verify_recorded_image(store, provider)
        print(f"Reusing owned image {store.field('image')}")
        return
    expected_desc = f"aos.cloud-vm/v1 {plan.identity}"
    if provider.adopt_existing_image(plan, expected_desc):
        return
    prepare_disk(opts, store, plan.selection)
    store.record("owns_image", "true")
    store.record("image_owner_identity", plan.identity)
    provider.upload_and_create_image(plan, expected_desc)


def create_vm(opts: Options, store: StateStore, plan: LaunchPlan, provider: CloudProvider) -> None:
    if not store.field("image"):
        fail("run image-create first")
    if provider.reuse_existing_vm(plan):
        return
    if store.field("instance") or store.field("launch_phase") in ("active", "terminated"):
        provider.retire_launch()

    verify_recorded_image(store, provider)
    provider.preflight_scheduler(plan.shutdown_seconds)
    network_ctx = provider.prepare_network(plan)

    freeze_launch(opts, store, plan)
    publish_config(opts, store, plan, provider)
    if plan.shutdown_seconds > 0 and int(store.field("deadline_epoch")) <= int(time.time()) + 30:
        fail("deadline is too near after metadata preparation; launch was not attempted")

    store.record("launch_phase", "launching")
    provider.launch_vm(plan, network_ctx)

    print(f"Created {'Spot' if opts.spot else 'on-demand'} VM {store.field('instance')}.")
    if plan.shutdown_seconds > 0:
        print(f"Scheduled deletion: {store.field('deadline')} (provider timing is approximate).")
    address = provider.get_vm_address()
    print(f"SSH (after boot completes): ssh -i <matching-private-key> root@{address}")


def delete_resources(opts: Options, store: StateStore, provider: CloudProvider) -> None:
    store.load_state(opts)
    provider.verify_account()
    obj_keys = (
        ("image_object", "config_object", "signature_object")
        if opts.delete_image
        else ("config_object", "signature_object")
    )
    provider.delete_resources(obj_keys)
    store.clear_fields(EPHEMERAL_KEYS)
    store.remove_launch_files()
    print(f"Deleted resources recorded in {store.state_path}")


def main(argv: list[str]) -> None:
    os.umask(0o077)
    command, opts = parse_cli(argv)
    if opts.provider not in ("gcp", "aws"):
        fail("--provider must be gcp or aws")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", opts.name):
        fail("--name must be 1..40 lowercase letters/digits/hyphens, starting with a letter")
    if not opts.state_dir:
        fail("--state-dir is required")

    state_dir = Path(opts.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir = state_dir.resolve()
    state_dir.chmod(0o700)
    lock_dir = state_dir / "lock"
    try:
        lock_dir.mkdir()
    except FileExistsError:
        fail(f"state directory is locked: {lock_dir}")

    try:
        store = StateStore(state_dir)
        provider = provider_for(opts, store)
        if command == "delete":
            delete_resources(opts, store, provider)
            return
        shutdown_seconds = validate_launch_inputs(opts)
        plan = prepare_plan(opts, store, shutdown_seconds)
        if command == "plan":
            print(json.dumps(dict(
                plan.intent,
                configurationMode=plan.config_mode,
                pointerDelivery="true" if plan.pointer else "false",
                capacity="spot" if opts.spot else "on-demand",
                secureBoot=False,
            ), indent=2))
            return
        provider.verify_account()
        if command in ("image-create", "up"):
            create_image(opts, store, plan, provider)
        if command in ("vm-create", "up"):
            create_vm(opts, store, plan, provider)
    finally:
        if lock_dir.is_dir():
            lock_dir.rmdir()


if __name__ == "__main__":
    main(sys.argv[1:])
