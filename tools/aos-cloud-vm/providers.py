"""Shared cloud provider base and factory for aos-cloud-vm."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cli import Options
from state import EPHEMERAL_KEYS, StateStore

if TYPE_CHECKING:
    from aws_provider import AwsProvider
    from gcp_provider import GcpProvider

__all__ = [
    "AwsProvider",
    "CloudProvider",
    "GcpProvider",
    "SCHEDULER_TERMINATE_ARN",
    "provider_for",
]


class CloudProvider:
    """Shared base for GCP and AWS cloud CLI adapters."""

    def __init__(self, opts: Options, store: StateStore) -> None:
        self.o = opts
        self.store = store

    def remove_recorded_objects(self, keys: tuple[str, ...]) -> None:
        for key in keys:
            obj = self.store.field(key)
            if not obj:
                continue
            self.delete_object(obj)
            self.store.record(key, "")

    def delete_object(self, obj: str) -> None:
        raise NotImplementedError

    def preflight_scheduler(self, shutdown_seconds: int) -> None:
        del shutdown_seconds

    def retire_launch(self) -> None:
        self.remove_recorded_objects(("config_object", "signature_object"))
        self.store.clear_fields(("instance", *EPHEMERAL_KEYS))
        self.store.remove_launch_files()


def provider_for(opts: Options, store: StateStore) -> GcpProvider | AwsProvider:
    """Instantiate the provider adapter selected by CLI options."""
    if opts.provider == "gcp":
        from gcp_provider import GcpProvider

        return GcpProvider(opts, store)

    from aws_provider import AwsProvider

    return AwsProvider(opts, store)


def __getattr__(name: str) -> object:
    # Lazily re-export concrete providers so importing gcp_provider or
    # aws_provider directly never creates an initialization cycle.
    if name == "GcpProvider":
        from gcp_provider import GcpProvider

        return GcpProvider
    if name == "AwsProvider":
        from aws_provider import AwsProvider

        return AwsProvider
    if name == "SCHEDULER_TERMINATE_ARN":
        from aws_provider import SCHEDULER_TERMINATE_ARN

        return SCHEDULER_TERMINATE_ARN
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
