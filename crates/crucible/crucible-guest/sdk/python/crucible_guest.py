"""Zero-dependency idiomatic Python SDK for Crucible white-box guest workloads.

Wraps the static ``crucible-guest`` emitter binary so Python applications
running inside deterministic Crucible VMs can register and query typed
selectables, emit lifecycle and observational markers, and request seeded
app-controlled randomness without duplicating the binary wire protocol.

Quick start::

    from crucible_guest import CrucibleClient, U64Spec

    with CrucibleClient(auto_test_done=True) as client:
        fast = client.register_bool("feature.fast_path", default=False)
        retries = client.register(
            U64Spec("retry.limit", minimum=1, maximum=9, default=3, step=2, unit="quanta")
        )
        client.setup_complete()

        use_fast = fast.choose("request/1")
        max_retries = retries.choose("request/1")
        client.event("request.configured", fast=use_fast, retries=max_retries)

When running outside Crucible (for example during local development or ordinary
CI), a default :class:`CrucibleClient` validates every declaration eagerly and
automatically falls back to declared defaults, no-op markers, and
``os.urandom``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import os
import re
import shutil
import subprocess
import threading
from types import TracebackType
from typing import Literal, Union, overload

__all__ = [
    "BoolSelectable",
    "BoolSpec",
    "CrucibleClient",
    "CrucibleGuestError",
    "DEFAULT_RANDOM_STREAM_TAG",
    "DiscreteSelectable",
    "DiscreteSpec",
    "DuplicateSelectableError",
    "GroupMember",
    "GroupSelectable",
    "GroupSpec",
    "InvalidReplyError",
    "TransportError",
    "U64Selectable",
    "U64Spec",
    "UnknownSelectableError",
    "ValidationError",
]

DEFAULT_RANDOM_STREAM_TAG = "crucible-guest"
_U64_MAX = (1 << 64) - 1
_U32_MAX = (1 << 32) - 1
_IDENTIFIER_MAX_BYTES = 128
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._/:-]+$")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_FALLBACK_BIN_CANDIDATES = ("/bin/crucible-guest", "/crucible-guest")

GroupValue = Union[bool, int, str]


class CrucibleGuestError(RuntimeError):
    """Base error for Crucible guest SDK failures."""


class ValidationError(CrucibleGuestError, ValueError):
    """Raised when a selectable domain, identifier, or argument is invalid."""


class UnknownSelectableError(CrucibleGuestError, KeyError):
    """Raised when querying a selectable ID not registered on this client."""


class DuplicateSelectableError(CrucibleGuestError, ValueError):
    """Raised when registering a selectable ID that already exists on this client."""


class TransportError(CrucibleGuestError):
    """Raised in strict mode when ``crucible-guest`` is unavailable or fails."""


class InvalidReplyError(CrucibleGuestError):
    """Raised when ``crucible-guest`` emits a malformed or out-of-domain reply."""


@dataclass(frozen=True)
class BoolSpec:
    """Immutable declaration of a boolean guest selectable."""

    id: str
    default: bool = False


@dataclass(frozen=True)
class U64Spec:
    """Immutable declaration of an unsigned 64-bit stepped guest selectable."""

    id: str
    minimum: int
    maximum: int
    default: int
    step: int = 1
    unit: str | None = None


@dataclass(frozen=True)
class DiscreteSpec:
    """Immutable declaration of a discrete guest selectable."""

    id: str
    default_id: str
    alternatives: Mapping[str, str]


@dataclass(frozen=True)
class GroupMember:
    """One typed member declaration inside an atomic guest choice group."""

    kind: Literal["bool", "u64", "discrete"]
    name: str
    default: GroupValue
    minimum: int = 0
    maximum: int = 0
    step: int = 1
    unit: str | None = None
    alternatives: tuple[tuple[str, str], ...] = ()

    @classmethod
    def boolean(cls, name: str, *, default: bool = False) -> GroupMember:
        """Declare a boolean group member."""
        _validate_identifier("member name", name)
        if not isinstance(default, bool):
            raise ValidationError("boolean member default must be a bool")
        return cls(kind="bool", name=name, default=default)

    @classmethod
    def u64(
        cls,
        name: str,
        *,
        minimum: int,
        maximum: int,
        default: int,
        step: int = 1,
        unit: str | None = None,
    ) -> GroupMember:
        """Declare an unsigned 64-bit stepped integer group member."""
        _validate_identifier("member name", name)
        _validate_u64_domain(minimum, maximum, step, default)
        if unit is not None and ("@" in unit or not unit):
            raise ValidationError("u64 member unit must be non-empty and must not contain '@'")
        return cls(
            kind="u64",
            name=name,
            default=default,
            minimum=minimum,
            maximum=maximum,
            step=step,
            unit=unit,
        )

    @classmethod
    def discrete(
        cls,
        name: str,
        *,
        default_id: str,
        alternatives: Mapping[str, str],
    ) -> GroupMember:
        """Declare a discrete group member mapping 64-hex IDs to labels."""
        _validate_identifier("member name", name)
        norm_default, norm_alts = _validate_discrete_domain(default_id, alternatives, for_group=True)
        return cls(
            kind="discrete",
            name=name,
            default=norm_default,
            alternatives=norm_alts,
        )

    def to_cli_spec(self) -> str:
        """Render the ``crucible-guest selectable *-group`` member specification."""
        if self.kind == "bool":
            default_str = "true" if self.default else "false"
            return f"bool@{self.name}@{default_str}"
        if self.kind == "u64":
            unit_str = self.unit if self.unit else "-"
            return (
                f"u64@{self.name}@{self.minimum}@{self.maximum}"
                f"@{self.step}@{self.default}@{unit_str}"
            )
        alt_str = ",".join(f"{alt_id}={label}" for alt_id, label in self.alternatives)
        return f"discrete@{self.name}@{self.default}@{alt_str}"


@dataclass(frozen=True)
class GroupSpec:
    """Immutable declaration of an atomic multi-member guest choice group."""

    id: str
    node: str
    adapter: str
    members: Sequence[GroupMember]
    version: int = 1


@dataclass(frozen=True)
class BoolSelectable:
    """Typed handle to a registered boolean selectable."""

    id: str
    default: bool
    _client: CrucibleClient

    def choose(self, instance: str) -> bool:
        """Query this boolean selectable at ``instance``."""
        return self._client.choose_bool(self.id, instance)


@dataclass(frozen=True)
class U64Selectable:
    """Typed handle to a registered unsigned 64-bit stepped selectable."""

    id: str
    minimum: int
    maximum: int
    step: int
    default: int
    unit: str | None
    _client: CrucibleClient

    def choose(self, instance: str) -> int:
        """Query this ``u64`` selectable at ``instance``."""
        return self._client.choose_u64(self.id, instance)


@dataclass(frozen=True)
class DiscreteSelectable:
    """Typed handle to a registered discrete selectable."""

    id: str
    default_id: str
    alternatives: Mapping[str, str]
    _client: CrucibleClient

    def label_for(self, alt_id: str) -> str | None:
        """Return the human-readable label for a chosen alternative ID."""
        return self.alternatives.get(alt_id.lower())

    def choose(self, instance: str) -> str:
        """Query this discrete selectable at ``instance`` and return its 64-hex ID."""
        return self._client.choose_discrete(self.id, instance)


@dataclass(frozen=True)
class GroupSelectable:
    """Typed handle to a registered atomic choice group."""

    id: str
    members: tuple[GroupMember, ...]
    defaults: Mapping[str, GroupValue]
    _client: CrucibleClient

    def choose(self, instance: str) -> dict[str, GroupValue]:
        """Query this atomic choice group at ``instance``."""
        return self._client.choose_group(self.id, instance)


@dataclass(frozen=True)
class _ScalarRegistration:
    kind: Literal["bool", "u64", "discrete"]
    default: GroupValue
    minimum: int = 0
    maximum: int = 0
    step: int = 1
    alternatives: tuple[str, ...] = ()


@dataclass(frozen=True)
class _GroupRegistration:
    node: str
    adapter: str
    version: int
    members: tuple[GroupMember, ...]
    member_specs: tuple[str, ...]
    defaults: dict[str, GroupValue]


class CrucibleClient:
    """Thread-safe Crucible guest client supporting context-manager lifecycle.

    Parameters
    ----------
    binary:
        Explicit path to ``crucible-guest``. When omitted, checks
        ``CRUCIBLE_GUEST_BIN``, ``PATH``, ``/bin/crucible-guest``, and
        ``/crucible-guest``.
    fallback:
        When ``True`` (default), unavailable binaries or non-zero exits fall
        back to declared defaults, no-op markers, and ``os.urandom``. When
        ``False``, transport failures raise :class:`TransportError`.
    timeout:
        Optional per-invocation subprocess timeout in seconds.
    env:
        Optional environment mapping used for ``CRUCIBLE_GUEST_BIN`` /
        ``CRUCIBLE_GUEST_DISABLE`` lookups and subprocess execution.
    auto_test_done:
        When ``True`` and used as a context manager (``with CrucibleClient(...)
        as client:``), automatically emits ``test_done()`` on clean exit.
    """

    def __init__(
        self,
        binary: str | None = None,
        *,
        fallback: bool = True,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        auto_test_done: bool = False,
    ) -> None:
        if timeout is not None and timeout <= 0:
            raise ValidationError("timeout must be a positive number of seconds")
        self._env = dict(os.environ if env is None else env)
        self._fallback = bool(fallback)
        self._timeout = timeout
        self._auto_test_done = bool(auto_test_done)
        self._binary = _resolve_binary(binary, self._env)
        self._fallback_active = self._fallback and (
            _env_disables_crucible(self._env) or self._binary is None
        )
        self._lock = threading.Lock()
        self._next_register_seq = 1
        self._next_request_seq = 1
        self._scalars: dict[str, _ScalarRegistration] = {}
        self._groups: dict[str, _GroupRegistration] = {}

    def __enter__(self) -> CrucibleClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if exc_type is None and self._auto_test_done:
            self.test_done()

    @property
    def fallback_active(self) -> bool:
        """Whether the client has latched into outside-Crucible fallback mode."""
        with self._lock:
            return self._fallback_active

    @property
    def next_register_sequence(self) -> int:
        """Next monotonic sequence number that will be assigned to a registration."""
        with self._lock:
            return self._next_register_seq

    @property
    def next_request_sequence(self) -> int:
        """Next monotonic sequence number that will be assigned to a choice request."""
        with self._lock:
            return self._next_request_seq

    # --- Lifecycle -----------------------------------------------------------

    def setup_complete(self) -> None:
        """Signal ``setup-complete`` to freeze the guest selectable catalog."""
        self._run_marker(["setup-complete"])

    def test_done(self) -> None:
        """Signal ``test-done`` to mark clean workload completion."""
        self._run_marker(["test-done"])

    # --- Observational markers -----------------------------------------------

    def event(
        self,
        name: str,
        details: Mapping[str, object] | None = None,
        **kwargs: object,
    ) -> None:
        """Emit a diagnostic event marker with optional ``key=value`` details."""
        if not name:
            raise ValidationError("event name must not be empty")
        merged: list[tuple[str, str]] = []
        if details is not None:
            for key, value in details.items():
                merged.append((str(key), str(value)))
        for key, value in kwargs.items():
            merged.append((str(key), str(value)))
        argv = ["event", name]
        for key, value in merged:
            if not key or "=" in key:
                raise ValidationError(f"invalid event detail key: {key!r}")
            argv.append(f"{key}={value}")
        self._run_marker(argv)

    def coverage(self, point: str) -> None:
        """Emit a semantic coverage marker."""
        if not point:
            raise ValidationError("coverage point must not be empty")
        self._run_marker(["coverage", point])

    def assert_always(self, assertion_id: str, message: str, condition: bool) -> None:
        """Emit an ``always`` assertion marker."""
        _validate_nonempty("assertion_id", assertion_id)
        if not isinstance(condition, bool):
            raise ValidationError("assertion condition must be a bool")
        self._run_marker(["always", assertion_id, message, "1" if condition else "0"])

    def assert_sometimes(self, assertion_id: str, message: str, condition: bool) -> None:
        """Emit a ``sometimes`` assertion marker."""
        _validate_nonempty("assertion_id", assertion_id)
        if not isinstance(condition, bool):
            raise ValidationError("assertion condition must be a bool")
        self._run_marker(["sometimes", assertion_id, message, "1" if condition else "0"])

    def reachable(self, assertion_id: str, message: str) -> None:
        """Emit a ``reachable`` marker."""
        _validate_nonempty("assertion_id", assertion_id)
        self._run_marker(["reachable", assertion_id, message])

    def unreachable(self, assertion_id: str, message: str) -> None:
        """Emit an ``unreachable`` violation marker."""
        _validate_nonempty("assertion_id", assertion_id)
        self._run_marker(["unreachable", assertion_id, message])

    def measurement_begin(self, measurement: str, instance: str) -> None:
        """Emit a ``measurement-begin`` window boundary."""
        _validate_nonempty("measurement", measurement)
        _validate_nonempty("instance", instance)
        self._run_marker(["measurement-begin", measurement, instance])

    def metric_sample(
        self,
        measurement: str,
        instance: str,
        metric: str,
        value_type: str,
        value: object,
    ) -> None:
        """Emit a typed ``metric-sample`` marker."""
        _validate_nonempty("measurement", measurement)
        _validate_nonempty("instance", instance)
        _validate_nonempty("metric", metric)
        if value_type not in {"i64", "u64", "rational", "bool", "enum", "i64vec", "u64vec"}:
            raise ValidationError(f"unsupported metric value_type: {value_type!r}")
        rendered = (
            ("1" if value else "0")
            if value_type == "bool" and isinstance(value, bool)
            else str(value)
        )
        self._run_marker(["metric-sample", measurement, instance, metric, value_type, rendered])

    def measurement_end(self, measurement: str, instance: str) -> None:
        """Emit a ``measurement-end`` window boundary."""
        _validate_nonempty("measurement", measurement)
        _validate_nonempty("instance", instance)
        self._run_marker(["measurement-end", measurement, instance])

    def semantic_marker(
        self,
        marker: str,
        instance: str,
        details: Mapping[str, tuple[str, object]] | None = None,
    ) -> None:
        """Emit a ``semantic-marker`` with typed ``key:type=value`` details."""
        _validate_nonempty("marker", marker)
        _validate_nonempty("instance", instance)
        argv = ["semantic-marker", marker, instance]
        if details:
            for key in sorted(details):
                if not key or ":" in key or "=" in key:
                    raise ValidationError(f"invalid semantic detail key: {key!r}")
                vtype, val = details[key]
                rendered = (
                    ("1" if val else "0")
                    if vtype == "bool" and isinstance(val, bool)
                    else str(val)
                )
                argv.append(f"{key}:{vtype}={rendered}")
        self._run_marker(argv)

    # --- Typed selectables ---------------------------------------------------

    @overload
    def register(self, spec: BoolSpec) -> BoolSelectable: ...

    @overload
    def register(self, spec: U64Spec) -> U64Selectable: ...

    @overload
    def register(self, spec: DiscreteSpec) -> DiscreteSelectable: ...

    @overload
    def register(self, spec: GroupSpec) -> GroupSelectable: ...

    def register(
        self,
        spec: BoolSpec | U64Spec | DiscreteSpec | GroupSpec,
    ) -> BoolSelectable | U64Selectable | DiscreteSelectable | GroupSelectable:
        """Register any frozen selectable spec dataclass and return its handle."""
        if isinstance(spec, BoolSpec):
            return self.register_bool(spec.id, default=spec.default)
        if isinstance(spec, U64Spec):
            return self.register_u64(
                spec.id,
                minimum=spec.minimum,
                maximum=spec.maximum,
                default=spec.default,
                step=spec.step,
                unit=spec.unit,
            )
        if isinstance(spec, DiscreteSpec):
            return self.register_discrete(
                spec.id,
                default_id=spec.default_id,
                alternatives=spec.alternatives,
            )
        if isinstance(spec, GroupSpec):
            return self.register_group(
                spec.id,
                node=spec.node,
                adapter=spec.adapter,
                version=spec.version,
                members=spec.members,
            )
        raise ValidationError(f"unsupported selectable spec: {type(spec).__name__}")

    def register_bool(self, selectable_id: str, *, default: bool = False) -> BoolSelectable:
        """Register a boolean selectable and return its :class:`BoolSelectable` handle."""
        _validate_identifier("selectable_id", selectable_id)
        if not isinstance(default, bool):
            raise ValidationError("boolean default must be a bool")
        default_str = "true" if default else "false"
        with self._lock:
            self._ensure_unused(selectable_id)
            seq = self._next_register_seq
            self._exec_command(
                ["selectable", "register-bool", str(seq), selectable_id, default_str]
            )
            self._next_register_seq = seq + 1
            self._scalars[selectable_id] = _ScalarRegistration(kind="bool", default=default)
        return BoolSelectable(id=selectable_id, default=default, _client=self)

    def choose_bool(self, selectable_id: str, instance: str) -> bool:
        """Query a registered boolean selectable at ``instance``."""
        _validate_identifier("selectable_id", selectable_id)
        _validate_identifier("instance", instance)
        with self._lock:
            reg = self._lookup_scalar(selectable_id, "bool")
            seq = self._next_request_seq
            self._next_request_seq = seq + 1
            output = self._exec_command(
                ["selectable", "choose-bool", str(seq), selectable_id, instance]
            )
            if output is None:
                return bool(reg.default)
            if output == "boolean=true":
                return True
            if output == "boolean=false":
                return False
            raise InvalidReplyError(f"unexpected boolean selection reply: {output!r}")

    def register_u64(
        self,
        selectable_id: str,
        *,
        minimum: int,
        maximum: int,
        default: int,
        step: int = 1,
        unit: str | None = None,
    ) -> U64Selectable:
        """Register an unsigned 64-bit stepped selectable and return its handle."""
        _validate_identifier("selectable_id", selectable_id)
        _validate_u64_domain(minimum, maximum, step, default)
        if unit is not None and not unit:
            raise ValidationError("unit must be None or a non-empty string")
        unit_arg = unit if unit is not None else "-"
        with self._lock:
            self._ensure_unused(selectable_id)
            seq = self._next_register_seq
            self._exec_command(
                [
                    "selectable",
                    "register-u64",
                    str(seq),
                    selectable_id,
                    str(minimum),
                    str(maximum),
                    str(step),
                    str(default),
                    unit_arg,
                ]
            )
            self._next_register_seq = seq + 1
            self._scalars[selectable_id] = _ScalarRegistration(
                kind="u64",
                default=default,
                minimum=minimum,
                maximum=maximum,
                step=step,
            )
        return U64Selectable(
            id=selectable_id,
            minimum=minimum,
            maximum=maximum,
            step=step,
            default=default,
            unit=unit,
            _client=self,
        )

    def choose_u64(self, selectable_id: str, instance: str) -> int:
        """Query a registered unsigned 64-bit selectable at ``instance``."""
        _validate_identifier("selectable_id", selectable_id)
        _validate_identifier("instance", instance)
        with self._lock:
            reg = self._lookup_scalar(selectable_id, "u64")
            seq = self._next_request_seq
            self._next_request_seq = seq + 1
            output = self._exec_command(
                [
                    "selectable",
                    "choose-u64",
                    str(seq),
                    selectable_id,
                    instance,
                    str(reg.minimum),
                    str(reg.maximum),
                    str(reg.step),
                ]
            )
            if output is None:
                return int(reg.default)
            if not output.startswith("u64="):
                raise InvalidReplyError(f"unexpected u64 selection reply: {output!r}")
            try:
                value = int(output[4:], 10)
            except ValueError as exc:
                raise InvalidReplyError(f"non-integer u64 selection reply: {output!r}") from exc
            if (
                value < reg.minimum
                or value > reg.maximum
                or (value - reg.minimum) % reg.step != 0
            ):
                raise InvalidReplyError(
                    f"host selected u64={value} outside [{reg.minimum}, {reg.maximum}] step {reg.step}"
                )
            return value

    def register_discrete(
        self,
        selectable_id: str,
        *,
        default_id: str,
        alternatives: Mapping[str, str],
    ) -> DiscreteSelectable:
        """Register a discrete selectable and return its handle."""
        _validate_identifier("selectable_id", selectable_id)
        norm_default, norm_alts = _validate_discrete_domain(
            default_id, alternatives, for_group=False
        )
        with self._lock:
            self._ensure_unused(selectable_id)
            seq = self._next_register_seq
            argv = [
                "selectable",
                "register-discrete",
                str(seq),
                selectable_id,
                norm_default,
                *(f"{alt_id}={label}" for alt_id, label in norm_alts),
            ]
            self._exec_command(argv)
            self._next_register_seq = seq + 1
            self._scalars[selectable_id] = _ScalarRegistration(
                kind="discrete",
                default=norm_default,
                alternatives=tuple(alt_id for alt_id, _ in norm_alts),
            )
        return DiscreteSelectable(
            id=selectable_id,
            default_id=norm_default,
            alternatives=dict(norm_alts),
            _client=self,
        )

    def choose_discrete(self, selectable_id: str, instance: str) -> str:
        """Query a registered discrete selectable and return its 64-hex ID."""
        _validate_identifier("selectable_id", selectable_id)
        _validate_identifier("instance", instance)
        with self._lock:
            reg = self._lookup_scalar(selectable_id, "discrete")
            seq = self._next_request_seq
            self._next_request_seq = seq + 1
            output = self._exec_command(
                [
                    "selectable",
                    "choose-discrete",
                    str(seq),
                    selectable_id,
                    instance,
                    *reg.alternatives,
                ]
            )
            if output is None:
                return str(reg.default)
            if not output.startswith("discrete="):
                raise InvalidReplyError(f"unexpected discrete selection reply: {output!r}")
            chosen = output[9:].lower()
            if chosen not in reg.alternatives:
                raise InvalidReplyError(f"host selected unknown discrete ID: {chosen!r}")
            return chosen

    def register_group(
        self,
        selectable_id: str,
        *,
        node: str,
        adapter: str,
        members: Sequence[GroupMember],
        version: int = 1,
    ) -> GroupSelectable:
        """Register an atomic multi-member choice group and return its handle."""
        _validate_identifier("selectable_id", selectable_id)
        _validate_identifier("node", node)
        _validate_identifier("adapter", adapter)
        if (
            isinstance(version, bool)
            or not isinstance(version, int)
            or not (0 <= version <= _U32_MAX)
        ):
            raise ValidationError("group version must be an unsigned 32-bit integer")
        if not members:
            raise ValidationError("group must contain at least one member")
        seen_names: set[str] = set()
        defaults: dict[str, GroupValue] = {}
        specs: list[str] = []
        for member in members:
            if not isinstance(member, GroupMember):
                raise ValidationError("group members must be GroupMember instances")
            if member.name in seen_names:
                raise ValidationError(f"duplicate group member name: {member.name!r}")
            seen_names.add(member.name)
            defaults[member.name] = member.default
            specs.append(member.to_cli_spec())

        member_tuple = tuple(members)
        with self._lock:
            self._ensure_unused(selectable_id)
            seq = self._next_register_seq
            argv = [
                "selectable",
                "register-group",
                str(seq),
                selectable_id,
                node,
                adapter,
                str(version),
                *specs,
            ]
            self._exec_command(argv)
            self._next_register_seq = seq + 1
            self._groups[selectable_id] = _GroupRegistration(
                node=node,
                adapter=adapter,
                version=version,
                members=member_tuple,
                member_specs=tuple(specs),
                defaults=defaults,
            )
        return GroupSelectable(
            id=selectable_id,
            members=member_tuple,
            defaults=dict(defaults),
            _client=self,
        )

    def choose_group(self, selectable_id: str, instance: str) -> dict[str, GroupValue]:
        """Query a registered choice group and return ``member_name -> value``."""
        _validate_identifier("selectable_id", selectable_id)
        _validate_identifier("instance", instance)
        with self._lock:
            reg = self._groups.get(selectable_id)
            if reg is None:
                if selectable_id in self._scalars:
                    raise ValidationError(
                        f"selectable {selectable_id!r} has kind "
                        f"{self._scalars[selectable_id].kind}, expected group"
                    )
                raise UnknownSelectableError(f"selectable {selectable_id!r} was not registered")
            seq = self._next_request_seq
            self._next_request_seq = seq + 1
            output = self._exec_command(
                [
                    "selectable",
                    "choose-group",
                    str(seq),
                    selectable_id,
                    instance,
                    reg.node,
                    reg.adapter,
                    str(reg.version),
                    *reg.member_specs,
                ]
            )
            if output is None:
                return dict(reg.defaults)
            return _parse_group_reply(output, reg.members)

    # --- App-controlled randomness -------------------------------------------

    def random_bytes(
        self,
        width: int,
        stream_tag: str = DEFAULT_RANDOM_STREAM_TAG,
    ) -> bytes:
        """Request ``width`` (1..=8) bytes of seeded app-controlled randomness."""
        if isinstance(width, bool) or not isinstance(width, int) or not (1 <= width <= 8):
            raise ValidationError("random width must be an integer in 1..=8")
        tag = stream_tag if stream_tag else DEFAULT_RANDOM_STREAM_TAG
        with self._lock:
            output = self._exec_command(["get-random", str(width), tag])
            if output is None:
                return os.urandom(width)
            if len(output) != width * 2:
                raise InvalidReplyError(
                    f"expected {width * 2} hex chars from get-random, got {output!r}"
                )
            try:
                return bytes.fromhex(output)
            except ValueError as exc:
                raise InvalidReplyError(f"invalid hex from get-random: {output!r}") from exc

    def random_u64(self, stream_tag: str = DEFAULT_RANDOM_STREAM_TAG) -> int:
        """Request an unsigned 64-bit seeded random integer (little-endian)."""
        return int.from_bytes(self.random_bytes(8, stream_tag), "little")

    # --- Internal helpers ----------------------------------------------------

    def _run_marker(self, argv: list[str]) -> None:
        with self._lock:
            self._exec_command(argv)

    def _ensure_unused(self, selectable_id: str) -> None:
        if selectable_id in self._scalars or selectable_id in self._groups:
            raise DuplicateSelectableError(f"selectable {selectable_id!r} is already registered")

    def _lookup_scalar(
        self,
        selectable_id: str,
        expected_kind: Literal["bool", "u64", "discrete"],
    ) -> _ScalarRegistration:
        reg = self._scalars.get(selectable_id)
        if reg is None:
            if selectable_id in self._groups:
                raise ValidationError(
                    f"selectable {selectable_id!r} has kind group, expected {expected_kind}"
                )
            raise UnknownSelectableError(f"selectable {selectable_id!r} was not registered")
        if reg.kind != expected_kind:
            raise ValidationError(
                f"selectable {selectable_id!r} has kind {reg.kind}, expected {expected_kind}"
            )
        return reg

    def _exec_command(self, argv: list[str]) -> str | None:
        if self._fallback_active:
            return None
        if self._binary is None:
            if self._fallback:
                self._fallback_active = True
                return None
            raise TransportError("crucible-guest binary not found")
        try:
            completed = subprocess.run(
                [self._binary, *argv],
                capture_output=True,
                text=True,
                check=False,
                timeout=self._timeout,
                env=self._env,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            if self._fallback:
                self._fallback_active = True
                return None
            raise TransportError(f"failed to execute {self._binary}: {exc}") from exc

        if completed.returncode != 0:
            if self._fallback:
                self._fallback_active = True
                return None
            detail = (
                completed.stderr.strip()
                or completed.stdout.strip()
                or f"exit {completed.returncode}"
            )
            raise TransportError(f"crucible-guest {argv[0]} failed: {detail}")
        return completed.stdout.strip()


def _resolve_binary(explicit: str | None, env: Mapping[str, str]) -> str | None:
    if explicit:
        return explicit
    env_bin = env.get("CRUCIBLE_GUEST_BIN", "").strip()
    if env_bin:
        return env_bin
    found = shutil.which("crucible-guest", path=env.get("PATH"))
    if found:
        return found
    for candidate in _FALLBACK_BIN_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _env_disables_crucible(env: Mapping[str, str]) -> bool:
    return env.get("CRUCIBLE_GUEST_DISABLE", "").strip().lower() in {"1", "true", "yes"}


def _validate_nonempty(field: str, value: str) -> None:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{field} must be a non-empty string")


def _validate_identifier(field: str, value: str) -> None:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    raw = value.encode("utf-8")
    if not (1 <= len(raw) <= _IDENTIFIER_MAX_BYTES) or not _IDENTIFIER_RE.match(value):
        raise ValidationError(
            f"{field} {value!r} must be 1..={_IDENTIFIER_MAX_BYTES} "
            "ASCII bytes matching [A-Za-z0-9._/:-]"
        )


def _validate_u64_domain(minimum: int, maximum: int, step: int, default: int) -> None:
    for name, val in (
        ("minimum", minimum),
        ("maximum", maximum),
        ("step", step),
        ("default", default),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= _U64_MAX):
            raise ValidationError(f"{name} must be an unsigned 64-bit integer")
    if minimum > maximum:
        raise ValidationError(f"minimum ({minimum}) exceeds maximum ({maximum})")
    if step == 0:
        raise ValidationError("step must be positive")
    if default < minimum or default > maximum or (default - minimum) % step != 0:
        raise ValidationError(
            f"default ({default}) is not in [{minimum}, {maximum}] with step {step}"
        )


def _validate_discrete_domain(
    default_id: str,
    alternatives: Mapping[str, str],
    *,
    for_group: bool,
) -> tuple[str, tuple[tuple[str, str], ...]]:
    if not isinstance(default_id, str) or not _HEX_64_RE.match(default_id):
        raise ValidationError("default_id must be a 64-character hex string")
    norm_default = default_id.lower()
    if not alternatives:
        raise ValidationError("discrete domain must contain at least one alternative")
    seen: dict[str, str] = {}
    for raw_id, label in alternatives.items():
        if not isinstance(raw_id, str) or not _HEX_64_RE.match(raw_id):
            raise ValidationError(f"invalid discrete alternative ID: {raw_id!r}")
        if not isinstance(label, str) or not label:
            raise ValidationError("discrete alternative label must be non-empty")
        if for_group and any(ch in label for ch in ("@", ",", "=")):
            raise ValidationError(
                f"group discrete label {label!r} must not contain '@', ',', or '='"
            )
        norm_id = raw_id.lower()
        if norm_id in seen:
            raise ValidationError(f"duplicate discrete alternative ID: {norm_id}")
        seen[norm_id] = label
    if norm_default not in seen:
        raise ValidationError(f"default_id {norm_default} is not in alternatives")
    return norm_default, tuple(sorted(seen.items()))


def _parse_group_reply(
    output: str,
    members: tuple[GroupMember, ...],
) -> dict[str, GroupValue]:
    by_name = {member.name: member for member in members}
    result: dict[str, GroupValue] = {}
    for line in output.splitlines():
        if not line:
            continue
        if "=" not in line:
            raise InvalidReplyError(f"malformed group reply line: {line!r}")
        name, typed_val = line.split("=", 1)
        member = by_name.get(name)
        if member is None:
            raise InvalidReplyError(f"unexpected group member in reply: {name!r}")
        if name in result:
            raise InvalidReplyError(f"duplicate group member in reply: {name!r}")
        if member.kind == "bool":
            if typed_val == "boolean:true":
                result[name] = True
            elif typed_val == "boolean:false":
                result[name] = False
            else:
                raise InvalidReplyError(f"invalid boolean group member value: {line!r}")
        elif member.kind == "u64":
            if not typed_val.startswith("u64:"):
                raise InvalidReplyError(f"invalid u64 group member value: {line!r}")
            try:
                val = int(typed_val[4:], 10)
            except ValueError as exc:
                raise InvalidReplyError(f"non-integer u64 group member value: {line!r}") from exc
            if (
                val < member.minimum
                or val > member.maximum
                or (val - member.minimum) % member.step != 0
            ):
                raise InvalidReplyError(f"group member {name}={val} outside declared domain")
            result[name] = val
        else:
            if not typed_val.startswith("discrete:"):
                raise InvalidReplyError(f"invalid discrete group member value: {line!r}")
            chosen = typed_val[9:].lower()
            valid_ids = {alt_id for alt_id, _ in member.alternatives}
            if chosen not in valid_ids:
                raise InvalidReplyError(
                    f"group member {name}={chosen} outside declared alternatives"
                )
            result[name] = chosen
    if len(result) != len(by_name):
        missing = sorted(set(by_name) - set(result))
        raise InvalidReplyError(f"group reply omitted members: {missing}")
    return result
