# Local sandboxes

A sandbox is an isolated Linux environment on one host: a `systemd-nspawn`
container with its own writable layer and workspace, resource limits, network
namespace, and a `/nix/store` that shows only the store paths it asked for.
Sandboxes serve development shells, builds, CI jobs, and automation through
one CLI.

The design is specified as a Lean model, which
[Formal model](formal-model.md) describes. Native integration with Terrane
content-addressed trees is described in
[Terrane integration](terrane-integration.md), and hierarchical nesting,
ephemeral direct-PID-1 build workers, and the zero-`nix-daemon` build broker
are described in [Build broker and nesting](build-broker.md). The model is the reference an
implementation is built from: it fixes every schema, path, unit property,
`systemd-nspawn` argument, firewall rule, wire message, command-line form,
helper invocation, and daemon procedure, and proves the properties below.
This page explains the design and its reasons; where it and the model
differ, the model is right. The runtime binaries (`aos-sandbox`, `aos-sandboxd`,
`aos-sandbox-ability-handler`, `aos-sbx-init`, and the privileged `aos-sbx-*`
helpers) live in `crates/sandbox/`, the native host package module lives in
`pkgs/tools/_aos-sandbox/` (with a compatibility shim at
`modules/services/sandbox.nix`), the guest base module lives in
`pkgs/system/_aos-sandbox-guest/`, and `aos-sandbox-core` reproduces every
conformance vector emitted by the Lean model.

## Scope

- One host. There is no coordinator, placement, or cross-host migration.
- One privileged daemon decides; small helpers act. Each helper does one job,
  keeps no state of its own, and can be rerun after a crash.
- State has two owners: systemd owns runtime state (units, cgroups, the
  freezer), and the sandbox directory owns persistent state (its spec, layers,
  and GC roots). Nothing else keeps a record that must agree with them.
- The host hands things to a sandbox and never goes inside: no host process
  enters a sandbox's namespaces, and the host trusts nothing a sandbox
  reports.
- The kernel is shared. A kernel bug reachable from a sandbox compromises the
  host; a workload that needs a stronger boundary needs a virtual machine.

The platform is Linux 6.18 and systemd 261. Earlier systemd releases cannot
start a container with a private user namespace in a network namespace the
host owns.

## Components

| Component | Responsibility |
| --- | --- |
| `aos-sandbox` | Unprivileged CLI. Speaks only the daemon socket; copies a command's bytes and forwards ports itself. |
| `aos-sandboxd` | Socket-activated root daemon. Identifies clients with `SO_PEERCRED`, authorizes, serializes requests per sandbox with `flock`, writes specs, drives systemd, and writes the audit record. |
| `aos-sandbox-ability-handler` | Native AOS ability provider implementing `aos.abilities.sandbox.operations.ensure` (idempotent observe/apply/remove with live `config-sync` updates and `unavailable` fallback when the XFS state pool is absent). |
| `aos-sbx-rootfs` | Mounts the read-only base root tree (Nix store path or issuer-verified Terrane tree via `terrane-fuse --uid/--gid` / XFS fallback) under an overlay whose upper layer sits on XFS with a per-sandbox project quota, manages live `MS_SHARED` `/run/host/config` hot-swaps via `MOVE_MOUNT_BENEATH`, prepares `/run/host/profile`, and reflink-copies for snapshots, restores, and forks. |
| `aos-sbx-tree` | Unpacks a workspace seed and copies an export. |
| `aos-sbx-net` | Creates the network namespace and interface and writes the sandbox's filter chain. |
| `aos-sbx-store` | Registers host GC roots, mounts the sandbox's writable XFS-quota `/nix/store` and `/nix/var`, keeps lower read-only closure mounts equal to its roots, and atomically syncs `/run/host/profile/{bin,sbin}` symlinks. |
| `aos-sbx-bind` | Opens attachment sources as the owner and keeps the attachment mounts equal to the spec. |
| `aos-sbx-exec` | Hands a command request and fresh pipe ends to a sandbox's PID 1. |
| `aos-sbx-init` | Confined seccomp trampoline and command/PTY agent inside a sandbox: installs the seccomp filter first, forks the exec agent into `/sys/fs/cgroup/aos-agent.scope`, runs Phase-1 native container setup, and hands PID 1 to guest `/lib/systemd/systemd`. |

## Confinement

Every sandbox runs under one fixed profile; a spec cannot loosen it. Root
inside is root of a private user namespace: it can mount, change root, trace
its own processes, and create further namespaces, so build sandboxes and
unprivileged containers work inside. It cannot load modules, use `bpf`,
performance events, io_uring, or kernel keyrings, open raw sockets, reach
netfilter, see a real device, or change its network address. Only 64-bit
system calls are allowed. The one optional grant is `/dev/fuse`.

The profile is nspawn's own options and unit properties, plus three seccomp
rules `aos-sbx-init` installs before it reads anything the payload controls.
There is no sandbox-specific SELinux or Landlock policy.

The daemon refuses every request from a user ID in the range sandboxes map
to, so a process inside a sandbox is never authorized even if the daemon's
socket is attached into it.

## Starting, stopping, and recovery

A running sandbox has six host resources: its root filesystem, its network
namespace and filter chain, its store mounts, its attachment mounts, the
listeners of its published ports, and its systemd unit. A start creates them
in that order and a stop destroys them in the reverse order, so the unit, and
with it every process, exists only while the others are complete.

The daemon keeps no record of a start in progress. After a crash or reboot it
looks at what exists: a sandbox with a unit is running, and any other
leftover resource is torn down by the ordinary stop steps, which the model
proves work from every state a crash can leave. A start that fails is torn
down the same way and reports the step that failed; the retry is the same
command. A start mounts the closure of roots that are already registered, so
it never waits on the Nix daemon.

To stop a frozen sandbox the daemon thaws the unit first. A sandbox whose
PID 1 exits, or which the kernel kills for exceeding its memory limit, is
stopped.

## Access

A sandbox has one owner, the user who created it, and the owner never
changes. The owner may grant other host users and groups one of two roles:

| Role | May |
| --- | --- |
| viewer | Read status, logs, and events. |
| operator | Also start, stop, freeze, run commands, update store roots, snapshot, and fork. |
| owner, admin | Also restore, remove, export, change attachments, secrets, network rules, limits, and grants. |

Whoever can run a command in a sandbox is root inside it, so an operator
reads the whole writable layer and every delivered secret, and acts with the
owner's access to the sandbox's attached host directories. Viewer is the only
role that keeps them private.

A fork belongs to the client that asked for it and has no grants. If that
client is not the parent's owner, the fork also has no attachments and no
secret references: they would be opened with the new owner's credentials, at
paths the old owner chose.

A root-owned policy file sets host-wide ceilings: sandboxes per user, and the
base root trees, attachment and secret sources, destinations, and ports a spec
may name. Authority ceilings are checked at every start, so tightening the
policy applies at each sandbox's next start. There are no tokens, expiring
grants, or projects.

## Commands

`aos-sbx-init` starts every command by forking, so each inherits the whole
confinement profile. `aos-sbx-exec` passes it the request and three fresh
pipe ends; the client gets the other ends and copies its own bytes. For a
terminal, PID 1 allocates the pseudo-terminal inside the sandbox, and its
master is the only file descriptor the host ever accepts from a sandbox. The
client's own terminal never reaches the payload.

An attached command ends when its client disconnects. A detached command
keeps running; its output is captured up to a limit on the sandbox's own
memory-backed filesystem. Commands and their records last only as long as
the unit. Port forwarding runs in the CLI and listens on loopback by default.

Exit statuses and captured output are what the sandbox's PID 1 reports; a
hostile payload can falsify them.

## The workspace, snapshots, restores, and forks

Each sandbox has a workspace at `/work`, a directory beside the overlay's
upper layer. At creation the CLI may seed it by streaming a directory the
caller can read; the daemon unpacks the stream and keeps no reference to the
source.

A snapshot copies the upper layer and workspace while the sandbox is stopped
or frozen. A restore replaces them and needs a stopped sandbox, because
frozen processes still hold files of the layer being replaced. A fork copies
them into a new sandbox.

An upper layer refers to store paths, so a snapshot records the sandbox's
store roots with the layer and keeps them registered as GC roots in its own
directory until it is deleted. A restore therefore brings back roots that are
still valid and realizes nothing. The base root tree is a store path rooted the
same way.

## Exports

A sandbox shares files through an export: an immutable copy of a workspace
subtree, published under a name while the sandbox is stopped or frozen.
Another sandbox of the same owner attaches it read-only; the owner reads it
on the host through a view that cannot execute anything. An export holds only
directories, regular files, and symbolic links.

The daemon knows nothing about version control. To move commits, fetch from
an attached export inside the consumer, or write a bundle into the workspace
and export that. On the host, read a bundle; do not run a version-control
tool inside an export, whose repository configuration the sandbox wrote.

An export is deleted, and its sandbox removed, only while no spec attaches
it.

## Attachments

A spec may attach host directories and exports under `/mnt/NAME`, and an
attachment can be added, replaced, or removed while the sandbox runs. At
every start and attach the daemon opens the source with the owner's
credentials and mounts what it opened, so a sandbox never reaches a path its
owner could not open directly. A replacement appears with no moment at which
the directory is empty.

Detaching is not revocation. The kernel does not lock a mount that reaches a
running sandbox by propagation: the payload can keep its own copy. The host
guarantees only what it adds, and stopping the sandbox is the only way to
take something back. The same is true of store mounts.

## Secrets and native credential bridge

A spec names secrets by reference: a host file, or a value supplied with the
start request. At every start the daemon reads each file with the owner's
credentials and the unit presents the values on a read-only, memory-backed
filesystem at `/run/host/credentials`. Nothing persistent holds a value, so
snapshots, forks, and exports never contain one the daemon delivered. An agent
socket is forwarded through a proxy that runs as the owner.

Inside the guest, `aos-activation-systemd`'s `credential.deliver` handler
recognizes the internal read-only `container` mode and authorizes unencrypted
host-delivered secrets from `/run/host/credentials` only after verifying
read-only `ramfs`/`tmpfs` mount properties (`ST_RDONLY`), root ownership,
no-symlink custody, and zero source ambiguity. Guest services therefore declare
their secrets with the same `aos.abilities.credential.operations.deliver`
contract used on bare-metal hosts.

A process in the sandbox can still copy a secret into its layer or send it
to any destination its network rules allow.

## Build caches

A cache in a spec is a private writable layer over an optional read-only
seed. The private layer is charged to the sandbox's quota, never copied into
a snapshot, fork, or export, emptied by a restore, and removed with the
sandbox. Nothing a sandbox writes to a cache is read by anything else, unless
its owner attached the same writable directory to both.

Most build caches cannot detect a poisoned entry, so a writable cache must
not be shared with a less trusted sandbox. Pinned inputs belong in the store.

## Identifiers, files, and formats

A sandbox is known to the daemon by a number taken from a counter that only
grows; its directories, unit, interface, and filter chains are named by that
number. Its name is a label unique among its owner's sandboxes, which the CLI
resolves to the number before it sends a request, so no path or unit name is
ever built from text a user chose.

The spec and the administrator's policy are JSON files. The spec is
validated completely before anything is created, and each start checks it
again against the policy in force, so tightening the policy takes effect at
the next start. Requests and replies are length-prefixed JSON frames on the
daemon's socket. The CLI accepts any unambiguous prefix of a command word and
never abbreviates an option.

## Host identities

The daemon gives each sandbox one slot from a bounded table when it is
created and frees it when the sandbox is removed. The sandbox's XFS project
ID, host user ID range, and network address are all computed from the slot.
Sandbox identifiers are never reused; slots are. A sandbox holds its slot
exactly while it exists and is not removed, and creating or forking fails
without changing anything when no slot is free.

Upper layers store the user IDs the sandbox sees, and the sandbox's host
range is applied with an ID-mapped mount. Copies made for snapshots and forks
therefore need no ownership rewrite.

## Resource limits

Each sandbox's upper layer, workspace, snapshots, exports, and cache layers
share one XFS project quota. The daemon creates or forks a sandbox only if
its quota fits in what the pool has not already handed out, so each sandbox
can always grow to its own quota.

Memory and CPU limits are set on the sandbox's unit and may be overcommitted,
because the kernel reclaims and throttles them. One slice holds every sandbox
and caps their total.

## Network

Each sandbox has a network namespace the host owns, joined by one routed
interface. The host filters by the interface a packet arrived on, drops a
packet whose source address is not the sandbox's own, and passes one only if
a rule in the spec allows it. A rule names an address range, the internet, or
another sandbox of the same owner; hostnames are not rules. With no rules a
sandbox reaches nothing, including the host and other sandboxes. With `dns`
set it may query the host's stub resolver, the only host service a sandbox
can reach. Sandboxes have IPv4 only: the filter drops IPv6 from a sandbox
interface, so there is no second address family to keep in step with the
rules.

Rules are installed before the interface exists and removed after it is
gone, and a change to a running sandbox's rules is ordered so that the filter
is never wider than the spec on disk. The host firewall must accept traffic
from sandbox interfaces for any of this to pass.

A published port is a host listener that connects into the sandbox's
loopback. It adds no filter rule. An owner may publish on loopback and an
unprivileged port; anything else needs an admin. No two sandboxes publish the
same host endpoint.

## Status, events, and audit

Status is computed at each query from the sandbox directory, the unit, its
cgroup, and the quota. Payload output, the unit's own records, and the
daemon's audit records are journal entries; no decision reads them.

The daemon writes one audit record per request, naming the kernel-reported
client and the outcome, before it replies, and changes nothing if the record
cannot be written. Readers take as audit only what the journal itself
attributes to the daemon, so neither a payload nor a host user can forge a
record.

## The sandbox store

Each sandbox has its own writable, XFS-quota-charged `/nix/store` and `/nix/var`
mounted directly on the sandbox root with `MS_SHARED` mount propagation, plus
one read-only bind mount per visible host closure path underneath it. The host
changes those closure mounts in `aos-sbx-store`, and mount propagation applies
each change inside the running sandbox. The sandbox records *roots*; its
visible lower store is the closure of those roots, seeded into its local
`/nix/var/nix/db/db.sqlite`.

Three decisions follow from the model's theorems:

- **Mount order within an update.** Doing every mount before every unmount is
  not enough, because each mount is visible as soon as it is made. Mounts go
  dependency-first and unmounts referrer-first, so no state a process can
  observe exposes a path without its references.
- **Realizing and rooting are one operation.** When adding a root from the
  host, the helper registers it through the Nix daemon's realization, which
  holds a temporary root while it builds or substitutes. Realizing first and
  rooting afterwards would let the garbage collector delete the path in
  between.
- **Impossible orders fail closed.** The planner refuses a graph with a
  reference cycle between distinct paths rather than mount a path before its
  dependency. A Nix store cannot contain such a cycle, and the model proves
  the planner always succeeds on any store without one.

The host `nix-daemon` socket is never exposed inside a sandbox (proved
unconditionally by `Sandbox.Unit.argv_no_host_nix_daemon`). All builds run
inside the sandbox's own cgroup, XFS project quota, and network namespace,
writing only to the sandbox-local store. Artifacts meant to outlive the sandbox
are published explicitly to Terrane or immutable exports.

## Native AOS abilities and APM runtime

`pkgs.mkSandboxBase` (in `pkgs/system/_aos-sandbox-guest/`) and
`pkgs.aos-sandbox-base` share the exact same `evalContainerDeployment`
and `pkgs.ociTools.mkContainerRoot` pipeline used by AOS OCI containers
(`pkgs/containers/_aos-oci-backend/`), composing `pkgs.aos-sandbox-guest` on
top of a plain merged-usr rootfs tree. It ships D-Bus, `apm`,
`aos-package-runtime`, `aos-configuration-provider`,
`aos-filesystem-provider`, `aos-init-provider`, `aos-host-policy`, and
`systemd.handlers` in its authenticated deployment bundle at
`/usr/lib/aos-container/native-deployment`, with guest bootstrap services
(`sandbox-setup`, `nix-daemon`, `aos-sandbox-config`) declared through
`aos.services` (`bootstrap = true`).

Boot follows AOS's two-phase container activation contract:

1. Before `execve("/lib/systemd/systemd")`, `aos-sbx-init` runs
   `/usr/lib/aos-container/setup --setup-only` synchronously to materialize
   Phase-1 installation effects (bootstrap units for `dbus.service`,
   `aos-container-startup.service`, and `multi-user.target`) and record the
   PID 1 start time in `/nix/var/nix/.aos-container-ready`. Because `execve`
   preserves PID 1's kernel start time, the readiness marker matches guest
   `systemd` across the handoff.
2. Guest `systemd` starts `dbus.service` and `aos-container-startup.service`,
   which runs Phase-2 complete activation and publishes
   `/run/aos/container-service-ready` before `multi-user.target` signals
   `sd_notify(READY=1)` to `systemd-nspawn`.

Inside a running sandbox, `AOS_RUNTIME=container` is set by default for `exec`,
`shell`, and systemd units, and `PATH` places `/run/host/profile/bin:/run/host/profile/sbin`
(populated atomically by `aos-sbx-store` from registered store roots without
mutating the overlay upper layer) immediately after per-user/root profiles.
When `aos.sandbox.hostRegistry` is configured on the host, the registry tree is
bind-mounted read-only at `/run/host/registry` so `aos sandbox store install`
can install APM packages offline inside the guest. Host-only abilities (EROFS
`/etc`, kernel modules/sysctls, host `nftables`, `networkd`/`resolved`, host
`nix-store-provider`, EFI boot commit, and TPM attestation) remain disabled via
`aos.initSystem.container = true`.

### Live `/run/host/config` hot-swap and host-side sandbox abilities

- **Unconditional `/run/host/config` propagation (`Runtime::Config`)**:
  `Sandbox.Unit` unconditionally bind-mounts `/run/aos-sandbox/<id>/config`
  read-only at `/run/host/config` (`MS_SHARED` peer group created by
  `aos-sbx-rootfs up`), staging active modules under `/run/host/config/modules`.
  `aos sandbox config sync` sends the `"config-sync"` wire verb to atomically
  replace `Item::Config` and swap the live `config/modules` mount via
  `MOVE_MOUNT_BENEATH` while the sandbox stays running; passing `--apply` runs
  guest `aos-sandbox-apply-host-config` immediately.
- **Guest convergence (`aos-sandbox-config.service`)**: ordered
  `After=aos-container-startup.service dbus.service` and `Before=multi-user.target`
  with `ConditionDirectoryNotEmpty=/run/host/config/modules`. It hashes sorted
  `/run/host/config/modules/*.nix`, skips evaluation when unchanged, syncs only
  `00-host-*.nix` entries in `/var/lib/aos/config/modules.d` (preserving
  interactive runtime modules added via `aos sandbox config add`), and runs
  `apm config apply`. Because `systemd-nspawn` uses `--notify-ready=yes`,
  `aos sandbox start` blocks until first-boot configuration has converged.
- **Native host package module & `aos.abilities.sandbox.operations.ensure`**:
  `pkgs/tools/_aos-sandbox/` declares every host sandbox resource (groups,
  kernel modules, sysctls, firewall deferral, `aos-sbx-gateway`, `aos-sbx-dns`,
  socket-activated `aos-sandboxd`) through native AOS abilities, and reconciles
  declarative `aos.sandbox.sandboxes.<name>` entries through the typed
  `aos.abilities.sandbox.operations.ensure` ability (`aos-sandbox-ability-handler`,
  phase `startup`, strict ownership markers, live `config-sync` for config-only
  changes, and graceful `unavailable` status when the XFS state pool is absent
  and `requireStatePool = false`). `modules/services/sandbox.nix` delegates
  tailored `packages`/`modules` base synthesis to `pkgs.mkSandboxBase`.

## Not built

- **Sandboxes created from inside a sandbox.** A sandbox runs nested
  unprivileged containers instead; whatever one of those can do, its parent
  could already do. Daemon-managed children would let a hostile payload
  drive root's mount, network, and unit setup.
- **Hostname network rules.** Shared addresses admit unrelated sites, and the
  name's owner chooses where it points.
- **Tokens, expiring grants, projects, and cross-owner exports.**
- **Host Nix daemon proxying.** Guest builds execute inside the sandbox rather
  than escaping to the host `nix-daemon`.
