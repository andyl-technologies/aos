# Local sandboxes

A sandbox is an isolated Linux environment on one host: a `systemd-nspawn`
container with its own writable layer and workspace, resource limits, network
namespace, and a `/nix/store` that shows only the store paths it asked for.
Sandboxes serve development shells, builds, CI jobs, and automation through
one CLI.

The design is specified as a Lean model, which
[Formal model](formal-model.md) describes. Native integration with Terrane
content-addressed trees is described in
[Terrane integration](terrane-integration.md). The model is the reference an
implementation is built from: it fixes every schema, path, unit property,
`systemd-nspawn` argument, firewall rule, wire message, command-line form,
helper invocation, and daemon procedure, and proves the properties below.
This page explains the design and its reasons; where it and the model
differ, the model is right. The runtime binaries (`aos-sandbox`, `aos-sandboxd`,
`aos-sbx-init`, and the privileged `aos-sbx-*` helpers) live in
`crates/sandbox/`, the host module lives in `modules/services/sandbox.nix`, and
`aos-sandbox-core` reproduces every conformance vector emitted by the Lean model.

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
| `aos-sbx-rootfs` | Mounts the EROFS base image under an overlay whose upper layer sits on XFS with a per-sandbox project quota, the workspace, and cache layers; reflink-copies for snapshots, restores, and forks. |
| `aos-sbx-tree` | Unpacks a workspace seed and copies an export. |
| `aos-sbx-net` | Creates the network namespace and interface and writes the sandbox's filter chain. |
| `aos-sbx-store` | Registers GC roots and keeps the sandbox's store mounts equal to the closure of its roots. |
| `aos-sbx-bind` | Opens attachment sources as the owner and keeps the attachment mounts equal to the spec. |
| `aos-sbx-nixproxy` | Filters the sandbox's Nix daemon socket and registers realized paths before replying. |
| `aos-sbx-exec` | Hands a command request and fresh pipe ends to a sandbox's PID 1. |
| `aos-sbx-init` | PID 1 inside a sandbox. Installs the seccomp filter, then starts every command. |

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
base images, attachment and secret sources, destinations, and ports a spec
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
still valid and realizes nothing. The base image is a store path rooted the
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

## Secrets

A spec names secrets by reference: a host file, or a value supplied with the
start request. At every start the daemon reads each file with the owner's
credentials and the unit presents the values on a read-only, memory-backed
filesystem. Nothing persistent holds a value, so snapshots, forks, and
exports never contain one the daemon delivered. An agent socket is forwarded
through a proxy that runs as the owner.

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

Each sandbox's `/nix/store` is a slave bind of a host staging directory
holding one read-only bind mount per visible store path. The host changes the
staging directory, and mount propagation applies each change inside the
running sandbox. The sandbox records *roots*; its visible store is the
closure of those roots.

Three decisions follow from the model's theorems:

- **Mount order within an update.** Doing every mount before every unmount is
  not enough, because each mount is visible as soon as it is made. Mounts go
  dependency-first and unmounts referrer-first, so no state a process can
  observe exposes a path without its references.
- **Realizing and rooting are one operation.** The helper registers a root
  through the Nix daemon's realization, which holds a temporary root while it
  builds or substitutes. Realizing first and rooting afterwards would let the
  garbage collector delete the path in between.
- **Impossible orders fail closed.** The planner refuses a graph with a
  reference cycle between distinct paths rather than mount a path before its
  dependency. A Nix store cannot contain such a cycle, and the model proves
  the planner always succeeds on any store without one.

In closure mode, builds inside a sandbox go through `aos-sbx-nixproxy`, which
forwards ordinary daemon requests and adds each realized path to the
sandbox's roots before it replies. It refuses requests that change
daemon-wide state and requests that carry a trusted build setting, and it
connects to the host daemon as an untrusted user, so a build submitted from a
sandbox never runs with extra host paths exposed.

An open mode instead shows the whole host store read-only. The proxy still
serves the daemon socket in open mode and registers each realized path as a
root, although it mounts nothing. A build's result links live inside the
sandbox where the host's garbage collector cannot see them, so without those
roots it would delete the outputs from under the sandbox.

## Not built

- **Sandboxes created from inside a sandbox.** A sandbox runs nested
  unprivileged containers instead; whatever one of those can do, its parent
  could already do. Daemon-managed children would let a hostile payload
  drive root's mount, network, and unit setup.
- **Hostname network rules.** Shared addresses admit unrelated sites, and the
  name's owner chooses where it points.
- **Tokens, expiring grants, projects, and cross-owner exports.**
- **A private store mode**, which would depend on an experimental Nix store
  type.
