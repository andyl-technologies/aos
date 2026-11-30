# Local sandboxes

A sandbox is an isolated Linux environment on one host: a `systemd-nspawn`
container with its own writable layer, resource limits, network namespace,
and a `/nix/store` that shows only the store paths it asked for. Sandboxes
serve development shells, builds, CI jobs, and automation through one CLI.

The design is specified first as a Lean model, which
[Formal model](formal-model.md) describes. The runtime binaries below are not
implemented yet; their behavior must match the model's definitions, and the
store helper must reproduce the model's conformance vectors.

## Scope

- One host. There is no coordinator, placement, or cross-host migration.
- One privileged daemon decides; small helpers act. Each helper does one job,
  keeps no state of its own, and can be rerun after a crash.
- State has two owners: systemd owns runtime state (units, cgroups, the
  freezer), and the sandbox directory owns persistent state (its spec, layers,
  and GC roots). Nothing else keeps a record that must agree with them.

## Components

| Component | Responsibility |
| --- | --- |
| `aos-sandbox` | Unprivileged CLI. Speaks only the daemon socket. |
| `aos-sandboxd` | Socket-activated root daemon. Identifies clients with `SO_PEERCRED`, authorizes, serializes requests per sandbox with `flock`, writes specs, and drives systemd. |
| `aos-sbx-rootfs` | Mounts the EROFS base image under an overlay whose upper layer sits on XFS with a per-sandbox project quota; reflink-copies the upper layer for snapshots, restores, and forks. |
| `aos-sbx-net` | Creates the network namespace, its interface, and the host filter rules for the sandbox's allowed destinations. |
| `aos-sbx-store` | Registers GC roots and keeps the sandbox's store mounts equal to the closure of its roots. |
| `aos-sbx-nixproxy` | Filters the sandbox's Nix daemon socket and exposes realized paths before replying. |
| `aos-sbx-exec` | Runs a command inside a sandbox with the client's file descriptors. |
| `aos-sbx-init` | Minimal PID 1 inside a sandbox. |

The model covers the daemon's authorization, lifecycle, start and stop
order, identity allocation, quota admission, and bind checks; what
`aos-sbx-rootfs` keeps in a snapshot; the `aos-sbx-net` filter; what ends an
`aos-sbx-exec` command; `aos-sbx-store`; and `aos-sbx-nixproxy`.
[Formal model](formal-model.md#limits) lists what it leaves out.

## Starting, stopping, and recovery

A running sandbox has four host resources: its root filesystem, its network
namespace, its store mounts, and its systemd unit. A start creates them in
that order and a stop destroys them in the reverse order, so the unit, and
with it every process, exists only while the other three are complete.

The daemon keeps no record of a start in progress. After a crash or reboot it
looks at what exists: a sandbox with a unit is running, and any other
leftover resource is torn down by the ordinary stop steps, which the model
proves work from every state a crash can leave. A start mounts the closure of
roots that are already registered, so it never waits on the Nix daemon.

## Snapshots, restores, and forks

A snapshot copies the upper layer while the sandbox is stopped or frozen. A
restore replaces it and needs a stopped sandbox, because frozen processes
still hold files of the layer being replaced. A fork copies it into a new
sandbox owned by the client that asked for the fork.

An upper layer refers to store paths, so a snapshot records the sandbox's
store roots with the layer and keeps them registered as GC roots in its own
directory until it is deleted. A restore therefore brings back roots that are
still valid and realizes nothing. The base image is a store path rooted the
same way.

## Host identities

The daemon gives each sandbox one slot from a bounded table when it is
created and frees it when the sandbox is removed. The sandbox's XFS project
ID, host user ID range, and network address are all computed from the slot.
Sandbox identifiers are never reused; slots are.

Upper layers store the user IDs the sandbox sees, and the sandbox's host
range is applied with an ID-mapped mount. Copies made for snapshots and forks
therefore need no ownership rewrite.

A sandbox holds its slot exactly while it exists and is not removed. Creating
or forking a sandbox fails without changing anything when no slot is free.

## Resource limits

Each sandbox's upper layer and snapshots share one XFS project quota. The
daemon creates or forks a sandbox only if its quota fits in what the pool has
not already handed out. Reflink copies keep real use well below the quotas,
but an overcommitted pool that fills fails writes in every sandbox at once;
without overcommit each sandbox can always grow to its own quota.

Memory and CPU limits are set on the sandbox's unit and may be overcommitted,
because the kernel reclaims and throttles them. One slice holds every sandbox
and caps their total.

## Commands

`aos-sbx-exec` places a command's process in the sandbox's unit before the
command starts. The unit's limits bind it, a freeze stops it, and a stop or
reboot ends it; no command outlives its sandbox.

## Host directories

A spec may bind host directories into the sandbox: a source checkout, or a
build cache such as Bazel's shared by several of one user's sandboxes. The
daemon mounts as root, so at every start it opens each path with the owner's
credentials and mounts the file it opened. A sandbox never reaches a path its
owner could not open directly. Toolchains for Bazel and other build systems
come from the sandbox's store roots like any other store path.

## Network

The host filters packets by the interface they arrive on. It drops a packet
whose source address is not the sending sandbox's own, and passes one only if
the sandbox's spec allows its destination. With no rules a sandbox reaches
nothing, including the host and other sandboxes.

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
forwards ordinary daemon requests, refuses requests that change daemon-wide
state, and adds each realized path to the sandbox's roots before it replies.
An open mode instead binds the whole host store read-only. The proxy still
serves the daemon socket in open mode and registers each realized path as a
root, although it mounts nothing. A build's result links live inside the
sandbox where the host's garbage collector cannot see them, so without those
roots it would delete the outputs from under the sandbox.
