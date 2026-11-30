# Formal model

The Lean project in `formal/sandbox/` is the specification of the local
sandbox: its store updates, Nix daemon proxy, lifecycle, request
authorization, snapshots and forks, start and stop order, host identities,
network filter, disk quotas, commands, and host directory binds. It states each component's state and operations as
definitions, states the properties those components must keep as theorems,
and proves them. The proofs are checked whenever the project builds.

The model uses only Lean's core library. It is built by the AOS
[`lean4`](../../../pkgs/toolchain/lean4.nix) package and has no Lake
dependencies, so building it never reaches the network.

## Modules

| Module | Contents |
| --- | --- |
| `Sandbox.Relation` | Reflexive transitive closure of a step relation and its invariant principle. |
| `Sandbox.Store.Closure` | The store reference graph, the closure of a root list, closed mount sets, and the executable `closure?`. |
| `Sandbox.Store.Reconcile` | Mount changes, their safety guards, the dependency-ordered planner `plan`, and its soundness, completeness, and crash-restart theorems. |
| `Sandbox.Store.Update` | GC roots, the host state with a concurrent garbage collector, the full update `procedure`, and its use at start and stop. |
| `Sandbox.Proxy` | The Nix daemon proxy in closure and open mode. |
| `Sandbox.Lifecycle` | The sandbox phase table. |
| `Sandbox.Authz` | Request dispatch in `aos-sandboxd`, including the ownership of forks. |
| `Sandbox.Layers` | The writable layer and roots a snapshot captures, restores, and forks. |
| `Sandbox.Activation` | The order host resources are created and destroyed in, and crash recovery. |
| `Sandbox.Alloc` | The slot table and the project ID, user ID range, and address derived from a slot. |
| `Sandbox.Net` | The host's packet filter for sandbox traffic. |
| `Sandbox.Limits` | Disk quota admission against the shared pool. |
| `Sandbox.Exec` | The commands running in a sandbox and what ends them. |
| `Sandbox.Binds` | Host directories bound into a sandbox, checked against its owner. |
| `Sandbox.System` | The daemon's whole step: request dispatch joined with slot allocation. |
| `SandboxAudit` | Fails the build when a model declaration depends on a nonstandard axiom. |
| `Main` | `sandbox-model`, the executable reference model. |

## What is proved

The theorems an implementation relies on:

| Theorem | Statement |
| --- | --- |
| `closure?_spec` | Any closure `closure?` returns is exactly the set of paths reachable from the roots. |
| `closure?_complete` | `closure?` always answers when its budget exceeds the size of the store. |
| `plan_safe` | Every mount set an applied plan passes through is closed under references. |
| `plan_run` | An applied plan ends with exactly the target mounted. |
| `plan_complete` | On a store with ranked references, a plan from any mount set to any closed target exists. |
| `plan_restart` | A plan interrupted after any change leaves a closed mount set from which a new plan exists. |
| `procedure_exec` | Executing the update with any interleaving of garbage collection and builds keeps every mounted path valid and the mount set closed, and ends with exactly the desired roots and their closure. |
| `procedure_crash` | An update interrupted after any action, with any concurrent host steps, leaves a safe host from which a new update exists. |
| `start_only_mounts` | Starting a sandbox mounts and does nothing else: it registers no root and realizes nothing. |
| `realize_rooted` | After the proxy acknowledges a build, every output is a registered root, in closure and open mode. |
| `realize_visible` | In closure mode, every output's closure is also mounted before the acknowledgement. |
| `handle_monotone` | The proxy never removes a desired root. |
| `copy_quiescent`, `restore_stopped` | A snapshot or fork copies the writable layer only while no process can write it, and a restore replaces it only while no process exists. |
| `dispatch_authorized` | A successful request was made by an authorized client. |
| `owner_stable`, `removed_permanent` | A sandbox's owner never changes, and a removed identifier is never reused. |
| `fork_owner` | A fork's child is a new sandbox owned by the client that asked for it. |
| `snapshot_restore` | A restore returns exactly the layer and roots the snapshot captured, whatever changed in between. |
| `restore_pinned`, `pinned_step` | A restore's roots are already registered, and only a store update registers a path that was not. |
| `unit_complete` | Whenever the unit exists, so do the root filesystem, network, and complete store, at every point a crash can occur. |
| `stop_from_any`, `recover_settled` | Teardown works from every state a crash can leave, and recovery ends fully up or fully down. |
| `allocate_wf`, `hostUid_disjoint` | No two sandboxes share a slot, and distinct slots have disjoint host user ID ranges. |
| `step_inv` | Across every request, a sandbox holds a slot exactly while it exists and is not removed. |
| `admit_within`, `used_within` | Quotas handed out never exceed the pool, so every sandbox can grow to its own quota. |
| `sessions_active`, `stop_clears` | A command runs only in a sandbox with a unit, and a stop or reboot leaves none behind. |
| `start_permitted` | Every host directory a started sandbox binds, its owner could open directly with the same access. |
| `verdict_source`, `verdict_rule` | A packet passes only with its sender's own address and a matching rule of its sender. |

The module comments list each module's remaining theorems.

## Assumptions

The model takes these platform facts as given. Each is encoded in a
definition rather than an axiom, so the audit keeps the model axiom-free. The
runtime implementation must check each with a VM test.

| Fact | Where the model relies on it |
| --- | --- |
| A bind mount or unmount on the staging directory propagates into the sandbox as one atomic change. | One `Change` is one observable step in `Reconcile`. |
| A mount propagated into the sandbox's user-namespaced mount namespace is locked: the sandbox cannot unmount or replace it. | Only `Action`s change `Host.mounted`. |
| Nix fixes a path's references when it becomes valid, and the references of store paths have no cycles except self-references. | One `Graph` for the whole update; `Ranked` in completeness. |
| The garbage collector deletes no path a registered root reaches. | `Concurrent.collect`. |
| Registering a root through the daemon's realization holds a temporary root until the permanent one exists. | `Effect.addRoot`. |
| The daemon serializes requests and updates for one sandbox with a lock. | `dispatch` and `procedure` are single atomic steps. |
| `SO_PEERCRED` reports the connecting process's user ID. | `Peer.uid`. |
| A reflink copy shares no later write with its source. | `Layers.Image` values are independent. |
| An ID-mapped mount presents stored user IDs shifted into the sandbox's range, and overlayfs supports it for the upper layer. | `Alloc.hostUid`; snapshots and forks copy no ownership. |
| The kernel reports the interface a packet arrived on, and a sandbox cannot move or rename the host end of its interface. | `Packet.sender`. |
| Each helper either completes its step or leaves it not done as far as the next helper can tell. | One `Activation.Step` is one change. |
| An XFS project quota keeps a sandbox's upper layer and snapshots within its quota, charging reflinked blocks to each copy. | The bound on each sandbox's use in `used_within`. |
| A process `aos-sbx-exec` starts is in the sandbox's unit before the command runs, and stopping a unit kills every process in it. | `Exec.step` on `stop`. |
| The daemon opens a bind's path with the owner's credentials and mounts the file it opened. | `Binds.Permissions`. |
| cgroup memory and CPU limits confine a sandbox to its spec. | Not modeled; nothing in the model depends on them. |
| systemd thaws a frozen unit before stopping it, and no transient unit survives a reboot. | `next` and `boot`. |

Lazily unmounting a path keeps already open files and running executables
working. The model does not depend on this; it only defines what new lookups
see.

## Limits

- The theorems are about the model's definitions. The vectors, not a proof,
  connect them to the implementation.
- Kernel, systemd, and Nix behavior is outside the model; it enters only
  through the assumptions above.
- Memory and CPU limits are not modeled. The kernel enforces each in one
  step and reclaims or throttles on contention, so they may be overcommitted
  under the limits of the slice that holds every sandbox.
- `aos-sbx-exec` is modeled as far as who may run a command, in which phase,
  and what ends it. Passing file descriptors and joining namespaces are not.
- A private store mode, where a sandbox's builds stay out of the host store,
  is not designed. It would depend on an experimental Nix store type.

## Conformance vectors

`formal/sandbox/vectors/` holds update requests and the model's answers. Each
`NAME.input.json` lists a store graph and a sandbox's current roots, current
mounts, and desired roots; `NAME.expected.json` is what
`sandbox-model update` prints for it:

```text
input:    {"graph": [{"path": P, "refs": [P, ...]}, ...],
           "roots": [P, ...], "mounted": [P, ...], "desired": [P, ...]}
expected: {"target": [P, ...],
           "actions": [{"op": "addRoot" | "mount" | "unmount" | "dropRoot", "path": P}, ...]}
       or {"error": "closure" | "plan"}
```

An implementation of the store helper must replay every vector through its
planner and produce the same actions in the same order. A new vector's expected file is
generated with `sandbox-model update` and reviewed before it is committed.

## Building and checking

`nix-build -A checks.formal.sandbox` builds the project, which checks every
proof, treats every warning as an error (an unfinished `sorry` proof is one),
runs the axiom audit, and replays the vectors.

To iterate, build the Lean package once and run Lake in the project:

```sh
lean=$(nix-build -A pkgs.lean4 --no-out-link)
cd formal/sandbox
PATH="$lean/bin:$PATH" lake build
.lake/build/bin/sandbox-model update vectors/advance-environment.input.json
```

## Changing the model

Change a definition and its theorems in the same commit as the design change
they describe, and update the tables above. A new platform fact becomes a
definition or a theorem hypothesis, never an `axiom`, and gets a row in the
assumptions table.
