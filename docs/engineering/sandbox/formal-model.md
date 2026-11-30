# Formal model

The Lean project in `formal/sandbox/` is the specification of the local
sandbox. It states each component's state and operations as definitions,
states the properties those components must keep as theorems, and proves
them. The proofs are checked whenever the project builds.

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
| `Sandbox.Authz` | Request dispatch in `aos-sandboxd`: roles, grants, and the ownership of forks. |
| `Sandbox.System` | The daemon's whole step: request dispatch joined with slot allocation. |
| `Sandbox.Policy` | Host-wide ceilings checked at each start, and per-user counts. |
| `Sandbox.Confine` | The confinement profile's arguments and PID 1's hardening order. |
| `Sandbox.Activation` | The order host resources are created and destroyed in, and crash recovery. |
| `Sandbox.Exec` | Commands, detached jobs and their capture, and the file descriptors that cross the boundary. |
| `Sandbox.Layers` | The writable layer, workspace, and roots a snapshot captures, restores, and forks. |
| `Sandbox.Exports` | Immutable exports and their attachments. |
| `Sandbox.Attach` | Attachments: opening as the owner, replacing, reconciling, and what a payload still holds. |
| `Sandbox.Secrets` | Secret references, their resolution at start, and their lifetime. |
| `Sandbox.Caches` | Private cache layers over read-only seeds. |
| `Sandbox.Alloc` | The slot table and the project ID, user ID range, and address derived from a slot. |
| `Sandbox.Limits` | Disk quota admission against the shared pool. |
| `Sandbox.Net` | The packet filter, rendering a spec to a chain, install order, and published ports. |
| `Sandbox.Observe` | The journal, the audit trail, and their independence from every decision. |
| `SandboxAudit` | Fails the build when a model declaration depends on a nonstandard axiom. |
| `Main` | `sandbox-model`, the executable reference model. |

## What is proved

The theorems an implementation relies on, by area. Each module's comment
lists the rest.

**Store**

| Theorem | Statement |
| --- | --- |
| `closure?_spec`, `closure?_complete` | Any closure `closure?` returns is exactly the set of paths reachable from the roots, and it always answers on a budget above the size of the store. |
| `plan_safe`, `plan_run` | Every mount set an applied plan passes through is closed under references, and the plan ends with exactly the target mounted. |
| `plan_complete`, `plan_restart` | On a store with ranked references a plan from any mount set to any closed target exists, also after an interruption at any change. |
| `procedure_exec` | Executing the update with any interleaving of garbage collection and builds keeps every mounted path valid and the mount set closed, and ends with exactly the desired roots and their closure. |
| `procedure_crash` | An update interrupted after any action, with any concurrent host steps, leaves a safe host from which a new update exists. |
| `start_only_mounts` | Starting a sandbox mounts and does nothing else: it registers no root and realizes nothing. |
| `realize_rooted`, `realize_visible` | After the proxy acknowledges a build, every output is a registered root, and in closure mode its closure is mounted. |
| `refused_iff_not_forwarded` | The proxy forwards neither a request that changes daemon-wide state nor one that carries a trusted build setting. |

**Requests and access**

| Theorem | Statement |
| --- | --- |
| `dispatch_authorized` | A successful request was made by a client whose role allows the operation; a fork also needs the right to create. |
| `viewer_inert`, `grant_below_owner` | A client below operator changes nothing, and no grant gives the owner's role. |
| `sandbox_peer_refused`, `owner_host` | No request from a process inside a sandbox succeeds, and no such process ever owns a sandbox. |
| `record_step`, `share_owner` | No operation changes a sandbox's owner or grants; only the owner or an admin changes the grants. |
| `fork_owner`, `removed_permanent` | A fork's child is a new sandbox owned by the requesting client with no grants, and a removed identifier is never reused. |
| `step_inv` | Across every request, a sandbox holds a slot exactly while it exists and is not removed. |
| `start_allowed` | Every running sandbox's spec satisfied the host policy in force at its last start. |

**Lifecycle and recovery**

| Theorem | Statement |
| --- | --- |
| `copy_quiescent`, `restore_stopped` | A snapshot, fork, or export copies only while no process can write, and a restore replaces the layer only while no process exists. |
| `unit_complete` | Whenever the unit exists, so do the root filesystem, network, complete store, attachments, and published ports, at every point a crash can occur. |
| `stop_from_any`, `start_failed_stopped`, `recover_settled` | Teardown works from every state a crash can leave, a failed start ends stopped, and recovery ends fully up or fully down. |

**Confinement and commands**

| Theorem | Statement |
| --- | --- |
| `render_baseline`, `render_closed` | No grant removes a baseline argument of the profile, and every argument is a baseline argument or comes from a named grant. |
| `spawn_hardened` | PID 1 starts no process before it has installed its filter. |
| `cmds_active`, `stop_clears`, `exit_clears` | A command or job record exists only in a sandbox with a unit; a stop, reboot, or payload exit leaves none. |
| `capture_bounded` | A detached command's captured output never exceeds its limit, and kept plus dropped bytes account for everything written. |
| `sandbox_fds_fresh`, `forward_pty` | A sandbox receives only pipe ends made for the command, and the host accepts only a pseudo-terminal master from a sandbox. |

**Filesystem**

| Theorem | Statement |
| --- | --- |
| `snapshot_restore`, `restore_pinned` | A restore returns exactly the layer and roots the snapshot captured, and its roots are already registered. |
| `pinned_step`, `create_pinned` | Only a store update registers a path that was not registered; a workspace seed registers nothing. |
| `export_kept`, `Exports.step_inv` | An export never changes after publication, and every attachment names an existing export of a same-owner sandbox. |
| `retract_unattached`, `remove_unattached` | An export is deleted, and its sandbox removed, only while no other spec attaches it. |
| `open_permitted`, `export_read_only` | Every attachment a started sandbox has, its owner could open directly with the same access; an export is only ever mounted read-only. |
| `reconcile_exact`, `replace_old_or_new` | Reconciling an attachment ends with exactly the wanted mount from any state, and a replacement shows the old tree or the new one at every step. |
| `held_granted`, `stop_revokes` | Everything a payload holds, the host mounted during this run with the same access; stopping leaves it holding nothing. |
| `Attach.fork_foreign`, `Secrets.fork_foreign` | A fork by another user carries no attachment and no secret reference. |
| `start_readable`, `start_sourced` | A sandbox starts only if its owner may read every secret file, and every delivered value is such a file's contents or what the starting client supplied. |
| `Secrets.step_wf` | A secret value exists only while the sandbox has a unit. |
| `view_origin`, `write_private`, `fresh_empty` | A sandbox reads from a cache only what it wrote or the seed holds, its writes change no seed, and a fork or restore starts from the seed alone. |

**Host resources**

| Theorem | Statement |
| --- | --- |
| `allocate_wf`, `hostUid_disjoint`, `gateway_distinct` | No two sandboxes share a slot, distinct slots have disjoint host user ID ranges, and no sandbox gets the host's gateway address. |
| `admit_within`, `used_within` | Quotas handed out never exceed the pool, so every sandbox can grow to its own quota. |
| `Policy.admit_within` | No user exceeds the per-user sandbox ceiling. |

**Network**

| Theorem | Statement |
| --- | --- |
| `verdict_source`, `verdict_rule`, `verdict_no_chain` | A packet passes only with its sender's own address and a matching rule of its sender; with no chain nothing passes. |
| `render_peer`, `render_resolver` | A sandbox reaches another only by its own rule and only while both have the same owner; the resolver is reachable only with `dns` set. |
| `run_inv` | At every step of bringing the network up, down, or changing its rules, an existing interface has a chain and the chain allows nothing the spec on disk does not. |
| `publish_unique`, `publish_frame`, `mayPublish_plain` | No host endpoint is published by two sandboxes, publishing changes no verdict, and a non-admin publishes only on loopback and an unprivileged port. |

**Audit**

| Theorem | Statement |
| --- | --- |
| `step_records`, `step_audit` | Every handled request appends exactly one record naming the kernel-reported client and the outcome, and alters nothing earlier in the trail. |
| `grant_records` | A change to a sandbox's grants is recorded the same way and moves no slot. |
| `decision_ignores_journal`, `unavailable_inert` | No decision depends on the journal's contents, and with the audit journal unavailable nothing changes. |
| `audit_unforgeable` | An entry from anyone but the daemon is not an audit record, whatever it says. |

## Assumptions

The model takes these platform facts as given. Each is encoded in a
definition rather than an axiom, so the audit keeps the model axiom-free. The
runtime implementation must check each with a VM test.

| Fact | Where the model relies on it |
| --- | --- |
| A bind mount or unmount on a staging directory propagates into the sandbox as one atomic change, keeping its read-only, nosuid, nodev flags and ID mapping, which the sandbox cannot loosen even on a copy. | One `Change` or `Attach.Step` is one observable step; `Mounted.access` never changes. |
| A sandbox can unmount or copy a propagated mount only within its own mount namespace, and that namespace is destroyed when the unit stops. | `Attach.View`; `stop_revokes`. |
| A mount moved beneath another and the removal of the top one never show an empty directory to a concurrent lookup. | `replace_old_or_new`. |
| Mounting an object opened with a user's credentials mounts that object even if its path is replaced afterwards. | `Attach.Opens`. |
| Nix fixes a path's references when it becomes valid, and the references of store paths have no cycles except self-references. | One `Graph` for the whole update; `Ranked` in completeness. |
| The garbage collector deletes no path a registered root reaches. | `Concurrent.collect`. |
| Registering a root through the daemon's realization holds a temporary root until the permanent one exists. | `Effect.addRoot`. |
| The Nix daemon ignores trusted build settings from an untrusted client. | `Proxy.forwards`. |
| The daemon serializes requests and updates for one sandbox with a lock, and creation and forks with one host-wide lock. | `dispatch`, `procedure`, and `System.step` are single atomic steps. |
| `SO_PEERCRED` reports the connecting process's user ID as the host sees it; a process in a sandbox reports an ID in its slot's range. | `Peer.uid`; `Policy.sandboxUids`. |
| The user database reflects a removed group membership at the next request. | `Peer.groups`. |
| A unit can be thawed and then stopped, stopping it kills every process in it, and no transient unit survives a reboot. | `next`, `exit`, and `boot`. |
| A reflink copy shares no later write with its source, and its blocks are charged to the destination's project. | `Layers.Image` and exports are independent values; `Limits`. |
| An XFS project quota keeps everything under a sandbox's project within its quota, and a process in a user namespace cannot change a project ID. | The bound on each sandbox's use in `used_within`. |
| An ID-mapped mount presents stored user IDs shifted into the sandbox's range, and overlayfs supports it for its layers. | `Alloc.hostUid`; snapshots and forks copy no ownership. |
| A child of the sandbox's PID 1 has the same namespaces, cgroup, capability bounding set, no-new-privileges flag, and seccomp filters as PID 1, and can loosen none of them. | `Confine.step`; every `Exec` command is such a child. |
| nspawn applies each argument of the profile as documented, and ignores settings files and inherited environment switches. | `Confine.Arg`. |
| No process in a sandbox can connect to its exec socket, and a file descriptor the helper identifies as a pseudo-terminal master is one. | `Exec.forward`. |
| The kernel reports the interface a packet arrived on; sandbox root cannot change its address, routes, or the host end of its interface; a packet to a host address is never forwarded. | `Packet.sender`; `Dest.resolver`. |
| An nftables transaction applies entirely or not at all, and a drop in the sandbox table is final. | One `Net.Step` is one change. |
| A second listener on a published host endpoint fails to bind. | `Net.publish`. |
| The journal sets an entry's unit and user ID from the sender's credentials, and an unprivileged user can neither write the audit journal nor alter journal files. | `Observe.Sender`. |
| The memory-backed filesystem that holds secrets is not part of the upper layer, and no secret value appears in unit properties, command lines, or the journal. | `Secrets.State.delivered` is not an input to any copy. |
| Each helper either completes its step or leaves it not done as far as the next helper can tell. | One `Activation.Step` is one change. |

## Limits

- The theorems are about the model's definitions. The vectors, not a proof,
  connect them to the implementation, and only on the inputs they list.
- Kernel, systemd, and Nix behavior is outside the model; it enters only
  through the assumptions above. The kernel's enforcement of the confinement
  profile is one of them: the model fixes which arguments the daemon passes,
  not what they prevent.
- The model proves what the daemon does, not what a payload does with what it
  is given. A process in a sandbox can copy a secret into its layer, keep a
  mount the host removed, and misreport a command's exit status.
- Memory and CPU limits are not modeled. The kernel enforces each in one
  step and reclaims or throttles on contention.
- The modules are joined where a property spans them (`System`, `Observe`).
  There is no single state machine over every module.

## Conformance vectors

`sandbox-model COMMAND INPUT` reads one JSON input and prints the model's
answer, computed by the definitions the theorems are about.
`formal/sandbox/vectors/COMMAND/` holds inputs and the model's answers for
that command: `NAME.input.json` and `NAME.expected.json`.

| Command | Runtime part that must reproduce it | What a vector fixes |
| --- | --- | --- |
| `update` | `aos-sbx-store` | The target closure and the ordered root and mount actions of a store update. |
| `requests` | `aos-sandboxd` | The response to each of a sequence of requests, and the resulting owners, phases, grants, slots, and audit record count. |
| `profile` | `aos-sandboxd` | The confinement arguments and the user ID range, project ID, and address of a slot. |
| `network` | `aos-sbx-net` | The chain a spec renders to and the verdict on each packet. |
| `netsteps` | `aos-sbx-net` | Which orders of chain, interface, flow, and spec changes are accepted. |
| `ports` | `aos-sandboxd` | Which publish requests are allowed, denied, or in conflict. |
| `activation` | `aos-sandboxd` | Which orders of resource creation and teardown are accepted, and what recovery makes of a leftover state. |
| `attach` | `aos-sbx-bind` | The mount steps that bring one attachment to its wanted state from any state. |
| `commands` | `aos-sbx-init` | Command numbering, capture accounting, and which records survive each event. |
| `quota` | `aos-sandboxd` | Which sandboxes are admitted against the disk pool. |

The comment above each command in
[`Main.lean`](../../../formal/sandbox/Main.lean) gives its input and output
format. `Main.lean` only translates JSON; every answer comes from a model
definition.

An implementation replays every vector for its part and must produce the
same output; where the output is a list of actions or steps, in the same
order. A vector that expects `{"error": "refused", "step": N}` fixes an order
the implementation must never perform.

To add a vector, write the input, generate the expected file with
`sandbox-model COMMAND`, and review it before committing. The vectors cover
the cases the design depends on; they are examples, and the theorems, not
the vectors, cover all inputs.

Secrets, exports, and caches have no vectors: their definitions take the
host's files and trees as parameters, so a vector would only restate its
input.

## Building and checking

`nix-build -A checks.formal.sandbox` builds the project, which checks every
proof, treats every warning as an error (an unfinished `sorry` proof is one),
runs the axiom audit, and replays the vectors.

To iterate, build the Lean package once and run Lake in the project:

```sh
lean=$(nix-build -A pkgs.lean4 --no-out-link)
cd formal/sandbox
PATH="$lean/bin:$PATH" lake build
.lake/build/bin/sandbox-model update vectors/update/advance-environment.input.json
```

## Changing the model

Change a definition and its theorems in the same commit as the design change
they describe, and update the tables above. A new platform fact becomes a
definition or a theorem hypothesis, never an `axiom`, and gets a row in the
assumptions table.
