# Formal model

The Lean project in `formal/sandbox/` is the specification of the local
sandbox, and the only one: an implementation is built from it. It has two
layers.

- The **abstract** modules state each component's state and operations and
  prove the properties the design depends on: what a sandbox can see, reach,
  and keep, and what survives a crash.
- The **concrete** modules fix everything an implementation would otherwise
  have to choose: the spec and policy schemas, every path and unit name, the
  unit's properties and `systemd-nspawn` arguments, the firewall text, the
  wire protocol, the command line, each helper's command line and contract,
  PID 1's protocol, and the daemon's ordered procedure for each request. Their
  theorems tie these to the abstract layer.

The proofs are checked whenever the project builds.
[`Sandbox.lean`](../../../formal/sandbox/Sandbox.lean) maps each program to
the modules that specify it and gives a reading order.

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
| `Sandbox.Lifecycle` | The sandbox phase table. |
| `Sandbox.Authz` | Request dispatch in `aos-sandboxd`: roles, grants, and the ownership of forks. |
| `Sandbox.System` | The daemon's whole step: request dispatch joined with slot allocation. |
| `Sandbox.Policy` | Host-wide ceilings checked at each start, and per-user counts. |
| `Sandbox.Confine` | The confinement profile: capabilities kept and dropped, denied system calls, address families, PID 1's own filter rules, devices, kernel settings, and PID 1's hardening order. |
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
| `Sandbox.Text` | Text as character lists, decimal numbers, names, and paths, with their parsers. |
| `Sandbox.Addr` | IPv4 addresses and ranges, the reserved ranges, and their text forms. |
| `Sandbox.Spec` | The sandbox spec: every field, its bounds, and the validation that names each problem. |
| `Sandbox.HostPolicy` | The administrator's policy file and the refusals it produces for a spec. |
| `Sandbox.Layout` | Every persistent and runtime path, unit name, and interface name. |
| `Sandbox.Unit` | The sandbox unit's properties and the exact `systemd-nspawn` argument list. |
| `Sandbox.Firewall` | The nftables rules for a sandbox, their evaluation, and the script text. |
| `Sandbox.Wire` | Framing, the requests, their verbs, results, and exit statuses. |
| `Sandbox.Cli` | The command table, abbreviation, flag scanning, and value parsers. |
| `Sandbox.Daemon` | The ordered effects of each request, start and stop, recovery, and admission. |
| `Sandbox.Ids` | Sandbox identifiers and the counter they come from. |
| `Sandbox.Helpers` | Each helper call: its command line and its contract. |
| `Sandbox.Tree` | What a seed accepts and what an export keeps. |
| `Sandbox.Init` | PID 1's replies, control messages, exit statuses, and a command's environment. |
| `Sandbox.Report` | Phase observation, status fields, journals, and the audit record's fields. |
| `Sandbox.Disclosure` | Multi-tenant observational non-interference (`listView`, `statusView`), cross-owner firewall isolation, and secret-value non-disclosure. |
| `Sandbox.Nesting` | Hierarchical sandbox nesting: monotonic depth/child/disk/resource/network/domain attenuation, zero host authority on child sockets, strict subtree visibility, and bottom-up cascade teardown ordering. |
| `Sandbox.NetProxy` | Shared host network proxy (`aos-net-proxy`): `SO_MARK` attribution encoding/decoding, hostname allowlists & attenuation, IPv4/IPv4-mapped-IPv6/IPv6 SSRF exclusion, gated `CONNECT` + TLS SNI verification, monotonic proxy network attenuation, and domain-scoped CAS/singleflight non-interference. |
| `Sandbox.Programs` | Table of all 12 binaries, their identities, specifying modules, vector commands, and capability-separation theorems (mechanically checked against the tree). |
| `SandboxAudit` | Fails the build when any `Sandbox` declaration (including `_private` helpers) depends on a nonstandard axiom. |
| `Reference` | The JSON schemas of the spec and policy, and the 34 reference commands. Translation only; not audited. |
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
| `procedure_crash`, `procedure_recovery_converges`, `hostStep_star_safe` | An update interrupted after any action, with any concurrent host steps, leaves a safe host from which a replanned update converges cleanly under further concurrent GC. |
| `mount_before_dep_unsafe`, `unmount_before_referrer_unsafe`, `dropRoot_before_unmount_unsafe`, `split_realize_root_unsafe` | Constructive necessity counterexamples proving dependency-first mount, referrer-first unmount, unmount-before-dropRoot, and atomic realize+root are each required for safety. |
| `start_only_mounts` | Starting a sandbox mounts and does nothing else: it registers no root and realizes nothing. |
| `argv_no_host_nix_daemon` | `Unit.argv` never bind-mounts host `/nix/store` directly (`--bind-ro=/nix/store`) or the host `nix-daemon` socket; every read-write `--bind` targets only the sandbox's own isolated staging store (`Runtime.store`) or its per-sandbox attenuated sockets (`Runtime.childSocket`, `Runtime.buildSocket`, `Runtime.reapiSocket`). |

**Requests and access**

| Theorem | Statement |
| --- | --- |
| `dispatch_authorized` | A successful request was made by a client whose role allows the operation; a fork also needs the right to create. |
| `viewer_inert`, `grant_below_owner` | A client below operator changes nothing, and no grant gives the owner's role. |
| `sandbox_peer_refused`, `owner_host` | No request from a process inside a sandbox succeeds, and no such process ever owns a sandbox. |
| `record_step`, `share_owner` | No operation changes a sandbox's owner or grants; only the owner or an admin changes the grants. |
| `fork_owner`, `removed_permanent` | A fork's child is a new sandbox owned by the requesting client with no grants, and a removed identifier is never reused. |
| `step_inv`, `System.star_inv`, `Observe.star_audit_prefix` | Across any sequence of requests, grant updates, exits, reboots, and foreign journal entries, a sandbox holds a slot iff it is live and the audit trail is strictly append-only. |
| `Disclosure.listView_agree`, `statusView_agree`, `denied_independent_of_phase`, `firewall_ignores_foreign_owners` | Multi-tenant non-interference: unauthorized sandboxes and foreign owners never influence `list`, `status`, lifecycle error codes, or firewall verdicts. |
| `Programs.one_audit_writer`, `one_nftables_writer`, `one_secret_reader`, `cli_unprivileged`, `init_confined`, `logs_read_only`, `netProxy_unprivileged_network_only`, `buildBroker_no_external_network` | Least-privilege capability separation across all 12 binaries, mechanically verified against the source tree and vector directories (root helpers are architecturally role-scoped rather than separated by a kernel MAC single-mounter boundary). |
| `Nesting.child_attenuated_depth_strict`, `child_attenuated_host_authority_free`, `child_attenuated_domain_non_escalating`, `child_attenuated_limits_monotonic`, `global_daemon_still_refuses_sandbox_peers`, `cascadeTeardownOrder_no_ancestor_before_descendant` | Hierarchical nesting enforces strict depth decrease, zero host authority on child sockets, Terrane disclosure-domain monotonicity, resource/network monotonicity, global `daemon.sock` sandbox refusal, and bottom-up cascade teardown. |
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
| `argv_hardened`, `fuse_iff` | Every sandbox's arguments contain the whole hardening list whatever its spec says, and the only thing a spec adds to the device list is `/dev/fuse`. |
| `argv_options`, `argv_users` | Every argument but the program is an option, so no spec value is read as one, and the user ID range is the slot's. |
| `kept_safe`, `dropped_default` | No capability the profile keeps is one the design forbids, and every dropped one is one nspawn would have kept. |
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
| `NetProxy.soMark_roundtrip`, `soMark_unmarked_denied`, `soMark_decode_injective` | `SO_MARK` encodes monotonic sandbox IDs injectively with high-bit sentinel `0x8000_0000`, rejecting unmarked (`0`) host sockets. |
| `NetProxy.ipv4Mapped_equiv`, `internet_excludes_reserved_v4`, `internet_excludes_reserved_mapped`, `ipv6_disabled_denies_native_v6` | `Target.internet` excludes all nine `Addr.reserved` IPv4 ranges both directly and as IPv4-mapped IPv6 (`::ffff:a.b.c.d`); native IPv6 fails closed when disabled. |
| `NetProxy.attenuateProxyNetwork_refines_parent`, `tainted_strips_internet`, `connect_requires_sni_match`, `no_https_to_http_downgrade`, `cas_domain_non_interference` | Proxy networking refines the parent sandbox's `Network`, strips `Target.internet` for `private/*` domains, enforces TLS SNI == `CONNECT` host, forbids `https -> http` redirect downgrades, and isolates CAS/singleflight across domains. |

**Audit**

| Theorem | Statement |
| --- | --- |
| `step_records`, `step_audit` | Every handled request appends exactly one record naming the kernel-reported client and the outcome, and alters nothing earlier in the trail. |
| `grant_records` | A change to a sandbox's grants is recorded the same way and moves no slot. |
| `decision_ignores_journal`, `unavailable_inert` | No decision depends on the journal's contents, and with the audit journal unavailable nothing changes. |
| `audit_unforgeable` | An entry from anyone but the daemon is not an audit record, whatever it says. |

**Spec and policy**

| Theorem | Statement |
| --- | --- |
| `valid_identity`, `valid_attachments`, `valid_secrets`, `valid_caches`, `valid_ports`, `valid_bounds` | A valid spec's names are names, its paths are paths without `..`, its exports are read-only, its mount points avoid the design's own, its ports are ports, and every list is within its bound. |
| `validName_no_slash`, `validName_not_option` | A name contains no `/` and does not begin with `-`: it is one path component and never an option. |
| `permits_limits`, `permits_paths`, `permits_destinations`, `permits_publish` | A permitted spec is within the policy's ceilings, names host paths only beneath an allowed root, reaches only listed ranges, and publishes only where its owner may. |
| `sandbox_not_internet` | In a valid policy no sandbox address and not the gateway is on the internet, so an `internet` rule never matches them. |
| `sandboxDir_injective`, `unit_injective`, `interface_injective`, `interface_length` | Two sandboxes never share a directory, unit, or interface name, and an interface name fits the kernel's limit. |

**Firewall**

| Theorem | Statement |
| --- | --- |
| `default_deny` | With no rules and no DNS, every new packet is dropped. |
| `pass_source`, `pass_source_all` | Every passed packet—including `established = true` flows—carries the sandbox's own source address. |
| `firewall_refines_net`, `permits_firewall_external` | Concrete nftables `Firewall.verdict` refines abstract `Net.verdict`, and any external packet accepted for a permitted spec lies in a `HostPolicy`-allowed destination. |
| `Addr.dotted?_dotted`, `Cidr.parse?_print` | Dotted-quad IPv4 and CIDR printers/parsers round-trip injectively. |
| `Daemon.procedure_lock_order`, `allow_and_deny_order`, `admit_refines_policy_and_limits` | Every procedure acquires `lockHost` before any sandbox lock (deadlock-free), `allow`/`deny` match `Net.widen`/`Net.narrow` order, and admission refines `Policy` and `Limits`. |
| `Net.createLink_before_install_unsafe`, `removeChain_before_clearFlows_unsafe`, `widen_filter_before_disk_unsafe`, `narrow_disk_before_filter_unsafe`, `Attach.naive_replace_shows_empty`, `Activation.raise_unit_before_net_unsafe` | Constructive necessity counterexamples proving network, attachment (`MOVE_MOUNT_BENEATH`), and activation ordering rules are each necessary. |
| `pass_host` | The host receives only a DNS query to the stub, and only with `dns` set. |
| `pass_sandbox` | A sandbox reaches another only through a rule naming it, at the address of a live sandbox of the same owner. |
| `pass_external` | A sandbox reaches an outside address only through a range or `internet` rule containing it. |

**Protocol and command line**

| Theorem | Statement |
| --- | --- |
| `Wire.decode_encode`, `decode_bounded` | Decoding an encoded frame returns it, and no accepted frame exceeds the limit. |
| `verbs_distinct`, `verb_known`, `exitCode_injective` | Requests have distinct verbs, every one in the table, and results have distinct exit statuses. |
| `resolve_exact`, `resolve_prefix`, `resolve_unique` | An exact command word always resolves to itself, a unique prefix to its command, and nothing ambiguous resolves. |
| `parse_declared`, `commands_send_known` | A parsed command line has only flags its command declares, each with an acceptable value, and every command sends a verb the daemon knows. |
| `canonical_valid` | A path the CLI sends is absolute and has no `.`, `..`, or empty component. |
| `Init.decode_encode`, `decode_valid`, `exitStatus_byte` | PID 1's replies round-trip, a malformed reply is rejected, and the CLI's exit status is always a byte. |

**The daemon's procedures**

| Theorem | Statement |
| --- | --- |
| `procedure_locks_first` | A procedure that changes anything starts by taking its locks. |
| `audit_before_change` | Every procedure writes its audit record, and nothing before it changes anything. |
| `procedure_replies` | Every procedure replies exactly once, last. |
| `start_order`, `stop_order` | Start's and stop's changes are the activation steps in the order the recovery theorems are about. |
| `admit_bounds`, `admit_other` | An admitted sandbox keeps the disk pool, the per-user ceiling, and the slot count within bounds, and changes no other user's count. |
| `take_fresh`, `create_no_conflict`, `fork_no_conflict` | A new identifier was never used before. |
| `Helpers.argv_options` | A helper's command line is a program, a verb, and options; nothing from a user is read as anything but a value. |

**Trees and reporting**

| Theorem | Statement |
| --- | --- |
| `export_kinds`, `export_mode`, `export_executable` | An export holds only directories, files, and symlinks; nothing in it is writable or set-ID; a file stays executable exactly when its owner could execute it. |
| `phase_active` | The observed phase is active exactly when the sandbox has a directory and a live unit. |
| `fields_untrusted_names` | No field the daemon sends is one of the journal's trusted fields. |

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
| The daemon serializes requests and updates for one sandbox with a lock, and creation and forks with one host-wide lock. | `dispatch`, `procedure`, and `System.step` are single atomic steps. |
| `SO_PEERCRED` reports the connecting process's user ID as the host sees it; a process in a sandbox reports an ID in its slot's range. | `Peer.uid`; `Policy.sandboxUids`. |
| The user database reflects a removed group membership at the next request. | `Peer.groups`. |
| A unit can be thawed and then stopped, stopping it kills every process in it, and no transient unit survives a reboot. | `next`, `exit`, and `boot`. |
| A reflink copy shares no later write with its source, and its blocks are charged to the destination's project. | `Layers.Image` and exports are independent values; `Limits`. |
| An XFS project quota keeps everything under a sandbox's project within its quota, and a process in a user namespace cannot change a project ID. | The bound on each sandbox's use in `used_within`. |
| An ID-mapped mount presents stored user IDs shifted into the sandbox's range, and overlayfs supports it for its layers. | `Alloc.hostUid`; snapshots and forks copy no ownership. |
| A child of the sandbox's PID 1 has the same namespaces, cgroup, capability bounding set, no-new-privileges flag, and seccomp filters as PID 1, and can loosen none of them. | `Confine.step`; every `Exec` command is such a child. |
| nspawn applies each argument of the profile as documented, and ignores settings files and inherited environment switches. | `Unit.argv`. |
| nftables evaluates a chain's rules in order and a verdict map by the packet's input interface. | `Firewall.eval`. |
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
- The JSON encodings of the spec, policy, requests, and replies are fixed by
  the `Reference` library's readers, which are tested by the vectors and not
  proved.
- What a helper does on the host is stated as a contract in prose on each
  `Helpers.Call`; the model fixes its command line and when it is called, not
  its system calls.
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
`formal/sandbox/vectors/COMMAND/` holds 282 conformance vectors across 34
commands covering all 12 binaries: `NAME.input.json` and `NAME.expected.json`.

| Command | Runtime part that must reproduce it | What a vector fixes |
| --- | --- | --- |
| `cli` | `aos-sandbox` | The command, arguments, and flags a command line parses to, or its error. |
| `values` | `aos-sandbox` | What each kind of argument accepts and what it means. |
| `frame` | `aos-sandbox`, `aos-sandboxd` | Frame encoding, and which byte sequences are a frame, incomplete, or too large. |
| `request` | `aos-sandbox`, `aos-sandboxd` | Which JSON objects are requests, and the decision that authorizes each. |
| `spec` | `aos-sandboxd` | The problems of a spec and the policy's refusals for it. |
| `requests` | `aos-sandboxd` | The response to each of a sequence of requests, and the resulting owners, phases, grants, slots, and audit record count. |
| `admit` | `aos-sandboxd` | Which new sandboxes are admitted, and each slot's user ID range, project ID, and address. |
| `procedure` | `aos-sandboxd` | The ordered effects of a request, including each helper's command line. |
| `unit` | `aos-sandboxd` | The unit's name, properties, and `systemd-nspawn` arguments for a spec. |
| `layout` | every part | Every path, unit, interface, and chain name of a sandbox. |
| `audit` | `aos-sandboxd` | An audit record's journal fields and the result's exit status. |
| `activation` | `aos-sandboxd` | Which orders of resource creation and teardown are accepted, and what recovery makes of a leftover state. |
| `ports` | `aos-sandboxd` | Which publish requests are allowed, denied, or in conflict. |
| `quota` | `aos-sandboxd` | Which sandboxes are admitted against the disk pool. |
| `firewall` | `aos-sbx-net` | The nftables script that installs and removes a sandbox's rules, and the verdict on each packet. |
| `network` | `aos-sbx-net` | The abstract chain a spec renders to and the verdict on each packet. |
| `netsteps` | `aos-sbx-net` | Which orders of chain, interface, flow, and spec changes are accepted. |
| `update` | `aos-sbx-store` | The target closure and the ordered root and mount actions of a store update. |
| `attach` | `aos-sbx-bind` | The mount steps that bring one attachment to its wanted state from any state. |
| `tree` | `aos-sbx-tree` | What an export keeps of each kind of node and mode, and which entry names a seed accepts. |
| `environment` | `aos-sbx-exec` | A command's environment, user, group, and working directory. |
| `reply` | `aos-sbx-exec`, `aos-sandbox` | Which eight bytes are a reply from PID 1, and the exit status each gives. |
| `commands` | `aos-sbx-init` | Command numbering, capture accounting, and which records survive each event. |
| `confine` | `aos-sbx-init`, `aos-sbx-net`, `aos-sandboxd` | Confinement capability sets, syscalls, sysctls, and PID 1 harden-before-spawn transitions. |
| `ids` | `aos-sandboxd` | Sequential sandbox identifier allocation and exhaustion at `Layout.maxId`. |
| `report` | `aos-sandboxd`, `aos-sbx-exec`, `aos-sbx-logs` | Phase derivation, trusted/console journal matches, PID 1 control frames, and `devpts` PTY checks. |
| `disclosure` | `aos-sandboxd` | Multi-tenant `listView`/`statusView` masking and owner-filtered peer address maps. |
| `exports` | `aos-sbx-tree` | Export publication, same-owner attachment, and unattached retraction/removal guards. |
| `layers` | `aos-sbx-rootfs` | Writable layer snapshots, restores, discards, and fork image inheritance. |
| `secrets` | `aos-sandboxd` | Owner-credential secret resolution, foreign-fork stripping, and unit-scoped lifetime clearing. |
| `caches` | `aos-sbx-rootfs` | Multi-sandbox isolated cache pool over shared read-only seeds. |
| `nesting` | `aos-sandboxd`, `aos-build-broker` | Monotonic hierarchical nesting attenuation, disclosure-domain non-escalation, strict subtree visibility, and bottom-up cascade teardown. |
| `net-proxy` | `aos-net-proxy`, `aos-build-broker` | `SO_MARK` attribution encoding/decoding, SSRF IPv4/IPv6 exclusion, hostname/SNI `CONNECT` gating, proxy network attenuation, and domain-scoped CAS/singleflight isolation. |
| `programs` | `tests/formal` | Complete 12-program-to-module-to-command inventory mechanically diffed against the tree. |

Each command's input and output format is documented above its namespace in
[`Reference/Abstract.lean`](../../../formal/sandbox/Reference/Abstract.lean),
[`Reference/Concrete.lean`](../../../formal/sandbox/Reference/Concrete.lean),
and
[`Reference/Extended.lean`](../../../formal/sandbox/Reference/Extended.lean);
[`Reference/Schema.lean`](../../../formal/sandbox/Reference/Schema.lean)
gives the spec and policy schemas, and
[`Reference/WireJson.lean`](../../../formal/sandbox/Reference/WireJson.lean)
the request and reply schemas. The `Reference` library only translates
JSON; every answer comes from a model definition.

An implementation replays every vector for its part and must produce the
same output; where the output is a list of actions or steps, in the same
order. A vector that expects `{"error": "refused", "step": N}` fixes an order
the implementation must never perform.

To add a vector, write the input, generate the expected file with
`sandbox-model COMMAND`, and review it before committing. The vectors cover
the cases the design depends on; they are examples, and the theorems, not
the vectors, cover all inputs.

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
