import Sandbox.Relation
import Sandbox.Store.Closure
import Sandbox.Store.Reconcile
import Sandbox.Store.Update
import Sandbox.Lifecycle
import Sandbox.Authz
import Sandbox.Proxy
import Sandbox.Layers
import Sandbox.Activation
import Sandbox.Alloc
import Sandbox.Net
import Sandbox.Limits
import Sandbox.Exec
import Sandbox.System
import Sandbox.Confine
import Sandbox.Attach
import Sandbox.Secrets
import Sandbox.Observe
import Sandbox.Exports
import Sandbox.Caches
import Sandbox.Policy
import Sandbox.Text
import Sandbox.Addr
import Sandbox.Spec
import Sandbox.Layout
import Sandbox.HostPolicy
import Sandbox.Unit
import Sandbox.Firewall
import Sandbox.Wire
import Sandbox.Cli
import Sandbox.Tree
import Sandbox.Ids
import Sandbox.Helpers
import Sandbox.Init
import Sandbox.NixProxy
import Sandbox.Daemon
import Sandbox.Report
import Sandbox.Disclosure
import Sandbox.Programs

/-!
# The local sandbox: reference

This library is the specification of the AOS local sandbox, and the only one.
An implementation is built from it alone: every program, file, name, format,
order of operations, and decision is a definition here, and every guarantee is
a theorem about those definitions. Each module's opening comment states its
design and lists its theorems.

## The five boundaries

| Boundary | What it is | Specified by |
| --- | --- | --- |
| Identity & access | `SO_PEERCRED` host users, owner/operator/viewer roles, non-reused IDs, slot-derived UID/project/IP spaces. | `Authz`, `Lifecycle`, `System`, `Alloc`, `Ids`, `Disclosure` |
| Confinement | Private 65536-ID user namespace, closed device policy, capability drops, two seccomp filters, PID 1 command relay. | `Confine`, `Unit`, `Init`, `Exec` |
| Store & proxy | Closure-mode read-only `/nix/store` staging mounts, indirect GC roots, unprivileged worker-protocol proxy. | `Store.Closure`, `Store.Reconcile`, `Store.Update`, `Proxy`, `NixProxy` |
| Network | Per-sandbox network namespace, `inet aos_sbx` nftables table, anti-spoofing, same-owner peer rules, loopback publishing. | `Addr`, `Net`, `Firewall`, `HostPolicy` |
| Filesystem & secrets | ID-mapped overlayfs, snapshots/forks with pinned roots, sanitized exports, `MOVE_MOUNT_BENEATH` attachments, memory-only secrets, isolated cache layers. | `Layers`, `Exports`, `Attach`, `Secrets`, `Caches`, `Tree`, `Limits` |

## What to build

`Sandbox.Programs.programs` is the table of eleven programs: for each, its
role, the identity it runs as, the modules that specify it, the `sandbox-model`
commands whose vectors it must reproduce, and the host capabilities it must
never hold. `tests/formal/default.nix` mechanically checks that
`Sandbox.Programs` lists *exactly* the modules under `Sandbox/` and the vector
directories under `vectors/`.

| Program | Identity | Role |
| --- | --- | --- |
| `aos-sandbox` | caller | CLI client: argument parsing, framed requests, seed/exec streams, exit codes. |
| `aos-sandboxd` | root | Socket-activated daemon: authz, policy, admission, audit journal, unit lifecycle, recovery. |
| `aos-sbx-init` | payload | PID 1 inside the sandbox: seccomp filter, command reaping, bounded capture, 8-byte replies. |
| `aos-sbx-rootfs` | root | Persistent directories, XFS project quotas, ID-mapped overlayfs, snapshots, forks, cache layers. |
| `aos-sbx-tree` | root | Untrusted NAR seed unpack, sanitized immutable exports, read-only no-exec host views. |
| `aos-sbx-net` | root | Sole writer of `inet aos_sbx`: netns, veth, conntrack flush, guest sysctls. |
| `aos-sbx-store` | root | Closure planner, per-sandbox indirect GC roots, dependency-ordered `/nix/store` mounts. |
| `aos-sbx-bind` | root | Owner-credential open and `MOVE_MOUNT_BENEATH` attachment reconciliation. |
| `aos-sbx-nixproxy` | `nobody` | Unprivileged Nix worker-protocol proxy: closed op whitelist, `SetOptions` sanitization, post-build sync. |
| `aos-sbx-exec` | root | Relays exec/job requests to PID 1, checks `devpts` PTY master, builds command env, dials loopback ports. |
| `aos-sbx-logs` | root | Read-only reader of `aos-sandbox` console and `aos-audit` journals. |

Besides the programs, the host needs: the policy file (`HostPolicy`), the host
kernel settings (`Confine.hostSysctls`), a DNS stub listening on the gateway
address, the `aos-sandbox` and `aos-audit` journal namespaces (`Report`), the
slice `Layout.slice`, and a host firewall rule accepting traffic from `sbx*`
interfaces (`Firewall`).

## How to read it

1. `Relation`, `Text`, `Addr`, `Programs`: transition reachability, decimal/name/path
   parsers, IPv4/CIDR codecs, and the program capability table.
2. `Spec`, `HostPolicy`, `Layout`: persistent schemas, administrator ceilings,
   and injective file/unit/interface naming.
3. `Lifecycle`, `Authz`, `Alloc`, `System`, `Ids`, `Observe`, `Disclosure`,
   `Wire`, `Daemon`: request authorization, multi-tenant non-interference,
   slot/ID accounting, lock ordering, audit trail, and daemon procedures.
4. `Activation`, `Helpers`, `Store.*`, `Proxy`, `NixProxy`: crash-safe start/stop,
   helper contracts, concurrent-GC-safe store reconciliation, and the Nix proxy.
5. `Net`, `Firewall`, `Confine`, `Unit`, `Init`, `Exec`: packet filtering and
   refinement, confinement profile, nspawn arguments, PID 1 protocol, and jobs.
6. `Layers`, `Exports`, `Attach`, `Secrets`, `Caches`, `Tree`, `Limits`,
   `Policy`, `Report`, `Cli`: filesystem isolation, secrets, quotas, reporting,
   and the user CLI.

## The guarantees, in brief

- **Store concurrency & crash recovery.** Executing `Store.procedure` under any
  interleaving of Nix garbage collection and builds keeps every mounted path
  valid and closed, and recovers cleanly from a crash at any action
  (`Store.procedure_exec`, `Store.procedure_crash`, `Store.procedure_recovery_converges`,
  `Store.hostStep_star_safe`). Necessity counterexamples prove dependency-first
  mounting, referrer-first unmounting, unmount-before-dropRoot, and atomic
  realize+root are each required (`Store.mount_before_dep_unsafe`,
  `Store.unmount_before_referrer_unsafe`, `Store.dropRoot_before_unmount_unsafe`,
  `Store.split_realize_root_unsafe`).
- **Authorization, slots & multi-tenant disclosure.** Only authorized host users
  act; sandbox peers are always refused; removed IDs stay tombstoned forever
  across both `dispatch` and `share`; live sandboxes hold disjoint slots, UID
  ranges, project IDs, and IPv4 addresses; unauthorized sandboxes never leak
  into `listView`, `statusView`, or lifecycle errors (`Authz.star_owner_host`,
  `Authz.star_removed_permanent`, `System.star_inv`, `Observe.star_audit_prefix`,
  `Disclosure.listView_agree`, `Disclosure.statusView_agree`,
  `Disclosure.denied_independent_of_phase`, `Disclosure.sandbox_peer_sees_nothing`).
- **Activation & network ordering.** No unit exists without rootfs, net, store,
  binds, and published ports; recovery is idempotent and matches `stopSteps`;
  no veth exists without a chain and no chain is wider than disk, with
  counterexamples proving every ordering rule necessary
  (`Activation.system_ordered`, `Activation.recover_eq_stop`,
  `Activation.raise_unit_before_net_unsafe`, `Net.star_inv`,
  `Net.recover_down_from_any`, `Net.createLink_before_install_unsafe`,
  `Net.removeChain_before_clearFlows_unsafe`, `Net.widen_filter_before_disk_unsafe`,
  `Net.narrow_disk_before_filter_unsafe`).
- **Firewall refinement & policy ceilings.** Concrete nftables `Firewall.verdict`
  enforces unconditional anti-spoofing (even on established flows), refines
  abstract `Net.verdict`, drops IPv6, and restricts external traffic to
  `HostPolicy`-permitted ranges; foreign owners cannot influence a sandbox's
  firewall (`Firewall.pass_source_all`, `Firewall.firewall_refines_net`,
  `Firewall.permits_firewall_external`, `Disclosure.firewall_ignores_foreign_owners`,
  `HostPolicy.valid_hostUid_fits_u32`, `HostPolicy.valid_subnet_addresses`).
- **Attachments, secrets, caches & trees.** Attachments open as the owner,
  replace seamlessly via `MOVE_MOUNT_BENEATH` (with `Attach.naive_replace_shows_empty`
  proving unmount-then-mount fails), and reconcile from any crash stack; secret
  values live only while a unit exists and never appear in unit args, audit
  fields, or literal env vars; multi-sandbox cache pools isolate writes even
  over shared seeds; exports drop special nodes and set-ID/write bits
  (`Attach.reconcile_crash_recover`, `Attach.naive_replace_shows_empty`,
  `Secrets.star_wf`, `Disclosure.secret_env_entries_are_credentials`,
  `Caches.pool_write_isolated`, `Tree.export_kinds`, `Tree.export_mode`).
- **Daemon procedures & codecs.** Every procedure acquires locks in deadlock-free
  order (`lockHost` before `lock id`), writes an audit record before any
  mutation, and replies once last; `allow` widens disk-first and `deny` narrows
  filter-first; `Addr` dotted/CIDR, `Wire`, and `Init.Reply` codecs round-trip
  cleanly (`Daemon.procedure_lock_order`, `Daemon.allow_and_deny_order`,
  `Daemon.admit_refines_policy_and_limits`, `Addr.dotted?_dotted`,
  `Addr.Cidr.parse?_print`, `Wire.decode_encode`, `Init.decode_encode`).

## What is assumed

Platform facts enter strictly as definitions or theorem hypotheses, never as
`axiom`s; `SandboxAudit` fails the build if any declaration under `Sandbox`
(including `_private` helpers) depends on any axiom outside Lean's standard
three. Every row below is checked by VM tests (`checks.vm.sandbox-*`):

| Fact | Where the model relies on it |
| --- | --- |
| Bind mount/unmount on staging propagates atomically, keeping ro/nosuid/nodev/ID-map flags unloosened. | `Store.Change`, `Attach.Step`, `Attach.Mounted.access` |
| A sandbox can unmount/copy only in its own mount namespace, destroyed on unit stop. | `Attach.View`, `Attach.stop_revokes` |
| `move_mount(MOVE_MOUNT_BENEATH)` + detach never shows an empty directory. | `Attach.replace_old_or_new` |
| Mounting an fd opened as owner mounts that object even if the path is replaced. | `Attach.Opens` |
| Nix fixes a path's references when valid; reference graphs have no non-self cycles. | `Store.Graph`, `Store.Ranked` |
| Nix GC deletes no path a registered indirect root reaches; realization holds a temp root until permanent registration. | `Store.Concurrent.collect`, `Store.Effect.addRoot` |
| Nix daemon ignores trusted build settings from untrusted user `nobody`. | `Proxy.forwards`, `Programs.nixproxy_unprivileged` |
| `SO_PEERCRED` reports real host UID; sandbox userns processes report UID ≥ `sandboxUids`; daemon holds host/sandbox `flock`s. | `Authz.Peer`, `Daemon.procedure_lock_order` |
| Frozen units can be thawed and stopped; stop kills all processes; transient units do not survive reboot. | `Lifecycle.next`, `exit`, `boot` |
| Reflink copies share no later writes; XFS project quotas enforce hard limits and userns cannot change project IDs. | `Layers.Image`, `Limits.used_within` |
| ID-mapped overlayfs shifts stored UIDs into the slot's range. | `Alloc.hostUid` |
| Children of PID 1 inherit namespaces, cgroup, capability bounding set, `no_new_privs`, and seccomp filters unloosened. | `Confine.star_spawn_hardened`, `Exec` |
| `systemd-nspawn` applies every profile argument as documented and ignores settings files / inherited env switches. | `Unit.argv`, `Unit.argv_confinement_flags` |
| `nftables` applies `nft -f -` atomically, evaluates rules in order, dispatches vmaps by real `iifname`, and drops are final. | `Firewall.eval`, `Net.Step` |
| Nix worker-protocol op numbers match packaged Nix 2.24.12. | `NixProxy.table` |
| No sandbox process can reach `exec.sock`; `fstat`/`fstatfs` identifies `devpts` `(5, 2)` PTY masters. | `Exec.forward`, `Init.acceptPty` |
| Journal sets `_SYSTEMD_UNIT` and `_UID` from sender credentials; unprivileged users cannot write `aos-audit`. | `Observe.Sender`, `Report.trustedMatch` |
| Secrets credentials tmpfs is outside the upper layer and never logged. | `Secrets.State.delivered`, `Disclosure` |
| Each helper step is idempotent and atomic with respect to what the next helper observes. | `Activation.Step`, `Helpers` |

## Limits

- Conformance vectors, not a machine-checked proof, connect these definitions to
  the Rust implementation, and only on the inputs they list.
- JSON translation lives in `Reference/` (tested by vectors, not proved).
- Helper host syscalls are specified as contracts on `Helpers.Call` and verified
  by VM tests rather than modeled at the Linux syscall level.
- Kernel, systemd, nftables, and Nix enforcement enter only through the
  assumptions table above. A sandbox payload can still copy a secret it was
  given into its own writable layer or misreport a command exit code.
- Modules are joined where properties span them (`System`, `Observe`,
  `Disclosure`, `Firewall`, `Daemon`); there is no single monolithic state
  machine over every module.

## Not in the local sandbox

Multi-node orchestration, nested VM/KVM hypervisors, SELinux/Landlock
per-sandbox policies, IPv6 inside sandboxes, hostname-based egress rules,
cross-owner export sharing, and shared writable build caches.

## Conformance vectors

`sandbox-model COMMAND INPUT` reads one JSON input and prints the model's
answer computed from the proved definitions. `vectors/COMMAND/` holds
`NAME.input.json` and `NAME.expected.json` pairs. Both `checks.formal.sandbox`
(Lean oracle) and `aos-sandbox-core`'s `conformance_vectors` test suite (Rust
implementation) replay every checked-in vector.

## Building and checking

`nix-build -A checks.formal.sandbox` builds the Lean library with
`warningAsError = true`, runs `#audit_sandbox_axioms`, replays every vector,
and mechanically verifies `Sandbox.Programs` against the source tree and
`vectors/` directories.
-/
