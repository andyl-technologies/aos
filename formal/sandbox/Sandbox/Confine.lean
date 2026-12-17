import Sandbox.Text
import Sandbox.Relation
import Sandbox.Spec

/-!
# Confinement

Every sandbox runs under one fixed profile; a spec cannot loosen it and has
one optional grant, `/dev/fuse`. Root inside is root of a private user
namespace of 65536 IDs: it can mount, change root, trace its own processes,
and create further namespaces, so build sandboxes and unprivileged containers
work inside. It cannot load modules, use `bpf`, performance events, io_uring,
`userfaultfd`, or kernel keyrings, open raw or packet sockets, reach
netfilter, see a real device, or change its network address.

The profile has four parts. This module holds the data of each; `Unit`
renders the first two for one sandbox.

1. **Unit properties**: a closed device policy, resource limits, and the
   host-owned network namespace (`Unit.properties`).
2. **nspawn arguments**: a private user namespace, no new privileges, the
   capability bounding set (`keptCaps`), the system calls removed from
   nspawn's allow list (`deniedSyscalls`), and the socket families allowed
   (`families`).
3. **PID 1's filter** (`initRules`): three seccomp rules `aos-sbx-init`
   installs as its first act, before it reads any byte the payload controls.
4. **Host settings** (`hostSysctls`), set by the AOS module that installs the
   daemon.

There is no sandbox-specific SELinux or Landlock policy. The boundary is the
user namespace, the bounding set, and the two seccomp filters.

The kernel's enforcement of each part is an assumption checked by VM tests,
not a theorem. What is proved here is that the profile is internally
consistent (`dropped_default`, `kept_safe`) and that PID 1 starts nothing
before its filter is in place (`spawn_hardened`).

The kernel is shared with the host. A kernel bug reachable through the
system calls the profile leaves open compromises the host; only a separate
kernel would remove that risk.
-/

namespace Sandbox.Confine

/-! ## Capabilities -/

/-- The bounding set `systemd-nspawn` 261 gives a container that does not use
nspawn's own private networking. Read from `nspawn.c`; a VM test compares the
resulting `CapBnd` of PID 1 with `keptCaps`. -/
def nspawnCaps : List Text :=
  [t!"CAP_AUDIT_CONTROL", t!"CAP_AUDIT_WRITE", t!"CAP_CHOWN", t!"CAP_DAC_OVERRIDE",
   t!"CAP_DAC_READ_SEARCH", t!"CAP_FOWNER", t!"CAP_FSETID", t!"CAP_IPC_OWNER", t!"CAP_KILL",
   t!"CAP_LEASE", t!"CAP_LINUX_IMMUTABLE", t!"CAP_MKNOD", t!"CAP_NET_BIND_SERVICE",
   t!"CAP_NET_BROADCAST", t!"CAP_NET_RAW", t!"CAP_SETFCAP", t!"CAP_SETGID", t!"CAP_SETPCAP",
   t!"CAP_SETUID", t!"CAP_SYS_ADMIN", t!"CAP_SYS_BOOT", t!"CAP_SYS_CHROOT", t!"CAP_SYS_NICE",
   t!"CAP_SYS_PTRACE", t!"CAP_SYS_RESOURCE", t!"CAP_SYS_TTY_CONFIG"]

/-- The capabilities the profile removes from that set
(`--drop-capability=`). -/
def droppedCaps : List Text :=
  [t!"CAP_AUDIT_CONTROL", t!"CAP_AUDIT_WRITE", t!"CAP_SYS_BOOT", t!"CAP_MKNOD", t!"CAP_NET_RAW",
   t!"CAP_NET_BROADCAST", t!"CAP_LINUX_IMMUTABLE", t!"CAP_SYS_TTY_CONFIG"]

/-- Additional capabilities dropped for direct-PID-1 ephemeral build workers
(`InitMode.ephemeral`), which do not run guest systemd or nested containers. -/
def ephemeralExtraDroppedCaps : List Text :=
  [t!"CAP_SYS_ADMIN", t!"CAP_SYS_PTRACE", t!"CAP_SYS_RESOURCE", t!"CAP_SETFCAP", t!"CAP_SYS_CHROOT"]

/-- Capabilities dropped via `--drop-capability=` for ephemeral workers. -/
def ephemeralDroppedCaps : List Text :=
  droppedCaps ++ ephemeralExtraDroppedCaps

/-- Capabilities dropped for the given `InitMode`. -/
def droppedCapsFor : Spec.InitMode → List Text
  | .systemd => droppedCaps
  | .ephemeral => ephemeralDroppedCaps

/-- The bounding set of every process in a sandbox. Each is scoped to the
sandbox's user namespace. -/
def keptCaps : List Text :=
  nspawnCaps.filter fun cap => !droppedCaps.contains cap

/-- The bounding set of every process in an ephemeral build worker. -/
def ephemeralKeptCaps : List Text :=
  nspawnCaps.filter fun cap => !ephemeralDroppedCaps.contains cap

/-- Capabilities no sandbox process may ever hold in its bounding set. -/
def forbiddenCaps : List Text :=
  [t!"CAP_SYS_MODULE", t!"CAP_SYS_RAWIO", t!"CAP_SYS_TIME", t!"CAP_SYS_BOOT", t!"CAP_BPF",
   t!"CAP_PERFMON", t!"CAP_NET_ADMIN", t!"CAP_NET_RAW", t!"CAP_MKNOD", t!"CAP_AUDIT_CONTROL",
   t!"CAP_AUDIT_READ", t!"CAP_MAC_ADMIN", t!"CAP_MAC_OVERRIDE", t!"CAP_SYSLOG",
   t!"CAP_WAKE_ALARM", t!"CAP_BLOCK_SUSPEND", t!"CAP_CHECKPOINT_RESTORE", t!"CAP_SYS_PACCT"]

/-- Every dropped capability is one nspawn would have kept: the drop list has
no dead entry. -/
theorem dropped_default : ∀ cap ∈ droppedCaps, cap ∈ nspawnCaps := by decide

/-- Every ephemeral dropped capability is one nspawn would have kept. -/
theorem ephemeral_dropped_default : ∀ cap ∈ ephemeralDroppedCaps, cap ∈ nspawnCaps := by decide

/-- The bounding set holds no forbidden capability. -/
theorem kept_safe : ∀ cap ∈ forbiddenCaps, cap ∉ keptCaps := by decide

/-- The ephemeral bounding set holds no forbidden capability and excludes every
extra dropped capability. -/
theorem ephemeral_kept_safe :
    (∀ cap ∈ forbiddenCaps, cap ∉ ephemeralKeptCaps) ∧
      (∀ cap ∈ ephemeralExtraDroppedCaps, cap ∉ ephemeralKeptCaps) := by decide

example : keptCaps.length = 18 := by decide
example : ephemeralKeptCaps.length = 13 := by decide

/-! ## System calls and sockets -/

/-- System calls removed from nspawn's allow list
(`--system-call-filter=~...`). nspawn's own list already excludes `bpf`,
`perf_event_open`, `open_by_handle_at`, the module, raw I/O, clock, swap, and
reboot groups, because the bounding set lacks the capability that would
enable each. Mounting, `unshare`, `setns`, and `clone3` stay allowed: nested
containers need them. -/
def deniedSyscalls : List Text :=
  [t!"io_uring_setup", t!"io_uring_enter", t!"io_uring_register", t!"userfaultfd", t!"add_key",
   t!"keyctl", t!"request_key"]

/-- Additional system calls denied for direct-PID-1 ephemeral build workers. -/
def ephemeralExtraDeniedSyscalls : List Text :=
  [t!"unshare", t!"setns", t!"clone3", t!"bpf", t!"perf_event_open", t!"ptrace", t!"mount",
   t!"fsopen", t!"fsmount", t!"move_mount", t!"open_tree"]

/-- Linux `clone(2)` namespace-creation flags denied in ephemeral build workers
(`CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER |
CLONE_NEWPID | CLONE_NEWNET`). -/
def ephemeralBlockedCloneFlags : Nat :=
  0x7e020000

/-- System calls removed from nspawn's allow list for ephemeral workers. -/
def ephemeralDeniedSyscalls : List Text :=
  deniedSyscalls ++ ephemeralExtraDeniedSyscalls

/-- System calls denied for the given `InitMode`. -/
def deniedSyscallsFor : Spec.InitMode → List Text
  | .systemd => deniedSyscalls
  | .ephemeral => ephemeralDeniedSyscalls

/-- The socket families a sandbox may create
(`--restrict-address-families=`). -/
def families : List Text :=
  [t!"AF_UNIX", t!"AF_INET", t!"AF_INET6", t!"AF_NETLINK"]

/-- The socket families an ephemeral build worker may create (all `AF_NETLINK`
families blocked). -/
def ephemeralFamilies : List Text :=
  [t!"AF_UNIX", t!"AF_INET", t!"AF_INET6"]

/-- Socket families allowed for the given `InitMode`. -/
def familiesFor : Spec.InitMode → List Text
  | .systemd => families
  | .ephemeral => ephemeralFamilies

/-- A rule of the filter `aos-sbx-init` installs. Each fails the call with
`EPERM`; everything else is allowed, because nspawn's filter already
applies. -/
inductive InitRule where
  /-- Any system call made through an ABI other than x86-64: i386 and x32.
  The i386 `socketcall` multiplexer would make the next rule unsound. -/
  | foreignAbi
  /-- `socket(AF_NETLINK, _, NETLINK_NETFILTER)`. A nested network namespace
  gives the payload `CAP_NET_ADMIN` there, and nf_tables is the largest
  kernel attack surface reachable from a user namespace. -/
  | netfilterSocket
  /-- `ioctl(_, TIOCSTI, _)`: injecting input into a terminal. -/
  | terminalInject
  /-- `clone3` (unconditionally `ENOSYS`) and `clone(flags, ...)` with any
  `CLONE_NEW*` namespace-creation bit set (`EPERM`) in ephemeral workers. -/
  | cloneNamespace
  deriving Repr, DecidableEq

/-- The filter PID 1 installs in standard (`systemd`) mode, in order. -/
def initRules : List InitRule :=
  [.foreignAbi, .netfilterSocket, .terminalInject]

/-- The filter PID 1 installs in ephemeral build workers (`InitMode.ephemeral`). -/
def ephemeralInitRules : List InitRule :=
  initRules ++ [.cloneNamespace]

/-- PID 1 seccomp rules for the given `InitMode`. -/
def initRulesFor : Spec.InitMode → List InitRule
  | .systemd => initRules
  | .ephemeral => ephemeralInitRules

/-- The device nodes in a sandbox's `/dev`, made by nspawn. No other device
node can be created (`CAP_MKNOD` is dropped) or opened (the unit's device
policy is closed). -/
def devices : List Text :=
  [t!"null", t!"zero", t!"full", t!"random", t!"urandom", t!"tty", t!"ptmx"]

/-- Host kernel settings the profile depends on, as `sysctl` name and value. -/
def hostSysctls : List (Text × Text) :=
  [(t!"dev.tty.legacy_tiocsti", t!"0"), (t!"kernel.unprivileged_bpf_disabled", t!"1"),
   (t!"kernel.dmesg_restrict", t!"1"), (t!"kernel.kptr_restrict", t!"1"),
   (t!"kernel.yama.ptrace_scope", t!"1"), (t!"net.ipv4.ip_forward", t!"1")]

/-- Settings `aos-sbx-net` writes inside each sandbox's network namespace, so
that binding a low port and unprivileged ping work without any network
capability. -/
def guestSysctls : List (Text × Text) :=
  [(t!"net.ipv4.ip_unprivileged_port_start", t!"0"),
   (t!"net.ipv4.ping_group_range", t!"0 65535"),
   (t!"net.ipv6.conf.all.disable_ipv6", t!"1")]

/-! ## PID 1 -/

/-- What `aos-sbx-init` has done. -/
structure Init where
  /-- Whether it has installed its seccomp filter. -/
  hardened : Bool
  /-- The number of processes it has started. -/
  spawned : Nat

/-- A step of PID 1. -/
inductive Event where
  /-- Install the filter. -/
  | harden
  /-- Start a process on the daemon's or a command's behalf. -/
  | spawn

/-- PID 1 after a step, or `none` when it refuses: it starts nothing before
its filter is in place. -/
def step (init : Init) : Event → Option Init
  | .harden => some { init with hardened := true }
  | .spawn => if init.hardened then some { init with spawned := init.spawned + 1 } else none

/-- Every process PID 1 starts inherits its filter. -/
theorem spawn_hardened {init init' : Init} (h : step init .spawn = some init') :
    init.hardened = true := by
  simp only [step] at h
  split at h
  · assumption
  · simp at h

/-- After any step PID 1 has its filter: installing it is the only thing an
unhardened PID 1 can do, and nothing removes it. -/
theorem step_hardened {init init' : Init} {event : Event} (h : step init event = some init') :
    init'.hardened = true := by
  cases event with
  | harden =>
    simp only [step, Option.some.injEq] at h
    subst h
    rfl
  | spawn =>
    simp only [step] at h
    split at h
    · next hardened =>
      simp only [Option.some.injEq] at h
      subst h
      exact hardened
    · simp at h

/-! ## Profile completeness and multi-step PID 1 reachability -/

/-- The denied syscall list, socket family list, PID 1 seccomp rules, and
device node list contain no duplicates. -/
theorem profile_lists_nodup :
    deniedSyscalls.Nodup ∧ families.Nodup ∧ initRules.Nodup ∧ devices.Nodup ∧
      keptCaps.Nodup ∧ droppedCaps.Nodup ∧
      ephemeralDeniedSyscalls.Nodup ∧ ephemeralFamilies.Nodup ∧
      ephemeralKeptCaps.Nodup ∧ ephemeralDroppedCaps.Nodup ∧
      ephemeralInitRules.Nodup := by decide

/-- Ephemeral confinement strictly tightens systemd confinement: every standard
dropped cap, denied syscall, and PID 1 seccomp rule remains enforced, `clone3`
and `clone` namespace flags are blocked, and `AF_NETLINK` is removed. -/
theorem ephemeral_hardening_tighter :
    (∀ cap ∈ droppedCaps, cap ∈ ephemeralDroppedCaps) ∧
      (∀ sc ∈ deniedSyscalls, sc ∈ ephemeralDeniedSyscalls) ∧
      t!"clone3" ∈ ephemeralDeniedSyscalls ∧
      (∀ fam ∈ ephemeralFamilies, fam ∈ families) ∧
      t!"AF_NETLINK" ∉ ephemeralFamilies ∧
      (∀ rule ∈ initRules, rule ∈ ephemeralInitRules) ∧
      .cloneNamespace ∈ ephemeralInitRules := by decide

/-- The host sysctl profile disables legacy `TIOCSTI` injection and
unprivileged eBPF, and restricts `dmesg` and kernel pointer exposure. -/
theorem hostSysctls_hardened :
    (t!"dev.tty.legacy_tiocsti", t!"0") ∈ hostSysctls ∧
      (t!"kernel.unprivileged_bpf_disabled", t!"1") ∈ hostSysctls ∧
      (t!"kernel.dmesg_restrict", t!"1") ∈ hostSysctls ∧
      (t!"kernel.kptr_restrict", t!"1") ∈ hostSysctls := by decide

/-- The guest sysctl profile disables IPv6 inside every sandbox network
namespace. -/
theorem guestSysctls_ipv6_disabled :
    (t!"net.ipv6.conf.all.disable_ipv6", t!"1") ∈ guestSysctls := by decide

/-- One accepted PID 1 transition. -/
def InitStep (a b : Init) : Prop :=
  ∃ e : Event, step a e = some b

/-- Starting from a fresh unhardened PID 1 (`spawned = 0`), every reachable
state with any spawned process is hardened. -/
theorem star_spawn_hardened {st : Init} (reach : Star InitStep ⟨false, 0⟩ st) :
    0 < st.spawned → st.hardened = true :=
  Star.invariant (inv := fun x => 0 < x.spawned → x.hardened = true)
    (fun _ _ _ ⟨_, h⟩ _ => step_hardened h) reach (fun h => by simp at h)

end Sandbox.Confine
