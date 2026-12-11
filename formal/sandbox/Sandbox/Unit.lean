import Sandbox.Spec
import Sandbox.Layout
import Sandbox.Alloc
import Sandbox.Confine

/-!
# The sandbox unit

A running sandbox is one transient systemd service, `Layout.unit`, whose
process is `systemd-nspawn`. The daemon starts it with `StartTransientUnit`,
passing `properties` and, as `ExecStart`, `argv`. Both are pure functions of
the spec, the sandbox's identifier and slot, and two host constants; the
daemon recomputes them at every start and keeps neither.

The daemon starts the unit with an empty environment, so no
`SYSTEMD_NSPAWN_*` switch reaches nspawn, and passes the bound listener of
`Layout.Runtime.execSocket` through `ExtraFileDescriptors=`; nspawn hands it
to PID 1 as file descriptor 3.

What is fixed and what a spec chooses:

* Every option is drawn from the closed set `Key`. A spec supplies values
  only: limits, the store mode, and one option per secret and socket
  directory. No text from a spec is ever an option name, and every argument
  but the last begins with `--` (`argv_options`), so no value can be read as
  an option.
* The hardening options are the same for every spec (`argv_hardened`), and
  the user namespace is the one the slot determines.
* `/dev/fuse` is allowed exactly when the spec asks (`fuse_iff`).

Not set on the unit: `NoNewPrivileges=`, `SystemCallFilter=`,
`RestrictNamespaces=`, `CapabilityBoundingSet=`. They would bind nspawn
itself, which must create namespaces and mount. nspawn applies the
equivalent to the payload.
-/

namespace Sandbox.Unit

open Text Spec Layout

/-- What the daemon knows about one sandbox besides its spec. -/
structure Host where
  id : Nat
  slot : Nat
  /-- The first host user ID of slot 0 (`HostPolicy.uidBase`). -/
  uidBase : Nat
  /-- The store path of `aos-sbx-init`. -/
  init : Text

/-! ## Unit properties -/

/-- The unit's properties, as systemd names and values. -/
def properties (host : Host) (spec : Spec) : List (Text × Text) :=
  [(t!"Description", t!"AOS sandbox " ++ decimal host.id),
   (t!"Slice", slice),
   (t!"Type", t!"notify"),
   (t!"NotifyAccess", t!"main"),
   (t!"Delegate", t!"yes"),
   (t!"KillMode", t!"mixed"),
   (t!"OOMPolicy", t!"kill"),
   (t!"LimitCORE", t!"0"),
   (t!"MemoryMax", decimal spec.limits.memory),
   (t!"MemorySwapMax", t!"0"),
   (t!"CPUQuota", decimal spec.limits.cpu ++ t!"%"),
   (t!"TasksMax", decimal spec.limits.tasks),
   (t!"DevicePolicy", t!"closed"),
   (t!"DeviceAllow", t!"char-pts rw"),
   (t!"NetworkNamespacePath", netns host.id),
   (t!"StandardOutput", t!"journal"),
   (t!"StandardError", t!"journal"),
   (t!"LogNamespace", t!"aos-sandbox"),
   (t!"LogExtraFields", t!"AOS_SANDBOX=" ++ decimal host.id)] ++
  if spec.fuse then [(t!"DeviceAllow", t!"/dev/fuse rwm")] else []

/-- `/dev/fuse` is allowed exactly when the spec asks for it. -/
theorem fuse_iff (host : Host) (spec : Spec) :
    (t!"DeviceAllow", t!"/dev/fuse rwm") ∈ properties host spec ↔ spec.fuse = true := by
  cases fuse : spec.fuse <;> simp [properties, fuse]

/-! ## nspawn arguments -/

/-- An option of `systemd-nspawn` the daemon uses. -/
inductive Key where
  | settings
  | register
  | keepUnit
  | notifyReady
  | killSignal
  | quiet
  | console
  | directory
  | machine
  | privateUsers
  | privateUsersOwnership
  | noNewPrivileges
  | dropCapability
  | systemCallFilter
  | restrictAddressFamilies
  | resolvConf
  | timezone
  | linkJournal
  | bind
  | bindRo
  | loadCredential
  /-- `--`: the end of options. -/
  | endOfOptions
  deriving Repr, DecidableEq

/-- The option's name, without its leading dashes. -/
def Key.text : Key → Text
  | .settings => t!"settings"
  | .register => t!"register"
  | .keepUnit => t!"keep-unit"
  | .notifyReady => t!"notify-ready"
  | .killSignal => t!"kill-signal"
  | .quiet => t!"quiet"
  | .console => t!"console"
  | .directory => t!"directory"
  | .machine => t!"machine"
  | .privateUsers => t!"private-users"
  | .privateUsersOwnership => t!"private-users-ownership"
  | .noNewPrivileges => t!"no-new-privileges"
  | .dropCapability => t!"drop-capability"
  | .systemCallFilter => t!"system-call-filter"
  | .restrictAddressFamilies => t!"restrict-address-families"
  | .resolvConf => t!"resolv-conf"
  | .timezone => t!"timezone"
  | .linkJournal => t!"link-journal"
  | .bind => t!"bind"
  | .bindRo => t!"bind-ro"
  | .loadCredential => t!"load-credential"
  | .endOfOptions => t!""

/-- One option, with its value if it takes one. -/
structure Opt where
  key : Key
  value : Option Text
  deriving Repr, DecidableEq

/-- An option as one argument: `--name` or `--name=value`. -/
def Opt.render (opt : Opt) : Text :=
  t!"--" ++ opt.key.text ++
    match opt.value with
    | some value => t!"=" ++ value
    | none => []

/-- The options that harden a sandbox. They depend on the slot and on nothing
in the spec. -/
def hardening (host : Host) : List Opt :=
  [⟨.settings, some t!"no"⟩,
   ⟨.register, some t!"no"⟩,
   ⟨.keepUnit, none⟩,
   ⟨.privateUsers, some (decimal (Alloc.hostUid host.uidBase host.slot 0) ++ t!":65536")⟩,
   ⟨.privateUsersOwnership, some t!"off"⟩,
   ⟨.noNewPrivileges, some t!"yes"⟩,
   ⟨.dropCapability, some (join t!"," Confine.droppedCaps)⟩,
   ⟨.systemCallFilter, some (t!"~" ++ join t!" " Confine.deniedSyscalls)⟩,
   ⟨.restrictAddressFamilies, some (join t!" " Confine.families)⟩]

/-- The options that place the sandbox: its root, its name, and the host
files it sees. -/
def placement (host : Host) (spec : Spec) : List Opt :=
  [⟨.quiet, none⟩,
   ⟨.notifyReady, some t!"yes"⟩,
   ⟨.killSignal, some t!"SIGRTMIN+3"⟩,
   ⟨.console, some t!"pipe"⟩,
   ⟨.directory, some (Runtime.path host.id .root)⟩,
   ⟨.machine, some (t!"aos-sandbox-" ++ decimal host.id)⟩,
   ⟨.resolvConf, some t!"off"⟩,
   ⟨.timezone, some t!"off"⟩,
   ⟨.linkJournal, some t!"no"⟩,
   ⟨.bindRo, some (Runtime.path host.id .resolvConf ++ t!":/etc/resolv.conf")⟩,
   ⟨.bind, some (Runtime.path host.id .store ++ t!":/nix/store")⟩,
   ⟨.bindRo, some host.init⟩,
   ⟨.bindRo, some (Runtime.path host.id .mnt ++ t!":/mnt")⟩,
   ⟨.bindRo, some (Runtime.path host.id .config ++ t!":/run/host/config")⟩,
   ⟨.bindRo, some (Runtime.path host.id .hostProfile ++ t!":/run/host/profile")⟩] ++
  (if spec.sockets.isEmpty then []
   else [⟨.bindRo, some (Runtime.path host.id .sockets ++ t!":/run/host/sockets")⟩]) ++
  spec.secrets.map fun secret =>
    ⟨.loadCredential, some (secret.name ++ t!":" ++ Runtime.path host.id (.secret secret.name))⟩

/-- Every option, in order. -/
def options (host : Host) (spec : Spec) : List Opt :=
  hardening host ++ placement host spec ++ [⟨.endOfOptions, none⟩]

/-- The arguments after `systemd-nspawn`: the options, then the program to
run as PID 1. -/
def argv (host : Host) (spec : Spec) : List Text :=
  (options host spec).map Opt.render ++ [host.init]

/-- No spec changes a hardening option. -/
theorem argv_hardened (host : Host) (spec : Spec) :
    ∀ opt ∈ hardening host, opt.render ∈ argv host spec := by
  intro opt mem
  simp only [argv, options, List.map_append, List.mem_append, List.mem_map]
  exact .inl (.inl (.inl ⟨opt, mem, rfl⟩))

/-- Every argument but the program is an option beginning with `--`, so no
value from a spec is ever read as an option of its own. -/
theorem argv_options (host : Host) (spec : Spec) :
    ∀ arg ∈ argv host spec, arg = host.init ∨ arg.take 2 = t!"--" := by
  intro arg mem
  simp only [argv, List.mem_append, List.mem_map, List.mem_singleton] at mem
  rcases mem with ⟨opt, _, rfl⟩ | rfl
  · exact .inr rfl
  · exact .inl rfl

/-- The user namespace is the slot's range. -/
theorem argv_users (host : Host) (spec : Spec) :
    t!"--private-users=" ++ decimal (Alloc.hostUid host.uidBase host.slot 0) ++ t!":65536" ∈
      argv host spec := by
  have mem := argv_hardened host spec
    ⟨.privateUsers, some (decimal (Alloc.hostUid host.uidBase host.slot 0) ++ t!":65536")⟩
    (by simp [hardening])
  simpa [Opt.render, Key.text] using mem

/-- The program is the last argument and follows `--`. -/
theorem argv_program (host : Host) (spec : Spec) :
    ∃ before, argv host spec = before ++ [t!"--", host.init] := by
  refine ⟨(hardening host ++ placement host spec).map Opt.render, ?_⟩
  simp [argv, options, Opt.render, Key.text]

/-- Every sandbox unit enforces closed device policy, zero core dumps, zero
swap, exact spec limits, dedicated network namespace, and sandbox log
namespace. -/
theorem properties_hardened (host : Host) (spec : Spec) :
    (t!"DevicePolicy", t!"closed") ∈ properties host spec ∧
      (t!"LimitCORE", t!"0") ∈ properties host spec ∧
      (t!"MemorySwapMax", t!"0") ∈ properties host spec ∧
      (t!"MemoryMax", decimal spec.limits.memory) ∈ properties host spec ∧
      (t!"CPUQuota", decimal spec.limits.cpu ++ t!"%") ∈ properties host spec ∧
      (t!"TasksMax", decimal spec.limits.tasks) ∈ properties host spec ∧
      (t!"NetworkNamespacePath", netns host.id) ∈ properties host spec ∧
      (t!"LogNamespace", t!"aos-sandbox") ∈ properties host spec := by
  simp [properties]

/-- Every sandbox's nspawn command line disables settings files, sets
no-new-privileges, drops `Confine.droppedCaps`, denies `Confine.deniedSyscalls`,
and restricts socket address families to `Confine.families`. -/
theorem argv_confinement_flags (host : Host) (spec : Spec) :
    t!"--settings=no" ∈ argv host spec ∧
      t!"--no-new-privileges=yes" ∈ argv host spec ∧
      (t!"--drop-capability=" ++ join t!"," Confine.droppedCaps) ∈ argv host spec ∧
      (t!"--system-call-filter=~" ++ join t!" " Confine.deniedSyscalls) ∈ argv host spec ∧
      (t!"--restrict-address-families=" ++ join t!" " Confine.families) ∈ argv host spec := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simpa [Opt.render, Key.text] using argv_hardened host spec ⟨.settings, some t!"no"⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec ⟨.noNewPrivileges, some t!"yes"⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec
      ⟨.dropCapability, some (join t!"," Confine.droppedCaps)⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec
      ⟨.systemCallFilter, some (t!"~" ++ join t!" " Confine.deniedSyscalls)⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec
      ⟨.restrictAddressFamilies, some (join t!" " Confine.families)⟩ (by simp [hardening])

/-- No sandbox ever receives a host `/nix/store` bind mount or a host
`nix-daemon` socket: the only read-write `--bind` is the sandbox's own isolated
XFS-quota store staging mount (`Runtime.store`), never the host daemon socket. -/
theorem argv_no_host_nix_daemon (host : Host) (spec : Spec)
    (hinit : host.init ≠ t!"/nix/store") :
    ⟨.bindRo, some t!"/nix/store"⟩ ∉ options host spec ∧
    ∀ opt ∈ options host spec, opt.key = .bind →
      opt.value = some (Runtime.path host.id .store ++ t!":/nix/store") := by
  have hnot : ⟨.bindRo, some t!"/nix/store"⟩ ∉ options host spec := by
    intro hmem
    simp only [options, hardening, placement, List.mem_append, List.mem_cons,
      List.not_mem_nil, List.mem_map, or_false] at hmem
    rcases hmem with ((h1 | h2) | h3)
    · simp at h1
    · rcases h2 with ((h | h) | h)
      · rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
        all_goals try (simp [Runtime.path, runDir, runRoot, Runtime.relative] at h)
        exact hinit h.symm
      · split at h <;> simp [Runtime.path, runDir, runRoot, Runtime.relative] at h
      · rcases h with ⟨_, _, h⟩
        simp at h
    · simp at h3
  have hbind : ∀ opt ∈ options host spec, opt.key = .bind →
      opt.value = some (Runtime.path host.id .store ++ t!":/nix/store") := by
    intro opt hmem hkey
    simp only [options, hardening, placement, List.mem_append, List.mem_cons,
      List.not_mem_nil, List.mem_map, or_false] at hmem
    rcases hmem with ((h1 | h2) | h3)
    · rcases h1 with h | h | h | h | h | h | h | h | h <;> subst h <;> simp at hkey
    · rcases h2 with ((h | h) | h)
      · rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
        all_goals subst h
        all_goals try simp at hkey
        rfl
      · split at h
        · simp at h
        · simp at h; subst h; simp at hkey
      · rcases h with ⟨_, _, rfl⟩
        simp at hkey
    · subst h3; simp at hkey
  exact ⟨hnot, hbind⟩

end Sandbox.Unit
