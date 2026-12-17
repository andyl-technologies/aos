import Sandbox.Spec
import Sandbox.Layout
import Sandbox.Alloc
import Sandbox.Confine

/-!
# The sandbox unit

A running sandbox is one transient systemd service, `Layout.unit`, whose
process is `systemd-nspawn`. The daemon starts it with `StartTransientUnit`,
passing `properties` (or `propertiesWithSlice` for multi-level nested cgroup
hierarchies via `Layout.sandboxSliceForChain`) and, as `ExecStart`, `argv`.
Both are pure functions of the spec, the sandbox's identifier and slot, and
two host constants; the daemon recomputes them at every start and keeps
neither.

The daemon starts the unit with an empty environment, so no
`SYSTEMD_NSPAWN_*` switch reaches nspawn, and passes the bound listener of
`Layout.Runtime.execSocket` through `ExtraFileDescriptors=`; nspawn hands it
to PID 1 as file descriptor 3.

What is fixed and what a spec chooses:

* Every option is drawn from the closed set `Key`. A spec supplies values
  only: limits, `/nix/store` mount mode (read-only under `InitMode.ephemeral`
  or `nestingBuildBroker`, read-write per-sandbox staging otherwise), optional
  per-sandbox attenuated nesting/broker Unix socket binds (`child.sock`,
  `build.sock`, `reapi.sock`), and one option per secret and socket directory.
  No text from a spec is ever an option name, and every argument except the
  PID 1 store path begins with `--` (`argv_options`), so no value can be read
  as an option.
* Under `InitMode.ephemeral`, `--ephemeral` is passed after `host.init` so
  `aos-sbx-init` runs directly as PID 1 without guest `systemd`.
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

/-- The unit's properties, as systemd names and values, with an optional
explicit systemd `Slice=` override (for multi-level ancestor chains computed
via `Layout.sandboxSliceForChain`). -/
def propertiesWithSlice (host : Host) (spec : Spec) (sliceOverride : Option Text) :
    List (Text × Text) :=
  let sliceName := match sliceOverride with
    | some explicit => explicit
    | none =>
      let selfId :=
        if spec.nestingMaxDepth > 0 || spec.nestingBuildBroker then some host.id else none
      match spec.nestingParent with
      | some parentId => sandboxSliceForChain [parentId] selfId
      | none =>
        match selfId with
        | some _ => sandboxSliceForChain [] selfId
        | none => slice
  [(t!"Description", t!"AOS sandbox " ++ decimal host.id),
   (t!"Slice", sliceName),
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
  (if spec.fuse then [(t!"DeviceAllow", t!"/dev/fuse rwm")] else []) ++
  (if spec.kvm then [(t!"DeviceAllow", t!"/dev/kvm rw")] else [])

/-- The unit's properties, deriving `Slice=` from `spec`'s nesting fields. -/
def properties (host : Host) (spec : Spec) : List (Text × Text) :=
  propertiesWithSlice host spec none

/-- `/dev/fuse` is allowed exactly when the spec asks for it. -/
theorem fuse_iff (host : Host) (spec : Spec) :
    (t!"DeviceAllow", t!"/dev/fuse rwm") ∈ properties host spec ↔ spec.fuse = true := by
  cases fuse : spec.fuse <;> cases kvm : spec.kvm <;> simp [properties, propertiesWithSlice, fuse, kvm]

/-- `/dev/kvm` is allowed exactly when the spec asks for it (and `HostPolicy`
permits it). -/
theorem kvm_iff (host : Host) (spec : Spec) :
    (t!"DeviceAllow", t!"/dev/kvm rw") ∈ properties host spec ↔ spec.kvm = true := by
  cases fuse : spec.fuse <;> cases kvm : spec.kvm <;> simp [properties, propertiesWithSlice, fuse, kvm]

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

/-- The options that harden a sandbox. Standard (`InitMode.systemd`) and
direct-PID-1 ephemeral (`InitMode.ephemeral`) modes select fixed profiles from
`Confine`; ephemeral workers drop additional userns capabilities and syscalls
and block all `AF_NETLINK` sockets. -/
def hardening (host : Host) (mode : Spec.InitMode := .systemd) : List Opt :=
  [⟨.settings, some t!"no"⟩,
   ⟨.register, some t!"no"⟩,
   ⟨.keepUnit, none⟩,
   ⟨.privateUsers, some (decimal (Alloc.hostUid host.uidBase host.slot 0) ++ t!":65536")⟩,
   ⟨.privateUsersOwnership, some t!"off"⟩,
   ⟨.noNewPrivileges, some t!"yes"⟩,
   ⟨.dropCapability, some (join t!"," (Confine.droppedCapsFor mode))⟩,
   ⟨.systemCallFilter, some (t!"~" ++ join t!" " (Confine.deniedSyscallsFor mode))⟩,
   ⟨.restrictAddressFamilies, some (join t!" " (Confine.familiesFor mode))⟩]

/-- The options that place the sandbox: its root, its name, and the host
files and attenuated per-sandbox runtime sockets it sees. -/
def placement (host : Host) (spec : Spec) : List Opt :=
  let storeOpt : Opt :=
    if spec.nestingBuildBroker || spec.initMode == .ephemeral then
      ⟨.bindRo, some (Runtime.path host.id .store ++ t!":/nix/store")⟩
    else
      ⟨.bind, some (Runtime.path host.id .store ++ t!":/nix/store")⟩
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
   storeOpt,
   ⟨.bindRo, some host.init⟩,
   ⟨.bindRo, some (Runtime.path host.id .mnt ++ t!":/mnt")⟩,
   ⟨.bindRo, some (Runtime.path host.id .config ++ t!":/run/host/config")⟩,
   ⟨.bindRo, some (Runtime.path host.id .hostProfile ++ t!":/run/host/profile")⟩] ++
  (if spec.sockets.isEmpty then []
   else [⟨.bindRo, some (Runtime.path host.id .sockets ++ t!":/run/host/sockets")⟩]) ++
  (if spec.nestingMaxDepth > 0 then
     [⟨.bind, some (Runtime.path host.id .childSocket ++ t!":/run/host/sandbox.sock")⟩]
   else []) ++
  (if spec.nestingBuildBroker then
     [⟨.bind, some (Runtime.path host.id .buildSocket ++ t!":/run/host/build.sock")⟩,
      ⟨.bind, some (Runtime.path host.id .reapiSocket ++ t!":/run/host/reapi.sock")⟩]
   else []) ++
  (if spec.kvm then [⟨.bind, some t!"/dev/kvm"⟩] else []) ++
  spec.secrets.map fun secret =>
    ⟨.loadCredential, some (secret.name ++ t!":" ++ Runtime.path host.id (.secret secret.name))⟩

/-- Every option, in order. -/
def options (host : Host) (spec : Spec) : List Opt :=
  hardening host spec.initMode ++ placement host spec ++ [⟨.endOfOptions, none⟩]

/-- The arguments after `systemd-nspawn`: the options, then the program to
run as PID 1 (and `--ephemeral` under `InitMode.ephemeral`). -/
def argv (host : Host) (spec : Spec) : List Text :=
  (options host spec).map Opt.render ++ [host.init] ++
    if spec.initMode == .ephemeral then [t!"--ephemeral"] else []

/-- Every option in `hardening host spec.initMode` appears in `argv host spec`. -/
theorem argv_hardened (host : Host) (spec : Spec) :
    ∀ opt ∈ hardening host spec.initMode, opt.render ∈ argv host spec := by
  intro opt mem
  simp only [argv, options, List.map_append, List.mem_append, List.mem_map]
  exact .inl (.inl (.inl (.inl ⟨opt, mem, rfl⟩)))

/-- Every argument except the PID 1 program is an option beginning with `--`,
so no value from a spec is ever read as an option of its own. -/
theorem argv_options (host : Host) (spec : Spec) :
    ∀ arg ∈ argv host spec, arg = host.init ∨ arg.take 2 = t!"--" := by
  intro arg mem
  simp only [argv, List.mem_append, List.mem_map, List.mem_singleton] at mem
  rcases mem with (⟨opt, _, rfl⟩ | rfl) | heph
  · exact .inr rfl
  · exact .inl rfl
  · split at heph
    · simp only [List.mem_singleton] at heph
      subst heph
      exact .inr rfl
    · simp at heph

/-- The user namespace is the slot's range. -/
theorem argv_users (host : Host) (spec : Spec) :
    t!"--private-users=" ++ decimal (Alloc.hostUid host.uidBase host.slot 0) ++ t!":65536" ∈
      argv host spec := by
  have mem := argv_hardened host spec
    ⟨.privateUsers, some (decimal (Alloc.hostUid host.uidBase host.slot 0) ++ t!":65536")⟩
    (by simp [hardening])
  simpa [Opt.render, Key.text] using mem

/-- The program follows `--`, followed only by `--ephemeral` in ephemeral mode. -/
theorem argv_program (host : Host) (spec : Spec) :
    ∃ before after,
      argv host spec = before ++ [t!"--", host.init] ++ after ∧
      (after = [] ∨ after = [t!"--ephemeral"]) := by
  refine ⟨(hardening host spec.initMode ++ placement host spec).map Opt.render,
    if spec.initMode == .ephemeral then [t!"--ephemeral"] else [], ?_, ?_⟩
  · simp [argv, options, Opt.render, Key.text, List.append_assoc]
  · cases spec.initMode <;> simp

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
  simp [properties, propertiesWithSlice]

/-- Every sandbox's nspawn command line disables settings files, sets
no-new-privileges, drops `Confine.droppedCapsFor spec.initMode`, denies
`Confine.deniedSyscallsFor spec.initMode`, and restricts socket address
families to `Confine.familiesFor spec.initMode`. -/
theorem argv_confinement_flags (host : Host) (spec : Spec) :
    t!"--settings=no" ∈ argv host spec ∧
      t!"--no-new-privileges=yes" ∈ argv host spec ∧
      (t!"--drop-capability=" ++ join t!"," (Confine.droppedCapsFor spec.initMode)) ∈ argv host spec ∧
      (t!"--system-call-filter=~" ++ join t!" " (Confine.deniedSyscallsFor spec.initMode)) ∈ argv host spec ∧
      (t!"--restrict-address-families=" ++ join t!" " (Confine.familiesFor spec.initMode)) ∈ argv host spec := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simpa [Opt.render, Key.text] using argv_hardened host spec ⟨.settings, some t!"no"⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec ⟨.noNewPrivileges, some t!"yes"⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec
      ⟨.dropCapability, some (join t!"," (Confine.droppedCapsFor spec.initMode))⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec
      ⟨.systemCallFilter, some (t!"~" ++ join t!" " (Confine.deniedSyscallsFor spec.initMode))⟩ (by simp [hardening])
  · simpa [Opt.render, Key.text] using argv_hardened host spec
      ⟨.restrictAddressFamilies, some (join t!" " (Confine.familiesFor spec.initMode))⟩ (by simp [hardening])

/-- No sandbox ever receives a direct host `/nix/store` bind mount or the host
`nix-daemon` socket: every read-write `--bind` option targets only the
sandbox's own isolated per-sandbox staging store (`Runtime.store`), its
per-sandbox attenuated nesting/broker Unix sockets (`Runtime.childSocket`,
`Runtime.buildSocket`, `Runtime.reapiSocket`), or `/dev/kvm` when explicitly
requested (`spec.kvm = true`). -/
theorem argv_no_host_nix_daemon (host : Host) (spec : Spec)
    (hinit : host.init ≠ t!"/nix/store") :
    ⟨.bindRo, some t!"/nix/store"⟩ ∉ options host spec ∧
    ∀ opt ∈ options host spec, opt.key = .bind →
      opt.value = some (Runtime.path host.id .store ++ t!":/nix/store") ∨
      opt.value = some (Runtime.path host.id .childSocket ++ t!":/run/host/sandbox.sock") ∨
      opt.value = some (Runtime.path host.id .buildSocket ++ t!":/run/host/build.sock") ∨
      opt.value = some (Runtime.path host.id .reapiSocket ++ t!":/run/host/reapi.sock") ∨
      (spec.kvm = true ∧ opt.value = some t!"/dev/kvm") := by
  have hnot : ⟨.bindRo, some t!"/nix/store"⟩ ∉ options host spec := by
    intro hmem
    simp only [options, hardening, placement, List.mem_append, List.mem_cons,
      List.not_mem_nil, List.mem_map, or_false] at hmem
    rcases hmem with ((h1 | h2) | h3)
    · simp at h1
    · rcases h2 with (((((h | h) | h) | h) | h) | h)
      · rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
        all_goals try (simp [Runtime.path, runDir, runRoot, Runtime.relative] at h)
        · split at h <;> simp at h
        · exact hinit h.symm
      · split at h <;> simp [Runtime.path, runDir, runRoot, Runtime.relative] at h
      · split at h <;> simp at h
      · split at h <;> simp at h
      · split at h <;> simp at h
      · rcases h with ⟨_, _, h⟩
        simp at h
    · simp at h3
  have hbind : ∀ opt ∈ options host spec, opt.key = .bind →
      opt.value = some (Runtime.path host.id .store ++ t!":/nix/store") ∨
      opt.value = some (Runtime.path host.id .childSocket ++ t!":/run/host/sandbox.sock") ∨
      opt.value = some (Runtime.path host.id .buildSocket ++ t!":/run/host/build.sock") ∨
      opt.value = some (Runtime.path host.id .reapiSocket ++ t!":/run/host/reapi.sock") ∨
      (spec.kvm = true ∧ opt.value = some t!"/dev/kvm") := by
    intro opt hmem hkey
    simp only [options, hardening, placement, List.mem_append, List.mem_cons,
      List.not_mem_nil, List.mem_map, or_false] at hmem
    rcases hmem with ((h1 | h2) | h3)
    · rcases h1 with h | h | h | h | h | h | h | h | h <;> subst h <;> simp at hkey
    · rcases h2 with (((((h | h) | h) | h) | h) | h)
      · rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
        all_goals subst h
        all_goals try simp at hkey
        left; split <;> rfl
      · split at h
        · simp at h
        · simp at h; subst h; simp at hkey
      · split at h
        · simp at h; subst h; right; left; rfl
        · simp at h
      · split at h
        · simp at h
          rcases h with rfl | rfl
          · right; right; left; rfl
          · right; right; right; left; rfl
        · simp at h
      · cases hkvm : spec.kvm
        · simp [hkvm] at h
        · simp [hkvm] at h; subst h; right; right; right; right; exact ⟨rfl, rfl⟩
      · rcases h with ⟨_, _, rfl⟩
        simp at hkey
    · subst h3; simp at hkey
  exact ⟨hnot, hbind⟩

/-- Ephemeral build worker options (`InitMode.ephemeral` with declared
derivation outputs): mounts the worker's own writable `<work>/.aos-store` at
`/nix/store` and `<work>/.aos-build` at `/build`, and bind-mounts every
declared input store path entry read-only on top so declared `$out` paths do
not pre-exist as directory mountpoints before the builder creates them
(supporting regular-file, symlink, directory, and raw-unpack outputs). -/
def ephemeralBuildPlacement (host : Host) (spec : Spec) (inputEntries : List Text) : List Opt :=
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
   ⟨.bind, some (Item.path host.id .work ++ t!"/.aos-store:/nix/store")⟩,
   ⟨.bind, some (Item.path host.id .work ++ t!"/.aos-build:/build")⟩,
   ⟨.bindRo, some host.init⟩,
   ⟨.bindRo, some (Runtime.path host.id .mnt ++ t!":/mnt")⟩,
   ⟨.bindRo, some (Runtime.path host.id .config ++ t!":/run/host/config")⟩,
   ⟨.bindRo, some (Runtime.path host.id .hostProfile ++ t!":/run/host/profile")⟩] ++
  (inputEntries.map fun entry =>
    ⟨.bindRo, some (Runtime.path host.id .store ++ t!"/" ++ entry ++ t!":/nix/store/" ++ entry)⟩) ++
  (if spec.kvm then [⟨.bind, some t!"/dev/kvm"⟩] else []) ++
  spec.secrets.map fun secret =>
    ⟨.loadCredential, some (secret.name ++ t!":" ++ Runtime.path host.id (.secret secret.name))⟩

/-- Full option list for an ephemeral build worker with declared outputs. -/
def ephemeralBuildOptions (host : Host) (spec : Spec) (inputEntries : List Text) : List Opt :=
  hardening host .ephemeral ++ ephemeralBuildPlacement host spec inputEntries ++ [⟨.endOfOptions, none⟩]

/-- An ephemeral build worker never receives a direct host `/nix/store` bind
mount or the host `nix-daemon` socket: every read-write `--bind` targets only
its own `<work>/.aos-store:/nix/store`, `<work>/.aos-build:/build`, or
`/dev/kvm` when explicitly requested, while every input entry is mounted
strictly read-only (`--bind-ro`). -/
theorem ephemeral_build_no_host_nix_daemon (host : Host) (spec : Spec)
    (inputEntries : List Text) (hinit : host.init ≠ t!"/nix/store") :
    ⟨.bindRo, some t!"/nix/store"⟩ ∉ ephemeralBuildOptions host spec inputEntries ∧
    (∀ entry ∈ inputEntries,
      ⟨.bindRo, some (Runtime.path host.id .store ++ t!"/" ++ entry ++ t!":/nix/store/" ++ entry)⟩ ∈
        ephemeralBuildOptions host spec inputEntries) ∧
    ∀ opt ∈ ephemeralBuildOptions host spec inputEntries, opt.key = .bind →
      opt.value = some (Item.path host.id .work ++ t!"/.aos-store:/nix/store") ∨
      opt.value = some (Item.path host.id .work ++ t!"/.aos-build:/build") ∨
      (spec.kvm = true ∧ opt.value = some t!"/dev/kvm") := by
  have hnot : ⟨.bindRo, some t!"/nix/store"⟩ ∉ ephemeralBuildOptions host spec inputEntries := by
    intro hmem
    simp only [ephemeralBuildOptions, hardening, ephemeralBuildPlacement, List.mem_append,
      List.mem_cons, List.not_mem_nil, List.mem_map, or_false] at hmem
    rcases hmem with ((h1 | h2) | h3)
    · simp at h1
    · rcases h2 with (((h | h) | h) | h)
      · rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
        all_goals try (simp [Runtime.path, runDir, runRoot, Runtime.relative] at h)
        · exact hinit h.symm
      · rcases h with ⟨_, _, h⟩
        simp [Runtime.path, runDir, runRoot, Runtime.relative] at h
      · split at h <;> simp at h
      · rcases h with ⟨_, _, h⟩
        simp at h
    · simp at h3
  have hinputs : ∀ entry ∈ inputEntries,
      ⟨.bindRo, some (Runtime.path host.id .store ++ t!"/" ++ entry ++ t!":/nix/store/" ++ entry)⟩ ∈
        ephemeralBuildOptions host spec inputEntries := by
    intro entry hmem
    simp only [ephemeralBuildOptions, ephemeralBuildPlacement, List.mem_append, List.mem_map]
    exact .inl (.inr (.inl (.inl (.inr ⟨entry, hmem, rfl⟩))))
  have hbind : ∀ opt ∈ ephemeralBuildOptions host spec inputEntries, opt.key = .bind →
      opt.value = some (Item.path host.id .work ++ t!"/.aos-store:/nix/store") ∨
      opt.value = some (Item.path host.id .work ++ t!"/.aos-build:/build") ∨
      (spec.kvm = true ∧ opt.value = some t!"/dev/kvm") := by
    intro opt hmem hkey
    simp only [ephemeralBuildOptions, hardening, ephemeralBuildPlacement, List.mem_append,
      List.mem_cons, List.not_mem_nil, List.mem_map, or_false] at hmem
    rcases hmem with ((h1 | h2) | h3)
    · rcases h1 with h | h | h | h | h | h | h | h | h <;> subst h <;> simp at hkey
    · rcases h2 with (((h | h) | h) | h)
      · rcases h with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
        all_goals subst h
        all_goals try simp at hkey
        · left; rfl
        · right; left; rfl
      · rcases h with ⟨_, _, rfl⟩
        simp at hkey
      · cases hkvm : spec.kvm
        · simp [hkvm] at h
        · simp [hkvm] at h; subst h; right; right; exact ⟨rfl, rfl⟩
      · rcases h with ⟨_, _, rfl⟩
        simp at hkey
    · subst h3; simp at hkey
  exact ⟨hnot, hinputs, hbind⟩

end Sandbox.Unit
