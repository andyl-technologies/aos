import Sandbox.Alloc

/-!
# Confinement

Every sandbox runs under one fixed profile. Its root user is root of a private
user namespace: it can mount, change root, trace its own processes, and
create further namespaces, so build sandboxes and unprivileged containers
work inside. It cannot load modules, use `bpf`, performance events, io_uring
or kernel keyrings, open raw sockets, reach netfilter, see a real device, or
change its own network address. The profile is `systemd-nspawn`'s own
options, properties of the unit, and a small seccomp filter that
`aos-sbx-init` installs before it reads anything the payload controls.

What the model fixes about the profile is its shape, not the kernel's
enforcement of each option, which is an assumption:

* The daemon renders the unit's arguments from a closed vocabulary. A spec
  contributes only through named grants, never through an argument string,
  and no grant removes a baseline argument (`render_baseline`,
  `render_closed`).
* The user namespace is the one the sandbox's slot determines
  (`render_users`).
* PID 1 starts no process before it has installed its filter, and every
  later process is its descendant (`spawn_hardened`, `step_hardened`).

The kernel is shared with the host. A kernel bug reachable through the
system calls the profile leaves open compromises the host; only a separate
kernel would remove that risk.
-/

namespace Sandbox.Confine

/-- An optional part of the profile a spec may ask for. -/
inductive Grant where
  /-- Access to `/dev/fuse`. -/
  | fuse
  deriving Repr, DecidableEq

/-- One element of the unit's properties and `systemd-nspawn` arguments. The
vocabulary is closed: nothing here carries text from a spec. -/
inductive Arg where
  /-- Ignore `.nspawn` settings files and inherited environment switches. -/
  | settingsOff
  /-- Do not register with a machine manager; stay in the unit's cgroup. -/
  | keepUnit
  /-- A private user namespace of 65536 IDs starting at a host user ID. -/
  | privateUsers (base : Nat)
  /-- No process gains privileges through a set-user-ID file. -/
  | noNewPrivileges
  /-- Drop the capabilities the profile removes from nspawn's default set. -/
  | dropCapabilities
  /-- Deny the system calls the profile removes from nspawn's allow list. -/
  | denySyscalls
  /-- Allow only Unix, IPv4, IPv6, and netlink sockets. -/
  | restrictFamilies
  /-- Closed device policy with pseudo-terminals allowed. -/
  | devicesClosed
  /-- Join the network namespace `aos-sbx-net` made, owned by the host. -/
  | hostNetns (id : Nat)
  /-- Run `aos-sbx-init` from a read-only store path. -/
  | initFromStore
  /-- Allow `/dev/fuse`. -/
  | allowFuse
  deriving Repr, DecidableEq

/-- The arguments every sandbox gets. -/
def baseline (uidBase slot id : Nat) : List Arg :=
  [.settingsOff, .keepUnit, .privateUsers (Alloc.hostUid uidBase slot 0), .noNewPrivileges,
   .dropCapabilities, .denySyscalls, .restrictFamilies, .devicesClosed, .hostNetns id,
   .initFromStore]

/-- The arguments a grant adds. -/
def grantArgs : Grant → List Arg
  | .fuse => [.allowFuse]

/-- The arguments for one sandbox: a function of its slot, identifier, and
grants, recomputed at each start. -/
def render (uidBase slot id : Nat) (grants : List Grant) : List Arg :=
  baseline uidBase slot id ++ grants.flatMap grantArgs

variable {uidBase slot id : Nat} {grants : List Grant}

/-- No grant removes a baseline argument. -/
theorem render_baseline : ∀ arg ∈ baseline uidBase slot id, arg ∈ render uidBase slot id grants :=
  fun _ mem => List.mem_append_left _ mem

/-- Every argument is a baseline argument or comes from a grant in the spec. -/
theorem render_closed {arg : Arg} (mem : arg ∈ render uidBase slot id grants) :
    arg ∈ baseline uidBase slot id ∨ ∃ grant ∈ grants, arg ∈ grantArgs grant := by
  rcases List.mem_append.mp mem with mem | mem
  · exact .inl mem
  · obtain ⟨grant, granted, adds⟩ := List.mem_flatMap.mp mem
    exact .inr ⟨grant, granted, adds⟩

/-- The user namespace starts at the host user ID the slot determines. -/
theorem render_users :
    .privateUsers (Alloc.hostUid uidBase slot 0) ∈ render uidBase slot id grants :=
  render_baseline _ (by simp [baseline])

/-- Without the grant, a sandbox has no `/dev/fuse`. -/
theorem render_no_fuse (ungranted : Grant.fuse ∉ grants) :
    Arg.allowFuse ∉ render uidBase slot id grants := by
  intro mem
  rcases render_closed mem with base | ⟨grant, granted, _⟩
  · simp [baseline] at base
  · cases grant
    exact ungranted granted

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

end Sandbox.Confine
