/-!
# Host directory binds

A sandbox's spec may bind host directories into it: a source checkout, or a
build cache such as Bazel's that several of one user's sandboxes share. The
daemon makes these mounts as root, so a spec is a request for root to open a
path on the client's behalf.

The design decision is that the daemon checks every bind against the
sandbox's owner each time the sandbox starts, opening the path with the
owner's credentials, and mounts exactly the file it opened. A spec can then
never reach a path its owner could not open directly (`start_permitted`), and
a path replaced or re-permissioned since the last start is judged as it is
now. A fork's binds are checked against the fork's own owner when it first
starts, by the same rule.

Sharing a writable bind between sandboxes is the owner's choice: both
sandboxes act with the owner's authority over it.
-/

namespace Sandbox.Binds

/-- How a bind may be used. -/
inductive Access where
  | read
  | write
  deriving Repr, DecidableEq

/-- One host directory a spec asks for. -/
structure Bind where
  /-- The host path. -/
  path : Nat
  /-- The access the sandbox gets. -/
  access : Access
  deriving Repr, DecidableEq

/-- What the host's file permissions let a user open. -/
abbrev Permissions := Nat → Nat → Access → Bool

/-- The binds mounted at a start, or `none` when the owner may not open one of
them, in which case the sandbox does not start. -/
def start (may : Permissions) (owner : Nat) (binds : List Bind) : Option (List Bind) :=
  if binds.all fun bind => may owner bind.path bind.access then some binds else none

/-- Every bind a started sandbox has, its owner could open directly with the
same access. -/
theorem start_permitted {may : Permissions} {owner : Nat} {binds mounted : List Bind}
    (h : start may owner binds = some mounted) :
    ∀ bind ∈ mounted, may owner bind.path bind.access = true := by
  unfold start at h
  split at h
  · next allowed =>
    simp only [Option.some.injEq] at h
    subst h
    exact List.all_eq_true.mp allowed
  · simp at h

/-- A start mounts the spec's binds and nothing else. -/
theorem start_exact {may : Permissions} {owner : Nat} {binds mounted : List Bind}
    (h : start may owner binds = some mounted) : mounted = binds := by
  unfold start at h
  split at h
  · exact (Option.some.inj h).symm
  · simp at h

end Sandbox.Binds
